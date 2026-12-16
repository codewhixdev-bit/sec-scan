import base64
import copy
import hashlib
import json
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.core.store import KeyValueStore

PROOF_TTL_SECONDS = 30 * 86400  # 30 days


def _load_ed25519_private_key(encoded_key: str) -> Ed25519PrivateKey:
    """
    Load an Ed25519 private key from base64 (either 32-byte raw seed or PEM/DER bytes),
    falling back to an ephemeral key when empty.
    """
    if not encoded_key:
        return Ed25519PrivateKey.generate()

    raw = base64.b64decode(encoded_key.strip())
    if len(raw) == 32:
        return Ed25519PrivateKey.from_private_bytes(raw)
    if raw.startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_private_key(raw, password=None)
    else:
        loaded = serialization.load_der_private_key(raw, password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError("AUDIT_SIGNING_PRIVATE_KEY must be an Ed25519 private key")
    return loaded


def canonicalize_report(report: dict) -> bytes:
    """
    Produce deterministic canonical JSON bytes for signing/verifying.
    Excludes the `verification` block and transient `meta.cached` flag so cached
    and fresh copies verify identically.
    """
    clean = copy.deepcopy(report)
    clean.pop("verification", None)
    if isinstance(clean.get("meta"), dict):
        clean["meta"].pop("cached", None)
    return json.dumps(
        clean,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


class AuditSigner:
    """Ed25519 tamper-evident report signer & verifier."""

    def __init__(self, encoded_private_key: str = "") -> None:
        self._private_key = _load_ed25519_private_key(encoded_private_key)
        self._public_key: Ed25519PublicKey = self._private_key.public_key()

    def public_key_pem(self) -> str:
        pem_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return pem_bytes.decode("ascii")

    def sign_report(self, report: dict) -> dict:
        canonical = canonicalize_report(report)
        digest = hashlib.sha256(canonical).hexdigest()
        sig_bytes = self._private_key.sign(canonical)
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
        return {
            "algorithm": "Ed25519",
            "payload_sha256": digest,
            "signature_b64": sig_b64,
            "issued_at": datetime.now(timezone.utc).isoformat(),
            "verify_endpoint": "/api/verify",
        }

    def verify_report(self, signed_report: dict) -> dict:
        verification = signed_report.get("verification")
        domain = signed_report.get("domain")
        if not isinstance(verification, dict):
            return {
                "valid": False,
                "domain": domain,
                "issued_at": None,
                "sha256": "",
            }

        canonical = canonicalize_report(signed_report)
        actual_sha256 = hashlib.sha256(canonical).hexdigest()
        claimed_sha256 = str(verification.get("payload_sha256", ""))
        sig_b64 = str(verification.get("signature_b64", ""))
        issued_at = verification.get("issued_at")

        if verification.get("algorithm") != "Ed25519" or actual_sha256 != claimed_sha256:
            return {
                "valid": False,
                "domain": domain,
                "issued_at": issued_at,
                "sha256": actual_sha256,
            }

        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)
            self._public_key.verify(sig_bytes, canonical)
            return {
                "valid": True,
                "domain": domain,
                "issued_at": issued_at,
                "sha256": actual_sha256,
            }
        except (InvalidSignature, ValueError):
            return {
                "valid": False,
                "domain": domain,
                "issued_at": issued_at,
                "sha256": actual_sha256,
            }


class ProofRegistry:
    """Redis/TTL-backed registry of issued Ed25519 report hashes."""

    def __init__(
        self,
        store: KeyValueStore,
        ttl_seconds: int = PROOF_TTL_SECONDS,
    ) -> None:
        self.store = store
        self.ttl_seconds = ttl_seconds

    @staticmethod
    def _key(sha256: str) -> str:
        return f"proof:{sha256}"

    async def register(
        self,
        domain: str,
        score: int | float,
        grade: str,
        verification: dict,
    ) -> None:
        sha256 = str(verification.get("payload_sha256") or "")
        if not sha256:
            return
        record = {
            "domain": domain,
            "score": int(round(score)) if isinstance(score, (int, float)) else 0,
            "grade": grade,
            "issued_at": verification.get("issued_at"),
        }
        await self.store.set(
            self._key(sha256),
            json.dumps(record),
            ex=self.ttl_seconds,
        )

    async def lookup(self, sha256: str) -> dict | None:
        if not sha256:
            return None
        raw = await self.store.get(self._key(sha256))
        if not raw:
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None
