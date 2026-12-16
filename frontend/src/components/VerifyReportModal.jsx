import { useState } from "react";

export default function VerifyReportModal({ isOpen, onClose, apiUrl }) {
  const [jsonInput, setJsonInput] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  if (!isOpen) return null;

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setJsonInput(text);
      setResult(null);
      setError("");
    } catch {
      setError("COULD NOT READ FILE");
    }
  };

  const handleVerify = async (e) => {
    e.preventDefault();
    setError("");
    setResult(null);

    let parsed;
    try {
      parsed = JSON.parse(jsonInput);
    } catch {
      setError("INVALID JSON PAYLOAD");
      return;
    }

    setVerifying(true);
    try {
      const resp = await fetch(`${apiUrl}/api/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.detail || "VERIFICATION REQUEST FAILED");
      }
      setResult(data);
    } catch (err) {
      setError(err.message?.toUpperCase() || "VERIFICATION FAILED");
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="modal-backdrop no-print" onClick={onClose}>
      <div className="badge-modal" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header" style={{ marginBottom: 14 }}>
          <span>ED25519 REPORT SIGNATURE VERIFIER</span>
          <button type="button" className="modal-close-btn" onClick={onClose}>
            ✕ CLOSE
          </button>
        </div>

        <p className="verify-desc">
          Paste or upload an exported <code>SEC//SCAN</code> JSON report to
          verify its cryptographic Ed25519 signature against{" "}
          <code>/.well-known/sec-scan-signing-key.pem</code>.
        </p>

        <form onSubmit={handleVerify}>
          <div className="verify-file-row">
            <label className="action-btn" style={{ display: "inline-block" }}>
              UPLOAD .JSON FILE
              <input
                type="file"
                accept=".json,application/json"
                onChange={handleFileUpload}
                style={{ display: "none" }}
              />
            </label>
          </div>

          <textarea
            className="verify-textarea"
            rows={7}
            placeholder='{"domain":"example.com","score":92,...,"verification":{"algorithm":"Ed25519",...}}'
            value={jsonInput}
            onChange={(e) => setJsonInput(e.target.value)}
          />

          <button
            type="submit"
            className="scan-button"
            disabled={verifying || !jsonInput.trim()}
          >
            <span>{verifying ? "VERIFYING SIGNATURE..." : "VERIFY SIGNATURE"}</span>
            <span className="button-arrow">✓</span>
          </button>
        </form>

        {error && <div className="alert-banner alert-error">{error}</div>}

        {result && (
          <div
            className={`verify-result ${
              result.valid ? "is-valid" : "is-invalid"
            }`}
          >
            <strong>
              {result.valid
                ? "✓ CRYPTOGRAPHIC PROOF VALID (TAMPER-FREE)"
                : "✕ SIGNATURE INVALID OR REPORT TAMPERED"}
            </strong>
            <span>
              REGISTRY:{" "}
              {result.registered
                ? "VERIFIED IN REDIS PROOF REGISTRY"
                : "NOT FOUND IN SERVER REGISTRY"}
            </span>
            <span>
              TARGET: {result.domain || "N/A"} · SCORE:{" "}
              {result.score ?? "N/A"}/100 ({result.grade || "—"})
            </span>
            <span>ISSUED: {result.issued_at || "N/A"}</span>
            <span className="mono">SHA-256: {result.sha256 || "N/A"}</span>
          </div>
        )}
      </div>
    </div>
  );
}
