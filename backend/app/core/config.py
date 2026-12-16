import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    env: str
    upstash_redis_rest_url: str
    upstash_redis_rest_token: str
    turnstile_secret_key: str
    allowed_origins: list[str]
    ci_api_keys: list[str] = field(default_factory=list)
    audit_signing_private_key: str = ""

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def redis_configured(self) -> bool:
        return bool(self.upstash_redis_rest_url and self.upstash_redis_rest_token)


def get_settings() -> Settings:
    env = os.getenv("ENV", "dev").strip().lower()
    if env not in ("dev", "production"):
        env = "dev"

    raw_origins = os.getenv("ALLOWED_ORIGINS", "https://sec-scan.codewhix.lol")
    allowed_origins = [
        origin.strip().rstrip("/")
        for origin in raw_origins.split(",")
        if origin.strip()
    ]
    if not allowed_origins:
        allowed_origins = ["https://sec-scan.codewhix.lol"]

    raw_ci_keys = os.getenv("CI_API_KEYS", "")
    ci_api_keys = [k.strip() for k in raw_ci_keys.split(",") if k.strip()]

    return Settings(
        env=env,
        upstash_redis_rest_url=os.getenv("UPSTASH_REDIS_REST_URL", "").strip(),
        upstash_redis_rest_token=os.getenv("UPSTASH_REDIS_REST_TOKEN", "").strip(),
        turnstile_secret_key=os.getenv("TURNSTILE_SECRET_KEY", "").strip(),
        allowed_origins=allowed_origins,
        ci_api_keys=ci_api_keys,
        audit_signing_private_key=os.getenv("AUDIT_SIGNING_PRIVATE_KEY", "").strip(),
    )
