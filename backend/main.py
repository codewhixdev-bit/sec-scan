import os
import re

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator

from app.services.scan_service import run_scan


app = FastAPI(
    title="SEC//SCAN API",
    description="Domain security diagnostic API",
    version="1.0.0",
)


# --------------------------------------------------
# CORS
# --------------------------------------------------

allowed_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://sec-scan-iota.vercel.app",
]

# Add production frontend URL from environment variable
frontend_url = os.getenv("FRONTEND_URL")

if frontend_url:
    allowed_origins.append(frontend_url)


app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------------------------
# Request model
# --------------------------------------------------

class ScanRequest(BaseModel):
    domain: str

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        value = value.strip().lower()

        if not value:
            raise ValueError(
                "Domain cannot be empty"
            )

        if "://" in value:
            raise ValueError(
                "Enter a domain, not a URL"
            )

        if "/" in value:
            raise ValueError(
                "Domain cannot contain a path"
            )

        domain_pattern = (
            r"^(?=.{1,253}$)"
            r"([a-z0-9]"
            r"(?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"[a-z]{2,63}$"
        )

        if not re.match(domain_pattern, value):
            raise ValueError(
                "Invalid domain name"
            )

        return value


# --------------------------------------------------
# Routes
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "message": "SEC//SCAN API is running"
    }


@app.get("/health")
def health():
    return {
        "status": "online"
    }


@app.post("/api/scans")
def create_scan(request: ScanRequest):
    """
    Run a complete SEC//SCAN security scan.
    """

    return run_scan(request.domain)