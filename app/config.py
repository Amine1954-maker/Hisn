"""Runtime settings, read from environment variables (see README).
Defaults are the safe production values; the DEV_* switches exist only for local tests."""
import os
from dataclasses import dataclass


def _flag(name: str) -> bool:
    return os.getenv(name, "0").strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    db_path: str
    model_path: str
    allow_private: bool      # DEV ONLY: allow scanning private/loopback addresses (disables the SSRF guard)
    ca_file: str | None      # DEV ONLY: extra CA bundle (e.g. a self-signed test certificate)
    https_port: int
    http_port: int
    dns_timeout: float
    net_timeout: float
    verification_ttl_days: int
    max_scans_per_hour: int
    max_checks_per_minute: int


def get_settings() -> Settings:
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return Settings(
        db_path=os.getenv("HISN_DB", os.path.join(base, "hisn.sqlite3")),
        model_path=os.getenv("HISN_MODEL", os.path.join(base, "data", "phish_model.joblib")),
        allow_private=_flag("HISN_DEV_ALLOW_PRIVATE"),
        ca_file=os.getenv("HISN_DEV_CA_FILE") or None,
        https_port=int(os.getenv("HISN_DEV_HTTPS_PORT", "443")),
        http_port=int(os.getenv("HISN_DEV_HTTP_PORT", "80")),
        dns_timeout=float(os.getenv("HISN_DNS_TIMEOUT", "4")),
        net_timeout=float(os.getenv("HISN_NET_TIMEOUT", "6")),
        verification_ttl_days=int(os.getenv("HISN_VERIFY_TTL_DAYS", "30")),
        max_scans_per_hour=int(os.getenv("HISN_MAX_SCANS_PER_HOUR", "10")),
        max_checks_per_minute=int(os.getenv("HISN_MAX_CHECKS_PER_MIN", "30")),
    )
