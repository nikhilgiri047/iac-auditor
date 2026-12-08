"""Runtime configuration, read from the environment with safe defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    app_name: str = "IaC Intelligence Auditor"
    version: str = "1.0.0"
    database_url: str = field(
        default_factory=lambda: os.environ.get("IAC_DATABASE_URL", "sqlite:///./data/iac_auditor.db")
    )
    admin_key: str = field(default_factory=lambda: os.environ.get("IAC_ADMIN_KEY", ""))
    viewer_key: str = field(default_factory=lambda: os.environ.get("IAC_VIEWER_KEY", ""))
    allow_anonymous_reads: bool = field(
        default_factory=lambda: _bool("IAC_ALLOW_ANONYMOUS_READS", True)
    )
    max_files: int = field(default_factory=lambda: _int("IAC_MAX_FILES", 500))
    max_file_bytes: int = field(default_factory=lambda: _int("IAC_MAX_FILE_BYTES", 1_000_000))
    max_request_bytes: int = field(default_factory=lambda: _int("IAC_MAX_REQUEST_BYTES", 8_000_000))
    rate_limit_per_minute: int = field(
        default_factory=lambda: _int("IAC_RATE_LIMIT_PER_MINUTE", 240)
    )
    retention_days: int = field(default_factory=lambda: _int("IAC_RETENTION_DAYS", 90))
    seed_demo: bool = field(default_factory=lambda: _bool("IAC_SEED_DEMO", True))

    @property
    def static_dir(self) -> Path:
        return Path(__file__).parent / "static"

    @property
    def auth_disabled(self) -> bool:
        """True when no keys are configured (local development mode)."""
        return not self.admin_key and not self.viewer_key

    def ensure_storage(self) -> None:
        url = self.database_url
        if url.startswith("sqlite:///"):
            path = url.replace("sqlite:///", "", 1)
            if path and path != ":memory:":
                Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


settings = Settings()
