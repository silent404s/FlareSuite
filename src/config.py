"""Centralized Application Configuration for FlareSuite.
Unifies FlareRedirect, FlarePilot, and IndexRadar into a single high-performance engine.
"""

import os
from pathlib import Path
from typing import NamedTuple

try:
    from dotenv import load_dotenv

    _root_dir = Path(__file__).resolve().parent.parent
    _env_file = _root_dir / ".env"
    if _env_file.is_file():
        load_dotenv(dotenv_path=_env_file, override=False)
except ImportError:
    pass


def _get_app_version() -> str:
    env_ver = os.getenv("APP_VERSION")
    if env_ver:
        return env_ver
    try:
        root_dir = Path(__file__).resolve().parent.parent
        v_file = root_dir / "version.json"
        if v_file.is_file():
            import json
            data = json.loads(v_file.read_text(encoding="utf-8"))
            return data.get("version", "2.0.0")
    except Exception:
        pass
    return "2.0.0"


_APP_VERSION = _get_app_version()


class Settings(NamedTuple):
    """Immutable application settings container."""

    APP_NAME: str = os.getenv("APP_NAME", "FlareSuite")
    APP_VERSION: str = _APP_VERSION
    APP_ENV: str = os.getenv("APP_ENV", "production")

    CLOUDFLARE_API_BASE_URL: str = os.getenv(
        "CLOUDFLARE_API_BASE_URL", "https://api.cloudflare.com/client/v4"
    )

    TIMEOUT_CONNECT: float = float(os.getenv("CF_TIMEOUT_CONNECT", "10.0"))
    TIMEOUT_READ: float = float(os.getenv("CF_TIMEOUT_READ", "25.0"))
    TIMEOUT_WRITE: float = float(os.getenv("CF_TIMEOUT_WRITE", "15.0"))
    TIMEOUT_POOL: float = float(os.getenv("CF_TIMEOUT_POOL", "10.0"))

    USER_AGENT: str = os.getenv(
        "CF_USER_AGENT",
        f"FlareSuite/{_APP_VERSION}",
    )

    ZONES_PER_PAGE: int = int(os.getenv("CF_ZONES_PER_PAGE", "50"))
    MAX_AUDIT_LOG_ENTRIES: int = int(os.getenv("MAX_AUDIT_LOG_ENTRIES", "3000"))


settings = Settings()
