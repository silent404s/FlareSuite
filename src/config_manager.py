"""Configuration and State Persistence Manager for FlareSuite.
Safely manages local config.json and data/domains_cache.json.
"""

import os
import json
import sys
import copy
import time
import threading
import tempfile
from pathlib import Path
from typing import Dict, Any, Optional
from src.security.crypto import encrypt_secret, decrypt_secret, is_encrypted

_CONFIG_LOCK = threading.Lock()
_CACHE_LOCK = threading.Lock()


def _atomic_write_text(path: Path, content: str) -> None:
    """Writes text atomically via temp file + os.replace to prevent JSON corruption."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
            tmp_f.write(content)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.replace(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

DEFAULT_CONFIG: Dict[str, Any] = {
    "api_profiles": {},
    "current_profile": "",
    "captcha_api_key": "",
    "use_captcha": True,
    "threads": 2,
    "delay": 2.0,
    "batch_size": 10,
    "theme": "dark",
}


def get_default_config() -> Dict[str, Any]:
    return copy.deepcopy(DEFAULT_CONFIG)


def get_config_path() -> Path:
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        if (exe_dir / "config.json").exists():
            return exe_dir / "config.json"
        if (exe_dir.parent / "config.json").exists():
            return exe_dir.parent / "config.json"
        return exe_dir / "config.json"

    root_dir = Path(__file__).resolve().parent.parent
    return root_dir / "config.json"


def _encrypt_config_for_disk(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Returns a deep copy of cfg with all sensitive API keys/tokens encrypted via DPAPI."""
    out = copy.deepcopy(cfg)
    if out.get("captcha_api_key"):
        out["captcha_api_key"] = encrypt_secret(str(out["captcha_api_key"]))
    profiles = out.get("api_profiles")
    if isinstance(profiles, dict):
        for p_data in profiles.values():
            if not isinstance(p_data, dict):
                continue
            if p_data.get("api_token"):
                p_data["api_token"] = encrypt_secret(str(p_data["api_token"]))
            if p_data.get("global_api_key"):
                p_data["global_api_key"] = encrypt_secret(str(p_data["global_api_key"]))
    return out


def _decrypt_config_in_place(cfg: Dict[str, Any]) -> bool:
    """Decrypts DPAPI fields in cfg in-place. Returns True if any plaintext secret was found (needs migration)."""
    had_plaintext = False
    cap = cfg.get("captcha_api_key")
    if isinstance(cap, str) and cap.strip():
        if not is_encrypted(cap):
            had_plaintext = True
        else:
            cfg["captcha_api_key"] = decrypt_secret(cap)

    profiles = cfg.get("api_profiles")
    if isinstance(profiles, dict):
        for p_data in profiles.values():
            if not isinstance(p_data, dict):
                continue
            for field in ("api_token", "global_api_key"):
                val = p_data.get(field)
                if isinstance(val, str) and val.strip():
                    if not is_encrypted(val):
                        had_plaintext = True
                    else:
                        p_data[field] = decrypt_secret(val)
    return had_plaintext


def load_config() -> Dict[str, Any]:
    path = get_config_path()
    if not path.is_file():
        cfg = get_default_config()
        save_config(cfg)
        return cfg

    try:
        content = path.read_text(encoding="utf-8")
        if not content.strip():
            cfg = get_default_config()
            save_config(cfg)
            return cfg

        data = json.loads(content)
        if not isinstance(data, dict):
            return get_default_config()

        cfg = get_default_config()
        cfg.update(data)
        if "api_profiles" not in cfg or not isinstance(cfg["api_profiles"], dict):
            cfg["api_profiles"] = {}

        had_plaintext = _decrypt_config_in_place(cfg)
        if had_plaintext:
            save_config(cfg)
        return cfg
    except Exception as exc:
        print(f"[FlareSuite Config] Error reading config: {exc}", file=sys.stderr)
        return get_default_config()


def save_config(cfg: Dict[str, Any]) -> bool:
    path = get_config_path()
    try:
        encrypted_cfg = _encrypt_config_for_disk(cfg)
        content = json.dumps(encrypted_cfg, indent=4, ensure_ascii=False)
        with _CONFIG_LOCK:
            _atomic_write_text(path, content)
        return True
    except Exception as exc:
        print(f"[FlareSuite Config] Error saving config: {exc}", file=sys.stderr)
        return False


def get_cache_file_path() -> Path:
    root_dir = Path(__file__).resolve().parent.parent
    data_dir = root_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / "domains_cache.json"


def load_cached_domains() -> Dict[str, Any]:
    c_path = get_cache_file_path()
    if not c_path.is_file():
        return {"zones": [], "targets": {}, "redirect_checks": {}, "ips": {}, "updated_at": 0}

    try:
        data = json.loads(c_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "zones" in data:
            if "ips" not in data or not isinstance(data["ips"], dict):
                data["ips"] = {}
            return data
        if isinstance(data, list):
            return {"zones": data, "targets": {}, "redirect_checks": {}, "ips": {}, "updated_at": 0}
        return {"zones": [], "targets": {}, "redirect_checks": {}, "ips": {}, "updated_at": 0}
    except Exception:
        return {"zones": [], "targets": {}, "redirect_checks": {}, "ips": {}, "updated_at": 0}


def save_cached_domains(
    zones: list,
    targets: Optional[dict] = None,
    redirect_checks: Optional[dict] = None,
    overwrite_maps: bool = False,
    ips: Optional[dict] = None,
) -> bool:
    c_path = get_cache_file_path()
    try:
        with _CACHE_LOCK:
            existing = load_cached_domains()
            if overwrite_maps:
                existing_targets = targets if targets is not None else existing.get("targets", {})
                existing_checks = redirect_checks if redirect_checks is not None else existing.get("redirect_checks", {})
                existing_ips = ips if ips is not None else existing.get("ips", {})
            else:
                existing_targets = existing.get("targets", {})
                if targets:
                    existing_targets.update(targets)

                existing_checks = existing.get("redirect_checks", {})
                if redirect_checks:
                    existing_checks.update(redirect_checks)

                existing_ips = existing.get("ips", {})
                if ips:
                    existing_ips.update(ips)

            payload = {
                "zones": zones,
                "targets": existing_targets,
                "redirect_checks": existing_checks,
                "ips": existing_ips,
                "updated_at": int(time.time()),
            }
            _atomic_write_text(c_path, json.dumps(payload, indent=2, ensure_ascii=False))
        return True
    except Exception as exc:
        print(f"[FlareSuite Cache] Error saving cache: {exc}", file=sys.stderr)
        return False
