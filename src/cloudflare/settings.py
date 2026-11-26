"""SSL and Edge HTTPS Settings for Cloudflare Zones (FlarePilot Engine)."""

from typing import Dict, Any, Optional
from src.cloudflare.client import cf_client
from src.utils.errors import ApiError
from src.utils.audit import session_audit


def set_ssl_mode(
    zone_id: str,
    mode: str = "flexible",
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Sets the zone SSL encryption mode (off, flexible, full, strict)."""
    valid_modes = {"off", "flexible", "full", "strict"}
    mode_clean = mode.lower().strip()
    if mode_clean not in valid_modes:
        mode_clean = "flexible"

    try:
        res = cf_client.request(
            "PATCH",
            f"zones/{zone_id}/settings/ssl",
            json_data={"value": mode_clean},
            account_id=account_id,
        )
        session_audit.record(
            action="SET_SSL_MODE",
            target=zone_id,
            status="SUCCESS",
            details=f"SSL mode updated to '{mode_clean}'"
        )
        return {"success": True, "mode": mode_clean, "result": res.get("result", {})}
    except Exception as exc:
        raise ApiError(f"Gagal mengatur SSL mode untuk zone {zone_id}: {exc}")


def set_always_use_https(
    zone_id: str,
    enabled: bool = True,
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Enables or disables 'Always Use HTTPS' at the Cloudflare edge."""
    val = "on" if enabled else "off"
    try:
        res = cf_client.request(
            "PATCH",
            f"zones/{zone_id}/settings/always_use_https",
            json_data={"value": val},
            account_id=account_id,
        )
        session_audit.record(
            action="SET_ALWAYS_USE_HTTPS",
            target=zone_id,
            status="SUCCESS",
            details=f"Always Use HTTPS set to '{val}'"
        )
        return {"success": True, "enabled": enabled, "result": res.get("result", {})}
    except Exception as exc:
        raise ApiError(f"Gagal mengatur Always Use HTTPS untuk zone {zone_id}: {exc}")
