"""DNS Management Module for Cloudflare API (FlarePilot Engine).
Handles querying, creating, and upserting DNS records (A, CNAME, etc.)
and bulk pointing domains to target IPs with proxy toggles.
"""

from typing import List, Dict, Any, Optional, Tuple
from src.cloudflare.client import cf_client
from src.security.session import active_session
from src.security.validation import normalize_hostname
from src.utils.errors import ValidationError, ApiError
from src.utils.audit import session_audit


def get_dns_records(
    zone_id: str,
    name: Optional[str] = None,
    record_type: Optional[str] = None,
    account_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetches DNS records for a given zone with optional name and type filters."""
    params: Dict[str, Any] = {"per_page": 100}
    if name:
        params["name"] = normalize_hostname(name)
    if record_type:
        params["type"] = record_type.upper()

    try:
        res = cf_client.request(
            "GET",
            f"zones/{zone_id}/dns_records",
            params=params,
            account_id=account_id,
        )
        return res.get("result", [])
    except Exception as exc:
        raise ApiError(f"Gagal mengambil DNS records zone {zone_id}: {exc}")


def create_dns_record(
    zone_id: str,
    record_type: str,
    name: str,
    content: str,
    proxied: bool = True,
    ttl: int = 1,
    comment: str = "Managed by FlareSuite",
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Creates a new DNS record in Cloudflare."""
    payload = {
        "type": record_type.upper(),
        "name": normalize_hostname(name),
        "content": content.strip(),
        "proxied": proxied,
        "ttl": ttl,
        "comment": comment,
    }
    res = cf_client.request(
        "POST",
        f"zones/{zone_id}/dns_records",
        json_data=payload,
        account_id=account_id,
    )
    return res.get("result", {})


def update_dns_record(
    zone_id: str,
    record_id: str,
    record_type: str,
    name: str,
    content: str,
    proxied: bool = True,
    ttl: int = 1,
    comment: str = "Managed by FlareSuite",
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Updates an existing DNS record in Cloudflare."""
    payload = {
        "type": record_type.upper(),
        "name": normalize_hostname(name),
        "content": content.strip(),
        "proxied": proxied,
        "ttl": ttl,
        "comment": comment,
    }
    res = cf_client.request(
        "PUT",
        f"zones/{zone_id}/dns_records/{record_id}",
        json_data=payload,
        account_id=account_id,
    )
    return res.get("result", {})


def upsert_dns_record(
    zone_id: str,
    record_type: str,
    name: str,
    content: str,
    proxied: bool = True,
    ttl: int = 1,
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Upserts a DNS record: updates if existing matching records found, else creates a new one."""
    norm_name = normalize_hostname(name)
    existing_records = get_dns_records(zone_id, name=norm_name, record_type=record_type, account_id=account_id)
    if existing_records:
        rec = existing_records[0]
        rec_id = rec.get("id")
        return update_dns_record(
            zone_id=zone_id,
            record_id=rec_id,
            record_type=record_type,
            name=norm_name,
            content=content,
            proxied=proxied,
            ttl=ttl,
            account_id=account_id,
        )
    return create_dns_record(
        zone_id=zone_id,
        record_type=record_type,
        name=norm_name,
        content=content,
        proxied=proxied,
        ttl=ttl,
        account_id=account_id,
    )


def point_domain_ip(
    zone_id: str,
    domain: str,
    target_ip: str,
    proxied: bool = True,
    point_www: bool = True,
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Points domain apex (@) and www to target IPv4 address with Cloudflare proxy."""
    norm_domain = normalize_hostname(domain)
    # 1. Update/create apex A record
    res_apex = upsert_dns_record(
        zone_id=zone_id,
        record_type="A",
        name=norm_domain,
        content=target_ip,
        proxied=proxied,
        ttl=1,
        account_id=account_id,
    )

    res_www = None
    if point_www and not norm_domain.startswith("www."):
        www_host = f"www.{norm_domain}"
        # Remove conflicting A/AAAA records on www before upserting CNAME
        for conflict_type in ("A", "AAAA"):
            try:
                existing_conflicts = get_dns_records(
                    zone_id, name=www_host, record_type=conflict_type, account_id=account_id
                )
                for rec in existing_conflicts:
                    rec_id = rec.get("id")
                    if rec_id:
                        cf_client.request(
                            "DELETE",
                            f"zones/{zone_id}/dns_records/{rec_id}",
                            account_id=account_id,
                        )
            except Exception:
                pass
        res_www = upsert_dns_record(
            zone_id=zone_id,
            record_type="CNAME",
            name=www_host,
            content=norm_domain,
            proxied=proxied,
            ttl=1,
            account_id=account_id,
        )

    session_audit.record(
        action="POINT_DNS_IP",
        target=norm_domain,
        status="SUCCESS",
        details=f"Pointed to {target_ip} (proxied={proxied}, www={bool(res_www)})"
    )

    return {
        "domain": norm_domain,
        "target_ip": target_ip,
        "proxied": proxied,
        "apex": res_apex,
        "www": res_www,
    }
