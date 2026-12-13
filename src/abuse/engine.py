"""Abuse Radar Lookup Engine — Resolves Registrar, NS Provider, and Hosting Provider abuse contacts via RDAP + DoH."""

import re
import time
import socket
import ipaddress
import threading
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse, urljoin, quote
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx

from src.security.validation import is_safe_public_ip
from src.abuse.directory import (
    match_registrar_abuse,
    match_ns_provider,
    match_hosting_provider,
)

logger = logging.getLogger("flaresuite.abuse")

_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) FlareSuite-AbuseRadar/1.0"
_MULTI_PART_TLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "co.id", "or.id", "ac.id", "web.id",
    "my.id", "biz.id", "sch.id", "com.au", "net.au", "com.br", "com.sg",
    "com.my", "co.jp", "co.nz", "co.in", "com.tr", "com.mx", "com.tw",
    "com.hk", "com.vn", "co.th", "com.ph",
})
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Official Cloudflare IPv4 Anycast ranges (https://www.cloudflare.com/ips-v4) — 0ms offline detection
_CLOUDFLARE_IPV4_NETS = tuple(
    ipaddress.ip_network(cidr) for cidr in (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    )
)


def _is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version == 4:
            return any(addr in net for net in _CLOUDFLARE_IPV4_NETS)
    except ValueError:
        pass
    return False

# In-memory cache for IP RDAP lookups (prevents redundant RIR queries when many phishing domains share 1 server)
_IP_RDAP_CACHE: Dict[str, Dict[str, Any]] = {}
_IP_RDAP_LOCK = threading.Lock()
_IP_RDAP_CACHE_MAX = 2000


def clean_target_domain(raw: str) -> str:
    """Extracts and strictly validates a clean lowercase RFC 1123 hostname from URL or domain input."""
    s = (raw or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        parsed = urlparse(s)
        s = (parsed.hostname or "").strip().lower()
    else:
        s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip()
    s = s.strip(".")
    if s.startswith("www.") and len(s) > 4:
        s = s[4:]
    if not _HOSTNAME_RE.match(s):
        return ""
    return s


def extract_root_domain(host: str) -> str:
    """Extracts the registrable root domain for RDAP & NS queries."""
    parts = [p for p in (host or "").lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _format_rdap_date_ddmmyyyy(iso_str: str) -> str:
    """Converts ISO8601 RDAP timestamp to dd/mm/yyyy."""
    if not iso_str:
        return ""
    raw = str(iso_str).strip()
    try:
        clean = raw.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        return dt.strftime("%d/%m/%Y")
    except Exception:
        m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", raw)
        if m:
            return f"{m.group(3)}/{m.group(2)}/{m.group(1)}"
        return ""


def _safe_https_get(
    client: httpx.Client,
    url: str,
    headers: Dict[str, str],
    max_hops: int = 3,
) -> Optional[httpx.Response]:
    """Performs an HTTPS GET with manual SSRF-safe redirect following (HTTPS only, public IPs only)."""
    curr = url
    for _ in range(max_hops + 1):
        parsed = urlparse(curr)
        host = (parsed.hostname or "").strip().lower()
        if parsed.scheme != "https" or not host:
            return None
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            if any(not is_safe_public_ip(info[4][0]) for info in infos):
                return None
        except Exception:
            return None

        r = client.get(curr, headers=headers, follow_redirects=False)
        loc = r.headers.get("location") if hasattr(r, "headers") else None
        if r.status_code in (301, 302, 303, 307, 308) and loc:
            curr = urljoin(curr, loc)
            continue
        return r
    return None


def _doh_query(client: httpx.Client, name: str, qtype: str) -> List[str]:
    """Queries DNS-over-HTTPS (Cloudflare 1.1.1.1 -> Google 8.8.8.8 fallback)."""
    safe_name = quote(str(name or "").strip().lower(), safe="")
    safe_type = quote(str(qtype or "A").strip().upper(), safe="")
    if not safe_name:
        return []
    endpoints = [
        f"https://1.1.1.1/dns-query?name={safe_name}&type={safe_type}",
        f"https://dns.google/resolve?name={safe_name}&type={safe_type}",
    ]
    type_code_map = {"A": 1, "NS": 2, "CNAME": 5, "AAAA": 28}
    expected_code = type_code_map.get(qtype.upper(), 1)

    for url in endpoints:
        try:
            r = client.get(url, headers={"Accept": "application/dns-json", "User-Agent": _USER_AGENT}, follow_redirects=False)
            if r.status_code == 200:
                data = r.json()
                answers = data.get("Answer") or []
                results = []
                for ans in answers:
                    if ans.get("type") == expected_code and ans.get("data"):
                        val = str(ans["data"]).strip().rstrip(".")
                        if val and val not in results:
                            results.append(val)
                if results:
                    return results
        except Exception:
            continue
    return []


def _extract_vcard_fields(vcard_array: Any) -> Tuple[str, str]:
    """Extracts (fn/org_name, email) from an RDAP jCard/vcardArray."""
    fn_name = ""
    email = ""
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return fn_name, email
    entries = vcard_array[1]
    if not isinstance(entries, list):
        return fn_name, email
    for item in entries:
        if not isinstance(item, list) or len(item) < 4:
            continue
        key = str(item[0]).lower()
        val = item[3]
        if key in ("fn", "org") and not fn_name:
            if isinstance(val, str) and val.strip():
                fn_name = val.strip()
            elif isinstance(val, list) and val:
                fn_name = " ".join(str(x).strip() for x in val if x).strip()
        elif key == "email" and not email:
            if isinstance(val, str) and "@" in val:
                email = val.strip().lower()
    return fn_name, email


def _walk_rdap_entities(entities: Any) -> Dict[str, Any]:
    """Recursively extracts registrar name, IANA ID, org name, and abuse email from RDAP entities."""
    info = {
        "registrar_name": "",
        "iana_id": "",
        "org_name": "",
        "abuse_email": "",
        "fallback_email": "",
    }
    if not isinstance(entities, list):
        return info

    for ent in entities:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        fn_name, email = _extract_vcard_fields(ent.get("vcardArray"))

        if "registrar" in roles:
            if fn_name and not info["registrar_name"]:
                info["registrar_name"] = fn_name
            for pid in (ent.get("publicIds") or []):
                if isinstance(pid, dict) and "iana" in str(pid.get("type", "")).lower():
                    info["iana_id"] = str(pid.get("identifier", "")).strip()

        if "abuse" in roles:
            if email and not info["abuse_email"]:
                info["abuse_email"] = email

        if "registrant" in roles:
            if fn_name:
                info["org_name"] = fn_name
            if email and not info["fallback_email"]:
                info["fallback_email"] = email
        elif any(r in roles for r in ("administrative", "technical", "noc")):
            if fn_name and not info["org_name"]:
                info["org_name"] = fn_name
            if email and not info["fallback_email"]:
                info["fallback_email"] = email

        # Check remarks/emails inside nested entities
        nested = _walk_rdap_entities(ent.get("entities"))
        for k in ("registrar_name", "iana_id", "org_name", "abuse_email", "fallback_email"):
            if not info[k] and nested[k]:
                info[k] = nested[k]

    return info


def _lookup_ip_rdap(client: httpx.Client, ip: str) -> Dict[str, Any]:
    """Queries RDAP IP (ARIN/RIPE/APNIC/LACNIC/AFRINIC via rdap.org) with SSRF protection & caching."""
    empty = {
        "ip": ip,
        "provider_name": "",
        "org_name": "",
        "netname": "",
        "country": "",
        "cidr": "",
        "abuse_email": "",
        "form_url": "",
        "channel": "",
        "is_cloudflare": False,
    }
    if not ip or not is_safe_public_ip(ip):
        return empty

    if _is_cloudflare_ip(ip):
        return {
            "ip": ip,
            "provider_name": "Cloudflare (Proxy / CDN)",
            "org_name": "Cloudflare, Inc.",
            "netname": "CLOUDFLARENET",
            "country": "US",
            "cidr": "",
            "abuse_email": "abuse@cloudflare.com",
            "form_url": "https://abuse.cloudflare.com/phishing",
            "channel": "form",
            "is_cloudflare": True,
        }

    with _IP_RDAP_LOCK:
        cached = _IP_RDAP_CACHE.get(ip)
        if cached is not None:
            return dict(cached)

    res = dict(empty)
    succeeded = False
    try:
        r = _safe_https_get(
            client,
            f"https://rdap.org/ip/{quote(ip, safe=':')}",
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": _USER_AGENT},
        )
        if r is not None and r.status_code == 200:
            data = r.json()
            netname = str(data.get("name") or "").strip()
            country = str(data.get("country") or "").strip().upper()
            start_addr = str(data.get("startAddress") or "").strip()
            end_addr = str(data.get("endAddress") or "").strip()
            cidrs = data.get("cidr0_cidrs") or []
            cidr_str = ""
            if cidrs and isinstance(cidrs[0], dict):
                v4 = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix")
                length = cidrs[0].get("length")
                if v4 and length is not None:
                    cidr_str = f"{v4}/{length}"
            elif start_addr and end_addr:
                cidr_str = f"{start_addr} - {end_addr}"

            ent_info = _walk_rdap_entities(data.get("entities"))
            org_name = ent_info["org_name"] or ent_info["registrar_name"] or netname
            abuse_email = ent_info["abuse_email"] or ent_info["fallback_email"]

            # Scan remarks for abuse@ emails if entity vCard didn't expose one
            if not abuse_email:
                for rem in (data.get("remarks") or []):
                    desc = " ".join(str(x) for x in (rem.get("description") or []))
                    for m in _EMAIL_RE.findall(desc):
                        if "abuse" in m.lower() or not abuse_email:
                            abuse_email = m.lower()
                            if "abuse" in abuse_email:
                                break

            res["org_name"] = org_name
            res["netname"] = netname
            res["country"] = country
            res["cidr"] = cidr_str
            res["abuse_email"] = abuse_email

            matched = match_hosting_provider(org_name, netname, abuse_email)
            if matched:
                res["provider_name"] = matched["name"]
                res["form_url"] = matched.get("form_url") or ""
                if not res["abuse_email"] and matched.get("email"):
                    res["abuse_email"] = matched["email"]
                res["channel"] = matched.get("channel") or ("both" if res["form_url"] and res["abuse_email"] else ("form" if res["form_url"] else "email"))
                res["is_cloudflare"] = bool(matched.get("is_cloudflare", False))
            else:
                res["provider_name"] = org_name or netname or "Tidak Diketahui"
                res["channel"] = "email" if res["abuse_email"] else ""
            succeeded = bool(res["provider_name"] and res["provider_name"] != "Tidak Diketahui")
    except Exception as exc:
        logger.debug("RDAP IP lookup failed for %s: %s", ip, exc)

    if succeeded:
        with _IP_RDAP_LOCK:
            if len(_IP_RDAP_CACHE) >= _IP_RDAP_CACHE_MAX:
                _IP_RDAP_CACHE.clear()
            _IP_RDAP_CACHE[ip] = dict(res)
    return res


def lookup_domain_abuse(raw_input: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Performs full 3-layer Abuse Lookup for a domain:
    1. Registrar (RDAP + Curated Form/Email Directory)
    2. NS / DNS Provider (DoH NS + Directory + Custom NS IP RDAP fallback)
    3. Hosting / Origin Server (DoH A + RDAP IP + Hosting Directory + Cloudflare Proxy detection)
    """
    t0 = time.time()
    host = clean_target_domain(raw_input)
    if not host or "." not in host:
        return {
            "domain": raw_input,
            "root_domain": "",
            "status": "error",
            "error": "Format domain tidak valid",
            "elapsed_ms": int((time.time() - t0) * 1000),
        }

    root_domain = extract_root_domain(host)
    result: Dict[str, Any] = {
        "domain": host,
        "root_domain": root_domain,
        "status": "ok",
        "error": "",
        "registered_at": "",
        "expires_at": "",
        "registrar": {
            "name": "Tidak Diketahui",
            "iana_id": "",
            "abuse_email": "",
            "form_url": "",
            "channel": "",
            "notes": "",
        },
        "ns_provider": {
            "name": "Tidak Diketahui",
            "nameservers": [],
            "abuse_email": "",
            "form_url": "",
            "channel": "",
            "is_cloudflare": False,
        },
        "hosting": {
            "ip": "",
            "all_ips": [],
            "provider_name": "Tidak Diketahui",
            "org_name": "",
            "country": "",
            "cidr": "",
            "abuse_email": "",
            "form_url": "",
            "channel": "",
            "is_cloudflare_proxy": False,
        },
        "uses_cloudflare": False,
        "has_any_form": False,
        "has_any_email": False,
        "elapsed_ms": 0,
    }

    with httpx.Client(timeout=timeout, verify=True, follow_redirects=False) as client:
        # 1. DNS via DoH (NS on root domain, A on exact host with root fallback)
        ns_list = _doh_query(client, root_domain, "NS")
        ip_list = _doh_query(client, host, "A")
        if not ip_list and host != root_domain:
            ip_list = _doh_query(client, root_domain, "A")
        safe_ips = [ip for ip in ip_list if is_safe_public_ip(ip)]

        # 2. Registrar via RDAP Domain (SSRF-protected manual HTTPS redirect following)
        rdap_ns: List[str] = []
        try:
            r = _safe_https_get(
                client,
                f"https://rdap.org/domain/{quote(root_domain, safe='')}",
                headers={"Accept": "application/rdap+json, application/json", "User-Agent": _USER_AGENT},
            )
            if r is not None and r.status_code == 200:
                rdata = r.json()
                ent = _walk_rdap_entities(rdata.get("entities"))
                reg_name = ent["registrar_name"] or ""
                iana_id = ent["iana_id"] or ""
                rdap_abuse_email = ent["abuse_email"] or ""

                # Parse registration & expiration dates
                for ev in (rdata.get("events") or []):
                    if not isinstance(ev, dict):
                        continue
                    act = str(ev.get("eventAction") or "").lower()
                    ev_date = _format_rdap_date_ddmmyyyy(ev.get("eventDate") or "")
                    if act == "registration" and ev_date:
                        result["registered_at"] = ev_date
                    elif act == "expiration" and ev_date:
                        result["expires_at"] = ev_date

                for ns_obj in (rdata.get("nameservers") or []):
                    if isinstance(ns_obj, dict) and ns_obj.get("ldhName"):
                        ldh = str(ns_obj["ldhName"]).strip().lower().rstrip(".")
                        if ldh and ldh not in rdap_ns:
                            rdap_ns.append(ldh)

                matched_reg = match_registrar_abuse(reg_name, iana_id)
                if matched_reg:
                    result["registrar"]["name"] = reg_name or matched_reg["name"]
                    result["registrar"]["iana_id"] = iana_id
                    result["registrar"]["form_url"] = matched_reg.get("form_url") or ""
                    result["registrar"]["abuse_email"] = rdap_abuse_email or matched_reg.get("email") or ""
                    result["registrar"]["channel"] = matched_reg.get("channel") or "both"
                    result["registrar"]["notes"] = matched_reg.get("notes") or ""
                else:
                    if reg_name:
                        result["registrar"]["name"] = reg_name
                    result["registrar"]["iana_id"] = iana_id
                    result["registrar"]["abuse_email"] = rdap_abuse_email
                    result["registrar"]["channel"] = "email" if rdap_abuse_email else ""
        except Exception as exc:
            logger.debug("RDAP domain lookup failed for %s: %s", root_domain, exc)

        # Finalize NS list (DoH preferred, RDAP fallback)
        final_ns = [n.lower() for n in (ns_list or rdap_ns)]
        result["ns_provider"]["nameservers"] = final_ns[:4]

        # 3. Identify NS / DNS Provider
        matched_ns = match_ns_provider(final_ns)
        if matched_ns:
            result["ns_provider"]["name"] = matched_ns["name"]
            result["ns_provider"]["form_url"] = matched_ns.get("form_url") or ""
            result["ns_provider"]["abuse_email"] = matched_ns.get("email") or ""
            result["ns_provider"]["channel"] = matched_ns.get("channel") or "both"
            result["ns_provider"]["is_cloudflare"] = bool(matched_ns.get("is_cloudflare", False))
        elif final_ns:
            # Custom/private NS (e.g. ns1.custom-server.com) -> resolve NS1 IP & RDAP IP to find DNS hoster!
            ns1_ips = [ip for ip in _doh_query(client, final_ns[0], "A") if is_safe_public_ip(ip)]
            if ns1_ips:
                ns1_rdap = _lookup_ip_rdap(client, ns1_ips[0])
                result["ns_provider"]["name"] = ns1_rdap["provider_name"] or final_ns[0]
                result["ns_provider"]["form_url"] = ns1_rdap["form_url"]
                result["ns_provider"]["abuse_email"] = ns1_rdap["abuse_email"]
                result["ns_provider"]["channel"] = ns1_rdap["channel"]
                result["ns_provider"]["is_cloudflare"] = ns1_rdap["is_cloudflare"]
            else:
                result["ns_provider"]["name"] = f"Custom NS ({extract_root_domain(final_ns[0])})"

        # 4. Identify Hosting / Origin Server via IP RDAP
        if safe_ips:
            primary_ip = safe_ips[0]
            ip_info = _lookup_ip_rdap(client, primary_ip)
            result["hosting"]["ip"] = primary_ip
            result["hosting"]["all_ips"] = safe_ips[:4]
            result["hosting"]["provider_name"] = ip_info["provider_name"] or "Tidak Diketahui"
            result["hosting"]["org_name"] = ip_info["org_name"]
            result["hosting"]["country"] = ip_info["country"]
            result["hosting"]["cidr"] = ip_info["cidr"]
            result["hosting"]["abuse_email"] = ip_info["abuse_email"]
            result["hosting"]["form_url"] = ip_info["form_url"]
            result["hosting"]["channel"] = ip_info["channel"]
            result["hosting"]["is_cloudflare_proxy"] = bool(ip_info["is_cloudflare"])

    # Aggregate convenience flags
    result["uses_cloudflare"] = bool(
        result["ns_provider"]["is_cloudflare"]
        or result["hosting"]["is_cloudflare_proxy"]
        or "cloudflare" in result["registrar"]["name"].lower()
    )
    result["has_any_form"] = bool(
        result["registrar"]["form_url"]
        or result["ns_provider"]["form_url"]
        or result["hosting"]["form_url"]
    )
    result["has_any_email"] = bool(
        result["registrar"]["abuse_email"]
        or result["ns_provider"]["abuse_email"]
        or result["hosting"]["abuse_email"]
    )
    result["elapsed_ms"] = int((time.time() - t0) * 1000)
    return result


class AbuseRadarSupervisor:
    """Thread-safe multi-threaded batch runner for Abuse Radar lookups."""

    def __init__(self):
        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._run_seq: int = 0
        self._slots: List[Optional[Dict[str, Any]]] = []
        self._state: Dict[str, Any] = self._empty_state()

    @staticmethod
    def _empty_state() -> Dict[str, Any]:
        return {
            "status": "idle",
            "total": 0,
            "completed": 0,
            "cloudflare_count": 0,
            "with_form_count": 0,
            "with_email_count": 0,
            "direct_hosting_count": 0,
        }

    def start(self, domains: List[str], num_threads: int = 8, timeout: float = 8.0) -> Dict[str, Any]:
        clean_list: List[str] = []
        seen = set()
        for raw in domains or []:
            d = clean_target_domain(str(raw))
            if d and "." in d and d not in seen:
                seen.add(d)
                clean_list.append(d)

        if not clean_list:
            return {"success": False, "error": "Tidak ada domain valid untuk diperiksa."}

        with self._lock:
            if self._state["status"] == "running":
                return {"success": False, "error": "Proses Abuse Radar sedang berjalan."}
            self._run_seq += 1
            my_seq = self._run_seq
            self._cancel_event.clear()
            self._slots = [None] * len(clean_list)
            self._state = self._empty_state()
            self._state["status"] = "running"
            self._state["total"] = len(clean_list)

        workers = max(1, min(int(num_threads or 8), 15))
        t_val = max(3.0, min(float(timeout or 8.0), 20.0))

        def _worker(run_seq: int):
            try:
                with ThreadPoolExecutor(max_workers=workers) as ex:
                    fut_map = {
                        ex.submit(lookup_domain_abuse, dom, t_val): idx
                        for idx, dom in enumerate(clean_list)
                    }
                    for fut in as_completed(fut_map):
                        if self._cancel_event.is_set():
                            break
                        idx = fut_map[fut]
                        try:
                            res = fut.result()
                        except Exception as exc:
                            res = {
                                "domain": clean_list[idx],
                                "root_domain": extract_root_domain(clean_list[idx]),
                                "status": "error",
                                "error": str(exc),
                                "registrar": {"name": "Error", "iana_id": "", "abuse_email": "", "form_url": "", "channel": "", "notes": ""},
                                "ns_provider": {"name": "-", "nameservers": [], "abuse_email": "", "form_url": "", "channel": "", "is_cloudflare": False},
                                "hosting": {"ip": "", "all_ips": [], "provider_name": "-", "org_name": "", "country": "", "cidr": "", "abuse_email": "", "form_url": "", "channel": "", "is_cloudflare_proxy": False},
                                "uses_cloudflare": False,
                                "has_any_form": False,
                                "has_any_email": False,
                                "elapsed_ms": 0,
                            }
                        with self._lock:
                            if run_seq != self._run_seq:
                                return
                            self._slots[idx] = res
                            self._state["completed"] += 1
                            if res.get("uses_cloudflare"):
                                self._state["cloudflare_count"] += 1
                            if res.get("has_any_form"):
                                self._state["with_form_count"] += 1
                            if res.get("has_any_email"):
                                self._state["with_email_count"] += 1
                            h = res.get("hosting") or {}
                            if h.get("ip") and not h.get("is_cloudflare_proxy"):
                                self._state["direct_hosting_count"] += 1
            finally:
                with self._lock:
                    if run_seq == self._run_seq:
                        if self._cancel_event.is_set():
                            self._state["status"] = "cancelled"
                        else:
                            self._state["status"] = "completed"

        self._thread = threading.Thread(target=_worker, args=(my_seq,), daemon=True)
        self._thread.start()
        return {"success": True, "total": len(clean_list)}

    def stop(self):
        self._cancel_event.set()
        with self._lock:
            if self._state["status"] == "running":
                self._state["status"] = "cancelled"

    def reset(self) -> Dict[str, Any]:
        self._cancel_event.set()
        with self._lock:
            self._run_seq += 1
            self._slots = []
            self._state = self._empty_state()
        return {"success": True}

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "status": self._state["status"],
                "total": self._state["total"],
                "completed": self._state["completed"],
                "cloudflare_count": self._state["cloudflare_count"],
                "with_form_count": self._state["with_form_count"],
                "with_email_count": self._state["with_email_count"],
                "direct_hosting_count": self._state["direct_hosting_count"],
                "results": [r for r in self._slots if r is not None],
            }


abuse_radar_supervisor = AbuseRadarSupervisor()
