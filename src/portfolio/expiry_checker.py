"""Bulk Domain Expiry Checker — Checks expiry dates for any user-supplied domain list
using Local Portfolio DB (0ms instant hit) + SSRF-safe Live RDAP fallback."""

import re
import time
import socket
import threading
import logging
from datetime import datetime, date
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx

from src.portfolio import db as portfolio_db
from src.abuse.engine import (
    clean_target_domain,
    extract_root_domain,
    _safe_https_get,
    _walk_rdap_entities,
    _doh_query,
)

logger = logging.getLogger("flaresuite.portfolio.expiry_checker")
_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) FlareSuite-ExpiryChecker/1.1"

# Built-in authoritative RDAP endpoints (bypasses rdap.org strict rate-limiter completely)
_BUILTIN_RDAP_SERVERS: Dict[str, str] = {
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
    "org": "https://rdap.publicinterestregistry.org/rdap/",
    "id": "https://rdap.pandi.id/rdap/",
    "info": "https://rdap.identitydigital.services/rdap/",
    "io": "https://rdap.identitydigital.services/rdap/",
    "co": "https://rdap.registry.co/rdap/",
    "xyz": "https://rdap.centralnic.com/xyz/",
    "online": "https://rdap.centralnic.com/online/",
    "site": "https://rdap.centralnic.com/site/",
    "store": "https://rdap.centralnic.com/store/",
    "tech": "https://rdap.centralnic.com/tech/",
    "vip": "https://rdap.nic.vip/",
    "app": "https://pubapi.registry.google/rdap/",
    "dev": "https://pubapi.registry.google/rdap/",
    "cc": "https://tld-rdap.verisign.com/cc/v1/",
    "tv": "https://rdap.nic.tv/",
    "me": "https://rdap.identitydigital.services/rdap/",
    "biz": "https://rdap.nic.biz/",
    "us": "https://rdap.nic.us/",
    "uk": "https://rdap.nominet.uk/uk/",
    "nl": "https://rdap.sidn.nl/",
    "shop": "https://rdap.gmoregistry.net/rdap/",
}

_IANA_RDAP_MAP: Dict[str, str] = {}
_IANA_RDAP_LOADED = False
_IANA_RDAP_LOCK = threading.Lock()

_WHOIS_SERVERS: Dict[str, str] = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "id": "whois.id",
    "info": "whois.nic.info",
    "io": "whois.nic.io",
    "co": "whois.nic.co",
    "xyz": "whois.nic.xyz",
    "cc": "ccwhois.verisign-grs.com",
    "tv": "whois.nic.tv",
    "me": "whois.nic.me",
    "biz": "whois.nic.biz",
    "uk": "whois.nic.uk",
    "nl": "whois.domain-registry.nl",
    "app": "whois.nic.google",
    "tech": "whois.nic.tech",
    "online": "whois.nic.online",
    "site": "whois.nic.site",
    "store": "whois.nic.store",
    "vip": "whois.nic.vip",
    "shop": "whois.nic.shop",
}


def _ensure_iana_bootstrap(client: httpx.Client) -> None:
    """Downloads official IANA RDAP DNS bootstrap once per process to resolve any TLD directly."""
    global _IANA_RDAP_LOADED
    if _IANA_RDAP_LOADED:
        return
    with _IANA_RDAP_LOCK:
        if _IANA_RDAP_LOADED:
            return
        try:
            r = _safe_https_get(
                client,
                "https://data.iana.org/rdap/dns.json",
                headers={"Accept": "application/json", "User-Agent": _USER_AGENT},
            )
            if r is not None and r.status_code == 200:
                services = r.json().get("services") or []
                for entry in services:
                    if not isinstance(entry, list) or len(entry) < 2:
                        continue
                    tlds, urls = entry[0], entry[1]
                    if not urls:
                        continue
                    base = str(urls[0]).rstrip("/") + "/"
                    for t in tlds:
                        _IANA_RDAP_MAP[str(t).lower().lstrip(".")] = base
        except Exception as exc:
            logger.debug("IANA RDAP bootstrap fetch failed: %s", exc)
        _IANA_RDAP_LOADED = True


def _get_rdap_domain_url(client: httpx.Client, root_domain: str) -> str:
    """Returns the direct authoritative RDAP URL for a domain (avoiding rdap.org rate limits)."""
    tld = root_domain.rsplit(".", 1)[-1].lower() if "." in root_domain else ""
    if tld in _BUILTIN_RDAP_SERVERS:
        return f"{_BUILTIN_RDAP_SERVERS[tld]}domain/{quote(root_domain, safe='')}"
    _ensure_iana_bootstrap(client)
    if tld in _IANA_RDAP_MAP:
        return f"{_IANA_RDAP_MAP[tld]}domain/{quote(root_domain, safe='')}"
    return f"https://rdap.org/domain/{quote(root_domain, safe='')}"


def _whois_tcp_fallback(root_domain: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    """Lightweight TCP port-43 WHOIS fallback when RDAP rate-limits (429) or lacks TLD support."""
    tld = root_domain.rsplit(".", 1)[-1].lower() if "." in root_domain else ""
    server = _WHOIS_SERVERS.get(tld)
    if not server:
        return None
    try:
        chunks = []
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.settimeout(timeout)
            query = f"={root_domain}\r\n" if server == "whois.verisign-grs.com" else f"{root_domain}\r\n"
            sock.sendall(query.encode("ascii", errors="ignore"))
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
                if sum(len(c) for c in chunks) > 32768:
                    break
        text = b"".join(chunks).decode("utf-8", errors="replace")
        low = text.lower()
        if any(k in low for k in ("no match for", "not found", "domain not found", "no data found")):
            return {"not_found": True}

        exp_d: Optional[date] = None
        reg_d: Optional[date] = None
        registrar = ""
        ns_list: List[str] = []
        for line in text.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            vl = v.strip()
            if not vl:
                continue
            if exp_d is None and any(p in kl for p in ("registry expiry date", "expiration date", "expiry date", "paid-till", "registrar registration expiration date", "expires on")):
                exp_d = _parse_any_date(vl)
            elif reg_d is None and any(p in kl for p in ("creation date", "created on", "registered on")):
                reg_d = _parse_any_date(vl)
            elif not registrar and kl in ("registrar", "sponsoring registrar", "registrar organization"):
                registrar = vl
            elif kl in ("name server", "nserver", "nameserver"):
                ns_clean = vl.split()[0].lower().rstrip(".")
                if ns_clean and ns_clean not in ns_list:
                    ns_list.append(ns_clean)
        if exp_d or registrar or ns_list:
            return {
                "not_found": False,
                "expiry_date": exp_d,
                "registered_date": reg_d,
                "registrar": registrar,
                "nameservers": ns_list[:2],
            }
    except Exception as exc:
        logger.debug("WHOIS TCP fallback failed for %s: %s", root_domain, exc)
    return None


def _parse_any_date(raw: str) -> Optional[date]:
    """Parses ISO8601, YYYY-MM-DD, or DD/MM/YYYY into a date object."""
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    # ISO8601 / YYYY-MM-DD
    m_iso = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s)
    if m_iso:
        try:
            return date(int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3)))
        except ValueError:
            pass
    # DD/MM/YYYY
    m_dmy = re.match(r"^(\d{2})/(\d{2})/(\d{4})", s)
    if m_dmy:
        try:
            return date(int(m_dmy.group(3)), int(m_dmy.group(2)), int(m_dmy.group(1)))
        except ValueError:
            pass
    return None


def _fmt_ddmmyyyy(d: Optional[date]) -> str:
    return d.strftime("%d/%m/%Y") if d else ""


def _classify_expiry(days_left: Optional[int]) -> str:
    if days_left is None:
        return "unknown"
    if days_left < 0:
        return "expired"
    if days_left == 0:
        return "today"
    if days_left <= 7:
        return "exp7"
    if days_left <= 30:
        return "exp30"
    if days_left <= 60:
        return "exp60"
    return "safe"


def check_single_domain_expiry(
    raw_domain: str,
    local_map: Optional[Dict[str, Dict[str, Any]]] = None,
    force_live: bool = False,
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Checks expiry date for a single domain using local Portfolio DB first (unless force_live=True),
    then falling back to SSRF-safe Live RDAP lookup."""
    t0 = time.time()
    host = clean_target_domain(raw_domain)
    if not host:
        return {
            "domain": str(raw_domain).strip(),
            "root_domain": "",
            "status": "error",
            "bucket": "unknown",
            "registrar": "-",
            "account_label": "",
            "expiry_date": "",
            "registered_date": "",
            "days_left": None,
            "nameservers": [],
            "ns_label": "",
            "source": "error",
            "detail": "Format domain tidak valid",
            "elapsed_ms": int((time.time() - t0) * 1000),
        }

    root_domain = extract_root_domain(host)
    today = date.today()
    local_rec = (local_map or {}).get(root_domain) or (local_map or {}).get(host)

    # 1. Instant local Portfolio DB hit
    if local_rec and not force_live:
        exp_d = _parse_any_date(local_rec.get("expiry_date") or "")
        if exp_d is not None:
            reg_d = _parse_any_date(local_rec.get("created_date") or "")
            days_left = (exp_d - today).days
            reg_code = str(local_rec.get("registrar_code") or "").upper()
            acc_lbl = str(local_rec.get("account_label") or "")
            ns_list = list(local_rec.get("nameservers") or [])[:2]
            return {
                "domain": root_domain,
                "root_domain": root_domain,
                "status": "ok",
                "bucket": _classify_expiry(days_left),
                "registrar": reg_code or "Portfolio",
                "account_label": acc_lbl,
                "expiry_date": _fmt_ddmmyyyy(exp_d),
                "registered_date": _fmt_ddmmyyyy(reg_d),
                "days_left": days_left,
                "nameservers": ns_list,
                "ns_label": str(local_rec.get("ns_profile_label") or ""),
                "source": "portfolio",
                "detail": "Data lokal portofolio",
                "elapsed_ms": int((time.time() - t0) * 1000),
            }

    # 2. Live RDAP Lookup (SSRF-safe HTTPS)
    res: Dict[str, Any] = {
        "domain": root_domain,
        "root_domain": root_domain,
        "status": "error",
        "bucket": "unknown",
        "registrar": str((local_rec or {}).get("registrar_code") or "").upper() or "-",
        "account_label": str((local_rec or {}).get("account_label") or ""),
        "expiry_date": "",
        "registered_date": "",
        "days_left": None,
        "nameservers": list((local_rec or {}).get("nameservers") or [])[:2],
        "ns_label": str((local_rec or {}).get("ns_profile_label") or ""),
        "source": "rdap",
        "detail": "",
        "elapsed_ms": 0,
    }

    try:
        with httpx.Client(timeout=timeout, verify=True, follow_redirects=False) as client:
            rdap_url = _get_rdap_domain_url(client, root_domain)
            hdrs = {"Accept": "application/rdap+json, application/json", "User-Agent": _USER_AGENT}
            r = _safe_https_get(client, rdap_url, headers=hdrs)
            if r is not None and r.status_code == 429:
                time.sleep(1.2)
                r = _safe_https_get(client, rdap_url, headers=hdrs)

            if r is not None and r.status_code == 200:
                rdata = r.json()
                ent = _walk_rdap_entities(rdata.get("entities"))
                if ent.get("registrar_name"):
                    res["registrar"] = ent["registrar_name"]

                exp_d: Optional[date] = None
                reg_d: Optional[date] = None
                for ev in (rdata.get("events") or []):
                    if not isinstance(ev, dict):
                        continue
                    act = str(ev.get("eventAction") or "").lower()
                    ev_dt = _parse_any_date(ev.get("eventDate") or "")
                    if not ev_dt:
                        continue
                    if act == "expiration" and exp_d is None:
                        exp_d = ev_dt
                    elif act == "registration" and reg_d is None:
                        reg_d = ev_dt

                rdap_ns: List[str] = []
                for ns_obj in (rdata.get("nameservers") or []):
                    if isinstance(ns_obj, dict) and ns_obj.get("ldhName"):
                        ldh = str(ns_obj["ldhName"]).strip().lower().rstrip(".")
                        if ldh and ldh not in rdap_ns:
                            rdap_ns.append(ldh)
                if not rdap_ns:
                    rdap_ns = [n.lower() for n in _doh_query(client, root_domain, "NS")]
                if rdap_ns:
                    res["nameservers"] = rdap_ns[:2]

                res["registered_date"] = _fmt_ddmmyyyy(reg_d)
                if exp_d is not None:
                    days_left = (exp_d - today).days
                    res["expiry_date"] = _fmt_ddmmyyyy(exp_d)
                    res["days_left"] = days_left
                    res["bucket"] = _classify_expiry(days_left)
                    res["status"] = "ok"
                    res["detail"] = "RDAP Live"
                else:
                    res["status"] = "no_expiry"
                    res["detail"] = "RDAP aktif tetapi registry menyembunyikan tanggal expired"
            elif r is not None and r.status_code == 404:
                res["status"] = "not_found"
                res["detail"] = "Domain tidak ditemukan (tersedia / tidak terdaftar)"
            else:
                # Fallback to direct TCP WHOIS port 43 when RDAP returns 429 or fails
                w = _whois_tcp_fallback(root_domain, timeout=min(timeout, 6.0))
                if w:
                    if w.get("not_found"):
                        res["status"] = "not_found"
                        res["detail"] = "Domain tidak ditemukan (tersedia / tidak terdaftar)"
                    else:
                        if w.get("registrar"):
                            res["registrar"] = w["registrar"]
                        if w.get("nameservers"):
                            res["nameservers"] = w["nameservers"]
                        res["registered_date"] = _fmt_ddmmyyyy(w.get("registered_date"))
                        exp_w = w.get("expiry_date")
                        if exp_w is not None:
                            days_left = (exp_w - today).days
                            res["expiry_date"] = _fmt_ddmmyyyy(exp_w)
                            res["days_left"] = days_left
                            res["bucket"] = _classify_expiry(days_left)
                            res["status"] = "ok"
                            res["source"] = "whois"
                            res["detail"] = "WHOIS Live"
                        else:
                            res["status"] = "no_expiry"
                            res["detail"] = "WHOIS aktif tanpa tanggal expired"
                else:
                    res["detail"] = f"RDAP HTTP {r.status_code}" if r is not None else "Koneksi RDAP gagal"
    except Exception as exc:
        logger.debug("Expiry RDAP lookup failed for %s: %s", root_domain, exc)
        res["detail"] = "Timeout / gagal koneksi RDAP"

    res["elapsed_ms"] = int((time.time() - t0) * 1000)
    return res


class ExpiryCheckSupervisor:
    """Thread-safe multi-threaded supervisor for bulk domain expiry checks."""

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
            "expired_count": 0,
            "exp7_count": 0,
            "exp30_count": 0,
            "exp60_count": 0,
            "safe_count": 0,
            "unknown_count": 0,
        }

    def start(
        self,
        domains: List[str],
        force_live: bool = False,
        num_threads: int = 10,
        timeout: float = 8.0,
    ) -> Dict[str, Any]:
        clean_list: List[str] = []
        seen = set()
        for raw in domains or []:
            h = clean_target_domain(str(raw))
            if not h:
                continue
            root = extract_root_domain(h)
            if root and root not in seen:
                seen.add(root)
                clean_list.append(root)

        if not clean_list:
            return {"success": False, "error": "Tidak ada domain valid untuk diperiksa."}

        with self._lock:
            if self._state["status"] == "running":
                return {"success": False, "error": "Pengecekan expired massal sedang berjalan."}
            self._run_seq += 1
            my_seq = self._run_seq
            self._cancel_event.clear()
            self._slots = [None] * len(clean_list)
            self._state = self._empty_state()
            self._state["status"] = "running"
            self._state["total"] = len(clean_list)

        # Build fast O(1) lookup map from local portfolio DB
        local_map: Dict[str, Dict[str, Any]] = {}
        try:
            items, _ = portfolio_db.list_domains(filter_type="all", limit=100000, offset=0)
            for it in items:
                d_key = str(it.get("domain") or "").strip().lower()
                if d_key:
                    local_map[d_key] = it
        except Exception:
            pass

        workers = max(1, min(int(num_threads or 10), 15))
        t_val = max(3.0, min(float(timeout or 8.0), 20.0))

        def _worker(run_seq: int):
            try:
                with ThreadPoolExecutor(max_workers=workers) as ex:
                    fut_map = {
                        ex.submit(check_single_domain_expiry, dom, local_map, force_live, t_val): idx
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
                                "root_domain": clean_list[idx],
                                "status": "error",
                                "bucket": "unknown",
                                "registrar": "-",
                                "account_label": "",
                                "expiry_date": "",
                                "registered_date": "",
                                "days_left": None,
                                "nameservers": [],
                                "ns_label": "",
                                "source": "error",
                                "detail": str(exc),
                                "elapsed_ms": 0,
                            }
                        with self._lock:
                            if run_seq != self._run_seq:
                                return
                            self._slots[idx] = res
                            self._state["completed"] += 1
                            b = res.get("bucket")
                            if b == "expired":
                                self._state["expired_count"] += 1
                            elif b in ("today", "exp7"):
                                self._state["exp7_count"] += 1
                            elif b == "exp30":
                                self._state["exp30_count"] += 1
                            elif b == "exp60":
                                self._state["exp60_count"] += 1
                            elif b == "safe":
                                self._state["safe_count"] += 1
                            else:
                                self._state["unknown_count"] += 1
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
            items = [r for r in self._slots if r is not None]
            return {
                "status": self._state["status"],
                "total": self._state["total"],
                "completed": self._state["completed"],
                "expired_count": self._state["expired_count"],
                "exp7_count": self._state["exp7_count"],
                "exp30_count": self._state["exp30_count"],
                "exp60_count": self._state["exp60_count"],
                "safe_count": self._state["safe_count"],
                "unknown_count": self._state["unknown_count"],
                "results": items,
            }


expiry_check_supervisor = ExpiryCheckSupervisor()
