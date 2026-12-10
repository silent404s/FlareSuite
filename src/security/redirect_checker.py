"""Standalone High-Performance Bulk & Single Redirect Checker Engine.
Traces HTTP/HTTPS status codes, multiple redirect chains, loops, and terminal destination URLs
with millisecond-level precision without requiring any Cloudflare credentials.
"""

import time
import queue
import threading
from typing import List, Dict, Any, Optional, Tuple
from urllib.parse import urljoin, urlparse, quote
import httpx
import csv
import io
import socket
import urllib.request
import json
import ssl
from src.security.validation import is_safe_public_ip, is_same_site_canonical

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

# ==========================================
# ENCRYPTED DNS-OVER-HTTPS (DoH) RESOLVER (ISOLATED, VERIFIED TLS, TTL CACHE)
# ==========================================
_DOH_SSL_CTX = ssl.create_default_context()
_DOH_CACHE: Dict[str, Tuple[str, float]] = {}
_DOH_CACHE_TTL = 300.0
_DOH_CACHE_MAX = 2000
_DOH_CACHE_LOCK = threading.Lock()


def doh_lookup(hostname: str) -> Optional[str]:
    """Resolves hostname via encrypted Cloudflare / Google DoH with verified TLS & SSRF check."""
    clean_host = (hostname or "").strip().lower().split(":")[0]
    if not clean_host or any(c in clean_host for c in ("\r", "\n", " ", "/", "@")):
        return None

    now = time.time()
    with _DOH_CACHE_LOCK:
        cached = _DOH_CACHE.get(clean_host)
        if cached and (now - cached[1]) < _DOH_CACHE_TTL:
            return cached[0]

    encoded_host = quote(clean_host, safe="")
    endpoints = [
        f"https://cloudflare-dns.com/dns-query?name={encoded_host}&type=A",
        f"https://dns.google/resolve?name={encoded_host}&type=A",
    ]
    headers = {"Accept": "application/dns-json", "User-Agent": USER_AGENT}

    for ep in endpoints:
        try:
            req = urllib.request.Request(ep, headers=headers)
            with urllib.request.urlopen(req, context=_DOH_SSL_CTX, timeout=2.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                answers = data.get("Answer", [])
                ips = [
                    a.get("data")
                    for a in answers
                    if a.get("type") == 1 and a.get("data") and is_safe_public_ip(a.get("data"))
                ]
                if ips:
                    cf_ips = [ip for ip in ips if ip.startswith(("104.", "172."))]
                    chosen = cf_ips[0] if cf_ips else ips[0]
                    with _DOH_CACHE_LOCK:
                        if len(_DOH_CACHE) >= _DOH_CACHE_MAX:
                            _DOH_CACHE.clear()
                        _DOH_CACHE[clean_host] = (chosen, now)
                    return chosen
        except Exception:
            continue

    return None


def _is_safe_target_url(url: str) -> Tuple[bool, Optional[str]]:
    """Validates URL scheme and ensures destination host resolves only to public IPs (SSRF guard)."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"Skema URL '{parsed.scheme}' tidak diizinkan."
    host = (parsed.hostname or "").strip().lower()
    if not host or any(c in host for c in ("\r", "\n", " ")):
        return False, "Hostname tujuan tidak valid."
    if host in ("localhost", "localhost.localdomain"):
        return False, "Akses ke host lokal diblokir (SSRF protection)."
    try:
        # Direct IP literal check
        import ipaddress
        ipaddress.ip_address(host)
        if not is_safe_public_ip(host):
            return False, f"Alamat IP internal/privat '{host}' diblokir (SSRF protection)."
        return True, None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        unsafe_ips = [info[4][0] for info in infos if not is_safe_public_ip(info[4][0])]
        if unsafe_ips:
            # Indonesian ISP Nawala poisons AAAA records of blocked public domains to '::1' or '127.0.0.1'.
            # Cross-check with DoH: only allow if authoritative public DNS resolves to a real safe public IP.
            doh_ip = doh_lookup(host)
            if doh_ip and is_safe_public_ip(doh_ip):
                return True, None
            return False, f"Domain '{host}' mengarah ke IP privat/lokal ({unsafe_ips[0]}) yang diblokir."
    except Exception:
        # DNS resolution failure will be handled by HTTP client or DoH fallback
        pass
    return True, None


def _check_cloudflare_edge(domain: str, path: str = "/") -> Optional[Dict[str, Any]]:
    """Probes Cloudflare Edge directly with SNI, completely bypassing ISP DNS poisoning,
    Kominfo/Nawala blockpages, and local Windows DNS caching issues.
    """
    clean_domain = (domain or "").split(":")[0].strip()
    clean_path = (path or "/").strip()
    if (
        not clean_domain
        or any(c in clean_domain for c in ("\r", "\n", " ", "/"))
        or any(c in clean_path for c in ("\r", "\n"))
    ):
        return None
    if not clean_path.startswith("/"):
        clean_path = "/" + clean_path

    # Edge probe uses unverified cert only for Cloudflare Anycast IP SNI check
    edge_ctx = ssl.create_default_context()
    edge_ctx.check_hostname = False
    edge_ctx.verify_mode = ssl.CERT_NONE

    edge_ips = ["104.21.31.69", "172.67.175.63", "104.21.47.130"]
    for edge_ip in edge_ips:
        try:
            with socket.create_connection((edge_ip, 443), timeout=3.0) as s:
                with edge_ctx.wrap_socket(s, server_hostname=clean_domain) as ss:
                    req = f"GET {clean_path} HTTP/1.1\r\nHost: {clean_domain}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n"
                    ss.sendall(req.encode("ascii", errors="ignore"))
                    raw = ss.recv(4096).decode("latin1", errors="ignore")
            lines = raw.split("\r\n")
            if not lines:
                continue
            status_parts = lines[0].split()
            if len(status_parts) > 1 and status_parts[1].isdigit():
                code = int(status_parts[1])
                loc_lines = [l.split(": ", 1)[1] for l in lines if l.lower().startswith("location: ")]
                if code in (301, 302, 303, 307, 308) and loc_lines:
                    return {"status": code, "location": loc_lines[0].strip()}
        except Exception:
            continue
    return None


def _http_get_with_doh_fallback(client: httpx.Client, target_url: str, headers: Dict[str, str]) -> httpx.Response:
    """Performs HTTP GET without following redirects. If standard connection fails
    (e.g. ISP/Nawala DNS poisoning -> WinError 10061) or hits a Nawala blockpage,
    falls back cleanly to isolated DoH-resolved public IP with SNI/Host header.
    """
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").strip().lower()
    proto = parsed.scheme or "https"
    path_q = parsed.path or "/"
    if parsed.query:
        path_q += "?" + parsed.query

    last_exc: Optional[Exception] = None
    first_resp: Optional[httpx.Response] = None

    # If local ISP DNS is poisoned to a private/loopback IP (e.g. Nawala AAAA -> ::1),
    # skip local socket completely and connect directly to the verified public DoH IP.
    local_dns_poisoned = False
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if any(not is_safe_public_ip(info[4][0]) for info in infos):
            local_dns_poisoned = True
    except Exception:
        pass

    if not local_dns_poisoned:
        try:
            resp = client.get(target_url, follow_redirects=False)
            first_resp = resp
            # Detect Indonesian ISP / Nawala fake 200, redirect blockpage, or 403/451/503 ISP block server
            loc_lower = (resp.headers.get("location") or "").lower()
            if any(kw in loc_lower for kw in ("internetpositif", "trustpositif", "uzone.id", "blokir.telkom", "mercusuar", "lamanlabuh", "nawala")):
                raise ConnectionError("ISP Nawala redirect detected")
            if resp.status_code == 200:
                snippet = (resp.text[:2048] or "").lower()
                if any(kw in snippet for kw in ("internet-positif", "trustpositif", "uzone.id", "blokir.telkom", "mercusuar", "lamanlabuh", "internet sehat")):
                    raise ConnectionError("ISP Nawala blockpage detected")
            if resp.status_code in (403, 451, 502, 503):
                # ISP DNS poisoning (e.g. Nawala block IP returning 503/403) — verify against DoH IP
                raise ConnectionError(f"Potential ISP block HTTP {resp.status_code}")
            return resp
        except Exception as exc:
            last_exc = exc

    # Isolated DoH direct-IP fallback (SSRF-safe: doh_lookup only returns safe public IPs)
    doh_ip = doh_lookup(host)
    if doh_ip and is_safe_public_ip(doh_ip):
        port_part = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
        ip_url = f"{proto}://{doh_ip}{port_part}{path_q}"
        req_headers = dict(headers)
        req_headers["Host"] = host
        ext = {"sni_hostname": host} if proto == "https" else {}
        try:
            return client.get(ip_url, headers=req_headers, extensions=ext, follow_redirects=False)
        except Exception:
            if first_resp is not None:
                return first_resp
            raise

    if first_resp is not None:
        return first_resp
    if last_exc is not None:
        raise last_exc
    raise ConnectionError(f"Gagal menghubungi {target_url}")


def _trace_single_url(clean_input: str, url: str, max_hops: int = 10, timeout: float = 6.0) -> Dict[str, Any]:
    """Inspects redirect behavior for a specific URL."""
    hops_data: List[Dict[str, Any]] = []
    visited = set()
    curr_url = url
    start_total = time.time()
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9,id;q=0.8",
    }

    initial_status: Optional[int] = None
    final_status: int = 0
    final_url: str = curr_url
    error_msg: Optional[str] = None
    redirect_type = "no_redirect"

    try:
        with httpx.Client(verify=False, timeout=timeout, headers=headers) as client:
            for hop_num in range(1, max_hops + 1):
                safe_ok, safe_err = _is_safe_target_url(curr_url)
                if not safe_ok:
                    redirect_type = "error"
                    error_msg = safe_err
                    if initial_status is None:
                        initial_status = 0
                    final_status = 0
                    break
                if curr_url in visited:
                    redirect_type = "loop"
                    error_msg = f"Rantai redirect berputar (Loop terdeteksi pada {curr_url})"
                    break
                visited.add(curr_url)

                t0 = time.time()
                try:
                    resp = _http_get_with_doh_fallback(client, curr_url, headers)
                    elapsed_ms = int((time.time() - t0) * 1000)
                except Exception as exc:
                    error_msg = str(exc)
                    if initial_status is None:
                        initial_status = 0
                    final_status = 0
                    if not hops_data:
                        redirect_type = "error"
                    break

                status = resp.status_code
                if initial_status is None:
                    initial_status = status

                final_status = status
                final_url = curr_url

                if status in (301, 302, 303, 307, 308) and "location" in resp.headers:
                    raw_loc = resp.headers["location"]
                    next_url = urljoin(curr_url, raw_loc)
                    hops_data.append({
                        "hop": hop_num,
                        "status": status,
                        "from": curr_url,
                        "to": next_url,
                        "ms": elapsed_ms,
                    })
                    curr_url = next_url
                    final_url = next_url
                else:
                    break

    except Exception as exc:
        error_msg = str(exc)
        if initial_status is None:
            initial_status = 0
        final_status = 0
        if not hops_data:
            redirect_type = "error"

    # Filter external redirect hops vs internal self-canonical hops (apex <-> www, http <-> https)
    for h in hops_data:
        h["is_canonical"] = is_same_site_canonical(h.get("from", ""), h.get("to", ""))
    external_hops = [h for h in hops_data if not h.get("is_canonical")]
    hops_count = len(external_hops)
    has_redirect = hops_count > 0

    # If no redirect was observed (e.g. 403, 404, or Kominfo fake 200 blockpage) or network error,
    # probe Cloudflare Edge directly to verify if Cloudflare holds an active 301/302 Single Redirect rule.
    if not has_redirect or (initial_status and initial_status >= 400):
        parsed = urlparse(url)
        domain_host = parsed.hostname or clean_input.split("/")[0].strip()
        path = parsed.path or "/"
        edge_check = _check_cloudflare_edge(domain_host, path=path)
        if edge_check:
            loc = edge_check["location"]
            # Verify if edge rule is pointing to external site or merely own www
            if not is_same_site_canonical(url, loc):
                edge_st = edge_check["status"]
                hops_data = [{
                    "hop": 1,
                    "status": edge_st,
                    "from": url,
                    "to": loc,
                    "ms": int((time.time() - start_total) * 1000),
                    "is_canonical": False,
                }]
                initial_status = edge_st
                final_status = 200
                final_url = loc
                has_redirect = True
                hops_count = 1
                error_msg = None
                redirect_type = "direct"

                # Check final destination URL status code
                try:
                    with httpx.Client(verify=False, timeout=3.5, headers=headers) as dest_client:
                        dest_resp = _http_get_with_doh_fallback(dest_client, loc, headers)
                        final_status = dest_resp.status_code
                except Exception:
                    pass

    if redirect_type != "loop":
        if hops_count == 1:
            redirect_type = "direct"
        elif hops_count > 1:
            redirect_type = "multiple"
        elif not error_msg:
            redirect_type = "no_redirect"
            # If all hops were self-canonical (apex to www), treat initial_status as 200 OK landing
            if initial_status in (301, 302, 303, 307, 308) and len(hops_data) > 0:
                initial_status = final_status or 200
        else:
            redirect_type = "error"

    total_ms = int((time.time() - start_total) * 1000)

    return {
        "input": clean_input,
        "initial_url": url,
        "initial_status": initial_status or 0,
        "final_status": final_status,
        "final_url": final_url,
        "has_redirect": has_redirect,
        "is_multiple": hops_count > 1,
        "hops": hops_count,
        "redirect_type": redirect_type,
        "chain": hops_data,
        "total_time_ms": total_ms,
        "error": error_msg,
    }


def trace_redirect(raw_input: str, max_hops: int = 10, timeout: float = 6.0) -> Dict[str, Any]:
    """Inspects redirect behavior for a single URL or domain name.
    Follows every HTTP hop up to max_hops, detects loops, and records status codes and latency.
    If no protocol is given, tries HTTPS first (standard for modern Cloudflare setups),
    and falls back to HTTP if HTTPS yields an error or no redirect.
    """
    clean_input = (raw_input or "").strip()
    if not clean_input:
        return {
            "input": "",
            "initial_url": "",
            "initial_status": 0,
            "final_status": 0,
            "final_url": "",
            "has_redirect": False,
            "is_multiple": False,
            "hops": 0,
            "redirect_type": "error",
            "chain": [],
            "total_time_ms": 0,
            "error": "URL atau nama domain kosong",
        }

    has_scheme = clean_input.startswith(("http://", "https://"))
    if has_scheme:
        schemes = [clean_input]
    else:
        # Prioritize HTTPS (standard online tools behavior), then fallback to HTTP
        schemes = ["https://" + clean_input, "http://" + clean_input]

    last_res = None
    for target_url in schemes:
        res = _trace_single_url(clean_input, target_url, max_hops=max_hops, timeout=timeout)
        # If it has a redirect or succeeded with 200, use this result
        if res.get("has_redirect") or res.get("initial_status") in (301, 302, 307, 308, 200):
            return res
        last_res = res

    return last_res or res


class BulkRedirectCheckerSupervisor:
    """Manages multithreaded bulk redirect check jobs with progress streaming."""

    def __init__(self):
        self.lock = threading.Lock()
        self.is_running = False
        self.stop_requested = False
        self.task_id = ""
        self.supervisor_thread = None
        self.results: List[Dict[str, Any]] = []
        self.stats = {
            "total": 0,
            "checked": 0,
            "direct": 0,
            "multiple": 0,
            "no_redirect": 0,
            "error": 0,
        }

    def start(self, items: List[str], num_threads: int = 10, timeout: float = 6.0) -> Dict[str, Any]:
        with self.lock:
            if self.is_running:
                if self.supervisor_thread and not self.supervisor_thread.is_alive():
                    self.is_running = False
                else:
                    return {"success": False, "error": "Tugas pengecekan redirect sedang berjalan. Klik tombol 'Batalkan' atau 'Reset' jika ingin menghentikan."}

            cleaned = []
            for itm in items:
                c = itm.strip()
                if c and c not in [x["input"] for x in cleaned]:
                    cleaned.append({
                        "id": len(cleaned) + 1,
                        "input": c,
                        "initial_status": "-",
                        "final_status": "-",
                        "final_url": "-",
                        "hops": 0,
                        "redirect_type": "waiting",
                        "chain": [],
                        "time_ms": 0,
                        "error": None,
                    })

            if not cleaned:
                return {"success": False, "error": "Daftar URL atau domain kosong."}

            import uuid
            self.task_id = str(uuid.uuid4())
            self.results = cleaned
            self.stats = {
                "total": len(cleaned),
                "checked": 0,
                "direct": 0,
                "multiple": 0,
                "no_redirect": 0,
                "error": 0,
            }
            self.is_running = True
            self.stop_requested = False

        t = threading.Thread(
            target=self._run_supervisor,
            args=(cleaned, num_threads, timeout),
            daemon=True,
        )
        self.supervisor_thread = t
        t.start()

        return {"success": True, "task_id": self.task_id, "total": len(cleaned)}

    def stop(self) -> None:
        with self.lock:
            self.stop_requested = True

    def reset(self) -> Dict[str, Any]:
        with self.lock:
            self.stop_requested = True
            self.is_running = False
            self.results = []
            self.stats = {
                "total": 0,
                "checked": 0,
                "direct": 0,
                "multiple": 0,
                "no_redirect": 0,
                "error": 0,
            }
        return {"success": True, "reset": True}

    def get_status(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "task_id": self.task_id,
                "is_running": self.is_running,
                "stats": dict(self.stats),
                "results": list(self.results),
            }

    def export_csv(self) -> str:
        with self.lock:
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow([
                "No",
                "Input URL/Domain",
                "Initial Status",
                "Final Status",
                "Final Destination URL",
                "Total Hops",
                "Redirect Type",
                "Latency (ms)",
                "Redirect Chain",
                "Error Details",
            ])
            def _csv_safe(val: Any) -> str:
                s = "" if val is None else str(val)
                if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
                    return "'" + s
                return s

            for r in self.results:
                chain_str = " -> ".join([f"{h['status']} ({h['to']})" for h in r.get("chain", [])])
                writer.writerow([
                    r.get("id"),
                    _csv_safe(r.get("input")),
                    r.get("initial_status"),
                    r.get("final_status"),
                    _csv_safe(r.get("final_url")),
                    r.get("hops"),
                    _csv_safe(r.get("redirect_type")),
                    r.get("time_ms"),
                    _csv_safe(chain_str),
                    _csv_safe(r.get("error") or ""),
                ])
            return output.getvalue()

    def _run_supervisor(self, items: List[Dict[str, Any]], num_threads: int, timeout: float) -> None:
        try:
            work_queue: queue.Queue = queue.Queue()
            for idx, itm in enumerate(items):
                work_queue.put((idx, itm["input"]))

            actual_threads = max(1, min(num_threads, len(items), 20))
            threads = []

            for _ in range(actual_threads):
                t = threading.Thread(
                    target=self._worker_loop,
                    args=(work_queue, timeout),
                    daemon=True,
                )
                threads.append(t)
                t.start()

            for t in threads:
                t.join()
        finally:
            with self.lock:
                self.is_running = False

    def _worker_loop(self, work_queue: queue.Queue, timeout: float) -> None:
        while not work_queue.empty() and not self.stop_requested:
            try:
                idx, raw_input = work_queue.get_nowait()
            except queue.Empty:
                break

            res = trace_redirect(raw_input, max_hops=10, timeout=timeout)

            with self.lock:
                self.results[idx]["initial_status"] = res["initial_status"]
                self.results[idx]["final_status"] = res["final_status"]
                self.results[idx]["final_url"] = res["final_url"]
                self.results[idx]["hops"] = res["hops"]
                self.results[idx]["redirect_type"] = res["redirect_type"]
                self.results[idx]["chain"] = res["chain"]
                self.results[idx]["time_ms"] = res["total_time_ms"]
                self.results[idx]["error"] = res["error"]

                self.stats["checked"] += 1
                rtype = res["redirect_type"]
                if rtype == "direct":
                    self.stats["direct"] += 1
                elif rtype == "multiple":
                    self.stats["multiple"] += 1
                elif rtype == "no_redirect":
                    self.stats["no_redirect"] += 1
                else:
                    self.stats["error"] += 1

            work_queue.task_done()


# Global singleton supervisor for the redirect checker
bulk_redirect_checker = BulkRedirectCheckerSupervisor()
