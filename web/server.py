"""FlareSuite Unified Local Web Server.
Bridges Browser UI with FlareRedirect, FlarePilot, and IndexRadar engines.
High-performance, multithreaded, zero-external-server local HTTP daemon.
"""

import os
import sys
import copy
import json
import time
import uuid
import logging
import posixpath
import socket
import subprocess
import threading

logger = logging.getLogger("flaresuite")
MAX_BULK_ITEMS = 1000
_MULTI_PART_TLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "co.id", "or.id", "ac.id", "web.id",
    "my.id", "biz.id", "sch.id", "com.au", "net.au", "com.br", "com.sg",
    "com.my", "co.jp", "co.nz", "co.in", "com.tr", "com.mx",
})


def _extract_root_for_zone(host: str) -> str:
    """Extracts the registrable root domain from a hostname for Cloudflare zone matching."""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
from pathlib import Path
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote
from concurrent.futures import ThreadPoolExecutor, as_completed
import webbrowser
from typing import Dict, Any, List, Optional

# Ensure project root is in sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src import config_manager
from src.security.session import active_session
from src.security.validation import (
    check_live_redirect,
    validate_destination_url,
    normalize_hostname,
    clean_domain_input,
)
from src.cloudflare.zones import (
    fetch_all_zones,
    _fetch_zones_for_single_account,
    find_zone_across_accounts,
    get_zone_attr,
    add_zone,
    ZoneItem,
)
from src.cloudflare.redirects import (
    create_redirect_rule,
    get_zone_redirect_ruleset,
    delete_matching_redirects_for_domain,
    delete_redirect_rule,
    ForeignRuleConflictError,
)
from src.cloudflare.dns import (
    point_domain_ip,
    get_dns_records,
    upsert_dns_record,
)
from src.cloudflare.settings import (
    set_ssl_mode,
    set_always_use_https,
)
from src.cloudflare.validator import test_custom_token
from src.indexradar.captcha_service import get_2captcha_balance, check_2captcha_key
from src.indexradar.checker_engine import index_radar_supervisor, clean_domain
from src.security.redirect_checker import trace_redirect, bulk_redirect_checker
from src.portfolio import db as portfolio_db
from src.portfolio.sync_service import sync_service
from src.portfolio.excel_importer import import_excel_or_csv_file
from src.portfolio.expiry_checker import expiry_check_supervisor
from src.abuse import abuse_radar_supervisor, BROWSER_REPORT_LINKS

# Background tasks registry
TASKS: Dict[str, Dict[str, Any]] = {}
TASKS_LOCK = threading.Lock()
MAX_TASKS_CAPACITY = 16


def register_background_task(task_id: str, task_dict: Dict[str, Any]) -> None:
    with TASKS_LOCK:
        completed = [k for k, v in TASKS.items() if v.get("status") in ("completed", "error", "cancelled")]
        while len(TASKS) >= MAX_TASKS_CAPACITY and completed:
            TASKS.pop(completed.pop(0), None)
        TASKS[task_id] = task_dict


def init_session_from_config():
    """Initializes in-memory session from config.json profiles."""
    cfg = config_manager.load_config()
    profiles = cfg.get("api_profiles", {})
    curr = cfg.get("current_profile", "")

    active_session.clear_all()
    for name, p_data in profiles.items():
        auth_method = p_data.get("auth_method", "token")
        token = p_data.get("api_token", "")
        global_key = p_data.get("global_api_key", "")
        email = p_data.get("email", "")

        active_session.add_account(
            account_id=name,
            label=name,
            token=token if auth_method == "token" else "",
            auth_method=auth_method,
            global_api_key=global_key if auth_method == "key" else "",
            email=email if auth_method == "key" else "",
        )

    if curr and active_session.get_account(curr):
        active_session.set_active_account(curr)
    elif active_session.get_all_accounts():
        active_session.set_active_account(active_session.get_all_accounts()[0].account_id)


def _execute_single_redirect_item(
    item: Dict[str, Any],
    preserve_path: bool,
    cached_zones: list,
    foreign_rule_policy: str = "skip",
) -> Dict[str, Any]:
    zid = item.get("zone_id")
    source = (item.get("source") or "").strip()
    dest = (item.get("target") or "").strip()
    acc_id = item.get("account_id")

    if (not zid or not acc_id) and source:
        found_acc, _, found_z, _ = find_zone_across_accounts(source, cached_zones=cached_zones)
        if found_z:
            zid = zid or get_zone_attr(found_z, "id")
            acc_id = acc_id or found_acc

    if acc_id and not active_session.get_account(acc_id) and zid:
        acc_id = active_session.find_account_id_for_zone(zid) or acc_id

    norm_source = normalize_hostname(source) if source else ""
    matching_zone = next((z for z in cached_zones if get_zone_attr(z, "id") == zid), None)
    zone_name = (get_zone_attr(matching_zone, "name") if matching_zone else "").lower()
    is_subdomain = bool(zone_name and norm_source and norm_source != zone_name and norm_source != f"www.{zone_name}")
    coverage = "apex" if is_subdomain else "all"

    norm_dest, _ = validate_destination_url(dest, source_host=source)
    create_redirect_rule(
        zone_id=zid,
        source_hostname=source,
        destination_url=norm_dest,
        coverage=coverage,
        status_code=301,
        preserve_path=preserve_path,
        account_id=acc_id,
        clean_conflicts=True,
        description="FlareSuite",
        foreign_rule_policy=foreign_rule_policy,
    )
    return {
        "zone_id": zid,
        "source": source,
        "target": norm_dest,
        "is_subdomain": is_subdomain,
        "zone_name": zone_name,
    }


def _persist_bulk_redirect_cache(applied_items: list) -> None:
    if not applied_items:
        return
    cache = config_manager.load_cached_domains()
    zones = cache.get("zones", [])
    targets = cache.get("targets", {})
    checks_update = {}

    for entry in applied_items:
        zid = entry.get("zone_id")
        s = entry.get("source")
        norm_target = entry.get("target")
        is_sub = entry.get("is_subdomain", False)
        z_name = entry.get("zone_name", "")

        if zid and norm_target and not is_sub:
            targets[zid] = norm_target

        if s and norm_target:
            checks_update[s.lower()] = {
                "domain": s,
                "target_url": norm_target,
                "status_code": 301,
                "hops": 1,
                "has_redirect": True,
                "is_multiple": False,
                "chain": [norm_target],
                "bypassed_nawala": False,
            }
            if z_name and z_name.lower() != s.lower():
                checks_update[z_name.lower()] = {
                    "domain": z_name,
                    "target_url": norm_target,
                    "status_code": 301,
                    "hops": 1,
                    "has_redirect": True,
                    "is_multiple": False,
                    "chain": [norm_target],
                    "bypassed_nawala": False,
                }

    config_manager.save_cached_domains(zones, targets=targets, redirect_checks=checks_update)


MAX_JSON_BODY_BYTES = 15 * 1024 * 1024  # 15 MB max request body
ALLOWED_STATIC_EXTS = {".html", ".css", ".js", ".ico", ".png", ".svg"}


def _safe_int(val: Any, default: int, min_val: Optional[int] = None, max_val: Optional[int] = None) -> int:
    try:
        num = int(val)
    except (TypeError, ValueError):
        return default
    if min_val is not None:
        num = max(min_val, num)
    if max_val is not None:
        num = min(max_val, num)
    return num


def _csv_safe(val: Any) -> str:
    """Neutralizes CSV formula injection (=, +, -, @, tab, CR) for safe spreadsheet export."""
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _fmt_date_ddmmyyyy(val: Any) -> str:
    """Formats ISO YYYY-MM-DD (or datetime) string into dd/mm/yyyy for user-facing output."""
    if not val:
        return ""
    s = str(val).strip()
    if len(s) >= 10 and s[4] == "-" and s[7] == "-":
        return f"{s[8:10]}/{s[5:7]}/{s[0:4]}"
    return s


def _safe_float(val: Any, default: float, min_val: Optional[float] = None, max_val: Optional[float] = None) -> float:
    try:
        num = float(val)
    except (TypeError, ValueError):
        return default
    if min_val is not None:
        num = max(min_val, num)
    if max_val is not None:
        num = min(max_val, num)
    return num


_UPDATE_CACHE: Dict[str, Any] = {"ts": 0.0, "data": None}
_UPDATE_CACHE_LOCK = threading.Lock()


def _parse_semver(ver: str) -> tuple:
    parts = []
    for token in str(ver or "0.0.0").lstrip("vV").split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _run_git_cmd(args: List[str], timeout: int = 12) -> tuple:
    import subprocess
    repo_dir = str(Path(__file__).resolve().parent.parent)
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except Exception as exc:
        return -1, "", str(exc)


def _load_local_version_info() -> Dict[str, Any]:
    ver_path = Path(__file__).resolve().parent.parent / "version.json"
    try:
        data = json.loads(ver_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {
        "version": "2.0.0",
        "app_name": "FlareSuite",
        "repo": "silent404s/FlareSuite",
        "branch": "main",
        "changelog": [],
    }


_REMOTE_UPDATE_STATE: Dict[str, Any] = {
    "ts": 0.0,
    "checking": False,
    "remote_version": "",
    "remote_sha": "",
    "remote_short_sha": "",
    "remote_commit_msg": "",
    "remote_commit_date": "",
    "remote_commit_iso": "",
    "remote_changelog": None,
    "check_error": "",
    "checked_at": "",
}


def _fetch_remote_github_status_sync(repo: str, branch: str) -> None:
    """Fetches GitHub latest commit & version.json in parallel with tight 3.5s timeout."""
    import urllib.request
    now = time.time()

    def _get_commit():
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/commits/{branch}",
            headers={"User-Agent": "FlareSuite-Updater", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))

    def _get_version():
        v_url = f"https://raw.githubusercontent.com/{repo}/{branch}/version.json?t={int(now)}"
        req_v = urllib.request.Request(v_url, headers={"User-Agent": "FlareSuite-Updater"})
        with urllib.request.urlopen(req_v, timeout=3.5) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))

    remote_sha = ""
    remote_short_sha = ""
    remote_commit_msg = ""
    remote_commit_date = ""
    remote_commit_iso = ""
    remote_version = ""
    remote_changelog = None
    check_error = ""

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_commit = pool.submit(_get_commit)
        f_ver = pool.submit(_get_version)
        try:
            cdata = f_commit.result(timeout=4.0)
            remote_sha = str(cdata.get("sha") or "")
            remote_short_sha = remote_sha[:7] if remote_sha else ""
            commit_obj = cdata.get("commit") or {}
            remote_commit_msg = str(commit_obj.get("message") or "").splitlines()[0]
            raw_dt = str((commit_obj.get("committer") or {}).get("date") or "")
            remote_commit_iso = raw_dt
            if len(raw_dt) >= 10:
                y, m, d = raw_dt[:10].split("-")
                remote_commit_date = f"{d}/{m}/{y}"
        except Exception as exc:
            check_error = f"Gagal mengecek GitHub: {exc}"
        try:
            vdata = f_ver.result(timeout=4.0)
            if isinstance(vdata, dict):
                if vdata.get("version"):
                    remote_version = str(vdata["version"])
                if isinstance(vdata.get("changelog"), list) and vdata["changelog"]:
                    remote_changelog = vdata["changelog"]
        except Exception as exc:
            logger.debug("Remote version.json fetch failed: %s", exc)

    with _UPDATE_CACHE_LOCK:
        _REMOTE_UPDATE_STATE.update({
            "ts": time.time(),
            "checking": False,
            "remote_version": remote_version,
            "remote_sha": remote_sha,
            "remote_short_sha": remote_short_sha,
            "remote_commit_msg": remote_commit_msg,
            "remote_commit_date": remote_commit_date,
            "remote_commit_iso": remote_commit_iso,
            "remote_changelog": remote_changelog,
            "check_error": check_error,
            "checked_at": time.strftime("%d/%m/%Y %H:%M:%S"),
        })


def get_system_update_status(force: bool = False) -> Dict[str, Any]:
    """Returns local version/changelog/git commits immediately; refreshes GitHub asynchronously unless force=True."""
    local_info = _load_local_version_info()
    local_version = str(local_info.get("version") or "2.1.3")
    repo = str(local_info.get("repo") or "silent404s/FlareSuite").strip()
    branch = str(local_info.get("branch") or "main").strip()
    local_changelog = local_info.get("changelog") if isinstance(local_info.get("changelog"), list) else []

    repo_root = Path(__file__).resolve().parent.parent
    is_git_repo = (repo_root / ".git").exists()
    local_sha = ""
    local_short_sha = ""
    git_commits: List[Dict[str, str]] = []

    if is_git_repo:
        rc, out, _ = _run_git_cmd(["rev-parse", "HEAD"], timeout=3)
        if rc == 0 and out:
            local_sha = out
            local_short_sha = out[:7]
        rc_log, log_out, _ = _run_git_cmd(
            ["log", "-n", "15", "--pretty=format:%h|%ad|%s", "--date=format:%d/%m/%Y"],
            timeout=3,
        )
        if rc_log == 0 and log_out:
            for line in log_out.splitlines():
                parts = line.split("|", 2)
                if len(parts) == 3:
                    git_commits.append({"hash": parts[0], "date": parts[1], "message": parts[2]})

    now = time.time()
    if force:
        _fetch_remote_github_status_sync(repo, branch)
    else:
        should_bg = False
        with _UPDATE_CACHE_LOCK:
            if (now - _REMOTE_UPDATE_STATE["ts"]) > 180 and not _REMOTE_UPDATE_STATE["checking"]:
                _REMOTE_UPDATE_STATE["checking"] = True
                should_bg = True
        if should_bg:
            threading.Thread(
                target=_fetch_remote_github_status_sync, args=(repo, branch), daemon=True
            ).start()

    with _UPDATE_CACHE_LOCK:
        rem = dict(_REMOTE_UPDATE_STATE)

    remote_version = rem["remote_version"] or local_version
    remote_sha = rem["remote_sha"]
    remote_short_sha = rem["remote_short_sha"]
    remote_commit_msg = rem["remote_commit_msg"]
    remote_commit_date = rem["remote_commit_date"]
    remote_commit_iso = rem["remote_commit_iso"]
    remote_changelog = rem["remote_changelog"] or local_changelog
    check_error = rem["check_error"]
    checking_remote = bool(rem["checking"] and rem["ts"] == 0.0)

    update_available = False
    if remote_sha and local_sha and remote_sha != local_sha and is_git_repo:
        rc_anc, _, _ = _run_git_cmd(["merge-base", "--is-ancestor", remote_sha, "HEAD"], timeout=3)
        if rc_anc != 0:
            update_available = True
    elif not is_git_repo and _parse_semver(remote_version) > _parse_semver(local_version):
        update_available = True

    days_since_release = 0
    if update_available and remote_commit_iso:
        try:
            from datetime import datetime as _dt, timezone as _tz
            parsed_dt = _dt.fromisoformat(remote_commit_iso.replace("Z", "+00:00"))
            delta_days = int((_dt.now(_tz.utc) - parsed_dt).total_seconds() // 86400)
            days_since_release = max(0, delta_days)
        except Exception:
            days_since_release = 0

    grace_days = 7
    grace_days_left = max(0, grace_days - days_since_release) if update_available else grace_days
    force_update = bool(update_available and days_since_release >= grace_days)

    return {
        "local_version": local_version,
        "remote_version": remote_version,
        "local_sha": local_short_sha or "-",
        "remote_sha": remote_short_sha or "-",
        "remote_commit_msg": remote_commit_msg,
        "remote_commit_date": remote_commit_date,
        "update_available": update_available,
        "force_update": force_update,
        "update_required": force_update,
        "checking_remote": checking_remote,
        "days_since_release": days_since_release,
        "grace_days_left": grace_days_left,
        "is_git_repo": is_git_repo,
        "repo": repo,
        "branch": branch,
        "changelog": local_changelog,
        "remote_changelog": remote_changelog,
        "git_commits": git_commits,
        "check_error": check_error,
        "checked_at": rem["checked_at"] or time.strftime("%d/%m/%Y %H:%M:%S"),
    }


def apply_system_git_update() -> Dict[str, Any]:
    """Pulls latest commits from GitHub origin/main safely and signals server restart."""
    local_info = _load_local_version_info()
    branch = str(local_info.get("branch") or "main").strip()
    repo_root = Path(__file__).resolve().parent.parent
    if not (repo_root / ".git").exists():
        return {
            "success": False,
            "error": "Folder instalasi ini bukan repository Git. Silakan clone ulang dari GitHub (https://github.com/silent404s/FlareSuite.git).",
        }

    rc_f, _, err_f = _run_git_cmd(["fetch", "origin", branch], timeout=25)
    if rc_f != 0:
        return {"success": False, "error": f"Gagal fetch dari GitHub: {err_f}"}

    rc_p, out_p, err_p = _run_git_cmd(["pull", "--ff-only", "origin", branch], timeout=25)
    if rc_p != 0:
        return {
            "success": False,
            "error": f"Gagal git pull otomatis ({err_p or out_p}). Pastikan tidak ada file yang bentrok atau jalankan 'git pull origin {branch}' secara manual.",
        }

    with _UPDATE_CACHE_LOCK:
        _UPDATE_CACHE["ts"] = 0.0
        _UPDATE_CACHE["data"] = None

    new_info = _load_local_version_info()
    return {
        "success": True,
        "restarting": True,
        "new_version": str(new_info.get("version") or "2.1.0"),
        "output": out_p or "Updated successfully.",
        "message": "Update berhasil ditarik dari GitHub. Server FlareSuite sedang restart otomatis...",
    }


class FlareSuiteWebHandler(SimpleHTTPRequestHandler):
    """Unified HTTP request handler for FlareSuite Web Dashboard."""

    def __init__(self, *args, **kwargs):
        web_dir = Path(__file__).resolve().parent
        super().__init__(*args, directory=str(web_dir), **kwargs)

    def _is_allowed_origin(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        try:
            parsed = urlparse(origin)
            return parsed.scheme in ("http", "https") and parsed.hostname in ("localhost", "127.0.0.1")
        except Exception:
            return False

    def _is_safe_post_request(self, path: str) -> bool:
        if not self._is_allowed_origin():
            return False
        sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch and sec_fetch not in ("same-origin", "same-site", "none"):
            return False
        # Block HTML simple-form CSRF (text/plain, application/x-www-form-urlencoded)
        ctype = (self.headers.get("Content-Type") or "").strip().lower()
        if path != "/api/portfolio/import/file":
            if ctype and not ctype.startswith("application/json"):
                return False
        return True

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'",
        )
        super().end_headers()

    def list_directory(self, path):
        self._send_error(403, "Directory listing dinonaktifkan")
        return None

    def _send_json(self, status: int, data: Any):
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        origin = (self.headers.get("Origin") or "").strip()
        if origin and self._is_allowed_origin():
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(payload)

    def _send_error(self, status: int, message: str):
        self._send_json(status, {"error": message})

    def _read_json(self) -> Dict[str, Any]:
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length <= 0 or content_length > MAX_JSON_BODY_BYTES:
                return {}
            raw = self.rfile.read(content_length).decode("utf-8")
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def do_OPTIONS(self):
        if not self._is_allowed_origin():
            self._send_error(403, "Origin tidak diizinkan")
            return
        self.send_response(200)
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Static File Serving (Path Traversal & Directory Listing Protected)
        norm_path = posixpath.normpath(unquote(path))
        if norm_path in ("/", "/index.html"):
            self.path = "/index.html"
            return super().do_GET()
        if norm_path.startswith(("/css/", "/js/")) or norm_path == "/favicon.ico":
            web_root = Path(__file__).resolve().parent
            candidate = (web_root / norm_path.lstrip("/")).resolve()
            try:
                candidate.relative_to(web_root)
                is_contained = True
            except ValueError:
                is_contained = False
            if is_contained and candidate.is_file() and candidate.suffix.lower() in ALLOWED_STATIC_EXTS:
                self.path = norm_path
                return super().do_GET()
            self._send_error(404, "File statis tidak ditemukan")
            return

        # REST API Routes
        if path == "/api/status":
            cfg = config_manager.load_config()
            cache = config_manager.load_cached_domains()
            zones = cache.get("zones", [])
            active_acc = active_session.get_active_account()
            self._send_json(200, {
                "app": "FlareSuite",
                "version": "2.0.0",
                "current_profile": active_acc.label if active_acc else "",
                "total_profiles": len(active_session.get_all_accounts()),
                "total_cached_domains": len(zones),
                "cache_updated_at": cache.get("updated_at", 0),
                "captcha_configured": bool(cfg.get("captcha_api_key")),
            })

        elif path == "/api/accounts":
            cfg = config_manager.load_config()
            profiles = cfg.get("api_profiles", {})
            curr = cfg.get("current_profile", "")
            accounts_list = []
            for name, data in profiles.items():
                accounts_list.append({
                    "id": name,
                    "label": name,
                    "auth_method": data.get("auth_method", "token"),
                    "email": data.get("email", ""),
                    "is_active": (name == curr),
                    "has_token": bool(data.get("api_token") or data.get("global_api_key")),
                })
            self._send_json(200, {
                "accounts": accounts_list,
                "current_profile": curr,
                "settings": {
                    "captcha_api_key": "",
                    "captcha_configured": bool(cfg.get("captcha_api_key")),
                    "use_captcha": cfg.get("use_captcha", True),
                    "threads": cfg.get("threads", 2),
                    "delay": cfg.get("delay", 2.0),
                    "batch_size": cfg.get("batch_size", 10),
                    "theme": cfg.get("theme", "dark"),
                }
            })

        elif path == "/api/domains":
            cache = config_manager.load_cached_domains()
            self._send_json(200, cache)

        elif path == "/api/domain/dns-info":
            zid = qs.get("zone_id", [""])[0].strip()
            dom = qs.get("domain", [""])[0].strip().lower()
            acc_id = qs.get("account_id", [""])[0].strip() or None
            if not zid and not dom:
                self._send_error(400, "Parameter zone_id atau domain wajib diisi")
                return
            try:
                cache = config_manager.load_cached_domains()
                zones_cached = cache.get("zones", [])
                matched_z = None
                for z in zones_cached:
                    if (zid and z.get("id") == zid) or (dom and (z.get("name") or "").lower() == dom):
                        matched_z = z
                        break
                if not zid and matched_z:
                    zid = matched_z.get("id", "")
                if not dom and matched_z:
                    dom = (matched_z.get("name") or "").lower()
                if not acc_id and matched_z:
                    acc_id = matched_z.get("account_id") or None
                acc_label = (matched_z.get("account_label") if matched_z else None) or acc_id or "-"

                if not zid:
                    found_acc, found_lbl, found_z, err_m = find_zone_across_accounts(dom, cached_zones=zones_cached)
                    if not found_z:
                        self._send_error(404, err_m or "Zone tidak ditemukan di Cloudflare")
                        return
                    zid = get_zone_attr(found_z, "id")
                    acc_id = acc_id or found_acc
                    acc_label = found_lbl or acc_label
                    matched_z = found_z

                all_recs = get_dns_records(zid, account_id=acc_id)
                dns_rows = []
                apex_ips = []
                apex_proxied = None
                for r in all_recs:
                    rtype = (r.get("type") or "").upper()
                    rname = (r.get("name") or "").lower()
                    rcontent = str(r.get("content") or "")
                    rprox = bool(r.get("proxied"))
                    if rtype in ("A", "AAAA", "CNAME"):
                        dns_rows.append({
                            "id": r.get("id", ""),
                            "type": rtype,
                            "name": rname,
                            "content": rcontent,
                            "proxied": rprox,
                        })
                    if rtype == "A" and rname == dom and rcontent:
                        apex_ips.append(rcontent)
                        if apex_proxied is None:
                            apex_proxied = rprox

                ipv4_str = ", ".join(apex_ips) if apex_ips else ""
                raw_ns = (
                    getattr(matched_z, "name_servers", None)
                    if hasattr(matched_z, "name_servers")
                    else (matched_z.get("name_servers") if isinstance(matched_z, dict) else None)
                )
                ns_list = [str(x) for x in raw_ns if x] if isinstance(raw_ns, (list, tuple)) else []
                if not ns_list and zid:
                    try:
                        from src.cloudflare.client import cf_client
                        zd = cf_client.request("GET", f"zones/{zid}", account_id=acc_id)
                        ns_list = zd.get("result", {}).get("name_servers", []) or []
                    except Exception:
                        pass

                # Persist apex IP to local cache for instant 0ms search
                if dom and ipv4_str:
                    try:
                        config_manager.save_cached_domains(zones_cached, ips={dom: ipv4_str})
                    except Exception:
                        pass

                self._send_json(200, {
                    "domain": dom,
                    "zone_id": zid,
                    "account_id": acc_id or "",
                    "account_label": acc_label,
                    "ipv4": ipv4_str or "-",
                    "proxied": apex_proxied,
                    "records": dns_rows,
                    "nameservers": ns_list,
                })
            except Exception as exc:
                self._send_error(500, str(exc))

        elif path == "/api/system/update-status":
            force_check = qs.get("force", ["0"])[0] in ("1", "true", "yes")
            self._send_json(200, get_system_update_status(force=force_check))

        elif path == "/api/redirect/zone-rules":
            zone_id = qs.get("zone_id", [""])[0]
            if not zone_id:
                self._send_error(400, "Parameter zone_id wajib diisi")
                return
            try:
                ruleset_id, rules = get_zone_redirect_ruleset(zone_id)
                self._send_json(200, {"ruleset_id": ruleset_id, "rules": [r.to_dict() for r in rules]})
            except Exception as e:
                self._send_error(500, str(e))

        elif path == "/api/redirect/bulk/status":
            tid = qs.get("task_id", [""])[0]
            with TASKS_LOCK:
                task = TASKS.get(tid)
                if not task and not tid:
                    for t in reversed(list(TASKS.values())):
                        if (t.get("mode") == "bulk_redirect" or t.get("type") == "bulk_redirect") and t.get("status") in ("running", "completed"):
                            task = t
                            break
                snapshot = copy.deepcopy(task) if task else None
            if not snapshot:
                self._send_error(404, "Task tidak ditemukan")
                return
            self._send_json(200, snapshot)

        elif path == "/api/redirect/check-live/status":
            tid = qs.get("task_id", [""])[0]
            with TASKS_LOCK:
                task = TASKS.get(tid)
                if not task and not tid:
                    for t in reversed(list(TASKS.values())):
                        if (t.get("mode") == "live_check" or t.get("type") == "live_check") and t.get("status") in ("running", "completed"):
                            task = t
                            break
                snapshot = copy.deepcopy(task) if task else None
            if not snapshot:
                self._send_error(404, "Task tidak ditemukan")
                return
            self._send_json(200, snapshot)

        elif path == "/api/redirect/delete-bulk/status":
            tid = qs.get("task_id", [""])[0]
            with TASKS_LOCK:
                task = TASKS.get(tid)
                if not task and not tid:
                    for t in reversed(list(TASKS.values())):
                        if (t.get("mode") == "delete_bulk" or t.get("type") == "delete_bulk") and t.get("status") in ("running", "completed"):
                            task = t
                            break
                snapshot = copy.deepcopy(task) if task else None
            if not snapshot:
                self._send_error(404, "Task tidak ditemukan")
                return
            self._send_json(200, snapshot)

        elif path == "/api/pilot/task/status":
            tid = qs.get("task_id", [""])[0]
            with TASKS_LOCK:
                task = TASKS.get(tid)
                if not task and not tid:
                    for t in reversed(list(TASKS.values())):
                        if (
                            t.get("mode") in ("add_zones", "point_ip", "set_ssl", "nameservers", "add_zone", "upsert_dns")
                        ) and t.get("status") in ("running", "completed"):
                            task = t
                            break
                snapshot = copy.deepcopy(task) if task else None
            if not snapshot:
                self._send_error(404, "Task pilot tidak ditemukan")
                return
            self._send_json(200, snapshot)

        elif path == "/api/indexradar/status":
            st = index_radar_supervisor.get_status()
            self._send_json(200, st)

        elif path == "/api/indexradar/balance":
            req_key = qs.get("key", [""])[0].strip()
            if not req_key:
                cfg = config_manager.load_config()
                req_key = cfg.get("captcha_api_key", "").strip()
            if not req_key:
                self._send_json(200, {
                    "valid": False,
                    "configured": False,
                    "balance": None,
                    "message": "API Key 2Captcha belum diisi",
                    "error": "API Key 2Captcha belum diisi"
                })
            else:
                rep = check_2captcha_key(req_key)
                self._send_json(200, {
                    "valid": rep.get("valid", False),
                    "configured": True,
                    "balance": rep.get("balance"),
                    "message": rep.get("message"),
                    "error": rep.get("error"),
                    "code": rep.get("code")
                })

        elif path == "/api/indexradar/export":
            st = index_radar_supervisor.get_status()
            res_items = st.get("results", [])
            import io, csv
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["No", "Domain", "Status", "Total Pages", "Details", "Timestamp"])
            for idx, itm in enumerate(res_items, 1):
                writer.writerow([
                    idx,
                    _csv_safe(itm.get("domain", "")),
                    _csv_safe(itm.get("status", "")),
                    _csv_safe(itm.get("pages", "")),
                    _csv_safe(itm.get("details", "")),
                    _csv_safe(itm.get("timestamp", "")),
                ])
            payload = output.getvalue().encode("utf-8-sig")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="indexradar_results.csv"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        # REDIRECT CHECKER GET ROUTES
        elif path == "/api/checker/bulk/status":
            self._send_json(200, bulk_redirect_checker.get_status())

        elif path == "/api/checker/export":
            payload = bulk_redirect_checker.export_csv().encode("utf-8-sig")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="redirect_check_results.csv"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        # ABUSE RADAR GET ROUTES
        elif path == "/api/abuse/status":
            st_data = abuse_radar_supervisor.get_status()
            st_data["browser_links"] = BROWSER_REPORT_LINKS
            self._send_json(200, st_data)

        elif path == "/api/abuse/export":
            import io, csv
            st_data = abuse_radar_supervisor.get_status()
            results = st_data.get("results", [])
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow([
                "Domain", "Tanggal Daftar", "Registrar", "IANA ID", "Email Abuse Registrar", "Form Abuse Registrar",
                "Penyedia NS", "Nameservers", "Email Abuse NS", "Form Abuse NS",
                "Hosting / Server", "IP", "Negara", "Cloudflare Proxy", "Email Abuse Hosting", "Form Abuse Hosting",
            ])
            for r in results:
                reg = r.get("registrar") or {}
                nsp = r.get("ns_provider") or {}
                hst = r.get("hosting") or {}
                writer.writerow([
                    _csv_safe(r.get("domain", "")),
                    _csv_safe(r.get("registered_at", "")),
                    _csv_safe(reg.get("name", "")),
                    _csv_safe(reg.get("iana_id", "")),
                    _csv_safe(reg.get("abuse_email", "")),
                    _csv_safe(reg.get("form_url", "")),
                    _csv_safe(nsp.get("name", "")),
                    _csv_safe("; ".join(nsp.get("nameservers") or [])),
                    _csv_safe(nsp.get("abuse_email", "")),
                    _csv_safe(nsp.get("form_url", "")),
                    _csv_safe(hst.get("provider_name", "")),
                    _csv_safe(hst.get("ip", "")),
                    _csv_safe(hst.get("country", "")),
                    "Ya" if hst.get("is_cloudflare_proxy") else "Tidak",
                    _csv_safe(hst.get("abuse_email", "")),
                    _csv_safe(hst.get("form_url", "")),
                ])
            payload = ("\ufeff" + output.getvalue()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="abuse_radar_results.csv"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        # DOMAIN PORTFOLIO GET ROUTES
        elif path == "/api/portfolio/stats":
            stats = portfolio_db.get_dashboard_stats()
            self._send_json(200, stats)

        elif path == "/api/portfolio/domains":
            f_type = qs.get("filter", ["all"])[0]
            reg = qs.get("registrar", [""])[0]
            acc_id_str = qs.get("account_id", [""])[0]
            acc_id = int(acc_id_str) if acc_id_str.isdigit() else None
            ns_fp = qs.get("ns", [""])[0]
            search = qs.get("search", [""])[0]
            limit = _safe_int(qs.get("limit", [100])[0], 100, min_val=1, max_val=1000)
            offset = _safe_int(qs.get("offset", [0])[0], 0, min_val=0)

            items, total_filtered = portfolio_db.list_domains(
                filter_type=f_type,
                search=search,
                registrar_code=reg,
                account_id=acc_id,
                ns_fingerprint=ns_fp,
                limit=limit,
                offset=offset
            )
            self._send_json(200, {"domains": items, "total_filtered": total_filtered})

        elif path == "/api/portfolio/accounts":
            accounts = portfolio_db.list_accounts_public()
            self._send_json(200, {"accounts": accounts})

        elif path == "/api/portfolio/ns-profiles":
            profiles = portfolio_db.list_ns_profiles()
            self._send_json(200, {"profiles": profiles})

        elif path == "/api/portfolio/ns-backfill/status":
            self._send_json(200, sync_service.get_ns_backfill_status())

        elif path == "/api/portfolio/sync/status":
            self._send_json(200, sync_service.get_status())

        elif path == "/api/portfolio/expiry-check/status":
            self._send_json(200, expiry_check_supervisor.get_status())

        elif path == "/api/portfolio/expiry-check/export":
            import io, csv
            st_data = expiry_check_supervisor.get_status()
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow([
                "Domain", "Registrar", "Akun", "Tanggal Expired", "Sisa Hari",
                "Tanggal Daftar", "Nameservers", "Sumber", "Keterangan",
            ])
            for r in st_data.get("results", []):
                dl = r.get("days_left")
                writer.writerow([
                    _csv_safe(r.get("domain", "")),
                    _csv_safe(r.get("registrar", "")),
                    _csv_safe(r.get("account_label", "")),
                    _csv_safe(r.get("expiry_date", "")),
                    "" if dl is None else str(dl),
                    _csv_safe(r.get("registered_date", "")),
                    _csv_safe("; ".join(r.get("nameservers") or [])),
                    _csv_safe(r.get("source", "")),
                    _csv_safe(r.get("detail", "")),
                ])
            payload = ("\ufeff" + output.getvalue()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="cek_expired_domain.csv"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        elif path == "/api/portfolio/export":
            import io, csv
            f_type = qs.get("filter", ["all"])[0]
            reg = qs.get("registrar", [""])[0]
            items, _ = portfolio_db.list_domains(filter_type=f_type, registrar_code=reg, limit=100000, offset=0)
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow([
                "Domain", "Registrar", "Label Akun", "Status", "Tanggal Daftar",
                "Tanggal Expired", "Sisa Hari", "Auto Renew", "Drop (Won't Renew)",
                "Favorit", "Nameservers", "Catatan", "Tags"
            ])
            for d in items:
                ns_str = "; ".join(d.get("nameservers") or [])
                writer.writerow([
                    _csv_safe(d.get("domain", "")),
                    _csv_safe(d.get("registrar_code", "")),
                    _csv_safe(d.get("account_label", "")),
                    _csv_safe(d.get("status", "")),
                    _csv_safe(_fmt_date_ddmmyyyy(d.get("created_date", ""))),
                    _csv_safe(_fmt_date_ddmmyyyy(d.get("expiry_date", ""))),
                    d.get("days_left", ""),
                    1 if d.get("auto_renew") else 0,
                    1 if d.get("wont_renew") else 0,
                    1 if d.get("is_favorite") else 0,
                    _csv_safe(ns_str),
                    _csv_safe(d.get("notes", "")),
                    _csv_safe(d.get("tags", "")),
                ])
            csv_payload = output.getvalue().encode("utf-8-sig")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="domain_portfolio.csv"')
            self.send_header("Content-Length", str(len(csv_payload)))
            self.end_headers()
            self.wfile.write(csv_payload)

        else:
            self._send_error(404, f"API endpoint '{path}' tidak ditemukan")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._is_safe_post_request(path):
            self._send_error(403, "Permintaan POST ditolak (Origin/Content-Type tidak diizinkan)")
            return
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length > MAX_JSON_BODY_BYTES:
                self._send_error(413, "Ukuran payload melebihi batas maksimum (15 MB).")
                return
        except (TypeError, ValueError):
            self._send_error(400, "Header Content-Length tidak valid.")
            return
        body = self._read_json()

        # ACCOUNTS & PROFILES
        if path == "/api/accounts/test-token":
            token = body.get("token", "").strip()
            if not token:
                self._send_error(400, "Token tidak boleh kosong.")
                return
            report = test_custom_token(token)
            self._send_json(200, report)

        elif path == "/api/accounts/add":
            try:
                label = (body.get("label") or "").strip()
                auth_method = body.get("auth_method", "token")
                token = (body.get("token") or "").strip()
                global_key = (body.get("global_api_key") or "").strip()
                email = (body.get("email") or "").strip()

                if not label:
                    self._send_error(400, "Nama Profil akun wajib diisi")
                    return

                # Test credentials first
                if auth_method == "token":
                    if not token:
                        self._send_error(400, "Cloudflare API Token wajib diisi")
                        return
                    t_rep = test_custom_token(token)
                    if not t_rep.get("valid"):
                        self._send_error(400, f"Token tidak valid: {t_rep.get('error')}")
                        return
                else:
                    if not global_key or not email:
                        self._send_error(400, "Email dan Global API Key wajib diisi")
                        return

                cfg = config_manager.load_config()
                if "api_profiles" not in cfg:
                    cfg["api_profiles"] = {}

                cfg["api_profiles"][label] = {
                    "auth_method": auth_method,
                    "api_token": token if auth_method == "token" else "",
                    "global_api_key": global_key if auth_method == "key" else "",
                    "email": email if auth_method == "key" else "",
                }
                if not cfg.get("current_profile"):
                    cfg["current_profile"] = label

                config_manager.save_config(cfg)
                init_session_from_config()
                self._send_json(200, {"success": True, "message": f"Profil '{label}' berhasil disimpan."})
            except Exception as e:
                self._send_error(500, f"Gagal menyimpan akun: {str(e)}")

        elif path == "/api/accounts/switch":
            profile_name = body.get("profile_name", "").strip()
            if not profile_name:
                self._send_error(400, "Nama profile kosong")
                return

            cfg = config_manager.load_config()
            if profile_name not in cfg.get("api_profiles", {}):
                self._send_error(404, f"Profil '{profile_name}' tidak ditemukan")
                return

            cfg["current_profile"] = profile_name
            config_manager.save_config(cfg)
            active_session.set_active_account(profile_name)
            self._send_json(200, {"success": True, "current_profile": profile_name})

        elif path == "/api/accounts/delete":
            profile_name = body.get("profile_name", "").strip()
            if not profile_name:
                self._send_error(400, "Nama profile kosong")
                return

            cfg = config_manager.load_config()
            profs = cfg.get("api_profiles", {})
            if profile_name in profs:
                del profs[profile_name]
                if cfg.get("current_profile") == profile_name:
                    cfg["current_profile"] = next(iter(profs.keys())) if profs else ""
                config_manager.save_config(cfg)
                init_session_from_config()

                # Auto-prune cached domains belonging to disconnected/deleted accounts
                removed_count = 0
                try:
                    cache = config_manager.load_cached_domains()
                    active_ids = {a.account_id for a in active_session.get_all_accounts()}
                    active_labels = {a.label.lower() for a in active_session.get_all_accounts()}
                    old_zones = cache.get("zones", [])
                    pruned_zones = [
                        z for z in old_zones
                        if (z.get("account_id") in active_ids) or ((z.get("account_label") or "").lower() in active_labels)
                    ]
                    removed_count = len(old_zones) - len(pruned_zones)
                    valid_zids = {z.get("id") for z in pruned_zones if z.get("id")}
                    valid_names = {z.get("name").lower() for z in pruned_zones if z.get("name")}
                    new_targets = {k: v for k, v in cache.get("targets", {}).items() if k in valid_zids or k.lower() in valid_names}
                    new_checks = {k: v for k, v in cache.get("redirect_checks", {}).items() if k.lower() in valid_names}
                    config_manager.save_cached_domains(pruned_zones, targets=new_targets, redirect_checks=new_checks, overwrite_maps=True)
                except Exception:
                    pass

                self._send_json(200, {
                    "success": True,
                    "current_profile": cfg.get("current_profile", ""),
                    "removed_domains": removed_count,
                })
            else:
                self._send_error(404, "Profil tidak ditemukan")

        elif path == "/api/settings/save":
            cfg = config_manager.load_config()
            if "captcha_api_key" in body:
                new_cap = str(body["captcha_api_key"] or "").strip()
                if new_cap:
                    cfg["captcha_api_key"] = new_cap
            if body.get("clear_captcha_key") is True:
                cfg["captcha_api_key"] = ""
            if "use_captcha" in body:
                cfg["use_captcha"] = bool(body["use_captcha"])
            if "threads" in body:
                cfg["threads"] = _safe_int(body["threads"], cfg.get("threads", 2), min_val=1, max_val=6)
            if "delay" in body:
                cfg["delay"] = _safe_float(body["delay"], cfg.get("delay", 2.0), min_val=0.5, max_val=60.0)
            if "batch_size" in body:
                cfg["batch_size"] = _safe_int(body["batch_size"], cfg.get("batch_size", 10), min_val=1, max_val=500)
            config_manager.save_config(cfg)
            safe_settings = {
                "captcha_configured": bool(cfg.get("captcha_api_key")),
                "use_captcha": cfg.get("use_captcha", True),
                "threads": cfg.get("threads", 2),
                "delay": cfg.get("delay", 2.0),
                "batch_size": cfg.get("batch_size", 10),
                "theme": cfg.get("theme", "dark"),
            }
            self._send_json(200, {"success": True, "settings": safe_settings})

        elif path == "/api/accounts/sync" or path == "/api/domains/refresh":
            try:
                accs = active_session.get_all_accounts()
                if not accs:
                    self._send_error(400, "Belum ada akun Cloudflare yang terhubung. Tambahkan akun di tab Akun & Pengaturan.")
                    return

                target_account = "all"
                if body and isinstance(body, dict):
                    target_account = body.get("account_id") or body.get("account") or "all"

                raw_zones = fetch_all_zones(status_filter=None, account_id=target_account)
                new_zones_list = [
                    z.to_dict() if hasattr(z, "to_dict") else (dict(z) if isinstance(z, dict) else {"id": getattr(z, "id", ""), "name": getattr(z, "name", "")})
                    for z in raw_zones
                ]
                existing_cache = config_manager.load_cached_domains()

                target_obj = None
                if target_account == "all":
                    final_zones = new_zones_list
                else:
                    target_obj = next((a for a in accs if a.account_id == target_account or a.label.lower() == target_account.lower()), None)
                    target_id = target_obj.account_id if target_obj else target_account
                    target_label = target_obj.label if target_obj else target_account

                    old_zones = existing_cache.get("zones", [])
                    # Keep zones of other accounts, update only the target account's zones
                    final_zones = [z for z in old_zones if z.get("account_id") != target_id and z.get("account_label") != target_label]
                    final_zones.extend(new_zones_list)

                config_manager.save_cached_domains(
                    final_zones,
                    targets=existing_cache.get("targets", {}),
                    redirect_checks=existing_cache.get("redirect_checks", {}),
                )
                self._send_json(200, {
                    "success": True,
                    "target_account": target_account,
                    "account_label": target_obj.label if (target_account != "all" and target_obj) else "Semua Akun (Global)",
                    "total_zones": len(new_zones_list),
                    "total_cached_zones": len(final_zones),
                    "failed_accounts": [],
                })
            except Exception as e:
                self._send_error(500, f"Gagal sinkronisasi zone: {str(e)}")

        elif path == "/api/domains/clean-cache":
            try:
                cache = config_manager.load_cached_domains()
                active_ids = {a.account_id for a in active_session.get_all_accounts()}
                pruned_zones = [z for z in cache.get("zones", []) if z.get("account_id") in active_ids]
                valid_zids = {z.get("id") for z in pruned_zones if z.get("id")}
                valid_names = {z.get("name").lower() for z in pruned_zones if z.get("name")}

                old_targets = cache.get("targets", {})
                new_targets = {k: v for k, v in old_targets.items() if k in valid_zids or k.lower() in valid_names}

                old_checks = cache.get("redirect_checks", {})
                new_checks = {k: v for k, v in old_checks.items() if k.lower() in valid_names}

                config_manager.save_cached_domains(pruned_zones, targets=new_targets, redirect_checks=new_checks, overwrite_maps=True)
                self._send_json(200, {
                    "success": True,
                    "before": len(cache.get("zones", [])),
                    "after": len(pruned_zones),
                    "removed": len(cache.get("zones", [])) - len(pruned_zones),
                })
            except Exception as e:
                self._send_error(500, str(e))

        # FLAREREDIRECT MODULE ROUTES
        elif path == "/api/redirect/single":
            zone_id = body.get("zone_id", "").strip()
            source = body.get("source", "").strip()
            target = body.get("target", "").strip()
            coverage = body.get("coverage", "all")
            effective_coverage = "apex" if coverage == "subdomain" else coverage
            preserve = False
            account_id = body.get("account_id")
            foreign_policy = (body.get("foreign_rule_policy") or "skip").strip().lower()

            if not zone_id or not source or not target:
                self._send_error(400, "Zone ID, Source, dan Target URL wajib diisi")
                return

            try:
                norm_target, _ = validate_destination_url(target, source_host=source)
                res = create_redirect_rule(
                    zone_id=zone_id,
                    source_hostname=source,
                    destination_url=norm_target,
                    coverage=effective_coverage,
                    status_code=301,
                    preserve_path=preserve,
                    account_id=account_id,
                    clean_conflicts=True,
                    description="FlareSuite",
                    foreign_rule_policy=foreign_policy,
                )
                _persist_bulk_redirect_cache([{
                    "zone_id": zone_id,
                    "source": source,
                    "target": norm_target,
                    "is_subdomain": coverage == "subdomain",
                    "zone_name": source,
                }])
                self._send_json(200, {"success": True, "target": norm_target, "result": res})
            except ForeignRuleConflictError as fce:
                self._send_json(409, {
                    "conflict": True,
                    "code": "FOREIGN_RULE_CONFLICT",
                    "error": str(fce),
                    "domain": fce.domain,
                    "zone_id": fce.zone_id,
                    "account_id": fce.account_id,
                    "target_url": fce.target_url,
                    "foreign_rules": fce.foreign_rules,
                })
            except Exception as e:
                self._send_error(500, str(e))

        elif path == "/api/redirect/bulk/start":
            items = body.get("items", [])
            preserve_path = False
            foreign_policy = (body.get("foreign_rule_policy") or "skip").strip().lower()
            if foreign_policy not in ("skip", "replace", "append"):
                foreign_policy = "skip"
            if not isinstance(items, list) or not items:
                self._send_error(400, "Daftar item redirect kosong")
                return
            if len(items) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimal {MAX_BULK_ITEMS} domain per batch.")
                return

            task_id = str(uuid.uuid4())
            register_background_task(task_id, {
                "task_id": task_id,
                "type": "bulk_redirect",
                "mode": "bulk_redirect",
                "status": "running",
                "current": 0,
                "total": len(items),
                "current_domain": items[0].get("source", ""),
                "success": 0,
                "failed": 0,
                "skipped_foreign": 0,
                "foreign_conflicts": [],
                "preserve_path": preserve_path,
                "errors": [],
                "failed_items": [],
                "applied_items": [],
                "cancelled": False,
            })

            def run_bulk(tid: str, items_list: list, preserve_p: bool, f_policy: str):
                cached_zones = config_manager.load_cached_domains().get("zones", [])
                pending_cache = []
                try:
                    for idx, item in enumerate(items_list, start=1):
                        with TASKS_LOCK:
                            if TASKS.get(tid, {}).get("cancelled"):
                                break
                            TASKS[tid]["current_domain"] = item.get("source", "")

                        try:
                            entry = _execute_single_redirect_item(
                                item, preserve_p, cached_zones, foreign_rule_policy=f_policy
                            )
                            pending_cache.append(entry)
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["success"] += 1
                                    TASKS[tid]["applied_items"].append(entry)
                        except ForeignRuleConflictError as fce:
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["skipped_foreign"] += 1
                                    TASKS[tid]["foreign_conflicts"].append({
                                        "zone_id": fce.zone_id,
                                        "account_id": fce.account_id,
                                        "source": item.get("source") or fce.domain,
                                        "target": fce.target_url,
                                        "foreign_rules": fce.foreign_rules,
                                        "message": str(fce),
                                    })
                        except Exception as exc:
                            err_str = str(exc)
                            err_low = err_str.lower()
                            cat = "not_found" if ("tidak ditemukan" in err_low or "tidak terhubung" in err_low or "belum ada akun" in err_low) else "error"
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["failed"] += 1
                                    TASKS[tid]["errors"].append(f"{item.get('source', '')}: {err_str}")
                                    TASKS[tid]["failed_items"].append({
                                        "source": item.get("source", ""),
                                        "target": item.get("target", ""),
                                        "category": cat,
                                        "reason": err_str,
                                    })

                        with TASKS_LOCK:
                            if tid in TASKS and not TASKS[tid].get("cancelled"):
                                TASKS[tid]["current"] = idx

                        if len(pending_cache) >= 5 or idx == len(items_list):
                            _persist_bulk_redirect_cache(pending_cache)
                            pending_cache = []

                    if pending_cache:
                        _persist_bulk_redirect_cache(pending_cache)

                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "completed"
                except Exception as exc:
                    if pending_cache:
                        _persist_bulk_redirect_cache(pending_cache)
                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "error"
                            TASKS[tid]["error"] = str(exc)

            threading.Thread(target=run_bulk, args=(task_id, items, preserve_path, foreign_policy), daemon=True).start()
            self._send_json(200, {"task_id": task_id, "total": len(items)})

        elif path == "/api/redirect/bulk/cancel":
            tid = body.get("task_id", "")
            with TASKS_LOCK:
                if tid in TASKS:
                    TASKS[tid]["cancelled"] = True
                    TASKS[tid]["status"] = "cancelled"
            self._send_json(200, {"success": True})

        elif path == "/api/redirect/delete-rule":
            zone_id = body.get("zone_id", "").strip()
            ruleset_id = body.get("ruleset_id", "").strip()
            rule_id = body.get("rule_id", "").strip()
            account_id = body.get("account_id")
            if not zone_id or not ruleset_id or not rule_id:
                self._send_error(400, "Parameter rule tidak lengkap")
                return
            try:
                delete_redirect_rule(zone_id, ruleset_id, rule_id, account_id=account_id)
                self._send_json(200, {"success": True})
            except Exception as e:
                self._send_error(500, str(e))

        elif path == "/api/redirect/delete-bulk/start" or path == "/api/redirect/delete-bulk":
            zones_to_del = body.get("zones", [])
            include_foreign = bool(body.get("include_foreign", False))
            if not isinstance(zones_to_del, list) or not zones_to_del:
                self._send_error(400, "Daftar zones kosong")
                return
            if len(zones_to_del) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimal {MAX_BULK_ITEMS} domain per batch.")
                return

            task_id = str(uuid.uuid4())
            register_background_task(task_id, {
                "task_id": task_id,
                "type": "delete_bulk",
                "mode": "delete_bulk",
                "status": "running",
                "current": 0,
                "total": len(zones_to_del),
                "current_domain": zones_to_del[0].get("domain", "") if zones_to_del else "",
                "deleted_rules_count": 0,
                "processed_domains": 0,
                "skipped_foreign": 0,
                "foreign_conflicts": [],
                "include_foreign": include_foreign,
                "errors": [],
                "processed_domain_names": [item.get("domain") for item in zones_to_del if item.get("domain")],
                "cancelled": False,
            })

            def run_delete_bulk(tid: str, zones_list: list, allow_foreign: bool):
                cached = config_manager.load_cached_domains().get("zones", [])
                deleted_rules = 0
                processed = 0
                skipped_foreign = 0
                foreign_conflicts = []
                cleared_items = []
                errors = []
                try:
                    for idx, item in enumerate(zones_list, start=1):
                        with TASKS_LOCK:
                            if TASKS.get(tid, {}).get("cancelled"):
                                break
                            dom = item.get("domain", "")
                            TASKS[tid]["current_domain"] = dom

                        zid = item.get("zone_id")
                        acc = item.get("account_id")

                        if not zid and dom:
                            found_acc, _, found_z, _ = find_zone_across_accounts(dom, cached_zones=cached)
                            if found_z:
                                zid = get_zone_attr(found_z, "id")
                                acc = acc or found_acc

                        if zid:
                            try:
                                del_res = delete_matching_redirects_for_domain(
                                    zone_id=zid,
                                    source_domain=dom,
                                    account_id=acc,
                                    allow_non_flaresuite=allow_foreign,
                                    return_details=True,
                                )
                                num_del = del_res.get("deleted", 0)
                                f_rules = del_res.get("foreign_rules", [])
                                deleted_rules += num_del
                                processed += 1
                                if f_rules:
                                    skipped_foreign += 1
                                    foreign_conflicts.append({
                                        "zone_id": zid,
                                        "account_id": acc or "",
                                        "domain": dom,
                                        "foreign_rules": f_rules,
                                    })
                                else:
                                    cleared_items.append({"zone_id": zid, "domain": dom})
                            except Exception as exc:
                                errors.append(f"{dom}: {str(exc)}")

                        with TASKS_LOCK:
                            if tid in TASKS and not TASKS[tid].get("cancelled"):
                                TASKS[tid]["current"] = idx
                                TASKS[tid]["deleted_rules_count"] = deleted_rules
                                TASKS[tid]["processed_domains"] = processed
                                TASKS[tid]["skipped_foreign"] = skipped_foreign
                                TASKS[tid]["foreign_conflicts"] = foreign_conflicts
                                TASKS[tid]["errors"] = errors

                    # Update local cache ONLY for domains without remaining foreign rules
                    if cleared_items:
                        cache = config_manager.load_cached_domains()
                        t = cache.get("targets", {})
                        rc = cache.get("redirect_checks", {})
                        for item in cleared_items:
                            zid = item.get("zone_id")
                            dom = (item.get("domain") or "").lower()
                            if zid and zid in t:
                                del t[zid]
                            if dom and dom in t:
                                del t[dom]
                            if dom and dom in rc:
                                rc[dom]["has_redirect"] = False
                                rc[dom]["status_code"] = 200
                                rc[dom]["target_url"] = ""
                                rc[dom]["final_url"] = f"http://{dom}"
                                rc[dom]["hops"] = 0
                                rc[dom]["is_multiple"] = False
                                rc[dom]["chain"] = []
                        config_manager.save_cached_domains(cache.get("zones", []), targets=t, redirect_checks=rc, overwrite_maps=True)

                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "completed"
                            TASKS[tid]["deleted_rules_count"] = deleted_rules
                            TASKS[tid]["processed_domains"] = processed
                            TASKS[tid]["skipped_foreign"] = skipped_foreign
                            TASKS[tid]["foreign_conflicts"] = foreign_conflicts
                except Exception as exc:
                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "error"
                            TASKS[tid]["error"] = str(exc)

            threading.Thread(target=run_delete_bulk, args=(task_id, zones_to_del, include_foreign), daemon=True).start()
            self._send_json(200, {
                "success": True,
                "task_id": task_id,
                "total": len(zones_to_del),
            })

        elif path == "/api/redirect/delete-bulk/cancel":
            tid = body.get("task_id", "")
            with TASKS_LOCK:
                if tid in TASKS:
                    TASKS[tid]["cancelled"] = True
                    TASKS[tid]["status"] = "cancelled"
            self._send_json(200, {"success": True})

        elif path == "/api/redirect/trace-single":
            domain = body.get("domain", "").strip()
            if not domain:
                self._send_error(400, "Domain kosong")
                return
            res = check_live_redirect(domain)
            if not res.get("error"):
                try:
                    dom_key = domain.lower()
                    cache = config_manager.load_cached_domains()
                    zones_cached = cache.get("zones", [])
                    t = cache.get("targets", {})
                    rc = cache.get("redirect_checks", {})
                    rc[dom_key] = res
                    matched_zid = next(
                        (z.get("id") for z in zones_cached if (z.get("name") or "").lower() == dom_key),
                        None,
                    )
                    if res.get("has_redirect") and res.get("target_url"):
                        t[dom_key] = res["target_url"]
                        if matched_zid:
                            t[matched_zid] = res["target_url"]
                    else:
                        t.pop(dom_key, None)
                        if matched_zid:
                            t.pop(matched_zid, None)
                    config_manager.save_cached_domains(zones_cached, targets=t, redirect_checks=rc, overwrite_maps=True)
                except Exception as exc:
                    logger.debug("Failed persisting trace-single cache for %s: %s", domain, exc)
            self._send_json(200, res)

        elif path == "/api/redirect/check-live":
            domains_to_check = body.get("domains", [])
            if not isinstance(domains_to_check, list) or not domains_to_check:
                self._send_error(400, "Daftar domain kosong")
                return
            if len(domains_to_check) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimal {MAX_BULK_ITEMS} domain per batch.")
                return

            task_id = str(uuid.uuid4())
            register_background_task(task_id, {
                "task_id": task_id,
                "type": "live_check",
                "mode": "live_check",
                "status": "running",
                "current": 0,
                "total": len(domains_to_check),
                "results": {},
                "cancelled": False,
            })

            def run_live_check(tid: str, doms: list):
                results_map = {}
                try:
                    with ThreadPoolExecutor(max_workers=10) as executor:
                        future_to_dom = {executor.submit(check_live_redirect, d): d for d in doms}
                        count = 0
                        for future in as_completed(future_to_dom):
                            with TASKS_LOCK:
                                if TASKS.get(tid, {}).get("cancelled"):
                                    break
                            d = future_to_dom[future]
                            try:
                                r = future.result()
                                results_map[d.lower()] = r
                            except Exception:
                                results_map[d.lower()] = {
                                    "domain": d,
                                    "target_url": "",
                                    "status_code": 0,
                                    "hops": 0,
                                    "has_redirect": False,
                                    "is_multiple": False,
                                    "chain": [],
                                    "bypassed_nawala": False,
                                }
                            count += 1
                            with TASKS_LOCK:
                                if tid in TASKS and not TASKS[tid].get("cancelled"):
                                    TASKS[tid]["current"] = count
                                    TASKS[tid]["results"][d.lower()] = results_map[d.lower()]

                    # Save to persistent cache
                    cache = config_manager.load_cached_domains()
                    existing_targets = cache.get("targets", {})
                    existing_checks = cache.get("redirect_checks", {})
                    zones_cached = cache.get("zones", [])
                    for d_name, r in results_map.items():
                        existing_checks[d_name] = r
                        if r.get("has_redirect") and r.get("target_url"):
                            existing_targets[d_name] = r["target_url"]
                        elif not r.get("has_redirect"):
                            if d_name in existing_targets:
                                del existing_targets[d_name]
                            zid = next((z.get("id") for z in zones_cached if (z.get("name") or "").lower() == d_name), None)
                            if zid and zid in existing_targets:
                                del existing_targets[zid]
                    config_manager.save_cached_domains(
                        zones_cached,
                        targets=existing_targets,
                        redirect_checks=existing_checks,
                        overwrite_maps=True,
                    )
                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "completed"
                except Exception as exc:
                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "error"
                            TASKS[tid]["error"] = str(exc)

            threading.Thread(target=run_live_check, args=(task_id, domains_to_check), daemon=True).start()
            self._send_json(200, {"task_id": task_id, "total": len(domains_to_check)})

        elif path == "/api/redirect/check-live/cancel":
            tid = body.get("task_id", "")
            with TASKS_LOCK:
                if tid in TASKS:
                    TASKS[tid]["cancelled"] = True
                    TASKS[tid]["status"] = "cancelled"
            self._send_json(200, {"success": True})

        # FLAREPILOT MODULE ROUTES
        elif path == "/api/pilot/execute":
            # mode: "add_zones" | "point_ip" | "set_ssl" | "nameservers"
            mode = body.get("mode", "point_ip")
            items = body.get("items", [])  # list of {domain, ip, profile}
            global_ip = (body.get("global_ip") or "").strip()
            proxied = bool(body.get("proxied", True))
            point_www = bool(body.get("point_www", True))
            ssl_mode_choice = body.get("ssl_mode", "flexible")
            always_https = bool(body.get("always_https", True))

            if not items or not isinstance(items, list):
                self._send_error(400, "Daftar domain/item kosong")
                return
            if len(items) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimum {MAX_BULK_ITEMS} domain per eksekusi.")
                return

            task_id = str(uuid.uuid4())
            register_background_task(task_id, {
                "task_id": task_id,
                "type": f"pilot_{mode}",
                "mode": mode,
                "status": "running",
                "current": 0,
                "total": len(items),
                "success": 0,
                "failed": 0,
                "results": [],
                "errors": [],
                "processed_domain_names": [item.get("domain") for item in items if item.get("domain")],
                "cancelled": False,
            })

            def run_pilot_task(tid: str, itms: list, m: str):
                cached = config_manager.load_cached_domains().get("zones", [])
                try:
                    for idx, itm in enumerate(itms, start=1):
                        with TASKS_LOCK:
                            if TASKS.get(tid, {}).get("cancelled"):
                                break

                        raw_dom = itm.get("domain", "")
                        clean_dom = clean_domain_input(raw_dom)
                        target_ip = itm.get("ip") or global_ip
                        assigned_prof = itm.get("profile")

                        # Auto-find zone and account across accounts
                        acc_id, _, found_zone, _ = find_zone_across_accounts(clean_dom, cached_zones=cached)
                        if assigned_prof and active_session.get_account(assigned_prof):
                            acc_id = assigned_prof

                        zid = get_zone_attr(found_zone, "id") if found_zone else None
                        found_zname = (get_zone_attr(found_zone, "name") or "").lower() if found_zone else ""
                        is_sub_input = bool(found_zname and clean_dom != found_zname)
                        initial_ns = []
                        if found_zone is not None:
                            raw_ns = (
                                getattr(found_zone, "name_servers", None)
                                if hasattr(found_zone, "name_servers")
                                else (found_zone.get("name_servers") if isinstance(found_zone, dict) else None)
                            )
                            if isinstance(raw_ns, (list, tuple)):
                                initial_ns = [str(x) for x in raw_ns if x]

                        res_item = {
                            "domain": clean_dom,
                            "ip": target_ip,
                            "profile": acc_id or "Auto",
                            "status": "Failed",
                            "nameservers": initial_ns,
                            "details": "",
                        }

                        try:
                            root_for_add = found_zname or _extract_root_for_zone(clean_dom)
                            is_sub_input = clean_dom != root_for_add

                            # 1. Zone Add (if onboarding or zone missing)
                            if m == "add_zones":
                                if not zid:
                                    z_data = add_zone(root_for_add, account_id=acc_id)
                                    zid = z_data.get("zone_id")
                                    res_item["nameservers"] = z_data.get("name_servers", [])
                                if is_sub_input:
                                    if not target_ip:
                                        raise ValueError(f"'{clean_dom}' adalah subdomain dari '{root_for_add}'. Isi Target IPv4 untuk membuat A-Record subdomain.")
                                    upsert_dns_record(
                                        zone_id=zid,
                                        record_type="A",
                                        name=clean_dom,
                                        content=target_ip,
                                        proxied=proxied,
                                        ttl=1,
                                        account_id=acc_id,
                                    )
                                    res_item["status"] = "Success"
                                    res_item["details"] = f"Subdomain A-Record dibuat → {target_ip} (Zone: {root_for_add}, Proxy: {'ON' if proxied else 'OFF'})"
                                else:
                                    res_item["status"] = "Success"
                                    res_item["details"] = f"Zone siap (NS: {', '.join(res_item['nameservers'][:2])})"
                            elif not zid and m in ("point_ip", "nameservers", "set_ssl"):
                                z_data = add_zone(root_for_add, account_id=acc_id)
                                zid = z_data.get("zone_id")
                                res_item["nameservers"] = z_data.get("name_servers", [])

                            # 2. Point IP
                            if m == "point_ip":
                                if not zid:
                                    z_data = add_zone(root_for_add, account_id=acc_id)
                                    zid = z_data.get("zone_id")
                                    res_item["nameservers"] = z_data.get("name_servers", [])

                                if not target_ip:
                                    raise ValueError("Target IPv4 belum ditentukan")

                                if is_sub_input:
                                    upsert_dns_record(
                                        zone_id=zid,
                                        record_type="A",
                                        name=clean_dom,
                                        content=target_ip,
                                        proxied=proxied,
                                        ttl=1,
                                        account_id=acc_id,
                                    )
                                else:
                                    point_domain_ip(
                                        zone_id=zid,
                                        domain=clean_dom,
                                        target_ip=target_ip,
                                        proxied=proxied,
                                        point_www=point_www,
                                        account_id=acc_id,
                                    )

                                # Also apply auto SSL flexible and https if requested
                                if ssl_mode_choice:
                                    try:
                                        set_ssl_mode(zid, mode=ssl_mode_choice, account_id=acc_id)
                                    except Exception:
                                        pass
                                if always_https:
                                    try:
                                        set_always_use_https(zid, enabled=True, account_id=acc_id)
                                    except Exception:
                                        pass

                                res_item["status"] = "Success"
                                res_item["details"] = (
                                    f"Subdomain A Record dipointing ke {target_ip} (Proxy: {'ON' if proxied else 'OFF'})"
                                    if is_sub_input
                                    else f"A Record dipointing ke {target_ip} (Proxy: {'ON' if proxied else 'OFF'})"
                                )

                            # 3. SSL Only
                            elif m == "set_ssl":
                                if not zid:
                                    raise ValueError(f"Domain '{clean_dom}' belum ada di akun Cloudflare.")
                                set_ssl_mode(zid, mode=ssl_mode_choice, account_id=acc_id)
                                if always_https:
                                    set_always_use_https(zid, enabled=True, account_id=acc_id)
                                res_item["status"] = "Success"
                                res_item["details"] = f"SSL diatur ke {ssl_mode_choice.upper()} & HTTPS Aktif"

                            # 4. Nameservers
                            elif m == "nameservers":
                                if not zid:
                                    z_data = add_zone(clean_dom, account_id=acc_id)
                                    res_item["nameservers"] = z_data.get("name_servers", [])
                                else:
                                    raw_ns = (
                                        getattr(found_zone, "name_servers", None)
                                        if hasattr(found_zone, "name_servers")
                                        else (found_zone.get("name_servers") if isinstance(found_zone, dict) else None)
                                    )
                                    res_item["nameservers"] = list(raw_ns) if isinstance(raw_ns, (list, tuple)) else []
                                res_item["status"] = "Success"
                                res_item["details"] = ", ".join(res_item["nameservers"])

                            # Ensure Cloudflare assigned nameservers are always populated for display & copy
                            if zid and not res_item["nameservers"]:
                                try:
                                    from src.cloudflare.client import cf_client
                                    z_detail = cf_client.request("GET", f"zones/{zid}", account_id=acc_id)
                                    res_item["nameservers"] = z_detail.get("result", {}).get("name_servers", []) or []
                                except Exception:
                                    pass
                            if m == "nameservers" and res_item["nameservers"] and not res_item["details"]:
                                res_item["details"] = ", ".join(res_item["nameservers"])

                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["success"] += 1
                                    TASKS[tid]["results"].append(res_item)

                        except Exception as exc:
                            res_item["status"] = "Failed"
                            res_item["details"] = str(exc)
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["failed"] += 1
                                    TASKS[tid]["results"].append(res_item)
                                    TASKS[tid]["errors"].append(f"{clean_dom}: {str(exc)}")

                        with TASKS_LOCK:
                            if tid in TASKS and not TASKS[tid].get("cancelled"):
                                TASKS[tid]["current"] = idx

                        time.sleep(0.3)

                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "completed"
                except Exception as exc:
                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "error"
                            TASKS[tid]["error"] = str(exc)

            threading.Thread(target=run_pilot_task, args=(task_id, items, mode), daemon=True).start()
            self._send_json(200, {"task_id": task_id, "total": len(items)})

        elif path == "/api/pilot/subdomains":
            import ipaddress
            items = body.get("items", [])  # list of {subdomain, ip}
            default_ip = (body.get("default_ip") or "").strip()
            proxied = bool(body.get("proxied", True))

            if not items or not isinstance(items, list):
                self._send_error(400, "Daftar subdomain kosong")
                return
            if len(items) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimum {MAX_BULK_ITEMS} subdomain per eksekusi.")
                return

            task_id = str(uuid.uuid4())
            register_background_task(task_id, {
                "task_id": task_id,
                "type": "pilot_subdomains",
                "mode": "subdomains",
                "status": "running",
                "current": 0,
                "total": len(items),
                "success": 0,
                "failed": 0,
                "results": [],
                "errors": [],
                "cancelled": False,
            })

            def run_subdomains_task(tid: str, itms: list):
                cached = config_manager.load_cached_domains().get("zones", [])
                try:
                    for idx, itm in enumerate(itms, start=1):
                        with TASKS_LOCK:
                            if TASKS.get(tid, {}).get("cancelled"):
                                break

                        raw_sub = (itm.get("subdomain") or itm.get("domain") or "").strip()
                        target_ip = (itm.get("ip") or default_ip).strip()
                        res_item = {
                            "domain": raw_sub,
                            "subdomain": raw_sub,
                            "zone_name": "-",
                            "profile": "-",
                            "ip": target_ip or "-",
                            "proxied": proxied,
                            "nameservers": [],
                            "status": "Failed",
                            "details": "",
                        }
                        try:
                            clean_sub = clean_domain_input(raw_sub)
                            res_item["domain"] = clean_sub
                            res_item["subdomain"] = clean_sub
                            if not target_ip:
                                raise ValueError("Target IPv4 belum ditentukan")
                            ipaddress.IPv4Address(target_ip)

                            acc_id, acc_label, found_zone, err_msg = find_zone_across_accounts(clean_sub, cached_zones=cached)
                            if not found_zone or not acc_id:
                                raise ValueError(err_msg or f"Zone induk untuk '{clean_sub}' tidak ditemukan di profil Cloudflare manapun.")

                            zid = get_zone_attr(found_zone, "id")
                            zname = get_zone_attr(found_zone, "name") or clean_sub
                            res_item["zone_name"] = zname
                            res_item["profile"] = acc_label or acc_id
                            raw_ns = (
                                getattr(found_zone, "name_servers", None)
                                if hasattr(found_zone, "name_servers")
                                else (found_zone.get("name_servers") if isinstance(found_zone, dict) else None)
                            )
                            if isinstance(raw_ns, (list, tuple)):
                                res_item["nameservers"] = [str(x) for x in raw_ns if x]
                            if zid and not res_item["nameservers"]:
                                try:
                                    from src.cloudflare.client import cf_client
                                    zd = cf_client.request("GET", f"zones/{zid}", account_id=acc_id)
                                    res_item["nameservers"] = zd.get("result", {}).get("name_servers", []) or []
                                except Exception:
                                    pass

                            upsert_dns_record(
                                zone_id=zid,
                                record_type="A",
                                name=clean_sub,
                                content=target_ip,
                                proxied=proxied,
                                ttl=1,
                                account_id=acc_id,
                            )
                            res_item["status"] = "Success"
                            res_item["details"] = f"A Record {clean_sub} → {target_ip} (Proxy: {'ON' if proxied else 'OFF'})"
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["success"] += 1
                                    TASKS[tid]["results"].append(res_item)
                        except Exception as exc:
                            res_item["status"] = "Failed"
                            res_item["details"] = str(exc)
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["failed"] += 1
                                    TASKS[tid]["results"].append(res_item)
                                    TASKS[tid]["errors"].append(f"{res_item['subdomain']}: {exc}")

                        with TASKS_LOCK:
                            if tid in TASKS and not TASKS[tid].get("cancelled"):
                                TASKS[tid]["current"] = idx
                        time.sleep(0.15)

                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "completed"
                except Exception as exc:
                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "error"
                            TASKS[tid]["error"] = str(exc)

            threading.Thread(target=run_subdomains_task, args=(task_id, items), daemon=True).start()
            self._send_json(200, {"task_id": task_id, "total": len(items)})

        elif path == "/api/pilot/update-ip":
            import ipaddress
            items = body.get("items", [])  # list of {domain, ip}
            default_ip = (body.get("default_ip") or "").strip()
            proxied = bool(body.get("proxied", True))
            update_www = bool(body.get("update_www", True))

            if not items or not isinstance(items, list):
                self._send_error(400, "Daftar domain/subdomain kosong")
                return
            if len(items) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimum {MAX_BULK_ITEMS} domain per eksekusi.")
                return

            task_id = str(uuid.uuid4())
            register_background_task(task_id, {
                "task_id": task_id,
                "type": "pilot_update_ip",
                "mode": "update_ip",
                "status": "running",
                "current": 0,
                "total": len(items),
                "success": 0,
                "failed": 0,
                "results": [],
                "errors": [],
                "cancelled": False,
            })

            def run_update_ip_task(tid: str, itms: list):
                cached = config_manager.load_cached_domains().get("zones", [])
                try:
                    for idx, itm in enumerate(itms, start=1):
                        with TASKS_LOCK:
                            if TASKS.get(tid, {}).get("cancelled"):
                                break

                        raw_dom = (itm.get("domain") or "").strip()
                        new_ip = (itm.get("ip") or default_ip).strip()
                        res_item = {
                            "domain": raw_dom,
                            "zone_name": "-",
                            "profile": "-",
                            "old_ip": "-",
                            "new_ip": new_ip or "-",
                            "status": "Failed",
                            "details": "",
                        }
                        try:
                            clean_dom = clean_domain_input(raw_dom)
                            res_item["domain"] = clean_dom
                            if not new_ip:
                                raise ValueError("Target IPv4 baru belum ditentukan")
                            ipaddress.IPv4Address(new_ip)

                            acc_id, acc_label, found_zone, err_msg = find_zone_across_accounts(clean_dom, cached_zones=cached)
                            if not found_zone or not acc_id:
                                raise ValueError(err_msg or f"Domain '{clean_dom}' tidak ditemukan di profil Cloudflare manapun.")

                            zid = get_zone_attr(found_zone, "id")
                            zname = (get_zone_attr(found_zone, "name") or clean_dom).lower()
                            res_item["zone_name"] = zname
                            res_item["profile"] = acc_label or acc_id

                            existing_a = get_dns_records(zid, name=clean_dom, record_type="A", account_id=acc_id)
                            if existing_a:
                                res_item["old_ip"] = ", ".join([r.get("content", "") for r in existing_a if r.get("content")]) or "-"

                            upsert_dns_record(
                                zone_id=zid,
                                record_type="A",
                                name=clean_dom,
                                content=new_ip,
                                proxied=proxied,
                                ttl=1,
                                account_id=acc_id,
                            )

                            www_updated = False
                            if update_www and clean_dom == zname:
                                www_host = f"www.{zname}"
                                www_recs = get_dns_records(zid, name=www_host, record_type="A", account_id=acc_id)
                                if www_recs:
                                    upsert_dns_record(
                                        zone_id=zid,
                                        record_type="A",
                                        name=www_host,
                                        content=new_ip,
                                        proxied=proxied,
                                        ttl=1,
                                        account_id=acc_id,
                                    )
                                    www_updated = True

                            res_item["status"] = "Success"
                            extra_www = " (+ www)" if www_updated else ""
                            res_item["details"] = f"IP diperbarui {res_item['old_ip']} → {new_ip}{extra_www}"
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["success"] += 1
                                    TASKS[tid]["results"].append(res_item)
                        except Exception as exc:
                            res_item["status"] = "Failed"
                            res_item["details"] = str(exc)
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["failed"] += 1
                                    TASKS[tid]["results"].append(res_item)
                                    TASKS[tid]["errors"].append(f"{res_item['domain']}: {exc}")

                        with TASKS_LOCK:
                            if tid in TASKS and not TASKS[tid].get("cancelled"):
                                TASKS[tid]["current"] = idx
                        time.sleep(0.15)

                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "completed"
                except Exception as exc:
                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "error"
                            TASKS[tid]["error"] = str(exc)

            threading.Thread(target=run_update_ip_task, args=(task_id, items), daemon=True).start()
            self._send_json(200, {"task_id": task_id, "total": len(items)})

        elif path == "/api/pilot/check-ip":
            domains = body.get("domains", [])
            if not domains or not isinstance(domains, list):
                self._send_error(400, "Daftar domain kosong")
                return
            if len(domains) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimum {MAX_BULK_ITEMS} domain per pengecekan.")
                return

            task_id = str(uuid.uuid4())
            register_background_task(task_id, {
                "task_id": task_id,
                "type": "pilot_check_ip",
                "mode": "check_ip",
                "status": "running",
                "current": 0,
                "total": len(domains),
                "success": 0,
                "failed": 0,
                "results": [],
                "errors": [],
                "cancelled": False,
            })

            def _resolve_public_ip(host: str) -> str:
                try:
                    return socket.gethostbyname(host)
                except Exception:
                    pass
                # Fallback via Cloudflare DoH A-record query
                try:
                    import urllib.request
                    req = urllib.request.Request(
                        f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(host)}&type=A",
                        headers={"Accept": "application/dns-json"},
                    )
                    with urllib.request.urlopen(req, timeout=4) as resp:
                        data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                        for ans in data.get("Answer", []):
                            if ans.get("type") == 1 and ans.get("data"):
                                return str(ans["data"])
                except Exception:
                    pass
                return "Tidak teresolusi"

            def run_check_ip_task(tid: str, dom_list: list):
                cached = config_manager.load_cached_domains().get("zones", [])
                try:
                    def check_one(raw_dom: str) -> dict:
                        try:
                            clean_dom = clean_domain_input(raw_dom)
                        except Exception as exc:
                            return {
                                "domain": raw_dom,
                                "public_ip": "-",
                                "cf_dns_ip": "-",
                                "proxied": None,
                                "profile": "-",
                                "zone_name": "-",
                                "nameservers": [],
                                "status": "Format Error",
                                "details": str(exc),
                            }

                        pub_ip = _resolve_public_ip(clean_dom)
                        acc_id, acc_label, found_zone, err_msg = find_zone_across_accounts(clean_dom, cached_zones=cached)
                        if found_zone and acc_id:
                            zid = get_zone_attr(found_zone, "id")
                            zname = get_zone_attr(found_zone, "name") or clean_dom
                            cf_dns_ip = "-"
                            proxied_state = None
                            try:
                                recs = get_dns_records(zid, name=clean_dom, record_type="A", account_id=acc_id)
                                if not recs and zname != clean_dom:
                                    recs = get_dns_records(zid, name=zname, record_type="A", account_id=acc_id)
                                if recs:
                                    cf_dns_ip = ", ".join([r.get("content", "") for r in recs if r.get("content")]) or "-"
                                    proxied_state = bool(recs[0].get("proxied"))
                            except Exception:
                                pass

                            raw_ns = (
                                getattr(found_zone, "name_servers", None)
                                if hasattr(found_zone, "name_servers")
                                else (found_zone.get("name_servers") if isinstance(found_zone, dict) else None)
                            )
                            ns_list = [str(x) for x in raw_ns if x] if isinstance(raw_ns, (list, tuple)) else []
                            if not ns_list and zid:
                                try:
                                    from src.cloudflare.client import cf_client
                                    zd = cf_client.request("GET", f"zones/{zid}", account_id=acc_id)
                                    ns_list = zd.get("result", {}).get("name_servers", []) or []
                                except Exception:
                                    pass

                            return {
                                "domain": clean_dom,
                                "public_ip": pub_ip,
                                "cf_dns_ip": cf_dns_ip,
                                "proxied": proxied_state,
                                "profile": acc_label or acc_id,
                                "zone_name": zname,
                                "nameservers": ns_list,
                                "status": "Ditemukan",
                                "details": "",
                            }
                        return {
                            "domain": clean_dom,
                            "public_ip": pub_ip,
                            "cf_dns_ip": "-",
                            "proxied": None,
                            "profile": "Tidak Ada di Profil CF",
                            "zone_name": "-",
                            "nameservers": [],
                            "status": "Tidak Ditemukan",
                            "details": err_msg or "",
                        }

                    results_ordered = [None] * len(dom_list)
                    with ThreadPoolExecutor(max_workers=8) as pool:
                        future_map = {pool.submit(check_one, d): i for i, d in enumerate(dom_list)}
                        done_count = 0
                        for fut in as_completed(future_map):
                            with TASKS_LOCK:
                                if TASKS.get(tid, {}).get("cancelled"):
                                    break
                            idx_pos = future_map[fut]
                            res = fut.result()
                            results_ordered[idx_pos] = res
                            done_count += 1
                            with TASKS_LOCK:
                                if tid in TASKS:
                                    TASKS[tid]["current"] = done_count
                                    if res.get("status") == "Ditemukan":
                                        TASKS[tid]["success"] += 1
                                    else:
                                        TASKS[tid]["failed"] += 1
                                    TASKS[tid]["results"] = [r for r in results_ordered if r is not None]

                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "completed"
                except Exception as exc:
                    with TASKS_LOCK:
                        if tid in TASKS and not TASKS[tid].get("cancelled"):
                            TASKS[tid]["status"] = "error"
                            TASKS[tid]["error"] = str(exc)

            threading.Thread(target=run_check_ip_task, args=(task_id, domains), daemon=True).start()
            self._send_json(200, {"task_id": task_id, "total": len(domains)})

        elif path == "/api/pilot/task/cancel":
            tid = body.get("task_id", "")
            with TASKS_LOCK:
                if tid in TASKS:
                    TASKS[tid]["cancelled"] = True
                    TASKS[tid]["status"] = "cancelled"
            self._send_json(200, {"success": True})

        elif path == "/api/pilot/task/clear":
            with TASKS_LOCK:
                to_remove = [
                    k for k, v in TASKS.items()
                    if v.get("mode") in ("add_zones", "point_ip", "set_ssl", "nameservers", "add_zone", "upsert_dns")
                    and v.get("status") != "running"
                ]
                for k in to_remove:
                    TASKS.pop(k, None)
            self._send_json(200, {"success": True, "cleared": len(to_remove)})

        elif path == "/api/system/apply-update":
            res = apply_system_git_update()
            if res.get("success"):
                self._send_json(200, res)
                if res.get("restarting"):
                    httpd_ref = self.server
                    def _do_restart():
                        time.sleep(1.0)
                        try:
                            httpd_ref.shutdown()
                            httpd_ref.server_close()
                        except Exception as exc:
                            logger.debug("Graceful server close warning during restart: %s", exc)
                        subprocess.Popen([sys.executable] + sys.argv, cwd=str(ROOT_DIR))
                        os._exit(0)
                    threading.Thread(target=_do_restart, daemon=True).start()
            else:
                self._send_json(400, res)

        # INDEXRADAR MODULE ROUTES
        elif path == "/api/indexradar/test-api" or (path == "/api/indexradar/balance" and self.command == "POST"):
            req_key = (body.get("key") or body.get("captcha_api_key") or "").strip()
            if not req_key:
                cfg = config_manager.load_config()
                req_key = cfg.get("captcha_api_key", "").strip()
            if not req_key:
                self._send_error(400, "API Key 2Captcha tidak boleh kosong.")
                return
            rep = check_2captcha_key(req_key)
            self._send_json(200, {
                "success": rep.get("valid", False),
                "valid": rep.get("valid", False),
                "balance": rep.get("balance"),
                "message": rep.get("message"),
                "error": rep.get("error"),
                "code": rep.get("code")
            })

        elif path == "/api/indexradar/start":
            domains = body.get("domains", [])
            if not isinstance(domains, list) or not domains:
                self._send_error(400, "Daftar domain kosong.")
                return
            if len(domains) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimal {MAX_BULK_ITEMS} domain per batch.")
                return
            use_cap = bool(body.get("use_captcha", True))
            cap_key = (body.get("captcha_key") or "").strip()
            num_th = _safe_int(body.get("threads", 2), 2, min_val=1, max_val=6)
            delay = _safe_float(body.get("delay", 2.0), 2.0, min_val=0.5, max_val=60.0)

            if not cap_key:
                cfg = config_manager.load_config()
                cap_key = cfg.get("captcha_api_key", "")

            res = index_radar_supervisor.start(
                domains=domains,
                use_captcha=use_cap,
                captcha_key=cap_key,
                num_threads=num_th,
                base_delay=delay,
            )
            if res.get("success"):
                self._send_json(200, res)
            else:
                self._send_error(400, res.get("error", "Gagal memulai IndexRadar"))

        elif path == "/api/indexradar/pause":
            index_radar_supervisor.pause()
            self._send_json(200, {"success": True, "paused": True})

        elif path == "/api/indexradar/resume":
            index_radar_supervisor.resume()
            self._send_json(200, {"success": True, "paused": False})

        elif path == "/api/indexradar/cancel":
            index_radar_supervisor.stop()
            self._send_json(200, {"success": True, "cancelled": True})

        elif path == "/api/indexradar/reset":
            res = index_radar_supervisor.reset()
            self._send_json(200, res)

        # REDIRECT CHECKER POST ROUTES
        elif path == "/api/checker/single":
            url = (body.get("url") or "").strip()
            if not url:
                self._send_error(400, "URL atau nama domain kosong.")
                return
            res = trace_redirect(url)
            self._send_json(200, res)

        elif path == "/api/checker/bulk/start":
            items = body.get("items", [])
            if not isinstance(items, list) or not items:
                self._send_error(400, "Daftar URL atau domain kosong.")
                return
            if len(items) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimal {MAX_BULK_ITEMS} domain per batch.")
                return
            threads = _safe_int(body.get("threads", 10), 10, min_val=1, max_val=20)
            timeout = _safe_float(body.get("timeout", 6.0), 6.0, min_val=1.0, max_val=30.0)
            res = bulk_redirect_checker.start(items=items, num_threads=threads, timeout=timeout)
            if res.get("success"):
                self._send_json(200, res)
            else:
                self._send_error(400, res.get("error", "Gagal memulai pemeriksaan redirect."))

        elif path == "/api/checker/bulk/cancel":
            bulk_redirect_checker.stop()
            self._send_json(200, {"success": True, "cancelled": True})

        elif path == "/api/checker/bulk/reset":
            res = bulk_redirect_checker.reset()
            self._send_json(200, res)

        # ABUSE RADAR POST ROUTES
        elif path == "/api/abuse/start":
            items = body.get("domains", [])
            if not isinstance(items, list) or not items:
                self._send_error(400, "Daftar domain kosong.")
                return
            if len(items) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimal {MAX_BULK_ITEMS} domain per batch.")
                return
            threads = _safe_int(body.get("threads", 8), 8, min_val=1, max_val=15)
            timeout = _safe_float(body.get("timeout", 8.0), 8.0, min_val=3.0, max_val=20.0)
            res = abuse_radar_supervisor.start(domains=items, num_threads=threads, timeout=timeout)
            if res.get("success"):
                self._send_json(200, res)
            else:
                self._send_error(400, res.get("error", "Gagal memulai scan Abuse Radar."))

        elif path == "/api/abuse/cancel":
            abuse_radar_supervisor.stop()
            self._send_json(200, {"success": True, "cancelled": True})

        elif path == "/api/abuse/reset":
            res = abuse_radar_supervisor.reset()
            self._send_json(200, res)

        # DOMAIN PORTFOLIO POST ROUTES
        elif path == "/api/portfolio/expiry-check/start":
            items = body.get("domains", [])
            if not isinstance(items, list) or not items:
                self._send_error(400, "Daftar domain kosong.")
                return
            if len(items) > MAX_BULK_ITEMS:
                self._send_error(400, f"Maksimal {MAX_BULK_ITEMS} domain per batch.")
                return
            force_live = bool(body.get("force_live", False))
            threads = _safe_int(body.get("threads", 10), 10, min_val=1, max_val=15)
            timeout = _safe_float(body.get("timeout", 8.0), 8.0, min_val=3.0, max_val=20.0)
            res = expiry_check_supervisor.start(
                domains=items, force_live=force_live, num_threads=threads, timeout=timeout
            )
            if res.get("success"):
                self._send_json(200, res)
            else:
                self._send_error(400, res.get("error", "Gagal memulai cek expired massal."))

        elif path == "/api/portfolio/expiry-check/cancel":
            expiry_check_supervisor.stop()
            self._send_json(200, {"success": True, "cancelled": True})

        elif path == "/api/portfolio/expiry-check/reset":
            res = expiry_check_supervisor.reset()
            self._send_json(200, res)

        elif path == "/api/portfolio/sync/start":
            acc_id = body.get("account_id")
            if acc_id is not None:
                try:
                    acc_id = int(acc_id)
                except Exception:
                    acc_id = None
            started = sync_service.start_sync(account_id=acc_id)
            if started:
                self._send_json(200, {"success": True, "message": "Sinkronisasi dimulai di background."})
            else:
                self._send_error(409, "Sinkronisasi sedang berjalan, harap tunggu selesai.")

        elif path == "/api/portfolio/accounts/test":
            res = sync_service.test_account(body)
            self._send_json(200, res)

        elif path == "/api/portfolio/accounts/test-saved":
            acc_id = _safe_int(body.get("account_id"), 0, min_val=0)
            if not acc_id:
                self._send_error(400, "ID Akun wajib disertakan.")
                return
            res = sync_service.test_saved_account(acc_id)
            self._send_json(200, res)

        elif path == "/api/portfolio/ns-profiles/save":
            fp = str(body.get("fingerprint") or "").strip()
            label = str(body.get("label") or "").strip()
            if not fp:
                self._send_error(400, "Fingerprint NS wajib disertakan.")
                return
            ok = portfolio_db.save_ns_profile_label(fp, label)
            portfolio_db.sync_to_json_cache()
            self._send_json(200, {"success": ok, "message": f"Nama profil NS disimpan: {label or '(kosong)'}."})

        elif path == "/api/portfolio/ns-backfill/start":
            acc_id = _safe_int(body.get("account_id"), 0, min_val=0) or None
            res = sync_service.start_ns_backfill(account_id=acc_id)
            self._send_json(200, res)

        elif path == "/api/portfolio/domains/bulk-action":
            action = str(body.get("action") or "").strip().lower()
            raw_ids = body.get("domain_ids") or []
            if not isinstance(raw_ids, list) or not raw_ids:
                self._send_error(400, "Pilih minimal 1 domain terlebih dahulu.")
                return
            if action == "wont_renew":
                cnt = portfolio_db.bulk_set_wont_renew(raw_ids, True)
                self._send_json(200, {"success": True, "updated": cnt, "message": f"{cnt} domain ditandai Drop (Won't Renew)."})
            elif action == "restore":
                cnt = portfolio_db.bulk_set_wont_renew(raw_ids, False)
                self._send_json(200, {"success": True, "updated": cnt, "message": f"{cnt} domain dipulihkan ke Keep."})
            elif action in ("add_tag", "remove_tag"):
                tag = str(body.get("tag") or "").strip()
                if not tag:
                    self._send_error(400, "Nama tag wajib diisi.")
                    return
                cnt = portfolio_db.bulk_modify_tag(raw_ids, tag, action="remove" if action == "remove_tag" else "add")
                verb = "dihapus dari" if action == "remove_tag" else "ditambahkan ke"
                self._send_json(200, {"success": True, "updated": cnt, "message": f"Tag '{tag}' {verb} {cnt} domain."})
            else:
                self._send_error(400, f"Aksi bulk '{action}' tidak dikenal.")

        elif path == "/api/portfolio/accounts/save":
            label = body.get("label", "").strip()
            reg_code = body.get("registrar_code", "").strip()
            if not label or not reg_code:
                self._send_error(400, "Nama label akun dan pilihan registrar wajib diisi.")
                return
            acc_id = portfolio_db.save_account(body)
            self._send_json(200, {"success": True, "account_id": acc_id, "message": "Akun registrar tersimpan."})

        elif path == "/api/portfolio/accounts/delete":
            acc_id = _safe_int(body.get("account_id"), 0, min_val=0)
            if not acc_id:
                self._send_error(400, "ID Akun wajib disertakan dan berupa angka valid.")
                return
            portfolio_db.delete_account(acc_id)
            portfolio_db.sync_to_json_cache()
            self._send_json(200, {"success": True, "message": "Akun dan domain terkait telah dihapus."})

        elif path == "/api/portfolio/domains/toggle-wont-renew":
            d_id = _safe_int(body.get("domain_id"), 0, min_val=0)
            wont_renew = bool(body.get("wont_renew", False))
            if not d_id:
                self._send_error(400, "ID Domain wajib disertakan dan berupa angka valid.")
                return
            portfolio_db.toggle_wont_renew(d_id, wont_renew)
            self._send_json(200, {"success": True, "wont_renew": wont_renew})

        elif path == "/api/portfolio/domains/toggle-favorite":
            d_id = _safe_int(body.get("domain_id"), 0, min_val=0)
            fav = bool(body.get("is_favorite", False))
            if not d_id:
                self._send_error(400, "ID Domain wajib disertakan dan berupa angka valid.")
                return
            portfolio_db.toggle_favorite(d_id, fav)
            self._send_json(200, {"success": True, "is_favorite": fav})

        elif path == "/api/portfolio/domains/update-notes":
            d_id = _safe_int(body.get("domain_id"), 0, min_val=0)
            notes = str(body.get("notes", ""))
            tags = str(body.get("tags", ""))
            if not d_id:
                self._send_error(400, "ID Domain wajib disertakan dan berupa angka valid.")
                return
            portfolio_db.update_domain_details(d_id, notes=notes, tags=tags)
            self._send_json(200, {"success": True, "message": "Catatan berhasil diperbarui."})

        elif path == "/api/portfolio/domains/delete":
            d_id = _safe_int(body.get("domain_id"), 0, min_val=0)
            if not d_id:
                self._send_error(400, "ID Domain wajib disertakan dan berupa angka valid.")
                return
            portfolio_db.delete_domain(d_id)
            self._send_json(200, {"success": True, "message": "Domain berhasil dihapus dari portofolio."})

        elif path == "/api/portfolio/domains/import":
            raw_text = body.get("raw_text", "")
            reg_code = body.get("registrar_code", "manual")
            acc_id = _safe_int(body.get("account_id"), 0, min_val=0) or None
            notes = body.get("notes", "")
            tags = body.get("tags", "")
            if not raw_text.strip():
                self._send_error(400, "Daftar domain tidak boleh kosong.")
                return
            res = sync_service.bulk_import_domains(
                raw_text=raw_text,
                default_registrar=reg_code,
                account_id=acc_id,
                notes=notes,
                tags=tags
            )
            self._send_json(200, {"success": True, "data": res})

        elif path == "/api/portfolio/bulk-search":
            raw = body.get("raw_domains", "")
            if isinstance(raw, str):
                lines = raw.splitlines()
            elif isinstance(raw, list):
                lines = [str(x) for x in raw]
            else:
                lines = []
            res = portfolio_db.bulk_search_missing(lines)
            self._send_json(200, {"success": True, "data": res})

        elif path == "/api/portfolio/domains/upload-excel":
            try:
                import base64
                fn = body.get("filename", "domains.xlsx")
                b64_content = body.get("content_base64", "")
                reg_code = body.get("registrar_code", "gname")
                acc_id = _safe_int(body.get("account_id"), 0, min_val=0) or None
                notes = body.get("notes", "")
                tags = body.get("tags", "")

                if not b64_content:
                    self._send_error(400, "Konten file kosong.")
                    return

                file_bytes = base64.b64decode(b64_content)
                if len(file_bytes) > 10 * 1024 * 1024:
                    self._send_error(413, "Ukuran file Excel/CSV melebihi batas 10 MB.")
                    return
                res = import_excel_or_csv_file(
                    file_bytes=file_bytes,
                    filename=fn,
                    registrar_code=reg_code,
                    account_id=acc_id,
                    notes=notes,
                    tags=tags,
                )
                if res.get("success"):
                    self._send_json(200, res)
                else:
                    self._send_error(400, res.get("error", "Gagal memproses file Excel."))
            except Exception as e:
                self._send_error(500, f"Gagal membaca file: {str(e)}")

        else:
            self._send_error(404, f"POST endpoint '{path}' tidak ditemukan")


def find_available_port(start_port: int = 5080, max_attempts: int = 25) -> int:
    """Finds the first available TCP port starting from start_port."""
    import socket
    for p in range(start_port, start_port + max_attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    return start_port


class ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that prevents duplicate Windows SO_REUSEADDR port bindings."""
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        super().server_bind()


def run_server(port: int = 5080, open_browser: bool = True):
    """Starts local FlareSuite HTTP server on 127.0.0.1:port."""
    init_session_from_config()
    try:
        portfolio_db.init_db()
    except Exception:
        pass

    actual_port = port
    httpd = None
    # Auto fallback to next free port if specified port is occupied
    for candidate in range(port, port + 20):
        try:
            server_address = ("127.0.0.1", candidate)
            httpd = ExclusiveThreadingHTTPServer(server_address, FlareSuiteWebHandler)
            actual_port = candidate
            break
        except OSError:
            continue

    if httpd is None:
        raise OSError(f"Tidak dapat menemukan port lokal yang bebas mulai dari port {port}.")

    url = f"http://127.0.0.1:{actual_port}"
    print("=" * 72)
    print("  🔥 FLARESUITE UNIFIED LOCAL WEB DASHBOARD (HTML5 + FAST ENGINE)")
    print("  FlareRedirect • FlarePilot • IndexRadar — Consolidated Edition")
    print("=" * 72)
    print(f"  URL Dashboard Lokal : http://localhost:{actual_port}")
    print(f"  Akses Langsung IP   : {url}")
    print(f"  Penyimpanan Data   : {config_manager.get_cache_file_path()}")
    print("  Tekan Ctrl + C di terminal ini untuk mematikan server.")
    print("=" * 72)

    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] FlareSuite server dimatikan oleh pengguna.")
        httpd.server_close()


if __name__ == "__main__":
    cfg = config_manager.load_config()
    port = cfg.get("port", 5080)
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        port = int(sys.argv[1])
    else:
        port = find_available_port(start_port=port)
    run_server(port=port)

