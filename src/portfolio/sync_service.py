"""
Portfolio Sync Service & Domain Management Engine
Handles background multi-registrar sync, domain import, and missing detection.
"""
import threading
import time
import re
import ssl
import json
import logging
import urllib.request
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime

from . import db as portfolio_db
from .registrars.factory import get_registrar_adapter

logger = logging.getLogger("PortfolioSync")
_DOH_NS_SSL_CTX = ssl.create_default_context()


def lookup_ns_doh(domain: str, timeout: float = 3.0) -> List[str]:
    """Resolves authoritative NS records for a domain via free encrypted DoH (Cloudflare / Google).
    Used to backfill missing nameservers for Namecheap, Manual, and Gname domains.
    """
    clean_dom = (domain or "").strip().lower().rstrip(".")
    if not clean_dom or any(c in clean_dom for c in (" ", "/", "\r", "\n", "@")):
        return []
    encoded = quote(clean_dom, safe="")
    endpoints = [
        f"https://cloudflare-dns.com/dns-query?name={encoded}&type=NS",
        f"https://dns.google/resolve?name={encoded}&type=NS",
    ]
    headers = {
        "Accept": "application/dns-json",
        "User-Agent": "FlareSuite/2.0 NSResolver",
    }
    for ep in endpoints:
        try:
            req = urllib.request.Request(ep, headers=headers)
            with urllib.request.urlopen(req, context=_DOH_NS_SSL_CTX, timeout=timeout) as resp:
                if resp.status != 200:
                    continue
                data = json.loads(resp.read().decode("utf-8"))
                answers = data.get("Answer", []) or []
                ns_list = [
                    str(a.get("data", "")).strip().rstrip(".").lower()
                    for a in answers
                    if a.get("type") == 2 and a.get("data")
                ]
                ns_list = sorted(set(x for x in ns_list if "." in x))
                if ns_list:
                    return ns_list
        except Exception:
            continue
    return []


class PortfolioSyncService:
    def __init__(self):
        self._lock = threading.Lock()
        self.is_running = False
        self.progress = {
            "is_running": False,
            "current": 0,
            "total": 0,
            "current_account": "",
            "logs": [],
            "error": None,
            "last_completed_at": None
        }
        self._ns_lock = threading.Lock()
        self.ns_progress = {
            "is_running": False,
            "current": 0,
            "total": 0,
            "updated": 0,
            "error": None,
            "last_completed_at": None,
        }

    def _log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        entry = f"[{ts}] {msg}"
        self.progress["logs"].append(entry)
        if len(self.progress["logs"]) > 200:
            self.progress["logs"].pop(0)
        logger.info(entry)

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self.progress)

    def start_sync(self, account_id: Optional[int] = None) -> bool:
        with self._lock:
            if self.is_running:
                return False
            self.is_running = True
            self.progress = {
                "is_running": True,
                "current": 0,
                "total": 1 if account_id else 0,
                "current_account": "Memulai...",
                "logs": [],
                "error": None,
                "last_completed_at": None
            }

        thread = threading.Thread(target=self._run_sync, args=(account_id,), daemon=True)
        thread.start()
        return True

    def _run_sync(self, account_id: Optional[int] = None):
        try:
            if account_id:
                acc = portfolio_db.get_account_by_id(account_id)
                accounts = [acc] if acc else []
            else:
                accounts = portfolio_db.list_accounts()

            active_accounts = [a for a in accounts if a.get("is_active", 1)]
            with self._lock:
                self.progress["total"] = len(active_accounts)

            self._log(f"Memulai sinkronisasi {len(active_accounts)} akun registrar...")

            for idx, acc in enumerate(active_accounts):
                acc_id = acc["id"]
                acc_name = acc.get("label") or acc.get("name") or f"Akun #{acc_id}"
                reg_code = (acc.get("registrar_code") or "").lower().strip()

                with self._lock:
                    self.progress["current"] = idx + 1
                    self.progress["current_account"] = f"{acc_name} ({reg_code})"

                # Special rule: Gname uses manual Excel / CSV export files, skip API network calls
                if reg_code == "gname":
                    self._log(f"[{idx+1}/{len(active_accounts)}] Akun {acc_name} (Gname): menggunakan impor manual Excel/CSV. Panggilan API dilewati.")
                    portfolio_db.update_account_stats(acc_id, status="active")
                    continue

                self._log(f"[{idx+1}/{len(active_accounts)}] Menghubungi API {acc_name} ({reg_code})...")

                try:
                    extra_data = acc.get("extra_json") or acc.get("extra")
                    adapter = get_registrar_adapter(reg_code, {
                        "api_key": acc.get("api_key"),
                        "api_secret": acc.get("api_secret"),
                        "api_username": acc.get("api_username"),
                        "extra": extra_data
                    })

                    domains = adapter.fetch_domains()
                    self._log(f"  -> Diterima {len(domains)} domain dari {acc_name}.")

                    batch_payloads = [
                        {
                            "domain": d.get("domain", "").strip().lower(),
                            "registrar_code": reg_code,
                            "account_id": acc_id,
                            "status": d.get("status") or "ACTIVE",
                            "created_date": d.get("created_date"),
                            "expiry_date": d.get("expiry_date"),
                            "nameservers": d.get("nameservers", []),
                            "auto_renew": d.get("auto_renew"),
                        }
                        for d in domains
                        if d.get("domain", "").strip()
                    ]
                    added_count = portfolio_db.upsert_domains_batch(batch_payloads)

                    # Update domain_count and last_checked_at
                    portfolio_db.update_account_stats(acc_id, domain_count=added_count, status="active", error="")
                    self._log(f"  -> Berhasil memperbarui {added_count} domain untuk {acc_name}.")

                    # Auto DoH NS backfill for Namecheap (getList doesn't return nameservers)
                    if reg_code == "namecheap" and added_count > 0:
                        missing = portfolio_db.list_domains_missing_ns(account_id=acc_id, limit=2000)
                        if missing:
                            self._log(f"  -> Mengecek Nameserver {len(missing)} domain Namecheap via DoH gratis...")
                            filled = self._resolve_ns_batch(missing)
                            self._log(f"  -> Berhasil mendeteksi Nameserver untuk {filled}/{len(missing)} domain {acc_name}.")

                except Exception as ex:
                    err_msg = f"Gagal sinkron {acc_name}: {str(ex)}"
                    self._log(f"  [ERROR] {err_msg}")
                    portfolio_db.update_account_stats(acc_id, status="error", error=str(ex))

            portfolio_db.sync_to_json_cache()
            self._log("Semua proses sinkronisasi telah selesai. Cache lokal diperbarui.")
        except Exception as e:
            self._log(f"[FATAL] Sinkronisasi terhenti: {str(e)}")
            with self._lock:
                self.progress["error"] = str(e)
        finally:
            with self._lock:
                self.is_running = False
                self.progress["is_running"] = False
                self.progress["last_completed_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def test_account(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Test registrar connection before saving or during health checks"""
        reg_code = data.get("registrar_code", "").lower().strip()
        try:
            adapter = get_registrar_adapter(reg_code, {
                "api_key": data.get("api_key"),
                "api_secret": data.get("api_secret"),
                "api_username": data.get("api_username"),
                "extra": data.get("extra")
            })
            return adapter.test_connection()
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def test_saved_account(self, account_id: int) -> Dict[str, Any]:
        """Tests a saved registrar account using its decrypted credentials and updates health status."""
        acc = portfolio_db.get_account_by_id(account_id)
        if not acc:
            return {"ok": False, "message": "Akun registrar tidak ditemukan."}
        reg_code = (acc.get("registrar_code") or "").lower().strip()
        if reg_code in ("gname", "manual"):
            portfolio_db.update_account_stats(account_id, status="active", error="")
            return {"ok": True, "message": f"Akun {acc.get('label')} ({reg_code}) menggunakan impor manual (siap)."}
        res = self.test_account({
            "registrar_code": reg_code,
            "api_key": acc.get("api_key"),
            "api_secret": acc.get("api_secret"),
            "api_username": acc.get("api_username"),
            "extra": acc.get("extra_json"),
        })
        if res.get("ok"):
            portfolio_db.update_account_stats(account_id, status="active", error="")
        else:
            portfolio_db.update_account_stats(account_id, status="error", error=res.get("message", "Koneksi gagal"))
        portfolio_db.sync_to_json_cache()
        return res

    def _resolve_ns_batch(self, items: List[Dict[str, Any]], progress_cb=None) -> int:
        """Resolves NS records via DoH in parallel (16 workers) and batch-updates SQLite."""
        if not items:
            return 0
        updated_total = 0
        pending: List[Tuple[int, List[str]]] = []
        checked = 0
        with ThreadPoolExecutor(max_workers=min(16, len(items))) as executor:
            fut_map = {executor.submit(lookup_ns_doh, it["domain"]): it for it in items}
            for fut in as_completed(fut_map):
                it = fut_map[fut]
                checked += 1
                try:
                    ns_list = fut.result()
                    if ns_list:
                        pending.append((it["id"], ns_list))
                except Exception:
                    pass
                if len(pending) >= 50:
                    updated_total += portfolio_db.update_domain_nameservers_batch(pending)
                    pending = []
                if progress_cb:
                    progress_cb(checked, updated_total + len(pending))
        if pending:
            updated_total += portfolio_db.update_domain_nameservers_batch(pending)
        if progress_cb:
            progress_cb(len(items), updated_total)
        return updated_total

    def get_ns_backfill_status(self) -> Dict[str, Any]:
        with self._ns_lock:
            return dict(self.ns_progress)

    def start_ns_backfill(self, account_id: Optional[int] = None) -> Dict[str, Any]:
        with self._ns_lock:
            if self.ns_progress["is_running"]:
                return {"started": False, "message": "Pengecekan Nameserver DoH sedang berjalan."}
            missing = portfolio_db.list_domains_missing_ns(account_id=account_id, limit=5000)
            if not missing:
                return {"started": False, "total": 0, "message": "Semua domain sudah memiliki data Nameserver."}
            self.ns_progress = {
                "is_running": True,
                "current": 0,
                "total": len(missing),
                "updated": 0,
                "error": None,
                "last_completed_at": None,
            }

        def _worker():
            try:
                def _cb(cur, upd):
                    with self._ns_lock:
                        self.ns_progress["current"] = cur
                        self.ns_progress["updated"] = upd

                upd_count = self._resolve_ns_batch(missing, progress_cb=_cb)
                portfolio_db.sync_to_json_cache()
                with self._ns_lock:
                    self.ns_progress["updated"] = upd_count
            except Exception as exc:
                with self._ns_lock:
                    self.ns_progress["error"] = str(exc)
            finally:
                with self._ns_lock:
                    self.ns_progress["is_running"] = False
                    self.ns_progress["last_completed_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        threading.Thread(target=_worker, daemon=True).start()
        return {"started": True, "total": len(missing), "message": f"Memulai cek NS via DoH untuk {len(missing)} domain..."}

    def bulk_import_domains(self, raw_text: str, default_registrar: str = "manual",
                            account_id: Optional[int] = None, notes: str = "", tags: str = "") -> Dict[str, Any]:
        """Extract and upsert raw multiline domain strings"""
        lines = raw_text.splitlines()
        found_domains = []
        domain_pattern = re.compile(r'([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})?)')

        for line in lines:
            matches = domain_pattern.findall(line)
            for m in matches:
                clean = m.strip().lower().rstrip('.')
                if clean and clean not in found_domains:
                    found_domains.append(clean)

        batch_payloads = [
            {
                "domain": d,
                "registrar_code": default_registrar or "manual",
                "account_id": account_id or 0,
                "notes": notes,
                "tags": tags,
                "status": "ACTIVE",
            }
            for d in found_domains
        ]
        imported = portfolio_db.upsert_domains_batch(batch_payloads)

        portfolio_db.sync_to_json_cache()

        return {
            "total_found": len(found_domains),
            "imported": imported,
            "domains": found_domains
        }

sync_service = PortfolioSyncService()
