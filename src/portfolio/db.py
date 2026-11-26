"""SQLite Database Engine for Domain Portfolio Management.
Provides high-performance, embedded ACID storage for multi-registrar accounts,
domain lifecycles, expiry tracking, group categorization, and bulk search.
"""

import os
import sqlite3
import json
import hashlib
import logging
from contextlib import contextmanager
from datetime import datetime, date, timedelta
from typing import List, Dict, Any, Optional, Tuple, Iterator
from src.security.crypto import encrypt_secret, decrypt_secret, is_encrypted

logger = logging.getLogger("PortfolioDB")

DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data")
DB_PATH = os.path.join(DB_DIR, "portfolio.db")


def normalize_ns_list(ns_val: Any) -> List[str]:
    """Normalizes nameserver input into a deduplicated lowercase list."""
    items: List[str] = []
    if isinstance(ns_val, list):
        items = [str(x).strip().rstrip('.').lower() for x in ns_val if str(x).strip()]
    elif isinstance(ns_val, str) and ns_val.strip():
        s = ns_val.strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    items = [str(x).strip().rstrip('.').lower() for x in parsed if str(x).strip()]
            except Exception:
                items = [x.strip().rstrip('.').lower() for x in s.split(",") if x.strip()]
        else:
            items = [x.strip().rstrip('.').lower() for x in s.replace("\n", ",").replace(";", ",").split(",") if x.strip()]
    seen = set()
    cleaned = []
    for x in items:
        if x and "." in x and x not in seen:
            seen.add(x)
            cleaned.append(x)
    return cleaned


def compute_ns_fingerprint(ns_list: List[str]) -> Tuple[str, str]:
    """Returns (fingerprint_sha1, canonical_ns_joined) for a sorted nameserver set."""
    if not ns_list:
        return "", ""
    sorted_ns = sorted(set(ns_list))
    canonical = "\n".join(sorted_ns)
    fp = hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:16]
    return fp, canonical


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Context manager yielding a SQLite connection that commits on success,
    rolls back on error, and ALWAYS closes the connection in finally (no FD leaks).
    """
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Initializes tables, indexes, and seed registrar definitions."""
    with get_connection() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS registrars (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS registrar_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            registrar_code TEXT NOT NULL,
            label TEXT NOT NULL,
            api_key TEXT,
            api_secret TEXT,
            api_username TEXT,
            extra_json TEXT,
            status TEXT NOT NULL DEFAULT 'unknown',
            last_checked_at TEXT,
            last_error TEXT,
            domain_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id INTEGER NOT NULL,
            registrar_code TEXT NOT NULL,
            domain TEXT NOT NULL,
            status TEXT,
            created_date TEXT,
            expiry_date TEXT,
            nameservers TEXT,
            auto_renew INTEGER DEFAULT 0,
            is_favorite INTEGER NOT NULL DEFAULT 0,
            wont_renew INTEGER NOT NULL DEFAULT 0,
            wont_renew_at TEXT,
            notes TEXT,
            tags TEXT,
            last_synced_at TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(account_id, domain)
        );

        CREATE INDEX IF NOT EXISTS idx_domains_domain ON domains(domain);
        CREATE INDEX IF NOT EXISTS idx_domains_expiry ON domains(expiry_date);
        CREATE INDEX IF NOT EXISTS idx_domains_wont_renew ON domains(wont_renew);
        CREATE INDEX IF NOT EXISTS idx_domains_reg ON domains(registrar_code);

        CREATE TABLE IF NOT EXISTS domain_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            color TEXT NOT NULL DEFAULT '#6c757d',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS domain_group_relations (
            domain_id INTEGER NOT NULL,
            group_id INTEGER NOT NULL,
            PRIMARY KEY (domain_id, group_id),
            FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
            FOREIGN KEY (group_id) REFERENCES domain_groups(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS ns_profiles (
            fingerprint TEXT PRIMARY KEY,
            nameservers TEXT NOT NULL,
            label TEXT DEFAULT '',
            updated_at TEXT
        );
        """)

        # Schema migration: ensure domains.ns_fingerprint exists
        cols = [r[1] for r in conn.execute("PRAGMA table_info(domains)").fetchall()]
        if "ns_fingerprint" not in cols:
            conn.execute("ALTER TABLE domains ADD COLUMN ns_fingerprint TEXT DEFAULT ''")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_ns_fp ON domains(ns_fingerprint)")

        # Backfill ns_fingerprint & ns_profiles for existing rows that have nameservers
        now_iso = datetime.now().isoformat()
        missing_fp_rows = conn.execute(
            "SELECT id, nameservers FROM domains WHERE (ns_fingerprint IS NULL OR ns_fingerprint = '') AND nameservers IS NOT NULL AND nameservers != '' AND nameservers != '[]'"
        ).fetchall()
        for r in missing_fp_rows:
            ns_list = normalize_ns_list(r["nameservers"])
            fp, canonical = compute_ns_fingerprint(ns_list)
            if fp:
                conn.execute("UPDATE domains SET ns_fingerprint = ? WHERE id = ?", (fp, r["id"]))
                conn.execute(
                    "INSERT OR IGNORE INTO ns_profiles (fingerprint, nameservers, label, updated_at) VALUES (?, ?, '', ?)",
                    (fp, canonical, now_iso),
                )

        # Seed master registrars if empty
        seed = [
            ("godaddy", "GoDaddy"),
            ("spaceship", "Spaceship"),
            ("namecheap", "Namecheap"),
            ("dynadot", "Dynadot"),
            ("domainesia", "Domainesia"),
            ("namebright", "NameBright"),
            ("gname", "Gname"),
            ("manual", "Manual / External"),
        ]
        for code, name in seed:
            conn.execute(
                "INSERT OR IGNORE INTO registrars (code, name) VALUES (?, ?)",
                (code, name)
            )

        # Transparently encrypt any legacy plaintext registrar credentials at rest
        rows = conn.execute("SELECT id, api_key, api_secret FROM registrar_accounts").fetchall()
        for r in rows:
            k = r["api_key"] or ""
            s = r["api_secret"] or ""
            new_k = encrypt_secret(k) if (k and not is_encrypted(k)) else k
            new_s = encrypt_secret(s) if (s and not is_encrypted(s)) else s
            if new_k != k or new_s != s:
                conn.execute(
                    "UPDATE registrar_accounts SET api_key = ?, api_secret = ? WHERE id = ?",
                    (new_k, new_s, r["id"]),
                )


# ==========================================
# DASHBOARD METRICS & STATS
# ==========================================
def get_dashboard_stats() -> Dict[str, Any]:
    today = date.today().isoformat()
    d7 = (date.today() + timedelta(days=7)).isoformat()
    d30 = (date.today() + timedelta(days=30)).isoformat()
    d60 = (date.today() + timedelta(days=60)).isoformat()

    with get_connection() as conn:
        total_domains = conn.execute("SELECT COUNT(*) FROM domains").fetchone()[0]
        total_accounts = conn.execute("SELECT COUNT(*) FROM registrar_accounts").fetchone()[0]
        wont_renew_count = conn.execute("SELECT COUNT(*) FROM domains WHERE wont_renew = 1").fetchone()[0]

        exp_today = conn.execute(
            "SELECT COUNT(*) FROM domains WHERE wont_renew = 0 AND expiry_date = ?",
            (today,)
        ).fetchone()[0]

        exp_7 = conn.execute(
            "SELECT COUNT(*) FROM domains WHERE wont_renew = 0 AND expiry_date >= ? AND expiry_date <= ?",
            (today, d7)
        ).fetchone()[0]

        exp_30 = conn.execute(
            "SELECT COUNT(*) FROM domains WHERE wont_renew = 0 AND expiry_date >= ? AND expiry_date <= ?",
            (today, d30)
        ).fetchone()[0]

        exp_60 = conn.execute(
            "SELECT COUNT(*) FROM domains WHERE wont_renew = 0 AND expiry_date >= ? AND expiry_date <= ?",
            (today, d60)
        ).fetchone()[0]

        expired_already = conn.execute(
            "SELECT COUNT(*) FROM domains WHERE wont_renew = 0 AND expiry_date < ? AND expiry_date IS NOT NULL AND expiry_date != ''",
            (today,)
        ).fetchone()[0]

        missing_ns_count = conn.execute(
            "SELECT COUNT(*) FROM domains WHERE nameservers IS NULL OR nameservers = '' OR nameservers = '[]'"
        ).fetchone()[0]

        ns_profiles_count = conn.execute("SELECT COUNT(*) FROM ns_profiles").fetchone()[0]

        acc_connected = conn.execute("SELECT COUNT(*) FROM registrar_accounts WHERE status IN ('active', 'connected')").fetchone()[0]
        acc_failed = conn.execute("SELECT COUNT(*) FROM registrar_accounts WHERE status IN ('error', 'failed')").fetchone()[0]
        acc_unknown = max(0, total_accounts - acc_connected - acc_failed)

        by_registrar = []
        rows = conn.execute("""
            SELECT r.name, r.code, COUNT(d.id) AS total
            FROM registrars r
            LEFT JOIN domains d ON d.registrar_code = r.code
            GROUP BY r.code
            ORDER BY total DESC
        """).fetchall()
        for r in rows:
            by_registrar.append({"code": r["code"], "name": r["name"], "total": r["total"]})

        fav_count = conn.execute("SELECT COUNT(*) FROM domains WHERE is_favorite = 1").fetchone()[0]

        return {
            "total_domains": total_domains,
            "total_accounts": total_accounts,
            "accounts_connected": acc_connected,
            "accounts_failed": acc_failed,
            "accounts_unknown": acc_unknown,
            "wont_renew": wont_renew_count,
            "wont_renew_count": wont_renew_count,
            "exp_today": exp_today,
            "exp_7": exp_7,
            "exp_7_days": exp_7,
            "exp_30": exp_30,
            "exp_30_days": exp_30,
            "exp_60": exp_60,
            "exp_60_days": exp_60,
            "expired_already": expired_already,
            "expired_count": expired_already,
            "favorites_count": fav_count,
            "missing_ns_count": missing_ns_count,
            "ns_profiles_count": ns_profiles_count,
            "by_registrar": by_registrar,
        }


# ==========================================
# DOMAIN QUERIES & CRUD
# ==========================================
def list_domains(
    filter_type: str = "all",
    search: str = "",
    registrar: str = "",
    registrar_code: str = "",
    account_id: Optional[int] = None,
    ns_fingerprint: str = "",
    limit: int = 100,
    offset: int = 0
) -> Tuple[List[Dict[str, Any]], int]:
    today = date.today().isoformat()
    d7 = (date.today() + timedelta(days=7)).isoformat()
    d30 = (date.today() + timedelta(days=30)).isoformat()
    d60 = (date.today() + timedelta(days=60)).isoformat()

    query = """
        SELECT d.*, ra.label as account_label, r.name as registrar_name,
               np.label as ns_label
        FROM domains d
        LEFT JOIN registrar_accounts ra ON ra.id = d.account_id
        LEFT JOIN registrars r ON r.code = d.registrar_code
        LEFT JOIN ns_profiles np ON np.fingerprint = d.ns_fingerprint
        WHERE 1=1
    """
    params: List[Any] = []

    if filter_type == "today":
        query += " AND d.wont_renew = 0 AND d.expiry_date = ?"
        params.append(today)
    elif filter_type == "exp7":
        query += " AND d.wont_renew = 0 AND d.expiry_date >= ? AND d.expiry_date <= ?"
        params.extend([today, d7])
    elif filter_type == "exp30":
        query += " AND d.wont_renew = 0 AND d.expiry_date >= ? AND d.expiry_date <= ?"
        params.extend([today, d30])
    elif filter_type == "exp60":
        query += " AND d.wont_renew = 0 AND d.expiry_date >= ? AND d.expiry_date <= ?"
        params.extend([today, d60])
    elif filter_type == "expired":
        query += " AND d.wont_renew = 0 AND d.expiry_date < ? AND d.expiry_date IS NOT NULL AND d.expiry_date != ''"
        params.append(today)
    elif filter_type == "wont_renew":
        query += " AND d.wont_renew = 1"
    elif filter_type in ("favorite", "favorites"):
        query += " AND d.is_favorite = 1"

    if search:
        query += " AND (d.domain LIKE ? OR d.notes LIKE ? OR d.tags LIKE ? OR np.label LIKE ?)"
        s = f"%{search.strip().lower()}%"
        params.extend([s, s, s, s])

    reg_val = registrar or registrar_code
    if reg_val:
        query += " AND d.registrar_code = ?"
        params.append(reg_val.strip().lower())

    if account_id is not None:
        query += " AND d.account_id = ?"
        params.append(account_id)

    if ns_fingerprint:
        if ns_fingerprint == "__empty__":
            query += " AND (d.ns_fingerprint IS NULL OR d.ns_fingerprint = '')"
        else:
            query += " AND d.ns_fingerprint = ?"
            params.append(ns_fingerprint.strip())

    count_query = f"SELECT COUNT(*) FROM ({query})"

    with get_connection() as conn:
        total_count = conn.execute(count_query, params).fetchone()[0]

        # Sorting:
        # - For "expired" (Sudah Lewat): newest expired first -> oldest expired (DESC)
        # - For all other tabs ("all", etc.):
        #   1) Active/upcoming domains first (expiry_date >= today), sorted soonest expiry ASC
        #   2) Already-expired domains next (expiry_date < today), sorted newest expired DESC
        #   3) Domains without expiry_date last
        if filter_type == "expired":
            query += " ORDER BY d.expiry_date DESC, d.domain ASC"
        else:
            query += """
                ORDER BY
                    CASE
                        WHEN d.expiry_date IS NULL OR d.expiry_date = '' THEN 2
                        WHEN d.expiry_date >= ? THEN 0
                        ELSE 1
                    END ASC,
                    CASE WHEN d.expiry_date >= ? THEN d.expiry_date END ASC,
                    CASE WHEN d.expiry_date < ? THEN d.expiry_date END DESC,
                    d.domain ASC
            """
            params.extend([today, today, today])
        query += " LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        rows = conn.execute(query, params).fetchall()
        items = []
        for r in rows:
            item = dict(r)
            # Calculate days left
            days_left = None
            if item.get("expiry_date"):
                try:
                    exp = date.fromisoformat(item["expiry_date"])
                    days_left = (exp - date.today()).days
                except Exception:
                    pass
            item["days_left"] = days_left

            # Normalize nameservers JSON
            raw_ns = item.get("nameservers")
            if raw_ns:
                try:
                    item["nameservers"] = json.loads(raw_ns)
                except Exception:
                    item["nameservers"] = [x.strip() for x in str(raw_ns).split(",") if x.strip()]
            else:
                item["nameservers"] = []

            items.append(item)

        return items, total_count


def _normalize_ns_json(ns_val: Any) -> str:
    if isinstance(ns_val, list):
        return json.dumps([str(x).strip().rstrip('.').lower() for x in ns_val if str(x).strip()])
    if isinstance(ns_val, str) and ns_val.startswith("["):
        return ns_val
    if ns_val:
        parts = [x.strip().rstrip('.').lower() for x in str(ns_val).split(",") if x.strip()]
        return json.dumps(parts)
    return "[]"


def upsert_domain(domain_data: Dict[str, Any]) -> int:
    """Inserts or updates a single domain from sync/import, preserving notes, tags, and NS fingerprint."""
    now = datetime.now().isoformat()
    clean_dom = domain_data["domain"].strip().lower()
    ns_list = normalize_ns_list(domain_data.get("nameservers"))
    ns_str = json.dumps(ns_list)
    ns_fp, canonical_ns = compute_ns_fingerprint(ns_list)
    acc_id = domain_data.get("account_id")
    acc_id_int = int(acc_id) if acc_id is not None else 0
    notes_val = (domain_data.get("notes") or "").strip() or None
    tags_val = (domain_data.get("tags") or "").strip() or None

    with get_connection() as conn:
        if ns_fp:
            conn.execute(
                "INSERT OR IGNORE INTO ns_profiles (fingerprint, nameservers, label, updated_at) VALUES (?, ?, '', ?)",
                (ns_fp, canonical_ns, now),
            )
        conn.execute("""
            INSERT INTO domains (
                account_id, registrar_code, domain, status, created_date,
                expiry_date, nameservers, ns_fingerprint, auto_renew, notes, tags, last_synced_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(account_id, domain) DO UPDATE SET
                status = excluded.status,
                created_date = COALESCE(excluded.created_date, domains.created_date),
                expiry_date = COALESCE(excluded.expiry_date, domains.expiry_date),
                nameservers = CASE WHEN excluded.nameservers != '[]' THEN excluded.nameservers ELSE domains.nameservers END,
                ns_fingerprint = CASE WHEN excluded.ns_fingerprint != '' THEN excluded.ns_fingerprint ELSE domains.ns_fingerprint END,
                auto_renew = COALESCE(excluded.auto_renew, domains.auto_renew),
                notes = COALESCE(excluded.notes, domains.notes),
                tags = COALESCE(excluded.tags, domains.tags),
                last_synced_at = excluded.last_synced_at
        """, (
            acc_id_int,
            domain_data.get("registrar_code") or "manual",
            clean_dom,
            domain_data.get("status"),
            domain_data.get("created_date"),
            domain_data.get("expiry_date"),
            ns_str,
            ns_fp,
            1 if domain_data.get("auto_renew") else 0,
            notes_val,
            tags_val,
            now,
            now
        ))
        row = conn.execute(
            "SELECT id FROM domains WHERE account_id = ? AND domain = ?",
            (acc_id_int, clean_dom)
        ).fetchone()
        return row[0] if row else 0


def upsert_domains_batch(domains_list: List[Dict[str, Any]]) -> int:
    """Batch upserts domains in a single SQLite transaction (eliminates N+1 overhead)."""
    if not domains_list:
        return 0
    now = datetime.now().isoformat()
    params_batch = []
    ns_profiles_to_add: Dict[str, str] = {}
    for domain_data in domains_list:
        raw_dom = (domain_data.get("domain") or "").strip().lower()
        if not raw_dom:
            continue
        acc_id = domain_data.get("account_id")
        acc_id_int = int(acc_id) if acc_id is not None else 0
        ns_list = normalize_ns_list(domain_data.get("nameservers"))
        ns_str = json.dumps(ns_list)
        ns_fp, canonical_ns = compute_ns_fingerprint(ns_list)
        if ns_fp:
            ns_profiles_to_add[ns_fp] = canonical_ns
        notes_val = (domain_data.get("notes") or "").strip() or None
        tags_val = (domain_data.get("tags") or "").strip() or None
        params_batch.append((
            acc_id_int,
            domain_data.get("registrar_code") or "manual",
            raw_dom,
            domain_data.get("status"),
            domain_data.get("created_date"),
            domain_data.get("expiry_date"),
            ns_str,
            ns_fp,
            1 if domain_data.get("auto_renew") else 0,
            notes_val,
            tags_val,
            now,
            now,
        ))

    if not params_batch:
        return 0

    with get_connection() as conn:
        if ns_profiles_to_add:
            conn.executemany(
                "INSERT OR IGNORE INTO ns_profiles (fingerprint, nameservers, label, updated_at) VALUES (?, ?, '', ?)",
                [(fp, can, now) for fp, can in ns_profiles_to_add.items()],
            )
        conn.executemany("""
            INSERT INTO domains (
                account_id, registrar_code, domain, status, created_date,
                expiry_date, nameservers, ns_fingerprint, auto_renew, notes, tags, last_synced_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(account_id, domain) DO UPDATE SET
                status = excluded.status,
                created_date = COALESCE(excluded.created_date, domains.created_date),
                expiry_date = COALESCE(excluded.expiry_date, domains.expiry_date),
                nameservers = CASE WHEN excluded.nameservers != '[]' THEN excluded.nameservers ELSE domains.nameservers END,
                ns_fingerprint = CASE WHEN excluded.ns_fingerprint != '' THEN excluded.ns_fingerprint ELSE domains.ns_fingerprint END,
                auto_renew = COALESCE(excluded.auto_renew, domains.auto_renew),
                notes = COALESCE(excluded.notes, domains.notes),
                tags = COALESCE(excluded.tags, domains.tags),
                last_synced_at = excluded.last_synced_at
        """, params_batch)
    return len(params_batch)


# ==========================================
# NAMESERVER PROFILES & BULK ACTIONS
# ==========================================
def list_ns_profiles() -> List[Dict[str, Any]]:
    """Lists all unique nameserver sets detected across domains with domain counts."""
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT np.fingerprint, np.nameservers, np.label, np.updated_at,
                   COUNT(d.id) AS domain_count
            FROM ns_profiles np
            LEFT JOIN domains d ON d.ns_fingerprint = np.fingerprint
            GROUP BY np.fingerprint
            HAVING domain_count > 0 OR (np.label IS NOT NULL AND np.label != '')
            ORDER BY domain_count DESC, (CASE WHEN np.label IS NOT NULL AND np.label != '' THEN 0 ELSE 1 END) ASC
        """).fetchall()
        results = []
        for r in rows:
            ns_arr = [x.strip() for x in (r["nameservers"] or "").splitlines() if x.strip()]
            results.append({
                "fingerprint": r["fingerprint"],
                "nameservers": ns_arr,
                "label": r["label"] or "",
                "domain_count": r["domain_count"],
                "updated_at": r["updated_at"],
            })
        return results


def save_ns_profile_label(fingerprint: str, label: str) -> bool:
    """Saves a custom human-readable label (e.g. 'CF GC ASLI') for a nameserver fingerprint."""
    fp = (fingerprint or "").strip()
    if not fp:
        return False
    now = datetime.now().isoformat()
    with get_connection() as conn:
        cur = conn.execute(
            "UPDATE ns_profiles SET label = ?, updated_at = ? WHERE fingerprint = ?",
            ((label or "").strip(), now, fp),
        )
        return cur.rowcount > 0


def list_domains_missing_ns(account_id: Optional[int] = None, limit: int = 5000) -> List[Dict[str, Any]]:
    """Returns domains that currently have no nameservers stored (e.g. Namecheap or Manual)."""
    with get_connection() as conn:
        if account_id is not None:
            rows = conn.execute(
                "SELECT id, domain FROM domains WHERE account_id = ? AND (nameservers IS NULL OR nameservers = '' OR nameservers = '[]') LIMIT ?",
                (account_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, domain FROM domains WHERE nameservers IS NULL OR nameservers = '' OR nameservers = '[]' LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]


def update_domain_nameservers_batch(updates: List[Tuple[int, List[str]]]) -> int:
    """Batch updates nameservers & ns_fingerprint for domain IDs (used by DoH NS backfill)."""
    if not updates:
        return 0
    now = datetime.now().isoformat()
    ns_profiles_to_add: Dict[str, str] = {}
    rows_to_update = []
    for dom_id, raw_ns in updates:
        ns_list = normalize_ns_list(raw_ns)
        if not ns_list:
            continue
        fp, canonical = compute_ns_fingerprint(ns_list)
        if fp:
            ns_profiles_to_add[fp] = canonical
            rows_to_update.append((json.dumps(ns_list), fp, dom_id))
    if not rows_to_update:
        return 0
    with get_connection() as conn:
        if ns_profiles_to_add:
            conn.executemany(
                "INSERT OR IGNORE INTO ns_profiles (fingerprint, nameservers, label, updated_at) VALUES (?, ?, '', ?)",
                [(fp, can, now) for fp, can in ns_profiles_to_add.items()],
            )
        conn.executemany(
            "UPDATE domains SET nameservers = ?, ns_fingerprint = ? WHERE id = ?",
            rows_to_update,
        )
    return len(rows_to_update)


def bulk_set_wont_renew(domain_ids: List[int], wont_renew: bool) -> int:
    """Marks multiple domains as Drop (wont_renew=1) or Restore (wont_renew=0)."""
    clean_ids = [int(i) for i in domain_ids if str(i).isdigit()]
    if not clean_ids:
        return 0
    val = 1 if wont_renew else 0
    now = datetime.now().isoformat() if wont_renew else None
    updated = 0
    with get_connection() as conn:
        for i in range(0, len(clean_ids), 500):
            chunk = clean_ids[i:i + 500]
            ph = ",".join(["?"] * len(chunk))
            cur = conn.execute(
                f"UPDATE domains SET wont_renew = ?, wont_renew_at = ? WHERE id IN ({ph})",
                [val, now] + chunk,
            )
            updated += cur.rowcount
    return updated


def bulk_modify_tag(domain_ids: List[int], tag: str, action: str = "add") -> int:
    """Adds or removes a tag across multiple domains."""
    clean_ids = [int(i) for i in domain_ids if str(i).isdigit()]
    clean_tag = (tag or "").strip()
    if not clean_ids or not clean_tag:
        return 0
    updated = 0
    with get_connection() as conn:
        for i in range(0, len(clean_ids), 500):
            chunk = clean_ids[i:i + 500]
            ph = ",".join(["?"] * len(chunk))
            rows = conn.execute(f"SELECT id, tags FROM domains WHERE id IN ({ph})", chunk).fetchall()
            updates = []
            for r in rows:
                tags = [t.strip() for t in (r["tags"] or "").split(",") if t.strip()]
                if action == "remove":
                    tags = [t for t in tags if t.lower() != clean_tag.lower()]
                else:
                    if not any(t.lower() == clean_tag.lower() for t in tags):
                        tags.append(clean_tag)
                updates.append((", ".join(tags), r["id"]))
            conn.executemany("UPDATE domains SET tags = ? WHERE id = ?", updates)
            updated += len(updates)
    return updated


def toggle_wont_renew(domain_id: int, value: Optional[bool] = None) -> bool:
    now = datetime.now().isoformat()
    with get_connection() as conn:
        row = conn.execute("SELECT wont_renew FROM domains WHERE id = ?", (domain_id,)).fetchone()
        if not row:
            return False
        new_val = (1 if value else 0) if value is not None else (0 if row["wont_renew"] == 1 else 1)
        wont_at = now if new_val == 1 else None
        conn.execute(
            "UPDATE domains SET wont_renew = ?, wont_renew_at = ? WHERE id = ?",
            (new_val, wont_at, domain_id)
        )
        return True


def toggle_favorite(domain_id: int, value: Optional[bool] = None) -> bool:
    with get_connection() as conn:
        row = conn.execute("SELECT is_favorite FROM domains WHERE id = ?", (domain_id,)).fetchone()
        if not row:
            return False
        new_val = (1 if value else 0) if value is not None else (0 if row["is_favorite"] == 1 else 1)
        conn.execute("UPDATE domains SET is_favorite = ? WHERE id = ?", (new_val, domain_id))
        return True


def update_domain_details(domain_id: int, notes: str, tags: str) -> bool:
    with get_connection() as conn:
        conn.execute(
            "UPDATE domains SET notes = ?, tags = ? WHERE id = ?",
            (notes.strip(), tags.strip(), domain_id)
        )
        return True


def delete_domain(domain_id: int) -> bool:
    with get_connection() as conn:
        conn.execute("DELETE FROM domains WHERE id = ?", (domain_id,))
        return True


# ==========================================
# BULK SEARCH & MISSING DETECTION
# ==========================================
def bulk_search_missing(raw_domains: List[str]) -> Dict[str, Any]:
    """Compares an arbitrary list of domains against portfolio database.
    Identifies which domains are registered and which are MISSING.
    """
    cleaned_input = []
    for d in raw_domains:
        c = d.strip().lower()
        # strip protocol if present
        if "://" in c:
            c = c.split("://", 1)[1]
        c = c.split("/")[0].split(":")[0].strip()
        if c and c not in cleaned_input:
            cleaned_input.append(c)

    if not cleaned_input:
        return {"total_input": 0, "found": [], "missing": []}

    found_map = {}
    chunk_size = 500
    with get_connection() as conn:
        for i in range(0, len(cleaned_input), chunk_size):
            chunk = cleaned_input[i:i + chunk_size]
            placeholders = ",".join(["?"] * len(chunk))
            rows = conn.execute(f"""
                SELECT d.id, d.domain, d.expiry_date, d.status, d.nameservers,
                       d.wont_renew, r.name as registrar_name, ra.label as account_label
                FROM domains d
                LEFT JOIN registrars r ON r.code = d.registrar_code
                LEFT JOIN registrar_accounts ra ON ra.id = d.account_id
                WHERE d.domain IN ({placeholders})
            """, chunk).fetchall()
            for r in rows:
                found_map[r["domain"]] = dict(r)

    found_list = []
    missing_list = []

    for d in cleaned_input:
        if d in found_map:
            found_list.append(found_map[d])
        else:
            missing_list.append(d)

    return {
        "total_input": len(cleaned_input),
        "found_count": len(found_list),
        "missing_count": len(missing_list),
        "found": found_list,
        "missing": missing_list,
    }


# ==========================================
# REGISTRAR ACCOUNTS CRUD
# ==========================================
def list_accounts() -> List[Dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT ra.*, COALESCE(r.name, ra.registrar_code) as registrar_name,
                   (SELECT COUNT(*) FROM domains d WHERE d.account_id = ra.id) as actual_domain_count
            FROM registrar_accounts ra
            LEFT JOIN registrars r ON r.code = ra.registrar_code
            ORDER BY ra.id DESC
        """).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            item["api_key"] = decrypt_secret(item.get("api_key") or "")
            item["api_secret"] = decrypt_secret(item.get("api_secret") or "")
            results.append(item)
        return results


def list_accounts_public() -> List[Dict[str, Any]]:
    """Returns registrar accounts without sensitive API credentials for UI/cache exposure."""
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT ra.id, ra.registrar_code, ra.label, ra.status,
                   ra.last_checked_at, ra.last_error, ra.domain_count, ra.created_at,
                   (CASE WHEN (ra.api_key IS NOT NULL AND ra.api_key != '') OR (ra.api_secret IS NOT NULL AND ra.api_secret != '') THEN 1 ELSE 0 END) AS has_credentials,
                   COALESCE(r.name, ra.registrar_code) AS registrar_name,
                   (SELECT COUNT(*) FROM domains d WHERE d.account_id = ra.id) AS actual_domain_count
            FROM registrar_accounts ra
            LEFT JOIN registrars r ON r.code = ra.registrar_code
            ORDER BY ra.id DESC
        """).fetchall()
        return [dict(r) for r in rows]


def update_account_stats(
    account_id: int,
    domain_count: Optional[int] = None,
    status: Optional[str] = None,
    error: Optional[str] = None,
) -> bool:
    """Updates account sync timestamps, domain count, and operational status."""
    now = datetime.now().isoformat()
    with get_connection() as conn:
        sets = ["last_checked_at = ?"]
        params: List[Any] = [now]
        if domain_count is not None:
            sets.append("domain_count = ?")
            params.append(domain_count)
        if status:
            sets.append("status = ?")
            params.append(status)
        if error is not None:
            sets.append("last_error = ?")
            params.append(error)
        params.append(account_id)
        sql = f"UPDATE registrar_accounts SET {', '.join(sets)} WHERE id = ?"
        conn.execute(sql, params)
        return True


def get_cache_json_path() -> str:
    """Path to offline JSON snapshot of portfolio."""
    return os.path.join(DB_DIR, "portfolio_cache.json")


def sync_to_json_cache() -> bool:
    """Persists a complete JSON snapshot of portfolio domains and stats for zero-latency offline loading."""
    try:
        items, total = list_domains(limit=100000)
        stats = get_dashboard_stats()
        accounts = list_accounts_public()
        payload = {
            "stats": stats,
            "total_domains": total,
            "domains": items,
            "accounts": accounts,
            "updated_at": int(datetime.now().timestamp()),
            "last_synced": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        json_path = get_cache_json_path()
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        return True
    except Exception as e:
        logger.error(f"Error syncing portfolio to JSON cache: {e}")
        return False


def save_account(data: Dict[str, Any]) -> int:
    now = datetime.now().isoformat()
    enc_key = encrypt_secret(data.get("api_key") or "")
    enc_secret = encrypt_secret(data.get("api_secret") or "")
    with get_connection() as conn:
        acc_id = data.get("id")
        extra_json = json.dumps(data.get("extra", {}))

        if acc_id:
            conn.execute("""
                UPDATE registrar_accounts SET
                    registrar_code = ?,
                    label = ?,
                    api_key = ?,
                    api_secret = ?,
                    api_username = ?,
                    extra_json = ?,
                    status = COALESCE(?, status),
                    last_checked_at = COALESCE(?, last_checked_at),
                    last_error = ?
                WHERE id = ?
            """, (
                data["registrar_code"],
                data["label"],
                enc_key,
                enc_secret,
                data.get("api_username", ""),
                extra_json,
                data.get("status"),
                data.get("last_checked_at"),
                data.get("last_error"),
                acc_id
            ))
            return acc_id
        else:
            cur = conn.execute("""
                INSERT INTO registrar_accounts (
                    registrar_code, label, api_key, api_secret, api_username,
                    extra_json, status, last_checked_at, last_error, domain_count, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """, (
                data["registrar_code"],
                data["label"],
                enc_key,
                enc_secret,
                data.get("api_username", ""),
                extra_json,
                data.get("status", "unknown"),
                data.get("last_checked_at"),
                data.get("last_error"),
                now
            ))
            return cur.lastrowid


def delete_account(account_id: int) -> bool:
    with get_connection() as conn:
        conn.execute("DELETE FROM domains WHERE account_id = ?", (account_id,))
        conn.execute("DELETE FROM registrar_accounts WHERE id = ?", (account_id,))
        return True


def get_account_by_id(account_id: int) -> Optional[Dict[str, Any]]:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM registrar_accounts WHERE id = ?", (account_id,)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["api_key"] = decrypt_secret(item.get("api_key") or "")
        item["api_secret"] = decrypt_secret(item.get("api_secret") or "")
        return item


# Auto-initialize database on module import
init_db()

