"""
Excel and CSV Importer Engine for Domain Portfolio.
Specialized for Gname domain export files (.xlsx, .csv) and multi-registrar backups.
Supports both English and Chinese column headers used by Gname.
"""

import io
import re
import csv
import json
import logging
from datetime import datetime, date
from typing import Dict, Any, List, Optional, Tuple

import openpyxl

from . import db as portfolio_db

logger = logging.getLogger("ExcelImporter")

# Regular expression to identify valid domain names
DOMAIN_REGEX = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$')

# Column synonyms (case-insensitive) for multilingual matching
COL_SYNONYMS = {
    "domain": [
        "domain", "domain name", "domainname", "nama domain", "域名", "域名名称",
        "domain_name", "url", "host"
    ],
    "created_date": [
        "created", "created_date", "creation date", "registration date", "reg date",
        "reg_date", "create date", "create_date", "注册时间", "创建时间", "注册日期",
        "tanggal daftar", "regdate"
    ],
    "expiry_date": [
        "expiry", "expiry_date", "expiration date", "expire date", "exp_date",
        "expire_date", "expires", "到期时间", "过期时间", "到期日期", "tanggal expired",
        "tanggal kadaluarsa", "expdate"
    ],
    "nameservers": [
        "nameservers", "nameserver", "dns", "ns", "dns服务器", "域名服务器",
        "name_servers", "dns1", "dns 1"
    ],
    "status": [
        "status", "state", "domain status", "状态", "域名状态", "status domain"
    ],
    "auto_renew": [
        "auto renew", "auto_renew", "autorenew", "自动续费", "perpanjang otomatis"
    ],
}


def normalize_date_string(val: Any) -> Optional[str]:
    """Converts various date representations (datetime, date, str) to YYYY-MM-DD."""
    if val is None:
        return None

    if isinstance(val, (datetime, date)):
        return val.strftime("%Y-%m-%d")

    s = str(val).strip()
    if not s or s.lower() in ("none", "null", "0000-00-00", "0000-00-00 00:00:00", "-"):
        return None

    # Try common formats: YYYY-MM-DD, YYYY/MM/DD, DD-MM-YYYY, DD/MM/YYYY
    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d",
        "%d-%m-%Y",
        "%d/%m/%Y",
        "%m/%d/%Y",
        "%Y.%m.%d",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(s[:19], fmt)
            return dt.strftime("%Y-%m-%d")
        except ValueError:
            continue

    # Regex fallback for YYYY-MM-DD anywhere in string
    m = re.search(r'(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})', s)
    if m:
        try:
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            return f"{y:04d}-{mo:02d}-{d:02d}"
        except Exception:
            pass

    return None


def clean_nameservers(val: Any) -> List[str]:
    """Parses nameservers from list, comma/semicolon/newline-delimited string."""
    if not val:
        return []
    if isinstance(val, list):
        return [str(x).strip().rstrip('.').lower() for x in val if str(x).strip()]

    s = str(val).replace("\r", " ").replace("\n", " ").replace(";", ",").replace("|", ",")
    items = [x.strip().rstrip('.').lower() for x in s.split(",") if x.strip()]
    return list(dict.fromkeys(items))  # preserve order & unique


def parse_boolean(val: Any) -> Optional[bool]:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "y", "开启", "是", "on", "active"):
        return True
    if s in ("0", "false", "no", "n", "关闭", "否", "off", "inactive"):
        return False
    return None


def match_header_column(header_cell: str) -> Optional[str]:
    """Matches a header cell to one of our target field keys."""
    if not header_cell:
        return None
    clean = str(header_cell).strip().lower()
    for field_key, synonyms in COL_SYNONYMS.items():
        if clean in synonyms:
            return field_key
        for syn in synonyms:
            if syn in clean:
                return field_key
    return None


def parse_excel_bytes(file_bytes: bytes) -> List[Dict[str, Any]]:
    """Parses .xlsx file bytes using openpyxl and returns normalized rows."""
    wb = openpyxl.load_workbook(io.BytesIO(file_bytes), data_only=True, read_only=True)
    try:
        sheet = wb.active
        rows = list(sheet.iter_rows(values_only=True))
    finally:
        wb.close()
    if not rows:
        return []

    # Find the header row (typically row 0, or scan up to first 5 rows)
    header_idx = -1
    col_mapping = {}  # {col_idx: field_key}

    for r_idx in range(min(5, len(rows))):
        row = rows[r_idx]
        mapping = {}
        for c_idx, cell in enumerate(row):
            if cell is not None:
                matched_field = match_header_column(str(cell))
                if matched_field:
                    mapping[c_idx] = matched_field
        if "domain" in mapping.values():
            header_idx = r_idx
            col_mapping = mapping
            break

    parsed_items: List[Dict[str, Any]] = []

    if header_idx != -1 and "domain" in col_mapping.values():
        # Structured header-based extraction
        for r_idx in range(header_idx + 1, len(rows)):
            row = rows[r_idx]
            if not row:
                continue

            item = {}
            for c_idx, field_key in col_mapping.items():
                if c_idx < len(row):
                    item[field_key] = row[c_idx]

            raw_domain = str(item.get("domain") or "").strip().lower()
            if not raw_domain or not DOMAIN_REGEX.match(raw_domain):
                # Check if cell has protocol or path
                m = re.search(r'([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})?)', raw_domain)
                if m:
                    raw_domain = m.group(1).lower()
                else:
                    continue

            parsed_items.append({
                "domain": raw_domain,
                "created_date": normalize_date_string(item.get("created_date")),
                "expiry_date": normalize_date_string(item.get("expiry_date")),
                "nameservers": clean_nameservers(item.get("nameservers")),
                "status": str(item.get("status") or "ACTIVE").strip().upper(),
                "auto_renew": parse_boolean(item.get("auto_renew")),
            })
    else:
        # Fallback: Header-less scan for any cell containing a valid domain name
        for row in rows:
            for cell in row:
                if cell:
                    s = str(cell).strip().lower()
                    m = DOMAIN_REGEX.match(s)
                    if m:
                        parsed_items.append({
                            "domain": s,
                            "created_date": None,
                            "expiry_date": None,
                            "nameservers": [],
                            "status": "ACTIVE",
                            "auto_renew": None,
                        })

    return parsed_items


def parse_csv_bytes(file_bytes: bytes) -> List[Dict[str, Any]]:
    """Parses .csv file bytes with auto encoding detection (utf-8, gbk, latin-1)."""
    text = ""
    for enc in ("utf-8-sig", "utf-8", "gbk", "latin-1", "cp1252"):
        try:
            text = file_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue

    if not text:
        return []

    # Detect delimiter
    sample = text[:2048]
    delimiter = ","
    if "\t" in sample and sample.count("\t") > sample.count(","):
        delimiter = "\t"
    elif ";" in sample and sample.count(";") > sample.count(","):
        delimiter = ";"

    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows = list(reader)
    if not rows:
        return []

    # Find header row
    header_idx = -1
    col_mapping = {}

    for r_idx in range(min(5, len(rows))):
        row = rows[r_idx]
        mapping = {}
        for c_idx, cell in enumerate(row):
            matched = match_header_column(cell)
            if matched:
                mapping[c_idx] = matched
        if "domain" in mapping.values():
            header_idx = r_idx
            col_mapping = mapping
            break

    parsed_items: List[Dict[str, Any]] = []

    if header_idx != -1 and "domain" in col_mapping.values():
        for r_idx in range(header_idx + 1, len(rows)):
            row = rows[r_idx]
            if not row:
                continue
            item = {}
            for c_idx, field_key in col_mapping.items():
                if c_idx < len(row):
                    item[field_key] = row[c_idx]

            raw_domain = str(item.get("domain") or "").strip().lower()
            if not raw_domain or not DOMAIN_REGEX.match(raw_domain):
                m = re.search(r'([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})?)', raw_domain)
                if m:
                    raw_domain = m.group(1).lower()
                else:
                    continue

            parsed_items.append({
                "domain": raw_domain,
                "created_date": normalize_date_string(item.get("created_date")),
                "expiry_date": normalize_date_string(item.get("expiry_date")),
                "nameservers": clean_nameservers(item.get("nameservers")),
                "status": str(item.get("status") or "ACTIVE").strip().upper(),
                "auto_renew": parse_boolean(item.get("auto_renew")),
            })
    else:
        # Fallback text regex
        domain_pattern = re.compile(r'([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})?)')
        for row in rows:
            for cell in row:
                matches = domain_pattern.findall(str(cell))
                for m in matches:
                    clean = m.strip().lower()
                    if clean and not any(p["domain"] == clean for p in parsed_items):
                        parsed_items.append({
                            "domain": clean,
                            "created_date": None,
                            "expiry_date": None,
                            "nameservers": [],
                            "status": "ACTIVE",
                            "auto_renew": None,
                        })

    return parsed_items


def import_excel_or_csv_file(
    file_bytes: bytes,
    filename: str,
    registrar_code: str = "gname",
    account_id: Optional[int] = None,
    notes: str = "",
    tags: str = "",
) -> Dict[str, Any]:
    """High-level function: parses uploaded file and upserts domains into portfolio.db."""
    fn_lower = filename.lower()
    if fn_lower.endswith((".xlsx", ".xlsm", ".xltx")):
        items = parse_excel_bytes(file_bytes)
    else:
        items = parse_csv_bytes(file_bytes)

    if not items:
        return {
            "success": False,
            "total_found": 0,
            "imported": 0,
            "error": "Tidak ada domain yang ditemukan dalam file yang diunggah. Pastikan file berisi kolom Domain.",
        }

    # If no account_id specified, find or create an account for this registrar
    target_acc_id = account_id
    if not target_acc_id:
        existing_accs = portfolio_db.list_accounts()
        for a in existing_accs:
            if a.get("registrar_code") == registrar_code:
                target_acc_id = a.get("id")
                break

        if not target_acc_id:
            # Create a default manual account for Gname or specified registrar
            reg_label = "Gname (Manual Upload)" if registrar_code == "gname" else f"{registrar_code.capitalize()} Account"
            target_acc_id = portfolio_db.save_account({
                "registrar_code": registrar_code,
                "label": reg_label,
                "api_key": "",
                "api_secret": "",
                "status": "active",
            })

    batch_payloads = [
        {
            "domain": d["domain"],
            "registrar_code": registrar_code,
            "account_id": target_acc_id or 0,
            "status": d.get("status") or "ACTIVE",
            "created_date": d.get("created_date"),
            "expiry_date": d.get("expiry_date"),
            "nameservers": d.get("nameservers", []),
            "auto_renew": d.get("auto_renew"),
            "notes": notes,
            "tags": tags,
        }
        for d in items
    ]
    imported_count = portfolio_db.upsert_domains_batch(batch_payloads)

    # Update account domain count and last_checked_at
    if target_acc_id:
        portfolio_db.update_account_stats(
            target_acc_id,
            domain_count=imported_count,
            status="active"
        )

    # Sync snapshot to JSON cache for fast fallback
    portfolio_db.sync_to_json_cache()

    return {
        "success": True,
        "filename": filename,
        "registrar_code": registrar_code,
        "account_id": target_acc_id,
        "total_found": len(items),
        "imported": imported_count,
        "message": f"Berhasil memproses {imported_count} domain dari file {filename} ke portofolio.",
        "sample_domains": [d["domain"] for d in items[:10]],
    }
