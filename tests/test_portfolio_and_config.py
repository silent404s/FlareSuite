"""Automated Portfolio DB, Config Atomicity & Registrar Tests (AUD-01, AUD-04, AUD-10, AUD-11, AUD-12)."""

import os
import sqlite3
import pytest

from src import config_manager
from src.portfolio import db as portfolio_db
from src.portfolio.registrars.namebright import NameBrightRegistrar


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_file = str(tmp_path / "test_portfolio.db")
    monkeypatch.setattr(portfolio_db, "DB_DIR", str(tmp_path))
    monkeypatch.setattr(portfolio_db, "DB_PATH", db_file)
    portfolio_db.init_db()
    return db_file


def test_atomic_write_text(tmp_path):
    """AUD-10: _atomic_write_text must write cleanly without leaving temp files."""
    target = tmp_path / "cfg.json"
    config_manager._atomic_write_text(target, '{"ok": true}')
    assert target.read_text(encoding="utf-8") == '{"ok": true}'
    leftovers = [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_sqlite_connection_closes_after_context(isolated_db):
    """AUD-12: get_connection() must close the SQLite connection on exit."""
    with portfolio_db.get_connection() as conn:
        assert conn.execute("SELECT 1").fetchone()[0] == 1
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")


def test_upsert_domain_preserves_notes_tags_and_null_account(isolated_db):
    """AUD-11: upsert_domain must store notes/tags and coerce account_id=None to 0."""
    did = portfolio_db.upsert_domain({
        "domain": "example-note.com",
        "account_id": None,
        "registrar_code": "manual",
        "notes": "Klien's primary site",
        "tags": "money,tier1",
    })
    assert did > 0
    items, total = portfolio_db.list_domains(search="example-note.com")
    assert total == 1
    assert items[0]["notes"] == "Klien's primary site"
    assert items[0]["tags"] == "money,tier1"


def test_toggle_wont_renew_and_favorite_two_args(isolated_db):
    """AUD-04: toggle_wont_renew and toggle_favorite must accept explicit boolean 2nd arg."""
    did = portfolio_db.upsert_domain({"domain": "toggle-test.com", "account_id": 0, "registrar_code": "manual"})
    assert portfolio_db.toggle_wont_renew(did, True) is True
    assert portfolio_db.toggle_favorite(did, True) is True
    items, _ = portfolio_db.list_domains(search="toggle-test.com")
    assert items[0]["wont_renew"] == 1
    assert items[0]["is_favorite"] == 1


def test_upsert_domains_batch_and_chunked_bulk_search(isolated_db):
    """AUD-12: Batch upsert and >999 domain bulk search must succeed without SQLite variable limit error."""
    batch = [
        {"domain": f"dom{i}.com", "account_id": 0, "registrar_code": "manual", "notes": "batch", "tags": "t"}
        for i in range(30)
    ]
    assert portfolio_db.upsert_domains_batch(batch) == 30

    query_list = [f"missing{i}.com" for i in range(1100)] + ["dom0.com", "dom29.com"]
    res = portfolio_db.bulk_search_missing(query_list)
    assert res["found_count"] == 2
    assert res["missing_count"] == 1100


def test_list_accounts_public_redacts_secrets(isolated_db):
    """AUD-01: list_accounts_public must not expose api_key or api_secret."""
    portfolio_db.save_account({
        "registrar_code": "godaddy",
        "label": "GD Main",
        "api_key": "SUPER_SECRET_KEY",
        "api_secret": "SUPER_SECRET_VAL",
    })
    pub = portfolio_db.list_accounts_public()
    assert len(pub) == 1
    assert "api_key" not in pub[0]
    assert "api_secret" not in pub[0]
    assert pub[0]["has_credentials"] == 1


def test_namebright_oauth_uses_form_urlencoded():
    """AUD-11: NameBright OAuth2 token request must send form-urlencoded string, not dict/JSON."""
    captured = {}

    class MockNB(NameBrightRegistrar):
        def http(self, method, url, query=None, headers=None, body=None, is_json=False, timeout=30):
            captured["body"] = body
            captured["content_type"] = (headers or {}).get("Content-Type")
            return {"status": 200, "data": {"access_token": "nb_tok"}, "body": "", "error": None}

    nb = MockNB({"api_key": "my_client", "api_secret": "my_secret"})
    tok, err = nb._get_token()
    assert tok == "nb_tok"
    assert err is None
    assert isinstance(captured["body"], str)
    assert "grant_type=client_credentials" in captured["body"]
    assert captured["content_type"] == "application/x-www-form-urlencoded"


def test_dpapi_encrypt_decrypt_roundtrip_and_idempotency():
    """AUD-07: DPAPI encrypt/decrypt must round-trip and be idempotent on Windows."""
    from src.security.crypto import encrypt_secret, decrypt_secret, is_encrypted
    raw = "cf_token_test_1234567890"
    enc = encrypt_secret(raw)
    assert is_encrypted(enc)
    assert raw not in enc
    assert encrypt_secret(enc) == enc  # Idempotent
    assert decrypt_secret(enc) == raw
    assert decrypt_secret("legacy_plain") == "legacy_plain"


def test_config_and_db_encrypt_secrets_at_rest(tmp_path, monkeypatch, isolated_db):
    """AUD-07: config.json and portfolio.db must store encrypted dpapi: values on disk
    while returning decrypted values in memory.
    """
    import json
    cfg_path = tmp_path / "config.json"
    monkeypatch.setattr(config_manager, "get_config_path", lambda: cfg_path)

    # Write legacy plaintext config and verify transparent auto-migration on load_config()
    cfg_path.write_text(json.dumps({
        "captcha_api_key": "cap_plain_secret",
        "api_profiles": {
            "TestAcc": {"auth_method": "token", "api_token": "cf_plain_token_xyz", "global_api_key": "", "email": ""}
        },
        "current_profile": "TestAcc",
    }), encoding="utf-8")

    loaded = config_manager.load_config()
    assert loaded["captcha_api_key"] == "cap_plain_secret"
    assert loaded["api_profiles"]["TestAcc"]["api_token"] == "cf_plain_token_xyz"

    # Raw file on disk must now be DPAPI-encrypted
    raw_disk = cfg_path.read_text(encoding="utf-8")
    assert "cap_plain_secret" not in raw_disk
    assert "cf_plain_token_xyz" not in raw_disk
    assert "dpapi:" in raw_disk

    # Registrar account in SQLite must be encrypted on disk and decrypted on read
    acc_id = portfolio_db.save_account({
        "registrar_code": "godaddy",
        "label": "GD Enc Test",
        "api_key": "gd_key_plain",
        "api_secret": "gd_sec_plain",
    })
    with portfolio_db.get_connection() as conn:
        row = conn.execute("SELECT api_key, api_secret FROM registrar_accounts WHERE id = ?", (acc_id,)).fetchone()
        assert row["api_key"].startswith("dpapi:")
        assert row["api_secret"].startswith("dpapi:")
        assert "gd_key_plain" not in row["api_key"]

    acc = portfolio_db.get_account_by_id(acc_id)
    assert acc["api_key"] == "gd_key_plain"
    assert acc["api_secret"] == "gd_sec_plain"


def test_ns_profiles_expired_desc_and_bulk_actions(isolated_db):
    """Verify NS alias profiles, expired DESC sorting (newest -> oldest), 60-day buckets, and bulk actions."""
    from datetime import date, timedelta
    today = date.today()
    d_old_exp = (today - timedelta(days=30)).isoformat()
    d_new_exp = (today - timedelta(days=2)).isoformat()
    d_today = today.isoformat()
    d_45 = (today + timedelta(days=45)).isoformat()

    id1 = portfolio_db.upsert_domain({
        "domain": "old-exp.com", "account_id": 1, "registrar_code": "godaddy",
        "expiry_date": d_old_exp, "nameservers": ["ns1.cf.com", "ns2.cf.com"],
    })
    id2 = portfolio_db.upsert_domain({
        "domain": "new-exp.com", "account_id": 1, "registrar_code": "godaddy",
        "expiry_date": d_new_exp, "nameservers": ["ns2.cf.com", "ns1.cf.com"],
    })
    id3 = portfolio_db.upsert_domain({
        "domain": "today-exp.com", "account_id": 2, "registrar_code": "namecheap",
        "expiry_date": d_today, "nameservers": [],
    })
    id4 = portfolio_db.upsert_domain({
        "domain": "future-45.com", "account_id": 2, "registrar_code": "namecheap",
        "expiry_date": d_45, "nameservers": [],
    })

    # 1. Expired filter MUST sort newest expired first -> oldest expired (DESC)
    exp_items, exp_total = portfolio_db.list_domains(filter_type="expired")
    assert exp_total == 2
    assert [x["domain"] for x in exp_items] == ["new-exp.com", "old-exp.com"]

    # 2. Today and 60-day filters
    today_items, today_total = portfolio_db.list_domains(filter_type="today")
    assert today_total == 1 and today_items[0]["domain"] == "today-exp.com"
    d60_items, d60_total = portfolio_db.list_domains(filter_type="exp60")
    assert d60_total == 2

    # 3. NS Profile fingerprinting & custom CF alias label
    profiles = portfolio_db.list_ns_profiles()
    assert len(profiles) == 1
    assert profiles[0]["domain_count"] == 2
    fp = profiles[0]["fingerprint"]
    assert portfolio_db.save_ns_profile_label(fp, "CF GC ASLI") is True

    ns_items, ns_total = portfolio_db.list_domains(ns_fingerprint=fp)
    assert ns_total == 2
    assert all(x["ns_label"] == "CF GC ASLI" for x in ns_items)

    # 4. Missing NS detection & batch NS update
    missing = portfolio_db.list_domains_missing_ns()
    assert len(missing) == 2
    updated_ns = portfolio_db.update_domain_nameservers_batch([(id3, ["anna.ns.cloudflare.com", "bob.ns.cloudflare.com"])])
    assert updated_ns == 1
    assert len(portfolio_db.list_domains_missing_ns()) == 1

    # 5. Bulk tag & bulk Drop / Restore
    assert portfolio_db.bulk_modify_tag([id3, id4], "tier1", action="add") == 2
    assert portfolio_db.bulk_set_wont_renew([id3, id4], True) == 2
    drop_items, drop_total = portfolio_db.list_domains(filter_type="wont_renew")
    assert drop_total == 2
    assert portfolio_db.bulk_set_wont_renew([id3], False) == 1
    assert portfolio_db.bulk_modify_tag([id3], "tier1", action="remove") == 1
