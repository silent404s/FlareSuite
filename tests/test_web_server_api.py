"""Live Localhost HTTP Security & API Regression Tests (AUD-01, AUD-02, AUD-06, AUD-08, AUD-13)."""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer
import pytest

from web.server import FlareSuiteWebHandler, init_session_from_config, _csv_safe


@pytest.fixture(scope="module")
def live_server_port():
    init_session_from_config()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FlareSuiteWebHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield port
    srv.shutdown()
    srv.server_close()


def _http_req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    resp_hdrs = dict(resp.getheaders())
    conn.close()
    return resp.status, resp_hdrs, raw


def test_accounts_no_plaintext_secret_and_security_headers(live_server_port):
    st, hdrs, raw = _http_req(live_server_port, "GET", "/api/accounts")
    assert st == 200
    data = json.loads(raw)
    assert data["settings"]["captcha_api_key"] == ""
    assert hdrs.get("Access-Control-Allow-Origin") != "*"
    assert hdrs.get("X-Content-Type-Options") == "nosniff"
    assert hdrs.get("X-Frame-Options") == "DENY"


def test_cross_origin_post_blocked_and_settings_redacted(live_server_port):
    st_evil, _, _ = _http_req(
        live_server_port, "POST", "/api/settings/save", body={}, headers={"Origin": "https://evil.example.com"}
    )
    assert st_evil == 403

    st_ok, _, raw = _http_req(
        live_server_port, "POST", "/api/settings/save", body={}, headers={"Origin": f"http://localhost:{live_server_port}"}
    )
    assert st_ok == 200
    assert "api_profiles" not in json.loads(raw).get("settings", {})


def test_path_traversal_and_directory_listing_blocked(live_server_port):
    st_trav, _, _ = _http_req(live_server_port, "GET", "/css/../server.py")
    assert st_trav == 404

    st_dir, _, _ = _http_req(live_server_port, "GET", "/css/")
    assert st_dir in (403, 404)

    st_css, _, _ = _http_req(live_server_port, "GET", "/css/style.css")
    assert st_css == 200


def test_malformed_query_params_do_not_crash(live_server_port):
    st, _, _ = _http_req(live_server_port, "GET", "/api/portfolio/domains?limit=notanint&offset=bad")
    assert st == 200


def test_checker_single_blocks_ssrf(live_server_port):
    st, _, raw = _http_req(
        live_server_port, "POST", "/api/checker/single", body={"url": f"http://127.0.0.1:{live_server_port}/api/status"}
    )
    assert st == 200
    assert json.loads(raw).get("redirect_type") == "error"


@pytest.mark.parametrize("raw_val", ["=SUM(A1:A2)", "+1+1", "-2", "@CMD", "\tfoo"])
def test_csv_safe_neutralizes_formula_injection(raw_val):
    assert _csv_safe(raw_val).startswith("'")


def test_csp_header_and_csrf_post_guards(live_server_port):
    st, hdrs, _ = _http_req(live_server_port, "GET", "/api/accounts")
    assert st == 200
    assert "Content-Security-Policy" in hdrs
    assert "frame-ancestors 'none'" in hdrs["Content-Security-Policy"]

    # Cross-site Sec-Fetch-Site must be rejected
    st_cross, _, _ = _http_req(
        live_server_port, "POST", "/api/settings/save", body={}, headers={"Sec-Fetch-Site": "cross-site"}
    )
    assert st_cross == 403

    # Simple form text/plain POST must be rejected (CSRF guard)
    conn = http.client.HTTPConnection("127.0.0.1", live_server_port, timeout=5)
    conn.request("POST", "/api/settings/save", body=b"{}", headers={"Content-Type": "text/plain"})
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 403


def test_pilot_bulk_endpoints_enforce_max_items_limit(live_server_port):
    oversized = [{"subdomain": f"s{i}.example.com", "ip": "1.1.1.1"} for i in range(1005)]
    st_sub, _, _ = _http_req(live_server_port, "POST", "/api/pilot/subdomains", body={"items": oversized})
    assert st_sub == 400

    oversized_doms = [f"d{i}.example.com" for i in range(1005)]
    st_chk, _, _ = _http_req(live_server_port, "POST", "/api/pilot/check-ip", body={"domains": oversized_doms})
    assert st_chk == 400


def test_registrar_base_redacts_sensitive_query_params():
    from src.portfolio.registrars.base import BaseRegistrar
    leaked = "URLError: https://api.namecheap.com/xml.response?ApiUser=u&ApiKey=SUPERSECRET123&UserName=u"
    cleaned = BaseRegistrar._redact_secrets(leaked)
    assert "SUPERSECRET123" not in cleaned
    assert "ApiKey=***REDACTED***" in cleaned


def test_system_update_status_endpoint_contract(live_server_port, monkeypatch):
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(OSError("offline test")))
    st, _, raw = _http_req(live_server_port, "GET", "/api/system/update-status?force=1")
    assert st == 200
    data = json.loads(raw)
    assert "local_version" in data
    assert "grace_days_left" in data
    assert "force_update" in data
    assert isinstance(data.get("changelog"), list)


def test_delete_matching_redirects_reports_and_deletes_foreign_rule(monkeypatch):
    from src.cloudflare import redirects as rd

    class DummyRule:
        id = "r1"
        description = "Redirect"
        expression = 'http.host eq "movilfrit.com"'
        destination_url = "https://example.org"
        status_code = 301
        enabled = True

    deleted_ids = []
    monkeypatch.setattr(rd, "get_zone_redirect_ruleset", lambda zid, account_id=None: ("rs1", [DummyRule()]))
    monkeypatch.setattr(
        rd,
        "delete_redirect_rule",
        lambda zone_id, ruleset_id, rule_id, account_id=None, allow_non_flaresuite=False: deleted_ids.append(
            (rule_id, allow_non_flaresuite)
        ),
    )

    res_safe = rd.delete_matching_redirects_for_domain(
        zone_id="z1", source_domain="movilfrit.com", account_id="acc1", allow_non_flaresuite=False, return_details=True
    )
    assert res_safe["deleted"] == 0
    assert len(res_safe["foreign_rules"]) == 1
    assert res_safe["foreign_rules"][0]["description"] == "Redirect"
    assert deleted_ids == []

    res_force = rd.delete_matching_redirects_for_domain(
        zone_id="z1", source_domain="movilfrit.com", account_id="acc1", allow_non_flaresuite=True, return_details=True
    )
    assert res_force["deleted"] == 1
    assert res_force["foreign_rules"] == []
    assert deleted_ids == [("r1", True)]
