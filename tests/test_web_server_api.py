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
