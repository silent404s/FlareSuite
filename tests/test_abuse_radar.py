"""Unit & API Regression Tests for Abuse Radar (Registrar, NS Provider & Hosting Detection)."""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer
import pytest

from src.abuse.directory import match_registrar_abuse, match_ns_provider, match_hosting_provider
from src.abuse import engine as abuse_engine
from web.server import FlareSuiteWebHandler, init_session_from_config


def test_directory_matches_registrar_ns_and_hosting():
    reg = match_registrar_abuse("Namecheap, Inc.", "1068")
    assert reg is not None
    assert reg["name"] == "Namecheap"
    assert "namecheap.com" in reg["form_url"]

    ns_cf = match_ns_provider(["bill.ns.cloudflare.com", "pat.ns.cloudflare.com"])
    assert ns_cf is not None
    assert ns_cf["is_cloudflare"] is True
    assert "abuse.cloudflare.com" in ns_cf["form_url"]

    ns_do = match_ns_provider(["ns1.digitalocean.com", "ns2.digitalocean.com"])
    assert ns_do is not None
    assert "DigitalOcean" in ns_do["name"]

    hst_vultr = match_hosting_provider("The Constant Company, LLC", "CHOOPA")
    assert hst_vultr is not None
    assert "Vultr" in hst_vultr["name"]
    assert "vultr.com" in hst_vultr["form_url"]


def test_lookup_domain_abuse_extracts_registrar_ns_and_hosting(monkeypatch):
    class DummyResp:
        def __init__(self, status_code, payload, headers=None):
            self.status_code = status_code
            self._payload = payload
            self.headers = headers or {}

        def json(self):
            return self._payload

    class DummyClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, **kw):
            if "type=NS" in url:
                return DummyResp(200, {"Answer": [{"type": 2, "data": "bill.ns.cloudflare.com."}]})
            if "type=A" in url:
                return DummyResp(200, {"Answer": [{"type": 1, "data": "159.65.10.20"}]})
            if "rdap.org/domain/" in url:
                return DummyResp(200, {
                    "events": [{"eventAction": "registration", "eventDate": "2026-12-01T10:00:00Z"}],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "publicIds": [{"type": "IANA Registrar ID", "identifier": "146"}],
                            "vcardArray": ["vcard", [["fn", {}, "text", "GoDaddy.com, LLC"]]],
                            "entities": [
                                {
                                    "roles": ["abuse"],
                                    "vcardArray": ["vcard", [["email", {}, "text", "abuse@godaddy.com"]]],
                                }
                            ],
                        }
                    ],
                })
            if "rdap.org/ip/159.65.10.20" in url:
                return DummyResp(200, {
                    "name": "DIGITALOCEAN-159-65",
                    "country": "SG",
                    "cidr0_cidrs": [{"v4prefix": "159.65.0.0", "length": 16}],
                    "entities": [
                        {
                            "roles": ["registrant"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "DigitalOcean, LLC"]]],
                        },
                        {
                            "roles": ["abuse"],
                            "vcardArray": ["vcard", [["email", {}, "text", "abuse@digitalocean.com"]]],
                        },
                    ],
                })
            return DummyResp(404, {})

    abuse_engine._IP_RDAP_CACHE.clear()
    monkeypatch.setattr(abuse_engine.httpx, "Client", DummyClient)
    monkeypatch.setattr(abuse_engine.socket, "getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 0))])

    res = abuse_engine.lookup_domain_abuse("https://login.phish-brand.com/promo")
    assert res["domain"] == "login.phish-brand.com"
    assert res["root_domain"] == "phish-brand.com"
    assert res["registered_at"] == "01/12/2026"
    assert res["registrar"]["name"] == "GoDaddy.com, LLC"
    assert res["registrar"]["iana_id"] == "146"
    assert "godaddy.com" in res["registrar"]["form_url"]
    assert res["ns_provider"]["name"] == "Cloudflare DNS"
    assert res["ns_provider"]["is_cloudflare"] is True
    assert res["hosting"]["provider_name"] == "DigitalOcean"
    assert res["hosting"]["ip"] == "159.65.10.20"
    assert res["hosting"]["abuse_email"] == "abuse@digitalocean.com"
    assert "digitalocean.com" in res["hosting"]["form_url"]
    assert res["uses_cloudflare"] is True


def test_abuse_api_bulk_limit_and_status_contract():
    init_session_from_config()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FlareSuiteWebHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        # 1. Oversized bulk payload must return 400
        oversized = [f"phish{i}.example.com" for i in range(1005)]
        conn.request("POST", "/api/abuse/start", body=json.dumps({"domains": oversized}).encode("utf-8"), headers={"Content-Type": "application/json"})
        r1 = conn.getresponse()
        r1.read()
        assert r1.status == 400

        # 2. Status endpoint returns valid schema
        conn.request("GET", "/api/abuse/status")
        r2 = conn.getresponse()
        data = json.loads(r2.read().decode("utf-8"))
        assert r2.status == 200
        assert "status" in data and "results" in data and "browser_links" in data

        # 3. Export CSV returns 200 text/csv
        conn.request("GET", "/api/abuse/export")
        r3 = conn.getresponse()
        csv_body = r3.read().decode("utf-8")
        assert r3.status == 200
        assert "Penyedia NS" in csv_body and "Hosting / Server" in csv_body
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_clean_target_domain_rejects_query_and_path_injection():
    assert abuse_engine.clean_target_domain("evil.com&type=TXT") == ""
    assert abuse_engine.clean_target_domain("evil.com%2f..%2fip") == ""
    assert abuse_engine.clean_target_domain("https://www.Phish-Brand.com/login") == "phish-brand.com"


def test_safe_https_get_blocks_ssrf_redirect_to_loopback(monkeypatch):
    class DummyResp:
        def __init__(self, status_code, headers=None):
            self.status_code = status_code
            self.headers = headers or {}

    class DummyClient:
        def get(self, url, **kw):
            if "rdap.org" in url:
                return DummyResp(302, {"location": "https://127.0.0.1:5080/api/accounts"})
            raise AssertionError("Should never follow redirect to loopback IP!")

    def fake_getaddrinfo(host, *a, **kw):
        if host == "127.0.0.1":
            return [(2, 1, 6, "", ("127.0.0.1", 0))]
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(abuse_engine.socket, "getaddrinfo", fake_getaddrinfo)
    resp = abuse_engine._safe_https_get(DummyClient(), "https://rdap.org/domain/example.com", {})
    assert resp is None


def test_ip_rdap_does_not_poison_cache_on_transient_error(monkeypatch):
    class DummyResp:
        status_code = 429
        headers = {}

    class DummyClient:
        def get(self, url, **kw):
            return DummyResp()

    abuse_engine._IP_RDAP_CACHE.clear()
    monkeypatch.setattr(abuse_engine.socket, "getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 0))])
    res = abuse_engine._lookup_ip_rdap(DummyClient(), "159.65.10.99")
    assert res["provider_name"] == ""
    assert "159.65.10.99" not in abuse_engine._IP_RDAP_CACHE


def test_supervisor_reset_prevents_stale_worker_overwrite():
    sup = abuse_engine.AbuseRadarSupervisor()
    with sup._lock:
        sup._run_seq = 5
        sup._slots = [{"domain": "old.com"}]
        sup._state["status"] = "running"
    sup.reset()
    st = sup.get_status()
    assert sup._run_seq == 6
    assert st["status"] == "idle"
    assert st["results"] == []
