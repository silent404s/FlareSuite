"""Automated Security & Validation Regression Suite (AUD-03, AUD-04, AUD-06, AUD-09, AUD-14)."""

import socket
import pytest

from src.security.validation import (
    normalize_hostname,
    clean_domain_input,
    validate_destination_url,
    escape_cloudflare_string,
    is_safe_public_ip,
    is_same_site_canonical,
)
from src.security.redirect_checker import _is_safe_target_url
from src.cloudflare.redirects import (
    RedirectRule,
    is_rule_matching_source,
    build_all_incoming_payload,
)
from src.cloudflare.client import CloudflareClient
from src.portfolio.registrars.domainesia import DomainesiaRegistrar
from src.utils.errors import RateLimitError, ValidationError


def test_socket_getaddrinfo_not_monkey_patched():
    """AUD-03: Ensure redirect_checker does not globally hijack socket.getaddrinfo."""
    assert socket.getaddrinfo.__module__ == "socket"


@pytest.mark.parametrize(
    "ip,expected",
    [
        ("1.1.1.1", True),
        ("8.8.8.8", True),
        ("127.0.0.1", False),
        ("10.0.0.1", False),
        ("192.168.1.10", False),
        ("169.254.169.254", False),
        ("::1", False),
        ("not-an-ip", False),
    ],
)
def test_is_safe_public_ip(ip, expected):
    assert is_safe_public_ip(ip) is expected


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:5080/api/status",
        "http://localhost:5080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.0.1/admin",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ],
)
def test_ssrf_guard_blocks_internal_and_bad_schemes(url):
    ok, err = _is_safe_target_url(url)
    assert not ok, f"Expected SSRF/scheme block for {url}"
    assert err


def test_domainesia_base_url_allowlist():
    """AUD-06: DomainesiaRegistrar must reject arbitrary non-domainesia base URLs."""
    r_evil = DomainesiaRegistrar({"api_key": "k", "extra": {"base": "http://evil.example.com"}})
    assert r_evil._base_url() == "https://api.domainesia.com"

    r_ok = DomainesiaRegistrar({"api_key": "k", "extra": {"base": "https://my.domainesia.com"}})
    assert r_ok._base_url() == "https://my.domainesia.com"


def test_same_site_canonical_apex_www():
    assert is_same_site_canonical("http://example.com", "https://www.example.com/") is True
    assert is_same_site_canonical("https://www.example.com/", "https://example.com") is True
    assert is_same_site_canonical("https://example.com/", "https://other.com/") is False


def test_validate_destination_url_rejects_bad_schemes_and_loops():
    with pytest.raises(ValidationError):
        validate_destination_url("javascript:alert(1)")
    with pytest.raises(ValidationError):
        validate_destination_url("https://user:pass@target.com")
    with pytest.raises(ValidationError):
        validate_destination_url("https://example.com/", source_host="example.com")

    norm, is_sub = validate_destination_url("target.com/page", source_host="example.com")
    assert norm == "https://target.com/page"
    assert is_sub is False


def test_cloudflare_expression_escaping_and_rule_matching():
    """AUD-09: Prevent expression injection and loose substring false positives."""
    payload = build_all_incoming_payload("example.com", 'https://target.com/a"b', preserve_path=True)
    expr = payload["action_parameters"]["from_value"]["target_url"]["expression"]
    assert '\\"' in expr

    rule = RedirectRule(
        {"id": "r1", "expression": 'http.host eq "mysite.com"', "action_parameters": {}},
        zone_id="z1",
        ruleset_id="rs1",
    )
    assert is_rule_matching_source(rule, "site.com") is False
    assert is_rule_matching_source(rule, "mysite.com") is True


def test_rate_limit_error_accepts_retry_after():
    """AUD-04: RateLimitError must accept retry_after without TypeError."""
    err = RateLimitError(retry_after=45)
    assert err.status_code == 429
    assert err.retry_after == 45
    assert "45" in str(err)


def test_cloudflare_client_has_thread_lock():
    """AUD-14: CloudflareClient must guard client lifecycle with a lock."""
    client = CloudflareClient()
    assert hasattr(client, "_client_lock")
    client.close()


def test_foreign_rule_skip_replace_and_no_auto_302_upgrade(monkeypatch):
    """Verify Safe-Skip holds foreign rules, Replace overwrites them, and FlareSuite 302 same-target is NOT auto-upgraded."""
    from src.cloudflare import redirects as rd

    foreign_rule = rd.RedirectRule(
        {
            "id": "rule_foreign_1",
            "description": "Manual Promo 302",
            "enabled": True,
            "expression": 'http.host eq "example.com"',
            "action_parameters": {
                "from_value": {
                    "status_code": 302,
                    "target_url": {"value": "https://old-promo.com/"},
                }
            },
        },
        zone_id="z1",
        ruleset_id="rs1",
    )

    monkeypatch.setattr(rd, "get_zone_redirect_ruleset", lambda zid, account_id=None: ("rs1", [foreign_rule]))
    called = []
    monkeypatch.setattr(rd.cf_client, "request", lambda method, ep, **kw: called.append((method, ep)) or {"success": True})
    monkeypatch.setattr(rd, "ensure_proxied_dns_record", lambda **kw: True)

    # 1. Default policy='skip' MUST raise ForeignRuleConflictError and touch nothing
    with pytest.raises(rd.ForeignRuleConflictError) as exc_info:
        rd.create_redirect_rule(
            zone_id="z1",
            source_hostname="example.com",
            destination_url="https://new-target.com/",
            account_id="acc1",
        )
    assert exc_info.value.foreign_rules[0]["description"] == "Manual Promo 302"
    assert exc_info.value.foreign_rules[0]["status_code"] == 302
    assert called == [], f"No CF write should happen on skip, got {called}"

    # 2. Policy='replace' MUST delete foreign rule and create new 301 FlareSuite rule
    rd.create_redirect_rule(
        zone_id="z1",
        source_hostname="example.com",
        destination_url="https://new-target.com/",
        account_id="acc1",
        foreign_rule_policy="replace",
    )
    assert any(m == "DELETE" and "rule_foreign_1" in ep for m, ep in called)
    assert any(m == "POST" and "rulesets/rs1/rules" in ep for m, ep in called)

    # 3. Existing FlareSuite 302 rule with SAME target URL MUST stay DUPLICATE_SKIPPED (no auto 302->301 upgrade)
    called.clear()
    fs_302 = rd.RedirectRule(
        {
            "id": "rule_fs_302",
            "description": "FlareSuite",
            "enabled": True,
            "expression": 'http.host eq "example.com"',
            "action_parameters": {
                "from_value": {
                    "status_code": 302,
                    "target_url": {"value": "https://same-target.com/"},
                }
            },
        },
        zone_id="z1",
        ruleset_id="rs1",
    )
    monkeypatch.setattr(rd, "get_zone_redirect_ruleset", lambda zid, account_id=None: ("rs1", [fs_302]))
    res = rd.create_redirect_rule(
        zone_id="z1",
        source_hostname="example.com",
        destination_url="https://same-target.com/",
        account_id="acc1",
    )
    assert res["status"] == "DUPLICATE_SKIPPED"
    assert called == []
