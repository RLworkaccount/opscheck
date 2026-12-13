from datetime import UTC, datetime, timedelta

import dns.exception
import pytest

from opscheck.checks.certs import assess_expiry
from opscheck.checks.maildns import (
    _ORDER,
    analyse_dkim,
    analyse_dmarc,
    analyse_mx,
    analyse_spf,
    make_resolver,
    parse_nameservers,
)
from opscheck.server import _validate_host

NOW = datetime(2026, 11, 16, tzinfo=UTC)


@pytest.mark.parametrize("days,expected", [
    (90, "ok"), (30, "warning"), (8, "warning"), (7, "critical"), (1, "critical"),
])
def test_assess_expiry(days, expected):
    status, remaining = assess_expiry(NOW + timedelta(days=days), now=NOW)
    assert status == expected
    assert remaining == days


def test_assess_expiry_expired():
    status, remaining = assess_expiry(NOW - timedelta(days=3), now=NOW)
    assert status == "expired"
    assert remaining < 0


def test_spf_missing():
    assert analyse_spf(["google-site-verification=abc"])["status"] == "critical"


def test_spf_multiple_records():
    r = analyse_spf(["v=spf1 -all", "v=spf1 mx -all"])
    assert r["status"] == "critical"


def test_spf_plus_all():
    assert analyse_spf(["v=spf1 +all"])["status"] == "critical"


def test_spf_good():
    r = analyse_spf(["v=spf1 mx include:_spf.google.com -all"])
    assert r["status"] == "ok"
    assert r["dns_lookups_top_level"] == 2


def test_spf_too_many_lookups():
    incs = " ".join(f"include:s{i}.example.com" for i in range(11))
    assert analyse_spf([f"v=spf1 {incs} -all"])["status"] == "critical"


def test_dmarc_missing():
    assert analyse_dmarc([])["status"] == "critical"


def test_dmarc_none_policy():
    r = analyse_dmarc(["v=DMARC1; p=none; rua=mailto:d@example.com"])
    assert r["status"] == "warning"
    assert r["policy"] == "none"


def test_dmarc_reject_good():
    r = analyse_dmarc(["v=DMARC1; p=reject; rua=mailto:d@example.com"])
    assert r["status"] == "ok"


def test_mx_none():
    assert analyse_mx([])["status"] == "warning"


@pytest.mark.parametrize("bad", ["", "foo bar", "-bad.com", "a;rm -rf /", "x" * 300])
def test_validate_host_rejects(bad):
    with pytest.raises(ValueError):
        _validate_host(bad)


def test_validate_host_accepts():
    assert _validate_host("mail.example.co.uk.") == "mail.example.co.uk"


# ---------------------------------------------------------------- SPF tree

def fake_dns(table: dict[str, list[str]]):
    """A TXT lookup backed by a dict, so SPF trees can be tested offline."""
    def lookup(name: str) -> list[str]:
        return table.get(name, [])
    return lookup


def spf_for(domain: str, table: dict[str, list[str]]) -> dict:
    return analyse_spf(table[domain], domain=domain, txt_lookup=fake_dns(table))


def test_spf_tree_counts_nested_includes():
    table = {
        "example.com": ["v=spf1 mx include:a.example.net -all"],
        "a.example.net": ["v=spf1 include:b.example.net ip4:192.0.2.0/24 ~all"],
        "b.example.net": ["v=spf1 a mx exists:%{i}.x.example.net -all"],
    }
    r = spf_for("example.com", table)
    # mx + include (2), include (1), a + mx + exists (3)
    assert r["dns_lookups_top_level"] == 2
    assert r["dns_lookups_total"] == 6
    assert [b["domain"] for b in r["lookup_breakdown"]] == [
        "example.com", "a.example.net", "b.example.net"]
    assert r["status"] == "ok"


def test_spf_tree_over_limit_is_critical_even_when_top_level_is_small():
    big = " ".join(f"include:i{i}.example.net" for i in range(4))
    table = {"example.com": ["v=spf1 include:big.example.net -all"],
             "big.example.net": [f"v=spf1 {big} -all"]}
    for i in range(4):
        table[f"i{i}.example.net"] = ["v=spf1 a mx -all"]
    r = spf_for("example.com", table)
    assert r["dns_lookups_top_level"] == 1
    assert r["dns_lookups_total"] == 1 + 4 + 4 * 2
    assert r["status"] == "critical"


def test_spf_tree_near_limit_warns():
    table = {"example.com": ["v=spf1 include:x.example.net -all"],
             "x.example.net": ["v=spf1 a mx a:1.example.net a:2.example.net "
                               "a:3.example.net a:4.example.net a:5.example.net -all"]}
    r = spf_for("example.com", table)
    assert r["dns_lookups_total"] == 8
    assert r["status"] == "warning"


def test_spf_tree_detects_loop():
    table = {"example.com": ["v=spf1 include:a.example.net -all"],
             "a.example.net": ["v=spf1 include:example.com -all"]}
    r = spf_for("example.com", table)
    assert r["status"] == "critical"
    assert any("loop" in f.lower() for f in r["findings"])


def test_spf_tree_include_without_record_is_permerror():
    table = {"example.com": ["v=spf1 include:gone.example.net -all"]}
    r = spf_for("example.com", table)
    assert r["status"] == "critical"
    assert any("no SPF record" in f for f in r["findings"])


def test_spf_tree_counts_diamond_includes_twice():
    # Receivers evaluate each include separately, so a shared include costs twice.
    table = {"example.com": ["v=spf1 include:a.example.net include:b.example.net -all"],
             "a.example.net": ["v=spf1 include:shared.example.net -all"],
             "b.example.net": ["v=spf1 include:shared.example.net -all"],
             "shared.example.net": ["v=spf1 mx -all"]}
    r = spf_for("example.com", table)
    assert r["dns_lookups_total"] == 2 + 1 + 1 + 1 + 1
    assert r["status"] == "ok"


def test_spf_redirect_followed_but_ignored_when_all_present():
    table = {"example.com": ["v=spf1 redirect=_spf.example.net"],
             "_spf.example.net": ["v=spf1 mx a -all"]}
    assert spf_for("example.com", table)["dns_lookups_total"] == 3

    table["example.com"] = ["v=spf1 mx -all redirect=_spf.example.net"]
    r = spf_for("example.com", table)
    # redirect= still counts as a term but isn't followed (RFC 7208 6.1).
    assert r["dns_lookups_total"] == 2
    assert [b["domain"] for b in r["lookup_breakdown"]] == ["example.com"]


def test_spf_macro_include_not_followed():
    table = {"example.com": ["v=spf1 include:%{d}.spf.example.net -all"]}
    r = spf_for("example.com", table)
    assert r["dns_lookups_total"] == 1
    assert r["status"] == "warning"
    assert any("macros" in f for f in r["findings"])


def test_spf_include_lookup_error_is_reported():
    def lookup(name):
        if name == "example.com":
            return ["v=spf1 include:slow.example.net -all"]
        raise dns.exception.Timeout()
    r = analyse_spf(lookup("example.com"), domain="example.com", txt_lookup=lookup)
    assert r["status"] == "warning"
    assert any("could not be looked up" in f for f in r["findings"])


def test_spf_ignores_lookalike_version():
    assert analyse_spf(["v=spf10 -all"])["status"] == "critical"


# ---------------------------------------------------------------- DMARC sp=

def test_dmarc_subdomain_policy_inherits_p():
    r = analyse_dmarc(["v=DMARC1; p=reject; rua=mailto:d@example.com"])
    assert r["subdomain_policy"] == "reject"


def test_dmarc_sp_none_under_reject_warns():
    r = analyse_dmarc(["v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com"])
    assert r["subdomain_policy"] == "none"
    assert r["status"] == "warning"
    assert any("sp=none" in f for f in r["findings"])


def test_dmarc_sp_quarantine_under_reject_is_info_only():
    r = analyse_dmarc(["v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com"])
    assert r["subdomain_policy"] == "quarantine"
    assert r["status"] == "ok"
    assert any("weaker" in f for f in r["findings"])


def test_dmarc_sp_stricter_than_p_is_fine():
    r = analyse_dmarc(["v=DMARC1; p=quarantine; sp=reject; rua=mailto:d@example.com"])
    assert r["subdomain_policy"] == "reject"
    assert r["status"] == "ok"


def test_dmarc_invalid_sp_falls_back_to_p():
    r = analyse_dmarc(["v=DMARC1; p=reject; sp=block; rua=mailto:d@example.com"])
    assert r["subdomain_policy"] == "reject"
    assert r["status"] == "warning"


@pytest.mark.parametrize("pct", ["abc", "150", "-5"])
def test_dmarc_invalid_pct(pct):
    r = analyse_dmarc([f"v=DMARC1; p=reject; pct={pct}; rua=mailto:d@example.com"])
    assert r["status"] == "warning"
    assert any("Invalid pct" in f for f in r["findings"])


# ---------------------------------------------------------------- DKIM

KEY = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"


def test_dkim_found():
    r = analyse_dkim({"google": [KEY], "default": []}, ["default", "google"], False)
    assert r["status"] == "ok"
    assert list(r["found"]) == ["google"]


def test_dkim_nothing_at_guessed_selectors_is_unknown():
    r = analyse_dkim({"default": [], "s1": []}, ["default", "s1"], selectors_given=False)
    assert r["status"] == "unknown"


def test_dkim_nothing_at_given_selectors_is_warning():
    r = analyse_dkim({"mysel": []}, ["mysel"], selectors_given=True)
    assert r["status"] == "warning"


def test_dkim_revoked_key_is_not_a_usable_key():
    r = analyse_dkim({"old": ["v=DKIM1; p="]}, ["old"], selectors_given=True)
    assert r["found"] == {}
    assert r["revoked"] == ["old"]
    assert r["status"] == "warning"


def test_dkim_revoked_alongside_live_key_is_ok():
    r = analyse_dkim({"old": ["v=DKIM1; p="], "new": [KEY]}, ["old", "new"], True)
    assert r["status"] == "ok"
    assert r["revoked"] == ["old"]


def test_dkim_test_mode_warns():
    r = analyse_dkim({"s1": [KEY + "; t=y"]}, ["s1"], True)
    assert r["status"] == "warning"


def test_unknown_ranks_between_ok_and_warning():
    assert _ORDER["ok"] < _ORDER["unknown"] < _ORDER["warning"] < _ORDER["critical"]


def test_dkim_wildcard_null_record_is_ok():
    sels = ["default", "s1", "s2"]
    r = analyse_dkim({s: ["v=DKIM1; p="] for s in sels}, sels, selectors_given=False)
    assert r["status"] == "ok"
    assert any("wildcard null" in f for f in r["findings"])


# ---------------------------------------------------------------- resolver

def test_parse_nameservers():
    assert parse_nameservers(None) == []
    assert parse_nameservers("") == []
    assert parse_nameservers("192.0.2.1, 1.1.1.1 2606:4700:4700::1111") == [
        "192.0.2.1", "1.1.1.1", "2606:4700:4700::1111"]


def test_parse_nameservers_rejects_junk():
    with pytest.raises(ValueError):
        parse_nameservers("192.0.2.1,dns.example.com")


def test_make_resolver_uses_override(monkeypatch):
    monkeypatch.setenv("OPSCHECK_NAMESERVERS", "192.0.2.53")
    r = make_resolver(3.0)
    assert r.nameservers == ["192.0.2.53"]
    assert r.lifetime == 3.0


def test_spf_walk_is_bounded_against_hostile_trees():
    # Every record includes five more, forever. Unbounded, that's millions of lookups.
    calls = 0

    def lookup(name):
        nonlocal calls
        calls += 1
        return ["v=spf1 " + " ".join(f"include:{i}.{name}" for i in range(5)) + " -all"]

    r = analyse_spf(lookup("evil.example"), domain="evil.example", txt_lookup=lookup)
    assert calls <= 31  # the first record plus the walker's budget
    assert r["status"] == "critical"
    assert r["dns_lookups_total_is_minimum"] is True
    assert any(f.startswith("At least") for f in r["findings"])


def test_spf_findings_are_capped():
    # 15 includes of domains with no SPF record: 15 problems, capped at 10 + a summary.
    record = "v=spf1 " + " ".join(f"include:gone{i}.example.net" for i in range(15)) + " -all"
    r = analyse_spf([record], domain="example.com", txt_lookup=fake_dns({}))
    assert sum("no SPF record" in f for f in r["findings"]) == 10
    assert any("5 more problems" in f for f in r["findings"])
    assert r["status"] == "critical"


def test_spf_huge_record_stops_immediately():
    record = "v=spf1 " + " ".join(f"include:i{i}.example.net" for i in range(500)) + " -all"
    calls = 0

    def lookup(name):
        nonlocal calls
        calls += 1
        return []

    r = analyse_spf([record], domain="example.com", txt_lookup=lookup)
    assert calls == 0
    assert r["status"] == "critical"
