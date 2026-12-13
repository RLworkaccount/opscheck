"""The SSRF guard: which addresses opscheck may connect to."""

import ipaddress
import socket

import pytest

from opscheck.checks._netguard import (
    BlockedTarget,
    is_allowed,
    parse_allowed_networks,
    resolve_target,
)
from opscheck.checks.certs import check_certificate
from opscheck.checks.smtp import check_smtp

_real_getaddrinfo = socket.getaddrinfo


def fake_getaddrinfo(table, pass_through_ips=False):
    """Stand in for socket.getaddrinfo, answering from a dict of name -> IPs.

    With pass_through_ips, IP literals go to the real function, so a
    connection to a vetted address still works while the name only exists here.
    """
    def gai(host, port, family=0, type=0, proto=0, flags=0):
        if pass_through_ips and host not in table:
            ipaddress.ip_address(host)  # only IP literals; a name here is a test failure
            return _real_getaddrinfo(host, port, family, type, proto, flags)
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        out = []
        for ip in table[host]:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
            out.append((fam, socket.SOCK_STREAM, 6, "", sockaddr))
        return out
    return gai


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1",   # loopback, RFC 1918
    "169.254.169.254",                                       # cloud metadata
    "100.64.0.1",                                            # carrier-grade NAT
    "0.0.0.0", "255.255.255.255", "192.0.2.1",               # unspecified, broadcast, docs
    "224.0.0.1", "239.1.2.3",                                # multicast
    "::1", "fe80::1", "fc00::1", "fd12::1", "::",            # IPv6 loopback, link-local, ULA
    "ff02::1", "2001:db8::1",                                # IPv6 multicast, docs
    # IPv4 wrapped in IPv6, pointing back inside:
    "::ffff:127.0.0.1",          # IPv4-mapped
    "64:ff9b::7f00:1",           # NAT64 of 127.0.0.1 (Python calls this global)
    "64:ff9b::a9fe:a9fe",        # NAT64 of 169.254.169.254
    "2002:a00:1::",              # 6to4 of 10.0.0.1
])
def test_internal_addresses_are_blocked(ip):
    assert not is_allowed(ipaddress.ip_address(ip), [])


@pytest.mark.parametrize("ip", ["93.184.215.14", "8.8.8.8", "2606:4700:4700::1111",
                                "64:ff9b::808:808"])  # NAT64 of 8.8.8.8 is fine
def test_public_addresses_are_allowed(ip):
    assert is_allowed(ipaddress.ip_address(ip), [])


def test_allow_list_opens_a_network():
    lab = parse_allowed_networks("192.168.1.0/24, fd00::/8")
    assert is_allowed(ipaddress.ip_address("192.168.1.5"), lab)
    assert is_allowed(ipaddress.ip_address("fd00::5"), lab)
    assert not is_allowed(ipaddress.ip_address("192.168.2.5"), lab)
    assert not is_allowed(ipaddress.ip_address("127.0.0.1"), lab)


def test_allow_list_rejects_junk():
    with pytest.raises(ValueError):
        parse_allowed_networks("192.168.1.0/24,lab")


def test_resolve_returns_vetted_addresses_in_order():
    gai = fake_getaddrinfo({"mail.example.com": ["2606:4700::1", "8.8.8.8", "8.8.8.8"]})
    assert resolve_target("mail.example.com", 25, allowed=[], getaddrinfo=gai) == [
        "2606:4700::1", "8.8.8.8"]


def test_name_resolving_to_internal_address_is_blocked():
    gai = fake_getaddrinfo({"evil.example": ["169.254.169.254"]})
    with pytest.raises(BlockedTarget, match="not a public"):
        resolve_target("evil.example", 80, allowed=[], getaddrinfo=gai)


def test_mixed_public_and_private_answers_are_blocked():
    # Whoever runs the DNS decides which one gets used, so refuse the lot.
    gai = fake_getaddrinfo({"evil.example": ["8.8.8.8", "10.0.0.5"]})
    with pytest.raises(BlockedTarget):
        resolve_target("evil.example", 443, allowed=[], getaddrinfo=gai)


def test_unresolvable_name():
    with pytest.raises(BlockedTarget, match="can't resolve"):
        resolve_target("nope.invalid", 443, allowed=[], getaddrinfo=fake_getaddrinfo({}))


def test_ipv6_zone_is_ignored():
    gai = fake_getaddrinfo({"x.example": ["fe80::1%eth0"]})
    with pytest.raises(BlockedTarget):
        resolve_target("x.example", 25, allowed=[], getaddrinfo=gai)


# ---------------------------------------------------------------- end to end

def test_check_smtp_refuses_loopback_by_default(monkeypatch):
    monkeypatch.delenv("OPSCHECK_ALLOW_NETWORKS", raising=False)
    r = check_smtp("127.0.0.1", 25, timeout=2)
    assert r["status"] == "error"
    assert "not a public internet address" in r["error"]


def test_check_certificate_refuses_metadata_service(monkeypatch):
    monkeypatch.delenv("OPSCHECK_ALLOW_NETWORKS", raising=False)
    r = check_certificate("169.254.169.254", 443, timeout=2)
    assert r.status == "error"
    assert "not a public internet address" in r.error


def test_connects_to_vetted_address_not_the_name(fake_smtp, monkeypatch):
    # "rebind.example" only exists in our fake resolver. If opscheck looked the
    # name up again when connecting (instead of using the vetted address), the
    # real resolver would fail and so would this test.
    port, cfg = fake_smtp()
    gai = fake_getaddrinfo({"rebind.example": ["127.0.0.1"]}, pass_through_ips=True)
    monkeypatch.setattr("socket.getaddrinfo", gai)
    real_create = socket.create_connection
    seen = []

    def spy(address, *a, **kw):
        seen.append(address[0])
        return real_create(address, *a, **kw)

    monkeypatch.setattr("socket.create_connection", spy)
    r = check_smtp("rebind.example", port, timeout=5)
    assert r["tls_version"] is not None
    assert seen and set(seen) == {"127.0.0.1"}
    assert "EHLO" in cfg.commands
