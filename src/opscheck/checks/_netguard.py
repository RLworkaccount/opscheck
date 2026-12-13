"""Decide which addresses opscheck may connect to.

opscheck connects to hosts an AI agent asks about. Running on your own PC
that's no worse than you running the check yourself, but on a shared or
remote server it would let anyone who can talk to the agent probe the
server's private network or cloud metadata service (SSRF). So by default
only public internet addresses are allowed.

Two details matter:

- Every address a name resolves to is checked, and the connection is then
  made to those vetted addresses. Connecting by name would mean a second
  lookup, which a hostile DNS server could answer with an internal address
  (DNS rebinding).
- IPv6 has several ways to wrap an IPv4 address (IPv4-mapped, NAT64, 6to4,
  Teredo). The wrapped address is checked too, so ``64:ff9b::7f00:1`` can't
  sneak 127.0.0.1 past the guard.

To check your own lab or internal hosts, list the networks in
OPSCHECK_ALLOW_NETWORKS, e.g. "192.168.1.0/24,10.0.0.0/8".
"""

from __future__ import annotations

import ipaddress
import os
import socket
from collections.abc import Callable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")  # RFC 8215 local-use prefix


class BlockedTarget(Exception):
    """The host resolves to an address opscheck is not allowed to reach."""


def parse_allowed_networks(value: str | None) -> list[Network]:
    """Parse OPSCHECK_ALLOW_NETWORKS. Raises ValueError on anything invalid,
    so a typo fails loudly rather than silently blocking or allowing."""
    if not value:
        return []
    return [ipaddress.ip_network(v, strict=False)
            for v in value.replace(",", " ").split()]


def _embedded_ipv4(ip: IPAddress) -> list[ipaddress.IPv4Address]:
    if not isinstance(ip, ipaddress.IPv6Address):
        return []
    found = []
    if ip.ipv4_mapped:
        found.append(ip.ipv4_mapped)
    if ip.sixtofour:
        found.append(ip.sixtofour)
    if ip.teredo:
        found.extend(ip.teredo)  # (server, client)
    if ip in _NAT64 or ip in _NAT64_LOCAL:
        found.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return found


def _is_public(ip: IPAddress) -> bool:
    if not ip.is_global or ip.is_multicast:
        return False
    return all(_is_public(inner) for inner in _embedded_ipv4(ip))


def is_allowed(ip: IPAddress, allowed: list[Network]) -> bool:
    if any(ip.version == net.version and ip in net for net in allowed):
        return True
    return _is_public(ip)


Resolver = Callable[..., list]


def resolve_target(
    host: str,
    port: int,
    *,
    allowed: list[Network] | None = None,
    getaddrinfo: Resolver | None = None,
) -> list[str]:
    """Resolve host and return its addresses, in the order to try them.

    Raises BlockedTarget if ANY address is off limits: a name that resolves
    to a mix of public and private addresses is refused, because which one
    gets used is up to whoever controls its DNS.
    """
    if allowed is None:
        allowed = parse_allowed_networks(os.environ.get("OPSCHECK_ALLOW_NETWORKS"))
    gai = getaddrinfo or socket.getaddrinfo  # looked up now, so tests can patch it
    try:
        infos = gai(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BlockedTarget(f"can't resolve {host}: {exc}") from None

    addresses: list[str] = []
    for *_, sockaddr in infos:
        # Strip any IPv6 zone ("%eth0"): it can't make an address public.
        text = str(sockaddr[0]).split("%", 1)[0]
        ip = ipaddress.ip_address(text)
        if not is_allowed(ip, allowed):
            raise BlockedTarget(
                f"{host} resolves to {ip}, which is not a public internet address. "
                "opscheck only checks public hosts unless the network is listed in "
                "OPSCHECK_ALLOW_NETWORKS."
            )
        if text not in addresses:
            addresses.append(text)
    if not addresses:
        raise BlockedTarget(f"can't resolve {host}: no addresses")
    return addresses


def connect_tcp(addresses: list[str], port: int, timeout: float) -> socket.socket:
    """Connect to the first vetted address that answers."""
    last: OSError | None = None
    for addr in addresses:
        try:
            return socket.create_connection((addr, port), timeout=timeout)
        except OSError as exc:
            last = exc
    assert last is not None
    raise last
