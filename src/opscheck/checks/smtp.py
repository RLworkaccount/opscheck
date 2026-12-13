"""SMTP server check: banner, EHLO extensions, STARTTLS and TLS version.

Read-only: the conversation is greeting, EHLO, STARTTLS, EHLO again, QUIT.
We never send MAIL FROM, so no message can be submitted or relayed.

probe_smtp() does the network part and returns raw observations;
analyse_smtp() turns them into a status and findings and is pure, so it can
be unit-tested without a server.
"""

from __future__ import annotations

import smtplib
import ssl
import time
from dataclasses import dataclass, field

from opscheck.checks._netguard import BlockedTarget, resolve_target
from opscheck.checks._smtpio import BoundedSMTP, BoundedSMTP_SSL
from opscheck.checks.certs import _verify

IMPLICIT_TLS_PORTS = {465}
SUBMISSION_PORTS = {465, 587}
LEGACY_TLS = {"SSLv3", "TLSv1", "TLSv1.1"}
# Mechanisms that send the password itself (base64 is not encryption).
CLEARTEXT_AUTH = {"PLAIN", "LOGIN"}

_ORDER = {"ok": 0, "info": 0, "unknown": 1, "warning": 2, "critical": 3}


@dataclass
class SmtpSession:
    """What we saw during the SMTP conversation. Input to analyse_smtp()."""

    host: str
    port: int
    implicit_tls: bool = False
    banner_code: int | None = None
    banner: str | None = None
    banner_ms: int | None = None
    ehlo_code: int | None = None
    ehlo_lines: list[str] = field(default_factory=list)
    starttls_offered: bool | None = None
    starttls_error: str | None = None
    tls_version: str | None = None
    cipher: str | None = None
    ehlo_after_tls_lines: list[str] = field(default_factory=list)
    cert_verified: bool | None = None
    verification_error: str | None = None
    error: str | None = None


def parse_ehlo(lines: list[str]) -> dict[str, str]:
    """Map EHLO keywords to their parameters, e.g. {"SIZE": "35882577"}.

    The first line is the server's greeting name, not an extension.
    """
    ext = {}
    for line in lines[1:]:
        keyword, _, params = line.strip().partition(" ")
        if keyword:
            ext[keyword.upper()] = params.strip()
    return ext


def _auth_mechs(ext: dict[str, str]) -> set[str]:
    return {m.upper() for m in ext.get("AUTH", "").split()}


def _bump(d: dict, status: str) -> None:
    if _ORDER[status] > _ORDER[d["status"]]:
        d["status"] = status


def analyse_smtp(s: SmtpSession) -> dict:
    out: dict = {
        "host": s.host,
        "port": s.port,
        "status": "ok",
        "banner": s.banner,
        "banner_ms": s.banner_ms,
        "implicit_tls": s.implicit_tls,
        "starttls_offered": s.starttls_offered,
        "tls_version": s.tls_version,
        "cipher": s.cipher,
        "cert_verified": s.cert_verified,
        "verification_error": s.verification_error,
        "extensions": {},
        "extensions_after_tls": {},
        "findings": [],
    }
    f = out["findings"]

    if s.error and s.banner_code is None:
        out["status"] = "error"
        out["error"] = s.error
        if s.port == 25 and "timed out" in s.error.lower():
            f.append(
                "Timed out on port 25. Many home ISPs, VPNs and cloud providers block "
                "outbound port 25, so this may be your network rather than the server. "
                "Try from a server, or check port 587 or 465."
            )
        return out

    if s.banner_code != 220:
        out["status"] = "critical"
        f.append(f"Server greeted with {s.banner_code} instead of 220; it isn't accepting mail.")
        return out

    if s.ehlo_code != 250:
        out["status"] = "critical"
        f.append(f"EHLO was answered with {s.ehlo_code}; the server doesn't speak ESMTP.")
        return out

    if s.error:
        _bump(out, "warning")
        f.append(f"The conversation ended early ({s.error}), so some results are missing.")

    ext = parse_ehlo(s.ehlo_lines)
    ext_tls = parse_ehlo(s.ehlo_after_tls_lines)
    out["extensions"] = ext
    out["extensions_after_tls"] = ext_tls

    if s.implicit_tls:
        pass  # TLS came first; nothing travelled in clear.
    elif not s.starttls_offered:
        out["status"] = "critical"
        f.append("STARTTLS is not offered, so mail to this port travels in plain text.")
    elif s.starttls_error:
        out["status"] = "critical"
        f.append(f"STARTTLS is offered but the TLS handshake failed: {s.starttls_error}")

    if s.tls_version in LEGACY_TLS:
        out["status"] = "critical"
        f.append(f"Negotiated {s.tls_version}, which is deprecated (RFC 8996). Use TLS 1.2+.")
    elif s.tls_version == "TLSv1.2":
        f.append("Negotiated TLS 1.2. Fine; TLS 1.3 is better where the software supports it.")

    if s.tls_version and s.cert_verified is False:
        _bump(out, "warning")
        f.append(
            "The certificate doesn't verify "
            f"({s.verification_error or 'unknown reason'}). Opportunistic TLS between "
            "mail servers usually still works, but MTA-STS, DANE and mail clients will refuse it."
        )

    pre_tls_clear = sorted(_auth_mechs(ext) & CLEARTEXT_AUTH)
    if pre_tls_clear and not s.implicit_tls:
        _bump(out, "warning")
        f.append(
            f"AUTH {' '.join(pre_tls_clear)} is offered before STARTTLS, so a client "
            "could send its password in clear. Offer AUTH only after TLS."
        )

    if s.port in SUBMISSION_PORTS and s.tls_version:
        after = ext if s.implicit_tls else ext_tls
        if not _auth_mechs(after):
            f.append(
                "No AUTH offered after TLS on a submission port. Clients won't be able "
                "to log in, unless this server authenticates some other way."
            )

    size = ext_tls.get("SIZE") or ext.get("SIZE")
    if size and size.isdigit() and int(size) > 0:
        out["max_message_mb"] = round(int(size) / 1_000_000, 1)

    return out


# Everything the server says ends up in an AI model's context, so treat it as
# untrusted: strip control characters (terminal escapes, hidden text) and cap
# the length, so a hostile server can't flood the output or hide instructions.
MAX_BANNER_CHARS = 200
MAX_EHLO_LINES = 40
MAX_EHLO_LINE_CHARS = 200


def _clean(text: str, limit: int) -> str:
    text = "".join(c if c.isprintable() else "?" for c in text.replace("\n", " "))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _clean_lines(msg: bytes) -> list[str]:
    lines = msg.decode("utf-8", "replace").splitlines()
    cleaned = [_clean(line, MAX_EHLO_LINE_CHARS) for line in lines[:MAX_EHLO_LINES]]
    if len(lines) > MAX_EHLO_LINES:
        cleaned.append(f"(… {len(lines) - MAX_EHLO_LINES} more lines not shown)")
    return cleaned


def _close(smtp: smtplib.SMTP) -> None:
    try:
        smtp.quit()
    except (smtplib.SMTPException, OSError):
        smtp.close()


def _unverified_context() -> ssl.SSLContext:
    # We read the TLS details whatever the certificate's state; verification
    # is checked separately so a bad cert is reported rather than hiding the rest.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _converse(s: SmtpSession, addresses: list[str], timeout: float) -> None:
    """Greeting, EHLO, STARTTLS, EHLO, QUIT. Fills in s as it goes."""
    ctx = _unverified_context()
    start = time.monotonic()
    try:
        # Pass the host to the constructor rather than calling connect() later:
        # smtplib only records it (for TLS SNI) when given here.
        # The whole conversation gets a hard deadline, so a server that drips or
        # floods its replies can't hold the check open (see _smtpio).
        deadline = 3 * timeout
        if s.implicit_tls:
            smtp: smtplib.SMTP = BoundedSMTP_SSL(s.host, s.port, addresses=addresses,
                                                 timeout=timeout, deadline=deadline,
                                                 context=ctx)
        else:
            smtp = BoundedSMTP(s.host, s.port, addresses=addresses, timeout=timeout,
                               deadline=deadline)
    except smtplib.SMTPConnectError as exc:
        # Connected, but the greeting wasn't 220.
        s.banner_ms = round((time.monotonic() - start) * 1000)
        s.banner_code = exc.smtp_code
        s.banner = _clean(exc.smtp_error.decode("utf-8", "replace"), MAX_BANNER_CHARS)
        return
    s.banner_ms = round((time.monotonic() - start) * 1000)
    s.banner_code = 220
    s.banner = _clean(smtp.banner.decode("utf-8", "replace"), MAX_BANNER_CHARS)

    try:
        if s.implicit_tls:
            s.tls_version = smtp.sock.version()
            s.cipher = smtp.sock.cipher()[0]

        code, msg = smtp.ehlo()
        s.ehlo_code = code
        s.ehlo_lines = _clean_lines(msg)
        if code != 250 or s.implicit_tls:
            return

        s.starttls_offered = smtp.has_extn("starttls")
        if not s.starttls_offered:
            return
        try:
            smtp.starttls(context=ctx)
        except (smtplib.SMTPException, ssl.SSLError, OSError) as exc:
            s.starttls_error = f"{type(exc).__name__}: {exc}"
            return
        s.tls_version = smtp.sock.version()
        s.cipher = smtp.sock.cipher()[0]
        code, msg = smtp.ehlo()
        if code == 250:
            s.ehlo_after_tls_lines = _clean_lines(msg)
    finally:
        _close(smtp)


def probe_smtp(
    host: str,
    port: int = 25,
    timeout: float = 10.0,
    implicit_tls: bool | None = None,
) -> SmtpSession:
    """Talk to the server and record what it says. implicit_tls defaults to
    True for port 465 (SMTPS) and False otherwise (plain SMTP + STARTTLS)."""
    implicit = port in IMPLICIT_TLS_PORTS if implicit_tls is None else implicit_tls
    s = SmtpSession(host=host, port=port, implicit_tls=implicit)
    try:
        addresses = resolve_target(host, port)
    except BlockedTarget as exc:
        s.error = str(exc)
        return s
    try:
        _converse(s, addresses, timeout)
    except (smtplib.SMTPException, ssl.SSLError, OSError) as exc:
        s.error = f"{type(exc).__name__}: {exc}"

    if s.tls_version:
        verr = _verify(host, addresses, port, not implicit, timeout)
        if verr:
            verr = _clean(verr, MAX_EHLO_LINE_CHARS)
        s.cert_verified = verr is None
        s.verification_error = verr
    return s


def check_smtp(
    host: str,
    port: int = 25,
    timeout: float = 10.0,
    implicit_tls: bool | None = None,
) -> dict:
    return analyse_smtp(probe_smtp(host, port, timeout, implicit_tls))
