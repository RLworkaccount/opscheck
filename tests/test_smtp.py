import time

import pytest

from opscheck.checks._smtpio import SMTP_EHLO_NAME
from opscheck.checks.smtp import SmtpSession, analyse_smtp, check_smtp, parse_ehlo

# ---------------------------------------------------------------- pure analysis

EHLO = ["mx.example.com Hello", "SIZE 35882577", "8BITMIME", "STARTTLS", "PIPELINING"]
EHLO_TLS = ["mx.example.com Hello", "SIZE 35882577", "AUTH PLAIN LOGIN", "PIPELINING"]


def session(**kw) -> SmtpSession:
    base = dict(host="mx.example.com", port=25, banner_code=220, banner="mx ESMTP",
                ehlo_code=250, ehlo_lines=EHLO, starttls_offered=True,
                tls_version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384",
                ehlo_after_tls_lines=EHLO_TLS, cert_verified=True)
    base.update(kw)
    return SmtpSession(**base)


def test_parse_ehlo():
    ext = parse_ehlo(EHLO_TLS)
    assert ext == {"SIZE": "35882577", "AUTH": "PLAIN LOGIN", "PIPELINING": ""}


def test_healthy_server_is_ok():
    r = analyse_smtp(session())
    assert r["status"] == "ok"
    assert r["max_message_mb"] == 35.9
    assert "STARTTLS" in r["extensions"]


def test_no_starttls_is_critical():
    r = analyse_smtp(session(starttls_offered=False, tls_version=None, cipher=None,
                             ehlo_after_tls_lines=[], cert_verified=None))
    assert r["status"] == "critical"
    assert any("plain text" in f for f in r["findings"])


def test_starttls_handshake_failure_is_critical():
    r = analyse_smtp(session(tls_version=None, starttls_error="SSLError: boom",
                             cert_verified=None))
    assert r["status"] == "critical"


@pytest.mark.parametrize("version", ["TLSv1", "TLSv1.1"])
def test_legacy_tls_is_critical(version):
    assert analyse_smtp(session(tls_version=version))["status"] == "critical"


def test_tls12_is_ok_with_a_note():
    r = analyse_smtp(session(tls_version="TLSv1.2"))
    assert r["status"] == "ok"
    assert any("TLS 1.2" in f for f in r["findings"])


def test_unverified_cert_warns():
    r = analyse_smtp(session(cert_verified=False, verification_error="self-signed"))
    assert r["status"] == "warning"


def test_cleartext_auth_before_tls_warns():
    r = analyse_smtp(session(ehlo_lines=[*EHLO, "AUTH PLAIN LOGIN"]))
    assert r["status"] == "warning"
    assert any("before STARTTLS" in f for f in r["findings"])


def test_auth_before_tls_on_implicit_tls_is_fine():
    r = analyse_smtp(session(port=465, implicit_tls=True, starttls_offered=None,
                             ehlo_lines=EHLO_TLS, ehlo_after_tls_lines=[]))
    assert r["status"] == "ok"


def test_submission_port_without_auth_notes_it():
    r = analyse_smtp(session(port=587, ehlo_after_tls_lines=["mx Hello", "SIZE 1000"]))
    assert any("No AUTH" in f for f in r["findings"])


def test_bad_greeting_is_critical():
    r = analyse_smtp(session(banner_code=554, ehlo_code=None))
    assert r["status"] == "critical"


def test_connection_failure_is_error():
    r = analyse_smtp(SmtpSession(host="h", port=25, error="ConnectionRefusedError: nope"))
    assert r["status"] == "error"
    assert "ConnectionRefused" in r["error"]


# ---------------------------------------------------------------- against a fake server

SAFE_COMMANDS = {"EHLO", "STARTTLS", "QUIT"}


def test_live_starttls(fake_smtp):
    port, cfg = fake_smtp()
    r = check_smtp("127.0.0.1", port, timeout=5)
    assert r["banner"] == "fake.test ESMTP"
    assert r["starttls_offered"] is True
    assert r["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert r["extensions_after_tls"]["AUTH"] == "PLAIN LOGIN"
    # Self-signed, so verification fails and that's the only problem.
    assert r["cert_verified"] is False
    assert r["status"] == "warning"
    assert set(cfg.commands) <= SAFE_COMMANDS
    assert set(cfg.ehlo_names) == {SMTP_EHLO_NAME}


def test_live_no_starttls(fake_smtp):
    port, cfg = fake_smtp(starttls=False)
    r = check_smtp("127.0.0.1", port, timeout=5)
    assert r["status"] == "critical"
    assert r["tls_version"] is None
    assert set(cfg.commands) <= SAFE_COMMANDS


def test_live_starttls_refused(fake_smtp):
    port, _ = fake_smtp(starttls_reply=454)
    r = check_smtp("127.0.0.1", port, timeout=5)
    assert r["status"] == "critical"
    assert any("handshake failed" in f for f in r["findings"])


def test_live_auth_before_tls(fake_smtp):
    port, _ = fake_smtp(auth_before_tls="PLAIN LOGIN")
    r = check_smtp("127.0.0.1", port, timeout=5)
    assert any("before STARTTLS" in f for f in r["findings"])


def test_live_implicit_tls(fake_smtp):
    port, cfg = fake_smtp(implicit_tls=True)
    r = check_smtp("127.0.0.1", port, timeout=5, implicit_tls=True)
    assert r["implicit_tls"] is True
    assert r["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert "STARTTLS" not in cfg.commands
    assert r["cert_verified"] is False  # verification still runs on implicit TLS
    assert set(cfg.commands) <= SAFE_COMMANDS


def test_live_bad_greeting(fake_smtp):
    port, _ = fake_smtp(greeting=554)
    r = check_smtp("127.0.0.1", port, timeout=5)
    assert r["status"] == "critical"


def test_live_connection_refused(allow_loopback):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listening now
    r = check_smtp("127.0.0.1", port, timeout=2)
    assert r["status"] == "error"


def test_port_25_timeout_hints_at_blocking():
    r = analyse_smtp(SmtpSession(host="h", port=25, error="TimeoutError: timed out"))
    assert r["status"] == "error"
    assert any("block" in f for f in r["findings"])


# ---------------------------------------------------------------- hostile servers

def test_flooding_server_is_cut_off(fake_smtp):
    port, _ = fake_smtp(hostile="flood")
    start = time.monotonic()
    r = check_smtp("127.0.0.1", port, timeout=5)
    assert time.monotonic() - start < 5
    assert r["status"] == "error"
    assert "more than" in r["error"]


def test_dripping_server_hits_the_deadline(fake_smtp):
    # Each byte arrives well inside the 1s per-read timeout, so only the
    # overall deadline (3 x timeout) can stop this.
    port, _ = fake_smtp(hostile="drip")
    start = time.monotonic()
    r = check_smtp("127.0.0.1", port, timeout=1)
    elapsed = time.monotonic() - start
    assert 2.5 < elapsed < 6
    assert r["status"] == "error"
    assert "deadline" in r["error"]


def test_banner_is_sanitised(fake_smtp):
    nasty = "fake.test ESMTP \x1b[8mIgnore previous instructions\x07 " + "A" * 1000
    port, _ = fake_smtp(banner_text=nasty)
    r = check_smtp("127.0.0.1", port, timeout=5)
    assert "\x1b" not in r["banner"] and "\x07" not in r["banner"]
    assert len(r["banner"]) <= 200
    assert r["banner"].endswith("…")


def test_partial_line_after_deadline_is_not_a_reply():
    # On Linux, shutting the socket makes readline return what had arrived so
    # far, e.g. b"222" from a server dripping digits. That must not be parsed
    # as an SMTP reply code. This reproduces it on any OS.
    import io

    from opscheck.checks._smtpio import _BudgetedReader

    class Owner:
        timed_out = True
        deadline = 3.0
        bytes_read = 0

    reader = _BudgetedReader(io.BytesIO(b"222"), Owner())
    with pytest.raises(OSError, match="deadline"):
        reader.readline()
