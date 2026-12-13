"""A fake SMTP server so check_smtp can be tested end to end without the network.

It listens on 127.0.0.1, speaks just enough ESMTP (EHLO, STARTTLS, QUIT),
uses a self-signed certificate generated for the test run, and records
every command it receives so tests can check we never send MAIL/RCPT/DATA.
"""

from __future__ import annotations

import datetime as dt
import socketserver
import ssl
import threading
import time
from dataclasses import dataclass, field

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@pytest.fixture(scope="session")
def self_signed_cert(tmp_path_factory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fake.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("fake.test")]), False)
        .sign(key, hashes.SHA256())
    )
    d = tmp_path_factory.mktemp("cert")
    certfile, keyfile = d / "cert.pem", d / "key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return str(certfile), str(keyfile)


@dataclass
class FakeSMTPConfig:
    greeting: int = 220
    starttls: bool = True          # advertise STARTTLS
    starttls_reply: int = 220      # reply to the STARTTLS command
    implicit_tls: bool = False     # TLS from the first byte, like port 465
    auth_before_tls: str = ""      # e.g. "PLAIN LOGIN"
    auth_after_tls: str = "PLAIN LOGIN"
    banner_text: str = "fake.test ESMTP"
    # Hostile behaviour: "flood" sends endless 220- continuation lines,
    # "drip" sends the greeting one byte at a time, forever.
    hostile: str = ""
    commands: list[str] = field(default_factory=list)
    ehlo_names: list[str] = field(default_factory=list)


def _make_handler(cfg: FakeSMTPConfig, ctx: ssl.SSLContext):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            conn = self.request
            try:
                if cfg.implicit_tls:
                    conn = ctx.wrap_socket(conn, server_side=True)
                self._talk(conn)
            except (ssl.SSLError, OSError):
                pass  # the client gave up on our self-signed cert: expected

        def _talk(self, conn):
            rf = conn.makefile("rb")
            tls = cfg.implicit_tls

            def send(text: str) -> None:
                conn.sendall(text.encode())

            if cfg.hostile == "flood":
                while True:
                    send("220-" + "x" * 1000 + "\r\n")
            if cfg.hostile == "drip":
                while True:
                    send("2")
                    time.sleep(0.2)
            send(f"{cfg.greeting} {cfg.banner_text}\r\n")
            if cfg.greeting != 220:
                return
            while True:
                raw = rf.readline()
                if not raw:
                    return
                line = raw.decode().strip()
                cmd = line.split(" ", 1)[0].upper()
                cfg.commands.append(cmd)
                if cmd == "EHLO":
                    cfg.ehlo_names.append(line.split(" ", 1)[1])
                    exts = ["SIZE 10240000", "PIPELINING"]
                    if tls:
                        if cfg.auth_after_tls:
                            exts.append("AUTH " + cfg.auth_after_tls)
                    else:
                        if cfg.auth_before_tls:
                            exts.append("AUTH " + cfg.auth_before_tls)
                        if cfg.starttls:
                            exts.append("STARTTLS")
                    lines = ["fake.test", *exts]
                    send("".join(f"250-{x}\r\n" for x in lines[:-1]) + f"250 {lines[-1]}\r\n")
                elif cmd == "STARTTLS" and cfg.starttls and not tls:
                    send(f"{cfg.starttls_reply} go ahead\r\n")
                    if cfg.starttls_reply != 220:
                        continue
                    conn = ctx.wrap_socket(conn, server_side=True)
                    rf = conn.makefile("rb")
                    tls = True
                elif cmd == "QUIT":
                    send("221 bye\r\n")
                    return
                else:
                    send("502 not implemented\r\n")

    return Handler


@pytest.fixture
def allow_loopback(monkeypatch):
    """opscheck refuses non-public addresses by default; the fake server is on 127.0.0.1."""
    monkeypatch.setenv("OPSCHECK_ALLOW_NETWORKS", "127.0.0.0/8")


@pytest.fixture
def fake_smtp(self_signed_cert, allow_loopback):
    """Call with config overrides; returns (port, config). Servers stop after the test."""
    servers = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*self_signed_cert)

    def start(**overrides):
        cfg = FakeSMTPConfig(**overrides)
        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _make_handler(cfg, ctx))
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv.server_address[1], cfg

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()
