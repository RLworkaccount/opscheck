"""SMTP clients that a hostile server can't hang or flood.

smtplib puts no limit on how many lines a reply may have, and each read
only has a per-operation timeout. A server that keeps sending "220-..."
continuation lines, or drips one byte at a time, could hold a check open
indefinitely while memory grows. Every SMTP conversation opscheck has goes
through these classes, which add:

- a hard deadline for the whole conversation: a watchdog thread shuts the
  socket down when it expires, which unblocks any read in progress;
- a cap on the total bytes the server may send us.

They also keep the greeting banner (smtplib throws it away) and send a
neutral EHLO name by default.
"""

from __future__ import annotations

import contextlib
import smtplib
import socket
import threading

# Name we give in EHLO. Without one, smtplib sends this machine's own
# hostname to every server we check. ".invalid" is reserved (RFC 2606), so
# it can't belong to anyone and is clearly a diagnostic client.
SMTP_EHLO_NAME = "opscheck.invalid"

# Total bytes of replies we'll accept in one conversation. A real server's
# greeting plus two EHLO replies is well under 2 KB.
MAX_REPLY_BYTES = 64 * 1024


class _BudgetedReader:
    """Wraps the reply stream: counts bytes, and explains a deadline cut-off."""

    def __init__(self, raw, owner: _Bounded):
        self._raw = raw
        self._owner = owner

    def readline(self, size: int = -1) -> bytes:
        # When the watchdog shuts the socket, Linux returns an empty read and
        # Windows raises; either way, say it was the deadline.
        try:
            line = self._raw.readline(size)
        except OSError:
            if self._owner.timed_out:
                raise OSError(self._deadline_msg()) from None
            raise
        if not line and self._owner.timed_out:
            raise OSError(self._deadline_msg())
        self._owner.bytes_read += len(line)
        if self._owner.bytes_read > MAX_REPLY_BYTES:
            raise OSError(f"server sent more than {MAX_REPLY_BYTES} bytes of replies")
        return line

    def _deadline_msg(self) -> str:
        return f"gave up after {self._owner.deadline:g}s (hard deadline)"

    def close(self) -> None:
        self._raw.close()


class _Bounded:
    banner: bytes = b""

    def __init__(self, *args, deadline: float = 30.0, **kwargs):
        kwargs.setdefault("local_hostname", SMTP_EHLO_NAME)
        self.deadline = deadline
        self.bytes_read = 0
        self.timed_out = False
        self._timer = threading.Timer(deadline, self._expire)
        self._timer.daemon = True
        self._timer.start()
        try:
            super().__init__(*args, **kwargs)
        except BaseException:
            self._timer.cancel()
            raise

    def _expire(self) -> None:
        self.timed_out = True
        sock = getattr(self, "sock", None)
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

    def connect(self, host="localhost", port=0, source_address=None):
        code, msg = super().connect(host, port, source_address)
        self.banner = msg
        return code, msg

    def getreply(self):
        # smtplib creates self.file lazily here, and again after STARTTLS.
        if self.file is None and self.sock is not None:
            self.file = _BudgetedReader(self.sock.makefile("rb"), self)
        return super().getreply()

    def close(self) -> None:
        self._timer.cancel()
        super().close()


class BoundedSMTP(_Bounded, smtplib.SMTP):
    pass


class BoundedSMTP_SSL(_Bounded, smtplib.SMTP_SSL):
    pass
