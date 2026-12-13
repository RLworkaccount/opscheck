# Changelog

## 0.2.0 (13 December 2026)

### New

- **`check_smtp`**: talks to an SMTP server just far enough to report the greeting banner and response time, the EHLO extensions before and after TLS, whether STARTTLS is offered, the negotiated TLS version and cipher, and whether the certificate verifies. Handles port 465 (implicit TLS). It flags missing STARTTLS, TLS 1.0/1.1, `AUTH PLAIN`/`LOGIN` offered before TLS, and untrusted certificates. It never sends `MAIL FROM`.
- **`OPSCHECK_NAMESERVERS`** environment variable to choose the DNS servers used by the mail DNS checks. Needed on machines where some system resolvers don't answer direct queries (VPNs, split DNS).

### Improved

- **SPF**: the 10-lookup limit is now checked across the whole tree, following `include:` and `redirect=` the way receivers do. Results include a per-record breakdown, and SPF loops, includes with no SPF record, and macro targets that can't be followed are all reported.
- **DKIM**: finding no key at the common selectors is now `unknown` rather than `warning`, because selectors can't be listed from DNS. It's still a warning when you name the selectors. Revoked keys, test mode (`t=y`) and wildcard null records are reported.
- **DMARC**: `sp=` is parsed and the effective subdomain policy is reported. `sp=none` under a strict `p=` is a warning, and invalid `sp=` or `pct=` values are flagged.
- New `unknown` status, ranked between `ok` and `warning`.
- SMTP checks (including STARTTLS certificate checks on 25/587) now say `EHLO opscheck.invalid` instead of sending this machine's hostname to every server checked.

### Security

- **Only public addresses are contacted by default (SSRF guard).** A host that resolves to a loopback, private, link-local, carrier-grade NAT, multicast or cloud metadata address is refused, including IPv4 addresses wrapped in IPv6 (IPv4-mapped, NAT64, 6to4, Teredo). Every address a name resolves to must pass, and the connection is made to the vetted address rather than the name, so DNS rebinding can't swap in an internal address. `OPSCHECK_ALLOW_NETWORKS` opens specific networks, such as your own lab.
- **SMTP conversations are bounded.** A hostile server could hold a check open indefinitely by sending endless continuation lines or dripping one byte at a time, because `smtplib` limits each read but not the conversation. Every SMTP connection (including the STARTTLS certificate check) now has a hard deadline, enforced by a watchdog that shuts the socket, and a 64 KB cap on replies.
- **Server text is treated as untrusted.** Banners and EHLO lines end up in an AI model's context, so control characters are stripped and lengths are capped.
- **The SPF walk is bounded.** The records followed are chosen by the domain's owner; a hostile tree could have triggered millions of DNS queries. The walk now stops after 20 counted lookups or 30 fetched records and reports the total as a minimum.
- SMTP checks no longer send this machine's hostname in EHLO.

### Project

- GitHub Actions CI: ruff, plus pytest on Python 3.11, 3.12, 3.13 and 3.14. Actions are pinned to commit SHAs.
- Ruff rules pinned in `pyproject.toml`.
- Tests: 21 → 113, including an end-to-end SMTP suite against a local fake server that fails if opscheck sends anything other than `EHLO`, `STARTTLS` or `QUIT`, plus hostile-server tests (flooding, dripping, injected control characters).

## 0.1.0 (16 November 2026)

- `check_cert_expiry` and `check_cert_expiry_bulk`, with SMTP STARTTLS on ports 25 and 587.
- `check_mail_dns`: MX, SPF, DKIM and DMARC audit.
