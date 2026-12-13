# opscheck

[![CI](https://github.com/RLworkaccount/opscheck/actions/workflows/ci.yml/badge.svg)](https://github.com/RLworkaccount/opscheck/actions/workflows/ci.yml)

**Read-only infrastructure health checks for AI agents, exposed as an [MCP](https://modelcontextprotocol.io) server.**

Ask Claude (or any MCP client) things like:

> "Which of these endpoints have certificates expiring in the next 30 days?"
> "Is the mail DNS for example.co.uk set up properly?"
> "Does mail.example.com offer STARTTLS on 25, and what TLS version does it negotiate?"

…and it answers using real checks rather than guessing.

<img width="907" height="869" alt="image" src="https://github.com/user-attachments/assets/c89150e8-21af-43f6-9181-522ee30fea5a" />


## Why read-only?

Giving an AI agent access to production is risky. Every tool in opscheck is
**observe-only by design**: it performs a TLS handshake, a DNS lookup or an
SMTP conversation that stops before any mail is sent, and nothing else. Each tool is also marked with MCP's `readOnlyHint` /
`destructiveHint=false` annotations so clients can see that it is safe to call.
Inputs are validated (hostname format, port range, bulk limits) before anything
touches the network.

It also only talks to **public internet addresses** by default. A name that
resolves to a loopback, private, link-local, carrier-grade NAT or cloud
metadata address (including IPv4 wrapped inside IPv6) is refused, so an agent
can't be used to probe the network opscheck runs on. The connection goes to the
address that was checked, not the name, so DNS rebinding can't swap in an
internal address afterwards. Anything the remote side sends back is treated as
untrusted: SMTP conversations have a hard deadline and a size cap, server text
is cleaned before it reaches the model, and the SPF walk is bounded.

The aim is to have the agent do the tedious checking while a human still makes
and carries out any changes.

## Tools

| Tool | What it does |
|---|---|
| `check_cert_expiry(host, port=443, warn_days=30)` | Expiry, days remaining, issuer, SANs, TLS version, chain verification. Ports 25/587 automatically use SMTP STARTTLS. |
| `check_cert_expiry_bulk(targets, warn_days=30)` | Up to 25 `host[:port]` targets, sorted most-urgent first, with a status summary. |
| `check_mail_dns(domain, dkim_selectors=None)` | MX, SPF, DKIM and DMARC audit with plain-English findings: multiple SPF records, `+all`, SPF lookups counted across every `include:` and `redirect=` (with loop and missing-include detection), DMARC `p=none`, weak `sp=` for subdomains, missing `rua`, revoked or test-mode DKIM keys, and more. |
| `check_smtp(host, port=25, implicit_tls=None)` | Greeting banner and response time, EHLO extensions before and after TLS, STARTTLS, negotiated TLS version and cipher, certificate verification. Flags missing STARTTLS, legacy TLS, password AUTH offered before TLS, and untrusted certificates. Never sends `MAIL FROM`. |

Statuses: `ok` · `unknown` · `warning` · `critical` · `expired` · `error`.

`unknown` means the check couldn't tell. For example, DKIM selectors can't be listed from DNS, so if none of the common selectors has a key, DKIM is `unknown` rather than missing. Pass `dkim_selectors` (the `s=` tag from a DKIM-Signature header) to get a definite answer.

## Quick start (Windows)

```powershell
cd E:\Claude\opscheck
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
ruff check .
```

Requires Python 3.11+.

### Try it with the MCP Inspector

```powershell
npx @modelcontextprotocol/inspector .\.venv\Scripts\python.exe -m opscheck.server
```

### Connect it to Claude Desktop

Add this to `%APPDATA%\Claude\claude_desktop_config.json` (see
`claude_desktop_config.example.json`), then restart Claude Desktop:

```json
{
  "mcpServers": {
    "opscheck": {
      "command": "E:\\Claude\\opscheck\\.venv\\Scripts\\python.exe",
      "args": ["-m", "opscheck.server"]
    }
  }
}
```

### Configuration

| Environment variable | What it does |
|---|---|
| `OPSCHECK_ALLOW_NETWORKS` | Comma-separated networks opscheck may connect to even though they aren't public, e.g. `192.168.1.0/24,10.0.0.0/8` for your own lab. Everything non-public is refused without this. |
| `OPSCHECK_NAMESERVERS` | Comma-separated DNS server IPs for the mail DNS checks, instead of the system's. Useful behind a VPN or split DNS, where some system resolvers don't answer direct queries and every check times out. |

In Claude Desktop, set them with an `env` block next to `args`:

```json
"env": { "OPSCHECK_NAMESERVERS": "1.1.1.1,9.9.9.9", "OPSCHECK_ALLOW_NETWORKS": "192.168.1.0/24" }
```

## Project layout

```
src/opscheck/
  server.py          MCP server: tool definitions + input validation
  checks/certs.py    TLS / STARTTLS certificate checks
  checks/maildns.py  MX / SPF / DKIM / DMARC lookups + pure analysers
  checks/smtp.py     SMTP banner / EHLO / STARTTLS probe + pure analyser
  checks/_netguard.py  Which addresses may be contacted (the SSRF guard)
  checks/_smtpio.py    SMTP client with a hard deadline, size cap and address pinning
tests/
  conftest.py        A fake SMTP server (with a throwaway self-signed cert)
  test_*.py          Tests for analysers, validation and the SMTP probe (no network needed)
```

The analysis logic is kept separate from the network calls, so it can be
tested offline. The SMTP probe is tested end to end against the fake server,
which also records every command it receives: the tests fail if opscheck ever
sends anything but `EHLO`, `STARTTLS` and `QUIT`.

## Roadmap

- [x] TLS certificate expiry (HTTPS + SMTP STARTTLS)
- [x] Mail DNS audit (MX, SPF, DKIM, DMARC)
- [x] `check_smtp`: banner, EHLO extensions, STARTTLS, TLS version
- [ ] Windows checks via PowerShell: pending updates, last patch date, service status
- [ ] Postfix queue stats from a RHEL host
- [x] GitHub Actions CI: pytest on Python 3.11 to 3.14, ruff
- [ ] Container image
- [ ] Run against a self-hosted open model as part of a private AI stack

## Licence

MIT
