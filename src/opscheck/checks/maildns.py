"""Mail-related DNS checks: MX, SPF, DKIM and DMARC.

Read-only: these are ordinary DNS lookups. The analyse_* functions are pure
(any DNS access goes through a lookup function you pass in) so they can be
unit-tested without touching the network.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Callable

import dns.exception
import dns.resolver

# Selectors commonly used by big providers and popular MTAs. Override per call
# if you know the selector(s) your domain uses.
COMMON_DKIM_SELECTORS = [
    "default", "selector1", "selector2", "google", "k1", "s1", "s2",
    "mail", "dkim", "smtp",
]

# RFC 7208 4.6.4: at most 10 terms that cause DNS lookups, across the whole
# evaluation (includes and redirects count, and so do their contents).
SPF_LOOKUP_LIMIT = 10
SPF_LOOKUP_WARN = 8
# Guard against pathological include chains. Anything this deep is already
# well past the lookup limit.
_SPF_MAX_DEPTH = 10
# The records we follow are chosen by whoever runs the domain, so the walk
# must be bounded: a hostile tree where each record includes five more would
# otherwise mean millions of DNS queries. Receivers give up at the 11th
# lookup, so once we're well past that there's nothing more to learn.
_SPF_MAX_FETCHES = 30
_SPF_STOP_AFTER = 2 * 10  # stop following once this many lookups are counted
# Cap on findings from the tree, so a record full of bad includes can't
# flood the output.
_SPF_MAX_PROBLEMS = 10

# Mechanisms/modifiers that count towards the lookup limit.
_SPF_LOOKUP_TERMS = ("include:", "a:", "a/", "mx:", "mx/", "ptr:", "exists:", "redirect=")

_DMARC_POLICIES = ("none", "quarantine", "reject")
_DMARC_STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}

# A function that returns the TXT strings published at a DNS name.
TxtLookup = Callable[[str], list[str]]


def parse_nameservers(value: str | None) -> list[str]:
    """Parse OPSCHECK_NAMESERVERS: comma- or space-separated IP addresses.

    Raises ValueError on anything that isn't an IP, so a typo fails loudly
    instead of silently falling back to the system resolvers.
    """
    if not value:
        return []
    servers = [v for v in value.replace(",", " ").split() if v]
    for v in servers:
        ipaddress.ip_address(v)  # raises ValueError
    return servers


def make_resolver(timeout: float) -> dns.resolver.Resolver:
    """A resolver using the system's DNS servers, or OPSCHECK_NAMESERVERS if set.

    The override helps on machines where some of the system's servers don't
    answer direct queries (VPNs, split DNS): dnspython tries them in order and
    can spend its whole time budget on dead ones.
    """
    resolver = dns.resolver.Resolver()
    override = parse_nameservers(os.environ.get("OPSCHECK_NAMESERVERS"))
    if override:
        resolver.nameservers = override
    resolver.lifetime = timeout
    return resolver


def _txt(name: str, resolver: dns.resolver.Resolver) -> list[str]:
    try:
        answer = resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    # TXT records can be split into multiple strings; join them back up.
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]


_ORDER = {"ok": 0, "info": 0, "unknown": 1, "warning": 2, "critical": 3}


def _bump(d: dict, status: str) -> None:
    if _ORDER[status] > _ORDER[d["status"]]:
        d["status"] = status


# ---------------------------------------------------------------- SPF

def _spf_records(txt_records: list[str]) -> list[str]:
    # "v=spf1" must be followed by a space or end the record ("v=spf10" is not SPF).
    return [r for r in txt_records
            if r.lower() == "v=spf1" or r.lower().startswith("v=spf1 ")]


def _spf_terms(record: str) -> list[str]:
    return record.lower().split()[1:]


def _bare(term: str) -> str:
    return term.lstrip("+-~?")


def _count_own_lookups(terms: list[str]) -> int:
    n = 0
    for t in terms:
        bare = _bare(t)
        if bare in ("a", "mx", "ptr") or bare.startswith(_SPF_LOOKUP_TERMS):
            n += 1
    return n


def _followed_targets(terms: list[str]) -> list[tuple[str, str]]:
    """Return (kind, domain) for each include and any redirect that applies.

    RFC 7208 6.1: redirect= is ignored when the record has an 'all' mechanism.
    """
    has_all = any(_bare(t) == "all" for t in terms)
    targets = []
    for t in terms:
        bare = _bare(t)
        if bare.startswith("include:"):
            targets.append(("include", bare.split(":", 1)[1]))
        elif bare.startswith("redirect=") and not has_all:
            targets.append(("redirect", bare.split("=", 1)[1]))
    return targets


def walk_spf(domain: str, record: str, txt_lookup: TxtLookup) -> dict:
    """Count DNS lookups across a full SPF evaluation tree.

    Follows include: and redirect= recursively, the way a receiver would.
    Returns the total, a per-record breakdown and any problems found on the
    way (loops, includes with no SPF record, unresolvable macros) as
    (status, text) pairs.
    """
    breakdown: list[dict] = []
    problems: list[tuple[str, str]] = []  # (status, text)
    errors: list[str] = []
    counted = 0
    fetches = 0
    truncated = False

    def visit(name: str, rec: str, path: tuple[str, ...]) -> int:
        nonlocal counted, fetches, truncated
        terms = _spf_terms(rec)
        own = _count_own_lookups(terms)
        counted += own
        breakdown.append({"domain": name, "depth": len(path) - 1, "lookups": own})
        total = own
        for kind, target in _followed_targets(terms):
            target = target.rstrip(".")
            if fetches >= _SPF_MAX_FETCHES or counted > _SPF_STOP_AFTER:
                truncated = True
                break
            if "%" in target:
                problems.append(("warning",
                    f"{name}: {kind} target {target!r} uses macros, so it can't be "
                    "followed without a real sender; its lookups are not counted."))
                continue
            if target in path:
                problems.append(("critical",
                    f"SPF loop: {' -> '.join(path + (target,))}. Receivers return permerror."))
                continue
            if len(path) >= _SPF_MAX_DEPTH:
                problems.append(("critical",
                    f"{name}: includes nest more than {_SPF_MAX_DEPTH} deep; stopped."))
                continue
            fetches += 1
            try:
                child = _spf_records(txt_lookup(target))
            except dns.exception.DNSException as exc:
                errors.append(f"{target}: {type(exc).__name__}: {exc}")
                continue
            if not child:
                problems.append(("critical",
                    f"{name}: {kind} of {target}, which has no SPF record. "
                    "Receivers return permerror."))
                continue
            if len(child) > 1:
                problems.append(("critical",
                    f"{name}: {kind} of {target}, which has {len(child)} SPF records. "
                    "Receivers return permerror."))
            total += visit(target, child[0], path + (target,))
        return total

    total = visit(domain, record, (domain,))
    if len(problems) > _SPF_MAX_PROBLEMS:
        extra = len(problems) - _SPF_MAX_PROBLEMS
        worst = max((st for st, _ in problems), key=lambda st: _ORDER[st])
        problems = problems[:_SPF_MAX_PROBLEMS] + [(worst, f"...and {extra} more problems.")]
    return {"total": total, "breakdown": breakdown, "problems": problems,
            "errors": errors[:_SPF_MAX_PROBLEMS], "truncated": truncated}


def analyse_spf(
    txt_records: list[str],
    domain: str | None = None,
    txt_lookup: TxtLookup | None = None,
) -> dict:
    """Analyse a domain's SPF record.

    With domain and txt_lookup, includes and redirects are followed and the
    lookup limit is checked across the whole tree. Without them, only the
    top-level record is counted.
    """
    spf = _spf_records(txt_records)
    out: dict = {"record": None, "status": "ok", "findings": []}
    if not spf:
        out["status"] = "critical"
        out["findings"].append("No SPF record found.")
        return out
    if len(spf) > 1:
        out["status"] = "critical"
        out["findings"].append(
            f"{len(spf)} SPF records found; RFC 7208 requires exactly one (permerror)."
        )
    record = spf[0]
    out["record"] = record
    terms = _spf_terms(record)

    top = _count_own_lookups(terms)
    out["dns_lookups_top_level"] = top

    if domain and txt_lookup:
        tree = walk_spf(domain, record, txt_lookup)
        total = tree["total"]
        out["dns_lookups_total"] = total
        out["lookup_breakdown"] = tree["breakdown"]
        if tree["truncated"]:
            # We stopped early, so the real total is at least this.
            out["dns_lookups_total_is_minimum"] = True
        for status, text in tree["problems"]:
            _bump(out, status)
            out["findings"].append(text)
        if tree["errors"]:
            _bump(out, "warning")
            out["findings"].append(
                "Some includes could not be looked up, so the total may be low: "
                + "; ".join(tree["errors"])
            )
        if total > SPF_LOOKUP_LIMIT:
            out["status"] = "critical"
            out["findings"].append(
                f"{'At least ' if tree['truncated'] else ''}{total} DNS lookups across "
                f"the SPF tree; the limit is {SPF_LOOKUP_LIMIT}, so receivers return permerror."
            )
        elif total >= SPF_LOOKUP_WARN:
            _bump(out, "warning")
            out["findings"].append(
                f"{total} DNS lookups across the SPF tree; close to the limit of "
                f"{SPF_LOOKUP_LIMIT}. One more include could break SPF."
            )
    elif top > SPF_LOOKUP_LIMIT:
        out["status"] = "critical"
        out["findings"].append(f"{top} DNS-querying terms; the limit is {SPF_LOOKUP_LIMIT}.")
    elif top >= SPF_LOOKUP_WARN:
        _bump(out, "warning")
        out["findings"].append(
            f"{top} DNS-querying terms at top level; includes can push this past "
            f"{SPF_LOOKUP_LIMIT}."
        )

    if any(_bare(t) == "ptr" for t in terms):
        _bump(out, "warning")
        out["findings"].append("Uses 'ptr', which RFC 7208 says SHOULD NOT be used.")

    all_terms = [t for t in terms if _bare(t) == "all"]
    if not all_terms and not any(t.startswith("redirect=") for t in terms):
        _bump(out, "warning")
        out["findings"].append("No 'all' mechanism; the policy is open-ended.")
    elif all_terms:
        q = all_terms[-1][0] if all_terms[-1][0] in "+-~?" else "+"
        if q == "+":
            out["status"] = "critical"
            out["findings"].append("'+all' authorises every sender on the internet.")
        elif q == "?":
            _bump(out, "warning")
            out["findings"].append("'?all' is neutral and gives receivers nothing to act on.")
        elif q == "~":
            out["findings"].append(
                "'~all' (softfail): fine, '-all' is stricter once you're confident."
            )
    return out


# ---------------------------------------------------------------- DMARC

def analyse_dmarc(txt_records: list[str]) -> dict:
    recs = [r for r in txt_records if r.lower().startswith("v=dmarc1")]
    out: dict = {"record": None, "policy": None, "subdomain_policy": None,
                 "status": "ok", "findings": []}
    if not recs:
        out["status"] = "critical"
        out["findings"].append("No DMARC record at _dmarc.<domain>.")
        return out
    if len(recs) > 1:
        out["status"] = "critical"
        out["findings"].append("Multiple DMARC records; receivers will ignore them all.")
    record = recs[0]
    out["record"] = record
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    policy = tags.get("p", "").lower()
    out["policy"] = policy or None
    if policy not in _DMARC_POLICIES:
        out["status"] = "critical"
        out["findings"].append(f"Missing or invalid p= tag ({policy!r}).")
    elif policy == "none":
        _bump(out, "warning")
        out["findings"].append("p=none only monitors; nothing is blocked.")

    # sp= sets the policy for subdomains. Absent, subdomains inherit p= (RFC 7489 6.3).
    sp = tags.get("sp")
    if sp is None:
        out["subdomain_policy"] = policy if policy in _DMARC_POLICIES else None
    else:
        sp = sp.lower()
        if sp not in _DMARC_POLICIES:
            _bump(out, "warning")
            out["findings"].append(
                f"Invalid sp= tag ({sp!r}); receivers will apply p= to subdomains instead."
            )
            out["subdomain_policy"] = policy if policy in _DMARC_POLICIES else None
        else:
            out["subdomain_policy"] = sp
            if policy in _DMARC_POLICIES and _DMARC_STRENGTH[sp] < _DMARC_STRENGTH[policy]:
                if sp == "none":
                    _bump(out, "warning")
                    out["findings"].append(
                        f"sp=none: subdomains are only monitored, so anyone can spoof "
                        f"them even though the main domain has p={policy}."
                    )
                else:
                    out["findings"].append(
                        f"sp={sp} is weaker than p={policy} for subdomains."
                    )

    pct = tags.get("pct")
    if pct is not None:
        if not pct.isdigit() or not 0 <= int(pct) <= 100:
            _bump(out, "warning")
            out["findings"].append(f"Invalid pct= tag ({pct!r}); it must be 0 to 100.")
        elif pct != "100":
            _bump(out, "warning")
            out["findings"].append(f"pct={pct}: policy only applies to part of the mail.")
    if "rua" not in tags:
        _bump(out, "warning")
        out["findings"].append("No rua= address, so you get no aggregate reports.")
    return out


# ---------------------------------------------------------------- DKIM

def _dkim_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = "".join(v.split())
    return tags


def analyse_dkim(
    records_by_selector: dict[str, list[str]],
    selectors_checked: list[str],
    selectors_given: bool,
) -> dict:
    """Analyse the DKIM TXT records found for each selector.

    DKIM keys live at <selector>._domainkey.<domain>, and the selector can't
    be discovered from DNS. So finding nothing among our guesses is
    "unknown", not a fault. If the caller named the selectors, finding
    nothing is a real warning.
    """
    found: dict[str, str] = {}
    revoked: list[str] = []
    testing: list[str] = []
    for sel, recs in records_by_selector.items():
        keys = [r for r in recs if "p=" in r]
        if not keys:
            continue
        tags = _dkim_tags(keys[0])
        if tags.get("p", "") == "":
            revoked.append(sel)
            continue
        found[sel] = keys[0][:120] + ("…" if len(keys[0]) > 120 else "")
        if "y" in tags.get("t", "").split(":"):
            testing.append(sel)

    out: dict = {"selectors_checked": selectors_checked, "found": found,
                 "status": "ok", "findings": []}
    # An empty key at every selector we tried is almost certainly a wildcard
    # (*._domainkey) null record: the domain's way of saying it never signs mail.
    null_wildcard = (not found and len(selectors_checked) > 1
                     and len(revoked) == len(selectors_checked))
    if null_wildcard:
        out["revoked"] = revoked
        out["findings"].append(
            "Every selector returns an empty key, which looks like a wildcard null "
            "DKIM record: the domain declares it sends no signed mail. That's good "
            "practice for a domain that sends no mail."
        )
        return out
    if revoked:
        out["revoked"] = revoked
        out["findings"].append(
            f"Revoked key (empty p=) at selector(s): {', '.join(revoked)}. "
            "Normal after a key rotation."
        )
    if testing:
        _bump(out, "warning")
        out["findings"].append(
            f"Selector(s) {', '.join(testing)} are in test mode (t=y); receivers "
            "may treat failures as if unsigned."
        )
    if not found:
        if selectors_given:
            out["status"] = "warning"
            out["findings"].append(
                "No usable DKIM key at any of the selectors given. Check the "
                "selector names against a DKIM-Signature header (the s= tag)."
            )
        else:
            out["status"] = "unknown"
            out["findings"].append(
                "No DKIM key at the common selectors tried. That doesn't mean DKIM "
                "is missing: selectors can't be listed from DNS. Pass dkim_selectors "
                "(the s= tag of a DKIM-Signature header) to check properly."
            )
    return out


# ---------------------------------------------------------------- MX

def analyse_mx(hosts: list[tuple[int, str]]) -> dict:
    out: dict = {"records": [{"preference": p, "host": h} for p, h in hosts],
                 "status": "ok", "findings": []}
    if not hosts:
        out["status"] = "warning"
        out["findings"].append("No MX records; senders will fall back to the A record.")
    elif len(hosts) == 1 and hosts[0][1] in (".", ""):
        out["findings"].append("Null MX (RFC 7505): domain explicitly accepts no mail.")
    elif len(hosts) == 1:
        out["findings"].append("Single MX host; no fallback if it is down.")
    return out


# ---------------------------------------------------------------- live check

def check_mail_dns(
    domain: str,
    dkim_selectors: list[str] | None = None,
    timeout: float = 5.0,
) -> dict:
    resolver = make_resolver(timeout)
    domain = domain.strip().rstrip(".").lower()
    result: dict = {"domain": domain}

    def lookup(name: str) -> list[str]:
        return _txt(name, resolver)

    try:
        try:
            mx_answer = resolver.resolve(domain, "MX")
            mx = sorted(
                (r.preference, r.exchange.to_text().rstrip(".") or ".") for r in mx_answer
            )
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            mx = []
        result["mx"] = analyse_mx(mx)
        result["spf"] = analyse_spf(lookup(domain), domain=domain, txt_lookup=lookup)
        result["dmarc"] = analyse_dmarc(lookup(f"_dmarc.{domain}"))

        selectors = dkim_selectors or COMMON_DKIM_SELECTORS
        records = {sel: lookup(f"{sel}._domainkey.{domain}") for sel in selectors}
        result["dkim"] = analyse_dkim(records, selectors, selectors_given=bool(dkim_selectors))
    except dns.exception.DNSException as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["overall"] = "error"
        return result

    worst = max((result[k]["status"] for k in ("mx", "spf", "dkim", "dmarc")),
                key=lambda s: _ORDER[s])
    result["overall"] = worst
    return result
