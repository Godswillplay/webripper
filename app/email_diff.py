"""Email corpus discovery + snapshot differential (Wave 14 D4 organ).

Single-domain analysis (``app.email_security`` + the delegated
``app.osint_defense.analyze_email_auth``) scores one domain's records
in isolation.  Dedicated mail-authentication tools (DMARC aggregate
processors, domain-portfolio monitors) also answer two cross-domain
questions, offline, from data the operator already holds:

* **Discovery** -- given a corpus of domain snapshots (a domain
  portfolio export) plus DMARC aggregate (rua) reports, discover the
  sender/dependency graph inside it: sending sources that fail both
  SPF and DKIM alignment (unauthorised senders), known senders whose
  alignment broke, forwarders that break SPF but keep DKIM, SPF-only
  senders with no DKIM, DKIM keys reused across unrelated domains,
  a dedicated MX host also serving a foreign domain, parked/no-mail
  domains that are still mail-capable, mail subdomains outside DMARC
  subdomain coverage, stale SPF includes of offboarded vendors,
  DMARC/TLS report recipients with no authorisation record in the
  corpus, MX hosts without STARTTLS, and BIMI published without the
  DMARC enforcement BIMI requires.
* **Differential** -- given baseline and current portfolio snapshots,
  prove what regressed: DMARC policy/pct/sp weakening or alignment
  relaxation, SPF terminator weakening, newly authorised senders
  (include/ip mechanisms), DKIM selector removal or key weakening,
  MX hosts added / all MX removed or nulled, MTA-STS weakening,
  TLS-RPT/BIMI removal, CAA weakening, report recipients moved to a
  foreign domain, MX transport weakening, parked domains becoming
  mail-capable, and new unauthorised sending sources in aggregate
  reports.  Identical snapshots and improvements produce no findings.

Inputs are snapshot dicts (structured fields or a ``records`` list in
the same shape the OSINT lane parses) and DMARC aggregate reports as
XML text or pre-parsed dicts.  Nothing is fetched, resolved, probed
or sent; aggregate XML with a DTD/entity declaration is refused.
Findings are static observations (``tier="observed"``), never
VERIFIED.  Discovery is corpus-seeded offline by design -- it finds
relationships inside supplied snapshots/reports, it does not crawl
DNS or the internet, and a sender absent from the supplied reports
is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from xml.etree import ElementTree

from .models import Finding, Severity
from .osint_defense import normalize_domain

EMAIL_INTEL_VERSION = "2026-12-31.1"
MAX_CORPUS_DOMAINS = 500
MAX_REPORT_RECORDS = 5000
MAX_XML_CHARS = 5_000_000

CHECK_IDS: Tuple[str, ...] = (
    "email_security.discovery.unauthorized_sender_source",
    "email_security.discovery.known_sender_alignment_failure",
    "email_security.discovery.forwarding_spf_break",
    "email_security.discovery.spf_only_sender_no_dkim",
    "email_security.discovery.dkim_key_reused_across_domains",
    "email_security.discovery.shared_dedicated_mx_foreign_domain",
    "email_security.discovery.parked_domain_mail_capable",
    "email_security.discovery.subdomain_without_dmarc_coverage",
    "email_security.discovery.stale_spf_include",
    "email_security.discovery.dmarc_report_recipient_unauthorized",
    "email_security.discovery.tls_report_recipient_unauthorized",
    "email_security.discovery.mx_host_no_starttls",
    "email_security.discovery.bimi_without_dmarc_enforcement",
    "email_security.diff.dmarc_policy_weakened",
    "email_security.diff.dmarc_alignment_relaxed",
    "email_security.diff.spf_policy_weakened",
    "email_security.diff.spf_new_sender_authorized",
    "email_security.diff.dkim_selector_removed",
    "email_security.diff.dkim_key_weakened",
    "email_security.diff.mx_host_added",
    "email_security.diff.mx_all_removed_or_null",
    "email_security.diff.mta_sts_weakened",
    "email_security.diff.tls_rpt_removed",
    "email_security.diff.bimi_removed",
    "email_security.diff.caa_policy_weakened",
    "email_security.diff.report_recipient_moved_foreign",
    "email_security.diff.mx_transport_weakened",
    "email_security.diff.parked_domain_activated",
    "email_security.diff.new_unauthorized_sender_source",
)

# Shared multi-tenant MX providers: an MX host under one of these
# suffixes legitimately serves unrelated domains, so sharing is not
# a finding.  Only a dedicated-looking MX host (under an owned
# registrable domain) also serving a foreign domain is flagged.
SHARED_MX_SUFFIXES = (
    "google.com", "googlemail.com", "outlook.com", "protection.outlook.com",
    "pphosted.com", "mimecast.com", "barracudanetworks.com",
    "messagelabs.com", "trendmicro.com", "sophos.com", "fortimail.com",
    "mailgun.org", "sendgrid.net", "amazonses.com", "zoho.com",
    "zoho.eu", "protonmail.ch", "proton.me", "icloud.com",
    "yahoodns.net", "mx.cloudflare.net", "improvmx.com",
    "forwardemail.net", "tutanota.de", "fastmail.com",
)

_DMARC_RANK = {"": -1, "none": 0, "quarantine": 1, "reject": 2}
_SPF_ALL_RANK = {"+all": 0, "?all": 1, "~all": 2, "-all": 3}
_MTA_RANK = {"": -1, "none": 0, "testing": 1, "enforce": 2}


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "", cwe: str = "",
             **meta: Any) -> Finding:
    return Finding(
        severity=sev, category="email_security", title=title[:200],
        description=desc[:600], evidence=evidence[:400],
        remediation=remediation,
        confidence="LIKELY" if sev != Severity.INFO else "INFO",
        tier="observed",
        metadata={"check_id": check_id, "kind": check_id,
                  "lane": "email_security", "mode_lane": "email_security",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed",
                  "static_only": True,
                  **({"cwe": cwe} if cwe else {}), **meta})


# --------------------------------------------------------------------------
# Snapshot normalisation
# --------------------------------------------------------------------------

def _str_list(value: Any, cap: int = 2000) -> List[str]:
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in list(value)[:cap] if str(v or "").strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _tags(value: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in str(value or "").split(";"):
        if "=" in part:
            key, _, val = part.partition("=")
            out[key.strip().lower()] = val.strip()
    return out


def _registrable(host: str) -> str:
    parts = [p for p in str(host or "").lower().strip(".").split(".") if p]
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net",
                                          "ac", "gov") \
            and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else ".".join(parts)


def _mail_domains(value: str) -> List[str]:
    return sorted({normalize_domain(m.split("@")[-1])
                   for m in re.findall(r"mailto:([^;,\s!]+)", value or "",
                                       re.I)} - {""})


def _spf_parse(value: str) -> Dict[str, Any]:
    tokens = str(value or "").split()
    mechanisms: Set[str] = set()
    includes: Set[str] = set()
    terminator = ""
    redirect = ""
    for token in tokens:
        low = token.lower()
        if low == "v=spf1":
            continue
        if low.lstrip("+-~?") == "all":
            terminator = low if low[0] in "+-~?" else "+all"
            continue
        if low.startswith("redirect="):
            redirect = normalize_domain(token.split("=", 1)[1])
            mechanisms.add("redirect=" + redirect)
            continue
        mech = low.lstrip("+-~?")
        mechanisms.add(mech)
        if mech.startswith("include:"):
            includes.add(normalize_domain(mech.split(":", 1)[1]))
    return {"present": bool(tokens), "raw": str(value or ""),
            "terminator": terminator, "includes": includes,
            "mechanisms": mechanisms, "redirect": redirect}


def _dkim_entry(value: Any) -> Dict[str, Any]:
    """Normalise one selector: dict, TXT value, or CNAME target."""
    entry: Dict[str, Any] = {"bits": None, "key_hash": "", "revoked": False,
                             "cname": ""}
    if isinstance(value, dict):
        bits = value.get("bits") or value.get("key_bits")
        entry["bits"] = int(bits) if str(bits or "").isdigit() else None
        entry["key_hash"] = str(value.get("key_hash") or
                                value.get("public_key_hash") or "").lower()
        entry["revoked"] = bool(value.get("revoked"))
        entry["cname"] = normalize_domain(value.get("cname") or "")
        pub = str(value.get("public_key") or value.get("p") or "")
        if pub and not entry["key_hash"]:
            entry["key_hash"] = hashlib.sha256(
                re.sub(r"\s+", "", pub).encode()).hexdigest()
        if value.get("record"):
            return {**entry, **{k: v for k, v in
                                _dkim_entry(str(value["record"])).items()
                                if v not in ("", None, False)}}
        return entry
    text = str(value or "")
    tags = _tags(text)
    if "p" in tags:
        pub = re.sub(r"\s+", "", tags["p"])
        entry["revoked"] = not pub
        if pub:
            entry["key_hash"] = hashlib.sha256(pub.encode()).hexdigest()
            # DER-ish size estimate: base64 length -> RSA modulus bits.
            entry["bits"] = max(0, (len(pub) * 3 // 4 - 38) * 8) or None
    elif text and "=" not in text:
        entry["cname"] = normalize_domain(text)
    return entry


def normalize_snapshot(value: Any) -> Dict[str, Any]:
    """Normalise a domain snapshot dict to one shape.

    Accepts structured fields (``mx``/``spf``/``dmarc``/``dkim``/
    ``mta_sts``/``tls_rpt``/``bimi``/``caa``) and/or a ``records``
    list of ``{"type", "name", "value"}`` DNS records.
    """
    if not isinstance(value, dict):
        value = {}
    domain = normalize_domain(value.get("domain") or value.get("name")
                              or "")
    mx: List[Dict[str, Any]] = []
    for item in value.get("mx") or []:
        if isinstance(item, dict):
            host = normalize_domain(item.get("host") or item.get("value")
                                    or "")
            if host:
                mx.append({"host": host,
                           "priority": item.get("priority"),
                           "starttls": item.get("starttls"),
                           "auth_cleartext": item.get("auth_cleartext")})
        else:
            parts = str(item).split()
            host = normalize_domain(parts[-1]) if parts else ""
            if host or (parts and parts[-1] == "."):
                mx.append({"host": host, "priority": None,
                           "starttls": None, "auth_cleartext": None})
    spf_raw = str(value.get("spf") or value.get("spf_record") or "")
    dmarc_raw = str(value.get("dmarc") or value.get("dmarc_record") or "")
    tls_raw = str(value.get("tls_rpt") or value.get("tlsrpt") or "")
    bimi_raw = str(value.get("bimi") or value.get("bimi_record") or "")
    dkim: Dict[str, Dict[str, Any]] = {}
    raw_dkim = value.get("dkim") or value.get("dkim_selectors") or {}
    if isinstance(raw_dkim, dict):
        for selector, entry in list(raw_dkim.items())[:200]:
            dkim[str(selector).strip().lower()] = _dkim_entry(entry)
    caa: List[str] = [str(c).strip().lower()
                      for c in _str_list(value.get("caa"))]
    report_auth: Set[str] = {normalize_domain(d) for d in _str_list(
        value.get("report_authorizations") or
        value.get("dmarc_report_authorizations"))} - {""}

    for record in value.get("records") or []:
        if not isinstance(record, dict):
            continue
        rtype = str(record.get("type") or "").upper()
        name = normalize_domain(record.get("name") or "")
        rvalue = str(record.get("value") or "")
        low = rvalue.strip().lower()
        if rtype == "MX" and (not name or name == domain):
            parts = rvalue.split()
            host = normalize_domain(parts[-1]) if parts else ""
            if host or (parts and parts[-1] == "."):
                mx.append({"host": host, "priority": None,
                           "starttls": None, "auth_cleartext": None})
        elif rtype == "TXT" and low.startswith("v=spf1") \
                and name in ("", domain):
            spf_raw = spf_raw or rvalue
        elif rtype == "TXT" and low.startswith("v=dmarc1") \
                and name in ("", "_dmarc." + domain):
            dmarc_raw = dmarc_raw or rvalue
        elif rtype == "TXT" and "._domainkey." in name:
            selector = name.split("._domainkey.")[0].rsplit(".", 1)[-1]
            dkim.setdefault(selector, _dkim_entry(rvalue))
        elif rtype == "CNAME" and "._domainkey." in name:
            selector = name.split("._domainkey.")[0].rsplit(".", 1)[-1]
            dkim.setdefault(selector, _dkim_entry(rvalue))
        elif rtype == "TXT" and low.startswith("v=tlsrptv1"):
            tls_raw = tls_raw or rvalue
        elif rtype == "TXT" and low.startswith("v=bimi1"):
            bimi_raw = bimi_raw or rvalue
        elif rtype == "CAA" and (not name or name == domain):
            caa.append(rvalue.strip().lower())
        elif rtype == "TXT" and "._report._dmarc." in name:
            # <domain>._report._dmarc.<recipient> authorises reports
            # about <domain> to be sent to <recipient>.
            report_auth.add(name.split("._report._dmarc.")[0])

    dmarc_tags = _tags(dmarc_raw)
    mta_raw = value.get("mta_sts") or value.get("mta_sts_policy") or {}
    if isinstance(mta_raw, str):
        mta_tags: Dict[str, Any] = {}
        for line in mta_raw.splitlines():
            if ":" in line:
                key, _, val = line.partition(":")
                mta_tags.setdefault(key.strip().lower(), []).append(
                    val.strip())
        mta = {"mode": str((mta_tags.get("mode") or [""])[0]).lower(),
               "mx": [normalize_domain(v) for v in mta_tags.get("mx", [])],
               "max_age": _int_or_none((mta_tags.get("max_age") or
                                        [None])[0])}
    elif isinstance(mta_raw, dict):
        mta = {"mode": str(mta_raw.get("mode") or "").lower(),
               "mx": [normalize_domain(v)
                      for v in _str_list(mta_raw.get("mx"))],
               "max_age": _int_or_none(mta_raw.get("max_age"))}
    else:
        mta = {"mode": "", "mx": [], "max_age": None}
    null_mx = bool(mx) and all(not entry["host"] for entry in mx)
    return {
        "domain": domain,
        "mx": mx,
        "mx_hosts": {e["host"] for e in mx if e["host"]},
        "null_mx": null_mx,
        "spf": _spf_parse(spf_raw),
        "dmarc": {
            "present": bool(dmarc_raw),
            "policy": dmarc_tags.get("p", "").lower(),
            "sp": dmarc_tags.get("sp", "").lower(),
            "pct": _int_or_none(dmarc_tags.get("pct")),
            "adkim": dmarc_tags.get("adkim", "r").lower() or "r",
            "aspf": dmarc_tags.get("aspf", "r").lower() or "r",
            "rua_domains": _mail_domains(dmarc_tags.get("rua", "")),
            "ruf_domains": _mail_domains(dmarc_tags.get("ruf", "")),
        },
        "dkim": dkim,
        "mta_sts": mta,
        "tls_rpt": {"present": bool(tls_raw),
                    "rua_domains": _mail_domains(
                        _tags(tls_raw).get("rua", ""))},
        "bimi": {"present": bool(bimi_raw),
                 "vmc": bool(_tags(bimi_raw).get("a"))},
        "caa": caa,
        "parked": bool(value.get("parked") or value.get("no_mail")
                       or value.get("no-mail")),
        "known_senders": {str(s).strip().lower() for s in _str_list(
            value.get("known_senders") or value.get("authorized_senders")
            or value.get("sending_services")) if str(s).strip()},
        "report_authorizations": report_auth,
    }


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------
# DMARC aggregate (rua) report parsing
# --------------------------------------------------------------------------

def parse_dmarc_aggregate(report: Any) -> List[Dict[str, Any]]:
    """Parse one aggregate report (XML text or dict) into source rows.

    Each row: header_from domain, source ip/org, count, SPF/DKIM
    alignment pass booleans, disposition.  XML carrying a DTD or
    entity declaration is refused outright (no entity expansion).
    """
    rows: List[Dict[str, Any]] = []
    if isinstance(report, dict):
        records = report.get("records") or report.get("rows") or [report]
        for record in list(records)[:MAX_REPORT_RECORDS]:
            if not isinstance(record, dict):
                continue
            rows.append({
                "domain": normalize_domain(
                    record.get("domain") or record.get("header_from")
                    or report.get("domain") or ""),
                "source_ip": str(record.get("source_ip") or
                                 record.get("ip") or ""),
                "source_org": str(record.get("source_org") or
                                  record.get("org") or
                                  record.get("source") or "").lower(),
                "count": _int_or_none(record.get("count")) or 1,
                "spf_aligned": _truthy(record.get(
                    "spf_aligned", record.get("spf_pass"))),
                "dkim_aligned": _truthy(record.get(
                    "dkim_aligned", record.get("dkim_pass"))),
                "disposition": str(record.get("disposition") or "").lower(),
            })
        return rows
    text = str(report or "")[:MAX_XML_CHARS]
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return rows
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return rows
    for record in root.iter("record"):
        if len(rows) >= MAX_REPORT_RECORDS:
            break
        def find(path: str) -> str:
            node = record.find(path)
            return (node.text or "").strip() if node is not None else ""
        rows.append({
            "domain": normalize_domain(find("identifiers/header_from")),
            "source_ip": find("row/source_ip"),
            "source_org": "",
            "count": _int_or_none(find("row/count")) or 1,
            "spf_aligned": find("row/policy_evaluated/spf").lower()
                           == "pass",
            "dkim_aligned": find("row/policy_evaluated/dkim").lower()
                            == "pass",
            "disposition": find(
                "row/policy_evaluated/disposition").lower(),
        })
    return rows


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("pass", "true", "yes", "1",
                                                "aligned")


def _known_sender(row: Dict[str, Any], known: Set[str]) -> bool:
    candidates = {row["source_ip"].lower(), row["source_org"]}
    return bool(candidates & known) or any(
        row["source_org"] and (row["source_org"] in k or k in
                               row["source_org"]) for k in known)


# --------------------------------------------------------------------------
# Corpus discovery
# --------------------------------------------------------------------------

def discover_email_corpus(
        corpus: Sequence[Any], *,
        dmarc_reports: Sequence[Any] = (),
        owned_domains: Sequence[str] = (),
) -> Tuple[List[Finding], Dict[str, Any]]:
    """Discover sender/dependency relationships inside a supplied
    domain portfolio + DMARC aggregate reports.

    Returns ``(findings, inventory)`` where inventory is the
    discovered graph (domains, MX hosts, senders, report recipients).
    """
    snaps = [normalize_snapshot(item)
             for item in list(corpus or [])[:MAX_CORPUS_DOMAINS]]
    snaps = [s for s in snaps if s["domain"]]
    by_domain = {s["domain"]: s for s in snaps}
    owned = {normalize_domain(d) for d in owned_domains} - {""}
    if not owned:
        owned = set(by_domain)
    findings: List[Finding] = []

    def add(sev, check_id, title, desc, evidence, remediation, cwe,
            domain=""):
        findings.append(_finding(sev, check_id, title, desc,
                                 evidence=evidence,
                                 remediation=remediation, cwe=cwe,
                                 domain=domain))

    # ---- sender discovery from aggregate reports
    known_by_domain: Dict[str, Set[str]] = defaultdict(set)
    for snap in snaps:
        known_by_domain[snap["domain"]] |= snap["known_senders"]
        known_by_domain[_registrable(snap["domain"])] |= \
            snap["known_senders"]
    rows: List[Dict[str, Any]] = []
    for report in list(dmarc_reports or [])[:1000]:
        rows.extend(parse_dmarc_aggregate(report))
    # Aggregate by (domain, source) so one sender is one finding.
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in rows:
        key = (row["domain"], row["source_org"] or row["source_ip"])
        agg = grouped.setdefault(key, {**row, "count": 0,
                                       "spf_aligned": False,
                                       "dkim_aligned": False,
                                       "spf_only_count": 0})
        agg["count"] += row["count"]
        agg["spf_aligned"] = agg["spf_aligned"] or row["spf_aligned"]
        agg["dkim_aligned"] = agg["dkim_aligned"] or row["dkim_aligned"]
        if row["spf_aligned"] and not row["dkim_aligned"]:
            agg["spf_only_count"] += row["count"]
    sender_inventory = []
    for (domain, source), agg in sorted(grouped.items()):
        if not domain or not source:
            continue
        known = _known_sender(agg, known_by_domain.get(domain, set())
                              | known_by_domain.get(
                                  _registrable(domain), set()))
        sender_inventory.append({
            "domain": domain, "source": source, "count": agg["count"],
            "spf_aligned": agg["spf_aligned"],
            "dkim_aligned": agg["dkim_aligned"], "known": known})
        evidence = (f"domain={domain} source={source} "
                    f"count={agg['count']} "
                    f"spf_aligned={agg['spf_aligned']} "
                    f"dkim_aligned={agg['dkim_aligned']}")
        if not agg["spf_aligned"] and not agg["dkim_aligned"]:
            if known:
                add(Severity.MEDIUM,
                    "email_security.discovery."
                    "known_sender_alignment_failure",
                    f"Known sender for {domain} fails SPF and DKIM "
                    f"alignment: {source}",
                    "A sender the operator lists as authorised is "
                    "producing mail that aligns with neither SPF nor "
                    "DKIM; at DMARC enforcement it is rejected, and "
                    "until then it trains receivers to distrust the "
                    "domain.",
                    evidence,
                    "Fix the sender's SPF include / DKIM signing and "
                    "alignment, or remove it from authorised senders.",
                    "CWE-290", domain)
            else:
                add(Severity.HIGH,
                    "email_security.discovery.unauthorized_sender_source",
                    f"Unauthorised sending source for {domain}: {source}",
                    "DMARC aggregate data shows mail claiming this "
                    "domain from a source that is not a known sender "
                    "and aligns with neither SPF nor DKIM: spoofing "
                    "or a shadow sending service.",
                    evidence,
                    "Identify the source; authorise it properly "
                    "(SPF+DKIM alignment) or enforce DMARC "
                    "quarantine/reject against it.",
                    "CWE-290", domain)
        elif agg["dkim_aligned"] and not agg["spf_aligned"] and not known:
            add(Severity.LOW,
                "email_security.discovery.forwarding_spf_break",
                f"Forwarder-shaped source for {domain}: {source}",
                "Mail from an unknown source keeps aligned DKIM but "
                "breaks SPF, the signature of forwarding/mailing-list "
                "relay; it survives DMARC only while DKIM stays "
                "intact.",
                evidence,
                "Confirm the forwarder is expected; prefer ARC-"
                "sealing forwarders and keep DKIM alignment strong.",
                "CWE-290", domain)
        elif agg["spf_only_count"] >= 10 and not agg["dkim_aligned"]:
            add(Severity.LOW,
                "email_security.discovery.spf_only_sender_no_dkim",
                f"SPF-only sender for {domain} with no DKIM: {source}",
                "A material volume of mail passes DMARC on SPF "
                "alignment alone with no aligned DKIM; any "
                "forwarding hop breaks authentication for it.",
                evidence,
                "Enable DKIM signing with an aligned domain at this "
                "sender.",
                "CWE-290", domain)

    # ---- DKIM key reuse across unrelated domains
    key_owners: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)
    for snap in snaps:
        for selector, entry in snap["dkim"].items():
            if entry["key_hash"]:
                key_owners[entry["key_hash"]].append(
                    (snap["domain"], selector, entry["cname"]))
    for key_hash, owners in sorted(key_owners.items()):
        domains = {d for d, _, _ in owners}
        registrables = {_registrable(d) for d in domains}
        cnames = {c for _, _, c in owners if c}
        # Same vendor CNAME target = delegated signing, legitimate.
        if len(registrables) > 1 and len(cnames) != 1:
            add(Severity.MEDIUM,
                "email_security.discovery.dkim_key_reused_across_domains",
                "Same DKIM key published for unrelated domains: "
                + ", ".join(sorted(domains)),
                "One DKIM private key signs for several unrelated "
                "domains; compromise or a signing oracle at any one "
                "forges mail for all of them, and rotation must be "
                "coordinated everywhere at once.",
                f"domains={','.join(sorted(domains))} "
                f"key_hash={key_hash[:12]}",
                "Generate a distinct DKIM key pair per domain and "
                "rotate selectors independently.",
                "CWE-321", sorted(domains)[0])

    # ---- dedicated MX host also serving a foreign domain
    mx_domains: Dict[str, Set[str]] = defaultdict(set)
    for snap in snaps:
        for host in snap["mx_hosts"]:
            mx_domains[host].add(snap["domain"])
    for host, domains in sorted(mx_domains.items()):
        if any(host == suffix or host.endswith("." + suffix)
               for suffix in SHARED_MX_SUFFIXES):
            continue
        host_reg = _registrable(host)
        owned_here = {d for d in domains
                      if _registrable(d) == host_reg or d in owned}
        foreign = {d for d in domains
                   if _registrable(d) != host_reg and d not in owned}
        if owned_here and foreign:
            add(Severity.MEDIUM,
                "email_security.discovery."
                "shared_dedicated_mx_foreign_domain",
                f"Dedicated MX host {host} also serves foreign "
                f"domain(s): {', '.join(sorted(foreign))}",
                "An MX host under the owned domain also accepts mail "
                "for unrelated domains in the corpus: a shadow "
                "tenant, a stale customer domain, or a mail-routing "
                "hijack surface.",
                f"mx={host} owned={','.join(sorted(owned_here))} "
                f"foreign={','.join(sorted(foreign))}",
                "Confirm every domain routed to this MX host is "
                "authorised; remove foreign domains or move them to "
                "their own MX.",
                "CWE-284", sorted(owned_here)[0])

    # ---- per-domain portfolio checks
    for snap in snaps:
        domain = snap["domain"]
        dmarc = snap["dmarc"]
        if snap["parked"]:
            capable = []
            if snap["mx_hosts"]:
                capable.append("real MX hosts")
            if snap["spf"]["present"] and \
                    snap["spf"]["terminator"] != "-all":
                capable.append("SPF without -all")
            if not snap["spf"]["present"]:
                capable.append("no SPF -all")
            if dmarc["policy"] != "reject":
                capable.append("DMARC not p=reject")
            if capable:
                add(Severity.HIGH,
                    "email_security.discovery.parked_domain_mail_capable",
                    f"Parked/no-mail domain {domain} is still "
                    f"mail-capable",
                    "A domain declared parked/no-mail still presents "
                    "as a sender/receiver (" + ", ".join(capable) +
                    "); parked brand domains are prime spoofing "
                    "targets precisely because nobody watches them.",
                    f"domain={domain} signals={','.join(capable)}",
                    "Publish null MX (0 .), SPF v=spf1 -all and DMARC "
                    "p=reject for every no-mail domain.",
                    "CWE-290", domain)
        # Subdomain coverage: mail subdomain, no own DMARC, parent
        # policy does not cover subdomains with enforcement.
        parent = _registrable(domain)
        if domain != parent and (snap["mx_hosts"] or snap["known_senders"]
                                 or snap["spf"]["present"]) \
                and not dmarc["present"]:
            parent_snap = by_domain.get(parent)
            parent_sp = ""
            if parent_snap:
                parent_sp = parent_snap["dmarc"]["sp"] or \
                    parent_snap["dmarc"]["policy"]
            if _DMARC_RANK.get(parent_sp, -1) < 1:
                add(Severity.MEDIUM,
                    "email_security.discovery."
                    "subdomain_without_dmarc_coverage",
                    f"Mail subdomain {domain} has no DMARC coverage",
                    "The subdomain sends/receives mail, publishes no "
                    "DMARC record of its own, and the organisational "
                    "policy does not enforce on subdomains (sp absent "
                    "or none): it can be spoofed independently of "
                    "the parent domain.",
                    f"domain={domain} parent={parent} "
                    f"parent_sp={parent_sp or 'absent'}",
                    "Publish a DMARC record for the subdomain or set "
                    "sp=quarantine/reject on the parent.",
                    "CWE-290", domain)
        # Stale SPF include: target snapshot in corpus authorises
        # nothing (v=spf1 -all with no mechanisms).
        for include in sorted(snap["spf"]["includes"]):
            target = by_domain.get(include)
            if target and target["spf"]["present"] \
                    and not target["spf"]["mechanisms"] \
                    and target["spf"]["terminator"] == "-all":
                add(Severity.LOW,
                    "email_security.discovery.stale_spf_include",
                    f"{domain} SPF includes offboarded vendor "
                    f"{include}",
                    "The included domain's own SPF now authorises no "
                    "senders (v=spf1 -all): the vendor was offboarded "
                    "but the include remains, burning SPF lookup "
                    "budget and reviving if the vendor domain is "
                    "re-registered.",
                    f"domain={domain} include={include}",
                    "Remove stale includes; re-audit SPF after every "
                    "vendor offboarding.",
                    "CWE-1104", domain)
        # Report recipients without authorisation in the corpus.
        for recipient in dmarc["rua_domains"] + dmarc["ruf_domains"]:
            if _registrable(recipient) != _registrable(domain) \
                    and domain not in snap["report_authorizations"] \
                    and not any(domain in s["report_authorizations"]
                                for s in snaps
                                if _registrable(s["domain"]) ==
                                _registrable(recipient)):
                add(Severity.MEDIUM,
                    "email_security.discovery."
                    "dmarc_report_recipient_unauthorized",
                    f"DMARC reports for {domain} go to unauthorised "
                    f"external domain {recipient}",
                    "Aggregate/forensic reports are directed to an "
                    "external domain with no "
                    "<domain>._report._dmarc authorisation record in "
                    "the corpus; conforming receivers will not send "
                    "them, so the domain is flying blind -- or "
                    "reports leak sender intelligence.",
                    f"domain={domain} recipient={recipient}",
                    "Publish the external-report authorisation record "
                    "at the recipient domain or move reporting "
                    "in-house.",
                    "CWE-200", domain)
                break
        for recipient in snap["tls_rpt"]["rua_domains"]:
            if _registrable(recipient) != _registrable(domain) \
                    and domain not in snap["report_authorizations"]:
                add(Severity.LOW,
                    "email_security.discovery."
                    "tls_report_recipient_unauthorized",
                    f"TLS-RPT reports for {domain} go to external "
                    f"domain {recipient}",
                    "SMTP TLS failure reports (which reveal sending "
                    "infrastructure and failure modes) are directed "
                    "outside the organisation with no authorisation "
                    "record in the corpus.",
                    f"domain={domain} recipient={recipient}",
                    "Confirm the TLS-RPT recipient is an authorised "
                    "processor; otherwise report in-house.",
                    "CWE-200", domain)
                break
        for entry in snap["mx"]:
            if entry["host"] and entry["starttls"] is False:
                add(Severity.MEDIUM,
                    "email_security.discovery.mx_host_no_starttls",
                    f"MX host {entry['host']} for {domain} offers no "
                    f"STARTTLS",
                    "Inbound mail to this MX host travels in cleartext "
                    "and can be read or altered in transit; MTA-STS "
                    "enforcement cannot protect a host that never "
                    "offers TLS.",
                    f"domain={domain} mx={entry['host']}",
                    "Enable STARTTLS with a valid certificate on "
                    "every MX host.",
                    "CWE-319", domain)
        if snap["bimi"]["present"] and not (
                dmarc["policy"] in ("quarantine", "reject")
                and (dmarc["pct"] is None or dmarc["pct"] >= 100)):
            add(Severity.LOW,
                "email_security.discovery.bimi_without_dmarc_enforcement",
                f"BIMI published for {domain} without DMARC "
                f"enforcement",
                "BIMI indicators only display under DMARC "
                "quarantine/reject at pct=100; publishing BIMI "
                "without enforcement gives no brand protection "
                "while signalling a half-finished deployment.",
                f"domain={domain} dmarc_p={dmarc['policy'] or 'absent'} "
                f"pct={dmarc['pct']}",
                "Reach DMARC enforcement before relying on BIMI.",
                "CWE-290", domain)

    inventory = {
        "domains": sorted(by_domain),
        "mx_hosts": {h: sorted(d) for h, d in sorted(mx_domains.items())},
        "senders": sender_inventory,
        "spf_includes": {s["domain"]: sorted(s["spf"]["includes"])
                         for s in snaps if s["spf"]["includes"]},
        "report_recipients": sorted({
            r for s in snaps
            for r in s["dmarc"]["rua_domains"] + s["tls_rpt"]["rua_domains"]}),
        "intel_version": EMAIL_INTEL_VERSION,
        "discovery_scope": "corpus-seeded offline; no DNS/internet "
                           "crawl, nothing sent or probed; senders "
                           "absent from supplied reports are invisible",
    }
    return findings, inventory


# --------------------------------------------------------------------------
# Snapshot differential
# --------------------------------------------------------------------------

def _portfolio(value: Any) -> Dict[str, Dict[str, Any]]:
    """A snapshot is one domain dict, a list of them, or a bundle
    dict with domains/corpus + dmarc_reports."""
    if isinstance(value, dict) and any(
            key in value for key in ("domains", "corpus", "snapshots",
                                     "domain_snapshots")):
        items = []
        for key in ("domains", "corpus", "snapshots", "domain_snapshots"):
            if isinstance(value.get(key), list):
                items = value[key]
                break
    elif isinstance(value, (list, tuple)):
        items = list(value)
    elif isinstance(value, dict):
        items = [value]
    else:
        items = []
    out: Dict[str, Dict[str, Any]] = {}
    for item in list(items)[:MAX_CORPUS_DOMAINS]:
        snap = normalize_snapshot(item)
        if snap["domain"]:
            out[snap["domain"]] = snap
    return out


def _bundle_reports(value: Any) -> List[Any]:
    if isinstance(value, dict):
        reports = value.get("dmarc_reports") or value.get("reports") or []
        return list(reports) if isinstance(reports, list) else [reports]
    return []


def _unauthorized_sources(value: Any,
                          portfolio: Dict[str, Dict[str, Any]]
                          ) -> Set[Tuple[str, str]]:
    known: Dict[str, Set[str]] = defaultdict(set)
    for snap in portfolio.values():
        known[snap["domain"]] |= snap["known_senders"]
    out: Set[Tuple[str, str]] = set()
    for report in _bundle_reports(value):
        for row in parse_dmarc_aggregate(report):
            if row["spf_aligned"] or row["dkim_aligned"]:
                continue
            source = row["source_org"] or row["source_ip"]
            if source and not _known_sender(
                    row, known.get(row["domain"], set())):
                out.add((row["domain"], source))
    return out


def analyze_email_differential(
        baseline: Any, current: Any
) -> Tuple[List[Finding], Dict[str, Any]]:
    """Prove mail-auth posture regressions between two snapshots.

    Each side is a domain snapshot, a list of snapshots (portfolio),
    or a bundle ``{"domains": [...], "dmarc_reports": [...]}``.
    Improvements and identical snapshots produce no findings; domains
    only in the current portfolio are inventory, not regressions.
    """
    base = _portfolio(baseline)
    cur = _portfolio(current)
    findings: List[Finding] = []

    def add(sev, check_id, title, desc, evidence, remediation, cwe,
            domain=""):
        findings.append(_finding(sev, check_id, title, desc,
                                 evidence=evidence,
                                 remediation=remediation, cwe=cwe,
                                 domain=domain))

    for domain in sorted(set(base) & set(cur)):
        old, new = base[domain], cur[domain]
        od, nd = old["dmarc"], new["dmarc"]
        weakened = []
        if _DMARC_RANK.get(nd["policy"], -1) < \
                _DMARC_RANK.get(od["policy"], -1):
            weakened.append(f"p {od['policy'] or 'absent'}->"
                            f"{nd['policy'] or 'absent'}")
        old_pct = 100 if od["pct"] is None else od["pct"]
        new_pct = 100 if nd["pct"] is None else nd["pct"]
        if od["present"] and nd["present"] and new_pct < old_pct:
            weakened.append(f"pct {old_pct}->{new_pct}")
        old_sp = od["sp"] or od["policy"]
        new_sp = nd["sp"] or nd["policy"]
        if _DMARC_RANK.get(new_sp, -1) < _DMARC_RANK.get(old_sp, -1):
            weakened.append(f"sp {old_sp or 'absent'}->"
                            f"{new_sp or 'absent'}")
        if weakened:
            add(Severity.HIGH, "email_security.diff.dmarc_policy_weakened",
                f"DMARC enforcement weakened for {domain}: "
                + "; ".join(weakened),
                "The current snapshot enforces DMARC less than the "
                "baseline; spoofed mail that was quarantined/rejected "
                "is delivered again.",
                f"domain={domain} " + "; ".join(weakened),
                "Restore the baseline DMARC policy/pct/sp.",
                "CWE-290", domain)
        relaxed = [name for name in ("adkim", "aspf")
                   if od[name] == "s" and nd[name] != "s"]
        if relaxed:
            add(Severity.LOW, "email_security.diff.dmarc_alignment_relaxed",
                f"DMARC alignment relaxed for {domain}: "
                + ", ".join(relaxed),
                "Strict alignment was relaxed to relaxed mode; any "
                "subdomain's SPF/DKIM now aligns for the "
                "organisational domain, widening the spoofing "
                "surface to every subdomain sender.",
                f"domain={domain} relaxed={','.join(relaxed)}",
                "Restore strict alignment (adkim=s; aspf=s) if "
                "senders support it.",
                "CWE-290", domain)

        old_term = old["spf"]["terminator"]
        new_term = new["spf"]["terminator"]
        if old["spf"]["present"] and (
                not new["spf"]["present"]
                or _SPF_ALL_RANK.get(new_term, 1) <
                _SPF_ALL_RANK.get(old_term, 1)):
            add(Severity.HIGH, "email_security.diff.spf_policy_weakened",
                f"SPF policy weakened for {domain}: "
                f"{old_term or 'no terminator'} -> "
                f"{new_term or 'absent'}",
                "The SPF terminator moved away from hard fail (or "
                "SPF was removed); unauthorised senders now get a "
                "softer verdict.",
                f"domain={domain} spf {old_term or 'none'}->"
                f"{new_term or 'absent'}",
                "Restore SPF with -all once all senders are "
                "inventoried.",
                "CWE-290", domain)
        new_mechs = {m for m in new["spf"]["mechanisms"]
                     - old["spf"]["mechanisms"]
                     if m.startswith(("include:", "ip4:", "ip6:", "a",
                                      "mx", "exists:", "redirect="))}
        if new_mechs:
            add(Severity.MEDIUM,
                "email_security.diff.spf_new_sender_authorized",
                f"New sender(s) authorised in SPF for {domain}: "
                + ", ".join(sorted(new_mechs)),
                "The current SPF authorises sending mechanisms the "
                "baseline did not; every new include/ip range is a "
                "new party that can send aligned mail as the domain.",
                f"domain={domain} mechanisms="
                f"{','.join(sorted(new_mechs))}",
                "Confirm each new sender is an authorised service; "
                "remove anything unrecognised.",
                "CWE-290", domain)

        for selector in sorted(set(old["dkim"]) - set(new["dkim"])):
            add(Severity.MEDIUM, "email_security.diff.dkim_selector_removed",
                f"DKIM selector removed for {domain}: {selector}",
                "A selector present in the baseline is gone; mail "
                "still signed with it (in flight, forwarded, or from "
                "a forgotten service) no longer verifies.",
                f"domain={domain} selector={selector}",
                "Restore the selector or confirm nothing signs with "
                "it before removal.",
                "CWE-347", domain)
        for selector in sorted(set(old["dkim"]) & set(new["dkim"])):
            o, n = old["dkim"][selector], new["dkim"][selector]
            if (o["bits"] and n["bits"] and n["bits"] < o["bits"]) or \
                    (n["revoked"] and not o["revoked"]):
                add(Severity.MEDIUM, "email_security.diff.dkim_key_weakened",
                    f"DKIM key weakened for {domain} selector "
                    f"{selector}",
                    "The selector's key shrank or was revoked between "
                    "snapshots; short RSA keys can be factored and a "
                    "revoked key breaks verification for legitimate "
                    "mail.",
                    f"domain={domain} selector={selector} "
                    f"bits {o['bits']}->{n['bits']} "
                    f"revoked={n['revoked']}",
                    "Rotate to a fresh >=2048-bit key on a new "
                    "selector.",
                    "CWE-326", domain)

        added_mx = new["mx_hosts"] - old["mx_hosts"]
        if added_mx and old["mx_hosts"]:
            add(Severity.MEDIUM, "email_security.diff.mx_host_added",
                f"New MX host(s) for {domain}: "
                + ", ".join(sorted(added_mx)),
                "Inbound mail for the domain now also routes to "
                "hosts the baseline did not list; an unrecognised MX "
                "host reads or drops the domain's mail.",
                f"domain={domain} mx_added={','.join(sorted(added_mx))}",
                "Confirm the new MX hosts are authorised mail "
                "providers.",
                "CWE-350", domain)
        if old["mx_hosts"] and not new["mx_hosts"] and not new["parked"]:
            add(Severity.MEDIUM,
                "email_security.diff.mx_all_removed_or_null",
                f"All MX hosts removed/nulled for {domain}",
                "The baseline received mail; the current snapshot "
                "has no MX (or null MX) without being declared "
                "parked: inbound mail is refused or falls back to "
                "the A record.",
                f"domain={domain} mx {','.join(sorted(old['mx_hosts']))}"
                f"->none",
                "Restore MX records or declare the domain no-mail "
                "with the full parked-domain record set.",
                "CWE-350", domain)

        om, nm = old["mta_sts"], new["mta_sts"]
        mta_weak = []
        if _MTA_RANK.get(nm["mode"], -1) < _MTA_RANK.get(om["mode"], -1):
            mta_weak.append(f"mode {om['mode'] or 'absent'}->"
                            f"{nm['mode'] or 'absent'}")
        if om["max_age"] and nm["max_age"] and \
                nm["max_age"] < om["max_age"] // 2:
            mta_weak.append(f"max_age {om['max_age']}->{nm['max_age']}")
        if om["mx"] and any(p.startswith("*.") for p in nm["mx"]) \
                and not any(p.startswith("*.") for p in om["mx"]):
            mta_weak.append("mx pattern widened to wildcard")
        if mta_weak:
            add(Severity.MEDIUM, "email_security.diff.mta_sts_weakened",
                f"MTA-STS weakened for {domain}: " + "; ".join(mta_weak),
                "SMTP TLS policy enforcement regressed; downgrade "
                "attacks against inbound mail are easier than at "
                "baseline.",
                f"domain={domain} " + "; ".join(mta_weak),
                "Restore MTA-STS mode: enforce with the baseline "
                "max_age and MX patterns.",
                "CWE-319", domain)
        if old["tls_rpt"]["present"] and not new["tls_rpt"]["present"]:
            add(Severity.LOW, "email_security.diff.tls_rpt_removed",
                f"TLS-RPT removed for {domain}",
                "SMTP TLS failure reporting was removed; TLS "
                "downgrade/failure against inbound mail is no longer "
                "visible.",
                f"domain={domain}",
                "Restore the TLS-RPT record.",
                "CWE-778", domain)
        if old["bimi"]["present"] and not new["bimi"]["present"]:
            add(Severity.LOW, "email_security.diff.bimi_removed",
                f"BIMI removed for {domain}",
                "The brand indicator record present at baseline is "
                "gone; verified-brand display in supporting clients "
                "is lost.",
                f"domain={domain}",
                "Restore BIMI (and its VMC) if brand display is "
                "intended.",
                "CWE-290", domain)

        def caa_issuers(values: Iterable[str]) -> Set[str]:
            out = set()
            for value in values:
                m = re.search(r'(?:issuewild|issue)\s+"([^";]+)', value)
                if m:
                    out.add(m.group(1).strip().lower())
            return out
        old_issuers, new_issuers = caa_issuers(old["caa"]), \
            caa_issuers(new["caa"])
        if (old["caa"] and not new["caa"]) or \
                (new_issuers - old_issuers and old_issuers):
            add(Severity.MEDIUM, "email_security.diff.caa_policy_weakened",
                f"CAA policy weakened for {domain}",
                "Certificate issuance restrictions were removed or "
                "a new issuer was authorised; more parties can now "
                "obtain certificates for the domain (including mail "
                "hosts).",
                f"domain={domain} issuers "
                f"{','.join(sorted(old_issuers)) or 'none'}->"
                f"{','.join(sorted(new_issuers)) or 'none'}",
                "Restore the baseline CAA issuer set.",
                "CWE-295", domain)

        old_recipients = set(od["rua_domains"]) | \
            set(old["tls_rpt"]["rua_domains"])
        new_recipients = set(nd["rua_domains"]) | \
            set(new["tls_rpt"]["rua_domains"])
        moved = {r for r in new_recipients - old_recipients
                 if _registrable(r) != _registrable(domain)}
        if moved:
            add(Severity.MEDIUM,
                "email_security.diff.report_recipient_moved_foreign",
                f"Mail-auth reports for {domain} moved to foreign "
                f"domain(s): {', '.join(sorted(moved))}",
                "DMARC/TLS report recipients changed to external "
                "domains the baseline did not use; sender "
                "intelligence now flows to a new party.",
                f"domain={domain} recipients={','.join(sorted(moved))}",
                "Confirm the new report processor is authorised and "
                "publish external-report authorisation records.",
                "CWE-200", domain)

        old_mx = {e["host"]: e for e in old["mx"] if e["host"]}
        for entry in new["mx"]:
            host = entry["host"]
            if host in old_mx and (
                    (old_mx[host]["starttls"] is True
                     and entry["starttls"] is False)
                    or (old_mx[host]["auth_cleartext"] is False
                        and entry["auth_cleartext"] is True)):
                add(Severity.HIGH, "email_security.diff.mx_transport_weakened",
                    f"MX transport weakened for {domain} host {host}",
                    "STARTTLS was disabled or cleartext AUTH enabled "
                    "on an MX host since the baseline; mail and "
                    "credentials cross the network in cleartext.",
                    f"domain={domain} mx={host} "
                    f"starttls={entry['starttls']} "
                    f"auth_cleartext={entry['auth_cleartext']}",
                    "Restore STARTTLS and TLS-only AUTH on the host.",
                    "CWE-319", domain)

        if old["parked"] and new["parked"] and not old["mx_hosts"] \
                and new["mx_hosts"]:
            add(Severity.HIGH, "email_security.diff.parked_domain_activated",
                f"Parked domain {domain} became mail-capable",
                "A domain declared parked/no-mail in both snapshots "
                "gained real MX hosts; parked brand domains that "
                "start receiving mail are a hijack/shadow-service "
                "signal.",
                f"domain={domain} mx={','.join(sorted(new['mx_hosts']))}",
                "Confirm the activation is authorised or restore "
                "null MX + SPF -all + DMARC p=reject.",
                "CWE-290", domain)

    base_sources = _unauthorized_sources(baseline, base)
    cur_sources = _unauthorized_sources(current, cur)
    for domain, source in sorted(cur_sources - base_sources):
        add(Severity.HIGH,
            "email_security.diff.new_unauthorized_sender_source",
            f"New unauthorised sending source for {domain}: {source}",
            "Aggregate reports in the current snapshot show a "
            "failing, unknown sending source that the baseline "
            "reports did not: new spoofing or a shadow service "
            "since the baseline.",
            f"domain={domain} source={source}",
            "Identify and authorise or block the source; keep "
            "DMARC enforcement on.",
            "CWE-290", domain)

    summary = {
        "domains_compared": sorted(set(base) & set(cur)),
        "regressions": len(findings),
        "check_ids": sorted({f.metadata["check_id"] for f in findings}),
        "intel_version": EMAIL_INTEL_VERSION,
    }
    return findings, summary
