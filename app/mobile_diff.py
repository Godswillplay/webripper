"""Mobile corpus discovery + version differential (Wave 13 D4 organ).

Single-artifact analysis (``app.mobile`` / ``app.mobile_deep``) scores
one package in isolation.  Dedicated mobile tools also answer two
cross-artifact questions, offline, from artifacts the operator already
holds:

* **Discovery** -- given a corpus of app snapshots (several builds,
  sibling/companion apps, a store dump), discover the graph inside it:
  custom-scheme collisions (scheme hijack), lookalike package IDs
  signed by someone else (clone/repackage), one package ID under
  multiple signers, App-Link domains claimed under multiple signers,
  provider-authority and exported-component collisions, credential
  endpoints on hosts no app in the corpus claims, cleartext endpoints,
  dangerous-permission outliers inside a signer family, and SDK
  version skew across the corpus.
* **Differential** -- given a baseline and a current snapshot of the
  same app, prove what regressed: new unguarded exported components,
  guards removed, new dangerous permissions, target/min SDK
  downgrades, signer or signing-scheme change, new cleartext /
  third-party hosts, new tracker SDKs, SDK downgrades, new custom
  schemes, network-security weakening, debuggable/testOnly/backup
  posture flips, and App-Link domains dropped.

Inputs are ``MobileAnalysisResult`` objects, their ``to_dict()``
snapshots, plain snapshot dicts in the same shape, or artifact paths
(analysed locally via ``analyze_mobile_artifact``; nothing is
executed, fetched or contacted).  Findings are static observations
(``tier="observed"``), never VERIFIED.  Discovery is corpus-seeded
offline by design -- it discovers relationships inside supplied
artifacts, it does not crawl stores or the internet, and the lane
still has no bytecode taint or dynamic analysis.  That limit is
published in ``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from .models import Finding, Severity

MOBILE_INTEL_VERSION = "2026-12-31.1"
MAX_CORPUS_APPS = 500

CHECK_IDS: Tuple[str, ...] = (
    "mobile.discovery.same_package_multiple_signers",
    "mobile.discovery.lookalike_package_id",
    "mobile.discovery.scheme_collision",
    "mobile.discovery.applink_domain_multiple_signers",
    "mobile.discovery.provider_authority_collision",
    "mobile.discovery.exported_component_collision",
    "mobile.discovery.credential_endpoint_foreign_host",
    "mobile.discovery.cleartext_endpoint_discovered",
    "mobile.discovery.permission_outlier_in_family",
    "mobile.discovery.sdk_version_skew",
    "mobile.diff.new_exported_component",
    "mobile.diff.component_guard_removed",
    "mobile.diff.new_dangerous_permission",
    "mobile.diff.target_sdk_downgrade",
    "mobile.diff.min_sdk_downgrade",
    "mobile.diff.signing_certificate_changed",
    "mobile.diff.signing_scheme_downgrade",
    "mobile.diff.new_cleartext_endpoint",
    "mobile.diff.new_third_party_host",
    "mobile.diff.new_tracker_sdk",
    "mobile.diff.sdk_version_downgrade",
    "mobile.diff.new_custom_url_scheme",
    "mobile.diff.network_security_weakened",
    "mobile.diff.debuggable_or_testonly_enabled",
    "mobile.diff.allow_backup_enabled",
    "mobile.diff.applink_domain_removed",
)

# Dangerous / high-risk permissions (mirrors app.mobile's set; kept
# local so this module never imports the artifact analyzer at load).
DANGEROUS_PERMISSIONS = frozenset((
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS", "android.permission.READ_CALL_LOG",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.WRITE_SETTINGS",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.READ_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
))

# Schemes any app may legitimately claim; a collision is not hijack.
_GENERIC_SCHEMES = frozenset((
    "http", "https", "mailto", "tel", "sms", "smsto", "geo", "market",
    "intent", "content", "file", "data", "about", "blob", "ws", "wss",
    "ftp", "ssh", "bitcoin", "urn",
))

_IGNORED_HOSTS = frozenset((
    "localhost", "127.0.0.1", "0.0.0.0", "10.0.2.2", "::1",
    "schemas.android.com", "www.w3.org", "w3.org", "www.apple.com",
    "apple.com", "example.com", "example.org", "example.net",
    "purl.org", "www.apache.org", "apache.org",
))

_CREDENTIAL_PATH = re.compile(
    r"(?:^|[/._-])(?:login|log-in|signin|sign-in|auth|oauth|token|"
    r"password|passwd|credential|session)(?:[/._-]|$)", re.I)

_HOMOGLYPH = {"0": "o", "1": "l", "3": "e", "5": "s", "rn": "m",
              "vv": "w", "cl": "d"}


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", **meta: Any) -> Finding:
    return Finding(
        severity=sev, category="mobile", title=title, description=desc,
        evidence=evidence[:500], remediation=remediation,
        confidence="LIKELY" if sev != Severity.INFO else "INFO",
        tier="observed",
        metadata={"check_id": check_id, "kind": check_id,
                  "lane": "mobile", "tier": "observed",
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


def _signer_ids(signing: Any) -> Set[str]:
    out: Set[str] = set()
    if not isinstance(signing, dict):
        return out
    for key in ("fingerprints", "cert_fingerprints", "signers"):
        for value in _str_list(signing.get(key)):
            out.add(value.strip().lower().replace(":", ""))
    for cert in signing.get("certificates") or []:
        if not isinstance(cert, dict):
            continue
        fp = str(cert.get("fingerprint") or cert.get("sha256")
                  or cert.get("cert_sha256") or "").strip()
        if fp:
            out.add(fp.lower().replace(":", ""))
        elif cert.get("cn") or cert.get("org"):
            out.add("subject:" + str(cert.get("cn") or "").strip().lower()
                    + "|" + str(cert.get("org") or "").strip().lower())
    return {s for s in out if s}


def normalize_snapshot(value: Any) -> Dict[str, Any]:
    """Normalise a result / snapshot dict / artifact path to one shape."""
    if isinstance(value, (str,)) or hasattr(value, "__fspath__"):
        from .mobile import analyze_mobile_artifact
        value = analyze_mobile_artifact(str(value))
    if hasattr(value, "to_dict"):
        value = value.to_dict()
    if not isinstance(value, dict):
        value = {}
    signing = value.get("signing") if isinstance(
        value.get("signing"), dict) else {}
    network = value.get("network_config") if isinstance(
        value.get("network_config"), dict) else {}
    posture = value.get("posture") if isinstance(
        value.get("posture"), dict) else {}
    components = []
    for comp in value.get("exported_components") or []:
        if isinstance(comp, dict) and comp.get("name"):
            components.append({
                "name": str(comp["name"]),
                "type": str(comp.get("type") or ""),
                "permission": str(comp.get("permission") or ""),
                "authorities": _str_list(
                    str(comp.get("authorities") or "").split(";")
                    if isinstance(comp.get("authorities"), str)
                    else comp.get("authorities")),
            })
    sdks = []
    for sdk in value.get("sdk_inventory") or []:
        if isinstance(sdk, dict) and sdk.get("name"):
            sdks.append({
                "name": str(sdk["name"]),
                "version": str(sdk.get("version") or ""),
                "tracker": bool(sdk.get("tracker")),
                "category": str(sdk.get("category") or ""),
            })
    schemes: Set[str] = set()
    scheme_hosts: Set[str] = set()
    for entry in _str_list(value.get("url_schemes")):
        scheme = entry.split("://", 1)[0].strip().lower()
        if scheme:
            schemes.add(scheme)
            scheme_hosts.add(entry.strip().lower())
    return {
        "package_id": str(value.get("package_id") or "").strip(),
        "platform": str(value.get("platform") or "unknown"),
        "version_name": str(value.get("version_name") or ""),
        "version_code": str(value.get("version_code") or ""),
        "min_sdk": value.get("min_sdk"),
        "target_sdk": value.get("target_sdk"),
        "permissions": set(_str_list(value.get("permissions"))),
        "exported_components": components,
        "url_schemes": schemes,
        "scheme_hosts": scheme_hosts,
        "associated_domains": {d.strip().lower().lstrip("*.")
                               for d in _str_list(
                                   value.get("associated_domains"))},
        "discovered_urls": _str_list(value.get("discovered_urls"),
                                     cap=5000),
        "sdk_inventory": sdks,
        "signers": _signer_ids(signing),
        "signing_schemes": {s.lower() for s in _str_list(
            signing.get("schemes"))},
        "rotation_lineage": bool(signing.get("rotation_lineage")),
        "network_config": network,
        "posture": posture,
        "artifact_path": str(value.get("artifact_path") or ""),
    }


def _hosts(urls: Iterable[str], scheme: str = "") -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = defaultdict(list)
    for url in urls:
        try:
            parsed = urlparse(url)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower()
        if not host or host in _IGNORED_HOSTS:
            continue
        if scheme and parsed.scheme.lower() != scheme:
            continue
        out[host].append(url)
    return dict(out)


def _covered(host: str, domains: Set[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net",
                                          "ac", "gov") \
            and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _first_party(host: str, domains: Set[str]) -> bool:
    """Claimed, under a claimed domain, or same registrable domain
    as a claimed domain (api.brand.example vs app.brand.example)."""
    return _covered(host, domains) or any(
        _registrable(host) == _registrable(d) for d in domains)


def _version_tuple(version: str) -> Tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version or "")[:4])


def _edit_distance(a: str, b: str, cap: int = 2) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        if min(cur) > cap:
            return cap + 1
        prev = cur
    return prev[-1]


def _skeleton(text: str) -> str:
    out = text.lower()
    for src, dst in (("rn", "m"), ("vv", "w"), ("cl", "d")):
        out = out.replace(src, dst)
    return "".join(_HOMOGLYPH.get(ch, ch) for ch in out)


def _lookalike_package(a: str, b: str) -> bool:
    if a == b:
        return False
    if _skeleton(a) == _skeleton(b):
        return True
    seg_a, seg_b = a.split("."), b.split(".")
    if len(seg_a) != len(seg_b) or len(seg_a) < 2:
        return False
    differing = [(x, y) for x, y in zip(seg_a, seg_b) if x != y]
    if len(differing) != 1:
        return False
    x, y = differing[0]
    return min(len(x), len(y)) >= 3 and _edit_distance(x, y) <= 2


# --------------------------------------------------------------------------
# Corpus discovery
# --------------------------------------------------------------------------

def discover_mobile_corpus(
        corpus: Sequence[Any]) -> Tuple[List[Finding], Dict[str, Any]]:
    """Discover cross-app relationships inside a supplied app corpus.

    Returns ``(findings, inventory)`` where inventory is the discovered
    graph (packages, signers, schemes, hosts, SDKs), classified.
    """
    apps = [normalize_snapshot(item)
            for item in list(corpus or [])[:MAX_CORPUS_APPS]]
    apps = [a for a in apps if a["package_id"] or a["discovered_urls"]]
    findings: List[Finding] = []
    by_package: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for app in apps:
        if app["package_id"]:
            by_package[app["package_id"]].append(app)
    packages = sorted(by_package)

    # Same package ID under multiple signers: repackaged build.
    for pkg in packages:
        signers: Set[str] = set()
        for app in by_package[pkg]:
            signers |= app["signers"]
        known = {s for s in signers if s}
        # Multiple certs on one build (rotation lineage) arrive as one
        # app entry; distinct signer sets across entries is the signal.
        signer_sets = {frozenset(a["signers"]) for a in by_package[pkg]
                       if a["signers"]}
        if len(signer_sets) > 1 and not any(
                a["rotation_lineage"] for a in by_package[pkg]):
            findings.append(_finding(
                Severity.HIGH,
                "mobile.discovery.same_package_multiple_signers",
                f"Package {pkg} appears under multiple signing keys",
                "The corpus holds builds of one package ID signed by "
                "different keys with no rotation lineage; at most one "
                "is the genuine release line, the rest are repackaged.",
                evidence=f"package={pkg} signer_sets={len(signer_sets)}",
                remediation="Verify the genuine signer fingerprint via "
                            "the store/assetlinks record; treat other "
                            "builds as untrusted.",
                cwe="CWE-347", package_id=pkg))

    # Lookalike package IDs signed by someone else: clone/repackage.
    for i, pkg_a in enumerate(packages):
        for pkg_b in packages[i + 1:]:
            if not _lookalike_package(pkg_a.lower(), pkg_b.lower()):
                continue
            signers_a = set().union(
                *(a["signers"] for a in by_package[pkg_a])) \
                if by_package[pkg_a] else set()
            signers_b = set().union(
                *(a["signers"] for a in by_package[pkg_b])) \
                if by_package[pkg_b] else set()
            if signers_a and signers_b and signers_a & signers_b:
                continue  # same-signer family variant, not a clone
            findings.append(_finding(
                Severity.HIGH, "mobile.discovery.lookalike_package_id",
                f"Lookalike package IDs: {pkg_a} vs {pkg_b}",
                "Two package IDs in the corpus differ by a homoglyph "
                "or <=2-edit segment and are not signed by a common "
                "key; one is positioned to be mistaken for the other.",
                evidence=f"{pkg_a} <> {pkg_b}",
                remediation="Confirm which package/signer is genuine; "
                            "report the clone to the store.",
                cwe="CWE-290", package_id=pkg_a))

    # Custom-scheme collisions across packages: scheme hijack surface.
    scheme_owners: Dict[str, Set[str]] = defaultdict(set)
    for app in apps:
        for scheme in app["url_schemes"] - _GENERIC_SCHEMES:
            if app["package_id"]:
                scheme_owners[scheme].add(app["package_id"])
    for scheme, owners in sorted(scheme_owners.items()):
        if len(owners) > 1:
            findings.append(_finding(
                Severity.MEDIUM, "mobile.discovery.scheme_collision",
                f"Custom URL scheme '{scheme}://' claimed by "
                f"{len(owners)} packages",
                "Any installed app claiming the same custom scheme "
                "can intercept deep links (and any tokens in them) "
                "meant for the others.",
                evidence=f"scheme={scheme} owners={','.join(sorted(owners))}",
                remediation="Move to verified HTTPS App Links; "
                            "validate all deep-link parameters.",
                cwe="CWE-939"))

    # App-Link domains claimed under multiple signers.
    domain_claims: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for app in apps:
        for domain in app["associated_domains"]:
            domain_claims[domain].append(app)
    for domain, claimants in sorted(domain_claims.items()):
        pkgs = {a["package_id"] for a in claimants if a["package_id"]}
        signer_sets = [a["signers"] for a in claimants if a["signers"]]
        disjoint = any(not (x & y) for i, x in enumerate(signer_sets)
                       for y in signer_sets[i + 1:])
        if len(pkgs) > 1 and disjoint:
            findings.append(_finding(
                Severity.HIGH,
                "mobile.discovery.applink_domain_multiple_signers",
                f"App-Link domain {domain} claimed under multiple signers",
                "Verified links for one domain can only belong to the "
                "signer named in assetlinks/AASA; another signer "
                "claiming it is positioned to intercept those links.",
                evidence=f"domain={domain} "
                         f"packages={','.join(sorted(pkgs))}",
                remediation="Audit assetlinks.json/AASA fingerprints; "
                            "remove unrecognised claimants.",
                cwe="CWE-939"))

    # Provider-authority collisions across packages.
    authority_owners: Dict[str, Set[str]] = defaultdict(set)
    component_owners: Dict[str, List[Tuple[str, Dict[str, Any]]]] = \
        defaultdict(list)
    for app in apps:
        for comp in app["exported_components"]:
            for authority in comp["authorities"]:
                if app["package_id"]:
                    authority_owners[authority].add(app["package_id"])
            if app["package_id"] and not comp["permission"]:
                component_owners[comp["name"]].append(
                    (app["package_id"], comp))
    for authority, owners in sorted(authority_owners.items()):
        if len(owners) > 1:
            findings.append(_finding(
                Severity.MEDIUM,
                "mobile.discovery.provider_authority_collision",
                f"Content-provider authority '{authority}' claimed by "
                f"{len(owners)} packages",
                "Duplicate provider authorities cause install "
                "conflicts and can route content:// access to the "
                "wrong app.",
                evidence=f"authority={authority} "
                         f"owners={','.join(sorted(owners))}",
                remediation="Namespace authorities per package; guard "
                            "exported providers with signature "
                            "permissions.",
                cwe="CWE-926"))
    for name, owners in sorted(component_owners.items()):
        pkgs = {pkg for pkg, _ in owners}
        if len(pkgs) > 1:
            findings.append(_finding(
                Severity.MEDIUM,
                "mobile.discovery.exported_component_collision",
                f"Unguarded exported component '{name}' in "
                f"{len(pkgs)} packages",
                "The same unguarded exported component name in "
                "several packages invites intent confusion: callers "
                "can reach a component in the wrong app.",
                evidence=f"component={name} "
                         f"packages={','.join(sorted(pkgs))}",
                remediation="Guard exported components with signature "
                            "permissions or set exported=false.",
                cwe="CWE-926"))

    # Endpoint discovery: credential paths on unclaimed hosts, cleartext.
    claimed: Set[str] = set()
    for app in apps:
        claimed |= app["associated_domains"]
    credential_hosts: Dict[str, Set[str]] = defaultdict(set)
    cleartext_hosts: Dict[str, Set[str]] = defaultdict(set)
    all_hosts: Set[str] = set()
    for app in apps:
        for host, urls in _hosts(app["discovered_urls"]).items():
            all_hosts.add(host)
            for url in urls:
                parsed = urlparse(url)
                if parsed.scheme.lower() == "http":
                    cleartext_hosts[host].add(app["package_id"])
                elif _CREDENTIAL_PATH.search(parsed.path or "") \
                        and not _first_party(host, claimed):
                    credential_hosts[host].add(app["package_id"])
    for host, owners in sorted(credential_hosts.items()):
        findings.append(_finding(
            Severity.MEDIUM,
            "mobile.discovery.credential_endpoint_foreign_host",
            f"Credential endpoint on unclaimed host {host}",
            "A login/auth/token endpoint was discovered on a host no "
            "app in the corpus claims via App Links/associated "
            "domains; confirm it is a first-party auth service, not "
            "a harvest endpoint.",
            evidence=f"host={host} "
                     f"packages={','.join(sorted(o for o in owners if o))}",
            remediation="Confirm ownership of the auth host; prefer "
                        "system-browser OAuth on a claimed domain.",
            cwe="CWE-359"))
    for host, owners in sorted(cleartext_hosts.items()):
        findings.append(_finding(
            Severity.MEDIUM,
            "mobile.discovery.cleartext_endpoint_discovered",
            f"Cleartext HTTP endpoint discovered: {host}",
            "Corpus artifacts reference a plain-HTTP endpoint; "
            "traffic to it is interceptable and modifiable.",
            evidence=f"host={host} "
                     f"packages={','.join(sorted(o for o in owners if o))}",
            remediation="Serve and reference the endpoint over HTTPS "
                        "only; disable cleartext traffic.",
            cwe="CWE-319"))

    # Dangerous-permission outliers inside a signer family (>=3 apps).
    families: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for app in apps:
        for signer in app["signers"]:
            families[signer].append(app)
    reported_outliers: Set[Tuple[str, str]] = set()
    for signer, members in families.items():
        pkgs = {a["package_id"] for a in members if a["package_id"]}
        if len(pkgs) < 3:
            continue
        counts = Counter()
        for app in members:
            for perm in app["permissions"] & DANGEROUS_PERMISSIONS:
                counts[perm] += 1
        for perm, count in sorted(counts.items()):
            if count == 1:
                owner = next(a["package_id"] for a in members
                             if perm in a["permissions"])
                if (owner, perm) in reported_outliers:
                    continue
                reported_outliers.add((owner, perm))
                findings.append(_finding(
                    Severity.LOW,
                    "mobile.discovery.permission_outlier_in_family",
                    f"{owner} alone in its signer family requests "
                    f"{perm.rsplit('.', 1)[-1]}",
                    "One app in a same-signer family requests a "
                    "dangerous permission no sibling requests; "
                    "confirm the feature need or a tampered build.",
                    evidence=f"package={owner} permission={perm} "
                             f"family_size={len(pkgs)}",
                    remediation="Justify the permission or remove it; "
                                "verify the build's provenance.",
                    cwe="CWE-250", package_id=owner))

    # SDK version skew across the corpus (major-version spread).
    sdk_versions: Dict[str, Dict[str, Set[str]]] = defaultdict(
        lambda: defaultdict(set))
    for app in apps:
        for sdk in app["sdk_inventory"]:
            if sdk["version"]:
                sdk_versions[sdk["name"]][sdk["version"]].add(
                    app["package_id"])
    for name, versions in sorted(sdk_versions.items()):
        majors = {_version_tuple(v)[0] for v in versions
                  if _version_tuple(v)}
        if len(versions) > 1 and len(majors) > 1:
            findings.append(_finding(
                Severity.LOW, "mobile.discovery.sdk_version_skew",
                f"SDK {name} ships at {len(versions)} versions "
                f"across the corpus",
                "The same embedded SDK spans major versions across "
                "apps/builds; the oldest copies miss fixes and "
                "privacy changes present in the newest.",
                evidence=f"sdk={name} versions="
                         f"{','.join(sorted(versions))}",
                remediation="Align embedded SDK versions; upgrade the "
                            "oldest copies first.",
                cwe="CWE-1104"))

    inventory = {
        "apps": len(apps),
        "packages": packages,
        "signers": sorted({s for a in apps for s in a["signers"]}),
        "schemes": {s: sorted(o) for s, o in sorted(scheme_owners.items())},
        "associated_domains": sorted(claimed),
        "endpoint_hosts": sorted(all_hosts),
        "sdks": {name: sorted(v) for name, v in sorted(sdk_versions.items())},
        "intel_version": MOBILE_INTEL_VERSION,
        "discovery_scope": "corpus-seeded offline; no store/internet "
                           "crawl, no execution, no dynamic analysis",
    }
    return findings, inventory


# --------------------------------------------------------------------------
# Version differential
# --------------------------------------------------------------------------

def analyze_mobile_differential(
        baseline: Any, current: Any) -> Tuple[List[Finding], Dict[str, Any]]:
    """Prove posture regressions between two snapshots of one app.

    Improvements and identical snapshots produce no findings; a signer
    change is suppressed when the current build carries rotation
    lineage or still carries the baseline certificate.
    """
    base = normalize_snapshot(baseline)
    cur = normalize_snapshot(current)
    findings: List[Finding] = []
    pkg = cur["package_id"] or base["package_id"]

    def add(sev, check_id, title, desc, evidence, remediation, cwe):
        findings.append(_finding(sev, check_id, title, desc,
                                 evidence=evidence,
                                 remediation=remediation, cwe=cwe,
                                 package_id=pkg))

    base_comps = {c["name"]: c for c in base["exported_components"]}
    cur_comps = {c["name"]: c for c in cur["exported_components"]}
    for name in sorted(set(cur_comps) - set(base_comps)):
        comp = cur_comps[name]
        guarded = bool(comp["permission"])
        add(Severity.LOW if guarded else Severity.MEDIUM,
            "mobile.diff.new_exported_component",
            f"New exported {comp['type'] or 'component'}: {name}",
            "The current build exports a component the baseline did "
            "not; " + ("it is permission-guarded."
                       if guarded else
                       "it has no access-controlling permission."),
            f"component={name} type={comp['type']} "
            f"permission={comp['permission'] or 'none'}",
            "Set exported=false or guard with a signature permission.",
            "CWE-926")
    for name in sorted(set(base_comps) & set(cur_comps)):
        if base_comps[name]["permission"] \
                and not cur_comps[name]["permission"]:
            add(Severity.HIGH, "mobile.diff.component_guard_removed",
                f"Exported component lost its permission guard: {name}",
                "The baseline guarded this exported component with "
                f"{base_comps[name]['permission']}; the current build "
                "exports it unguarded.",
                f"component={name} "
                f"was={base_comps[name]['permission']}",
                "Restore the signature-level permission guard.",
                "CWE-926")

    new_perms = (cur["permissions"] - base["permissions"]) \
        & DANGEROUS_PERMISSIONS
    if new_perms:
        add(Severity.MEDIUM, "mobile.diff.new_dangerous_permission",
            "New dangerous permission(s): "
            + ", ".join(sorted(p.rsplit(".", 1)[-1] for p in new_perms)),
            "The current build requests dangerous permissions the "
            "baseline did not.",
            "permissions=" + ",".join(sorted(new_perms)),
            "Justify each new permission or remove it; disclose in "
            "store privacy labels.", "CWE-250")

    for field, check_id, sev, label in (
            ("target_sdk", "mobile.diff.target_sdk_downgrade",
             Severity.MEDIUM, "targetSdkVersion"),
            ("min_sdk", "mobile.diff.min_sdk_downgrade",
             Severity.LOW, "minSdkVersion")):
        old, new = base[field], cur[field]
        if isinstance(old, int) and isinstance(new, int) and new < old:
            add(sev, check_id, f"{label} downgraded {old} -> {new}",
                "Lowering the SDK level re-enables legacy platform "
                "behaviour and weakens default protections.",
                f"{field}: {old}->{new}",
                f"Restore {label} to at least {old}.", "CWE-1104")

    if base["signers"] and cur["signers"] \
            and not (base["signers"] & cur["signers"]) \
            and not cur["rotation_lineage"]:
        add(Severity.HIGH, "mobile.diff.signing_certificate_changed",
            "Signing certificate changed with no rotation lineage",
            "The current build is signed by a different key than the "
            "baseline and carries no key-rotation lineage; it cannot "
            "be an update from the same release line.",
            f"baseline_signers={len(base['signers'])} "
            f"current_signers={len(cur['signers'])}",
            "Verify the new signer via store/assetlinks records; "
            "use APK key rotation lineage for legitimate changes.",
            "CWE-347")
    strong = {"v2", "v3", "v3.1", "v4"}
    if base["signing_schemes"] & strong \
            and cur["signing_schemes"] \
            and not (cur["signing_schemes"] & strong):
        add(Severity.MEDIUM, "mobile.diff.signing_scheme_downgrade",
            "Signing scheme downgraded to v1-only",
            "The baseline used APK Signature Scheme v2+; the current "
            "build is v1 (JAR) only, which does not protect the whole "
            "APK contents.",
            f"schemes: {','.join(sorted(base['signing_schemes']))} -> "
            f"{','.join(sorted(cur['signing_schemes']))}",
            "Enable v2/v3 signing.", "CWE-347")

    base_http = set(_hosts(base["discovered_urls"], "http"))
    cur_http = set(_hosts(cur["discovered_urls"], "http"))
    if cur_http - base_http:
        add(Severity.MEDIUM, "mobile.diff.new_cleartext_endpoint",
            "New cleartext HTTP endpoint host(s): "
            + ", ".join(sorted(cur_http - base_http)),
            "The current build references plain-HTTP endpoints the "
            "baseline did not.",
            "hosts=" + ",".join(sorted(cur_http - base_http)),
            "Serve and reference endpoints over HTTPS only.",
            "CWE-319")
    base_hosts = set(_hosts(base["discovered_urls"], "https"))
    cur_hosts = set(_hosts(cur["discovered_urls"], "https"))
    new_hosts = {h for h in cur_hosts - base_hosts
                 if not _first_party(h, cur["associated_domains"]
                                     | base_hosts)}
    if new_hosts:
        add(Severity.LOW, "mobile.diff.new_third_party_host",
            "New third-party endpoint host(s): "
            + ", ".join(sorted(new_hosts)),
            "The current build talks to HTTPS hosts the baseline did "
            "not and no associated domain covers.",
            "hosts=" + ",".join(sorted(new_hosts)),
            "Confirm each new dependency is intended and assessed.",
            "CWE-200")

    base_sdks = {s["name"]: s for s in base["sdk_inventory"]}
    cur_sdks = {s["name"]: s for s in cur["sdk_inventory"]}
    for name in sorted(set(cur_sdks) - set(base_sdks)):
        if cur_sdks[name]["tracker"]:
            add(Severity.MEDIUM, "mobile.diff.new_tracker_sdk",
                f"New tracker SDK embedded: {name}",
                "The current build embeds a tracker/analytics SDK "
                "the baseline did not.",
                f"sdk={name} version={cur_sdks[name]['version']}",
                "Disclose collection, obtain consent, update privacy "
                "manifest/labels.", "CWE-359")
    for name in sorted(set(base_sdks) & set(cur_sdks)):
        old = _version_tuple(base_sdks[name]["version"])
        new = _version_tuple(cur_sdks[name]["version"])
        if old and new and new < old:
            add(Severity.MEDIUM, "mobile.diff.sdk_version_downgrade",
                f"SDK {name} downgraded "
                f"{base_sdks[name]['version']} -> "
                f"{cur_sdks[name]['version']}",
                "An embedded SDK moved backwards, reintroducing "
                "fixed bugs and privacy behaviour.",
                f"sdk={name} {base_sdks[name]['version']}->"
                f"{cur_sdks[name]['version']}",
                "Upgrade the SDK to at least the baseline version.",
                "CWE-1104")

    new_schemes = (cur["url_schemes"] - base["url_schemes"]) \
        - _GENERIC_SCHEMES
    if new_schemes:
        add(Severity.MEDIUM, "mobile.diff.new_custom_url_scheme",
            "New custom URL scheme(s): "
            + ", ".join(sorted(new_schemes)),
            "The current build registers custom schemes the baseline "
            "did not; other apps can claim the same scheme and "
            "intercept deep links.",
            "schemes=" + ",".join(sorted(new_schemes)),
            "Prefer verified HTTPS App Links; validate deep-link "
            "parameters.", "CWE-939")

    base_net, cur_net = base["network_config"], cur["network_config"]
    weakened = []
    if cur_net.get("uses_cleartext_traffic") is True \
            and base_net.get("uses_cleartext_traffic") is not True:
        weakened.append("usesCleartextTraffic enabled")
    base_pins = set(_str_list(base_net.get("pinned_domains")))
    cur_pins = set(_str_list(cur_net.get("pinned_domains")))
    if base_pins - cur_pins:
        weakened.append("pinning removed for "
                        + ",".join(sorted(base_pins - cur_pins)))
    base_clear = set(_str_list(base_net.get("cleartext_domains")))
    cur_clear = set(_str_list(cur_net.get("cleartext_domains")))
    if cur_clear - base_clear:
        weakened.append("cleartext exception added for "
                        + ",".join(sorted(cur_clear - base_clear)))
    if weakened:
        add(Severity.HIGH, "mobile.diff.network_security_weakened",
            "Network security weakened: " + "; ".join(weakened),
            "The current build's network policy is weaker than the "
            "baseline's.",
            "; ".join(weakened),
            "Restore the baseline network security config.",
            "CWE-319")

    def posture_flag(snap: Dict[str, Any], *keys: str) -> bool:
        for key in keys:
            if snap["posture"].get(key) is True:
                return True
        return False

    if (posture_flag(cur, "debuggable", "test_only", "testOnly")
            and not posture_flag(base, "debuggable", "test_only",
                                 "testOnly")):
        add(Severity.HIGH,
            "mobile.diff.debuggable_or_testonly_enabled",
            "Debuggable/testOnly posture enabled in current build",
            "The baseline was a release posture; the current build "
            "is debuggable or testOnly, permitting debugger "
            "attachment and private-data access.",
            f"posture={cur['posture']}",
            "Ship release builds with debuggable=false and no "
            "testOnly flag.", "CWE-489")
    if posture_flag(cur, "allow_backup", "allowBackup") \
            and not posture_flag(base, "allow_backup", "allowBackup"):
        add(Severity.MEDIUM, "mobile.diff.allow_backup_enabled",
            "allowBackup enabled in current build",
            "App data may now be included in ADB/cloud backups; the "
            "baseline disabled backup.",
            f"posture={cur['posture']}",
            "Set allowBackup=false or strict dataExtractionRules.",
            "CWE-530")

    dropped = base["associated_domains"] - cur["associated_domains"]
    if dropped:
        add(Severity.LOW, "mobile.diff.applink_domain_removed",
            "App-Link domain(s) dropped: " + ", ".join(sorted(dropped)),
            "Verified-link domains present in the baseline are gone; "
            "links for them can now be claimed by other apps.",
            "domains=" + ",".join(sorted(dropped)),
            "Restore the App-Link domains and assetlinks/AASA "
            "records.", "CWE-939")

    summary = {
        "package_id": pkg,
        "baseline_version": base["version_name"],
        "current_version": cur["version_name"],
        "regressions": len(findings),
        "check_ids": sorted({f.metadata["check_id"] for f in findings}),
        "intel_version": MOBILE_INTEL_VERSION,
    }
    return findings, summary
