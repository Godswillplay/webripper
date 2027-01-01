"""
Scan plan estimator and actuals tracker for WebRipper Recon.

Before scanning begins (once the crawl surface is known), estimates HTTP
requests and elapsed time per scanner family based on discovered surface
(pages, files, JS files, forms, parameterized URLs, captured requests) and
scan profile (quick / standard / aggressive). After scanning finishes,
records actual requests and elapsed time per scanner family and stores both
in the ReconReport.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import parse_qs, urlparse

from .models import RipReport, RipperSettings, ScanResult
from .wordlists import load_wordlist


# ---------------------------------------------------------------------------
# Scanner family mapping
# ---------------------------------------------------------------------------

SCANNER_FAMILIES: Dict[str, str] = {
    # Passive offline analysis
    "secrets": "passive",
    "headers": "passive",
    "tech": "passive",
    "javascript": "passive",
    "client_discovery": "passive",
    "forms": "passive",
    "cookies": "passive",
    "emails": "passive",
    "cves": "passive",
    "whitebox": "passive",
    "cloud_posture": "passive",
    "mobile": "passive",
    "container_k8s": "passive",
    "iot_ot": "passive",
    "osint_defense": "passive",
    "privacy": "passive",
    "forensics": "passive",
    "physical": "passive",
    "wireless": "passive",
    "web3": "passive",
    # Surface discovery
    "endpoints": "discovery",
    "paths": "discovery",
    "spa_catalog": "discovery",
    "subdomains": "discovery",
    "github_dork": "discovery",
    # Active vulnerability & canary testing
    "vulns": "active_vulns",
    "stored_xss": "active_vulns",
    "cors": "active_vulns",
    "scenarios": "active_vulns",
    "templates": "active_vulns",
    "graphql": "active_vulns",
    "api_security": "active_vulns",
    "cold_proof": "active_vulns",
    "llmapp": "active_vulns",
    "mcptarget": "active_vulns",
    # Authorization differential testing
    "bola": "authz",
    "auth_flow": "authz",
    "auth_session": "authz",
    "access": "authz",
    "business_logic": "authz",
    "jwt": "authz",
    "oauth": "authz",
    # Network & infrastructure
    "tls": "network",
    "portscan": "network",
    "waf": "network",
    "dns": "network",
    "screenshots": "network",
    # External tool wrappers
    "zap": "external",
    "external_tools": "external",
    # Universal simulation lanes (offline / provided-data analysis)
    "c2_simulation": "passive",
    "evasion_testing": "passive",
    "network_posture": "passive",
    "redteam_post_exploitation": "passive",
    # Live red-team lanes (gated: authorized + allowlist + approval)
    "live_session": "active_vulns",
    "live_privesc": "active_vulns",
    "live_credential_audit": "active_vulns",
    "live_persistence": "active_vulns",
    "live_lateral_ssh": "active_vulns",
    "live_c2": "active_vulns",
    "live_evasion": "active_vulns",
    "live_cleanup": "active_vulns",
    "chain_executor": "authz",
    "counterfactual": "authz",
    # Non-scanner traffic sources recorded in the exchange ledger
    "crawler": "discovery",
    "validator": "other",
    "chains": "other",
    "auth": "authz",
    "imported": "discovery",
}

# Specialist lanes are accounted from the unified registry so a new lane
# can never silently land in the "other" family (supply_chain, database,
# email_security, network_ad and crypto_tls previously did).
from .specialist_registry import SPECIALIST_MODULES as _SPECIALIST_MODULES

for _m in _SPECIALIST_MODULES:
    for _name in (_m.id, *_m.scanner_names):
        SCANNER_FAMILIES.setdefault(_name, _m.scan_plan_family)
del _m, _name

_FAMILY_ORDER = ("passive", "discovery", "active_vulns", "authz", "network", "external", "other")

# Conservative per-request baseline latency (seconds) when delay == 0
_BASE_REQ_SECONDS = 0.08
_PASSIVE_CPU_PER_FILE = 0.02
_VULN_PROBES_PER_TARGET = 22  # XSS(5) + SQLi(1+9+8) worst-case capped midpoint
_STORED_XSS_REVISIT_CAP = 50
_CORS_ORIGINS_PER_URL = 5


def get_scanner_family(scanner_name: str) -> str:
    """Return the scanner family name for *scanner_name*."""
    return SCANNER_FAMILIES.get((scanner_name or "").strip().lower(), "other")


# ---------------------------------------------------------------------------
# Surface inspection
# ---------------------------------------------------------------------------

def summarize_surface(rip_report: Optional[RipReport], settings: RipperSettings) -> Dict[str, int]:
    """Summarize the discovered crawl surface from *rip_report*."""
    files = list(getattr(rip_report, "files", None) or []) if rip_report else []
    pages = list(getattr(rip_report, "pages", None) or []) if rip_report else []
    captured = list(getattr(rip_report, "captured_requests", None) or []) if rip_report else []

    ok_files = [f for f in files if not getattr(f, "error", "")]
    js_files = [
        f for f in ok_files
        if (getattr(f, "local_path", "") or getattr(f, "url", "")).lower().endswith((".js", ".mjs", ".cjs"))
    ]
    html_files = [
        f for f in ok_files
        if (
            "html" in (getattr(f, "content_type", "") or "").lower()
            or (getattr(f, "local_path", "") or getattr(f, "url", "")).lower().endswith((".html", ".htm", ".php", ".asp", ".aspx", ".jsp"))
        )
    ]

    param_keys = set()
    post_targets = 0
    for f in ok_files:
        u = getattr(f, "url", "") or ""
        q = urlparse(u).query
        if q:
            for k in parse_qs(q, keep_blank_values=True):
                param_keys.add(f"GET:{urlparse(u).path}:{k}")
    for req in captured:
        if isinstance(req, dict):
            u = req.get("url", "") or ""
            m = str(req.get("method", "GET") or "GET").upper()
            q = urlparse(u).query
            if q:
                for k in parse_qs(q, keep_blank_values=True):
                    param_keys.add(f"{m}:{urlparse(u).path}:{k}")
            if m in ("POST", "PUT", "PATCH") and (req.get("post_data") or req.get("body")):
                post_targets += 1

    # Lightweight form count from saved HTML files
    forms_count = 0
    for f in html_files:
        lp = getattr(f, "local_path", "") or ""
        if not lp:
            continue
        try:
            with open(lp, "r", encoding="utf-8", errors="ignore") as fh:
                txt = fh.read(200_000).lower()
            forms_count += txt.count("<form")
        except OSError:
            continue

    pages_crawled = int(getattr(rip_report, "pages_crawled", 0) or len(pages) or (1 if getattr(settings, "url", "") else 0))
    estimated_targets = min(100, len(param_keys) + forms_count + post_targets)

    return {
        "pages_crawled": pages_crawled,
        "files_downloaded": len(ok_files),
        "js_files": len(js_files),
        "html_files": len(html_files),
        "forms": forms_count,
        "parameterized_urls": len(param_keys),
        "captured_requests": len(captured),
        "estimated_targets": estimated_targets,
    }


def _estimate_scanner_requests(
    scanner_name: str,
    surface: Dict[str, int],
    profile: str,
    settings: RipperSettings,
) -> int:
    """Estimate HTTP/network request count for a single scanner."""
    name = (scanner_name or "").strip().lower()
    prof = (profile or "standard").strip().lower()

    if name in ("secrets", "headers", "tech", "javascript", "client_discovery", "forms", "cookies", "emails", "cves"):
        return 0

    if name == "paths":
        custom_wl = getattr(settings, "wordlist_path", "") or ""
        try:
            return len(load_wordlist(custom_wl, profile=prof))
        except Exception:
            return 184

    if name == "endpoints":
        if prof == "quick" or not getattr(settings, "scan_paths", False):
            return 0
        return max(0, min(60, surface["js_files"] * 5))

    if name == "subdomains":
        if prof == "quick":
            return 0
        return 80 if prof == "aggressive" else 30

    if name == "github_dork":
        return 6 if prof == "aggressive" else 0

    if name == "vulns":
        if prof == "quick":
            return 0
        # Account for potential discovered targets from crawl + endpoint/form wiring
        t = surface["estimated_targets"]
        if prof == "aggressive":
            return t * (_VULN_PROBES_PER_TARGET + 6)
        return t * _VULN_PROBES_PER_TARGET

    if name == "stored_xss":
        if prof == "quick" or (surface["forms"] == 0 and surface["captured_requests"] == 0):
            return 0
        return min(_STORED_XSS_REVISIT_CAP, max(1, surface["pages_crawled"]))

    if name == "cors":
        urls = min(15, max(1, surface["pages_crawled"] + surface["captured_requests"]))
        return urls * _CORS_ORIGINS_PER_URL

    if name == "scenarios":
        return 25 if prof == "aggressive" else (12 if prof == "standard" else 4)

    if name == "templates":
        budget = int(getattr(settings, "template_budget", 500) or 0)
        return min(budget, 20) if getattr(settings, "template_dir", "") else 0

    if name == "graphql":
        return 12 if prof == "aggressive" else 6

    if name == "identity_sso":
        # Live metadata discovery: 4 conventional documents per target
        # plus the advertised JWKS, bounded by the lane request cap.
        targets = len(getattr(settings, "live_identity_sso_targets", [])
                      or [])
        return min(64, targets * 5) if targets else 0

    if name == "api_security":
        live_targets = len(
            getattr(settings, "live_api_security_targets", []) or [])
        if live_targets and not surface["captured_requests"]:
            # Live schema/shadow discovery: 14 conventional GETs per
            # target, bounded by the lane request cap.
            return min(64, live_targets * 14)
        # Exposure GETs over up to 25 candidate endpoints, plus the
        # bounded rate-limit burst (5 endpoints x 10) when authorized.
        base = min(25, max(1, surface["captured_requests"]))
        return base + 50 if getattr(settings, "authorized", False) else base

    if name in ("access", "auth_session", "jwt", "oauth", "business_logic"):
        return 8 if prof == "aggressive" else 4

    if name == "llmapp":
        return 10 if prof == "aggressive" else 5

    if name == "mcptarget":
        return 8 if prof == "aggressive" else 4

    if name == "counterfactual":
        if not getattr(settings, "counterfactual_execute", False):
            return 0  # dry-run pricing sends zero requests
        base = max(0, int(getattr(settings, "counterfactual_budget",
                                  24) or 0))
        if getattr(settings, "counterfactual_budget_explicit", False) \
                or base < 24:
            return base  # operator-set hard cap
        # Default base scales to the priced universe, ceiling-bound.
        return max(base, int(getattr(
            settings, "counterfactual_budget_ceiling", 96) or 96))

    if name == "bola":
        api_surface = max(1, surface["captured_requests"] + surface["parameterized_urls"])
        return min(60, api_surface * 3)

    if name == "tls":
        return 1 if (getattr(settings, "url", "") or "").lower().startswith("https://") else 0

    if name == "portscan":
        if prof == "quick":
            return 0
        return 64 if prof == "aggressive" else 20

    if name == "waf":
        return 3

    if name == "dns":
        return 0 if prof == "quick" else 6

    if name == "screenshots":
        if prof == "quick":
            return 0
        return min(5, max(1, surface["pages_crawled"]))

    return 0


def _estimate_time_seconds(
    scanner_name: str,
    estimated_requests: int,
    surface: Dict[str, int],
    settings: RipperSettings,
) -> float:
    """Estimate elapsed wall-clock time (seconds) for a scanner."""
    name = (scanner_name or "").strip().lower()
    delay = float(getattr(settings, "delay", 0.0) or 0.0)
    if not delay and getattr(settings, "rate_limit_delay", None):
        delay = float(settings.rate_limit_delay or 0.0)
    workers = max(1, int(getattr(settings, "workers", 3) or 3))

    if estimated_requests <= 0:
        if name in ("secrets", "javascript", "client_discovery", "forms", "endpoints", "emails", "tech", "cves"):
            return round(max(0.05, surface["files_downloaded"] * _PASSIVE_CPU_PER_FILE), 2)
        return 0.05

    per_req = max(_BASE_REQ_SECONDS, delay)
    # Active vuln/stored_xss probes are paced conservatively
    if name in ("vulns", "stored_xss", "bola", "scenarios"):
        eff_concurrency = 1.0 if delay > 0 else min(float(workers), 3.0)
    else:
        eff_concurrency = 1.0 if delay > 0 else float(max(workers, 2))

    if name == "screenshots":
        return round(estimated_requests * 2.0, 2)
    return round(estimated_requests * per_req / eff_concurrency, 2)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def estimate_scan_plan(
    rip_report: Optional[RipReport],
    settings: RipperSettings,
    scanner_names: Iterable[str],
) -> Dict[str, Any]:
    """Build a pre-scan estimate dict grouped by scanner and scanner family."""
    profile = str(getattr(settings, "profile", "standard") or "standard").lower()
    surface = summarize_surface(rip_report, settings)

    names = list(dict.fromkeys(str(n).strip().lower() for n in scanner_names if str(n).strip()))
    # Include stored_xss estimate when active vulns scanner is scheduled on non-quick profiles
    if "vulns" in names and "stored_xss" not in names and profile != "quick":
        names.append("stored_xss")

    by_scanner: Dict[str, Dict[str, Any]] = {}
    by_family: Dict[str, Dict[str, Any]] = {}

    total_reqs = 0
    total_time = 0.0

    for name in names:
        fam = get_scanner_family(name)
        est_reqs = _estimate_scanner_requests(name, surface, profile, settings)
        est_time = _estimate_time_seconds(name, est_reqs, surface, settings)
        by_scanner[name] = {
            "family": fam,
            "estimated_requests": est_reqs,
            "estimated_time_seconds": est_time,
        }
        fam_entry = by_family.setdefault(fam, {
            "scanners": [],
            "estimated_requests": 0,
            "estimated_time_seconds": 0.0,
        })
        fam_entry["scanners"].append(name)
        fam_entry["estimated_requests"] += est_reqs
        fam_entry["estimated_time_seconds"] = round(fam_entry["estimated_time_seconds"] + est_time, 2)
        total_reqs += est_reqs
        total_time += est_time

    ordered_families = {
        fam: by_family[fam]
        for fam in _FAMILY_ORDER
        if fam in by_family
    }
    for fam, val in by_family.items():
        if fam not in ordered_families:
            ordered_families[fam] = val

    return {
        "profile": profile,
        "surface": surface,
        "estimate": {
            "total_requests": total_reqs,
            "total_time_seconds": round(total_time, 2),
            "by_family": ordered_families,
            "by_scanner": by_scanner,
        },
        "actual": {},
    }


def _extract_actual_requests(sr: ScanResult) -> int:
    """Extract actual request count from ScanResult metadata when available."""
    meta = getattr(sr, "metadata", None)
    if not isinstance(meta, dict):
        return 0
    for key in ("requests_sent", "paths_probed", "probed", "checked", "urls_tested", "ports_scanned"):
        val = meta.get(key)
        if isinstance(val, (int, float)) and val >= 0:
            return int(val)
    return 0


def finalize_scan_plan(
    plan: Optional[Dict[str, Any]],
    scan_results: Iterable[ScanResult],
    traffic_rows: Optional[Iterable[Any]] = None,
    ledger_dropped: int = 0,
) -> Dict[str, Any]:
    """Attach actual requests and elapsed time per scanner family to *plan*.

    Request counts are reconciled against the exchange ledger: a
    scanner's actual is the larger of its self-reported metadata count
    and the exchanges recorded under its name, and non-scanner traffic
    (crawler, validator, chain verification, auth probes, imported
    surface) is counted under its own source.  Self-reported metadata
    alone undercounted true target traffic badly (most scanners report
    nothing), so the ledger is the floor and the reconciled total is
    what the report shows.
    """
    result_plan = dict(plan) if isinstance(plan, dict) else {
        "profile": "",
        "surface": {},
        "estimate": {"total_requests": 0, "total_time_seconds": 0.0, "by_family": {}, "by_scanner": {}},
        "actual": {},
    }

    by_scanner: Dict[str, Dict[str, Any]] = {}
    metadata_by_scanner: Dict[str, int] = {}
    total_time = 0.0

    for sr in scan_results:
        name = (getattr(sr, "scanner_name", "") or "").strip().lower()
        if not name:
            continue
        act_time = round(max(0.0, float(getattr(sr, "scan_time", 0.0) or 0.0)), 3)
        metadata_by_scanner[name] = metadata_by_scanner.get(name, 0) + \
            _extract_actual_requests(sr)
        entry = by_scanner.setdefault(name, {
            "family": get_scanner_family(name),
            "actual_requests": 0,
            "actual_time_seconds": 0.0,
        })
        entry["actual_time_seconds"] = round(
            entry["actual_time_seconds"] + act_time, 3)
        total_time += act_time

    # Exchange-ledger counts per source: the floor for every scanner and
    # the only count for non-scanner traffic (crawler/validator/chains/
    # auth/imported), which metadata-only actuals silently dropped.
    ledger_by_source: Dict[str, int] = {}
    ledger_total = 0
    for row in traffic_rows or ():
        source = str(getattr(row, "source", "") or "unknown").strip().lower()
        ledger_by_source[source] = ledger_by_source.get(source, 0) + 1
        ledger_total += 1
    for source in ledger_by_source:
        by_scanner.setdefault(source, {
            "family": get_scanner_family(source),
            "actual_requests": 0,
            "actual_time_seconds": 0.0,
        })

    by_family: Dict[str, Dict[str, Any]] = {}
    total_reqs = 0
    metadata_total = 0
    for name, entry in by_scanner.items():
        metadata_reqs = metadata_by_scanner.get(name, 0)
        ledger_reqs = ledger_by_source.get(name, 0)
        # Larger of the two: metadata catches unrecorded network probes
        # (portscan), the ledger catches everything metadata forgot.
        entry["actual_requests"] = max(metadata_reqs, ledger_reqs)
        entry["metadata_requests"] = metadata_reqs
        entry["ledger_requests"] = ledger_reqs
        metadata_total += metadata_reqs
        total_reqs += entry["actual_requests"]
        fam_entry = by_family.setdefault(entry["family"], {
            "scanners": [],
            "actual_requests": 0,
            "actual_time_seconds": 0.0,
        })
        fam_entry["scanners"].append(name)
        fam_entry["actual_requests"] += entry["actual_requests"]
        fam_entry["actual_time_seconds"] = round(
            fam_entry["actual_time_seconds"] + entry["actual_time_seconds"], 3)

    # Rows dropped over the ledger cap were still real requests.
    dropped = max(0, int(ledger_dropped or 0))
    total_reqs += dropped

    ordered_families = {
        fam: by_family[fam]
        for fam in _FAMILY_ORDER
        if fam in by_family
    }
    for fam, val in by_family.items():
        if fam not in ordered_families:
            ordered_families[fam] = val

    # Traffic no in-process ledger can see: subprocess external tools and
    # the ZAP daemon make their own requests.  Name them instead of
    # presenting the reconciled total as exact when they ran.
    unrecorded = sorted(
        name for name in ("external_tools", "zap")
        if name in metadata_by_scanner and not ledger_by_source.get(name))

    result_plan["actual"] = {
        "total_requests": total_reqs,
        "total_time_seconds": round(total_time, 3),
        "by_family": ordered_families,
        "by_scanner": by_scanner,
        "reconciliation": {
            "ledger_requests": ledger_total,
            "ledger_dropped_over_cap": dropped,
            "metadata_requests": metadata_total,
            "reconciled_total_requests": total_reqs,
            "by_source": dict(sorted(ledger_by_source.items())),
            "unrecorded_sources": unrecorded,
        },
    }
    return result_plan

def format_scan_plan_estimate(plan: Dict[str, Any]) -> str:
    """Format pre-scan estimate per scanner family for CLI/log output."""
    est = (plan or {}).get("estimate") or {}
    surface = (plan or {}).get("surface") or {}
    profile = (plan or {}).get("profile") or "standard"
    by_fam = est.get("by_family") or {}
    lines = [
        f"Scan Plan Estimate (profile={profile}, pages={surface.get('pages_crawled', 0)}, "
        f"files={surface.get('files_downloaded', 0)}, forms={surface.get('forms', 0)}, "
        f"params={surface.get('parameterized_urls', 0)}):"
    ]
    for fam, info in by_fam.items():
        scanners = ",".join(info.get("scanners") or [])
        lines.append(
            f"  {fam:<14} ~{int(info.get('estimated_requests', 0)):>4} reqs  "
            f"~{float(info.get('estimated_time_seconds', 0.0)):>5.1f}s  [{scanners}]"
        )
    lines.append(
        f"  {'TOTAL':<14} ~{int(est.get('total_requests', 0)):>4} reqs  "
        f"~{float(est.get('total_time_seconds', 0.0)):>5.1f}s"
    )
    return "\n".join(lines)


def format_scan_plan_actual(plan: Dict[str, Any]) -> str:
    """Format post-scan actuals vs estimate per scanner family for CLI/log output."""
    est = (plan or {}).get("estimate") or {}
    act = (plan or {}).get("actual") or {}
    est_fams = est.get("by_family") or {}
    act_fams = act.get("by_family") or {}
    all_fams = [f for f in _FAMILY_ORDER if f in est_fams or f in act_fams]
    for f in list(est_fams.keys()) + list(act_fams.keys()):
        if f not in all_fams:
            all_fams.append(f)

    lines = ["Scan Plan Actuals (vs Estimate):"]
    for fam in all_fams:
        e_req = int((est_fams.get(fam) or {}).get("estimated_requests", 0))
        e_sec = float((est_fams.get(fam) or {}).get("estimated_time_seconds", 0.0))
        a_req = int((act_fams.get(fam) or {}).get("actual_requests", 0))
        a_sec = float((act_fams.get(fam) or {}).get("actual_time_seconds", 0.0))
        lines.append(
            f"  {fam:<14} {a_req:>4} reqs (est ~{e_req})  "
            f"{a_sec:>5.2f}s (est ~{e_sec:.1f}s)"
        )
    lines.append(
        f"  {'TOTAL':<14} {int(act.get('total_requests', 0)):>4} reqs "
        f"(est ~{int(est.get('total_requests', 0))})  "
        f"{float(act.get('total_time_seconds', 0.0)):>5.2f}s "
        f"(est ~{float(est.get('total_time_seconds', 0.0)):.1f}s)"
    )
    return "\n".join(lines)
