"""SAST corpus discovery + snapshot differential (Wave 19 D4).

Single-codebase analysis (``app.sast_whitebox``) scores one source
tree in isolation.  Dedicated SAST platforms also answer two
cross-repository questions, offline, from data the operator already
holds (repository/service snapshot exports -- exposure, environment,
owner, scan settings, suppressions, declared languages and the
source files themselves -- plus scan-finding event aggregates):

* **Discovery** -- given a corpus of repository snapshots plus
  scan-event aggregates, discover the service/scan-coverage graph
  inside it.  Each repo's files are run through the real taint
  engine, then correlated across the corpus: taint flows in
  internet-facing services, identical vulnerable files copied across
  services (and between prod and non-prod), hardcoded-secret
  fingerprints shared across repos, unsupported-language coverage
  gaps, shell-string/TLS-off sink-only findings in critical or
  internet-facing services, SAST disabled or non-blocking on
  critical services, severity-gate drift outliers, broad/expired/
  unjustified suppressions, scan exclusions covering the source
  tree, security rulesets absent, ownerless/terminated-owner and
  archived-but-exposed services, duplicate service identities,
  stale scans, and scan events for unknown repos, aged open
  criticals, or criticals suppressed with no expiry.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: new taint flows (internet-facing, or introduced
  into an existing file -- the sanitizer-removed shape), a service
  newly internet-exposed while carrying taint, vulnerable files or
  secret fingerprints newly shared, SAST disabled, blocking gate
  weakened, broad suppressions or source-tree exclusions added,
  suppressions expiring, security rulesets removed, unsupported
  languages added, TLS verification or shell-string commands
  introduced, owners lost, archived services exposed, scan
  staleness crossing threshold, and new shadow scan events.
  Identical snapshots and improvements produce no findings (twin
  controls).

Nothing is executed, imported or contacted; secret values are never
read (only the engine's redacted fingerprints).  Findings are
static observations at the lane's POSSIBLE ceiling
(``tier="observed"``), never VERIFIED -- scan-event aggregates are
provided data, not a live probe by this lane.  Discovery is
corpus-seeded offline by design: it finds relationships inside
supplied snapshots/events, it does not crawl a forge or a network,
and a repo absent from the supplied corpus is invisible to it.
That limit is published in ``app/lane_depth.py`` alongside the D4
rating.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

SAST_INTEL_VERSION = "2027-01-01.1"
MAX_REPOS = 200
MAX_FILES_PER_REPO = 200
MAX_EVENTS = 20000
STALE_SCAN_DAYS = 90
AGED_EVENT_DAYS = 90

CHECK_IDS: Tuple[str, ...] = (
    "sast.discovery.taint_flow_internet_facing_service",
    "sast.discovery.vulnerable_file_shared_across_services",
    "sast.discovery.vulnerable_file_shared_prod_nonprod",
    "sast.discovery.hardcoded_secret_shared_across_repos",
    "sast.discovery.unsupported_language_internet_facing",
    "sast.discovery.shell_string_command_critical_service",
    "sast.discovery.tls_verification_disabled_internet_facing",
    "sast.discovery.sast_disabled_active_service",
    "sast.discovery.sast_gate_not_blocking_critical_service",
    "sast.discovery.severity_gate_outlier",
    "sast.discovery.broad_suppression_scope",
    "sast.discovery.expired_suppression_still_active",
    "sast.discovery.suppression_without_justification",
    "sast.discovery.excluded_path_covers_source_tree",
    "sast.discovery.security_ruleset_absent_internet_facing",
    "sast.discovery.ownerless_internet_facing_service",
    "sast.discovery.terminated_owner_active_service",
    "sast.discovery.archived_service_still_exposed",
    "sast.discovery.duplicate_service_identity",
    "sast.discovery.scan_stale_internet_facing",
    "sast.discovery.declared_language_without_coverage_critical",
    "sast.discovery.scan_event_unknown_repo_open_critical",
    "sast.discovery.scan_event_aged_open_critical",
    "sast.discovery.scan_event_suppressed_critical_no_expiry",
    "sast.diff.new_taint_flow_internet_facing",
    "sast.diff.taint_flow_introduced_existing_file",
    "sast.diff.service_newly_internet_exposed_with_taint",
    "sast.diff.vulnerable_file_newly_shared_across_services",
    "sast.diff.hardcoded_secret_newly_shared_across_repos",
    "sast.diff.sast_disabled_since_baseline",
    "sast.diff.blocking_gate_weakened",
    "sast.diff.broad_suppression_added",
    "sast.diff.suppression_expired_since_baseline",
    "sast.diff.excluded_path_broadened",
    "sast.diff.security_ruleset_removed",
    "sast.diff.unsupported_language_added_internet_facing",
    "sast.diff.tls_verification_newly_disabled",
    "sast.diff.shell_string_command_introduced_critical",
    "sast.diff.service_became_ownerless_or_terminated",
    "sast.diff.archived_service_newly_exposed",
    "sast.diff.scan_staleness_crossed_threshold",
    "sast.diff.new_shadow_scan_event",
)

# Own intel: languages the taint engine covers vs known source
# languages it does not, exposure/environment/criticality tokens,
# security-ruleset markers, broad suppression/exclusion shapes, and
# first-party system repo prefixes whose scan events are expected
# even when a repo registry export omits them.
_SUPPORTED_LANGUAGES = {
    "python", "py", "javascript", "js", "typescript", "ts", "go",
    "golang", "java", "kotlin", "csharp", "c#", "php",
}
_UNSUPPORTED_LANGUAGES = {
    "rust", "ruby", "swift", "scala", "elixir", "erlang", "haskell",
    "lua", "perl", "dart", "groovy", "clojure", "ocaml", "fsharp",
    "f#", "r", "c", "cpp", "c++", "objectivec", "zig", "nim",
    "crystal", "julia", "solidity",
}
_UNSUPPORTED_EXTS = {
    ".rs", ".rb", ".swift", ".scala", ".sc", ".ex", ".exs", ".erl",
    ".hs", ".lua", ".pl", ".pm", ".dart", ".groovy", ".clj", ".ml",
    ".fs", ".r", ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".m",
    ".mm", ".zig", ".nim", ".cr", ".jl", ".sol",
}
_INTERNET_EXPOSURE = {"internet", "public", "external", "world",
                      "anywhere", "internetfacing", "publicfacing"}
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod"}
_ARCHIVED = {"archived", "deprecated", "retired", "decommissioned",
             "sunset", "eol"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SECURITY_RULESET = re.compile(
    r"(?i)security|owasp|cwe|vulnerab|taint|injection|secrets?")
# Broad scope shapes: whole-tree / whole-source-tree globs.  Scoped
# test/vendor/fixture exclusions are deliberately not broad.
_BROAD_PATH = re.compile(
    r"(?i)^(?:\*\*/?|\*|src/\*\*|app/\*\*|source/\*\*|"
    r"code/\*\*|\*\*/\*\.[a-z]+|\*\.\w+|src/?|app/?)$")
_GATE_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4,
              "none": 5, "never": 5, "off": 5, "disabled": 5}
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3,
             "critical": 4}
KNOWN_SYSTEM_REPO_PREFIXES = (
    "system-", "system_", "platform-", "infra-", "scanner-",
    "monitoring-",
)


def _known_system_repo(repo: str) -> bool:
    low = repo.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SYSTEM_REPO_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="sast_whitebox", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id.split(".", 2)[-1],
                  "lane": "sast_whitebox",
                  "mode_lane": "sast_whitebox",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {})})


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "") -> None:
        check_id = f"sast.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, subject=subject))


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in _as_list(value) if isinstance(v, dict)]


def _first(entry: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in entry and entry[key] not in (None, ""):
            return entry[key]
    return None


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "yes", "on", "enabled", "1", "present",
                   "active", "blocking"):
            return True
        if low in ("false", "no", "off", "disabled", "0", "absent",
                   "none", "never", "inactive"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        match = re.search(r"-?\d+(?:\.\d+)?", value)
        if match:
            return float(match.group(0))
    return None


def _norm_token(value: Any) -> str:
    return re.sub(r"[^a-z0-9#+]", "", str(value or "").lower())


def _str_set(value: Any) -> Set[str]:
    if isinstance(value, str):
        value = re.split(r"[\s,;]+", value.strip())
    return {str(v).strip() for v in _as_list(value) if str(v).strip()}


def _merged(raw: Dict[str, Any], *sections: str) -> Dict[str, Any]:
    """Flat view: section dicts under flat keys (flat wins)."""
    out: Dict[str, Any] = {}
    for section in sections:
        if isinstance(raw.get(section), dict):
            out.update(raw[section])
    for key, value in raw.items():
        if not isinstance(value, (dict, list)):
            out[key] = value
    return out


def _flag(src: Dict[str, Any], *keys: str) -> Optional[bool]:
    return _bool(_first(src, *keys))


def _broad_path(path: str) -> bool:
    p = path.strip().strip("/").lower()
    if p in ("tests", "test", "vendor", "fixtures", "fixture",
             "node_modules", "third_party", "generated"):
        return False
    return bool(_BROAD_PATH.match(path.strip().lower())) or \
        bool(_BROAD_PATH.match(p))


def _normalise_suppression(entry: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(entry, dict):
        return None
    rule = str(_first(entry, "rule", "check_id", "check", "id")
               or "").strip()
    path = str(_first(entry, "path", "scope", "paths", "file")
               or "").strip()
    status = str(_first(entry, "status", "state")
                 or "active").strip().lower()
    justification_present = any(
        k in entry for k in ("justification", "reason", "rationale"))
    justification = str(_first(entry, "justification", "reason",
                               "rationale") or "").strip()
    expires_in = _num(_first(entry, "expires_in_days",
                             "expiry_in_days", "days_until_expiry"))
    expired_ago = _num(_first(entry, "expired_days_ago",
                              "days_since_expiry"))
    if expires_in is None and expired_ago is not None:
        expires_in = -expired_ago
    severity = str(_first(entry, "severity") or "").strip().lower()
    return {
        "rule": rule, "path": path,
        "key": f"{rule.lower()}|{path.lower()}",
        "active": status in ("active", "enabled", "open", "accepted",
                             "suppressed"),
        "broad": rule in ("*", "all", "any") or _broad_path(path),
        "justification_present": justification_present,
        "justification": justification,
        "expires_in_days": expires_in,
        "severity": severity,
    }


def _normalise_files(raw: Dict[str, Any]) -> Dict[str, str]:
    files: Dict[str, str] = {}
    for key in ("files", "source_files", "sources", "source"):
        value = raw.get(key)
        if isinstance(value, dict):
            for path, content in list(value.items())[
                    :MAX_FILES_PER_REPO]:
                if isinstance(content, (str, bytes)):
                    files[str(path)] = content.decode(
                        "utf-8", "ignore") if isinstance(
                            content, bytes) else content
            if files:
                break
        elif isinstance(value, list):
            for entry in value[:MAX_FILES_PER_REPO]:
                if isinstance(entry, dict):
                    path = _first(entry, "path", "name", "file")
                    content = _first(entry, "content", "text",
                                     "source", "code")
                    if path and isinstance(content, str):
                        files[str(path)] = content
                elif isinstance(entry, (list, tuple)) \
                        and len(entry) == 2 \
                        and all(isinstance(v, str) for v in entry):
                    files[entry[0]] = entry[1]
            if files:
                break
    return files


def _file_hash(content: str) -> str:
    normalised = "\n".join(
        line.rstrip() for line in content.splitlines()).strip()
    return hashlib.sha256(normalised.encode("utf-8", "ignore")) \
        .hexdigest()


def _analyse_repo_files(files: Dict[str, str]) -> Dict[str, Any]:
    """Run the real taint engine over one repo's files."""
    out: Dict[str, Any] = {
        "taint": [],            # (check_id, file, line, severity)
        "taint_files": set(),   # files carrying a taint flow
        "shell_files": set(),
        "tls_files": set(),
        "secret_fingerprints": set(),
        "unsupported_files": set(),
    }
    for path in files:
        ext = "." + path.rsplit(".", 1)[-1].lower() \
            if "." in path.rsplit("/", 1)[-1] else ""
        if ext in _UNSUPPORTED_EXTS:
            out["unsupported_files"].add(path)
    if not files:
        return out
    from .sast_whitebox import analyze_sast
    try:
        result = analyze_sast(dict(files))
    except Exception:  # engine is bounded; never crash discovery
        return out
    for finding in result.findings:
        if finding.metadata.get("fixture"):
            continue
        check_id = str(finding.metadata.get("check_id") or "")
        sev = finding.severity.value
        if check_id.endswith("_taint") \
                and _SEV_RANK.get(sev.lower(), 0) >= 2:
            out["taint"].append((check_id, finding.file_path,
                                 finding.line_number, sev))
            out["taint_files"].add(finding.file_path)
        elif check_id == "sast.shell_true_string_command":
            out["shell_files"].add(finding.file_path)
        elif check_id == "sast.tls_verification_disabled":
            out["tls_files"].add(finding.file_path)
        elif check_id == "sast.hardcoded_secret_handoff":
            fingerprint = str(finding.metadata.get(
                "value_fingerprint") or "")
            if fingerprint:
                out["secret_fingerprints"].add(fingerprint)
    return out


def _normalise_repo(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "sast", "scan", "settings", "scan_settings",
                  "policy", "posture")
    name = str(_first(raw, "service", "repo", "repository", "name",
                      "id", "repo_id") or "repo").strip()
    repo_id = str(_first(raw, "repo_id", "repository_id", "url",
                         "repo_url", "clone_url") or "").strip()
    env = _norm_token(_first(raw, "environment", "env"))
    criticality = _norm_token(_first(raw, "criticality", "tier"))
    exposure = _norm_token(_first(raw, "exposure", "visibility",
                                  "access", "reachability"))
    status = _norm_token(_first(raw, "status", "lifecycle",
                                "state") or "active")
    archived = status in _ARCHIVED
    deployed = _flag(src, "deployed", "is_deployed", "in_production")
    owner_present = any(k in raw for k in
                        ("owner", "owners", "team", "owning_team"))
    owners = {o.lower() for o in _str_set(
        _first(raw, "owners", "owner", "team", "owning_team"))}
    languages = {_norm_token(lang) for lang in _str_set(
        _first(raw, "languages", "language", "primary_language"))}
    languages.discard("")
    rulesets_raw = _first(src, "rulesets", "rule_packs", "ruleset",
                          "packs")
    rulesets = {r.lower() for r in _str_set(rulesets_raw)} \
        if rulesets_raw is not None else None
    excluded_raw = _first(src, "excluded_paths", "exclusions",
                          "ignore_paths", "excluded", "skip_paths")
    excluded = [str(p).strip() for p in _as_list(excluded_raw)
                if str(p).strip()] \
        if excluded_raw is not None else []
    suppressions = [s for s in (_normalise_suppression(e) for e in
                    _as_list(_first(raw, "suppressions", "ignores",
                                    "accepted_risks",
                                    "suppression_list"))) if s]
    files = _normalise_files(raw)
    analysis = _analyse_repo_files(files)
    fail_on = str(_first(src, "fail_on", "fail_on_severity",
                         "severity_gate", "gate_severity")
                  or "").strip().lower()
    return {
        "name": name, "key": name.lower(), "repo_id": repo_id,
        "env": env, "criticality": criticality,
        "exposure": exposure,
        "internet": exposure in _INTERNET_EXPOSURE,
        "status": status, "archived": archived,
        "active": not archived
        and _bool(_first(raw, "active", "enabled")) is not False,
        "deployed": deployed,
        "prod": env in _PROD or criticality in _PROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or env in _PROD,
        "owner_present": owner_present, "owners": owners,
        "owner_status": _norm_token(_first(
            raw, "owner_status", "team_status")),
        "policy_group": str(_first(
            raw, "policy_group", "scan_policy", "group")
            or (raw.get("policy") if isinstance(
                raw.get("policy"), str) else "")).strip(),
        "languages": languages,
        "unsupported_declared": sorted(
            languages & _UNSUPPORTED_LANGUAGES),
        "sast_enabled": _flag(src, "sast_enabled", "enabled",
                              "scan_enabled", "sast"),
        "blocking": _flag(src, "blocking", "block_on_findings",
                          "fail_build", "gate_blocking"),
        "fail_on": fail_on,
        "gate_rank": _GATE_RANK.get(fail_on),
        "rulesets": rulesets,
        "has_security_ruleset": bool(rulesets) and any(
            _SECURITY_RULESET.search(r) for r in rulesets or ()),
        "excluded_paths": excluded,
        "broad_exclusions": [p for p in excluded if _broad_path(p)],
        "suppressions": suppressions,
        "last_scan_days": _num(_first(
            src, "last_scan_days_ago", "days_since_scan",
            "scan_age_days", "last_scanned_days_ago")),
        "files": files,
        "file_hashes": {path: _file_hash(content)
                        for path, content in files.items()},
        "analysis": analysis,
    }


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    status = str(_first(entry, "status", "result", "state",
                        "disposition") or "open").strip().lower()
    expiry_present = any(k in entry for k in
                         ("expires_in_days", "expiry_in_days",
                          "suppression_expires_in_days", "expiry"))
    return {
        "repo": str(_first(entry, "repo", "service", "repository",
                           "name") or "").strip(),
        "rule": str(_first(entry, "rule", "check_id", "check")
                    or "").strip(),
        "severity": str(_first(entry, "severity")
                        or "").strip().lower(),
        "status": status,
        "open": status in ("open", "new", "reopened", "active",
                           "unresolved"),
        "suppressed": status in ("suppressed", "accepted",
                                 "accepted_risk", "ignored",
                                 "wontfix", "false_positive"),
        "age_days": _num(_first(entry, "age_days", "days_open",
                                "open_days", "first_seen_days_ago")),
        "expiry_present": expiry_present,
        "expires_in_days": _num(_first(
            entry, "expires_in_days", "expiry_in_days",
            "suppression_expires_in_days")),
        "count": _num(entry.get("count")) or 1,
    }


_EVENT_KEYS = ("scan_events", "finding_events", "scan_finding_events",
               "events", "finding_aggregates")
_REPO_KEYS = ("repos", "repo_corpus", "codebase_corpus",
              "repositories", "services", "corpus", "repo_snapshots")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    repos_raw: List[Dict[str, Any]] = []
    events_raw: List[Any] = []
    events_present = False
    if isinstance(data, (list, tuple)):
        items = _dicts(list(data))
        if items and all(any(k in i for k in
                             ("repos", "repo_corpus", "services"))
                         for i in items):
            for item in items:
                repos_raw.extend(_dicts(_first(item, *_REPO_KEYS)))
                for key in _EVENT_KEYS:
                    if key in item:
                        events_present = True
                        events_raw.extend(_as_list(item.get(key)))
        else:
            repos_raw = items
    elif isinstance(data, dict):
        repos = _first(data, *_REPO_KEYS)
        if isinstance(repos, list):
            repos_raw = _dicts(repos)
        elif any(k in data for k in ("files", "service", "repo",
                                     "repository", "source_files")):
            repos_raw = [data]
        for key in _EVENT_KEYS:
            if key in data:
                events_present = True
                events_raw = _as_list(data.get(key))
                break
    return {
        "repos": [_normalise_repo(r)
                  for r in repos_raw[:MAX_REPOS]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]
                   if isinstance(e, dict)],
        "events_present": events_present,
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    repos = snap["repos"]
    return {
        "repos": len(repos),
        "active_repos": sum(1 for r in repos if r["active"]),
        "internet_facing_repos": sum(
            1 for r in repos if r["internet"] and r["active"]),
        "files": sum(len(r["files"]) for r in repos),
        "taint_flows": sum(len(r["analysis"]["taint"])
                           for r in repos),
        "scan_events": len(snap["events"]),
        "intel_version": SAST_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _vulnerable_file_holders(
        snap: Dict[str, Any]
        ) -> Dict[str, Set[Tuple[str, str, str]]]:
    """Taint-bearing file hash -> {(repo, path, prod|nonprod|?)}."""
    holders: Dict[str, Set[Tuple[str, str, str]]] = defaultdict(set)
    for repo in snap["repos"]:
        if not repo["active"]:
            continue
        kind = ("prod" if repo["prod"] and not repo["nonprod"]
                else "nonprod" if repo["nonprod"] else "unknown")
        for path in repo["analysis"]["taint_files"]:
            digest = repo["file_hashes"].get(path)
            if digest:
                holders[digest].add((repo["name"], path, kind))
    return holders


def _shared_vulnerable_hashes(snap: Dict[str, Any]) -> Set[str]:
    return {digest for digest, holders
            in _vulnerable_file_holders(snap).items()
            if len({name for name, _, _ in holders}) >= 2}


def _secret_holders(snap: Dict[str, Any]) -> Dict[str, Set[str]]:
    holders: Dict[str, Set[str]] = defaultdict(set)
    for repo in snap["repos"]:
        if not repo["active"]:
            continue
        for fingerprint in repo["analysis"]["secret_fingerprints"]:
            holders[fingerprint].add(repo["name"])
    return holders


def _shared_secrets(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, names in _secret_holders(snap).items()
            if len(names) >= 2}


def _shadow_events(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    known = {r["key"] for r in snap["repos"]}
    return [e for e in snap["events"]
            if e["open"] and e["repo"]
            and e["repo"].lower() not in known
            and not _known_system_repo(e["repo"])
            and _SEV_RANK.get(e["severity"], 0) >= 3]


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_sast_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over repo snapshots + scan events.

    ``corpus`` is a list of repository snapshots (or a snapshot dict
    with ``repos``); ``events`` is scan-finding aggregates.  Returns
    (findings, inventory).  Nothing is executed or contacted.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()

    # Identical vulnerable files copied across services.
    for digest, holders in sorted(
            _vulnerable_file_holders(snap).items()):
        names = {name for name, _, _ in holders}
        if len(names) < 2:
            continue
        kinds = {kind for _, _, kind in holders}
        evidence = "; ".join(sorted(
            f"{name}/{path}/{kind}"
            for name, path, kind in holders))[:300]
        subject = f"vulnfile:{digest[:12]}"
        c.add(Severity.HIGH,
              "discovery.vulnerable_file_shared_across_services",
              "Identical taint-bearing file in "
              f"{len(names)} services",
              "The same file content carrying a source->sink taint "
              "flow is copied into more than one service, so one "
              "vulnerable helper is deployed several times and a "
              "fix in one copy leaves the others exposed.",
              subject=subject, evidence=evidence,
              remediation="Extract the helper into one owned "
                          "library, fix the flow there, and "
                          "replace every copy.",
              cwe="CWE-1104")
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.vulnerable_file_shared_prod_nonprod",
                  "Prod vulnerable file also present in non-prod "
                  "service",
                  "The same taint-bearing file is active in a "
                  "production service and a lab/test/dev service, "
                  "where review and controls are weaker and the "
                  "copy is likelier to drift unfixed.",
                  subject=subject, evidence=evidence,
                  remediation="Fix the shared helper once, remove "
                              "the non-prod copy or bring it under "
                              "the same gate, and re-scan both.",
                  cwe="CWE-1104")

    # Hardcoded-secret fingerprints shared across repos.
    for fingerprint, names in sorted(_secret_holders(snap).items()):
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.hardcoded_secret_shared_across_repos",
              "Hardcoded-secret fingerprint shared across "
              f"{len(names)} repos",
              "The same literal credential fingerprint is present "
              "in source in more than one repository, so rotating "
              "it in one place leaves the others valid.  Values "
              "are never read; only redacted fingerprints match.",
              subject=f"secret:{fingerprint}",
              evidence="; ".join(sorted(names))[:300],
              remediation="Move the value to a secret manager, "
                          "rotate it everywhere, and purge it "
                          "from every repo's history.",
              cwe="CWE-798")

    # Duplicate service identity (same repo id, different names).
    by_id: Dict[str, Set[str]] = defaultdict(set)
    for repo in snap["repos"]:
        if repo["repo_id"]:
            by_id[repo["repo_id"].lower()].add(repo["name"])
    for repo_id, names in sorted(by_id.items()):
        if len(names) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_service_identity",
                  "Duplicate service identity in corpus",
                  "Two differently named services claim the same "
                  "repository identity, so scan coverage, ownership "
                  "and findings can attach to the wrong service.",
                  subject=f"identity:{repo_id}",
                  evidence=f"{repo_id}: "
                           + "; ".join(sorted(names))[:250],
                  remediation="Reconcile the duplicate registry "
                              "records to one service identity.",
                  cwe="CWE-1059")

    # Severity-gate drift outlier within a policy group.
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for repo in snap["repos"]:
        if repo["active"] and repo["policy_group"] \
                and repo["gate_rank"] is not None:
            groups[repo["policy_group"]].append(repo)
    for group, members in sorted(groups.items()):
        if len(members) < 4:
            continue
        ranks = [m["gate_rank"] for m in members]
        weakest = max(ranks)
        if ranks.count(weakest) != 1:
            continue
        peers = [r for r in ranks if r != weakest]
        if len(peers) < 3 or len(set(peers)) != 1 \
                or weakest <= peers[0]:
            continue
        outlier = next(m for m in members
                       if m["gate_rank"] == weakest)
        c.add(Severity.MEDIUM, "discovery.severity_gate_outlier",
              f"Severity-gate outlier in policy group {group}",
              f"{outlier['name']} fails the build only on "
              f"{outlier['fail_on']} findings while "
              f"{len(peers)} policy peers gate at a stricter "
              "severity, so findings that block everywhere else "
              "merge here.",
              subject=f"gate:{outlier['key']}",
              evidence=f"group={group} outlier={outlier['name']} "
                       f"fail_on={outlier['fail_on']} "
                       f"peers={len(peers)}",
              remediation="Re-apply the group severity gate; "
                          "investigate why this repo drifted.",
              cwe="CWE-693")

    for repo in snap["repos"]:
        name = repo["name"]
        analysis = repo["analysis"]
        if repo["archived"] and (repo["internet"]
                                 or repo["deployed"] is True):
            c.add(Severity.HIGH,
                  "discovery.archived_service_still_exposed",
                  f"Archived service {name} still exposed",
                  "The service is archived/deprecated in the "
                  "registry but still internet-facing or marked "
                  "deployed, so unmaintained code keeps taking "
                  "traffic without fixes.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} status={repo['status']} "
                           f"exposure={repo['exposure']}",
                  remediation="Decommission the deployment or "
                              "un-archive with an owner and a "
                              "patching commitment.",
                  cwe="CWE-862")
        if not repo["active"]:
            continue

        if repo["internet"] and analysis["taint"]:
            checks = sorted({t[0] for t in analysis["taint"]})
            c.add(Severity.HIGH,
                  "discovery.taint_flow_internet_facing_service",
                  f"Taint flow in internet-facing service {name}",
                  "Request-controlled data reaches a dangerous "
                  "sink in a service the corpus marks "
                  "internet-facing, so the flow is reachable by "
                  "unauthenticated remote input, not just internal "
                  "callers.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name}: " + ", ".join(checks)[:250],
                  remediation="Fix the flow (bound parameters / "
                              "context escaping / allowlists) and "
                              "re-scan before the next deploy.",
                  cwe="CWE-74")
        if repo["internet"] and analysis["unsupported_files"]:
            c.add(Severity.MEDIUM,
                  "discovery.unsupported_language_internet_facing",
                  "Unsupported-language source in internet-facing "
                  f"service {name}",
                  "Files in a language this lane does not analyse "
                  "ship in an internet-facing service, so that "
                  "surface has no taint coverage here; a zero "
                  "finding count for it means not analysed, not "
                  "clean.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name}: " + ", ".join(sorted(
                      analysis["unsupported_files"]))[:250],
                  remediation="Run a language-specific SAST tool "
                              "for these files or port the "
                              "surface to a covered language.",
                  cwe="CWE-1059")
        if (repo["critical"] or repo["internet"]) \
                and repo["unsupported_declared"]:
            c.add(Severity.MEDIUM,
                  "discovery.declared_language_without_"
                  "coverage_critical",
                  f"Critical service {name} declares an uncovered "
                  "language",
                  "The service declares a primary language the "
                  "taint engine does not cover, so its main "
                  "surface is outside this lane's coverage even "
                  "though the service is critical/internet-facing.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} languages="
                           + ",".join(repo["unsupported_declared"]),
                  remediation="Add language-specific SAST coverage "
                              "for the declared language.",
                  cwe="CWE-1059")
        if repo["critical"] and analysis["shell_files"]:
            c.add(Severity.HIGH,
                  "discovery.shell_string_command_critical_service",
                  "Shell string command in critical service "
                  f"{name}",
                  "A built string command runs through a shell in "
                  "a critical/production service; any value that "
                  "reaches it becomes command injection with "
                  "production blast radius.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name}: " + ", ".join(sorted(
                      analysis["shell_files"]))[:250],
                  remediation="Execute a fixed binary with an "
                              "argument list and no shell.",
                  cwe="CWE-78")
        if repo["internet"] and analysis["tls_files"]:
            c.add(Severity.HIGH,
                  "discovery.tls_verification_disabled_"
                  "internet_facing",
                  "TLS verification disabled in internet-facing "
                  f"service {name}",
                  "Outbound TLS certificate verification is "
                  "disabled in an internet-facing service, so its "
                  "upstream calls can be intercepted or spoofed.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name}: " + ", ".join(sorted(
                      analysis["tls_files"]))[:250],
                  remediation="Verify certificates with the "
                              "default trust store; pin a CA "
                              "bundle for private PKI.",
                  cwe="CWE-295")
        if repo["sast_enabled"] is False:
            c.add(Severity.HIGH,
                  "discovery.sast_disabled_active_service",
                  f"SAST disabled on active service {name}",
                  "Static analysis is explicitly disabled for an "
                  "active service, so new taint flows merge with "
                  "no automated check at all.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} sast_enabled=false",
                  remediation="Enable SAST on the default branch "
                              "and backfill a scan of current "
                              "HEAD.",
                  cwe="CWE-693")
        if (repo["critical"] or repo["internet"]) and (
                repo["blocking"] is False
                or repo["fail_on"] in ("none", "never", "off",
                                       "disabled")):
            c.add(Severity.HIGH,
                  "discovery.sast_gate_not_blocking_"
                  "critical_service",
                  f"SAST gate not blocking on critical service "
                  f"{name}",
                  "Scan findings do not block merges for a "
                  "critical/internet-facing service, so known "
                  "flows can ship while the scan stays green.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} blocking={repo['blocking']} "
                           f"fail_on={repo['fail_on'] or '-'}",
                  remediation="Make high-severity findings block "
                              "the merge for this service.",
                  cwe="CWE-693")
        for suppression in repo["suppressions"]:
            if not suppression["active"]:
                continue
            subject = f"supp:{repo['key']}:{suppression['key']}"
            if suppression["broad"]:
                c.add(Severity.HIGH,
                      "discovery.broad_suppression_scope",
                      f"Broad SAST suppression in {name}",
                      "A suppression covers every rule or the "
                      "whole source tree, silencing future "
                      "findings far beyond the one it was written "
                      "for.",
                      subject=subject,
                      evidence=f"{name} rule="
                               f"{suppression['rule'] or '-'} "
                               f"path={suppression['path'] or '-'}",
                      remediation="Scope the suppression to one "
                                  "rule and file, with an expiry.",
                      cwe="CWE-693")
            if suppression["expires_in_days"] is not None \
                    and suppression["expires_in_days"] < 0:
                c.add(Severity.MEDIUM,
                      "discovery.expired_suppression_still_active",
                      f"Expired SAST suppression still active in "
                      f"{name}",
                      "A suppression past its expiry is still "
                      "silencing findings, so the accepted risk "
                      "was never re-reviewed.",
                      subject=subject,
                      evidence=f"{name} rule="
                               f"{suppression['rule'] or '-'} "
                               f"path={suppression['path'] or '-'} "
                               "expires_in_days="
                               f"{suppression['expires_in_days']:.0f}",
                      remediation="Re-review the finding; fix it "
                                  "or renew with a new expiry "
                                  "and justification.",
                      cwe="CWE-693")
            if suppression["justification_present"] \
                    and not suppression["justification"] \
                    and _SEV_RANK.get(suppression["severity"],
                                      0) >= 3:
                c.add(Severity.MEDIUM,
                      "discovery.suppression_without_justification",
                      "High-severity suppression without "
                      f"justification in {name}",
                      "A high/critical finding is suppressed with "
                      "an empty justification, so nobody can tell "
                      "why the risk was accepted.",
                      subject=subject,
                      evidence=f"{name} rule="
                               f"{suppression['rule'] or '-'} "
                               f"path={suppression['path'] or '-'} "
                               f"severity={suppression['severity']}",
                      remediation="Record why the finding is safe "
                                  "or a false positive, or fix it.",
                      cwe="CWE-693")
        if repo["broad_exclusions"]:
            c.add(Severity.HIGH,
                  "discovery.excluded_path_covers_source_tree",
                  f"Scan exclusion covers the source tree in {name}",
                  "The scan exclusion list covers the service's "
                  "own source tree, so the code that ships is the "
                  "code that is never scanned.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} excluded="
                           + ",".join(repo["broad_exclusions"])[:250],
                  remediation="Exclude only tests/vendor/generated "
                              "trees; scan the shipped source.",
                  cwe="CWE-693")
        if repo["internet"] and repo["rulesets"] \
                and not repo["has_security_ruleset"]:
            c.add(Severity.MEDIUM,
                  "discovery.security_ruleset_absent_"
                  "internet_facing",
                  "No security ruleset on internet-facing service "
                  f"{name}",
                  "The configured rulesets contain no security "
                  "pack, so the scan checks style while taint "
                  "flows in an internet-facing service go "
                  "unreported by the platform gate.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} rulesets="
                           + ",".join(sorted(repo["rulesets"]))[:250],
                  remediation="Add a security/taint ruleset to "
                              "the scan configuration.",
                  cwe="CWE-693")
        if repo["internet"] and repo["owner_present"] \
                and not repo["owners"]:
            c.add(Severity.MEDIUM,
                  "discovery.ownerless_internet_facing_service",
                  f"Internet-facing service {name} has no owner",
                  "The registry explicitly records no owner for "
                  "an internet-facing service, so findings and "
                  "incidents have nobody to route to.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} owner=(empty) "
                           f"exposure={repo['exposure']}",
                  remediation="Assign an owning team or "
                              "decommission the service.",
                  cwe="CWE-862")
        if repo["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_service",
                  f"Active service {name} owned by a terminated "
                  "holder",
                  "The recorded owner has left, so scan findings, "
                  "suppression renewals and fixes for this active "
                  "service are unowned in practice.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} owner_status="
                           f"{repo['owner_status']}",
                  remediation="Reassign ownership to an active "
                              "team and re-review suppressions.",
                  cwe="CWE-613")
        if repo["internet"] and repo["last_scan_days"] is not None \
                and repo["last_scan_days"] > STALE_SCAN_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.scan_stale_internet_facing",
                  f"Stale SAST scan on internet-facing service "
                  f"{name}",
                  "The last scan of an internet-facing service "
                  f"is over {STALE_SCAN_DAYS} days old, so code "
                  "merged since then has never been analysed.",
                  subject=f"repo:{repo['key']}",
                  evidence=f"{name} last_scan_days_ago="
                           f"{repo['last_scan_days']:.0f}",
                  remediation="Re-scan current HEAD and schedule "
                              "scans on every merge.",
                  cwe="CWE-778")

    # Scan-event aggregates (provided data, never VERIFIED).
    known = {r["key"]: r for r in snap["repos"]}
    for event in snap["events"]:
        repo = known.get(event["repo"].lower())
        if repo is None:
            if event["open"] and event["repo"] \
                    and not _known_system_repo(event["repo"]) \
                    and _SEV_RANK.get(event["severity"], 0) >= 3:
                c.add(Severity.HIGH,
                      "discovery.scan_event_unknown_repo_"
                      "open_critical",
                      "Open critical scan finding for unknown repo "
                      f"{event['repo']}",
                      "Scan aggregates report an open high/critical "
                      "finding for a repository absent from the "
                      "corpus -- a shadow repo outside the "
                      "registry, or a registry that is incomplete.",
                      subject=f"event:{event['repo'].lower()}:"
                              f"{event['rule'].lower()}",
                      evidence=f"repo={event['repo']} "
                               f"rule={event['rule'] or '-'} "
                               f"severity={event['severity']}",
                      remediation="Identify and register the repo "
                                  "or complete the registry; "
                                  "triage the finding.",
                      cwe="CWE-862")
            continue
        if event["open"] \
                and _SEV_RANK.get(event["severity"], 0) >= 3 \
                and event["age_days"] is not None \
                and event["age_days"] > AGED_EVENT_DAYS:
            c.add(Severity.HIGH,
                  "discovery.scan_event_aged_open_critical",
                  "Aged open critical scan finding in "
                  f"{event['repo']}",
                  f"A high/critical scan finding has been open "
                  f"over {AGED_EVENT_DAYS} days, past any "
                  "reasonable remediation SLA for a known flow.",
                  subject=f"event:{event['repo'].lower()}:"
                          f"{event['rule'].lower()}",
                  evidence=f"repo={event['repo']} "
                           f"rule={event['rule'] or '-'} "
                           f"severity={event['severity']} "
                           f"age_days={event['age_days']:.0f}",
                  remediation="Fix or formally accept with an "
                              "expiry; escalate past-SLA "
                              "criticals.",
                  cwe="CWE-778")
        if event["suppressed"] and event["severity"] == "critical" \
                and event["expiry_present"] \
                and event["expires_in_days"] is None:
            c.add(Severity.HIGH,
                  "discovery.scan_event_suppressed_critical_"
                  "no_expiry",
                  "Critical scan finding suppressed with no expiry "
                  f"in {event['repo']}",
                  "A critical finding is suppressed/accepted with "
                  "an explicitly empty expiry, so the acceptance "
                  "never comes back for review.",
                  subject=f"event:{event['repo'].lower()}:"
                          f"{event['rule'].lower()}",
                  evidence=f"repo={event['repo']} "
                           f"rule={event['rule'] or '-'} "
                           "status=suppressed expiry=(none)",
                  remediation="Set an expiry and justification, "
                              "or fix the finding.",
                  cwe="CWE-693")

    inventory = _inventory(snap)
    inventory["findings"] = len(c.findings)
    return c.findings, inventory


# ---------------------------------------------------------------------------
# Differential
# ---------------------------------------------------------------------------

def analyze_sast_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two repo corpora.

    Only regressions fire: identical snapshots, improvements and
    benign growth (new clean repos) produce no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_repos = {r["key"]: r for r in base["repos"]}
    cur_repos = {r["key"]: r for r in cur["repos"]}

    # Newly shared vulnerable files / secret fingerprints.
    for digest in sorted(_shared_vulnerable_hashes(cur)
                         - _shared_vulnerable_hashes(base)):
        holders = _vulnerable_file_holders(cur)[digest]
        c.add(Severity.HIGH,
              "diff.vulnerable_file_newly_shared_across_services",
              "Taint-bearing file newly shared across services",
              "A file carrying a taint flow is now copied into "
              "more than one service where it was not shared at "
              "baseline, multiplying the deployed copies of one "
              "vulnerable helper.",
              subject=f"vulnfile:{digest[:12]}",
              evidence="; ".join(sorted(
                  f"{n}/{p}" for n, p, _ in holders))[:300],
              remediation="Fix the helper in one owned library "
                          "and replace every copy.",
              cwe="CWE-1104")
    for fingerprint in sorted(_shared_secrets(cur)
                              - _shared_secrets(base)):
        c.add(Severity.HIGH,
              "diff.hardcoded_secret_newly_shared_across_repos",
              "Hardcoded-secret fingerprint newly shared across "
              "repos",
              "The same literal credential fingerprint now "
              "appears in source in more than one repo where it "
              "was not shared at baseline.",
              subject=f"secret:{fingerprint}",
              evidence="; ".join(sorted(
                  _secret_holders(cur)[fingerprint]))[:300],
              remediation="Move the value to a secret manager "
                          "and rotate it everywhere.",
              cwe="CWE-798")

    for key, repo in sorted(cur_repos.items()):
        before = base_repos.get(key)
        if before is None:
            continue
        name = repo["name"]
        if repo["archived"]:
            was_exposed_archived = before["archived"] and (
                before["internet"] or before["deployed"] is True)
            if (repo["internet"] or repo["deployed"] is True) \
                    and not was_exposed_archived:
                c.add(Severity.HIGH,
                      "diff.archived_service_newly_exposed",
                      f"Archived service {name} newly exposed",
                      "The service is archived and became "
                      "internet-facing/deployed since baseline, so "
                      "unmaintained code started taking traffic.",
                      subject=f"repo:{key}",
                      evidence=f"{name} status={repo['status']} "
                               f"exposure={repo['exposure']}",
                      remediation="Decommission or un-archive with "
                                  "an owner.",
                      cwe="CWE-862")
            continue
        analysis = repo["analysis"]
        before_analysis = before["analysis"]
        subject = f"repo:{key}"

        new_taint = [t for t in analysis["taint"]
                     if t[0] not in
                     {b[0] for b in before_analysis["taint"]}]
        if repo["internet"] and new_taint:
            c.add(Severity.HIGH,
                  "diff.new_taint_flow_internet_facing",
                  f"New taint flow in internet-facing service "
                  f"{name}",
                  "A source->sink flow class that was absent at "
                  "baseline now exists in an internet-facing "
                  "service.",
                  subject=subject,
                  evidence=f"{name}: " + ", ".join(sorted(
                      {t[0] for t in new_taint}))[:250],
                  remediation="Fix the new flow before deploy; "
                              "add a regression test.",
                  cwe="CWE-74")
        introduced = sorted(
            path for path in analysis["taint_files"]
            if path in before["files"]
            and path not in before_analysis["taint_files"])
        if introduced:
            c.add(Severity.HIGH,
                  "diff.taint_flow_introduced_existing_file",
                  f"Taint flow introduced into existing file in "
                  f"{name}",
                  "A file that was clean at baseline now carries "
                  "a taint flow -- the sanitizer/guard-removed "
                  "shape, or a new sink wired to request data in "
                  "previously reviewed code.",
                  subject=subject,
                  evidence=f"{name}: "
                           + ", ".join(introduced)[:250],
                  remediation="Restore the sanitizer/guard or "
                              "fix the flow; review the change "
                              "that introduced it.",
                  cwe="CWE-74")
        if repo["internet"] and not before["internet"] \
                and analysis["taint"]:
            c.add(Severity.HIGH,
                  "diff.service_newly_internet_exposed_with_taint",
                  f"Service {name} newly internet-exposed with a "
                  "taint flow",
                  "Exposure changed from internal to internet "
                  "while the service carries a source->sink flow, "
                  "so a previously internal-only issue became "
                  "remotely reachable.",
                  subject=subject,
                  evidence=f"{name} exposure "
                           f"{before['exposure'] or '-'} -> "
                           f"{repo['exposure']}",
                  remediation="Fix the flow before exposing, or "
                              "keep the service internal.",
                  cwe="CWE-862")
        if before["sast_enabled"] is True \
                and repo["sast_enabled"] is False:
            c.add(Severity.HIGH, "diff.sast_disabled_since_baseline",
                  f"SAST disabled on {name} since baseline",
                  "Static analysis was enabled at baseline and is "
                  "now disabled, removing the merge-time check "
                  "entirely.",
                  subject=subject,
                  evidence=f"{name} sast_enabled true -> false",
                  remediation="Re-enable SAST and backfill a scan.",
                  cwe="CWE-693")
        gate_weakened = (
            before["blocking"] is True
            and repo["blocking"] is False) or (
            before["gate_rank"] is not None
            and repo["gate_rank"] is not None
            and repo["gate_rank"] > before["gate_rank"])
        if gate_weakened:
            c.add(Severity.HIGH, "diff.blocking_gate_weakened",
                  f"SAST blocking gate weakened on {name}",
                  "The merge gate blocks less than at baseline "
                  "(blocking turned off or the severity threshold "
                  "raised), so findings that used to stop a merge "
                  "now ship.",
                  subject=subject,
                  evidence=f"{name} blocking "
                           f"{before['blocking']} -> "
                           f"{repo['blocking']}, fail_on "
                           f"{before['fail_on'] or '-'} -> "
                           f"{repo['fail_on'] or '-'}",
                  remediation="Restore the baseline gate.",
                  cwe="CWE-693")
        before_suppressions = {s["key"]: s
                               for s in before["suppressions"]}
        for suppression in repo["suppressions"]:
            if not suppression["active"]:
                continue
            supp_subject = f"supp:{key}:{suppression['key']}"
            prior = before_suppressions.get(suppression["key"])
            if suppression["broad"] and (
                    prior is None or not prior["broad"]):
                c.add(Severity.HIGH, "diff.broad_suppression_added",
                      f"Broad SAST suppression added in {name}",
                      "A suppression covering every rule or the "
                      "whole source tree appeared since baseline.",
                      subject=supp_subject,
                      evidence=f"{name} rule="
                               f"{suppression['rule'] or '-'} "
                               f"path={suppression['path'] or '-'}",
                      remediation="Scope it to one rule and file "
                                  "with an expiry.",
                      cwe="CWE-693")
            if prior is not None \
                    and prior["expires_in_days"] is not None \
                    and prior["expires_in_days"] >= 0 \
                    and suppression["expires_in_days"] is not None \
                    and suppression["expires_in_days"] < 0:
                c.add(Severity.MEDIUM,
                      "diff.suppression_expired_since_baseline",
                      f"SAST suppression expired in {name}",
                      "A suppression that was in date at baseline "
                      "is now past expiry and still silencing "
                      "findings without re-review.",
                      subject=supp_subject,
                      evidence=f"{name} rule="
                               f"{suppression['rule'] or '-'} "
                               f"path={suppression['path'] or '-'}",
                      remediation="Re-review; fix or renew with "
                                  "justification.",
                      cwe="CWE-693")
        new_broad = [p for p in repo["broad_exclusions"]
                     if p not in before["broad_exclusions"]]
        if new_broad:
            c.add(Severity.HIGH, "diff.excluded_path_broadened",
                  f"Scan exclusion broadened over source tree in "
                  f"{name}",
                  "A scan exclusion covering the shipped source "
                  "tree was added since baseline.",
                  subject=subject,
                  evidence=f"{name} excluded="
                           + ",".join(new_broad)[:250],
                  remediation="Exclude only tests/vendor/generated "
                              "trees.",
                  cwe="CWE-693")
        if before["has_security_ruleset"] \
                and repo["rulesets"] is not None \
                and not repo["has_security_ruleset"]:
            c.add(Severity.MEDIUM, "diff.security_ruleset_removed",
                  f"Security ruleset removed from {name}",
                  "The scan configuration had a security ruleset "
                  "at baseline and has none now, so the gate "
                  "checks style while flows go unreported.",
                  subject=subject,
                  evidence=f"{name} rulesets="
                           + ",".join(sorted(
                               repo["rulesets"] or ()))[:250],
                  remediation="Restore the security ruleset.",
                  cwe="CWE-693")
        new_unsupported = sorted(
            analysis["unsupported_files"]
            - before_analysis["unsupported_files"])
        new_declared = sorted(
            set(repo["unsupported_declared"])
            - set(before["unsupported_declared"]))
        if repo["internet"] and (new_unsupported or new_declared):
            c.add(Severity.MEDIUM,
                  "diff.unsupported_language_added_"
                  "internet_facing",
                  "Unsupported language added to internet-facing "
                  f"service {name}",
                  "Source in a language this lane does not "
                  "analyse appeared in an internet-facing service "
                  "since baseline, opening an unscanned surface.",
                  subject=subject,
                  evidence=f"{name}: " + ", ".join(
                      new_unsupported + new_declared)[:250],
                  remediation="Add language-specific SAST "
                              "coverage for the new surface.",
                  cwe="CWE-1059")
        if analysis["tls_files"] - before_analysis["tls_files"]:
            c.add(Severity.HIGH,
                  "diff.tls_verification_newly_disabled",
                  f"TLS verification newly disabled in {name}",
                  "Outbound TLS certificate verification was "
                  "turned off since baseline.",
                  subject=subject,
                  evidence=f"{name}: " + ", ".join(sorted(
                      analysis["tls_files"]
                      - before_analysis["tls_files"]))[:250],
                  remediation="Re-enable verification; pin a CA "
                              "bundle for private PKI.",
                  cwe="CWE-295")
        if (repo["critical"] or repo["internet"]) and (
                analysis["shell_files"]
                - before_analysis["shell_files"]):
            c.add(Severity.HIGH,
                  "diff.shell_string_command_introduced_critical",
                  "Shell string command introduced in critical "
                  f"service {name}",
                  "A built string command through a shell "
                  "appeared in a critical/internet-facing service "
                  "since baseline.",
                  subject=subject,
                  evidence=f"{name}: " + ", ".join(sorted(
                      analysis["shell_files"]
                      - before_analysis["shell_files"]))[:250],
                  remediation="Execute a fixed binary with an "
                              "argument list and no shell.",
                  cwe="CWE-78")
        owner_lost = (before["owners"] and repo["owner_present"]
                      and not repo["owners"]) or (
            before["owner_status"] not in _TERMINATED
            and repo["owner_status"] in _TERMINATED)
        if owner_lost:
            c.add(Severity.MEDIUM,
                  "diff.service_became_ownerless_or_terminated",
                  f"Service {name} became ownerless/terminated-"
                  "owned",
                  "Ownership was present at baseline and is now "
                  "empty or held by a terminated holder, so "
                  "findings for this service route nowhere.",
                  subject=subject,
                  evidence=f"{name} owners "
                           f"{sorted(before['owners'])} -> "
                           f"{sorted(repo['owners'])} "
                           f"owner_status={repo['owner_status']}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862")
        if repo["internet"] \
                and before["last_scan_days"] is not None \
                and before["last_scan_days"] <= STALE_SCAN_DAYS \
                and repo["last_scan_days"] is not None \
                and repo["last_scan_days"] > STALE_SCAN_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.scan_staleness_crossed_threshold",
                  f"Scan staleness crossed threshold on {name}",
                  "The last scan of an internet-facing service "
                  f"crossed {STALE_SCAN_DAYS} days since baseline.",
                  subject=subject,
                  evidence=f"{name} last_scan_days_ago "
                           f"{before['last_scan_days']:.0f} -> "
                           f"{repo['last_scan_days']:.0f}",
                  remediation="Re-scan HEAD; schedule merge-time "
                              "scans.",
                  cwe="CWE-778")

    # New shadow scan events (unknown repo, open critical).
    before_shadow = {(e["repo"].lower(), e["rule"].lower())
                     for e in _shadow_events(base)}
    for event in _shadow_events(cur):
        if (event["repo"].lower(),
                event["rule"].lower()) in before_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_scan_event",
              "New shadow scan event for unknown repo "
              f"{event['repo']}",
              "Scan aggregates gained an open high/critical "
              "finding for a repository absent from the corpus "
              "since baseline.",
              subject=f"event:{event['repo'].lower()}:"
                      f"{event['rule'].lower()}",
              evidence=f"repo={event['repo']} "
                       f"rule={event['rule'] or '-'} "
                       f"severity={event['severity']}",
              remediation="Identify/register the repo and triage "
                          "the finding.",
              cwe="CWE-862")

    summary = _inventory(cur)
    summary["baseline_repos"] = len(base["repos"])
    summary["findings"] = len(c.findings)
    return c.findings, summary
