"""Seeded multi-URL request economy: shared crawl/surface/candidate caches.

Measured problem (Juice Shop seeded, rerun2): 11 seeded same-origin URLs
hit a 300s timeout at target 8/11; ``/api/Products/`` alone took 115.6s.
Origin-passive scanners already run once per origin, but every seeded
URL still paid a full crawl plus every remaining scanner re-testing the
whole accumulated surface (active scanners collect candidates from all
prior seeded targets' discovery, so cost grows quadratically).

This module is the shared state that makes seeded mode incremental:

- **Shared crawl**: first crawl per (origin, auth) is reused; a seeded
  URL outside that surface gets a depth-1 mini-crawl merged into the
  shared surface instead of a full origin re-crawl.
- **Scanner memoization** by (scanner, origin, path-shape, surface
  fingerprint, auth fingerprint): surface/discovery/offline scanners
  whose inputs are unchanged do not re-run for the next seeded URL.
- **Candidate dedup**: active scanners filter candidates already tested
  in this run, so a new seeded URL only pays for new candidates (and
  freed candidate caps go to untested endpoints, not repeats).

Everything is opt-out via ``RipperSettings.seeded_perf_cache`` and only
active in multi-target seeded mode; single-target scans are unchanged.
Auth material is only ever hashed into fingerprints, never stored.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import re
import threading
from collections import OrderedDict
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlparse

# Scanners whose result is a function of the crawled surface + already
# discovered endpoints, not of which seeded URL is current. Memo key
# excludes the seeded path; a changed surface fingerprint re-runs them.
SURFACE_SCANNERS = frozenset({
    "secrets", "javascript", "client_discovery", "emails", "forms",
    "subdomains", "endpoints", "scenarios", "cold_proof", "spa_catalog",
})

# Origin-level active/discovery scanners: the seeded path can matter
# (e.g. seeded /graphql), so the memo key includes the path shape.
ORIGIN_ACTIVE_SCANNERS = frozenset({
    "oauth", "graphql", "llmapp", "mcptarget", "auth_session",
})

# Per-target active scanners: memo key includes path shape + surface;
# candidate-level dedup inside the scanner handles distinct paths.
ACTIVE_SCANNERS = frozenset({
    "vulns", "cors", "access", "bola", "business_logic", "api_security",
})

# Provided-data / offline lanes: inputs are files/settings, identical
# for every seeded URL. Memo key is the scanner name + input settings.
OFFLINE_SCANNERS = frozenset({
    "supply_chain", "whitebox", "mobile", "container_k8s", "forensics",
    "iot_ot", "wireless", "osint_defense", "privacy", "physical",
    "web3", "database", "email_security", "cloud", "network_ad",
    "crypto_tls", "identity_sso", "host_endpoint", "cicd_pipeline",
    "api_security_lane", "saas_posture", "iac", "network_infra",
    "detection_soc", "binary_malware", "backup_resilience",
    "ai_llm_mcp", "voip_uc", "cloud_ciem", "container_image",
    "sast_whitebox",
})

# Scanners that make target HTTP requests (for hard-budget early
# termination: when the budget is spent these are skipped, while
# surface/offline scanners can still run for free).
# Scanners whose work is (almost) entirely target HTTP requests. When
# the hard budget is spent these are skipped outright. Surface-parse
# scanners (endpoints, headers, cookies, tech, secrets, forms, ...)
# are deliberately absent: they still extract value offline, and
# their optional fetches are denied pre-send by the budget itself.
NETWORK_SCANNERS = frozenset({
    "paths", "cors", "access", "business_logic", "vulns", "cold_proof",
    "scenarios", "bola", "graphql", "api_security", "oauth",
    "auth_session", "llmapp", "mcptarget", "templates",
    "tls", "waf", "dns", "portscan", "jwt",
    "subdomains", "screenshots", "github_dork", "stored_xss",
})

_ID_SEGMENT = re.compile(
    r"^(?:\d+"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{16,}"
    r"|[A-Za-z0-9_-]{32,})$")


def origin_of(url: str) -> str:
    parsed = urlparse(url or "")
    if not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def path_shape(url: str) -> str:
    """Path with id-like segments collapsed + sorted query param names.

    ``/api/Users/42`` and ``/api/Users/7`` share a shape; ``/search?q=``
    keeps the param name (values do not change the test surface).
    """
    parsed = urlparse(url or "")
    segments = [
        "{id}" if _ID_SEGMENT.match(seg) else seg
        for seg in (parsed.path or "/").split("/")
    ]
    shape = "/".join(segments) or "/"
    names = sorted({k for k, _ in parse_qsl(parsed.query,
                                             keep_blank_values=True)})
    if names:
        shape += "?" + "&".join(names)
    return shape


def _hash_parts(parts: Iterable[str]) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(str(part).encode("utf-8", "ignore"))
        digest.update(b"\x00")
    return digest.hexdigest()[:24]


def auth_fingerprint(settings: Any) -> str:
    """Hash of everything that changes what the target serves us."""
    custom = getattr(settings, "custom_headers", {}) or {}
    parts = [
        getattr(settings, "auth_cookie", "") or "",
        getattr(settings, "auth_token", "") or "",
        getattr(settings, "custom_cookies", "") or "",
        getattr(settings, "identity_a_cookie", "") or "",
        getattr(settings, "identity_a_token", "") or "",
        getattr(settings, "identity_b_cookie", "") or "",
        getattr(settings, "identity_b_token", "") or "",
        getattr(settings, "proxy", "") or "",
    ]
    parts += [f"{k}={custom[k]}" for k in sorted(custom)]
    return _hash_parts(parts)


def surface_fingerprint(rip_report: Any, recon: Any,
                        exclude_scanners: Iterable[str] = (),
                        finding_categories: Iterable[str] = (
                            "endpoints", "paths")) -> str:
    """Fingerprint of a scanner's inputs: crawled files + discovered
    endpoint/paths findings (excluding the scanner's own prior output,
    which would otherwise change the fingerprint every run)."""
    excluded = {str(s).lower() for s in exclude_scanners}
    parts: List[str] = []
    for f in getattr(rip_report, "files", None) or []:
        parts.append(
            f"F:{getattr(f, 'url', '')}|{getattr(f, 'status', 0)}|"
            f"{getattr(f, 'size', 0)}|{getattr(f, 'error', '')}")
    for req in getattr(rip_report, "captured_requests", None) or []:
        url = req.get("url", "") if isinstance(req, dict) \
            else getattr(req, "url", "")
        method = req.get("method", "GET") if isinstance(req, dict) \
            else getattr(req, "method", "GET")
        parts.append(f"C:{method}:{url}")
    for sr in getattr(recon, "scan_results", None) or []:
        if str(getattr(sr, "scanner_name", "")).lower() in excluded:
            continue
        for finding in getattr(sr, "findings", None) or []:
            if getattr(finding, "category", "") not in \
                    set(finding_categories):
                continue
            meta = finding.metadata if isinstance(
                getattr(finding, "metadata", None), dict) else {}
            parts.append(
                f"E:{finding.title}|{finding.url}|"
                f"{meta.get('method', '')}|"
                f"{','.join(sorted(meta.get('params') or []))}")
    parts.sort()
    return _hash_parts(parts)


def settings_input_fingerprint(settings: Any) -> str:
    """Fingerprint of provided-data lane inputs (paths/live targets)."""
    parts: List[str] = []
    for attr in sorted(vars(settings)) if hasattr(settings, "__dict__") \
            else []:
        if attr.startswith("_"):
            continue
        if attr.endswith(("_paths", "_targets", "_dir", "_file")) or \
                attr in ("mobile_artifact", "snapshot_dir",
                         "universal_input_file", "scope_hosts"):
            parts.append(f"{attr}={getattr(settings, attr)!r}")
    return _hash_parts(parts)


class SeededRunState:
    """State shared across the per-target workers of one seeded run.

    The CLI loops ``--urls`` targets with a fresh worker (and fresh
    settings) per URL, so worker-local dedup state never survived to
    the next seeded URL and the caches below never engaged via the
    CLI. One SeededRunState is created per multi-target CLI run and
    handed to every target's worker via ``settings._seeded_run_state``.
    """

    def __init__(self) -> None:
        self.perf_cache: Optional["SeededPerfCache"] = None
        self.origin_passive_done: Dict[str, Set[str]] = {}
        self.origin_passive_skipped: Dict[str, int] = {}

    # Settings are deepcopied per seeded target; the shared state
    # must stay the same object or sharing silently breaks.
    def __copy__(self) -> "SeededRunState":
        return self

    def __deepcopy__(self, memo: Any) -> "SeededRunState":
        return self


class SeededPerfCache:
    """Per-run shared state for seeded multi-target mode."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # (origin, auth_fp) -> shared RipReport surface
        self.crawl_surfaces: Dict[Tuple[str, str], Any] = {}
        self._scanner_memo: Set[Tuple[str, ...]] = set()
        self._candidates: Dict[str, Set[str]] = {}
        # Fetched discovery bodies: (kind, url, auth_fp) -> parsed/text
        self.fetch_cache: Dict[Tuple[str, str, str], Any] = {}
        self.stats: Dict[str, int] = {
            "crawl_reused": 0,
            "crawl_mini": 0,
            "crawl_full": 0,
            "scanner_skipped": 0,
            "candidates_skipped": 0,
            "fetch_cache_hits": 0,
            "budget_early_terminations": 0,
            "auth_probe_skipped": 0,
        }
        self.skipped_by_scanner: Dict[str, int] = {}

    # -- scanner memoization -------------------------------------------
    def scanner_memo_key(self, scanner_name: str, cfg: Any,
                         rip_report: Any, recon: Any) -> Optional[Tuple]:
        """Memo key for a scanner run, or None if it must always run."""
        name = scanner_name.lower()
        origin = origin_of(getattr(cfg, "url", "") or "")
        auth = auth_fingerprint(cfg)
        profile = str(getattr(cfg, "profile", "") or "")
        if name in SURFACE_SCANNERS:
            # Fingerprint only what the scanner actually consumes, so
            # scanner ordering cannot bust the memo between seeded URLs.
            if name in ("secrets", "javascript", "client_discovery",
                        "emails", "subdomains", "cold_proof",
                        "spa_catalog"):
                categories: Tuple[str, ...] = ()
            elif name == "endpoints":
                categories = ("paths",)
            else:  # forms, scenarios consume discovered endpoints
                categories = ("endpoints", "paths")
            return (name, origin, auth, profile,
                    surface_fingerprint(
                        rip_report, recon, exclude_scanners={name},
                        finding_categories=categories))
        if name in ORIGIN_ACTIVE_SCANNERS or name in ACTIVE_SCANNERS:
            return (name, origin, auth, profile,
                    path_shape(getattr(cfg, "url", "") or ""),
                    surface_fingerprint(rip_report, recon,
                                        exclude_scanners={name}))
        if name in OFFLINE_SCANNERS:
            return (name, settings_input_fingerprint(cfg), auth)
        if name == "screenshots":
            return (name, origin, auth,
                    (urlparse(getattr(cfg, "url", "") or "").path or "/"))
        return None

    def scanner_seen(self, key: Optional[Tuple]) -> bool:
        if key is None:
            return False
        with self._lock:
            return key in self._scanner_memo

    def mark_scanner(self, key: Optional[Tuple]) -> None:
        if key is None:
            return
        with self._lock:
            self._scanner_memo.add(key)

    def note_scanner_skipped(self, scanner_name: str) -> None:
        with self._lock:
            self.stats["scanner_skipped"] += 1
            name = scanner_name.lower()
            self.skipped_by_scanner[name] = \
                self.skipped_by_scanner.get(name, 0) + 1

    # -- candidate dedup -------------------------------------------------
    def filter_candidates(self, scanner_name: str, candidates: List[Any],
                          key: Callable[[Any], str]) -> Tuple[List, int]:
        """Drop candidates already tested by this scanner in this run.

        Kept candidates are marked immediately; callers that fail or hit
        the hard budget roll back via snapshot/rollback so untested
        candidates are retried for the next seeded URL.
        """
        kept: List[Any] = []
        skipped = 0
        with self._lock:
            seen = self._candidates.setdefault(scanner_name.lower(), set())
            for cand in candidates:
                cand_key = str(key(cand))
                if cand_key in seen:
                    skipped += 1
                    continue
                seen.add(cand_key)
                kept.append(cand)
            self.stats["candidates_skipped"] += skipped
        return kept, skipped

    def filter_candidates_capped(
            self, scanner_name: str, candidates: List[Any],
            key: Callable[[Any], str], cap: int) -> Tuple[List, int]:
        """Like filter_candidates but only marks candidates actually
        kept under the cap. Candidates beyond the cap stay unmarked so
        a later seeded URL can test them instead of repeats crowding
        them out forever (capped sub-checks: exposure/rate-limit/...).
        """
        kept: List[Any] = []
        skipped = 0
        with self._lock:
            seen = self._candidates.setdefault(scanner_name.lower(), set())
            for cand in candidates:
                if len(kept) >= cap:
                    break
                cand_key = str(key(cand))
                if cand_key in seen:
                    skipped += 1
                    continue
                seen.add(cand_key)
                kept.append(cand)
            self.stats["candidates_skipped"] += skipped
        return kept, skipped

    def snapshot_candidates(self, scanner_name: str) -> Set[str]:
        with self._lock:
            return set(self._candidates.get(scanner_name.lower(), set()))

    def rollback_candidates(self, scanner_name: str,
                            snapshot: Set[str]) -> None:
        with self._lock:
            self._candidates[scanner_name.lower()] = set(snapshot)

    def snapshot_all_candidates(self) -> Dict[str, Set[str]]:
        with self._lock:
            return {k: set(v) for k, v in self._candidates.items()}

    def rollback_all_candidates(
            self, snapshot: Dict[str, Set[str]]) -> None:
        with self._lock:
            self._candidates = {k: set(v) for k, v in snapshot.items()}

    def candidate_seen(self, scanner_name: str, cand_key: str) -> bool:
        with self._lock:
            return cand_key in self._candidates.get(
                scanner_name.lower(), set())

    def mark_candidate(self, scanner_name: str, cand_key: str) -> None:
        with self._lock:
            self._candidates.setdefault(
                scanner_name.lower(), set()).add(cand_key)

    # -- discovery fetch cache -------------------------------------------
    def fetch_get(self, kind: str, url: str, auth_fp: str) -> Any:
        with self._lock:
            value = self.fetch_cache.get((kind, url, auth_fp))
            if value is not None:
                self.stats["fetch_cache_hits"] += 1
            return value

    def fetch_put(self, kind: str, url: str, auth_fp: str,
                  value: Any) -> None:
        with self._lock:
            # Bounded: discovery bodies can be MBs of bundle text.
            if len(self.fetch_cache) < 512:
                self.fetch_cache[(kind, url, auth_fp)] = value

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": True,
                **dict(self.stats),
                "skipped_by_scanner": dict(
                    sorted(self.skipped_by_scanner.items())),
                "candidates_tracked": sum(
                    len(v) for v in self._candidates.values()),
            }


def filter_new_candidates_capped(scanner: Any, candidates: List[Any],
                                 key: Callable[[Any], str],
                                 cap: int) -> List[Any]:
    """Capped variant: without a cache this is just candidates[:cap]."""
    cache = getattr(scanner, "_perf_cache", None)
    if cache is None:
        return candidates[:cap]
    kept, skipped = cache.filter_candidates_capped(
        getattr(scanner, "name", "scanner"), candidates, key, cap)
    if skipped:
        try:
            scanner._log(
                f"Seeded cache: {skipped} candidate(s) already tested "
                f"for a previous seeded URL, {len(kept)} new")
        except Exception:
            pass
    return kept


def filter_new_candidates(scanner: Any, candidates: List[Any],
                          key: Callable[[Any], str]) -> List[Any]:
    """Scanner-side helper: no-op unless the worker attached a cache."""
    cache = getattr(scanner, "_perf_cache", None)
    if cache is None or not candidates:
        return candidates
    kept, skipped = cache.filter_candidates(
        getattr(scanner, "name", "scanner"), candidates, key)
    if skipped:
        try:
            scanner._log(
                f"Seeded cache: {skipped} candidate(s) already tested "
                f"for a previous seeded URL, {len(kept)} new")
        except Exception:
            pass
    return kept


# ---------------------------------------------------------------------------
# Content-hash memoization for pure bundle/text analyzers
# ---------------------------------------------------------------------------
# Cold SPA scans re-analyze the same bundle text in several scanners
# (endpoints + client_discovery both run analyze_bundle per chunk;
# spa_catalog re-runs analyze_client_code; js_forms re-joins every
# script text per HTML page). Those analyzers are pure functions of
# their text input, so a bounded content-hash cache removes the
# duplicate CPU without changing any result. Values are deep-copied
# in and out so caller mutation can never poison a later hit.

class ContentCache:
    """Bounded LRU memo for pure text analyzers (thread-safe)."""

    def __init__(self, max_entries: int = 64) -> None:
        self._max = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: "OrderedDict[str, Any]" = OrderedDict()
        self._hits = 0
        self._misses = 0

    @staticmethod
    def key_for(*texts: str) -> str:
        digest = hashlib.sha256()
        for text in texts:
            raw = (text or "").encode("utf-8", "ignore")
            digest.update(str(len(raw)).encode())
            digest.update(b"\x00")
            digest.update(raw)
            digest.update(b"\x00")
        return digest.hexdigest()

    def get(self, key: str) -> Any:
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                self._misses += 1
                return None
            self._entries.move_to_end(key)
            self._hits += 1
            return copy.deepcopy(value)

    def put(self, key: str, value: Any) -> None:
        with self._lock:
            self._entries[key] = copy.deepcopy(value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {"hits": self._hits, "misses": self._misses,
                    "entries": len(self._entries)}


# ---------------------------------------------------------------------------
# Active-probe concurrency
# ---------------------------------------------------------------------------

def is_loopback_url(url: str) -> bool:
    host = (urlparse(url or "").hostname or "").lower()
    if host in ("localhost",) or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def active_probe_concurrency(settings: Any, url: str,
                             default: int = 5) -> int:
    """Concurrent active-probe targets for one scanner run.

    Remote targets keep the conservative ``default`` (program rate
    limits are the operator's ``delay``/``workers`` to set, never
    silently raised). Loopback lab targets with no operator delay
    and no proxy get a higher cap: the wave10 Juice cold vulns lane
    spent 86-112s on 1,973 mostly-fast local probes serialized five
    targets at a time. An explicit ``workers`` above the default is
    honored anywhere, capped at 16.
    """
    delay = float(getattr(settings, "delay", 0.0) or 0.0)
    if delay > 0:
        return 1
    workers = int(getattr(settings, "workers", 0) or 0)
    if workers == 1:
        return 1
    cap = default
    if workers > default:
        cap = workers
    elif is_loopback_url(url) and not getattr(settings, "proxy", ""):
        cap = max(default, 12)
    return max(1, min(cap, 16))


def download_concurrency(settings: Any, url: str) -> int:
    """Concurrent asset downloads for the crawl download phase.

    Same contract as :func:`active_probe_concurrency`, anchored at
    the operator's ``workers`` (default 3): remote targets keep
    exactly that, an explicit higher ``workers`` is honored, and
    loopback labs with no operator delay/proxy widen to 12 -- the
    download phase was the cold-scan wall owner (~200 discovered
    endpoint-assets at 3 workers behind domain pacing). Never
    narrows below ``workers``: with an operator delay the pacing
    lock still spaces request starts, so worker count alone does
    not raise the request rate.
    """
    workers = max(1, int(getattr(settings, "workers", 0) or 0))
    if workers == 1:
        return 1
    if float(getattr(settings, "delay", 0.0) or 0.0) > 0:
        return workers
    return max(workers, active_probe_concurrency(
        settings, url, default=workers))
