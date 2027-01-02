"""Hypothesis ledger and deterministic intent planner.

Clean-room design: after discovery, the observed surface (endpoint names,
parameters, forms, technologies, findings so far) is turned into ranked,
testable hypotheses -- "this id parameter may allow object-level access
checks", "this price field may be client-trusted" -- each priced in
expected requests and seconds.  A deterministic planner orders the existing
scanners so the highest-value hypotheses are exercised first within the
configured budgets, and every hypothesis ends in a typed outcome
(confirmed / refuted / inconclusive / skipped) with evidence references.
Refuted hypotheses are negative results and are fed into the coverage
ledger, so "tested, nothing found" is recorded rather than dropped.

An optional model proposer interface exists for later use.  It is gated
off by default, its proposals are sanitised into the same schema, priced
and capped identically, and it can never set an outcome: truth is decided
only by scanner findings and the proof gate, never by a proposer.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit

from .ledger import redact_url

STATES = ("pending", "testing", "confirmed", "refuted", "inconclusive", "skipped")
_TERMINAL = frozenset({"confirmed", "refuted", "inconclusive", "skipped"})

# check family -> (scanner that exercises it, base value, expected requests)
FAMILIES: Dict[str, Tuple[str, float, int]] = {
    "idor": ("bola", 90.0, 6),
    "ssrf": ("access", 88.0, 4),
    "header-trust": ("access", 84.0, 5),
    "business-logic": ("business_logic", 86.0, 8),
    "sqli": ("vulns", 85.0, 10),
    "xss": ("vulns", 80.0, 8),
    "open-redirect": ("vulns", 70.0, 3),
    "path-traversal": ("vulns", 78.0, 8),
    "cors": ("cors", 72.0, 4),
    "auth-forms": ("forms", 66.0, 2),
    "stored-xss": ("forms", 74.0, 4),
    "graphql": ("graphql", 76.0, 6),
    "known-cve": ("cves", 68.0, 1),
    "exposed-path": ("paths", 64.0, 3),
    "secrets": ("secrets", 82.0, 1),
    "command-injection": ("vulns", 92.0, 6),
    "deserialization": ("vulns", 90.0, 6),
    "credential-reuse": ("chain_executor", 94.0, 8),
    "authenticated-authz": ("bola", 93.0, 8),
    "counterfactual-authz": ("counterfactual", 95.0, 4),
}

# Keywords that let a finding confirm a hypothesis of each family.
_FAMILY_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "idor": ("idor", "bola", "bfla", "object", "adjacent", "authorization",
             "access control", "broken access"),
    "ssrf": ("ssrf", "server-side request", "server side request"),
    "header-trust": ("header", "forwarded", "x-real-ip", "rewrite", "bypass"),
    "business-logic": ("coupon", "negative", "mass assignment", "price",
                       "quantity", "business", "total"),
    "sqli": ("sql", "injection"),
    "xss": ("xss", "cross-site scripting", "cross site scripting", "reflection"),
    "open-redirect": ("redirect",),
    "path-traversal": ("traversal", "lfi", "local file", "directory listing"),
    "cors": ("cors", "cross-origin", "cross origin"),
    "auth-forms": ("login", "password", "auth", "csrf", "form"),
    "stored-xss": ("stored", "xss", "cross-site scripting"),
    "graphql": ("graphql",),
    "known-cve": ("cve", "vulnerable", "outdated"),
    "exposed-path": ("exposed", "directory listing", "backup", "sensitive"),
    "secrets": ("secret", "api key", "token", "credential", "password"),
    "command-injection": ("command", "shell", "exec", "rce"),
    "deserialization": ("deserial", "pickle", "unserialize", "objectinput"),
    "credential-reuse": ("credential", "leaked", "exposed .env", "chain"),
    "authenticated-authz": ("chain", "authenticated", "idor", "bola"),
    "counterfactual-authz": ("counterfactual", "canary", "authorization",
                              "bola", "idor", "private"),
}

_ID_PARAMS = frozenset({
    "id", "uid", "user", "userid", "user_id", "account", "account_id",
    "order", "order_id", "invoice", "invoice_id", "doc", "document",
    "file_id", "customer", "customer_id", "tenant", "tenant_id", "org",
    "org_id", "profile", "profile_id", "record", "object", "item_id",
    "product_id", "post_id", "comment_id", "message_id", "ticket_id",
})
_URL_PARAMS = frozenset({
    "url", "uri", "redirect", "redirect_uri", "redirect_url", "next",
    "return", "return_url", "callback", "fetch", "proxy", "target",
    "dest", "destination", "link", "goto", "continue", "image_url",
    "avatar_url", "webhook", "endpoint", "host", "domain", "site",
})
_SEARCH_PARAMS = frozenset({
    "q", "query", "search", "keyword", "keywords", "term", "name",
    "comment", "message", "title", "description", "text", "input",
    "filter", "sort", "order_by", "column", "category",
})
_MONEY_PARAMS = frozenset({
    "price", "amount", "total", "subtotal", "qty", "quantity", "coupon",
    "coupon_code", "discount", "promo", "role", "is_admin", "admin",
    "balance", "credit", "points", "rate", "cost",
})
_FILE_PARAMS = frozenset({
    "file", "filename", "path", "page", "template", "include", "download",
    "doc", "document", "attachment", "view", "load",
})

# Scanners pinned early: they produce the surface other scanners consume.
_DISCOVERY_TIER = {"whitebox": 0, "client_discovery": 0, "endpoints": 0, "paths": 0, "tech": 0,
                   "forms": 1, "javascript": 1, "auth_flow": 1,
                   "spa_catalog": 1, "cold_proof": 1}
# Scanners that consume other scanners' results: run late.
_LATE_TIER = {"scenarios": 3, "cves": 2}
# Wave 44 orchestration policy: an executing counterfactual
# experiment manufactures disposable identities and calibrates
# against shared per-user state (own/neighbour object reads,
# assignment/tracker rows).  Stateful active lanes that complete
# shared assignments first can poison that state for every later
# identity (live-proven: item route 500s for all ids, experiment
# can only abstain), so the experiment runs after discovery +
# auth bootstrap -- the surface/identities it consumes -- and
# before every stateful active lane.  Generic ordering, no
# target or lane names beyond the experiment itself.
_COUNTERFACTUAL_TIER = 1.5
_ACTIVE_TIER = 2


def orchestration_tier(scanner_name: str) -> float:
    """Execution tier for a scanner under the ordering policy."""
    name = str(scanner_name or "").lower()
    if name in _DISCOVERY_TIER:
        return float(_DISCOVERY_TIER[name])
    if name == "counterfactual":
        return _COUNTERFACTUAL_TIER
    if name in _LATE_TIER:
        return float(_LATE_TIER[name])
    return float(_ACTIVE_TIER)


def orchestration_order(scanners: Sequence[Any]) -> List[Any]:
    """Stable tier ordering (discovery, counterfactual, active, late).

    Used directly when the hypothesis planner is disabled so the
    counterfactual-before-stateful policy holds either way; the
    planner layers hypothesis priority inside the active tier.
    """
    indexed = list(enumerate(scanners))
    return [scanner for _, scanner in sorted(
        indexed,
        key=lambda pair: (
            orchestration_tier(getattr(pair[1], "name", "")),
            pair[0]))]
# Active families the planner may skip when a budget is exhausted.
ACTIVE_SCANNERS = frozenset({
    "vulns", "access", "business_logic", "bola", "cors", "scenarios",
    "graphql", "llmapp", "mcptarget", "portscan", "subdomains", "jwt", "oauth",
    "api_security", "auth_session", "cold_proof",
    "github_dork", "screenshots", "counterfactual",
})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _path_of(url: str) -> str:
    try:
        return urlsplit(url or "").path or "/"
    except ValueError:
        return "/"


def _norm_endpoint(url: str) -> str:
    """Redacted endpoint identity: scheme/host/path + parameter names only."""
    clean = redact_url(url)
    try:
        parts = urlsplit(clean)
    except ValueError:
        return clean[:512]
    names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    base = f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.netloc else parts.path
    return base + (("?" + "&".join(names)) if names else "")


@dataclass
class Hypothesis:
    """One priced, testable expectation about one endpoint."""

    hyp_id: str
    endpoint: str
    method: str
    check_family: str
    scanner: str
    title: str
    signals: List[str] = field(default_factory=list)
    priority: float = 0.0
    estimated_requests: int = 1
    estimated_seconds: float = 0.0
    state: str = "pending"
    evidence_refs: List[str] = field(default_factory=list)
    finding_titles: List[str] = field(default_factory=list)
    outcome_reason: str = ""
    source: str = "heuristic"      # heuristic | model-proposal
    param: str = ""

    @property
    def key(self) -> Tuple[str, str, str, str]:
        return (_norm_endpoint(self.endpoint), self.method.upper(),
                self.check_family, self.param.lower())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.hyp_id, "endpoint": redact_url(self.endpoint),
            "method": self.method, "check_family": self.check_family,
            "scanner": self.scanner, "title": self.title,
            "signals": list(self.signals),
            "priority": round(self.priority, 2),
            "estimated_requests": self.estimated_requests,
            "estimated_seconds": round(self.estimated_seconds, 2),
            "state": self.state,
            "evidence_refs": list(self.evidence_refs),
            "finding_titles": list(self.finding_titles),
            "outcome_reason": self.outcome_reason,
            "source": self.source, "param": self.param,
        }


class HypothesisLedger:
    """Capped, deduplicated, priority-ordered hypothesis store."""

    def __init__(self, max_hypotheses: int = 250) -> None:
        self.max_hypotheses = max(1, int(max_hypotheses or 250))
        self._by_key: Dict[Tuple[str, str, str, str], Hypothesis] = {}
        self._seq = 0
        self.dropped_over_cap = 0
        self._lock = threading.Lock()
        self.budget: Dict[str, Any] = {}
        self.wrap_up: Dict[str, Any] = {}

    def add(self, hyp: Hypothesis) -> Optional[Hypothesis]:
        """Insert, merging signals/priority into an existing twin."""
        with self._lock:
            existing = self._by_key.get(hyp.key)
            if existing is not None:
                for sig in hyp.signals:
                    if sig not in existing.signals:
                        existing.signals.append(sig)
                existing.priority = max(existing.priority, hyp.priority)
                return existing
            if len(self._by_key) >= self.max_hypotheses:
                # Keep the strongest set: evict the weakest pending entry
                # only if the newcomer outranks it.
                weakest = min(
                    (h for h in self._by_key.values() if h.state == "pending"),
                    key=lambda h: h.priority, default=None)
                if weakest is None or hyp.priority <= weakest.priority:
                    self.dropped_over_cap += 1
                    return None
                del self._by_key[weakest.key]
                self.dropped_over_cap += 1
            self._seq += 1
            hyp.hyp_id = f"hyp-{self._seq:04d}"
            self._by_key[hyp.key] = hyp
            return hyp

    @property
    def hypotheses(self) -> List[Hypothesis]:
        with self._lock:
            return sorted(self._by_key.values(),
                          key=lambda h: (-h.priority, h.endpoint,
                                         h.check_family, h.param))

    def pending_for_scanner(self, scanner: str) -> List[Hypothesis]:
        return [h for h in self.hypotheses
                if h.scanner == scanner and h.state in ("pending", "testing")]

    def summary(self) -> Dict[str, Any]:
        hyps = self.hypotheses
        counts = {name: 0 for name in STATES}
        families: Dict[str, int] = {}
        for h in hyps:
            counts[h.state] = counts.get(h.state, 0) + 1
            families[h.check_family] = families.get(h.check_family, 0) + 1
        return {
            "total": len(hyps), "counts": counts,
            "by_family": dict(sorted(families.items())),
            "dropped_over_cap": self.dropped_over_cap,
            "cap": self.max_hypotheses,
            "estimated_requests": sum(h.estimated_requests for h in hyps
                                      if h.state != "skipped"),
            "budget": dict(self.budget),
            "wrap_up": dict(self.wrap_up),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {"summary": self.summary(),
                "hypotheses": [h.to_dict() for h in self.hypotheses]}


# ---------------------------------------------------------------------------
# Surface collection
# ---------------------------------------------------------------------------

@dataclass
class _Surface:
    url: str
    method: str = "GET"
    params: List[str] = field(default_factory=list)
    inferred_params: List[str] = field(default_factory=list)
    form_fields: List[str] = field(default_factory=list)
    status_code: Optional[int] = None
    origin: str = "crawl"


def _collect_surface(recon: Any, rip_report: Any,
                     target_url: str) -> List[_Surface]:
    surfaces: Dict[Tuple[str, str], _Surface] = {}

    def _add(url: Any, method: str = "GET", params: Sequence[str] = (),
             inferred: Sequence[str] = (), form_fields: Sequence[str] = (),
             status_code: Any = None, origin: str = "crawl") -> None:
        text = str(url or "").strip()
        if not text or "${" in text or "{" in text:
            return
        if text.startswith("/") and target_url:
            text = urljoin(target_url, text)
        parts = urlsplit(text)
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            return
        method = (method or "GET").upper()
        key = (_norm_endpoint(text), method)
        surf = surfaces.get(key)
        if surf is None:
            surf = _Surface(url=text, method=method, origin=origin)
            surfaces[key] = surf
        for name in [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]:
            if name not in surf.params:
                surf.params.append(name)
        for name in params:
            if name and name not in surf.params:
                surf.params.append(str(name))
        for name in inferred:
            if name and name not in surf.inferred_params:
                surf.inferred_params.append(str(name))
        for name in form_fields:
            if name and name not in surf.form_fields:
                surf.form_fields.append(str(name))
        if status_code is not None:
            try:
                surf.status_code = int(status_code)
            except (TypeError, ValueError):
                pass

    rip = rip_report if rip_report is not None else getattr(recon, "rip_report", None)
    if rip is not None:
        for page in getattr(rip, "pages", []) or []:
            _add(page)
        for f in getattr(rip, "files", []) or []:
            _add(getattr(f, "url", ""))
        for req in getattr(rip, "captured_requests", []) or []:
            if isinstance(req, dict):
                body_keys: List[str] = []
                for field_name in ("params", "body_params", "form_fields", "json_keys"):
                    value = req.get(field_name)
                    if isinstance(value, dict):
                        body_keys.extend(str(k) for k in value)
                    elif isinstance(value, (list, tuple)):
                        body_keys.extend(str(k) for k in value)
                _add(req.get("url", ""), str(req.get("method", "GET")),
                     params=body_keys, origin="captured")
    _add(target_url or getattr(recon, "url", ""))

    # Discovery metadata recorded by the endpoint/path scanners.
    try:
        from .scanners.discovery import input_params, iter_discovered
        for entry in iter_discovered(recon, target_url):
            form_fields: List[str] = []
            for form in entry.get("forms") or []:
                for fld in form.get("fields") or form.get("inputs") or []:
                    if isinstance(fld, dict) and fld.get("name"):
                        form_fields.append(str(fld["name"]))
                    elif isinstance(fld, str):
                        form_fields.append(fld)
            _add(entry["url"], entry.get("method", "GET"),
                 params=input_params(entry),
                 inferred=entry.get("inferred_params") or (),
                 form_fields=form_fields,
                 status_code=entry.get("status_code"), origin="discovery")
    except Exception:
        pass

    for result in getattr(recon, "scan_results", []) or []:
        for finding in getattr(result, "findings", []) or []:
            meta = finding.metadata if isinstance(
                getattr(finding, "metadata", None), dict) else {}
            _add(getattr(finding, "url", ""), str(meta.get("method", "GET")),
                 status_code=meta.get("status_code"), origin="finding")
    return list(surfaces.values())


# ---------------------------------------------------------------------------
# Hypothesis generation (deterministic heuristics)
# ---------------------------------------------------------------------------

def _make(surf: _Surface, family: str, signals: List[str], *,
          param: str = "", boost: float = 0.0,
          delay: float = 0.0) -> Hypothesis:
    scanner, base, est_requests = FAMILIES[family]
    priority = base + boost
    if surf.method in ("POST", "PUT", "PATCH"):
        priority += 4.0
    if surf.status_code in (401, 403):
        priority += 6.0
    # Cheaper decisive checks first at equal value.
    priority -= min(6.0, est_requests * 0.4)
    label = f" {param!r}" if param else ""
    return Hypothesis(
        hyp_id="", endpoint=surf.url, method=surf.method,
        check_family=family, scanner=scanner,
        title=f"{family} check on {_path_of(surf.url)}{label}",
        signals=list(dict.fromkeys(signals)),
        priority=round(priority, 2),
        estimated_requests=est_requests,
        estimated_seconds=round(est_requests * (0.25 + max(0.0, delay)), 2),
        param=param,
    )


def _param_hypotheses(surf: _Surface, delay: float) -> List[Hypothesis]:
    out: List[Hypothesis] = []
    observed = [(p, 8.0, "observed parameter") for p in surf.params]
    observed += [(p, 8.0, "form field") for p in surf.form_fields]
    observed += [(p, 3.0, "inferred parameter") for p in surf.inferred_params]
    seen: set = set()
    for raw_name, boost, kind in observed:
        name = str(raw_name).strip().lower()
        if not name or (name, kind) in seen:
            continue
        seen.add((name, kind))
        sig = [f"{kind} {name!r}"]
        if name in _ID_PARAMS or name.endswith("_id"):
            out.append(_make(surf, "idor", sig + ["object identifier shape"],
                             param=name, boost=boost, delay=delay))
        if name in _URL_PARAMS or name.endswith(("_url", "_uri")):
            out.append(_make(surf, "ssrf", sig + ["URL-valued input"],
                             param=name, boost=boost, delay=delay))
            out.append(_make(surf, "open-redirect", sig + ["URL-valued input"],
                             param=name, boost=boost - 2, delay=delay))
        if name in _MONEY_PARAMS:
            out.append(_make(surf, "business-logic",
                             sig + ["client-supplied value field"],
                             param=name, boost=boost, delay=delay))
        if name in _FILE_PARAMS:
            out.append(_make(surf, "path-traversal", sig + ["file/path input"],
                             param=name, boost=boost, delay=delay))
        if name in _SEARCH_PARAMS:
            out.append(_make(surf, "xss", sig + ["reflected-text input"],
                             param=name, boost=boost, delay=delay))
            out.append(_make(surf, "sqli", sig + ["query input"],
                             param=name, boost=boost - 1, delay=delay))
    return out


def _path_hypotheses(surf: _Surface, delay: float) -> List[Hypothesis]:
    path = _path_of(surf.url).lower()
    segments = [s for s in path.split("/") if s]
    out: List[Hypothesis] = []

    def has(*words: str) -> bool:
        return any(w in segments or any(w in seg for seg in segments)
                   for w in words)

    if any(seg.isdigit() for seg in segments):
        out.append(_make(surf, "idor", ["numeric path segment"],
                         boost=7, delay=delay))
    if has("admin", "internal", "manage", "console", "dashboard", "staff"):
        out.append(_make(surf, "header-trust",
                         ["privileged-looking path"], boost=9, delay=delay))
        out.append(_make(surf, "idor", ["privileged-looking path"],
                         boost=4, delay=delay))
    if has("api", "v1", "v2", "rest"):
        out.append(_make(surf, "cors", ["API path"], boost=5, delay=delay))
    if has("checkout", "cart", "order", "payment", "coupon", "profile",
           "account", "billing", "wallet"):
        out.append(_make(surf, "business-logic",
                         ["value-bearing workflow path"], boost=7, delay=delay))
    if has("fetch", "proxy", "preview", "webhook", "import", "render",
           "screenshot", "pdf"):
        out.append(_make(surf, "ssrf", ["server-fetch workflow path"],
                         boost=8, delay=delay))
    if has("search", "find", "lookup"):
        out.append(_make(surf, "xss", ["search path"], boost=5, delay=delay))
        out.append(_make(surf, "sqli", ["search path"], boost=4, delay=delay))
    if has("redirect", "go", "out", "link", "exit"):
        out.append(_make(surf, "open-redirect", ["redirect path"],
                         boost=6, delay=delay))
    if has("login", "signin", "auth", "password", "reset", "register",
           "signup"):
        out.append(_make(surf, "auth-forms", ["authentication path"],
                         boost=6, delay=delay))
    if has("upload", "comment", "post", "review", "feedback", "profile"):
        out.append(_make(surf, "stored-xss", ["stored-content path"],
                         boost=5, delay=delay))
    if has("graphql"):
        out.append(_make(surf, "graphql", ["GraphQL path"],
                         boost=8, delay=delay))
    if has("download", "file", "files", "document", "attachment", "export"):
        out.append(_make(surf, "path-traversal", ["file-serving path"],
                         boost=5, delay=delay))
    if surf.status_code in (401, 403):
        out.append(_make(surf, "header-trust",
                         [f"HTTP {surf.status_code} response"],
                         boost=8, delay=delay))
    return out


def generate_hypotheses(recon: Any, rip_report: Any = None,
                        target_url: str = "",
                        settings: Any = None) -> List[Hypothesis]:
    """Rank testable hypotheses from the currently observed surface."""
    delay = float(getattr(settings, "delay", 0.0) or 0.0)
    surfaces = _collect_surface(recon, rip_report, target_url)
    hyps: List[Hypothesis] = []
    for surf in surfaces:
        hyps.extend(_param_hypotheses(surf, delay))
        hyps.extend(_path_hypotheses(surf, delay))

    # Technology signals -> known-CVE hypotheses on the target root.
    root = _Surface(url=target_url or getattr(recon, "url", "") or "/")
    techs: List[str] = []
    try:
        techs = list(getattr(recon, "technologies", []) or [])
    except Exception:
        techs = []
    for tech in techs[:20]:
        if root.url.startswith(("http://", "https://")):
            hyps.append(_make(root, "known-cve",
                              [f"detected technology {tech!r}"],
                              param=str(tech)[:60], boost=4, delay=delay))

    # White-box candidates become priced dynamic hypotheses.  Static
    # evidence raises priority but can never confirm anything by itself.
    for result in getattr(recon, "scan_results", []) or []:
        if str(getattr(result, "scanner_name", "")).lower() != "whitebox":
            continue
        for finding in getattr(result, "findings", []) or []:
            meta = finding.metadata if isinstance(
                getattr(finding, "metadata", None), dict) else {}
            family = str(meta.get("check_family", "") or "").strip().lower()
            endpoint = str(getattr(finding, "url", "") or "")
            if family not in FAMILIES or not endpoint.startswith(("http://", "https://")):
                continue
            surf = _Surface(
                url=endpoint,
                method=str(meta.get("method", "GET") or "GET").upper(),
                origin="whitebox",
            )
            signals = [
                f"white-box candidate {meta.get('candidate_kind', 'static')}",
                f"source {getattr(finding, 'file_path', '')}:{getattr(finding, 'line_number', 0)}",
            ]
            signals.extend(str(x) for x in (meta.get("signals") or []))
            hyp = _make(surf, family, signals, boost=14.0, delay=delay)
            hyp.source = "whitebox"
            hyp.title = f"{family} dynamic check for white-box candidate on {_path_of(endpoint)}"
            hyps.append(hyp)

    # Findings so far raise related hypotheses on the same endpoint.
    for result in getattr(recon, "scan_results", []) or []:
        for finding in getattr(result, "findings", []) or []:
            url = getattr(finding, "url", "") or ""
            if not url.startswith(("http://", "https://")):
                continue
            text = f"{getattr(finding, 'category', '')} {getattr(finding, 'title', '')}".lower()
            surf = _Surface(url=url, origin="finding")
            for family, keywords in _FAMILY_KEYWORDS.items():
                if any(k in text for k in keywords):
                    hyps.append(_make(
                        surf, family,
                        [f"related finding: {getattr(finding, 'title', '')[:80]}"],
                        boost=6, delay=delay))
    # Follow-on intents: a confirmed credential leak spawns a
    # credential-reuse intent, and any confirmed authz finding spawns
    # an authenticated-authz intent for the captured-session chain.
    # (Previously a .env finding never spawned "try login".)
    for result in getattr(recon, "scan_results", []) or []:
        for finding in getattr(result, "findings", []) or []:
            conf = str(getattr(finding, "confidence", "") or "").upper()
            if conf not in ("VERIFIED", "LIKELY"):
                continue
            cat = str(getattr(finding, "category", "") or "").lower()
            title = str(getattr(finding, "title", "") or "").lower()
            url = str(getattr(finding, "url", "") or "")
            if not url.startswith(("http://", "https://")):
                continue
            surf = _Surface(url=url, origin="follow-on")
            if cat in ("secrets", "paths", "exposed_files") or \
                    ".env" in url.lower() or "secret" in title or \
                    "credential" in title or "exposed" in title:
                hyp = _make(surf, "credential-reuse",
                            [f"follow-on from {cat} finding: "
                             f"{str(getattr(finding, 'title', ''))[:80]}"],
                            boost=8, delay=delay)
                hyp.source = "follow-on"
                hyps.append(hyp)
                hyp2 = _make(surf, "authenticated-authz",
                             ["follow-on: captured session authz checks"],
                             boost=6, delay=delay)
                hyp2.source = "follow-on"
                hyps.append(hyp2)
            if cat in ("bola", "bfla", "access"):
                hyp = _make(surf, "authenticated-authz",
                            [f"follow-on from {cat} finding"],
                            boost=6, delay=delay)
                hyp.source = "follow-on"
                hyps.append(hyp)

    hyps.sort(key=lambda h: (-h.priority, h.endpoint, h.check_family, h.param))
    return hyps


# ---------------------------------------------------------------------------
# Optional model proposer (gated off; never judges truth)
# ---------------------------------------------------------------------------

class NullProposer:
    """Default proposer: proposes nothing."""

    def propose(self, surface_summary: Dict[str, Any]) -> List[Dict[str, Any]]:
        return []


def _sanitise_proposals(raw: Any, target_url: str) -> List[Hypothesis]:
    """Validate model proposals into pending hypotheses.

    Outcomes, evidence and inflated priority from a proposer are discarded:
    a proposal is only ever a priced suggestion for deterministic checks.
    """
    out: List[Hypothesis] = []
    if not isinstance(raw, (list, tuple)):
        return out
    target_host = urlsplit(target_url or "").netloc.lower()
    for item in raw[:50]:
        if not isinstance(item, dict):
            continue
        family = str(item.get("check_family", "")).strip().lower()
        endpoint = str(item.get("endpoint", "")).strip()
        if family not in FAMILIES or not endpoint:
            continue
        if family == "counterfactual-authz":
            continue  # needs an operator-supplied disposable universe
        if endpoint.startswith("/") and target_url:
            endpoint = urljoin(target_url, endpoint)
        parts = urlsplit(endpoint)
        if parts.scheme.lower() not in ("http", "https"):
            continue
        if target_host and parts.netloc.lower() != target_host:
            continue  # proposals can never widen scope
        surf = _Surface(url=endpoint,
                        method=str(item.get("method", "GET")).upper(),
                        origin="model-proposal")
        hyp = _make(surf, family, ["model proposal"],
                    param=str(item.get("param", ""))[:60], boost=0.0)
        hyp.source = "model-proposal"
        hyp.state = "pending"
        hyp.evidence_refs = []
        hyp.finding_titles = []
        # A proposal never outranks a strong heuristic signal.
        hyp.priority = min(hyp.priority, 75.0)
        out.append(hyp)
    return out


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------

class IntentPlanner:
    """Prices hypotheses against budgets and orders scanner execution."""

    def __init__(self, settings: Any = None, proposer: Any = None) -> None:
        self.settings = settings
        self.max_hypotheses = int(getattr(settings, "hypothesis_max", 250) or 250)
        self.request_budget = int(
            getattr(settings, "hypothesis_request_budget", 0) or 0)
        self.time_budget = float(
            getattr(settings, "hypothesis_time_budget_seconds", 0.0) or 0.0)
        self.enabled = bool(getattr(settings, "hypothesis_planner_enabled", True))
        self.proposer_enabled = bool(
            getattr(settings, "enable_llm_hypothesis_proposer", False))
        if proposer is not None:
            self.proposer = proposer
        elif self.proposer_enabled:
            try:
                from .ai.proposer import OllamaHypothesisProposer
                self.proposer = OllamaHypothesisProposer(
                    endpoint=getattr(settings, "ai_endpoint",
                                     "http://127.0.0.1:11434")
                    or "http://127.0.0.1:11434",
                    model=getattr(settings, "ai_model", "dolphin3-cyber:8b")
                    or "dolphin3-cyber:8b",
                    # settings.timeout is the per-probe scan timeout
                    # (often 5s); a local model generation cannot be
                    # bounded by it or proposals silently vanish
                    # whenever the endpoint is merely slow.
                    timeout=max(30.0, float(
                        getattr(settings, "timeout", 30) or 30)))
            except Exception:
                self.proposer = NullProposer()
        else:
            self.proposer = NullProposer()
        # Wave 56 VOI pricing (opt-in): order/select by expected
        # verified value per expected request with Bayesian family
        # posteriors, instead of static priority.  Off by default
        # until a real-target A/B earns default-on; when off, every
        # path below is byte-for-byte the old behaviour.
        self.voi_enabled = bool(getattr(settings, "voi_planner_enabled", False))
        self.voi = None
        if self.voi_enabled:
            from .voi_planner import DEFAULT_THRESHOLD, VOIPlanner
            threshold = getattr(settings, "voi_marginal_threshold", None)
            self.voi = VOIPlanner(
                threshold=DEFAULT_THRESHOLD if threshold is None
                else float(threshold),
                budget_requests=self.request_budget)
        self._voi_settled: set = set()
        self.started_at = time.monotonic()
        self.ledger = HypothesisLedger(max_hypotheses=self.max_hypotheses)
        self._refresh_budget_record()

    def _refresh_budget_record(self) -> None:
        self.ledger.budget = {
            "max_hypotheses": self.max_hypotheses,
            "request_budget": self.request_budget or None,
            "time_budget_seconds": self.time_budget or None,
            "planner_enabled": self.enabled,
            "model_proposer_enabled": self.proposer_enabled,
            "voi_planner_enabled": self.voi_enabled,
            "voi": self.voi.summary() if self.voi is not None else None,
        }

    def ingest(self, recon: Any, rip_report: Any = None,
               target_url: str = "") -> int:
        """Generate (or regenerate) hypotheses from the current surface."""
        if not self.enabled:
            return 0
        added = 0
        for hyp in generate_hypotheses(recon, rip_report, target_url,
                                       self.settings):
            if self.ledger.add(hyp) is not None:
                added += 1
        if self.proposer_enabled:
            try:
                summary = {
                    "target": target_url or getattr(recon, "url", ""),
                    "hypotheses": [h.to_dict()
                                   for h in self.ledger.hypotheses[:50]],
                    "technologies": list(
                        getattr(recon, "technologies", []) or []),
                }
                proposals = self.proposer.propose(summary)
            except Exception:
                proposals = []
            for hyp in _sanitise_proposals(
                    proposals, target_url or getattr(recon, "url", "")):
                if self.ledger.add(hyp) is not None:
                    added += 1
        self.apply_budgets()
        return added

    def apply_budgets(self) -> Dict[str, Any]:
        """Select pending hypotheses that fit the request/time budgets.

        Highest priority first; anything that no longer fits is marked
        skipped with the budget that excluded it.  Already-terminal
        hypotheses are never rewritten.
        """
        spent_requests = sum(h.estimated_requests
                             for h in self.ledger.hypotheses
                             if h.state in ("testing", "confirmed",
                                            "refuted", "inconclusive"))
        spent_seconds = sum(h.estimated_seconds
                            for h in self.ledger.hypotheses
                            if h.state in ("testing", "confirmed",
                                           "refuted", "inconclusive"))
        selected = 0
        ordered = self.ledger.hypotheses
        voi_skip: Dict[str, str] = {}
        if self.voi is not None:
            # A hypothesis skipped only for low marginal value is not
            # dead: posteriors move as scanners settle, so revive it
            # and let this round's prices decide again.
            for hyp in ordered:
                if hyp.state == "skipped" and \
                        hyp.outcome_reason == "voi marginal below threshold":
                    hyp.state = "pending"
                    hyp.outcome_reason = ""
            pending = [h for h in ordered if h.state == "pending"]
            chosen, skipped = self.voi.select(
                pending, budget_requests=0)  # budget enforced below
            voi_skip = {id(ph.hyp): reason for ph, reason in skipped}
            ordered = [ph.hyp for ph in chosen] + \
                [ph.hyp for ph, _ in skipped] + \
                [h for h in ordered if h.state != "pending"]
        for hyp in ordered:
            if hyp.state != "pending":
                continue
            if id(hyp) in voi_skip:
                hyp.state = "skipped"
                hyp.outcome_reason = voi_skip[id(hyp)]
                continue
            if self.request_budget and \
                    spent_requests + hyp.estimated_requests > self.request_budget:
                hyp.state = "skipped"
                hyp.outcome_reason = "request budget exhausted"
                continue
            if self.time_budget and \
                    spent_seconds + hyp.estimated_seconds > self.time_budget:
                hyp.state = "skipped"
                hyp.outcome_reason = "time budget exhausted"
                continue
            spent_requests += hyp.estimated_requests
            spent_seconds += hyp.estimated_seconds
            selected += 1
        self._refresh_budget_record()
        return {"selected": selected,
                "planned_requests": spent_requests,
                "planned_seconds": round(spent_seconds, 2)}

    def budget_exhausted(self, actual_requests: int = 0) -> Optional[str]:
        """Reason string when a hard budget is spent, else None."""
        if self.request_budget and actual_requests >= self.request_budget:
            return "request budget exhausted"
        if self.time_budget and \
                time.monotonic() - self.started_at >= self.time_budget:
            return "time budget exhausted"
        return None

    def order_scanners(self, scanners: Sequence[Any]) -> List[Any]:
        """Order scanners: discovery first, then by best pending hypothesis.

        Stable for equal scores, so behaviour only changes where surface
        signals actually rank one check family above another.
        """
        indexed = list(enumerate(scanners))
        voi_scores = None
        if self.voi is not None:
            voi_scores = self.voi.scanner_scores(
                [h for h in self.ledger.hypotheses
                 if h.state in ("pending", "testing")])

        def sort_key(pair: Tuple[int, Any]) -> Tuple[float, float, int]:
            index, scanner = pair
            name = str(getattr(scanner, "name", "") or "").lower()
            tier = orchestration_tier(name)
            if tier != _ACTIVE_TIER or name in _LATE_TIER:
                return (tier, 0.0, index)
            pending = self.ledger.pending_for_scanner(name)
            if voi_scores is not None:
                return (tier, -voi_scores.get(name, 0.0), index)
            best = max((h.priority for h in pending), default=0.0)
            return (tier, -best, index)

        return [scanner for _, scanner in sorted(indexed, key=sort_key)]

    def mark_testing(self, scanner_name: str) -> int:
        count = 0
        for hyp in self.ledger.pending_for_scanner(scanner_name):
            if hyp.state == "pending":
                hyp.state = "testing"
                count += 1
        return count

    def skip_scanner(self, scanner_name: str, reason: str) -> int:
        count = 0
        for hyp in self.ledger.hypotheses:
            if hyp.scanner == scanner_name and hyp.state in ("pending", "testing"):
                hyp.state = "skipped"
                hyp.outcome_reason = reason
                count += 1
        return count

    # -- outcome resolution -------------------------------------------------

    def resolve(self, recon: Any, traffic_ledger: Any = None,
                ran_scanners: Optional[Sequence[str]] = None,
                final: bool = False, wrap_reason: str = "") -> Dict[str, Any]:
        """Settle hypotheses from findings, traffic and scanner coverage.

        Confirmed requires a matching non-INFO finding; a family that ran
        against the endpoint with only errors is inconclusive; a family
        that ran cleanly refutes; a family that never ran is skipped at
        wrap-up.  Negative results are written to the coverage ledger by
        :meth:`apply_to_coverage`.
        """
        ran = {str(s).lower() for s in (ran_scanners or [])}
        if not ran:
            ran = {str(getattr(sr, "scanner_name", "")).lower()
                   for sr in getattr(recon, "scan_results", []) or []}
        findings = []
        for result in getattr(recon, "scan_results", []) or []:
            for finding in getattr(result, "findings", []) or []:
                findings.append((str(getattr(result, "scanner_name", "")).lower(),
                                 finding))
        traffic_rows = list(getattr(traffic_ledger, "rows", []) or [])
        anomalies = list(getattr(recon, "all_anomalies", []) or [])

        for hyp in self.ledger.hypotheses:
            try:
                if hyp.state in _TERMINAL and hyp.state != "skipped":
                    continue
                if hyp.state == "skipped" and hyp.outcome_reason:
                    continue
                match = self._matching_finding(hyp, findings)
                if match is not None:
                    finding = match
                    hyp.state = "confirmed"
                    hyp.outcome_reason = "matching finding produced by check family"
                    title = str(getattr(finding, "title", ""))[:200]
                    if title and title not in hyp.finding_titles:
                        hyp.finding_titles.append(title)
                    meta = finding.metadata if isinstance(
                        getattr(finding, "metadata", None), dict) else {}
                    for ref in meta.get("exchange_ids") or []:
                        if ref not in hyp.evidence_refs:
                            hyp.evidence_refs.append(str(ref))
                    if traffic_ledger is not None and not hyp.evidence_refs:
                        hyp.evidence_refs.extend(traffic_ledger.ids_for_url(
                            getattr(finding, "url", "") or hyp.endpoint,
                            source=hyp.scanner))
                    continue
                if not final:
                    continue  # negatives settle only at wrap-up
                if hyp.scanner not in ran:
                    if final:
                        hyp.state = "skipped"
                        hyp.outcome_reason = wrap_reason or \
                            "check family did not run"
                    continue
                endpoint_rows = [r for r in traffic_rows
                                 if r.source == hyp.scanner
                                 and _path_of(r.url) == _path_of(hyp.endpoint)]
                # Anomalies only count against this hypothesis when its
                # own scanner produced them; a 5xx from another scanner's
                # probing (e.g. vulns hitting /item) must not strand a
                # stored-xss/forms hypothesis as inconclusive.
                endpoint_anomalies = [
                    a for a in anomalies
                    if _path_of(getattr(a, "url", "")) == _path_of(hyp.endpoint)
                    and str(getattr(a, "scanner", "") or "").lower()
                    in (hyp.scanner, f"validator:{hyp.scanner}")]
                if endpoint_rows and all(r.status >= 500 or r.error
                                         for r in endpoint_rows):
                    hyp.state = "inconclusive"
                    hyp.outcome_reason = "only server/transport errors observed"
                    hyp.evidence_refs = [r.row_id for r in endpoint_rows[-5:]]
                elif endpoint_anomalies and not endpoint_rows:
                    hyp.state = "inconclusive"
                    hyp.outcome_reason = "anomalies observed, no clean exchange"
                else:
                    hyp.state = "refuted"
                    hyp.outcome_reason = "check ran, no matching finding"
                    if endpoint_rows:
                        hyp.evidence_refs = [r.row_id for r in endpoint_rows[-5:]]
            except Exception as exc:  # one bad row must not strand the rest
                if final and hyp.state not in _TERMINAL:
                    hyp.state = "inconclusive"
                    hyp.outcome_reason = f"wrap-up error: {exc}"[:256]

        if self.voi is not None:
            for hyp in self.ledger.hypotheses:
                if hyp.state in ("confirmed", "refuted") and \
                        hyp.hyp_id not in self._voi_settled:
                    self._voi_settled.add(hyp.hyp_id)
                    self.voi.observe(hyp.check_family, hyp.state)
            self._refresh_budget_record()

        if final:
            # Forced wrap-up: nothing may reach the report non-terminal.
            self.force_terminal(wrap_reason or "scan complete")
            counts = self.ledger.summary()["counts"]
            self.ledger.wrap_up = {
                "at": _now_iso(),
                "reason": wrap_reason or "scan complete",
                "confirmed": counts.get("confirmed", 0),
                "refuted": counts.get("refuted", 0),
                "inconclusive": counts.get("inconclusive", 0),
                "skipped": counts.get("skipped", 0),
                "elapsed_seconds": round(time.monotonic() - self.started_at, 2),
            }
        return self.ledger.summary()

    def force_terminal(self, reason: str = "scan complete") -> int:
        """Terminalise every pending/testing hypothesis; returns count.

        ``testing`` means its check started but produced no verdict, so
        it is inconclusive; ``pending`` never ran, so it is skipped.
        Safe to call repeatedly and after a failed resolve().
        """
        settled = 0
        for hyp in self.ledger.hypotheses:
            if hyp.state == "testing":
                hyp.state = "inconclusive"
                hyp.outcome_reason = hyp.outcome_reason or \
                    f"check did not settle before wrap-up ({reason})"
                settled += 1
            elif hyp.state == "pending":
                hyp.state = "skipped"
                hyp.outcome_reason = hyp.outcome_reason or \
                    f"not tested before wrap-up ({reason})"
                settled += 1
        return settled

    @staticmethod
    def _matching_finding(hyp: Hypothesis,
                          findings: Sequence[Tuple[str, Any]]) -> Optional[Any]:
        keywords = _FAMILY_KEYWORDS.get(hyp.check_family, ())
        hyp_path = _path_of(hyp.endpoint)
        for scanner_name, finding in findings:
            if str(getattr(finding, "confidence", "")).upper() == "INFO":
                continue
            category = str(getattr(finding, "category", "")).lower()
            if scanner_name != hyp.scanner and category != hyp.scanner \
                    and category != hyp.check_family:
                continue
            finding_url = getattr(finding, "url", "") or ""
            if finding_url and _path_of(finding_url) != hyp_path:
                continue
            text = f"{category} {getattr(finding, 'title', '')}".lower()
            meta = finding.metadata if isinstance(
                getattr(finding, "metadata", None), dict) else {}
            text += " " + str(meta.get("type", "")).lower()
            if any(k in text for k in keywords):
                return finding
        return None

    def apply_to_coverage(self, matrix: Any) -> int:
        """Feed hypothesis outcomes (incl. negatives) into coverage."""
        if matrix is None:
            return 0
        outcome_map = {"confirmed": "finding", "refuted": "tested-clean",
                       "inconclusive": "inconclusive", "skipped": "skipped"}
        written = 0
        for hyp in self.ledger.hypotheses:
            outcome = outcome_map.get(hyp.state)
            if not outcome:
                continue
            matrix.record(
                hyp.endpoint, hyp.check_family, outcome,
                reason=hyp.outcome_reason or f"hypothesis {hyp.state}",
                exchange_ids=hyp.evidence_refs,
                finding_title=hyp.finding_titles[0] if hyp.finding_titles else "",
            )
            written += 1
        return written
