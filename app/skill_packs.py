"""
Markdown skill pack loader, CLI listing helper, and surface matcher for WebRipper Recon.

A skill pack is a Markdown file (`.md`) with YAML frontmatter describing:
  - name (required)
  - version, description
  - triggers (paths, content_types, tech, extensions, keywords, scanners, has_forms, has_graphql)
  - enable_scanners (optional scanners to suggest/enable when matched)

Followed by Markdown sections:
  - `## Checks` — checklist items with optional ID, severity, and scanner hint
  - `## Proof Requirements` — evidence standards required to substantiate findings
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse

from .models import RipReport, RipperSettings, ScanResult
from .templates.yaml_loader import YamlParseError, load_yaml

_FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)
_HEADING_RE = re.compile(r"^#{1,3}\s+(.+?)\s*$", re.MULTILINE)
_CHECK_META_RE = re.compile(
    r"^\s*[-*]\s+\*\*(?:ID:\s*)?([^*|]+?)\*\*\s*(?:\|\s*(.+))?$"
)
_LIST_ITEM_RE = re.compile(r"^\s*[-*]\s+(.+)$")


class SkillPackError(ValueError):
    """Raised when a Markdown skill pack is malformed or missing required fields."""


@dataclass
class SkillCheck:
    id: str
    title: str
    description: str = ""
    severity: str = "medium"
    scanner: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "scanner": self.scanner,
        }


@dataclass
class SkillPackTriggers:
    paths: List[str] = field(default_factory=list)
    content_types: List[str] = field(default_factory=list)
    tech: List[str] = field(default_factory=list)
    extensions: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)
    scanners: List[str] = field(default_factory=list)
    has_forms: bool = False
    has_graphql: bool = False

    def is_empty(self) -> bool:
        return not (
            self.paths
            or self.content_types
            or self.tech
            or self.extensions
            or self.keywords
            or self.scanners
            or self.has_forms
            or self.has_graphql
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "paths": list(self.paths),
            "content_types": list(self.content_types),
            "tech": list(self.tech),
            "extensions": list(self.extensions),
            "keywords": list(self.keywords),
            "scanners": list(self.scanners),
            "has_forms": self.has_forms,
            "has_graphql": self.has_graphql,
        }


@dataclass
class SkillPack:
    name: str
    description: str = ""
    version: str = "1.0.0"
    triggers: SkillPackTriggers = field(default_factory=SkillPackTriggers)
    checks: List[SkillCheck] = field(default_factory=list)
    proof_requirements: List[str] = field(default_factory=list)
    enable_scanners: List[str] = field(default_factory=list)
    source_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "triggers": self.triggers.to_dict(),
            "checks": [c.to_dict() for c in self.checks],
            "proof_requirements": list(self.proof_requirements),
            "enable_scanners": list(self.enable_scanners),
            "source_path": self.source_path,
        }


@dataclass
class SkillPackMatch:
    pack: SkillPack
    score: int
    reasons: List[str] = field(default_factory=list)
    suggested_scanners: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.pack.name,
            "version": self.pack.version,
            "score": self.score,
            "reasons": list(self.reasons),
            "suggested_scanners": list(self.suggested_scanners),
            "check_count": len(self.pack.checks),
            "checks": [c.to_dict() for c in self.pack.checks],
            "proof_requirements": list(self.pack.proof_requirements),
        }


def get_default_skill_packs_dir() -> str:
    """Return the built-in example skill packs directory."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "skill_packs")


def _to_str_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [s.strip() for s in value.split(",") if s.strip()]
    if isinstance(value, list):
        return [str(x).strip() for x in value if str(x).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _split_sections(body: str) -> Dict[str, str]:
    sections: Dict[str, str] = {}
    matches = list(_HEADING_RE.finditer(body))
    for i, m in enumerate(matches):
        heading = m.group(1).strip().lower()
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
        sections[heading] = body[start:end].strip()
    return sections


def _parse_checks_section(text: str) -> List[SkillCheck]:
    checks: List[SkillCheck] = []
    if not text:
        return checks

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _CHECK_META_RE.match(line)
        if m:
            check_id = m.group(1).strip()
            meta_str = m.group(2) or ""
            severity = "medium"
            scanner = ""
            title = check_id
            for part in meta_str.split("|"):
                p = part.strip()
                if ":" in p:
                    k, v = p.split(":", 1)
                    kl = k.strip().lower()
                    vl = v.strip()
                    if kl == "severity" and vl:
                        severity = vl.lower()
                    elif kl == "scanner" and vl:
                        scanner = vl.lower()
                    elif kl == "title" and vl:
                        title = vl
            desc_lines: List[str] = []
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                if _CHECK_META_RE.match(nxt) or _LIST_ITEM_RE.match(nxt) and not nxt.startswith("  "):
                    break
                if nxt.strip():
                    desc_lines.append(nxt.strip())
                j += 1
            desc = " ".join(desc_lines).strip()
            if title == check_id and desc:
                title = desc[:80]
            checks.append(SkillCheck(
                id=check_id,
                title=title,
                description=desc,
                severity=severity,
                scanner=scanner,
            ))
            i = j
            continue

        lm = _LIST_ITEM_RE.match(line)
        if lm:
            raw_item = lm.group(1).strip()
            slug = re.sub(r"[^a-z0-9]+", "-", raw_item.lower()).strip("-")[:40] or f"check-{len(checks) + 1}"
            checks.append(SkillCheck(id=slug, title=raw_item[:80], description=raw_item))
        i += 1
    return checks


def _parse_proof_section(text: str) -> List[str]:
    reqs: List[str] = []
    for line in (text or "").splitlines():
        lm = _LIST_ITEM_RE.match(line)
        if lm:
            reqs.append(lm.group(1).strip())
    return reqs


def parse_skill_pack(text: str, *, source_path: str = "") -> SkillPack:
    """Parse and validate a Markdown skill pack string."""
    if not isinstance(text, str) or not text.strip():
        raise SkillPackError(f"Skill pack is empty ({source_path or '<string>'})")

    fm_match = _FRONTMATTER_RE.match(text)
    if not fm_match:
        raise SkillPackError(
            f"Skill pack '{source_path or '<string>'}' must start with YAML frontmatter ('--- ... ---')"
        )

    try:
        meta = load_yaml(fm_match.group(1))
    except YamlParseError as exc:
        raise SkillPackError(f"Invalid frontmatter in '{source_path}': {exc}") from exc

    if not isinstance(meta, dict):
        raise SkillPackError(f"Frontmatter in '{source_path}' must be a YAML mapping")

    name = str(meta.get("name") or "").strip()
    if not name:
        raise SkillPackError(f"Skill pack '{source_path}' is missing required 'name' field")

    version = str(meta.get("version") or "1.0.0").strip()
    description = str(meta.get("description") or "").strip()

    raw_trig = meta.get("triggers") or {}
    if not isinstance(raw_trig, dict):
        raise SkillPackError(f"Skill pack '{name}': 'triggers' must be a mapping")

    triggers = SkillPackTriggers(
        paths=[p.lower() for p in _to_str_list(raw_trig.get("paths"))],
        content_types=[c.lower() for c in _to_str_list(raw_trig.get("content_types"))],
        tech=[t.lower() for t in _to_str_list(raw_trig.get("tech"))],
        extensions=[
            (e.lower() if e.startswith(".") else f".{e.lower()}")
            for e in _to_str_list(raw_trig.get("extensions"))
        ],
        keywords=[k.lower() for k in _to_str_list(raw_trig.get("keywords"))],
        scanners=[s.lower() for s in _to_str_list(raw_trig.get("scanners"))],
        has_forms=bool(raw_trig.get("has_forms", False)),
        has_graphql=bool(raw_trig.get("has_graphql", False)),
    )

    body = text[fm_match.end():]
    sections = _split_sections(body)

    checks_text = ""
    proof_text = ""
    for heading, content in sections.items():
        if "check" in heading and not checks_text:
            checks_text = content
        elif "proof" in heading and not proof_text:
            proof_text = content

    checks = _parse_checks_section(checks_text)
    if not checks and isinstance(meta.get("checks"), list):
        for idx, c in enumerate(meta["checks"], 1):
            if isinstance(c, dict):
                checks.append(SkillCheck(
                    id=str(c.get("id") or f"check-{idx}"),
                    title=str(c.get("title") or c.get("id") or f"Check {idx}"),
                    description=str(c.get("description") or ""),
                    severity=str(c.get("severity") or "medium").lower(),
                    scanner=str(c.get("scanner") or "").lower(),
                ))
            elif isinstance(c, str) and c.strip():
                checks.append(SkillCheck(id=f"check-{idx}", title=c.strip(), description=c.strip()))

    proof_reqs = _parse_proof_section(proof_text)
    if not proof_reqs and isinstance(meta.get("proof_requirements"), list):
        proof_reqs = [str(p).strip() for p in meta["proof_requirements"] if str(p).strip()]

    if not checks:
        raise SkillPackError(f"Skill pack '{name}' ({source_path}) must define at least one check")
    if not proof_reqs:
        raise SkillPackError(f"Skill pack '{name}' ({source_path}) must define at least one proof requirement")

    enable_scanners = list(dict.fromkeys(
        [s.lower() for s in _to_str_list(meta.get("enable_scanners"))]
        + [c.scanner for c in checks if c.scanner]
    ))

    return SkillPack(
        name=name,
        description=description,
        version=version,
        triggers=triggers,
        checks=checks,
        proof_requirements=proof_reqs,
        enable_scanners=enable_scanners,
        source_path=source_path,
    )


def load_skill_packs(directory: str) -> List[SkillPack]:
    """Load all valid `.md` skill packs from a directory, sorted by name."""
    if not directory or not os.path.isdir(directory):
        raise FileNotFoundError(f"Skill packs directory not found: {directory}")

    packs: List[SkillPack] = []
    for fname in sorted(os.listdir(directory)):
        if not fname.lower().endswith(".md"):
            continue
        if fname.lower() == "readme.md":
            continue
        fpath = os.path.join(directory, fname)
        if not os.path.isfile(fpath):
            continue
        with open(fpath, "r", encoding="utf-8") as fh:
            content = fh.read()
        packs.append(parse_skill_pack(content, source_path=os.path.abspath(fpath)))

    packs.sort(key=lambda p: p.name.lower())
    return packs


def _extract_surface_signals(
    rip_report: Optional[RipReport],
    scan_results: Optional[Iterable[ScanResult]] = None,
    enabled_scanners: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    paths: Set[str] = set()
    content_types: Set[str] = set()
    extensions: Set[str] = set()
    tech_tokens: Set[str] = set()
    body_text_parts: List[str] = []
    has_forms = False
    has_graphql = False

    if rip_report:
        for p in (rip_report.pages or []):
            parsed = urlparse(p)
            paths.add((parsed.path or "/").lower())
            if "graphql" in p.lower():
                has_graphql = True

        for req in (rip_report.captured_requests or []):
            if isinstance(req, dict):
                u = str(req.get("url") or "")
                if u:
                    paths.add((urlparse(u).path or "/").lower())
                    if "graphql" in u.lower():
                        has_graphql = True
                rh = req.get("response_headers") or {}
                if isinstance(rh, dict):
                    for k, v in rh.items():
                        if k.lower() == "content-type" and v:
                            content_types.add(str(v).lower())

        for f in (rip_report.files or []):
            if getattr(f, "error", ""):
                continue
            u = getattr(f, "url", "") or ""
            parsed = urlparse(u)
            p_low = (parsed.path or "/").lower()
            paths.add(p_low)
            if "graphql" in p_low:
                has_graphql = True
            _, ext = os.path.splitext(p_low)
            if ext:
                extensions.add(ext)
            ct = (getattr(f, "content_type", "") or "").lower()
            if ct:
                content_types.add(ct)
            hdrs = getattr(f, "response_headers", None) or {}
            for k, v in hdrs.items():
                kl = k.lower()
                if kl in ("server", "x-powered-by", "x-generator") and v:
                    tech_tokens.add(str(v).lower())
                if kl == "content-type" and v:
                    content_types.add(str(v).lower())
                if kl in ("strict-transport-security", "content-security-policy", "set-cookie"):
                    body_text_parts.append(f"{kl}: {v}".lower())
            lp = getattr(f, "local_path", "") or ""
            if lp and os.path.isfile(lp):
                try:
                    with open(lp, "r", encoding="utf-8", errors="ignore") as fh:
                        snippet = fh.read(100_000).lower()
                    body_text_parts.append(snippet)
                    if "<form" in snippet:
                        has_forms = True
                    if "graphql" in snippet or "__schema" in snippet:
                        has_graphql = True
                except OSError:
                    pass

    if scan_results:
        for sr in scan_results:
            if (getattr(sr, "scanner_name", "") or "").lower() == "tech":
                for f in (sr.findings or []):
                    if f.title:
                        tech_tokens.add(f.title.lower())
                    if f.description:
                        tech_tokens.add(f.description.lower())

    scanners_set = {s.strip().lower() for s in (enabled_scanners or []) if s and s.strip()}
    return {
        "paths": paths,
        "content_types": content_types,
        "extensions": extensions,
        "tech": tech_tokens,
        "text": "\n".join(body_text_parts),
        "has_forms": has_forms,
        "has_graphql": has_graphql,
        "scanners": scanners_set,
    }


def match_skill_packs(
    packs: Iterable[SkillPack],
    rip_report: Optional[RipReport],
    *,
    scan_results: Optional[Iterable[ScanResult]] = None,
    enabled_scanners: Optional[Iterable[str]] = None,
) -> List[SkillPackMatch]:
    """Match loaded skill packs against discovered crawl surface."""
    signals = _extract_surface_signals(rip_report, scan_results, enabled_scanners)
    matches: List[SkillPackMatch] = []

    for pack in packs:
        trig = pack.triggers
        score = 0
        reasons: List[str] = []

        for tp in trig.paths:
            if any(tp in p for p in signals["paths"]):
                score += 3
                reasons.append(f"path:{tp}")

        for ct in trig.content_types:
            if any(ct in sct for sct in signals["content_types"]):
                score += 2
                reasons.append(f"content_type:{ct}")

        for ext in trig.extensions:
            if ext in signals["extensions"]:
                score += 2
                reasons.append(f"extension:{ext}")

        for tech in trig.tech:
            if any(tech in st for st in signals["tech"]):
                score += 3
                reasons.append(f"tech:{tech}")

        for kw in trig.keywords:
            if kw in signals["text"] or any(kw in p for p in signals["paths"]):
                score += 1
                reasons.append(f"keyword:{kw}")

        for sc in trig.scanners:
            if sc in signals["scanners"]:
                score += 1
                reasons.append(f"scanner:{sc}")

        if trig.has_forms and signals["has_forms"]:
            score += 3
            reasons.append("forms_detected")

        if trig.has_graphql and signals["has_graphql"]:
            score += 3
            reasons.append("graphql_detected")

        if score > 0:
            matches.append(SkillPackMatch(
                pack=pack,
                score=score,
                reasons=list(dict.fromkeys(reasons)),
                suggested_scanners=list(pack.enable_scanners),
            ))

    matches.sort(key=lambda m: (-m.score, m.pack.name.lower()))
    return matches


def apply_matched_skill_packs(
    matches: Iterable[SkillPackMatch],
    settings: RipperSettings,
) -> List[str]:
    """Enable scanners suggested by matched skill packs on RipperSettings."""
    enabled: List[str] = []
    toggle_map = {
        "secrets": "scan_secrets",
        "headers": "scan_headers",
        "tech": "scan_tech",
        "endpoints": "scan_endpoints",
        "paths": "scan_paths",
        "cors": "scan_cors",
        "javascript": "scan_javascript",
        "forms": "scan_forms",
        "tls": "scan_tls",
        "cookies": "scan_cookies",
        "subdomains": "scan_subdomains",
        "portscan": "scan_ports",
        "waf": "scan_waf",
        "dns": "scan_dns",
        "emails": "scan_emails",
        "screenshots": "scan_screenshots",
        "github_dork": "scan_github_dork",
        "vulns": "scan_vulns",
        "cves": "scan_cves",
        "scenarios": "scan_scenarios",
        "bola": "scan_bola",
        "llmapp": "scan_llmapp",
        "mcptarget": "scan_mcptarget",
        "graphql": "scan_graphql",
    }

    existing_active = [s.strip().lower() for s in (settings.active_scanners or []) if s.strip()]
    for m in matches:
        for sc in m.suggested_scanners:
            sc_low = sc.strip().lower()
            attr = toggle_map.get(sc_low)
            if attr and hasattr(settings, attr):
                setattr(settings, attr, True)
            if existing_active and sc_low not in existing_active:
                existing_active.append(sc_low)
            if sc_low not in enabled:
                enabled.append(sc_low)

    if settings.active_scanners:
        settings.active_scanners = existing_active
    return enabled
