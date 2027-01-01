"""Supply-chain security scanner for WebRipper Recon.

Inspects mirrored dependency manifests, lockfiles, and package manager configs
(plus an optional local ``supply_chain_dir``) offline for:
- Dependency confusion indicators
- Lockfile integrity weaknesses and manifest/lockfile drift
- Vulnerable dependencies matched against offline intelligence
- CycloneDX 1.5 and SPDX 2.3 SBOM generation
- Wave 30 corpus discovery over package snapshots + activity
  aggregates and snapshot differential (app.supply_diff,
  corpus-seeded offline, aggregates never VERIFIED)

All findings carry ``tier="observed"`` and never claim ``VERIFIED`` without
dynamic proof. Secrets/tokens in configs and lockfile URLs are redacted.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..models import Finding, ScanResult
from ..supply_chain import (
    _canonical_filename,
    _KNOWN_FILES,
    analyse_supply_chain,
    analyse_supply_chain_files,
    load_advisory_feed,
    load_registry_catalog,
)
from .base import BaseScanner

_MAX_FILE_BYTES = 16 * 1024 * 1024


_SOURCE_EXTS = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
                ".go", ".java", ".rb", ".php", ".rs")
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
              "dist", "build", "target", ".tox"}


def _collect_source_files(root: str, limit: int = 2000) -> Dict[str, str]:
    """Bounded source-tree read for reachability triage (offline)."""
    out: Dict[str, str] = {}
    base = Path(root)
    if base.is_file():
        candidates = [base]
        base = base.parent
    elif base.is_dir():
        candidates = []
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fn in sorted(filenames):
                if fn.lower().endswith(_SOURCE_EXTS):
                    candidates.append(Path(dirpath) / fn)
                    if len(candidates) >= limit:
                        break
            if len(candidates) >= limit:
                break
    else:
        return out
    for path in candidates[:limit]:
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            rel = str(path.relative_to(base)).replace("\\", "/")
            out[rel] = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, ValueError):
            continue
    return out


class SupplyChainScanner(BaseScanner):
    """Offline supply-chain analyzer wrapped as a BaseScanner."""

    @property
    def name(self) -> str:
        return "supply_chain"

    @property
    def description(self) -> str:
        return (
            "Audits manifests/lockfiles for dependency confusion, integrity "
            "issues, offline CVEs/KEV, and generates CycloneDX/SPDX SBOMs"
        )

    def scan(self) -> ScanResult:
        start = time.time()

        catalog_path = (getattr(self._settings, "supply_chain_registry_catalog", "") or "").strip()
        feed_path = (getattr(self._settings, "supply_chain_advisory_feed", "") or "").strip()
        local_dir = (getattr(self._settings, "supply_chain_dir", "") or "").strip()

        registry_catalog: Optional[Dict[str, Any]] = None
        advisory_feed: Optional[List[Dict[str, Any]]] = None
        errors: List[str] = []

        source_dir = (getattr(
            self._settings, "supply_chain_source_dir", "") or "").strip()
        metadata_path = (getattr(
            self._settings, "supply_chain_metadata", "") or "").strip()
        source_files = (_collect_source_files(source_dir)
                        if source_dir else None)
        package_metadata = None
        if metadata_path:
            try:
                package_metadata = json.loads(
                    Path(metadata_path).read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"package_metadata: {exc}")

        if catalog_path:
            try:
                registry_catalog = load_registry_catalog(catalog_path)
            except Exception as exc:
                errors.append(f"registry_catalog: {exc}")
        if feed_path:
            try:
                advisory_feed = load_advisory_feed(feed_path)
            except Exception as exc:
                errors.append(f"advisory_feed: {exc}")

        if local_dir:
            analysis = analyse_supply_chain(
                local_dir,
                registry_catalog=registry_catalog,
                advisory_feed=advisory_feed,
                source_files=source_files,
                package_metadata=package_metadata,
                use_intel_db=True,
                include_test_fixtures=bool(getattr(
                    self._settings, "include_test_fixtures", False)),
            )
            source_url_base = ""
        else:
            file_map: Dict[str, str] = {}
            url_by_key: Dict[str, str] = {}
            for fr in getattr(self._report, "files", []) or []:
                if getattr(fr, "error", "") or not getattr(fr, "local_path", ""):
                    continue
                local_path = fr.local_path
                canon = _canonical_filename(local_path)
                if canon not in _KNOWN_FILES:
                    # Also inspect URL basename in case local file was renamed
                    canon = _canonical_filename(getattr(fr, "url", ""))
                if canon not in _KNOWN_FILES:
                    continue
                p = Path(local_path)
                try:
                    if not p.is_file() or p.stat().st_size > _MAX_FILE_BYTES:
                        continue
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                key = os.path.basename(local_path)
                if key in file_map:
                    key = f"{len(file_map)}_{key}"
                file_map[key] = text
                url_by_key[key] = getattr(fr, "url", "") or ""
            analysis = analyse_supply_chain_files(
                file_map,
                source_label=self._settings.url or "<mirrored-files>",
                registry_catalog=registry_catalog,
                advisory_feed=advisory_feed,
                source_files=source_files,
                package_metadata=package_metadata,
                use_intel_db=True,
                include_test_fixtures=bool(getattr(
                    self._settings, "include_test_fixtures", False)),
            )
            source_url_base = self._settings.url or ""
            self._url_by_key = url_by_key

        analysis.errors.extend(errors)

        for issue in analysis.issues:
            meta: Dict[str, Any] = {
                "supply_chain_kind": issue.kind,
                "package": issue.package,
                "version": issue.version,
                "ecosystem": issue.ecosystem,
                "cwe": issue.cwe,
                "owasp": issue.owasp,
                "source": issue.source,
                "tier": "observed",
            }
            if issue.vuln_id:
                meta["cve_id"] = issue.vuln_id
                meta["vuln_id"] = issue.vuln_id
            if issue.cvss:
                meta["cvss_score"] = issue.cvss
            if issue.fix_version:
                meta["fix_version"] = issue.fix_version
            if issue.aliases:
                meta["aliases"] = list(issue.aliases)
            meta.update(issue.metadata)

            finding_url = ""
            if not local_dir:
                finding_url = getattr(self, "_url_by_key", {}).get(issue.file_path, source_url_base)

            self._add_finding(Finding(
                severity=issue.severity,
                confidence=issue.confidence if issue.confidence != "VERIFIED" else "LIKELY",
                category="supply_chain",
                title=issue.title,
                description=issue.description,
                evidence=issue.evidence,
                url=finding_url,
                file_path=issue.file_path,
                line_number=issue.line_number,
                remediation=issue.remediation,
                metadata=meta,
                tier="observed",
            ))

        payload = analysis.to_dict()
        self._log(
            f"Supply-chain analysis complete: {payload['summary']['dependencies']} "
            f"dependencies, {payload['summary']['issues']} issues"
        )
        return self._build_result(
            start,
            source_dir=payload["source_dir"],
            files_scanned=payload["files_scanned"],
            files_matched=payload["files_matched"],
            dependencies=payload["dependencies"],
            registries=payload["registries"],
            sbom_cyclonedx=payload["sbom_cyclonedx"],
            sbom_spdx=payload["sbom_spdx"],
            errors=payload["errors"],
            summary=payload["summary"],
            reachability=payload.get("reachability", []),
            registry_live=payload.get("registry_live", {}),
            sbom_ingest=payload.get("sbom_ingest", {}),
            discovery=payload.get("discovery", {}),
            differential=payload.get("differential", {}),
            include_test_fixtures=payload.get(
                "include_test_fixtures", False),
            excluded_test_fixture_files=payload.get(
                "excluded_test_fixture_files", []),
        )
