"""Repeat-run variance guard for live benchmark reports.

Single live runs hide nondeterminism: a finding count that moves by a
few between identical fresh-DB reruns is noise, but a VERIFIED finding
that appears in one run and not the next is a flaky proof. This tool
compares two or more WebRipper JSON reports from repeat runs of the
same target/mode and reports, per run and across runs:

  - finding count, VERIFIED count, wall time (range / mean / stdev)
  - the normalized finding-identity sets that differ between runs
  - the VERIFIED-identity sets that differ (the hard failure)

Finding identity is normalized so run-to-run cosmetics do not read as
variance: host/port are dropped (ports change between harness runs),
and digit runs / long hex tokens in titles and URL paths (manufactured
usernames, object ids, canary values) are collapsed. Category, title
shape, URL path shape and confidence still distinguish findings.

CLI:
  python -m benchmarks.variance run1.json run2.json [run3.json ...]
      [--max-findings-range N] [--max-wall-ratio R | --ignore-wall] [--json]

Exit code is 1 when the guard trips: any VERIFIED identity present in
some but not all runs, a findings range above --max-findings-range
(default: max(2, 1% of mean findings)), or a wall-time max/min ratio
above --max-wall-ratio (default 1.5; wall is reported, and only trips
the guard when the ratio is extreme, since host load is not scanner
nondeterminism). Exit 0 means stable within those bounds.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Sequence, Set, Tuple
from urllib.parse import urlsplit

_DIGITS = re.compile(r"\d+")
_HEX = re.compile(r"\b[0-9a-fA-F]{8,}\b")
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)


def _normalize_text(text: str) -> str:
    text = _UUID.sub("<uuid>", text or "")
    text = _HEX.sub("<hex>", text)
    text = _DIGITS.sub("#", text)
    return " ".join(text.split()).strip().lower()


def _normalize_url(url: str) -> str:
    if not url:
        return ""
    parts = urlsplit(url)
    path = parts.path or url
    return _normalize_text(path)


def finding_identity(finding: Dict[str, Any]) -> Tuple[str, str, str]:
    """Stable identity for one finding across repeat runs."""
    return (
        str(finding.get("category") or ""),
        _normalize_text(str(finding.get("title") or "")),
        _normalize_url(str(finding.get("url") or "")),
    )


class RunSummary:
    def __init__(self, label: str, report: Dict[str, Any]) -> None:
        self.label = label
        findings = report.get("findings") or []
        self.findings = int(report.get("finding_count") or len(findings))
        self.verified = int(
            report.get("verified_count")
            or sum(1 for f in findings if f.get("confidence") == "VERIFIED")
        )
        self.wall = float(report.get("elapsed_seconds") or 0.0)
        self.identities: Counter = Counter(
            finding_identity(f) for f in findings
        )
        self.verified_identities: Set[Tuple[str, str, str]] = {
            finding_identity(f)
            for f in findings
            if f.get("confidence") == "VERIFIED"
        }
        self.confidences: Counter = Counter(
            str(f.get("confidence") or "") for f in findings
        )


def _spread(values: Sequence[float]) -> Dict[str, float]:
    return {
        "min": min(values),
        "max": max(values),
        "range": max(values) - min(values),
        "mean": statistics.fmean(values),
        "stdev": statistics.pstdev(values) if len(values) > 1 else 0.0,
    }


def compare_runs(
    runs: Sequence[RunSummary],
    max_findings_range: float | None = None,
    max_wall_ratio: float | None = 1.5,
) -> Dict[str, Any]:
    if len(runs) < 2:
        raise ValueError("variance comparison needs at least two runs")
    findings_spread = _spread([float(r.findings) for r in runs])
    verified_spread = _spread([float(r.verified) for r in runs])
    wall_spread = _spread([r.wall for r in runs])
    if max_findings_range is None:
        max_findings_range = max(2.0, 0.01 * findings_spread["mean"])

    all_ids: Set[Tuple[str, str, str]] = set()
    for r in runs:
        all_ids |= set(r.identities)
    unstable = sorted(
        ident
        for ident in all_ids
        if len({r.identities.get(ident, 0) for r in runs}) > 1
    )
    all_verified: Set[Tuple[str, str, str]] = set()
    for r in runs:
        all_verified |= r.verified_identities
    unstable_verified = sorted(
        ident
        for ident in all_verified
        if not all(ident in r.verified_identities for r in runs)
    )
    wall_ratio = (
        wall_spread["max"] / wall_spread["min"]
        if wall_spread["min"] > 0
        else float("inf")
    )

    failures: List[str] = []
    if unstable_verified:
        failures.append(
            f"{len(unstable_verified)} VERIFIED identit"
            f"{'y' if len(unstable_verified) == 1 else 'ies'} "
            "present in some but not all runs (flaky proof)"
        )
    if findings_spread["range"] > max_findings_range:
        failures.append(
            f"findings range {findings_spread['range']:.0f} exceeds "
            f"allowed {max_findings_range:.1f}"
        )
    if max_wall_ratio is not None and wall_ratio > max_wall_ratio:
        failures.append(
            f"wall-time ratio {wall_ratio:.2f} exceeds {max_wall_ratio:.2f}"
        )

    return {
        "runs": [
            {
                "label": r.label,
                "findings": r.findings,
                "verified": r.verified,
                "wall_seconds": r.wall,
                "confidences": dict(sorted(r.confidences.items())),
            }
            for r in runs
        ],
        "findings_spread": findings_spread,
        "verified_spread": verified_spread,
        "wall_spread": wall_spread,
        "wall_ratio": wall_ratio,
        "max_findings_range": max_findings_range,
        "unstable_identities": [list(i) for i in unstable],
        "unstable_verified_identities": [list(i) for i in unstable_verified],
        "stable": not failures,
        "failures": failures,
    }


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        "| Run | Findings | VERIFIED | Wall (s) |",
        "|---|---:|---:|---:|",
    ]
    for r in result["runs"]:
        lines.append(
            f"| {r['label']} | {r['findings']} | {r['verified']} "
            f"| {r['wall_seconds']:.1f} |"
        )
    f, v, w = (
        result["findings_spread"],
        result["verified_spread"],
        result["wall_spread"],
    )
    lines += [
        "",
        f"- Findings: range {f['range']:.0f} "
        f"(mean {f['mean']:.1f}, stdev {f['stdev']:.2f}, "
        f"allowed {result['max_findings_range']:.1f})",
        f"- VERIFIED: range {v['range']:.0f} "
        f"(mean {v['mean']:.1f}, stdev {v['stdev']:.2f})",
        f"- Wall: range {w['range']:.1f}s "
        f"(mean {w['mean']:.1f}s, stdev {w['stdev']:.2f}s, "
        f"max/min {result['wall_ratio']:.2f})",
        f"- Unstable finding identities: "
        f"{len(result['unstable_identities'])}",
        f"- Unstable VERIFIED identities: "
        f"{len(result['unstable_verified_identities'])}",
    ]
    for ident in result["unstable_verified_identities"]:
        lines.append(f"  - VERIFIED unstable: {' | '.join(ident)}")
    for ident in result["unstable_identities"]:
        if ident not in result["unstable_verified_identities"]:
            lines.append(f"  - unstable: {' | '.join(ident)}")
    lines.append(
        "- Verdict: **STABLE**"
        if result["stable"]
        else "- Verdict: **UNSTABLE** — " + "; ".join(result["failures"])
    )
    return "\n".join(lines)


def load_run(path: str) -> RunSummary:
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    return RunSummary(Path(path).name, report)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare repeat-run WebRipper JSON reports for variance."
    )
    parser.add_argument("reports", nargs="+", help="report JSON files (>=2)")
    parser.add_argument("--max-findings-range", type=float, default=None)
    parser.add_argument("--max-wall-ratio", type=float, default=1.5)
    parser.add_argument("--ignore-wall", action="store_true",
                        help="report wall spread but do not trip on it "
                             "(shared/contended host)")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)
    if len(args.reports) < 2:
        parser.error("need at least two report files")
    result = compare_runs(
        [load_run(p) for p in args.reports],
        max_findings_range=args.max_findings_range,
        max_wall_ratio=None if args.ignore_wall else args.max_wall_ratio,
    )
    print(
        json.dumps(result, indent=2)
        if args.json
        else render_markdown(result)
    )
    return 0 if result["stable"] else 1


if __name__ == "__main__":
    sys.exit(main())
