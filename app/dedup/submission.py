"""
WebRipper Recon 6.0 — Submission-Quality Guard & Duplicate Risk Scorer.

Evaluates findings against HackerOne disclosed reports and scenarios in intel.db
to predict duplicate risk, and flags findings that lack non-destructive proof
or exhibit high duplicate likelihood.
"""

from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional


_FTS5_RESERVED = frozenset({"AND", "OR", "NOT", "NEAR"})


def _tokenize_tech_stack(tech_stack: Optional[List[str]]) -> set[str]:
    """Normalize technology names (e.g. 'Next.js 14.1.0' -> {'nextjs', 'next', 'js'})."""
    tokens: set[str] = set()
    if not tech_stack:
        return tokens
    for raw in tech_stack:
        if not raw:
            continue
        s = str(raw).lower().strip()
        # Strip trailing version suffix such as "14.1.0", "v2.4", "/1.2"
        base = re.sub(r"[\s/]+v?\d+(?:\.\d+)*.*$", "", s).strip() or s
        collapsed = re.sub(r"[.\-_\s]+", "", base)
        if len(collapsed) >= 2 and not collapsed.isdigit():
            tokens.add(collapsed)
        for part in re.findall(r"[a-z0-9]+", base):
            if len(part) >= 2 and not part.isdigit():
                tokens.add(part)
    return tokens


class DuplicateRiskScorer:
    """Evaluates the risk that a discovered finding is a known duplicate based on intel.db."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None or db_path == "":
            bundled_db = Path(__file__).resolve().parent.parent / "intelligence" / "intel.db"
            if bundled_db.is_file():
                self.db_path = str(bundled_db)
            else:
                base_dir = os.path.join(
                    os.environ.get("APPDATA", os.path.expanduser("~")),
                    "WebRipper",
                    "intelligence",
                )
                self.db_path = os.path.join(base_dir, "intel.db")
        else:
            self.db_path = db_path

    def calculate_risk(
        self,
        title: str,
        cwe: str = "",
        tech_stack: Optional[List[str]] = None,
        program: str = "",
    ) -> Dict[str, Any]:
        """
        Query intel.db and return duplicate risk telemetry.

        Formula:
          S_dup = 0.50 * S_title + 0.30 * S_cwe + 0.20 * S_tech
          (boosted by 0.25 if program matches)
        """
        if not self.db_path or not os.path.exists(self.db_path):
            return {
                "score": 0.0,
                "risk_level": "LOW",
                "similar_disclosures_count": 0,
                "top_disclosures": [],
                "rationale": "Database unavailable or not found",
            }

        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(self.db_path, timeout=5.0)
            cur = conn.cursor()

            # Clean tokens for FTS / query (escape FTS5 reserved operators & hyphens)
            clean_tokens = [w for w in re.findall(r"[A-Za-z0-9_]+", (title or "").lower()) if len(w) > 2]
            safe_tokens = [w for w in clean_tokens if w.upper() not in _FTS5_RESERVED]
            fts_query = " OR ".join(f'"{tok}"' for tok in safe_tokens[:8])

            similar_reports: List[Dict[str, Any]] = []
            max_score = 0.0

            if fts_query:
                rows_by_id: Dict[str, tuple] = {}
                prog_filter = (program or "").strip().lower()
                try:
                    # Query program-specific matches first so LIMIT does not clip them
                    if prog_filter:
                        cur.execute(
                            """
                            SELECT h.id, h.program, h.title, h.bounty, h.cwe, h.tech_stack, h.link
                            FROM h1_disclosures h
                            JOIN intel_fts f ON h.id = f.ref_id
                            WHERE f.source = 'hackerone'
                              AND intel_fts MATCH ?
                              AND lower(h.program) LIKE ?
                            ORDER BY rank
                            LIMIT 25
                            """,
                            (fts_query, f"%{prog_filter}%"),
                        )
                        for r in cur.fetchall():
                            rows_by_id[r[0]] = r

                    # Attempt SQLite FTS5 query with intel_fts scoped to hackerone source
                    cur.execute(
                        """
                        SELECT h.id, h.program, h.title, h.bounty, h.cwe, h.tech_stack, h.link
                        FROM h1_disclosures h
                        JOIN intel_fts f ON h.id = f.ref_id
                        WHERE f.source = 'hackerone'
                          AND intel_fts MATCH ?
                        ORDER BY rank
                        LIMIT 50
                        """,
                        (fts_query,),
                    )
                    for r in cur.fetchall():
                        rows_by_id.setdefault(r[0], r)
                except sqlite3.OperationalError:
                    # Fallback to direct LIKE queries on h1_disclosures
                    try:
                        like_tokens = safe_tokens[:4]
                        if prog_filter and like_tokens:
                            where_clause = " OR ".join(["h.title LIKE ?"] * len(like_tokens))
                            params = [f"%{prog_filter}%"] + [f"%{tok}%" for tok in like_tokens]
                            cur.execute(
                                f"""
                                SELECT h.id, h.program, h.title, h.bounty, h.cwe, h.tech_stack, h.link
                                FROM h1_disclosures h
                                WHERE lower(h.program) LIKE ? AND ({where_clause})
                                LIMIT 25
                                """,
                                params,
                            )
                            for r in cur.fetchall():
                                rows_by_id[r[0]] = r
                        if like_tokens:
                            where_clause = " OR ".join(["h.title LIKE ?"] * len(like_tokens))
                            params = [f"%{tok}%" for tok in like_tokens]
                            cur.execute(
                                f"""
                                SELECT h.id, h.program, h.title, h.bounty, h.cwe, h.tech_stack, h.link
                                FROM h1_disclosures h
                                WHERE {where_clause}
                                LIMIT 50
                                """,
                                params,
                            )
                            for r in cur.fetchall():
                                rows_by_id.setdefault(r[0], r)
                    except Exception:
                        rows_by_id.clear()

                rows = list(rows_by_id.values())
                finding_words = set(clean_tokens)
                curr_t_set = _tokenize_tech_stack(tech_stack)
                cwe_norm = (cwe or "").lower().strip()

                for row in rows:
                    ref_id, h1_prog, h1_title, bounty, h1_cwe, h1_tech, link = row
                    h1_words = {
                        w for w in re.findall(r"[A-Za-z0-9_]+", (h1_title or "").lower()) if len(w) > 2
                    }
                    jaccard = len(finding_words & h1_words) / max(1, len(finding_words | h1_words))

                    h1_cwe_norm = (h1_cwe or "").lower().strip()
                    cwe_score = 1.0 if (cwe_norm and h1_cwe_norm and cwe_norm == h1_cwe_norm) else 0.0
                    tech_overlap = 0.0
                    if curr_t_set and h1_tech:
                        h1_t_set = _tokenize_tech_stack([h1_tech])
                        if h1_t_set & curr_t_set:
                            tech_overlap = 1.0

                    score = (0.50 * jaccard) + (0.30 * cwe_score) + (0.20 * tech_overlap)
                    if prog_filter and h1_prog and prog_filter in h1_prog.lower():
                        score = min(1.0, score + 0.25)

                    if score > max_score:
                        max_score = score

                    if score >= 0.40:
                        link_str = link or ""
                        if link_str and not link_str.startswith("http"):
                            link_str = f"https://{link_str}"

                        similar_reports.append({
                            "id": ref_id,
                            "program": h1_prog or "",
                            "title": h1_title or "",
                            "bounty": float(bounty) if bounty is not None else 0.0,
                            "similarity": round(score, 2),
                            "link": link_str,
                        })

            similar_reports.sort(key=lambda x: x["similarity"], reverse=True)

            risk_level = "LOW"
            if max_score >= 0.70:
                risk_level = "HIGH"
            elif max_score >= 0.40:
                risk_level = "MEDIUM"

            return {
                "score": round(max_score, 2),
                "risk_level": risk_level,
                "similar_disclosures_count": len(similar_reports),
                "top_disclosures": similar_reports[:3],
                "rationale": (
                    f"Matched {len(similar_reports)} historical reports with peak similarity {round(max_score, 2)}"
                    if similar_reports
                    else "No significantly similar historical reports found"
                ),
            }
        except Exception:
            return {
                "score": 0.0,
                "risk_level": "LOW",
                "similar_disclosures_count": 0,
                "top_disclosures": [],
                "rationale": "Search bypassed",
            }
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def score_finding(
        self,
        finding: Any,
        program: str = "",
        tech_stack: Optional[List[str]] = None,
    ) -> Any:
        """
        Evaluate finding against intelligence DB, attach metadata['duplicate_risk'],
        and flag findings lacking proof or presenting high duplicate risk.
        """
        if not hasattr(finding, "metadata") or not isinstance(finding.metadata, dict):
            finding.metadata = {}

        title = getattr(finding, "title", "")
        cwe = getattr(finding, "cwe", "")
        if not cwe:
            cwe = finding.metadata.get("cwe", "")
        if tech_stack is None:
            tech_stack = finding.metadata.get("tech_stack", [])
        if isinstance(tech_stack, str):
            tech_stack = [tech_stack]

        risk = self.calculate_risk(title=title, cwe=cwe, tech_stack=tech_stack, program=program)
        finding.metadata["duplicate_risk"] = risk

        # Proof inspection: respect explicit proof_attached=False (e.g. BOLA_SUSPECTED),
        # and do not flag purely informational (INFO) findings as NO_PROOF_ATTACHED.
        sev = getattr(finding, "severity", None)
        sev_val = getattr(sev, "value", str(sev or "")).upper()
        conf_val = str(getattr(finding, "confidence", "") or "").upper()
        is_info = (sev_val == "INFO" or conf_val == "INFO")

        proof_attached_flag = finding.metadata.get("proof_attached")
        if proof_attached_flag is False:
            has_proof = (conf_val == "VERIFIED")
        else:
            has_proof = bool(
                proof_attached_flag is True
                or finding.metadata.get("proof")
                or conf_val == "VERIFIED"
            )
        is_high_duplicate_risk = (risk.get("risk_level") == "HIGH")

        flags: List[str] = []
        if not has_proof and not is_info:
            flags.append("NO_PROOF_ATTACHED")
        if is_high_duplicate_risk:
            flags.append("HIGH_DUPLICATE_RISK")

        finding.metadata["submission_flags"] = flags
        finding.metadata["flagged"] = len(flags) > 0
        finding.metadata["submission_ready"] = (len(flags) == 0)
        finding.metadata["is_duplicate_risk"] = is_high_duplicate_risk

        return finding

    def score_findings(
        self,
        findings: List[Any],
        program: str = "",
        tech_stack: Optional[List[str]] = None,
    ) -> List[Any]:
        """Score a collection of findings."""
        for f in findings:
            self.score_finding(f, program=program, tech_stack=tech_stack)
        return findings


def score_finding_submission_risk(
    finding: Any,
    db_path: Optional[str] = None,
    program: str = "",
    tech_stack: Optional[List[str]] = None,
) -> Any:
    """Helper function to score a finding using DuplicateRiskScorer."""
    scorer = DuplicateRiskScorer(db_path=db_path)
    return scorer.score_finding(finding, program=program, tech_stack=tech_stack)


def evaluate_submission_quality(
    finding: Any,
    db_path: Optional[str] = None,
    program: str = "",
    tech_stack: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Helper function to return submission quality evaluation dictionary."""
    scorer = DuplicateRiskScorer(db_path=db_path)
    scored = scorer.score_finding(finding, program=program, tech_stack=tech_stack)
    meta = scored.metadata
    return {
        "ready": meta.get("submission_ready", False),
        "flags": meta.get("submission_flags", []),
        "duplicate_risk": meta.get("duplicate_risk", {}),
    }
