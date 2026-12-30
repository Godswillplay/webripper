"""Ollama-backed hypothesis proposer (propose-only, never judges).

Wires the previously-unwired ``enable_llm_hypothesis_proposer`` flag
to a real local model.  The proposer receives a redacted surface
summary (endpoint paths, families, technologies -- no credentials,
no bodies) and returns raw proposal dicts.  Everything it returns
passes through ``hypothesis._sanitise_proposals``: outcomes and
evidence are discarded, priority is capped below strong heuristics,
off-scope endpoints are dropped, and truth is decided only by
deterministic scanners and the proof gate.

Failure is silent-by-design: an unreachable or malformed model
endpoint yields zero proposals and the deterministic planner runs
exactly as before.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from .client import OllamaClient

_SYSTEM = (
    "You propose security test hypotheses for an authorized scan. "
    "Reply with ONLY a JSON array. Each item: "
    '{"check_family": one of [idor, ssrf, header-trust, '
    "business-logic, sqli, xss, open-redirect, path-traversal, cors, "
    "auth-forms, stored-xss, graphql, known-cve, exposed-path, "
    "secrets, command-injection, deserialization, credential-reuse, "
    'authenticated-authz], "endpoint": path or same-origin URL, '
    '"method": "GET", "param": optional parameter name}. '
    "Propose at most 20. Do not include evidence, severity, or "
    "conclusions; deterministic checks decide truth."
)


class OllamaHypothesisProposer:
    """Proposer interface: propose(surface_summary) -> raw dicts."""

    def __init__(self, endpoint: str = "http://127.0.0.1:11434",
                 model: str = "dolphin3-cyber:8b",
                 timeout: float = 30.0, client: Any = None) -> None:
        self.client = client or OllamaClient(
            base_url=endpoint, model=model, timeout=int(timeout))

    def propose(self, surface_summary: Dict[str, Any]) -> List[Dict[str, Any]]:
        summary = surface_summary if isinstance(surface_summary, dict) \
            else {}
        # Redacted, bounded prompt material: paths/families/tech only.
        hyps = []
        for hyp in (summary.get("hypotheses") or [])[:50]:
            if isinstance(hyp, dict):
                hyps.append({
                    "endpoint": str(hyp.get("endpoint", ""))[:200],
                    "check_family": str(hyp.get("check_family", "")),
                    "state": str(hyp.get("state", "")),
                })
        prompt = json.dumps({
            "target": str(summary.get("target", ""))[:200],
            "technologies": [str(t)[:60] for t in
                             (summary.get("technologies") or [])[:20]],
            "existing_hypotheses": hyps,
        })
        try:
            raw = self.client.chat(
                [{"role": "user", "content":
                  "Propose additional test hypotheses for this surface:\n"
                  + prompt}],
                system_prompt=_SYSTEM, temperature=0.2)
        except Exception:
            return []
        return _parse_proposals(raw)


def _parse_proposals(raw: Any) -> List[Dict[str, Any]]:
    text = str(raw or "").strip()
    if not text:
        return []
    # Strip think blocks / code fences models like to add.
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    text = re.sub(r"```(?:json)?", "", text)
    start, end = text.find("["), text.rfind("]")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(text[start:end + 1])
    except (ValueError, TypeError):
        return []
    if isinstance(data, dict):
        data = data.get("proposals") or data.get("hypotheses") or []
    if not isinstance(data, list):
        return []
    return [item for item in data[:50] if isinstance(item, dict)]
