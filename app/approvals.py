"""Approval gates for action classes.

Every unit of work the pipeline runs belongs to one action class:

* ``passive``         -- offline analysis of already-collected material
* ``active-probe``    -- sends requests to the target, no intended mutation
* ``state-changing``  -- may mutate target state (cart, profile, stored data)

Each class has a policy: ``auto`` (run), ``ask`` (prompt the operator once
per class, cache the answer), or ``deny`` (never run).  ``ask`` fails
closed: with no interactive prompt available the action is denied and the
record says why.  Every decision -- including auto and deny -- is recorded
with decider and timestamp so a report can show who allowed what.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

ACTION_CLASSES = ("passive", "active-probe", "state-changing")
POLICIES = ("auto", "ask", "deny")

# Scanner / phase name -> action class.  Unknown names default to
# active-probe: assuming a new module touches the network is the safe side.
_SCANNER_CLASSES: Dict[str, str] = {
    # Offline analysis of crawled/imported material.
    "secrets": "passive", "headers": "passive", "tech": "passive",
    "javascript": "passive", "client_discovery": "passive",
    "spa_catalog": "active-probe",
    "forms": "passive", "cookies": "passive", "emails": "passive",
    "cves": "passive", "whitebox": "passive", "mobile": "passive", "zap": "passive",
    "cloud": "passive", "container_k8s": "passive", "crypto_tls": "passive",
    "identity_sso": "passive",
    # Network requests without intended mutation.
    "crawler": "active-probe", "endpoints": "active-probe",
    "paths": "active-probe", "cors": "active-probe",
    "access": "active-probe", "tls": "active-probe",
    "subdomains": "active-probe", "portscan": "active-probe",
    "waf": "active-probe", "dns": "active-probe",
    "screenshots": "active-probe", "github_dork": "active-probe",
    "vulns": "active-probe", "scenarios": "active-probe",
    "bola": "active-probe", "graphql": "active-probe",
    "jwt": "active-probe", "oauth": "active-probe",
    "llmapp": "active-probe", "mcptarget": "active-probe",
    "templates": "active-probe", "validator": "active-probe",
    "chains": "active-probe", "external_tools": "active-probe",
    "retest": "active-probe",
    # Authorized live specialist checks: read-only GETs, no mutation.
    "live_cloud": "active-probe",
    "live_mobile": "active-probe",
    "live_container_k8s": "active-probe",
    "live_email_security": "active-probe",
    "live_osint_defense": "active-probe",
    "live_crypto_tls": "active-probe",
    "live_identity_sso": "active-probe",
    "live_api_security": "active-probe",
    # Intended or likely mutation of target state.
    "business_logic": "state-changing",
    "auth_flow": "state-changing",
    "stored_xss": "state-changing",
    "redteam": "state-changing",
    "redteam_post_exploitation": "state-changing",
    "post_exploitation_simulation": "state-changing",
    "c2_simulation": "state-changing",
    "c2_beacon_simulation": "state-changing",
    "evasion_testing": "state-changing",
    "network_posture": "passive",
    "cloud_posture": "passive",
    "network_probe": "active-probe",
    "live_redteam": "state-changing",
    "live_session_local": "state-changing",
    "live_session_ssh": "state-changing",
    "live_session_winrm": "state-changing",
    "live_privesc": "state-changing",
    "live_credential_audit": "state-changing",
    "live_persistence": "state-changing",
    "live_lateral_ssh": "state-changing",
    "live_c2": "state-changing",
    "live_c2_listener": "state-changing",
    "live_c2_agent": "state-changing",
    "live_c2_queue_task": "state-changing",
    "live_evasion": "state-changing",
    "live_cleanup": "state-changing",
    "chain_executor": "state-changing",
    "counterfactual": "active-probe",
    "counterfactual_auto": "state-changing",
}

_ALIASES = {"business": "business_logic", "logic": "business_logic",
            "client": "client_discovery", "oidc": "oauth",
            "ports": "portscan", "llm": "llmapp", "mcp": "mcptarget"}


def classify_action(name: str) -> str:
    key = str(name or "").strip().lower().replace("-", "_")
    key = _ALIASES.get(key, key)
    return _SCANNER_CLASSES.get(key, "active-probe")


def parse_approval_policy(spec: Any) -> Dict[str, str]:
    """Parse ``passive=auto,active-probe=ask,state-changing=deny``.

    Accepts a dict, a comma string, or a list of ``class=policy`` strings.
    Missing classes default to ``auto`` (today's behaviour); unknown class
    or policy names are a hard error so a typo cannot silently widen access.
    """
    policy = {cls: "auto" for cls in ACTION_CLASSES}
    if spec is None or spec == "":
        return policy
    items: List[Any]
    if isinstance(spec, dict):
        items = [f"{k}={v}" for k, v in spec.items()]
    elif isinstance(spec, (list, tuple)):
        items = list(spec)
    else:
        items = str(spec).split(",")
    for item in items:
        text = str(item or "").strip()
        if not text:
            continue
        if "=" not in text:
            raise ValueError(
                f"Invalid approval policy entry {text!r}; "
                "expected class=policy, e.g. state-changing=ask")
        cls, _, pol = text.partition("=")
        cls = cls.strip().lower().replace("_", "-")
        pol = pol.strip().lower()
        if cls not in ACTION_CLASSES:
            raise ValueError(
                f"Unknown action class {cls!r}; expected one of "
                f"{', '.join(ACTION_CLASSES)}")
        if pol not in POLICIES:
            raise ValueError(
                f"Unknown approval policy {pol!r}; expected one of "
                f"{', '.join(POLICIES)}")
        policy[cls] = pol
    return policy


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ApprovalGate:
    """Decides and records whether an action may run.

    ``prompt_fn(action_class, action_name) -> bool`` is called at most once
    per class under ``ask``; the answer is cached for the run.  Without a
    prompt function, ``ask`` denies (fail closed) -- a headless run must
    never silently approve itself.
    """

    def __init__(
        self,
        policy: Any = None,
        *,
        prompt_fn: Optional[Callable[[str, str], bool]] = None,
        decider: str = "operator",
    ) -> None:
        self.policy = parse_approval_policy(policy)
        self._prompt_fn = prompt_fn
        self.decider = str(decider or "operator")
        self.decisions: List[Dict[str, Any]] = []
        self._ask_cache: Dict[str, bool] = {}
        self._lock = threading.Lock()

    # A gate is shared state (one decision log per run); copying settings
    # that carry a gate must keep the same gate, not clone its lock.
    def __copy__(self) -> "ApprovalGate":
        return self

    def __deepcopy__(self, memo: Any) -> "ApprovalGate":
        return self

    def check(self, action_name: str,
              action_class: Optional[str] = None) -> bool:
        cls = (action_class or classify_action(action_name)).strip().lower()
        if cls not in ACTION_CLASSES:
            raise ValueError(f"Unknown action class {cls!r}")
        pol = self.policy[cls]
        with self._lock:
            if pol == "auto":
                allowed, decider, reason = True, "policy:auto", "policy is auto"
            elif pol == "deny":
                allowed, decider, reason = False, "policy:deny", "policy is deny"
            else:  # ask
                if cls in self._ask_cache:
                    allowed = self._ask_cache[cls]
                    decider = self.decider
                    reason = "operator answer cached for this class"
                elif self._prompt_fn is None:
                    allowed = False
                    decider = "non-interactive"
                    reason = "policy is ask but no interactive prompt available"
                    self._ask_cache[cls] = False
                else:
                    try:
                        allowed = bool(self._prompt_fn(cls, str(action_name)))
                    except Exception as exc:  # prompt failure must not approve
                        allowed = False
                        reason = f"approval prompt failed: {exc}"
                    else:
                        reason = "operator answered approval prompt"
                    decider = self.decider
                    self._ask_cache[cls] = allowed
            self.decisions.append({
                "action": str(action_name),
                "action_class": cls,
                "policy": pol,
                "decision": "approved" if allowed else "denied",
                "decider": decider,
                "reason": reason,
                "at": _now_iso(),
            })
            return allowed

    def to_dict(self) -> Dict[str, Any]:
        denied = [d for d in self.decisions if d["decision"] == "denied"]
        return {
            "policy": dict(self.policy),
            "decisions": list(self.decisions),
            "summary": {
                "total": len(self.decisions),
                "approved": len(self.decisions) - len(denied),
                "denied": len(denied),
                "denied_actions": sorted({d["action"] for d in denied}),
            },
        }
