"""
YAML/JSON automation plan loader, validator, and runner helper for WebRipper Recon.

Describes:
  - target / targets
  - profile (quick | standard | aggressive)
  - scanners (list of scanner names)
  - budgets (max_depth, max_files, max_pages_per_pattern, suppress_duplicates,
             template_budget, workers, delay, timeout)
  - auth_context / auth_contexts / auth_contexts_file
  - output formats & paths (formats: [html, json, sarif], out_dir, html, json, sarif, sarif_all)
  - session persistence (session_db, session_id, resume)
  - skill packs (skill_packs_dir, skill_packs, auto_skills)
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .auth_context import AuthContext, AuthContextManager, load_auth_contexts_file
from .models import RipperSettings
from .scan_plan import SCANNER_FAMILIES
from .templates.yaml_loader import YamlParseError, load_yaml

VALID_PROFILES = frozenset({"quick", "standard", "aggressive"})
VALID_OUTPUT_FORMATS = frozenset({"html", "json", "sarif"})
SCANNER_ALIASES = {
    "llm": "llmapp",
    "mcp": "mcptarget",
    "mcp-target": "mcptarget",
    "ports": "portscan",
    "auth-session": "auth_session",
}
VALID_SCANNERS = frozenset(SCANNER_FAMILIES.keys()) | frozenset(SCANNER_ALIASES.keys())
KNOWN_TOP_KEYS = frozenset({
    "name",
    "description",
    "target",
    "targets",
    "profile",
    "scanners",
    "budgets",
    "auth_context",
    "auth_contexts",
    "auth_contexts_file",
    "output",
    "outputs",
    "session_db",
    "session_id",
    "resume",
    "skill_packs_dir",
    "skill_packs",
    "auto_skills",
    "template_dir",
    "template_tags",
    "template_severity",
    "template_kev_only",
    "no_tools",
    "no_zap",
    "no_dynamic",
    "respect_robots",
    "authorized",
    "proxy",
    "user_agent",
    "noise_profile",
    "ua_rotation",
    "approval_policy",
    "approval_decider",
    "import_files",
})
KNOWN_BUDGET_KEYS = frozenset({
    "max_depth",
    "depth",
    "max_files",
    "max_pages_per_pattern",
    "suppress_duplicates",
    "template_budget",
    "workers",
    "delay",
    "timeout",
    "tool_timeout",
})


class PlanValidationError(ValueError):
    """Raised when an automation plan fails validation."""

    def __init__(self, errors: List[str], message: str = "") -> None:
        self.errors = list(errors)
        if not message:
            bullet_list = "\n".join(f"  - {err}" for err in self.errors)
            message = f"Invalid automation plan ({len(self.errors)} error(s)):\n{bullet_list}"
        super().__init__(message)


@dataclass
class PlanBudgets:
    max_depth: Optional[int] = None
    max_files: Optional[int] = None
    max_pages_per_pattern: Optional[int] = None
    suppress_duplicates: Optional[bool] = None
    template_budget: Optional[int] = None
    workers: Optional[int] = None
    delay: Optional[float] = None
    timeout: Optional[int] = None
    tool_timeout: Optional[int] = None


@dataclass
class PlanOutputs:
    formats: List[str] = field(default_factory=list)
    out_dir: str = ""
    html: str = ""
    json: str = ""
    sarif: str = ""
    sarif_all: bool = False


@dataclass
class AutomationPlan:
    name: str = ""
    description: str = ""
    target: str = ""
    targets: List[str] = field(default_factory=list)
    profile: str = "standard"
    scanners: List[str] = field(default_factory=list)
    budgets: PlanBudgets = field(default_factory=PlanBudgets)
    auth_context: str = ""
    auth_contexts: Dict[str, AuthContext] = field(default_factory=dict)
    auth_contexts_file: str = ""
    outputs: PlanOutputs = field(default_factory=PlanOutputs)
    session_db: str = ""
    session_id: str = ""
    resume: bool = False
    skill_packs_dir: str = ""
    skill_packs: List[str] = field(default_factory=list)
    auto_skills: bool = False
    template_dir: str = ""
    template_tags: str = ""
    template_severity: str = ""
    template_kev_only: bool = False
    no_tools: bool = False
    no_zap: bool = False
    no_dynamic: bool = False
    respect_robots: bool = False
    authorized: bool = False
    proxy: str = ""
    user_agent: str = ""
    noise_profile: str = "normal"
    ua_rotation: bool = False
    approval_policy: str = ""
    approval_decider: str = "operator"
    import_files: List[str] = field(default_factory=list)
    source_path: str = ""


def _is_valid_http_url(url: str) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    parsed = urlparse(url.strip())
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _resolve_relative(path_val: str, base_dir: str) -> str:
    if not path_val:
        return ""
    if os.path.isabs(path_val) or not base_dir:
        return path_val
    return os.path.normpath(os.path.join(base_dir, path_val))


def parse_plan(data: Any, *, source_path: str = "", base_dir: str = "") -> AutomationPlan:
    """Parse and strictly validate a raw dict into an AutomationPlan."""
    errors: List[str] = []

    if not isinstance(data, dict):
        raise PlanValidationError(["plan root: must be a YAML/JSON mapping (object)"])

    unknown_top = sorted(k for k in data.keys() if k not in KNOWN_TOP_KEYS)
    if unknown_top:
        errors.append(f"unknown top-level field(s): {', '.join(unknown_top)}")

    name = str(data.get("name") or "").strip()
    description = str(data.get("description") or "").strip()

    # Target(s)
    target = str(data.get("target") or "").strip()
    raw_targets = data.get("targets")
    targets: List[str] = []
    if raw_targets is not None:
        if not isinstance(raw_targets, list):
            errors.append("targets: must be a list of URLs")
        else:
            for idx, item in enumerate(raw_targets):
                s = str(item or "").strip()
                if not _is_valid_http_url(s):
                    errors.append(f"targets[{idx}]: must be a valid http:// or https:// URL (got {item!r})")
                else:
                    targets.append(s)

    if target and not _is_valid_http_url(target):
        errors.append(f"target: must be a valid http:// or https:// URL (got {target!r})")
    if not target and not targets:
        errors.append("target: required (provide 'target' URL or non-empty 'targets' list)")
    if not target and targets:
        target = targets[0]
        targets = targets[1:]

    # Profile
    profile_raw = data.get("profile", "standard")
    if not isinstance(profile_raw, str):
        errors.append(f"profile: must be a string (got {type(profile_raw).__name__})")
        profile = "standard"
    else:
        profile = profile_raw.strip().lower()
        if profile not in VALID_PROFILES:
            errors.append(
                f"profile: invalid value '{profile_raw}' (expected one of: {', '.join(sorted(VALID_PROFILES))})"
            )

    # Scanners
    scanners: List[str] = []
    raw_scanners = data.get("scanners")
    if raw_scanners is not None:
        if isinstance(raw_scanners, str):
            raw_list = [s.strip() for s in raw_scanners.split(",") if s.strip()]
        elif isinstance(raw_scanners, list):
            raw_list = raw_scanners
        else:
            errors.append("scanners: must be a list of scanner names or comma-separated string")
            raw_list = []
        for idx, item in enumerate(raw_list):
            if not isinstance(item, str) or not item.strip():
                errors.append(f"scanners[{idx}]: must be a non-empty string")
                continue
            sc = item.strip().lower()
            if sc not in VALID_SCANNERS:
                errors.append(
                    f"scanners[{idx}]: unknown scanner '{item}' (valid examples: secrets, headers, paths, vulns, bola, templates)"
                )
            else:
                scanners.append(sc)

    # Budgets
    budgets = PlanBudgets()
    raw_budgets = data.get("budgets")
    if raw_budgets is not None:
        if not isinstance(raw_budgets, dict):
            errors.append("budgets: must be a mapping/object")
        else:
            unknown_b = sorted(k for k in raw_budgets.keys() if k not in KNOWN_BUDGET_KEYS)
            if unknown_b:
                errors.append(f"budgets: unknown field(s): {', '.join(unknown_b)}")

            def _check_pos_int(key: str, *, min_val: int = 1) -> Optional[int]:
                if key not in raw_budgets or raw_budgets[key] is None:
                    return None
                val = raw_budgets[key]
                if not _is_strict_int(val) or val < min_val:
                    errors.append(f"budgets.{key}: must be an integer >= {min_val} (got {val!r})")
                    return None
                return int(val)

            if "max_depth" in raw_budgets and "depth" in raw_budgets:
                errors.append("budgets: specify either 'max_depth' or 'depth', not both")
            depth_key = "max_depth" if "max_depth" in raw_budgets else "depth"
            budgets.max_depth = _check_pos_int(depth_key, min_val=1)
            budgets.max_files = _check_pos_int("max_files", min_val=1)
            budgets.max_pages_per_pattern = _check_pos_int("max_pages_per_pattern", min_val=0)
            budgets.template_budget = _check_pos_int("template_budget", min_val=0)
            budgets.workers = _check_pos_int("workers", min_val=1)
            budgets.timeout = _check_pos_int("timeout", min_val=1)
            budgets.tool_timeout = _check_pos_int("tool_timeout", min_val=1)

            if "suppress_duplicates" in raw_budgets and raw_budgets["suppress_duplicates"] is not None:
                val = raw_budgets["suppress_duplicates"]
                if not isinstance(val, bool):
                    errors.append(f"budgets.suppress_duplicates: must be a boolean (got {val!r})")
                else:
                    budgets.suppress_duplicates = val

            if "delay" in raw_budgets and raw_budgets["delay"] is not None:
                val = raw_budgets["delay"]
                if not _is_strict_number(val) or float(val) < 0.0:
                    errors.append(f"budgets.delay: must be a number >= 0 (got {val!r})")
                else:
                    budgets.delay = float(val)

    # Auth contexts
    auth_contexts: Dict[str, AuthContext] = {}
    auth_contexts_file = ""
    raw_auth_file = data.get("auth_contexts_file")
    if raw_auth_file is not None:
        if not isinstance(raw_auth_file, str):
            errors.append("auth_contexts_file: must be a string path")
        elif raw_auth_file.strip():
            auth_contexts_file = _resolve_relative(raw_auth_file.strip(), base_dir)
            if not os.path.isfile(auth_contexts_file):
                errors.append(f"auth_contexts_file: file not found: {auth_contexts_file}")
            else:
                try:
                    auth_contexts.update(load_auth_contexts_file(auth_contexts_file))
                except Exception as exc:
                    errors.append(f"auth_contexts_file: {exc}")

    raw_auth_ctxs = data.get("auth_contexts")
    if raw_auth_ctxs is not None:
        if not isinstance(raw_auth_ctxs, dict):
            errors.append("auth_contexts: must be a mapping of context name to config")
        else:
            for ctx_name, ctx_data in raw_auth_ctxs.items():
                try:
                    auth_contexts[str(ctx_name)] = AuthContext.from_dict(str(ctx_name), ctx_data)
                except Exception as exc:
                    errors.append(f"auth_contexts.{ctx_name}: {exc}")

    auth_context = ""
    raw_active_auth = data.get("auth_context")
    if raw_active_auth is not None:
        if not isinstance(raw_active_auth, str):
            errors.append("auth_context: must be a string context name")
        else:
            auth_context = raw_active_auth.strip()
            if auth_context and auth_context not in auth_contexts:
                available = ", ".join(sorted(auth_contexts.keys())) or "(none defined)"
                errors.append(
                    f"auth_context: '{auth_context}' is not defined in auth_contexts or auth_contexts_file "
                    f"(available: {available})"
                )

    # Outputs
    outputs = PlanOutputs()
    if "output" in data and "outputs" in data:
        errors.append("specify either 'output' or 'outputs', not both")
    raw_out = data.get("outputs") if "outputs" in data else data.get("output")
    if raw_out is not None:
        if isinstance(raw_out, list):
            raw_out = {"formats": raw_out}
        if not isinstance(raw_out, dict):
            errors.append("outputs: must be a mapping/object or list of format names")
        else:
            allowed_out_keys = {"formats", "out_dir", "html", "json", "sarif", "sarif_all"}
            unknown_out = sorted(k for k in raw_out.keys() if k not in allowed_out_keys)
            if unknown_out:
                errors.append(f"outputs: unknown field(s): {', '.join(unknown_out)}")

            raw_fmts = raw_out.get("formats")
            if raw_fmts is not None:
                if not isinstance(raw_fmts, list):
                    errors.append("outputs.formats: must be a list (e.g. [html, json, sarif])")
                else:
                    for idx, fmt in enumerate(raw_fmts):
                        f_str = str(fmt or "").strip().lower()
                        if f_str not in VALID_OUTPUT_FORMATS:
                            errors.append(
                                f"outputs.formats[{idx}]: unsupported format '{fmt}' "
                                f"(expected one of: {', '.join(sorted(VALID_OUTPUT_FORMATS))})"
                            )
                        elif f_str not in outputs.formats:
                            outputs.formats.append(f_str)

            outputs.out_dir = _resolve_relative(str(raw_out.get("out_dir") or "").strip(), base_dir)
            outputs.html = _resolve_relative(str(raw_out.get("html") or "").strip(), base_dir)
            outputs.json = _resolve_relative(str(raw_out.get("json") or "").strip(), base_dir)
            outputs.sarif = _resolve_relative(str(raw_out.get("sarif") or "").strip(), base_dir)
            if "sarif_all" in raw_out:
                if not isinstance(raw_out["sarif_all"], bool):
                    errors.append(f"outputs.sarif_all: must be a boolean (got {raw_out['sarif_all']!r})")
                else:
                    outputs.sarif_all = raw_out["sarif_all"]

    # Boolean flags
    def _opt_bool(key: str) -> bool:
        if key not in data or data[key] is None:
            return False
        val = data[key]
        if not isinstance(val, bool):
            errors.append(f"{key}: must be a boolean (got {val!r})")
            return False
        return val

    session_db = _resolve_relative(str(data.get("session_db") or "").strip(), base_dir)
    session_id = str(data.get("session_id") or "").strip()
    resume = _opt_bool("resume")

    skill_packs_dir = _resolve_relative(str(data.get("skill_packs_dir") or "").strip(), base_dir)
    raw_sp = data.get("skill_packs")
    skill_packs: List[str] = []
    if raw_sp is not None:
        if not isinstance(raw_sp, list) or not all(isinstance(x, str) and x.strip() for x in raw_sp):
            errors.append("skill_packs: must be a list of non-empty pack names")
        else:
            skill_packs = [x.strip() for x in raw_sp]
    auto_skills = _opt_bool("auto_skills")

    template_dir = _resolve_relative(str(data.get("template_dir") or "").strip(), base_dir)
    template_tags = str(data.get("template_tags") or "").strip()
    template_severity = str(data.get("template_severity") or "").strip()
    template_kev_only = _opt_bool("template_kev_only")

    proxy = str(data.get("proxy") or "").strip()
    if proxy and not _is_valid_http_url(proxy):
        errors.append(f"proxy: must be a valid http:// or https:// URL (got {proxy!r})")

    noise_profile = str(data.get("noise_profile") or "normal").strip().lower()
    if noise_profile not in ("quiet", "normal", "loud"):
        errors.append(
            f"noise_profile: must be quiet, normal or loud (got {noise_profile!r})")
    approval_policy = str(data.get("approval_policy") or "").strip()
    if approval_policy:
        from .approvals import parse_approval_policy
        try:
            parse_approval_policy(approval_policy)
        except ValueError as exc:
            errors.append(f"approval_policy: {exc}")
    raw_imports = data.get("import_files")
    import_files: List[str] = []
    if raw_imports is not None:
        if isinstance(raw_imports, str):
            raw_imports = [raw_imports]
        if not isinstance(raw_imports, list) or not all(
                isinstance(x, str) and x.strip() for x in raw_imports):
            errors.append("import_files: must be a list of non-empty file paths")
        else:
            import_files = [_resolve_relative(x.strip(), base_dir)
                            for x in raw_imports]

    plan = AutomationPlan(
        name=name,
        description=description,
        target=target,
        targets=targets,
        profile=profile,
        scanners=scanners,
        budgets=budgets,
        auth_context=auth_context,
        auth_contexts=auth_contexts,
        auth_contexts_file=auth_contexts_file,
        outputs=outputs,
        session_db=session_db,
        session_id=session_id,
        resume=resume,
        skill_packs_dir=skill_packs_dir,
        skill_packs=skill_packs,
        auto_skills=auto_skills,
        template_dir=template_dir,
        template_tags=template_tags,
        template_severity=template_severity,
        template_kev_only=template_kev_only,
        no_tools=_opt_bool("no_tools"),
        no_zap=_opt_bool("no_zap"),
        no_dynamic=_opt_bool("no_dynamic"),
        respect_robots=_opt_bool("respect_robots"),
        authorized=_opt_bool("authorized"),
        proxy=proxy,
        user_agent=str(data.get("user_agent") or "").strip(),
        noise_profile=noise_profile,
        ua_rotation=_opt_bool("ua_rotation"),
        approval_policy=approval_policy,
        approval_decider=str(data.get("approval_decider") or "operator").strip(),
        import_files=import_files,
        source_path=source_path,
    )

    if errors:
        raise PlanValidationError(errors)
    return plan


def load_plan(path: str) -> AutomationPlan:
    """Load, parse, and validate a YAML or JSON automation plan file."""
    if not path or not os.path.isfile(path):
        raise FileNotFoundError(f"Automation plan file not found: {path}")

    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()

    lower = path.lower()
    try:
        if lower.endswith(".json"):
            data = json.loads(raw)
        elif lower.endswith((".yaml", ".yml")):
            data = load_yaml(raw)
        else:
            stripped = raw.lstrip()
            if stripped.startswith("{"):
                data = json.loads(raw)
            else:
                data = load_yaml(raw)
    except (json.JSONDecodeError, YamlParseError) as exc:
        raise PlanValidationError([f"parse error in {path}: {exc}"]) from exc

    base_dir = os.path.dirname(os.path.abspath(path))
    return parse_plan(data, source_path=os.path.abspath(path), base_dir=base_dir)


def validate_plan(plan_or_path: Any) -> List[str]:
    """Return a list of validation error strings (empty list = valid)."""
    try:
        if isinstance(plan_or_path, str):
            load_plan(plan_or_path)
            return []
        if isinstance(plan_or_path, dict):
            parse_plan(plan_or_path)
            return []
        if isinstance(plan_or_path, AutomationPlan):
            if not _is_valid_http_url(plan_or_path.target):
                return [f"target: must be a valid http:// or https:// URL (got {plan_or_path.target!r})"]
            if plan_or_path.profile not in VALID_PROFILES:
                return [f"profile: invalid value '{plan_or_path.profile}'"]
            return []
        return [f"unsupported plan input type: {type(plan_or_path).__name__}"]
    except (PlanValidationError, FileNotFoundError) as exc:
        if isinstance(exc, PlanValidationError):
            return exc.errors
        return [str(exc)]


def plan_to_cli_args(plan: AutomationPlan) -> List[str]:
    """Translate a validated AutomationPlan into CLI flags for execution."""
    args: List[str] = [plan.target, "--profile", plan.profile]
    if plan.scanners:
        args.extend(["--scanners", ",".join(plan.scanners)])
    b = plan.budgets
    if b.max_depth is not None:
        args.extend(["--depth", str(b.max_depth)])
    if b.max_files is not None:
        args.extend(["--max-files", str(b.max_files)])
    if b.max_pages_per_pattern is not None:
        args.extend(["--max-pages-per-pattern", str(b.max_pages_per_pattern)])
    if b.suppress_duplicates:
        args.append("--suppress-duplicates")
    if b.template_budget is not None:
        args.extend(["--template-budget", str(b.template_budget)])
    if b.workers is not None:
        args.extend(["--workers", str(b.workers)])
    if b.delay is not None:
        args.extend(["--delay", str(b.delay)])
    if b.timeout is not None:
        args.extend(["--timeout", str(b.timeout)])
    if b.tool_timeout is not None:
        args.extend(["--tool-timeout", str(b.tool_timeout)])

    out = plan.outputs
    out_dir = out.out_dir or os.path.join(os.getcwd(), "webripper_output")
    if out.out_dir:
        args.extend(["--out-dir", out.out_dir])
    if out.html:
        args.extend(["-o", out.html])
    elif "html" in out.formats:
        args.extend(["-o", os.path.join(out_dir, "recon_report.html")])
    if out.json:
        args.extend(["--json", out.json])
    elif "json" in out.formats:
        args.extend(["--json", os.path.join(out_dir, "recon_report.json")])
    if out.sarif:
        args.extend(["--sarif", out.sarif])
    elif "sarif" in out.formats:
        args.extend(["--sarif", os.path.join(out_dir, "recon_report.sarif")])
    if out.sarif_all:
        args.append("--sarif-all")

    if plan.auth_context:
        args.extend(["--auth-context", plan.auth_context])
    if plan.auth_contexts_file:
        args.extend(["--auth-contexts-file", plan.auth_contexts_file])
    if plan.session_db:
        args.extend(["--session-db", plan.session_db])
    if plan.session_id:
        args.extend(["--session-id", plan.session_id])
    if plan.resume:
        args.append("--resume")
    if plan.skill_packs_dir:
        args.extend(["--skills-dir", plan.skill_packs_dir])
    if plan.auto_skills:
        args.append("--auto-skills")
    if plan.template_dir:
        args.extend(["--template-dir", plan.template_dir])
    if plan.template_tags:
        args.extend(["--template-tags", plan.template_tags])
    if plan.template_severity:
        args.extend(["--template-severity", plan.template_severity])
    if plan.template_kev_only:
        args.append("--template-kev-only")
    if plan.no_tools:
        args.append("--no-tools")
    if plan.no_zap:
        args.append("--no-zap")
    if plan.no_dynamic:
        args.append("--no-dynamic")
    if plan.respect_robots:
        args.append("--robots")
    if plan.authorized:
        args.append("--authorized")
    if plan.proxy:
        args.extend(["--proxy", plan.proxy])
    if plan.user_agent:
        args.extend(["--user-agent", plan.user_agent])
    if plan.noise_profile and plan.noise_profile != "normal":
        args.extend(["--noise", plan.noise_profile])
    if plan.ua_rotation:
        args.append("--ua-rotation")
    if plan.approval_policy:
        args.extend(["--approval-policy", plan.approval_policy])
    if plan.approval_decider and plan.approval_decider != "operator":
        args.extend(["--approval-decider", plan.approval_decider])
    for import_file in plan.import_files:
        args.extend(["--import", import_file])
    return args


def build_auth_manager(plan: AutomationPlan) -> Optional[AuthContextManager]:
    """Build an AuthContextManager from a plan's inline/file auth contexts."""
    if not plan.auth_contexts:
        return None
    active = plan.auth_context or next(iter(plan.auth_contexts.keys()))
    return AuthContextManager(plan.auth_contexts, active_name=active)


def plan_to_settings(
    plan: AutomationPlan,
) -> Tuple[RipperSettings, Optional[AuthContextManager]]:
    """Build RipperSettings and optional AuthContextManager directly from a plan."""
    auth_mgr = build_auth_manager(plan)
    out_dir = plan.outputs.out_dir or os.path.join(os.getcwd(), "webripper_output")
    b = plan.budgets
    active_scanners = list(plan.scanners)

    settings = RipperSettings(
        url=plan.target,
        multi_targets=list(plan.targets),
        output_dir=out_dir,
        profile=plan.profile,
        active_scanners=active_scanners,
        depth=b.max_depth if b.max_depth is not None else 2,
        max_files=b.max_files if b.max_files is not None else 1000,
        max_pages_per_pattern=b.max_pages_per_pattern if b.max_pages_per_pattern is not None else 0,
        suppress_duplicate_content=bool(b.suppress_duplicates) if b.suppress_duplicates is not None else False,
        template_budget=b.template_budget if b.template_budget is not None else 100,
        workers=b.workers if b.workers is not None else 3,
        delay=b.delay if b.delay is not None else 0.0,
        timeout=b.timeout if b.timeout is not None else 30,
        tool_timeout=b.tool_timeout if b.tool_timeout is not None else 120,
        use_external_tools=not plan.no_tools,
        enable_zap=not plan.no_zap,
        dynamic_capture=not plan.no_dynamic,
        respect_robots=plan.respect_robots,
        authorized=plan.authorized,
        proxy=plan.proxy,
        template_dir=plan.template_dir,
        template_tags=plan.template_tags,
        template_severity=plan.template_severity,
        template_kev_only=plan.template_kev_only,
        session_db=plan.session_db,
        session_id=plan.session_id,
        resume_session=plan.resume,
        skill_packs_dir=plan.skill_packs_dir,
        auto_skills=plan.auto_skills,
        auth_context_name=plan.auth_context,
        auth_contexts_file=plan.auth_contexts_file,
        noise_profile=plan.noise_profile,
        ua_rotation=plan.ua_rotation,
        approval_policy=plan.approval_policy,
        approval_decider=plan.approval_decider,
        import_files=list(plan.import_files),
    )
    if plan.user_agent:
        settings.user_agent = plan.user_agent
    if auth_mgr and auth_mgr.active:
        auth_mgr.active.apply_to_settings(settings)
    return settings, auth_mgr
