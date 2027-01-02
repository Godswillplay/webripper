"""
CLI / Headless engine & Interactive Wizard for WebRipper Recon 6.5.

Provides dual-mode operational flexibility:
  1. Interactive Terminal Wizard for human operators (prompt-driven)
  2. Deterministic Headless Mode for AI agents (Claude Code, Antigravity, Cursor) & CI/CD
     with semantic exit codes (0=clean, 1=error, 2=critical/high, 3=target unreachable,
     4=rate limited, 5=WAF blocked, 6=candidate queue incomplete).
"""

from __future__ import annotations

import argparse
import difflib
import json
import math
import os
import re
import sys
import time
import webbrowser
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from . import __version__

from .models import RipperSettings, EventType, Finding


def _color(text: str, code: str) -> str:
    """Apply ANSI color code only when stdout is a TTY."""
    try:
        if sys.stdout and sys.stdout.isatty():
            return f"\033[{code}m{text}\033[0m"
    except Exception:
        pass
    return text


def _red(t: str) -> str: return _color(t, "91")
def _yellow(t: str) -> str: return _color(t, "93")
def _green(t: str) -> str: return _color(t, "92")
def _cyan(t: str) -> str: return _color(t, "96")
def _dim(t: str) -> str: return _color(t, "90")
def _bold(t: str) -> str: return _color(t, "1")


_BANNER = rf"""
 __        __   _    ____  _                       ____                      
 \ \      / /__| |__| __ )(_)_ __  _ __   ___ _ __|  _ \ ___  ___ ___  _ __  
  \ \ /\ / / _ \ '_ \  _ \| | '_ \| '_ \ / _ \ '__| |_) / _ \/ __/ _ \| '_ \ 
   \ V  V /  __/ |_) | |_) | | |_) | |_) |  __/ |  |  _ \  __/ (_| (_) | | | |
    \_/\_/ \___|_.__/|____/|_| .__/| .__/ \___|_|  |_| \_\___|\___\___/|_| |_|
                             |_|   |_|                          v{__version__} Engine  
"""


class ReconArgumentParser(argparse.ArgumentParser):
    """Custom ArgumentParser that exits with code 1 instead of 2 on syntax error."""
    def error(self, message: str):
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        sys.exit(1)



_ROOT_EPILOG = """\
subcommands (run '<subcommand> --help' for details):
  plan validate <file>   Validate a YAML/JSON automation plan
  plan run <file>        Run a YAML/JSON automation plan
  skills list            List markdown skill packs
  skills match           Match skill packs to a saved report
  history [target]       Show engagement-memory run history
  retest <report.json>   Retest VERIFIED/LIKELY findings from a report
  import <file...>       Import HAR/raw HTTP traffic as scan surface
  proxy                  Run the local recording proxy
  watch                  Continuous monitoring watch mode
  intel update           Fetch intel updates and update the local intel DB
  intel feedback-stats   Show false-positive feedback statistics
  intel dismiss <id>     Dismiss a finding pattern locally
  intel verify           Verify local intel DB integrity and freshness (offline)
  checks list [--lane X] List the check catalog (stable check IDs per lane)

Exit codes:
  0  clean (no CRITICAL/HIGH findings)
  1  error (invalid input, configuration, or operational failure)
  2  CRITICAL or HIGH findings discovered (retest: findings still present)
  3  target unreachable
  4  rate limited by target (HTTP 429)
  5  blocked by WAF / security gateway
  6  candidate reconciliation queue incomplete (result is not clean)
"""


def _int_range(lo: int, hi: int, flag: str) -> Callable[[str], int]:
    def _parse(raw: str) -> int:
        try:
            value = int(raw, 10)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError(
                f"{flag} must be an integer between {lo} and {hi} (got {raw!r})")
        if not lo <= value <= hi:
            raise argparse.ArgumentTypeError(
                f"{flag} must be between {lo} and {hi} (got {value})")
        return value
    return _parse


def _float_range(lo: float, hi: float, flag: str,
                 lo_exclusive: bool = False) -> Callable[[str], float]:
    def _parse(raw: str) -> float:
        try:
            value = float(raw)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError(
                f"{flag} must be a number between {lo} and {hi} (got {raw!r})")
        if not math.isfinite(value):
            raise argparse.ArgumentTypeError(
                f"{flag} must be a finite number (got {raw!r})")
        if value > hi or (value <= lo if lo_exclusive else value < lo):
            bound = f"greater than {lo}" if lo_exclusive else f"at least {lo}"
            raise argparse.ArgumentTypeError(
                f"{flag} must be {bound} and at most {hi} (got {value})")
        return value
    return _parse


def _redact_url_for_display(url: Any) -> str:
    """URL safe to echo: userinfo and credential query values stripped."""
    text = str(url or "")
    text = re.sub(r"(://)[^/@\s]*@", r"\1***@", text)
    text = re.sub(r"^[^/@\s:]+:[^/@\s]*@", "***@", text)
    try:
        from .ledger import redact_url
        return redact_url(text)
    except Exception:
        return text


def _redact_message(text: Any) -> str:
    """Strip embedded credentials from an error message before printing."""
    out = re.sub(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s'\"]*@", r"\1***@", str(text))
    return out


_SCHEME_LIKE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$", re.DOTALL)


def validate_target_url(raw: Any, *, label: str = "target") -> str:
    """Normalise a scan target or raise ValueError (credentials redacted).

    Bare hosts and protocol-relative URLs gain https://; anything that
    would otherwise be silently mangled (other schemes, missing host,
    bad port, embedded whitespace) is rejected.
    """
    text = str(raw or "").strip()
    shown = _redact_url_for_display(text) if text else "(empty)"
    if not text:
        raise ValueError(f"Invalid {label}: value is empty; expected a URL "
                         "such as https://example.com")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in text):
        raise ValueError(f"Invalid {label} {shown!r}: contains whitespace or "
                         "control characters")
    if "\\" in text:
        raise ValueError(f"Invalid {label} {shown!r}: backslashes are not "
                         "valid in a URL (use forward slashes)")
    if text.startswith("//"):
        text = "https:" + text
    elif "://" in text:
        scheme = text.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Invalid {label} {shown!r}: scheme {scheme!r} "
                             "is not supported; only http:// and https://")
    else:
        match = _SCHEME_LIKE_RE.match(text)
        if match and not match.group(2)[:1].isdigit():
            raise ValueError(
                f"Invalid {label} {shown!r}: expected an http:// or https:// "
                "URL (or a bare host such as example.com or example.com:8080)")
        text = "https://" + text
    try:
        parsed = urlparse(text)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid {label} {shown!r}: {exc}") from exc
    if not host:
        raise ValueError(f"Invalid {label} {shown!r}: missing host; expected "
                         "a URL such as https://example.com")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"Invalid {label} {shown!r}: port {port} is out of "
                         "range (1-65535)")
    if re.search(r"[^A-Za-z0-9._\-:]", host) or ".." in host \
            or host.startswith((".", "-")) or host.endswith("-"):
        raise ValueError(f"Invalid {label} {shown!r}: invalid host {host!r}")
    return text


def _validate_proxy_url(raw: Any) -> str:
    text = str(raw or "").strip()
    shown = _redact_url_for_display(text)
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in text) or "\\" in text:
        raise ValueError(f"Invalid --proxy {shown!r}: contains whitespace, "
                         "control characters, or backslashes")
    if "://" not in text:
        match = _SCHEME_LIKE_RE.match(text)
        if match and not match.group(2)[:1].isdigit():
            raise ValueError(f"Invalid --proxy {shown!r}: expected a proxy URL "
                             "such as http://127.0.0.1:8080")
        text = "http://" + text.lstrip("/")
    scheme = text.split("://", 1)[0].lower()
    if scheme not in ("http", "https", "socks5", "socks5h"):
        raise ValueError(f"Invalid --proxy {shown!r}: scheme {scheme!r} is not "
                         "supported (http, https, socks5, socks5h)")
    try:
        parsed = urlparse(text)
        host, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid --proxy {shown!r}: {exc}") from exc
    if not host:
        raise ValueError(f"Invalid --proxy {shown!r}: missing host")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"Invalid --proxy {shown!r}: port {port} is out of "
                         "range (1-65535)")
    return text


# Actual scanner names (app/scanners/*, templates, whitebox) plus the
# family names plan files may use and the aliases the worker resolves.
_VALID_SCANNERS = frozenset({
    "access", "api_security", "cold_proof", "auth_flow", "auth_session", "bola", "business_logic", "client_discovery", "cookies", "counterfactual",
    "cors", "cves", "dns", "emails", "endpoints", "forms", "github_dork",
    "graphql", "headers", "javascript", "jwt", "llmapp", "mcptarget",
    "oauth", "paths", "portscan", "scenarios", "screenshots", "secrets", "spa_catalog",
    "stored_xss", "subdomains", "supply_chain", "tech", "templates", "tls", "vulns", "waf",
    "whitebox", "mobile", "container_k8s", "forensics", "iot_ot", "wireless",
    "osint_defense",
    "physical", "privacy", "web3", "database", "email_security",
    # family-level names accepted in plan files
    "zap", "external_tools", "crawler", "validator", "chains",
    # aliases resolved by the worker
    "llm", "mcp", "mcp-target", "ports", "business", "oidc", "logic", "api",
    "white-box", "source", "client", "client-discovery", "auth-session", "spa-catalog", "catalog",
    "apk", "ipa",
    "supply-chain", "sbom", "deps",
    "container-k8s", "k8s", "kubernetes", "container",
    "iot", "ot", "embedded", "firmware",
    "ir", "dfir",
    "wifi", "wi-fi", "bluetooth", "ble", "rf",
    "osint-defense", "phishing-defense", "impersonation",
    "hardware", "badge", "access-control", "bios", "usb",
    "gdpr", "ccpa", "consent", "pii",
    "blockchain", "smart-contract", "smart_contract", "solidity",
    "db", "sql", "nosql",
    "email-security", "messaging-security", "messaging", "bec", "mail",
})
# Specialist lanes (cloud/network_ad/crypto_tls included) come from the
# unified registry so --scanners can never reject a real lane or alias.
from .specialist_registry import valid_specialist_scanner_names as _valid_specialists
_VALID_SCANNERS = _VALID_SCANNERS | _valid_specialists()
_VALID_RENDERER_FORMATS = ("hackerone", "csv", "github", "jira")
_VALID_TEMPLATE_SEVERITIES = ("critical", "high", "medium", "low", "info")
_VALID_LANES = ("auth", "api", "injection", "client", "business", "infra")
_VALID_LIVE_ACTIONS = ("session", "privesc", "credentials", "persistence",
                       "lateral", "c2", "evasion")
_VALID_LIVE_PERSISTENCE = ("cron", "systemd-user", "shell-rc",
                           "authorized-keys")


def _parse_csv_list(raw: Any, flag: str,
                    valid: Optional[Any] = None) -> List[str]:
    """Parse a comma list strictly: no empty or unknown entries."""
    text = str(raw or "")
    if not text.strip():
        raise ValueError(f"{flag} requires at least one value")
    values: List[str] = []
    for chunk in text.split(","):
        item = chunk.strip().lower()
        if not item:
            raise ValueError(f"{flag} {text!r} contains an empty entry")
        if valid is not None and item not in valid:
            hint = ""
            close = difflib.get_close_matches(item, sorted(valid), n=1)
            if close:
                hint = f" (did you mean {close[0]!r}?)"
            raise ValueError(
                f"Unknown {flag} value {item!r}{hint}; valid values: "
                f"{', '.join(sorted(valid))}")
        if item not in values:
            values.append(item)
    return values


def _validate_lane_budgets(raw: Any) -> None:
    text = str(raw or "")
    seen = set()
    for chunk in text.split(","):
        entry = chunk.strip()
        if not entry:
            raise ValueError(f"--lane-budgets {text!r} contains an empty entry")
        if "=" not in entry:
            raise ValueError(
                f"Invalid --lane-budgets entry {entry!r}; expected "
                "lane=budget, e.g. auth=100,api=50")
        lane, _, value = entry.partition("=")
        lane, value = lane.strip().lower(), value.strip()
        if lane not in _VALID_LANES:
            raise ValueError(
                f"Unknown --lane-budgets lane {lane!r}; valid lanes: "
                f"{', '.join(_VALID_LANES)}")
        if lane in seen:
            raise ValueError(f"--lane-budgets lists lane {lane!r} twice")
        seen.add(lane)
        try:
            budget = int(value, 10)
        except ValueError:
            raise ValueError(
                f"Invalid --lane-budgets budget for lane {lane!r}: "
                f"{value!r} is not an integer")
        if budget < 0:
            raise ValueError(
                f"Invalid --lane-budgets budget for lane {lane!r}: "
                f"{budget} is negative (0 = unlimited)")


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _parse_headers(headers: Optional[List[str]]) -> dict:
    """Parse 'Key: Value' headers; malformed entries are a hard error."""
    result = {}
    for header in headers or []:
        text = str(header)
        if ":" not in text:
            raise ValueError(
                f"Invalid --header {text!r}; expected 'Key: Value'")
        key, _, val = text.partition(":")
        key, val = key.strip(), val.strip()
        if not _HEADER_NAME_RE.match(key):
            raise ValueError(
                f"Invalid --header name {key!r}; expected a valid HTTP "
                "header name in 'Key: Value'")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in val):
            raise ValueError(
                f"Invalid --header {key!r}: value contains control "
                "characters")
        result[key] = val
    return result


def _check_input_file(errors: List[str], flag: str, path: Any) -> None:
    if path and not os.path.isfile(str(path)):
        kind = "is a directory, not a file" if os.path.isdir(str(path)) \
            else "does not exist"
        errors.append(f"{flag} file {path} {kind}")


def _check_input_dir(errors: List[str], flag: str, path: Any) -> None:
    if path and not os.path.isdir(str(path)):
        kind = "is a file, not a directory" if os.path.isfile(str(path)) \
            else "does not exist"
        errors.append(f"{flag} directory {path} {kind}")


def _check_output_file(errors: List[str], flag: str, path: Any) -> None:
    if not path:
        return
    if os.path.isdir(str(path)):
        errors.append(f"{flag} path {path} is an existing directory; "
                      "expected a file path")
        return
    parent = os.path.dirname(os.path.abspath(str(path)))
    if os.path.exists(parent) and not os.path.isdir(parent):
        errors.append(f"{flag} path {path} cannot be written: "
                      f"{parent} is not a directory")


def _check_output_dir(errors: List[str], flag: str, path: Any) -> None:
    if path and os.path.exists(str(path)) and not os.path.isdir(str(path)):
        errors.append(f"{flag} path {path} is an existing file; "
                      "expected a directory")


# Mode flags are mutually exclusive, and scan-shaping flags combined with
# a mode that would ignore them are an error rather than a silent no-op.
_MODE_ATTRS = [
    ("wizard", "--wizard"), ("mcp", "--mcp"), ("plan_file", "--plan"),
    ("retest_report", "--retest"), ("list_skills", "--list-skills"),
    ("watch", "--watch"), ("intel_update", "--intel-update"),
    ("feedback_stats", "--feedback-stats"), ("dismiss", "--dismiss"),
    ("intel_query", "--intel-query"),
]
_MODE_ALLOWED_ATTRS = {
    "wizard": {"wizard"},
    "mcp": {"mcp"},
    "plan_file": {"plan_file", "quiet", "verbose", "resume", "session_db",
                  "session_id", "out_dir", "auth_context"},
    "retest_report": {"retest_report", "target", "url", "target_flag",
                      "output", "json_output", "out_dir", "delay", "timeout",
                      "proxy", "user_agent", "cookie", "custom_cookies",
                      "token", "header", "include_external",
                      "identity_a_cookie", "identity_b_cookie",
                      "identity_a_token", "identity_b_token",
                      "identity_a_tenant_marker",
                      "allow_state_changing", "quiet", "verbose"},
    "list_skills": {"list_skills", "skills_dir"},
    "watch": {"watch", "target", "url", "target_flag", "watch_config",
              "profile", "out_dir", "quiet", "verbose", "authorized",
              "depth", "diff"},
    "intel_update": {"intel_update"},
    "feedback_stats": {"feedback_stats", "feedback_profile"},
    "dismiss": {"dismiss", "dismiss_target", "feedback_profile"},
    "intel_query": {"intel_query"},
}


def _validate_root_opts(opts: Any) -> List[str]:
    """Collect every CLI input error before any mode runs or scan starts."""
    errors: List[str] = []

    # --- conflicting target sources / verbosity ---
    sources = [name for name, val in (("target", opts.target),
                                      ("--url", opts.url),
                                      ("--target", opts.target_flag)) if val]
    if len(sources) > 1:
        errors.append(
            f"Conflicting target options {' and '.join(sources)}: "
            "provide the target only once")
    if opts.quiet and opts.verbose:
        errors.append("--quiet and --verbose cannot be combined")
    if opts.json_stream and opts.verbose:
        errors.append("--json-stream and --verbose cannot be combined "
                      "(streaming implies --quiet)")
    if opts.headless and opts.wizard:
        errors.append("--headless and --wizard cannot be combined")

    # --- mode exclusivity + ignored-flag detection ---
    active_modes = [(attr, flag) for attr, flag in _MODE_ATTRS
                    if getattr(opts, attr, None)]
    if len(active_modes) > 1:
        errors.append(
            "Conflicting modes " + " and ".join(f for _, f in active_modes)
            + ": run only one mode at a time")
    mode = active_modes[0][0] if len(active_modes) == 1 else None
    if mode:
        defaults = build_parser().parse_args([])
        flag_by_dest = {}
        for action in build_parser()._actions:
            long_opts = [o for o in action.option_strings
                         if o.startswith("--")]
            if long_opts:
                flag_by_dest[action.dest] = "/".join(long_opts)
        allowed = _MODE_ALLOWED_ATTRS[mode] | {"headless"}
        ignored = []
        for attr, default in vars(defaults).items():
            if attr in allowed or attr == "target":
                continue
            if getattr(opts, attr, default) != default:
                ignored.append(flag_by_dest.get(attr, attr))
        if opts.target and "target" not in _MODE_ALLOWED_ATTRS[mode]:
            ignored.append("target")
        if ignored:
            mode_flag = dict(_MODE_ATTRS)[mode]
            errors.append(
                f"{', '.join(sorted(ignored))} cannot be combined with "
                f"{mode_flag} (it would be ignored)")
        if errors:
            return errors

    # --- value validation shared by scan-like modes ---
    try:
        _parse_headers(getattr(opts, "header", None))
    except ValueError as exc:
        errors.append(str(exc))
    if getattr(opts, "proxy", ""):
        try:
            opts.proxy = _validate_proxy_url(opts.proxy)
        except ValueError as exc:
            errors.append(str(exc))

    if mode == "plan_file":
        _check_input_file(errors, "--plan", opts.plan_file)
        return errors
    if mode == "retest_report":
        _check_input_file(errors, "--retest", opts.retest_report)
        _check_output_file(errors, "--json", opts.json_output)
        if opts.output and os.path.isdir(str(opts.output)):
            errors.append(f"-o/--output path {opts.output} is an existing "
                          "directory; expected a file path")
        _check_output_dir(errors, "--out-dir", opts.out_dir)
        for raw in (opts.target, opts.url, opts.target_flag):
            if raw:
                try:
                    validate_target_url(raw, label="--url")
                except ValueError as exc:
                    errors.append(str(exc))
        return errors
    if mode == "watch":
        _check_input_file(errors, "--watch-config", opts.watch_config)
        _check_output_dir(errors, "--out-dir", opts.out_dir)
        _check_input_file(errors, "--diff", opts.diff)
        return errors
    if mode == "list_skills":
        _check_input_dir(errors, "--skills-dir", opts.skills_dir)
        return errors
    if mode:
        return errors

    # --- scan / white-box mode ---
    if opts.scanners is not None:
        try:
            _parse_csv_list(opts.scanners, "--scanners", _VALID_SCANNERS)
        except ValueError as exc:
            errors.append(str(exc))
    if opts.renderer_formats:
        try:
            _parse_csv_list(opts.renderer_formats, "--renderer-formats",
                            _VALID_RENDERER_FORMATS)
        except ValueError as exc:
            errors.append(str(exc))
        if not opts.renderer_dir:
            errors.append("--renderer-formats requires --renderers-dir "
                          "(otherwise it would be ignored)")
    templates_active = bool(opts.template_dir or opts.template_corpus
                            or (opts.scanners and "templates" in
                                [s.strip().lower()
                                 for s in opts.scanners.split(",")]))
    if opts.template_severity:
        try:
            _parse_csv_list(opts.template_severity, "--template-severity",
                            _VALID_TEMPLATE_SEVERITIES)
        except ValueError as exc:
            errors.append(str(exc))
    if (opts.template_tags or opts.template_severity
            or opts.template_kev_only) and not templates_active:
        errors.append("template filters (--template-tags/--template-severity/"
                      "--template-kev-only) require --template-dir, "
                      "--template-corpus, or --scanners templates")
    if opts.specialist_lane_budgets:
        try:
            _validate_lane_budgets(opts.specialist_lane_budgets)
        except ValueError as exc:
            errors.append(str(exc))
    if opts.approval_policy:
        try:
            from .approvals import parse_approval_policy
            parse_approval_policy(opts.approval_policy)
        except ValueError as exc:
            errors.append(str(exc))
    if opts.live_actions:
        try:
            _parse_csv_list(opts.live_actions, "--live-actions",
                            _VALID_LIVE_ACTIONS)
        except ValueError as exc:
            errors.append(str(exc))
    if opts.live_persistence_types:
        try:
            _parse_csv_list(opts.live_persistence_types, "--live-persistence",
                            _VALID_LIVE_PERSISTENCE)
        except ValueError as exc:
            errors.append(str(exc))
    for _attr, _flag in (("live_cloud_targets", "--live-cloud-target"),
                         ("live_mobile_targets", "--live-mobile-target"),
                         ("live_container_targets",
                          "--live-container-target"),
                         ("live_crypto_tls_targets",
                          "--live-crypto-tls-target"),
                         ("live_identity_sso_targets",
                          "--live-identity-sso-target"),
                         ("live_api_security_targets",
                          "--live-api-security-target")):
        _clean = []
        for _raw in getattr(opts, _attr, []) or []:
            try:
                from .live_specialists import normalize_live_target
                _clean.append(normalize_live_target(_raw))
            except ValueError as exc:
                errors.append(f"{_flag}: {exc}")
        setattr(opts, _attr, _clean)
    for _attr, _flag in (("live_email_targets", "--live-email-target"),
                         ("live_osint_targets", "--live-osint-target")):
        _clean = []
        for _raw in getattr(opts, _attr, []) or []:
            try:
                from .live_email_osint import normalize_live_domain
                _clean.append(normalize_live_domain(_raw))
            except ValueError as exc:
                errors.append(f"{_flag}: {exc}")
        setattr(opts, _attr, _clean)
    _clean_smtp = []
    for _raw in getattr(opts, "live_smtp_targets", []) or []:
        try:
            from .live_email_osint import normalize_live_smtp_target
            _h, _p = normalize_live_smtp_target(_raw)
            _clean_smtp.append(f"{_h}:{_p}")
        except ValueError as exc:
            errors.append(f"--live-smtp-target: {exc}")
    opts.live_smtp_targets = _clean_smtp
    _raw_ct = getattr(opts, "live_ct_endpoint", "") or ""
    if _raw_ct.strip():
        try:
            from .live_specialists import normalize_live_target
            opts.live_ct_endpoint = normalize_live_target(_raw_ct)
        except ValueError as exc:
            errors.append(f"--live-ct-endpoint: {exc}")
    if opts.sarif_all and not opts.sarif_output and not (
            opts.output and opts.output.lower().endswith(".sarif")):
        errors.append("--sarif-all requires --sarif (or -o <file>.sarif); "
                      "otherwise it would be ignored")
    if opts.allow_state_changing:
        errors.append("--allow-state-changing only applies to --retest; "
                      "it would be ignored in a scan")
    if opts.whitebox_source_dir and not (opts.target or opts.url
                                         or opts.target_flag or opts.urls):
        whitebox_used = {
            "target", "url", "target_flag", "urls", "output", "json_output",
            "out_dir", "profile", "whitebox_source_dir",
            "candidate_fail_on_incomplete", "authorized", "mode", "redteam",
            "universal_input_file", "snapshot_dir", "scope_hosts",
            "audit_log_path", "kill_switch_file", "kill_switch",
            "beacon_count", "beacon_interval", "beacon_jitter",
            "evasion_payload", "evasion_target_url", "live_redteam",
            "live_execute", "live_cleanup", "live_allowlist", "live_root",
            "live_actions", "live_session_type", "live_host", "live_user",
            "live_ssh_port", "live_ssh_key", "live_command",
            "live_persistence_types", "live_persistence_command",
            "live_public_key", "live_cleanup_registry",
            "live_recording_path", "live_c2_host", "live_c2_port",
            "live_c2_agent_id", "live_cloud_targets", "live_mobile_targets",
            "live_container_targets", "live_email_targets",
            "live_smtp_targets", "live_osint_targets", "live_ct_endpoint",
            "live_container_targets", "live_crypto_tls_targets",
            "live_identity_sso_targets", "live_api_security_targets",
            "noise_profile", "ua_rotation",
            "approval_policy", "approval_decider", "import_files",
            "scan_client_discovery", "quiet", "headless",
            "sast_whitebox_paths",
        }
        defaults = build_parser().parse_args([])
        ignored = sorted(
            attr for attr, default in vars(defaults).items()
            if attr not in whitebox_used
            and getattr(opts, attr, default) != default)
        if ignored:
            errors.append(
                f"{', '.join(ignored)} cannot be combined with a "
                "white-box-only run (--source-dir without a target); "
                "it would be ignored")
    if opts.auth_probe_marker and not opts.auth_probe_url:
        errors.append("--auth-probe-marker requires --auth-probe-url "
                      "(otherwise it would be ignored)")
    for attr, flag in (("auth_probe_url", "--auth-probe-url"),
                       ("evasion_target_url", "--evasion-target")):
        raw = getattr(opts, attr, "")
        if raw:
            try:
                setattr(opts, attr, validate_target_url(raw, label=flag))
            except ValueError as exc:
                errors.append(str(exc))

    # --- missing-file / wrong-kind preflight ---
    _check_input_file(errors, "--urls", opts.urls)
    _check_input_file(errors, "--wordlist", opts.wordlist)
    _check_input_file(errors, "--auth-contexts-file", opts.auth_contexts_file)
    _check_input_file(errors, "--browser-session", opts.browser_session_file)
    _check_input_file(errors, "--diff", opts.diff)
    _check_input_file(errors, "--universal-input", opts.universal_input_file)
    _check_input_file(errors, "--counterfactual-spec",
                      getattr(opts, "counterfactual_spec", ""))
    for _cf_path in getattr(opts, "counterfactual_corpus_paths",
                            []) or []:
        _check_input_file(errors, "--counterfactual-corpus",
                          _cf_path)
    _check_input_file(errors, "--live-ssh-key", opts.live_ssh_key)
    for path in opts.import_files or []:
        _check_input_file(errors, "--import", path)
    _check_input_dir(errors, "--template-dir", opts.template_dir)
    _check_input_dir(errors, "--skills-dir", opts.skills_dir)
    _check_input_dir(errors, "--source-dir", opts.whitebox_source_dir)
    if getattr(opts, "mobile_artifact", ""):
        mpath = str(opts.mobile_artifact)
        if not os.path.exists(mpath):
            errors.append(f"--mobile-artifact path does not exist: {mpath}")
    _check_input_dir(errors, "--supply-chain-dir", getattr(opts, "supply_chain_dir", ""))
    if getattr(opts, "container_k8s_dir", "") and not os.path.exists(str(opts.container_k8s_dir)):
        errors.append(f"--container-k8s-dir path does not exist: {opts.container_k8s_dir}")
    for fpath in getattr(opts, "forensics_paths", []) or []:
        if not os.path.exists(str(fpath)):
            errors.append(f"--forensics path does not exist: {fpath}")
    for ipath in getattr(opts, "iot_ot_paths", []) or []:
        if not os.path.exists(str(ipath)):
            errors.append(f"--iot-ot path does not exist: {ipath}")
    for wpath in getattr(opts, "wireless_paths", []) or []:
        if not os.path.exists(str(wpath)):
            errors.append(f"--wireless path does not exist: {wpath}")
    for opath in getattr(opts, "osint_defense_paths", []) or []:
        if not os.path.exists(str(opath)):
            errors.append(f"--osint-defense path does not exist: {opath}")
    _owned = []
    for raw_domain in getattr(opts, "osint_owned_domains", []) or []:
        for piece in str(raw_domain).split(","):
            piece = piece.strip().lower().rstrip(".")
            if not piece:
                continue
            if not re.fullmatch(
                    r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                    r"[a-z]{2,63}", piece) and not piece.startswith("xn--"):
                errors.append(
                    f"--owned-domain {piece!r} is not a valid domain")
            elif piece not in _owned:
                _owned.append(piece)
    opts.osint_owned_domains = _owned
    for ppath in getattr(opts, "physical_paths", []) or []:
        if not os.path.exists(str(ppath)):
            errors.append(f"--physical path does not exist: {ppath}")
    for ppath in getattr(opts, "privacy_paths", []) or []:
        if not os.path.exists(str(ppath)):
            errors.append(f"--privacy path does not exist: {ppath}")
    for wpath in getattr(opts, "web3_paths", []) or []:
        if not os.path.exists(str(wpath)):
            errors.append(f"--web3 path does not exist: {wpath}")
    for dpath in getattr(opts, "database_paths", []) or []:
        if not os.path.exists(str(dpath)):
            errors.append(f"--database path does not exist: {dpath}")
    for epath in getattr(opts, "email_security_paths", []) or []:
        if not os.path.exists(str(epath)):
            errors.append(f"--email-security path does not exist: {epath}")
    for _attr, _flag in (("cloud_paths", "--cloud"),
                         ("network_ad_paths", "--network-ad"),
                         ("crypto_tls_paths", "--crypto-tls"),
                         ("identity_sso_paths", "--identity-sso"),
                         ("host_endpoint_paths", "--host-endpoint"),
                         ("cicd_pipeline_paths", "--cicd-pipeline"),
                         ("api_security_paths", "--api-security-paths"),
                         ("saas_posture_paths", "--saas-posture"),
                         ("iac_paths", "--iac"),
                         ("network_infra_paths", "--network-infra"),
                         ("detection_soc_paths", "--detection-soc"),
                         ("binary_malware_paths", "--binary-malware"),
                         ("backup_resilience_paths", "--backup-resilience"),
                         ("ai_llm_mcp_paths", "--ai-llm-mcp"),
                         ("voip_uc_paths", "--voip-uc"),
                         ("cloud_ciem_paths", "--cloud-ciem"),
                         ("container_image_paths", "--container-image"),
                         ("sast_whitebox_paths", "--sast")):
        for _path in getattr(opts, _attr, []) or []:
            if not os.path.exists(str(_path)):
                errors.append(f"{_flag} path does not exist: {_path}")
    _check_input_file(errors, "--registry-catalog", getattr(opts, "supply_chain_registry_catalog", ""))
    _check_input_file(errors, "--advisory-feed", getattr(opts, "supply_chain_advisory_feed", ""))
    _check_input_dir(errors, "--supply-source-dir",
                     getattr(opts, "supply_chain_source_dir", ""))
    _check_input_file(errors, "--supply-metadata",
                      getattr(opts, "supply_chain_metadata", ""))
    if (getattr(opts, "supply_chain_source_dir", "")
            or getattr(opts, "supply_chain_metadata", "")) and not (
            getattr(opts, "supply_chain_dir", "")
            or getattr(opts, "scan_supply_chain", False)
            or opts.target or opts.url or opts.target_flag or opts.urls):
        errors.append(
            "--supply-source-dir/--supply-metadata need --supply-chain-dir "
            "(or --supply-chain with a target); they would be ignored")
    _check_output_file(errors, "--sbom-out", getattr(opts, "supply_chain_sbom_out", ""))
    _check_input_dir(errors, "--snapshot-dir", opts.snapshot_dir)
    _check_output_dir(errors, "--out-dir", opts.out_dir)
    _check_output_dir(errors, "--renderers-dir", opts.renderer_dir)
    _check_output_file(errors, "--json", opts.json_output)
    _check_output_file(errors, "--sarif", opts.sarif_output)
    _check_output_file(errors, "--stream-file", opts.stream_file)
    if opts.output and opts.output.lower().endswith(
            (".html", ".htm", ".json", ".sarif")):
        _check_output_file(errors, "-o/--output", opts.output)
    elif opts.output:
        _check_output_dir(errors, "-o/--output", opts.output)
    for attr, flag in (("session_db", "--session-db"),
                       ("graph_db_path", "--graph-db"),
                       ("lease_db_path", "--lease-db"),
                       ("engagement_db_path", "--engagement-db"),
                       ("audit_log_path", "--audit-log"),
                       ("live_cleanup_registry", "--live-cleanup-registry"),
                       ("live_recording_path", "--live-recording")):
        _check_output_file(errors, flag, getattr(opts, attr, ""))

    # --- content preflight: fail now, not mid-scan / silently unauthenticated
    if opts.wordlist and os.path.isfile(opts.wordlist):
        try:
            with open(opts.wordlist, "r", encoding="utf-8",
                      errors="replace") as fh:
                entries = [ln.strip() for ln in fh
                           if ln.strip() and not ln.strip().startswith("#")]
            if not entries:
                errors.append(f"--wordlist file {opts.wordlist} contains "
                              "no entries")
        except OSError as exc:
            errors.append(f"--wordlist file {opts.wordlist} cannot be "
                          f"read: {exc.strerror or exc}")
    if opts.template_dir and os.path.isdir(opts.template_dir):
        has_template = any(
            name.lower().endswith((".yaml", ".yml"))
            for _root, _dirs, files in os.walk(opts.template_dir)
            for name in files)
        if not has_template:
            errors.append(f"--template-dir {opts.template_dir} contains no "
                          ".yaml/.yml template files")
    auth_context_names = set()
    if opts.auth_contexts_file and os.path.isfile(opts.auth_contexts_file):
        try:
            from .auth_context import load_auth_contexts_file
            auth_context_names = set(
                load_auth_contexts_file(opts.auth_contexts_file))
        except Exception:
            errors.append(f"--auth-contexts-file {opts.auth_contexts_file} "
                          "could not be parsed")
    if opts.browser_session_file and os.path.isfile(opts.browser_session_file):
        try:
            from .browser_session import load_browser_session_file
            imported = load_browser_session_file(opts.browser_session_file)
            auth_context_names |= set(imported.contexts)
            if not imported.contexts:
                errors.append(
                    f"--browser-session file {opts.browser_session_file} "
                    "contains no usable session cookies")
        except Exception:
            errors.append(f"--browser-session file "
                          f"{opts.browser_session_file} could not be parsed")
    if opts.auth_context and (opts.auth_contexts_file
                              or opts.browser_session_file) \
            and auth_context_names \
            and opts.auth_context not in auth_context_names:
        errors.append(
            f"--auth-context {opts.auth_context!r} is not defined in the "
            f"supplied auth file (available: "
            f"{', '.join(sorted(auth_context_names))})")
    return errors


def _cleanup_dry_run_warning(live_cleanup: bool,
                             live_execute: bool) -> str:
    """Loud warning for --cleanup without --live-execute.

    Cleanup is dry-run by default (correct, but a UX trap: the file
    remained and operators thought rollback happened).
    """
    if live_cleanup and not live_execute:
        return ("WARNING: --cleanup is DRY-RUN without --live-execute: "
                "nothing will be rolled back, no files removed. "
                "Add --live-execute to actually apply the cleanup "
                "registry inverses.")
    return ""


def _print_cli_errors(errors: List[str]) -> int:
    for error in errors:
        print(_red(f"Error: {_redact_message(error)}"), file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = ReconArgumentParser(
        prog="WebRipperRecon",
        description=f"WebRipper Recon {'.'.join(__version__.split('.')[:2])} — Headless Security Reconnaissance Engine & CLI",
        epilog=_ROOT_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version",
                   version=f"WebRipperRecon {__version__}",
                   help="Show version and exit")
    p.add_argument("target", nargs="?", default="", help="Target URL to scan (positional)")
    p.add_argument("--url", help="Target URL to scan")
    p.add_argument("--target", dest="target_flag", help="Target URL to scan (flag)")
    p.add_argument("--urls", help="File with one URL per line (multi-target)")
    p.add_argument("-w", "--wizard", "-i", "--interactive", dest="wizard", action="store_true", help="Launch interactive terminal wizard")
    p.add_argument("--mcp", action="store_true", help="Launch native stdio JSON-RPC 2.0 MCP server")
    p.add_argument("--headless", action="store_true", help="Explicit headless mode for AI agents and CI/CD")
    p.add_argument("--profile", choices=["quick", "standard", "aggressive"], default="standard", help="Scan intensity profile")
    p.add_argument("-o", "--output", help="Output report path (HTML file, e.g. report.html)")
    p.add_argument("--out-dir", help="Directory for downloaded assets and artifacts (default: webripper_output/)")
    p.add_argument("--json", dest="json_output", help="JSON output path")
    p.add_argument("--sarif", dest="sarif_output", help="SARIF 2.1.0 output path")
    p.add_argument("--sarif-all", dest="sarif_all", action="store_true", help="Include POSSIBLE and INFO findings in SARIF export (default: VERIFIED + LIKELY only)")
    p.add_argument("--depth", type=_int_range(0, 10, "--depth"), default=2, help="Crawl depth, 0-10 (default: 2)")
    p.add_argument("--timeout", type=_int_range(1, 3600, "--timeout"), default=30, help="Per-request timeout in seconds, 1-3600 (default: 30)")
    p.add_argument("--delay", type=_float_range(0.0, 3600.0, "--delay"), default=0.0, help="Polite delay between requests in seconds, 0-3600 (default: 0.0)")
    p.add_argument("--workers", type=_int_range(1, 64, "--workers"), default=3, help="Concurrent crawl workers, 1-64 (default: 3)")
    p.add_argument("--max-files", dest="max_files", type=_int_range(1, 1000000, "--max-files"), default=1000, help="Maximum files/pages to crawl (default: 1000)")
    p.add_argument("--max-pages-per-pattern", dest="max_pages_per_pattern", type=_int_range(0, 1000000, "--max-pages-per-pattern"), default=0, help="Anti-loop budget: max pages per normalized URL pattern (0 = unlimited)")
    p.add_argument("--suppress-duplicates", dest="suppress_duplicates", action="store_true", help="Anti-loop budget: suppress crawled pages with duplicate content hashes")
    p.add_argument("--session-db", dest="session_db", default="", help="Local SQLite file path for resumable scan state")
    p.add_argument("--session-id", dest="session_id", default="", help="Explicit scan session identifier for persistence/resume")
    p.add_argument("--resume", action="store_true", help="Resume an interrupted scan without redoing completed scanner families")
    p.add_argument("--plan", dest="plan_file", default="", help="Path to YAML/JSON automation plan file")
    p.add_argument("--skills-dir", dest="skills_dir", default="", help="Directory containing markdown skill packs")
    p.add_argument("--auto-skills", dest="auto_skills", action="store_true", help="Suggest and enable scanners from matched skill packs")
    p.add_argument("--list-skills", dest="list_skills", action="store_true", help="List available markdown skill packs and exit")
    p.add_argument("--auth-context", dest="auth_context", default="", help="Named auth context to use and tag findings with")
    p.add_argument("--auth-contexts-file", dest="auth_contexts_file", default="", help="YAML/JSON file defining named auth contexts")
    p.add_argument("--auth-probe-url", dest="auth_probe_url", default="", help="Session-validity probe URL for active auth context")
    p.add_argument("--browser-session", dest="browser_session_file", default="", help="Exported browser session JSON (cookie-editor/EditThisCookie/Playwright storage state) imported as auth contexts; values never written to reports")
    p.add_argument("--renderers-dir", dest="renderer_dir", default="", help="Write human-review renderer drafts (HackerOne-style, CSV, GitHub/Jira issues) to this directory; never auto-submits")
    p.add_argument("--renderer-formats", dest="renderer_formats", default="", help="Comma-separated renderer formats: hackerone,csv,github,jira (default: all)")
    p.add_argument("--auth-probe-marker", dest="auth_probe_marker", default="", help="Expected response marker confirming auth session validity")
    p.add_argument("--robots", "--respect-robots", dest="respect_robots", action="store_true", help="Respect robots.txt disallow rules")
    p.add_argument("--no-dynamic", dest="no_dynamic", action="store_true", help="Disable Playwright dynamic browser capture")
    p.add_argument("--include-external", dest="include_external", action="store_true", help="Include external origin assets in crawl")
    p.add_argument("--proxy", default="", help="HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080)")
    p.add_argument("--user-agent", dest="user_agent", default="", help="Custom User-Agent header string")
    p.add_argument("--scanners", help="Comma-separated list of active scanners to run (e.g. secrets,headers,scenarios)")
    p.add_argument("--wordlist", default="", help="Custom wordlist file path for path/directory discovery")
    p.add_argument("--no-scenarios", action="store_true", help="Disable Scenario Intelligence canary probes")
    p.add_argument("--template-dir", "--templates-dir", dest="template_dir", default="", help="Directory containing YAML HTTP check templates")
    p.add_argument("--template-corpus", dest="template_corpus", action="store_true", help="Run the built-in original template corpus (192 checks; combine with tags/severity/KEV filters)")
    p.add_argument("--template-tags", dest="template_tags", default="", help="Comma-separated template tags to select")
    p.add_argument("--template-severity", dest="template_severity", default="", help="Comma-separated template severities to select (e.g. high,critical)")
    p.add_argument("--template-kev-only", dest="template_kev_only", action="store_true", help="Run only templates whose CVE IDs appear in local CISA KEV intel")
    p.add_argument("--template-budget", dest="template_budget", type=_int_range(0, 1000000, "--template-budget"), default=500, help="Maximum HTTP requests for template checks (default: 500, covers the 192-template corpus; a smaller budget truncates loudly in the report)")
    p.add_argument("--no-template-clustering", dest="template_clustering", action="store_false", default=True, help="Disable deduplication of identical safe template requests")
    p.add_argument("--no-template-calibration", dest="template_calibration", action="store_false", default=True, help="Disable random-path host calibration for template soft-404 suppression")
    p.add_argument("--no-seeded-cache", dest="seeded_perf_cache", action="store_false", default=True, help="Disable seeded --urls shared crawl/surface/candidate caches (full rescan per seeded URL)")
    p.add_argument("--source-dir", "--whitebox-source-dir", dest="whitebox_source_dir", default="", help="Opt-in local source tree for white-box route/guard/sink candidates (target optional)")
    p.add_argument("--mobile-artifact", "--mobile", dest="mobile_artifact", default="", help="Opt-in Android/iOS package, directory, or config file for offline static analysis (target optional)")
    p.add_argument("--container-k8s-dir", "--container-dir", dest="container_k8s_dir", default="", help="Opt-in local directory/file for offline container & Kubernetes audit (Dockerfile, image config, compose, K8s manifests/RBAC/NetworkPolicy; Wave 31 D4 corpus discovery over cluster/workload snapshots + activity aggregates and snapshot differential in app.container_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no cluster/registry calls or credentials; target optional)")
    p.add_argument("--forensics", dest="forensics_paths", action="append", default=[], metavar="PATH", help="Opt-in provided log/event/artifact-listing file or directory for offline forensics/IR analysis (Wave 27 D4 corpus discovery over evidence-source snapshots + event aggregates and snapshot differential in app.forensics_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no live collection; repeatable; target optional)")
    p.add_argument("--iot-ot", dest="iot_ot_paths", action="append", default=[], metavar="PATH", help="Opt-in provided firmware/update image (zip/tar/cpio/squashfs/uImage), rootfs/config/MQTT/UPnP artifact or OT protocol pack (S7/DNP3/BACnet/Modbus/EtherNet-IP/IEC104) file or directory for offline IoT/embedded/OT analysis (Wave 23 D4 corpus discovery over device snapshots + device-event aggregates and snapshot differential in app.iot_diff, corpus-seeded offline, event aggregates provided data never VERIFIED; repeatable; target optional; never probes devices)")
    p.add_argument("--wireless", dest="wireless_paths", action="append", default=[], metavar="PATH", help="Opt-in provided Wi-Fi survey/config, pcap/pcapng capture, Bluetooth/BLE listing, or Zigbee/Z-Wave config file or directory for offline wireless/RF analysis (Wave 26 D4 corpus discovery over wireless system/AP snapshots + client-event aggregates and snapshot differential in app.wireless_diff, corpus-seeded offline, client aggregates provided data never VERIFIED, passive only, no live capture/probing; repeatable; target optional)")
    p.add_argument("--osint-defense", dest="osint_defense_paths", action="append", default=[], metavar="PATH", help="Opt-in provided artifact file or directory for offline social-engineering/OSINT defense analysis: phishing-kit indicators, domain lookalikes, email-auth depth, exposure (repeatable; target optional; defensive only)")
    p.add_argument("--owned-domain", dest="osint_owned_domains", action="append", default=[], metavar="DOMAIN", help="Owned domain for --osint-defense lookalike/impersonation scoring (repeatable, comma-separated allowed)")
    p.add_argument("--physical", dest="physical_paths", action="append", default=[], metavar="PATH", help="Opt-in provided physical/hardware/facility export file or directory for offline analysis (badge/access-control, USB policy, BIOS/UEFI, disk encryption, endpoint, CCTV/NVR, alarm panels, visitor management, tailgating/door controls, elevator/HVAC/BMS, key management; repeatable; target optional)")
    p.add_argument("--privacy", dest="privacy_paths", action="append", default=[], metavar="PATH", help="Opt-in provided dataset/page/cookie/retention/privacy-policy file or directory for offline privacy/compliance analysis (PII masked, cookies/consent, retention, GDPR/CCPA surface; Wave 33 D4 corpus discovery over processing-system snapshots + data-activity aggregates and snapshot differential in app.privacy_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no consent-flow crawl; repeatable; target optional)")
    p.add_argument("--web3", "--blockchain", dest="web3_paths", action="append", default=[], metavar="PATH", help="Opt-in provided smart-contract source, wallet/key config or node RPC config file or directory for offline blockchain/Web3 analysis (Wave 34 D4 corpus discovery over contract/deployment snapshots + contract-activity aggregates and snapshot differential in app.web3_diff, corpus-seeded offline, aggregates provided data never VERIFIED, key material redacted/hashed only, no chain contact; repeatable; target optional)")
    p.add_argument("--database", dest="database_paths", action="append", default=[], metavar="PATH", help="Opt-in provided database config/scan/query-log/backup file or directory for offline analysis (MySQL/Postgres/Mongo/Redis/Elasticsearch/Cassandra posture, exposed DB indicators, query logs, backup exposure; Wave 35 D4 corpus discovery over database snapshots + activity aggregates and snapshot differential in app.database_diff, corpus-seeded offline, aggregates provided data never VERIFIED, credential fingerprints hashed only; repeatable; target optional; never connects to a DB)")
    p.add_argument("--email-security", "--messaging-security", dest="email_security_paths", action="append", default=[], metavar="PATH", help="Opt-in provided mail-server config, DNS records, raw headers/messages (.eml), or chat-platform config file or directory for offline email/messaging security analysis (repeatable; target optional; nothing sent)")
    p.add_argument("--cloud", "--cloud-posture", dest="cloud_paths", action="append", default=[], metavar="PATH", help="Opt-in provided cloud posture JSON/YAML file or snapshot/IaC directory for offline AWS/Azure/GCP analysis (Wave 29 D4 corpus discovery over cloud account/tenant snapshots + activity/audit aggregates and snapshot differential in app.cloud_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no live cloud calls or credentials; repeatable; target optional)")
    p.add_argument("--network-ad", "--ad", dest="network_ad_paths", action="append", default=[], metavar="PATH", help="Opt-in provided SMB/LDAP/Kerberos/AD-graph/DNS export file or directory for offline network/AD analysis (Wave 32 D4 corpus discovery over directory/domain/DC snapshots + auth/directory-event aggregates and snapshot differential in app.network_ad_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no directory calls, binds or credentials; repeatable; target optional)")
    p.add_argument("--crypto-tls", "--crypto", dest="crypto_tls_paths", action="append", default=[], metavar="PATH", help="Opt-in provided certificate (PEM/DER), TLS posture JSON, config or source file/directory for offline crypto/TLS analysis (Wave 25 D4 corpus discovery over TLS endpoint/cert snapshots + handshake-event aggregates and snapshot differential in app.crypto_diff, corpus-seeded offline, handshake aggregates provided data never VERIFIED, no probing beyond existing authorized live; repeatable; target optional)")
    p.add_argument("--identity-sso", "--sso", dest="identity_sso_paths", action="append", default=[], metavar="PATH", help="Opt-in provided IdP export (Entra/Okta/Google/Keycloak/Auth0), SAML metadata XML, OIDC discovery or SCIM config file or directory for offline identity/SSO analysis (repeatable; target optional)")
    p.add_argument("--host-endpoint", "--host", dest="host_endpoint_paths", action="append", default=[], metavar="PATH", help="Opt-in provided host/endpoint export (osquery, GPO/Intune/Jamf, EDR policy, sshd/sudoers/sysctl/auditd, service/task listings) file or directory for offline host hardening analysis (repeatable; target optional)")
    p.add_argument("--cicd-pipeline", "--cicd", dest="cicd_pipeline_paths", action="append", default=[], metavar="PATH", help="Opt-in provided CI/CD pipeline definitions (GitHub Actions/GitLab CI/Jenkins/Azure DevOps), branch-protection/CODEOWNERS/OIDC-trust exports, or pipeline-corpus/run-event snapshot bundle JSON file or directory for offline pipeline analysis + corpus discovery/differential (repeatable; target optional)")
    p.add_argument("--api-security-paths", "--api-schema", dest="api_security_paths", action="append", default=[], metavar="PATH", help="Opt-in provided API schema (OpenAPI/AsyncAPI/WSDL/gRPC), auth-matrix or API-key/webhook/rate-limit config file or directory for offline API security lane analysis (repeatable; target optional)")
    p.add_argument("--saas-posture", "--saas", dest="saas_posture_paths", action="append", default=[], metavar="PATH", help="Opt-in provided SaaS admin export (M365/Google Workspace/Salesforce/GitHub-org/Slack) file or directory for offline SaaS posture analysis: sharing, guests, OAuth grants, audit/DLP/retention, admin sprawl; Wave 21 D4 corpus discovery over tenant snapshots + activity aggregates and snapshot differential in app.saas_posture_diff, corpus-seeded offline, activity aggregates provided data never VERIFIED, no live tenant collection (repeatable; target optional)")
    p.add_argument("--iac", dest="iac_paths", action="append", default=[], metavar="PATH", help="Opt-in provided infrastructure-as-code file or directory (Terraform HCL/plan/state, CloudFormation, ARM, Pulumi, Ansible) for offline IaC analysis: state secrets, backend, module pinning, variable defaults; Wave 36 D4 corpus discovery over stack snapshots + activity aggregates and snapshot differential in app.iac_diff, corpus-seeded offline, aggregates provided data never VERIFIED, secret fingerprints hashed only (repeatable; target optional)")
    p.add_argument("--sast", "--sast-whitebox", dest="sast_whitebox_paths", action="append", default=[], metavar="PATH", help="Opt-in provided source file or directory for offline SAST white-box taint analysis (Python AST + JS/TS/Go/Java/PHP source->sink dataflow, sanitizer-aware, POSSIBLE ceiling; repeatable; target optional; distinct from --source-dir white-box candidates)")
    p.add_argument("--network-infra", "--net-infra", dest="network_infra_paths", action="append", default=[], metavar="PATH", help="Opt-in provided network scan/config export (Nmap XML/text, Masscan JSON, iptables/Cisco ACL, zones/hosts/rules/NAT/devices/VPN/peering JSON/YAML) for offline reachability simulation, segmentation and exposed-service analysis (Wave 24 D4 corpus discovery over network snapshots + flow-event aggregates and snapshot differential in app.network_diff, corpus-seeded offline, flow aggregates provided data never VERIFIED; repeatable; target optional; never scans or probes)")
    p.add_argument("--detection-soc", "--soc", dest="detection_soc_paths", action="append", default=[], metavar="PATH", help="Opt-in provided detection rules/alerts/SOC export (Sigma YAML, YARA, SPL/KQL text, JSON/YAML/JSONL) for offline ATT&CK coverage mapping, rule quality and alert-tuning analysis (Wave 28 D4 corpus discovery over detection rule/sensor snapshots + alert aggregates and snapshot differential in app.detection_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no live SIEM collection; repeatable; target optional)")
    p.add_argument("--binary-malware", "--binary-triage", dest="binary_malware_paths", action="append", default=[], metavar="PATH", help="Opt-in provided binary file, directory, or custom .yar/.yara rule file for offline static triage (PE/ELF/Mach-O headers, strings, entropy, imports, YARA-like own rules; Wave 37 D4 corpus discovery over binary/sample/artifact snapshots + analysis aggregates and snapshot differential in app.binary_malware_diff, corpus-seeded offline, aggregates provided data never VERIFIED, signer fingerprints hashed only; never executes or detonates; repeatable; target optional)")
    p.add_argument("--backup-resilience", "--backup", dest="backup_resilience_paths", action="append", default=[], metavar="PATH", help="Opt-in provided backup/DR/snapshot/replication/immutability/BCP config or export file/directory for offline resilience analysis (Wave 38 D4 corpus discovery over backup/vault/repository/job snapshots + backup/restore/delete activity aggregates and snapshot differential in app.backup_diff, corpus-seeded offline, aggregates provided data never VERIFIED, credential fingerprints hashed only; repeatable; target optional; never connects, backs up, restores or deletes)")
    p.add_argument("--ai-llm-mcp", "--ai-security", "--mcp-config", dest="ai_llm_mcp_paths", action="append", default=[], metavar="PATH", help="Opt-in provided MCP server/tool JSON, LLM/RAG/guardrail config, or AI/SSE transcript file/directory for offline AI/LLM/MCP analysis (Wave 39 D4 corpus discovery over agent/model/MCP/RAG/guardrail deployment snapshots + activity aggregates and snapshot differential in app.ai_llm_mcp_diff, corpus-seeded offline, aggregates provided data never VERIFIED, secret/tool-policy fingerprints hashed only; repeatable; target optional; never VERIFIED; no LLM/MCP/network contact; live probing stays in --llm/--mcp-target)")
    p.add_argument("--voip-uc", "--voip", dest="voip_uc_paths", action="append", default=[], metavar="PATH", help="Opt-in provided VoIP/UC config or export file/directory for offline analysis (SIP/RTP/SRTP, registrar/proxy, SBC, PBX dialplan, voicemail, phone provisioning, Teams/Zoom/Webex policy; Wave 22 D4 corpus discovery over voice-system snapshots + call/CDR aggregates and snapshot differential in app.voip_diff, corpus-seeded offline, call aggregates provided data never VERIFIED; repeatable; target optional; never connects, registers or calls)")
    p.add_argument("--cloud-ciem", dest="cloud_ciem_paths", action="append", default=[], metavar="PATH", help="Opt-in provided cloud IAM export file or directory for offline CIEM effective-permission and privilege-escalation graph analysis (repeatable; target optional)")
    p.add_argument("--container-image", dest="container_image_paths", action="append", default=[], metavar="PATH", help="Opt-in provided container image config/OCI layout/layer listing or K8s RBAC export file or directory for offline image/SBOM and RBAC path-graph analysis (repeatable; target optional)")
    p.add_argument("--include-test-fixtures", dest="include_test_fixtures", action="store_true", help="Also scan tests/fixtures/benchmarks trees in the SAST, privacy and supply-chain lanes (findings tagged fixture and counted separately; excluded from the headline by default)")
    p.add_argument("--supply-chain", dest="scan_supply_chain", action="store_true", help="Enable offline supply-chain scanner (dependency confusion, lockfile integrity, SBOM, offline intel; Wave 30 D4 corpus discovery over package snapshots + activity aggregates and snapshot differential in app.supply_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no registry calls or credentials)")
    p.add_argument("--supply-chain-dir", dest="supply_chain_dir", default="", help="Opt-in local directory for offline supply-chain analysis (target optional)")
    p.add_argument("--sbom-format", dest="supply_chain_sbom_format", choices=["cyclonedx", "spdx", "both"], default="", help="SBOM format to emit (cyclonedx, spdx, or both)")
    p.add_argument("--sbom-out", dest="supply_chain_sbom_out", default="", help="Write generated SBOM JSON to this file path")
    p.add_argument("--registry-catalog", dest="supply_chain_registry_catalog", default="", help="Offline public-registry catalog JSON fixture for dependency confusion checks")
    p.add_argument("--advisory-feed", dest="supply_chain_advisory_feed", default="", help="Offline advisory JSON feed (WebRipper or OSV format) for vulnerability matching")
    p.add_argument("--supply-source-dir", dest="supply_chain_source_dir", default="", help="Opt-in local source tree for supply-chain vulnerability reachability triage (imports/call sites; needs --supply-chain-dir or --supply-chain with a target; offline)")
    p.add_argument("--supply-metadata", dest="supply_chain_metadata", default="", help="Opt-in package-metadata/provenance JSON file for supply-chain attestation/maintainer checks (needs --supply-chain-dir or --supply-chain with a target; offline)")
    p.add_argument("--allow-incomplete-candidates", dest="candidate_fail_on_incomplete", action="store_false", default=True, help="Do not exit 6 when the candidate reconciliation queue is incomplete")
    p.add_argument("--no-tools", action="store_true", help="Skip external tool orchestration (nmap, nuclei, etc.)")
    p.add_argument("--no-zap", dest="no_zap", action="store_true", help="Disable OWASP ZAP passive proxy inspection")
    p.add_argument("--tool-timeout", dest="tool_timeout", type=_int_range(1, 86400, "--tool-timeout"), default=120, help="Timeout for external tools in seconds (default: 120)")
    p.add_argument("--enable-ai", dest="enable_ai", action="store_true", help="Enable local AI executive summary generation")
    p.add_argument("--ai-proposer", dest="enable_llm_hypothesis_proposer", action="store_true", help="Enable Ollama-backed hypothesis proposer behind the sanitiser (propose-only, never judges truth; uses --ai-endpoint/--ai-model)")
    p.add_argument("--ai-model", dest="ai_model", default="dolphin3-cyber:8b", help="Local AI model name")
    p.add_argument("--ai-endpoint", dest="ai_endpoint", default="http://127.0.0.1:11434", help="Local AI endpoint URL")
    p.add_argument("--cookie", help="Cookie header value for authenticated scans")
    p.add_argument("--custom-cookies", dest="custom_cookies", default="", help="Additional custom cookies string")
    p.add_argument("--token", help="Bearer authorization token")
    p.add_argument("--identity-a-cookie", default="", help="Identity A cookie for dual-identity BOLA testing")
    p.add_argument("--identity-a-token", default="", help="Identity A bearer token for dual-identity BOLA testing")
    p.add_argument("--identity-b-cookie", default="", help="Identity B cookie for dual-identity BOLA testing")
    p.add_argument("--identity-b-token", default="", help="Identity B bearer token for dual-identity BOLA testing")
    p.add_argument("--identity-a-tenant-marker", dest="identity_a_tenant_marker", default="", help="Tenant marker for Identity A in BOLA/BFLA checks")
    p.add_argument("--identity-b-tenant-marker", dest="identity_b_tenant_marker", default="", help="Tenant marker for Identity B in BOLA/BFLA checks")
    p.add_argument("--bola", action="store_true", help="Enable BOLA/IDOR and BFLA authorization scanner (adjacent-ID checks run even without identities)")
    p.add_argument("--access", dest="scan_access", action="store_true", default=True, help="Enable forwarding-header trust and SSRF canary checks (default: on, skipped in quick profile)")
    p.add_argument("--no-access", dest="scan_access", action="store_false", help="Disable forwarding-header trust and SSRF canary checks")
    p.add_argument("--cold-proof", dest="scan_cold_proof", action="store_true", default=True, help="Enable bounded unauthenticated cold-proof checks (robots/security chains, exposed file dirs, excessive data, metrics, error disclosure; default: on, skipped in quick profile)")
    p.add_argument("--no-cold-proof", dest="scan_cold_proof", action="store_false", help="Disable cold-proof checks")
    p.add_argument("--business-logic", dest="scan_business_logic", action="store_true", help="Enable business-logic checks (coupon reuse, negative values, price/total tampering, mass assignment, stateful cart differential under --authorized + disposable session; state-changing, opt-in)")
    p.add_argument("--hypothesis-max", dest="hypothesis_max", type=_int_range(1, 100000, "--hypothesis-max"), default=250, help="Cap on tracked planner hypotheses (default: 250)")
    p.add_argument("--budget-requests", dest="hypothesis_request_budget", type=_int_range(0, 10000000, "--budget-requests"), default=0, help="Hard HTTP request cap enforced in the HTTP layer incl. discovery (0 = unlimited); external tools/browser capture disabled while set")
    p.add_argument("--budget-discovery-requests", dest="budget_discovery_requests", type=_int_range(0, 10000000, "--budget-discovery-requests"), default=0, help="Hard discovery sub-cap within --budget-requests (0 = global cap only)")
    p.add_argument("--budget-seconds", dest="hypothesis_time_budget_seconds", type=_float_range(0.0, 86400.0, "--budget-seconds"), default=0.0, help="Hard HTTP time cap in seconds enforced in the HTTP layer (0 = unlimited)")
    p.add_argument("--chain-executor", dest="chain_executor", action="store_true", help="Enable stateful leaked-creds -> login -> authenticated re-crawl -> authz chain executor (dry-run plan only unless --chain-execute)")
    p.add_argument("--counterfactual", dest="counterfactual", action="store_true", help="Enable twin-calibrated counterfactual authorization experiments over a disposable identity universe (dry-run plan only unless --counterfactual-execute; without --counterfactual-spec the universe is auto-discovered from the OpenAPI spec / captured session and manufactured)")
    p.add_argument("--counterfactual-execute", dest="counterfactual_execute", action="store_true", help="Execute counterfactual probes; requires --authorized and --live-allowlist/--scope-hosts plus active-probe approval (read GET/HEAD; multi-operation write/delete only on disposable objects with verified rollback; hard budget, kill switch, audit)")
    p.add_argument("--counterfactual-spec", dest="counterfactual_spec", default="", help="JSON spec file for counterfactual experiments: identities by session source (identity_a/identity_b/anonymous, never credentials) and disposable canary objects (private twin/shared/public/deleted)")
    p.add_argument("--counterfactual-budget", dest="counterfactual_budget", type=_int_range(1, 100000, "--counterfactual-budget"), default=None, help="Probe budget across counterfactual experiments; unset = base 24 scaled by the auto-discovery lane to the priced modelled universe up to --counterfactual-budget-ceiling, any explicit value is a hard cap")
    p.add_argument("--counterfactual-budget-ceiling", dest="counterfactual_budget_ceiling", type=_int_range(1, 100000, "--counterfactual-budget-ceiling"), default=96, help="Hard ceiling for adaptive counterfactual budget scaling (default: 96; set equal to --counterfactual-budget to pin a flat cap)")
    p.add_argument("--no-counterfactual-severity-probe", dest="counterfactual_severity_probe", action="store_false", default=True, help="Do not spend one extra anonymous probe after a stranger-confirmed counterfactual leak to split stranger vs anonymous severity")
    p.add_argument("--no-counterfactual-auto", dest="counterfactual_auto", action="store_false", default=True, help="Disable counterfactual universe auto-discovery (require an explicit --counterfactual-spec)")
    p.add_argument("--counterfactual-max-resources", dest="counterfactual_max_resources", type=_int_range(1, 20, "--counterfactual-max-resources"), default=2, help="Owned-object resources modelled/manufactured per auto-discovery run (default: 2)")
    p.add_argument("--no-counterfactual-live-recon", dest="counterfactual_live_recon", action="store_false", default=True, help="Disable live recon auto-discovery (shell/JS/catalog/content/OpenAPI walk inside the counterfactual budget+rails) when the captured surface cannot build a universe")
    p.add_argument("--counterfactual-corpus", dest="counterfactual_corpus_paths", action="append", default=[], metavar="PATH", help="Opt-in provided experiment/authorization-test snapshot corpus or bundle JSON file for offline counterfactual analysis (Wave 40 D4 corpus discovery over experiment snapshots + activity aggregates and snapshot differential in app.counterfactual_diff, corpus-seeded offline, aggregates provided data never VERIFIED, session/secret fingerprints hashed only; repeatable; target optional; no target/network contact or probes; live proof stays in --counterfactual-execute)")
    p.add_argument("--chain-execute", dest="chain_execute", action="store_true", help="Execute chain steps; requires --authorized and --live-allowlist/--scope-hosts plus state-changing approval")
    p.add_argument("--steering-file", dest="steering_file", default="", help="Steering directives JSON (MCP steer_scan; tighten-only budgets/approvals/skip/prioritise)")
    p.add_argument("--no-planner", dest="no_planner", action="store_true", help="Disable the deterministic hypothesis planner")
    p.add_argument("--voi-planner", dest="voi_planner", action="store_true", help="Price hypotheses by value of information (expected verified value per expected request, Bayesian per-family posteriors updated on confirm/refute, marginal-value stop) instead of static priority when ordering scanners and selecting under --budget-requests")
    p.add_argument("--voi-threshold", dest="voi_marginal_threshold", type=_float_range(0.0, 1.0, "--voi-threshold"), default=0.0015, help="VOI marginal-value floor: stop selecting hypotheses below this expected verified value per request (default: 0.0015)")
    p.add_argument("--no-specialists", dest="no_specialists", action="store_true", help="Disable specialist lane dispatch")
    p.add_argument("--lane-budgets", dest="specialist_lane_budgets", default="", help="Per-lane planned-request budgets, e.g. auth=100,api=50")
    p.add_argument("--graph-db", dest="graph_db_path", default="", help="Persist asset/exploration graph to this SQLite path")
    p.add_argument("--lease-db", dest="lease_db_path", default="", help="Persist leased objective queue to this SQLite path (resumable)")
    p.add_argument("--lease-seconds", dest="lease_seconds", type=_float_range(0.0, 86400.0, "--lease-seconds", lo_exclusive=True), default=300.0, help="Objective lease duration in seconds (default: 300)")
    p.add_argument("--graphql", action="store_true", help="Enable GraphQL schema and authorization auditor")
    p.add_argument("--auth-flow", dest="auth_flow", action="store_true", default=None, help="Cold auth-flow bootstrap: discover register/login, register disposable accounts, obtain tokens, run BOLA/SQLi/mass-assignment proofs (requires --authorized, or a supplied distinct identity A+B pair on a seeded+auth scan; default on when --bola/--api-security/--business-logic/--auth-session is enabled)")
    p.add_argument("--no-auth-flow", dest="auth_flow", action="store_false", help="Disable cold auth-flow disposable-account bootstrap")
    p.add_argument("--api-security", dest="scan_api_security", action="store_true", help="Enable API security scanner (excessive data exposure / BOPLA, rate-limit absence, login enumeration oracle, login rate-limit, RegexDoS timing and unauthorized password-change checks; active auth probes require --authorized or a supplied identity pair + auth lane, password change also needs test credentials + state-changing approval)")
    p.add_argument("--jwt", dest="scan_jwt", action="store_true", default=True, help="Enable JWT checks (default: on; alg=none replay needs --authorized)")
    p.add_argument("--no-jwt", dest="scan_jwt", action="store_false", help="Disable JWT checks")
    p.add_argument("--oauth", dest="scan_oauth", action="store_true", default=True, help="Enable OAuth/OIDC checks (default: on; redirect probe needs --authorized)")
    p.add_argument("--no-oauth", dest="scan_oauth", action="store_false", help="Disable OAuth/OIDC checks")
    p.add_argument("--auth-session", dest="scan_auth_session", action="store_true", help="Enable auth/session depth scanner (fixation, logout, reset, MFA, timing; active probes require --authorized)")
    p.add_argument("--auth-login-url", dest="auth_login_url", default="", help="Login endpoint URL for auth/session depth checks")
    p.add_argument("--auth-logout-url", dest="auth_logout_url", default="", help="Logout endpoint URL for logout-invalidation check")
    p.add_argument("--auth-reset-url", dest="auth_reset_url", default="", help="Password reset initiation endpoint URL")
    p.add_argument("--auth-reset-confirm-url", dest="auth_reset_confirm_url", default="", help="Password reset confirmation endpoint URL")
    p.add_argument("--auth-mfa-url", dest="auth_mfa_url", default="", help="MFA/OTP verification endpoint URL")
    p.add_argument("--auth-timing-url", dest="auth_timing_url", default="", help="Endpoint URL for account enumeration timing check")
    p.add_argument("--auth-test-user", dest="auth_test_username", default="", help="Test account username/email for auth/session checks")
    p.add_argument("--auth-test-password", dest="auth_test_password", default="", help="Test account password for auth/session checks (never serialized)")
    p.add_argument("--auth-mfa-pending-cookie", dest="auth_mfa_pending_cookie", default="", help="Pre-MFA session cookie for step-skip check (never serialized)")
    p.add_argument("--auth-mfa-pending-token", dest="auth_mfa_pending_token", default="", help="Pre-MFA bearer token for step-skip check (never serialized)")
    p.add_argument("--auth-timing-samples", dest="auth_timing_samples", type=_int_range(4, 20, "--auth-timing-samples"), default=8, help="Paired samples per group for timing enumeration (4-20, default: 8)")
    p.add_argument("--auth-timing-min-delta-ms", dest="auth_timing_min_delta_ms", type=_float_range(1.0, 10000.0, "--auth-timing-min-delta-ms"), default=40.0, help="Minimum median delta (ms) for timing enumeration (default: 40.0)")
    p.add_argument("--engagement-db", dest="engagement_db_path", default="", help="Engagement-memory SQLite path (default: history dir)")
    p.add_argument("--no-engagement-memory", dest="engagement_memory", action="store_false", default=True, help="Do not record this run in per-target engagement memory")
    p.add_argument("--llm", "--llmapp", dest="llmapp", action="store_true", help="Enable AI/LLM prompt injection canary scanner")
    p.add_argument("--mcp-target", dest="mcptarget", action="store_true", help="Enable MCP target auditor")
    p.add_argument("--authorized", action="store_true", help="Explicit target authorization scope for active modules")
    p.add_argument("--mode", choices=["scanner", "redteam", "audit", "simulate"], default="scanner", help="Toolkit mode: scanner (default), redteam, audit, simulate")
    p.add_argument("--redteam", action="store_true", help="Opt-in authorized red-team module pack (requires --authorized and state-changing approval)")
    p.add_argument("--universal-input", dest="universal_input_file", default="", help="JSON input for universal lanes (access_context, network_graph, network, network_ad, ad_graph, dns, logs)")
    p.add_argument("--snapshot-dir", dest="snapshot_dir", default="", help="Provided filesystem snapshot for audit/post-exploitation analysis")
    p.add_argument("--scope-hosts", dest="scope_hosts", default="", help="Comma-separated in-scope hosts for universal lanes")
    p.add_argument("--audit-log", dest="audit_log_path", default="", help="Append-only audit log JSONL path for universal lanes")
    p.add_argument("--kill-switch-file", dest="kill_switch_file", default="", help="Presence of this file engages the kill switch")
    p.add_argument("--kill-switch", dest="kill_switch", action="store_true", help="Engage kill switch immediately")
    p.add_argument("--beacon-count", dest="beacon_count", type=_int_range(1, 10000, "--beacon-count"), default=5, help="Loopback beacon simulation count")
    p.add_argument("--beacon-interval", dest="beacon_interval", type=_float_range(0.0, 3600.0, "--beacon-interval"), default=0.05, help="Loopback beacon interval seconds")
    p.add_argument("--beacon-jitter", dest="beacon_jitter", type=_float_range(0.0, 1.0, "--beacon-jitter"), default=0.0, help="Loopback beacon jitter fraction")
    p.add_argument("--evasion-payload", dest="evasion_payload", default="", help="Benign payload for filter evasion variant testing")
    p.add_argument("--evasion-target", dest="evasion_target_url", default="", help="Operator's own fixture URL for evasion testing")
    p.add_argument("--live-redteam", dest="live_redteam", action="store_true", help="Enable live-execution red-team core (requires --redteam --authorized --live-allowlist; dry-run unless --live-execute)")
    p.add_argument("--live-execute", dest="live_execute", action="store_true", help="Actually execute live actions (default: dry-run plan only)")
    p.add_argument("--cleanup", dest="live_cleanup", action="store_true", help="Roll back registered live actions from the cleanup registry (DRY-RUN unless --live-execute: nothing is rolled back)")
    p.add_argument("--live-allowlist", dest="live_allowlist", default="", help="Comma-separated live target allowlist: hosts, *.domains, IPs, CIDRs, filesystem roots")
    p.add_argument("--live-root", dest="live_root", default="", help="Allowlisted filesystem root for live persistence/credential lanes")
    p.add_argument("--live-actions", dest="live_actions", default="", help="Comma list: session,privesc,credentials,persistence,lateral,c2,evasion")
    p.add_argument("--live-session", dest="live_session_type", choices=["local", "ssh", "winrm"], default="local", help="Live session transport")
    p.add_argument("--live-host", dest="live_host", default="", help="Allowlisted SSH/WinRM/lateral host")
    p.add_argument("--live-user", dest="live_user", default="", help="Live session user")
    p.add_argument("--live-ssh-port", dest="live_ssh_port", type=_int_range(1, 65535, "--live-ssh-port"), default=22, help="SSH port for live session/lateral")
    p.add_argument("--live-ssh-key", dest="live_ssh_key", default="", help="SSH private key path for live session/lateral")
    p.add_argument("--live-command", dest="live_command", default="", help="Command for live session / C2 task")
    p.add_argument("--live-persistence", dest="live_persistence_types", default="", help="Comma list: cron,systemd-user,shell-rc,authorized-keys")
    p.add_argument("--live-persistence-command", dest="live_persistence_command", default="", help="Command installed by persistence mechanisms")
    p.add_argument("--live-public-key", dest="live_public_key", default="", help="Public key for authorized-keys persistence")
    p.add_argument("--live-cleanup-registry", dest="live_cleanup_registry", default="", help="JSON cleanup registry path (inverse operations)")
    p.add_argument("--live-recording", dest="live_recording_path", default="", help="Session recording JSONL path")
    p.add_argument("--live-c2-host", dest="live_c2_host", default="127.0.0.1", help="Lab C2 listener host (loopback/private allowlisted only)")
    p.add_argument("--live-c2-port", dest="live_c2_port", type=_int_range(0, 65535, "--live-c2-port"), default=0, help="Lab C2 listener port (0 = ephemeral)")
    p.add_argument("--live-c2-agent-id", dest="live_c2_agent_id", default="lab-agent", help="Lab C2 agent id")
    p.add_argument("--live-cloud-target", dest="live_cloud_targets", action="append", default=[], metavar="URL", help="Authorized live cloud anonymous-exposure check target URL (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET, no credentials sent)")
    p.add_argument("--live-mobile-target", dest="live_mobile_targets", action="append", default=[], metavar="URL", help="Authorized live mobile app-domain URL for app-link verification checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET)")
    p.add_argument("--live-container-target", dest="live_container_targets", action="append", default=[], metavar="URL", help="Authorized live Docker/kubelet/registry/Kubernetes API base URL for anonymous-exposure checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET)")
    p.add_argument("--live-email-target", dest="live_email_targets", action="append", default=[], metavar="DOMAIN", help="Authorized live domain for email-security DNS/MTA-STS checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute)")
    p.add_argument("--live-smtp-target", dest="live_smtp_targets", action="append", default=[], metavar="HOST[:PORT]", help="Authorized live SMTP target for read-only banner/EHLO/STARTTLS checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; never sends mail)")
    p.add_argument("--live-osint-target", dest="live_osint_targets", action="append", default=[], metavar="DOMAIN", help="Authorized live domain for OSINT-defense DNS/CT checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute)")
    p.add_argument("--live-ct-endpoint", dest="live_ct_endpoint", default="", metavar="URL", help="Allowlisted CT JSON endpoint base URL for --live-osint-target (no query string; domain appended as path segment)")
    p.add_argument("--live-crypto-tls-target", dest="live_crypto_tls_targets", action="append", default=[], metavar="URL", help="Authorized live TLS endpoint URL for protocol/cipher/PQC/batch-GCD probing (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only TLS handshake)")
    p.add_argument("--live-identity-sso-target", dest="live_identity_sso_targets", action="append", default=[], metavar="URL", help="Authorized live IdP issuer/base URL for OIDC/SAML metadata discovery (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET, no credentials sent)")
    p.add_argument("--live-api-security-target", dest="live_api_security_targets", action="append", default=[], metavar="URL", help="Authorized live API base URL for schema/shadow discovery (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET, no credentials sent)")
    p.add_argument("--noise", dest="noise_profile", choices=["quiet", "normal", "loud"], default="normal", help="Noise profile: quiet (delay>=1s, 1 worker), normal, loud (higher concurrency cap); never loosens --delay")
    p.add_argument("--ua-rotation", dest="ua_rotation", action="store_true", help="Rotate User-Agent between requests (default: off, stable identity)")
    p.add_argument("--approval-policy", dest="approval_policy", default="", help="Approval policy per action class, e.g. 'active-probe=ask,state-changing=deny' (classes: passive, active-probe, state-changing; policies: auto, ask, deny)")
    p.add_argument("--approval-decider", dest="approval_decider", default="operator", help="Name recorded as decider on approval decisions")
    p.add_argument("--import", dest="import_files", action="append", default=[], metavar="FILE", help="Import recorded traffic (HAR or raw HTTP requests) as scan surface; repeatable")
    p.add_argument("--no-client-discovery", dest="scan_client_discovery", action="store_false", default=True, help="Disable client-side JS/source-map discovery")
    p.add_argument("--no-spa-catalog", dest="scan_spa_catalog", action="store_false", default=True, help="Disable authenticated SPA catalog/menu enumeration")
    p.add_argument("--no-dedup", action="store_true", help="Disable SimHash clustering deduplication")
    p.add_argument("--no-scope-path", dest="no_scope_path", action="store_true", help="Disable base-path scope containment: a directory-like target path (http://host/app/) normally scopes probing/crawling to that subtree instead of the origin root")
    p.add_argument("--feedback-profile", dest="feedback_profile", default="", help="Local false-positive feedback profile name")
    p.add_argument("--watch", action="store_true", help="Start continuous monitoring watch mode")
    p.add_argument("--watch-config", default="", help="Path to watch mode targets config file")
    p.add_argument("--intel-update", action="store_true", help="Fetch intel updates and update local intel DB")
    p.add_argument("--feedback-stats", action="store_true", help="Display local false-positive feedback statistics")
    p.add_argument("--dismiss", default="", help="Dismiss a rule ID or finding pattern locally")
    p.add_argument("--dismiss-target", default="", help="Target scope for dismissal (optional)")
    p.add_argument("--header", action="append", help="Custom request header (Format: 'Key: Value')")
    p.add_argument("--open", action="store_true", help="Automatically open generated HTML report in browser")
    p.add_argument("--intel-query", help="Query local vulnerability intelligence SQLite database and exit")
    p.add_argument("--json-stream", action="store_true", help="Stream real-time NDJSON events to stdout (agent-native)")
    p.add_argument("--stream-file", help="Write real-time NDJSON telemetry stream to file")
    p.add_argument("--diff", help="Compare current audit against previous recon_report.json baseline")
    p.add_argument("--retest", dest="retest_report", default="", help="Retest VERIFIED/LIKELY findings from a previous report JSON")
    p.add_argument("--allow-state-changing", dest="allow_state_changing", action="store_true", help="Explicitly opt in to retesting state-changing business-logic findings")
    p.add_argument("-q", "--quiet", action="store_true", help="Minimal output (agent/pipeline friendly)")
    p.add_argument("-v", "--verbose", action="store_true", help="Verbose real-time progress logging")
    return p


def run_wizard() -> int:
    """
    Interactive Terminal Wizard for human operators.
    Prompts for target, profile, tools, and report settings, then starts
    the scan.  Invalid answers are explained and re-prompted -- never
    silently replaced with a default the operator did not choose.
    """
    if not sys.stdin.isatty():
        print("[!] Error: Interactive wizard requires an interactive TTY terminal.", file=sys.stderr)
        print("    For headless/CI usage, provide a target URL: py -m app.main <target_url> [options]", file=sys.stderr)
        return 1

    print(_cyan(_BANNER))
    print(_bold(f"=== WebRipper Recon {'.'.join(__version__.split('.')[:2])} — Interactive Mission Setup ==="))
    print(_dim("Configure your security reconnaissance audit interactively.\n"))

    def _wizard_input(prompt: str, default: str = "") -> str:
        try:
            val = input(prompt).strip()
            return val if val else default
        except EOFError:
            print("\n[!] Setup aborted: EOF encountered on input.", file=sys.stderr)
            sys.exit(1)
        except KeyboardInterrupt:
            print("\n[!] Setup cancelled by operator.", file=sys.stderr)
            sys.exit(130)

    def _wizard_yes_no(prompt: str) -> bool:
        while True:
            answer = _wizard_input(_cyan(prompt), "y").lower()
            if answer in ("y", "yes"):
                return True
            if answer in ("n", "no"):
                return False
            print(_yellow(f"  Invalid answer {answer!r}: enter y or n "
                          "(press Enter for yes)."))

    # 1. Target URL
    target_url = ""
    while not target_url:
        target_input = _wizard_input(_bold(_cyan("[?] Target URL: ")))
        if not target_input:
            print(_yellow("  Invalid target: Target URL cannot be empty."))
            continue
        try:
            target_url = validate_target_url(target_input)
        except ValueError as exc:
            print(_yellow(f"  Invalid target: {exc}"))

    # 2. Profile
    print("\nSelect Audit Profile:")
    print("  [1] quick      - Fast passive audit (metadata, headers, secrets, TLS)")
    print("  [2] standard   - Standard comprehensive recon (crawl, CVEs, ports, canary probes) [DEFAULT]")
    print("  [3] aggressive - Deep full-surface inspection (subdomains, all canary probes, active audits)")
    profile_map = {"1": "quick", "2": "standard", "3": "aggressive",
                   "quick": "quick", "standard": "standard",
                   "aggressive": "aggressive"}
    profile = ""
    while not profile:
        prof_choice = _wizard_input(
            _cyan("[?] Profile [1/2/3] (default: 2): "), "2").lower()
        profile = profile_map.get(prof_choice, "")
        if not profile:
            print(_yellow(f"  Invalid profile {prof_choice!r}: enter 1, 2, "
                          "or 3 (press Enter for standard)."))

    # 3. Crawl Depth
    depth = 0
    while not depth:
        depth_in = _wizard_input(_cyan("[?] Crawl Depth [1-10] (default: 2): "), "2")
        if depth_in.isdigit() and 1 <= int(depth_in) <= 10:
            depth = int(depth_in)
        else:
            print(_yellow(f"  Invalid depth {depth_in!r}: enter a whole "
                          "number from 1 to 10 (press Enter for 2)."))

    # 4. Scenario Canary Probes
    enable_scenarios = _wizard_yes_no(
        "[?] Enable Bug Bounty Scenario Canary Probes? [Y/n]: ")

    # 5. External Tools
    enable_tools = _wizard_yes_no(
        "[?] Orchestrate installed external tools (nuclei, nmap)? [Y/n]: ")

    # 6. Auth Cookie
    cookie_in = _wizard_input(_cyan("[?] Session cookie for authenticated scanning (optional, press Enter to skip): "))

    # 7. Output Report
    out_report = ""
    while not out_report:
        candidate = _wizard_input(
            _cyan("[?] Output HTML Report path (default: report.html): "),
            "report.html")
        if os.path.isdir(candidate):
            print(_yellow(f"  Invalid output path {candidate!r}: that is "
                          "an existing directory; enter a file path."))
            continue
        out_report = candidate

    # 8. Auto-Open in Browser
    auto_open = _wizard_yes_no(
        "[?] Auto-open HTML report in web browser upon completion? [Y/n]: ")

    print(_green("\n[*] Mission configured successfully. Launching reconnaissance engine...\n"))

    # Synthesize CLI arguments and dispatch
    args = [
        target_url,
        "--profile", profile,
        "--depth", str(depth),
        "-o", out_report,
    ]
    if not enable_tools:
        args.append("--no-tools")
    if not enable_scenarios:
        args.append("--no-scenarios")
    if cookie_in:
        args.extend(["--cookie", cookie_in])
    if auto_open:
        args.append("--open")

    return run_cli(args)


def _handle_intel_query(query: str) -> int:
    """Execute SQLite FTS5 search across all intelligence datasets (Scenarios, Nuclei, PortSwigger, HackerOne, CISA KEV)."""
    from .intelligence.engine import ScenarioEngine
    engine = ScenarioEngine()
    print(_cyan(f"\n[*] Querying Security Intelligence Database (30,000+ entries) for: '{query}'\n"))

    scenarios = engine.search(query, limit=5)
    nuclei_templates = engine.search_nuclei(query, limit=5)
    portswigger = engine.search_portswigger(query, limit=3)
    h1_reports = engine.search_hackerone(query, limit=5)
    cisa_kevs = engine.search_cisa_kev(query, limit=5)

    total_found = len(scenarios) + len(nuclei_templates) + len(portswigger) + len(h1_reports) + len(cisa_kevs)
    if total_found == 0:
        print(_yellow(f"No intelligence entries matched query '{query}'."))
        return 0

    # 1. Scenarios
    if scenarios:
        print(_bold(_green(f"=== Curated Scenario Canary Recipes ({len(scenarios)}) ===")))
        for idx, sc in enumerate(scenarios, 1):
            print(_bold(f"  [{idx}] {sc.title} ({sc.id})"))
            print(f"      {_cyan('Tech:')} {', '.join(sc.tech_stack)} | {_cyan('Vector:')} {sc.cvss_vector} | {_cyan('CWE:')} {sc.cwe}")
            if sc.bounty_reference:
                print(f"      {_dim('Reference:')} {sc.bounty_reference}")
            print(f"      {_dim('Insight:')} {sc.author_insight}")
            print(f"      {_dim('Probe:')} {sc.probe_method} {sc.probe_path}")
            print()

    # 2. Nuclei Community Templates
    if nuclei_templates:
        print(_bold(_green(f"=== Nuclei Community Template Signatures ({len(nuclei_templates)}) ===")))
        for idx, nuc in enumerate(nuclei_templates, 1):
            sev_color = _red if nuc['severity'] in ('critical', 'high') else _yellow
            print(_bold(f"  [{idx}] {nuc['name']} ({nuc['id']}) - {sev_color(nuc['severity'].upper())}"))
            print(f"      {_cyan('Probe:')} {nuc['method']} {nuc['path']} | {_cyan('Matcher:')} {nuc['matcher'][:80]}")
            if nuc['cwe']:
                print(f"      {_cyan('CWE:')} {nuc['cwe']} | {_cyan('CVSS:')} {nuc['cvss']}")
            if nuc['description']:
                print(f"      {_dim('Description:')} {nuc['description'][:150]}")
            print()

    # 3. PortSwigger Web Security Research
    if portswigger:
        print(_bold(_yellow(f"=== PortSwigger Web Security Research ({len(portswigger)}) ===")))
        for idx, ps in enumerate(portswigger, 1):
            print(_bold(f"  [{idx}] {ps['title']} ({ps['id']})"))
            print(f"      {_cyan('Category:')} {ps['category']} | {_cyan('CWE:')} {ps['cwe']} | {_cyan('Vector:')} {ps['cvss_vector']}")
            print(f"      {_dim('Attack:')} {ps['attack_vector']}")
            print(f"      {_dim('Impact:')} {ps['impact']} ({ps['author_reference']})")
            print()

    # 4. HackerOne Disclosures
    if h1_reports:
        print(_bold(_cyan(f"=== Real-World HackerOne Disclosed Reports ({len(h1_reports)}) ===")))
        for idx, h1 in enumerate(h1_reports, 1):
            payout = f"${h1['bounty']:,.0f}" if h1['bounty'] > 0 else "Disclosed / VDP"
            print(_bold(f"  [{idx}] {h1['title']}"))
            print(f"      {_cyan('Program:')} {h1['program']} | {_green('Bounty:')} {payout} | {_cyan('Type:')} {h1['vuln_type']} | {_cyan('CWE:')} {h1['cwe']}")
            print(f"      {_dim('Link:')} https://{h1['link']}")
            print()

    # 5. CISA Known Exploited Vulnerabilities
    if cisa_kevs:
        print(_bold(_red(f"=== CISA Known Exploited Vulnerabilities (KEV) ({len(cisa_kevs)}) ===")))
        for idx, kev in enumerate(cisa_kevs, 1):
            print(_bold(f"  [{idx}] {kev['cve_id']}: {kev['vuln_name']}"))
            print(f"      {_cyan('Vendor/Product:')} {kev['vendor']} {kev['product']} | {_cyan('CWE:')} {kev['cwes']} | {_cyan('Added:')} {kev['date_added']}")
            print(f"      {_dim('Description:')} {kev['short_description']}")
            print(f"      {_yellow('Required Action:')} {kev['required_action']}")
            print()

    return 0


def _run_intel_update() -> dict:
    """Invoke intelligence DB updater with graceful fallback across updater signatures."""
    from .intelligence import updater as _updater
    fn = getattr(_updater, "run_intel_update", None) or _updater.update_intel
    return fn()


def _print_intel_update_summary(res: dict) -> None:
    """Report per-source update outcome (fallback sources stay visible)."""
    print(_green(f"[*] Intel DB updated successfully (Version {res.get('version', '')})."))
    for name, report in (res.get("sources") or {}).items():
        line = (f"    {name}: {report.get('status')} "
                f"({report.get('records_processed', 0):,} records)")
        if report.get("error"):
            line += f" — {report['error']}"
        for extra in ("removed_stale", "pruned_stale", "parse_failures"):
            if report.get(extra):
                line += f"; {extra}={report[extra]:,}"
        snapshot = report.get("snapshot") or {}
        if snapshot.get("status") == "written":
            line += (f"; cisa_kev.json snapshot synced "
                     f"({snapshot.get('count', 0):,} entries, "
                     f"catalog {snapshot.get('catalog_version') or '?'})")
        elif snapshot.get("status") == "write_failed":
            line += f"; cisa_kev.json snapshot write failed — {snapshot.get('error')}"
        print(line)
    counts = res.get("table_counts") or {}
    if counts:
        print("    " + ", ".join(f"{tbl}: {count:,}" for tbl, count in counts.items()))


def _resolve_feedback_db_path(feedback_profile: str = "") -> Optional[str]:
    """Delegate feedback profile DB path resolution to worker helper."""
    from .worker import _resolve_feedback_db_path as _worker_resolve_fb
    return _worker_resolve_fb(feedback_profile)


def _handle_intel_subcommand(subargs: List[str]) -> int:
    """Handle `webripper intel <update|feedback-stats|dismiss>` subcommands."""
    subcmd = subargs[0] if subargs else ""
    if subcmd == "update":
        if len(subargs) > 1 and not any(a.startswith("-") for a in subargs[1:]):
            print(_red(f"Error: Unexpected argument(s) for intel update: "
                       f"{' '.join(subargs[1:])}"), file=sys.stderr)
            return 1
        if len(subargs) > 1 and any(a.startswith("-") for a in subargs[1:]):
            from .intelligence.updater import main_update_cli
            return main_update_cli(subargs[1:])
        res = _run_intel_update()
        _print_intel_update_summary(res)
        return 0
    if subcmd == "feedback-stats":
        fp = ReconArgumentParser(
            prog="WebRipperRecon intel feedback-stats",
            description="Display local false-positive feedback statistics",
        )
        fp.add_argument(
            "--feedback-profile",
            dest="feedback_profile",
            default="",
            help="Local false-positive feedback profile name",
        )
        f_opts = fp.parse_args(subargs[1:])
        fb_db = _resolve_feedback_db_path(getattr(f_opts, "feedback_profile", ""))
        from .intelligence.feedback import get_feedback_stats
        stats = get_feedback_stats(db_path=fb_db) if fb_db else get_feedback_stats()
        print(_cyan("\n[*] Local False-Positive Feedback Statistics:"))
        print(f"    Total rules dismissed: {stats.get('total_dismissals', 0)}")
        print(f"    Target scopes: {len(stats.get('by_target', {}))}")
        return 0
    if subcmd == "dismiss":
        dp = ReconArgumentParser(prog="WebRipperRecon intel dismiss", description="Dismiss a finding pattern locally")
        dp.add_argument("rule_id", nargs="?", default="", help="Rule ID or finding title/pattern to dismiss")
        dp.add_argument("--target", default="", help="Optional target scope")
        dp.add_argument(
            "--action",
            default="suppress",
            choices=["suppress", "dismiss", "downrank"],
            help="Suppression action",
        )
        dp.add_argument("--rationale", default="Manual operator dismissal", help="Reason for dismissal")
        dp.add_argument("--pattern-type", dest="pattern_type", default="*", help="Pattern type (default: *)")
        dp.add_argument(
            "--feedback-profile",
            dest="feedback_profile",
            default="",
            help="Local false-positive feedback profile name",
        )
        d_opts = dp.parse_args(subargs[1:])
        if not d_opts.rule_id:
            print(_red("Error: rule_id required: webripper intel dismiss <rule_id>"), file=sys.stderr)
            return 1
        from .intelligence.feedback import dismiss_finding
        action_val = "suppress" if d_opts.action == "dismiss" else d_opts.action
        fb_db = _resolve_feedback_db_path(getattr(d_opts, "feedback_profile", ""))
        dismiss_kwargs = dict(
            pattern_type=d_opts.pattern_type,
            target=d_opts.target,
            rule_id=d_opts.rule_id,
            action=action_val,
            rationale=d_opts.rationale,
        )
        if fb_db:
            dismiss_kwargs["db_path"] = fb_db
        dismiss_finding(**dismiss_kwargs)
        print(_green(f"[*] Rule '{d_opts.rule_id}' dismissed locally."))
        return 0

    if subcmd == "verify":
        vp = ReconArgumentParser(
            prog="WebRipperRecon intel verify",
            description="Verify local intel DB integrity and freshness (offline, read-only)",
        )
        vp.add_argument("--db", default=None, help="Custom path to intel.db SQLite database")
        vp.add_argument("--json", action="store_true", help="Emit machine-readable JSON result")
        vp.add_argument("--deep", action="store_true",
                        help="Full SQLite integrity_check instead of quick_check")
        vp.add_argument("--max-age-days", type=int, default=14,
                        help="Maximum intel age in days before it counts as stale (default: 14)")
        v_opts = vp.parse_args(subargs[1:])
        from .intelligence.updater import verify_intel_db
        result = verify_intel_db(db_path=v_opts.db, max_age_days=v_opts.max_age_days,
                                 deep=v_opts.deep)
        stale = bool(result.get("freshness", {}).get("stale"))
        if v_opts.json:
            print(json.dumps(result, indent=2, default=str))
        else:
            status = "OK" if result["ok"] and not stale else "PROBLEMS FOUND"
            print(_cyan(f"\n[*] Intel DB verification: {status}"))
            print(f"    Database: {result['database_path']}")
            for tbl, count in result.get("counts", {}).items():
                print(f"      - {tbl}: {count:,}")
            for entry in result.get("issues", []):
                print(f"    [{entry['severity']}] {entry['check']}: {entry['message']}")
            if not result.get("issues"):
                print("    No integrity or freshness issues.")
        return 0 if result["ok"] and not stale else 1

    print(_red("Error: Unknown intel subcommand. Expected one of: update, feedback-stats, dismiss, verify"), file=sys.stderr)
    return 1


def _build_retest_parser() -> argparse.ArgumentParser:
    rp = ReconArgumentParser(
        prog="WebRipperRecon retest",
        description="Retest VERIFIED/LIKELY findings from a previous report JSON",
    )
    rp.add_argument("report", help="Path to previous recon/CLI report JSON")
    rp.add_argument("--url", default="", help="Optional target URL (must match report origin unless --include-external)")
    rp.add_argument("-o", "--output", default="", help="Output path for retest JSON report")
    rp.add_argument("--json", dest="json_output", default="", help="Output path for retest JSON report")
    rp.add_argument("--out-dir", dest="out_dir", default="", help="Output directory for retest_report.json")
    rp.add_argument("--delay", type=_float_range(0.0, 3600.0, "--delay"), default=0.0, help="Polite delay between requests in seconds, 0-3600 (default: 0.0)")
    rp.add_argument("--timeout", type=_int_range(1, 3600, "--timeout"), default=30, help="Per-request timeout in seconds, 1-3600 (default: 30)")
    rp.add_argument("--proxy", default="", help="HTTP/HTTPS proxy URL")
    rp.add_argument("--user-agent", dest="user_agent", default="", help="Custom User-Agent header string")
    rp.add_argument("--cookie", default="", help="Cookie header value")
    rp.add_argument("--custom-cookies", dest="custom_cookies", default="", help="Additional custom cookies string")
    rp.add_argument("--token", default="", help="Bearer authorization token")
    rp.add_argument("--header", action="append", help="Custom request header (Format: 'Key: Value')")
    rp.add_argument("--include-external", dest="include_external", action="store_true", help="Allow cross-origin target or finding URLs")
    rp.add_argument("--allow-state-changing", dest="allow_state_changing", action="store_true", help="Explicitly opt in to retesting state-changing business-logic findings")
    rp.add_argument("--identity-a-cookie", default="", help="Identity A cookie for dual-identity BOLA retest replay")
    rp.add_argument("--identity-b-cookie", default="", help="Identity B cookie for dual-identity BOLA retest replay")
    rp.add_argument("--identity-a-token", default="", help="Identity A bearer token for dual-identity retest replay")
    rp.add_argument("--identity-b-token", default="", help="Identity B bearer token for dual-identity retest replay")
    rp.add_argument("--identity-a-tenant-marker", dest="identity_a_tenant_marker", default="", help="Tenant marker for Identity A in retest replay")
    rp.add_argument("-q", "--quiet", action="store_true", help="Minimal output")
    rp.add_argument("-v", "--verbose", action="store_true", help="Verbose progress logging")
    return rp


def _execute_retest(report_path: str, opts: Any) -> int:
    """Execute per-finding retest and print/save results.

    Exit codes: 0 = no still-present findings, 1 = error, 2 = still-present findings remain.
    """
    import json as json_mod
    from .retest import retest_report

    retest_errors: List[str] = []
    if getattr(opts, "quiet", False) and getattr(opts, "verbose", False):
        retest_errors.append("--quiet and --verbose cannot be combined")
    _check_input_file(retest_errors, "retest report", report_path)
    _check_output_file(retest_errors, "--json", getattr(opts, "json_output", ""))
    if getattr(opts, "output", "") and os.path.isdir(str(opts.output)):
        retest_errors.append(f"-o/--output path {opts.output} is an existing "
                             "directory; expected a file path")
    _check_output_dir(retest_errors, "--out-dir", getattr(opts, "out_dir", ""))
    try:
        _parse_headers(getattr(opts, "header", None))
    except ValueError as exc:
        retest_errors.append(str(exc))
    if getattr(opts, "proxy", ""):
        try:
            opts.proxy = _validate_proxy_url(opts.proxy)
        except ValueError as exc:
            retest_errors.append(str(exc))
    for raw in (getattr(opts, "url", ""), getattr(opts, "target", ""),
                getattr(opts, "target_flag", "")):
        if raw:
            try:
                validate_target_url(raw, label="--url")
            except ValueError as exc:
                retest_errors.append(str(exc))
    if retest_errors:
        return _print_cli_errors(retest_errors)

    settings_kwargs: Dict[str, Any] = dict(
        url=getattr(opts, "url", "") or getattr(opts, "target", "") or getattr(opts, "target_flag", "") or "",
        timeout=getattr(opts, "timeout", 30) or 30,
        delay=float(getattr(opts, "delay", 0.0) or 0.0),
        proxy=getattr(opts, "proxy", "") or "",
        include_external=bool(getattr(opts, "include_external", False)),
        same_origin_only=not bool(getattr(opts, "include_external", False)),
        auth_cookie=getattr(opts, "cookie", "") or "",
        custom_cookies=getattr(opts, "custom_cookies", "") or "",
        auth_token=getattr(opts, "token", "") or "",
        custom_headers=_parse_headers(getattr(opts, "header", None)),
        identity_a_cookie=getattr(opts, "identity_a_cookie", "") or getattr(opts, "cookie", "") or "",
        identity_b_cookie=getattr(opts, "identity_b_cookie", "") or "",
        identity_a_token=getattr(opts, "identity_a_token", "") or getattr(opts, "token", "") or "",
        identity_b_token=getattr(opts, "identity_b_token", "") or "",
        identity_a_tenant_marker=getattr(opts, "identity_a_tenant_marker", "") or "",
    )
    if getattr(opts, "user_agent", ""):
        settings_kwargs["user_agent"] = opts.user_agent
    settings = RipperSettings(**settings_kwargs)
    quiet = bool(getattr(opts, "quiet", False))
    verbose = bool(getattr(opts, "verbose", False))

    def _on_prog(ev: Any) -> None:
        if quiet:
            return
        if ev.event_type == EventType.PHASE_CHANGE:
            print(f"\n{_bold(_cyan(f'[{ev.phase}]'))} {ev.message}")
        elif verbose and ev.event_type == EventType.LOG:
            print(f"  {_dim(ev.message)}")

    try:
        retest_data = retest_report(
            report_path,
            settings=settings,
            allow_state_changing=bool(getattr(opts, "allow_state_changing", False)),
            progress_callback=_on_prog,
        )
    except (FileNotFoundError, ValueError, json_mod.JSONDecodeError) as exc:
        print(_red(f"Retest error: {_redact_message(exc)}"), file=sys.stderr)
        return 1
    except Exception as exc:
        print(_red(f"Retest error: {_redact_message(exc)}"), file=sys.stderr)
        return 1

    out_path = getattr(opts, "json_output", "") or getattr(opts, "output", "") or ""
    if not out_path:
        out_dir = getattr(opts, "out_dir", "") or os.path.dirname(os.path.abspath(report_path)) or os.getcwd()
        out_path = os.path.join(out_dir, "retest_report.json")
    try:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            json_mod.dump(retest_data, fh, indent=2, default=str)
    except OSError as exc:
        print(_red(f"Could not write retest report to {out_path}: {exc}"), file=sys.stderr)
        return 1

    summary = retest_data["summary"]
    if not quiet:
        print(_bold(_cyan("\n=== Retest Summary ===")))
        print(f"  Source:       {retest_data['source_report']}")
        print(f"  Target:       {retest_data['target']}")
        print(f"  Eligible:     {summary['eligible']} (skipped {summary['skipped_low_confidence']} low-confidence)")
        if summary["skipped_state_changing"]:
            print(f"  Skipped SC:   {summary['skipped_state_changing']} state-changing (use --allow-state-changing to opt in)")
        if summary["skipped_out_of_scope"]:
            print(f"  Out of scope: {summary['skipped_out_of_scope']}")
        print(f"  {_red('Still-present: ' + str(summary['still_present']))}  "
              f"{_green('Fixed: ' + str(summary['fixed']))}  "
              f"{_yellow('Inconclusive: ' + str(summary['inconclusive']))}")
        for r in retest_data["results"]:
            st = r["status"]
            color_fn = _red if st == "still-present" else (_green if st == "fixed" else _yellow)
            print(f"    {color_fn(f'[{st.upper()}]')} {r['title']} ({r['reason']})")
        print(f"  Report:       {_green(os.path.abspath(out_path))}")

    return 2 if summary["still_present"] > 0 else 0




def _execute_history(args: List[str]) -> int:
    """Show per-target engagement-memory history and latest diff."""
    import json as json_mod
    hp = ReconArgumentParser(prog="WebRipperRecon history",
                             description="Show engagement-memory run history")
    hp.add_argument("target", nargs="?", default="", help="Target URL (omit for all targets)")
    hp.add_argument("--limit", type=_int_range(1, 10000, "--limit"), default=20, help="Max runs to show, 1-10000 (default: 20)")
    hp.add_argument("--engagement-db", dest="engagement_db_path", default="",
                    help="Engagement-memory SQLite path")
    hp.add_argument("--json", dest="json_output", action="store_true",
                    help="Print JSON instead of text")
    opts = hp.parse_args(args)
    if opts.engagement_db_path and not os.path.isfile(opts.engagement_db_path):
        kind = "is a directory, not a file" \
            if os.path.isdir(opts.engagement_db_path) else "does not exist"
        print(_red(f"Error: --engagement-db {opts.engagement_db_path} {kind}"),
              file=sys.stderr)
        return 1
    from .engagement import EngagementStore
    store = EngagementStore(opts.engagement_db_path or None)
    runs = store.history(opts.target, limit=opts.limit)
    latest = store.diff_latest(opts.target) if opts.target else None
    trend = store.trend(opts.target, limit=opts.limit) if opts.target else None
    if opts.json_output:
        print(json_mod.dumps({"runs": runs, "latest_diff": latest,
                              "trend": trend}, indent=2, default=str))
        return 0
    if not runs:
        print("No engagement-memory runs recorded"
              + (f" for {_redact_url_for_display(opts.target)}"
                 if opts.target else "") + ".")
        return 0
    print(_bold(_cyan("=== Engagement Memory ===")))
    for run in runs:
        print(f"  #{run['id']}  {run['recorded_at']}  {run['target_url']}  "
              f"findings={run['finding_count']} surface={run['surface_count']} "
              f"hypotheses={run['hypothesis_count']}")
    if latest:
        d = latest["diff"]["summary"]
        print(f"  Latest diff: {d['new']} new, {d['fixed']} fixed, "
              f"{d['persisting']} persisting, {d['new_surface']} new surface, "
              f"{d.get('escalated', 0)} escalated, "
              f"{d['hypothesis_outcome_changes']} hypothesis outcome change(s)")
        if trend and trend.get("available"):
            weights = " -> ".join(str(r["risk_weight"])
                                   for r in trend["runs"])
            print(f"  Trend: {trend['direction']} "
                  f"(risk weight {weights})")
        for f in latest["diff"]["new_findings"]:
            print(f"    {_red('[NEW]')} {f.get('title')} ({f.get('url')})")
        for f in latest["diff"]["fixed_findings"]:
            print(f"    {_green('[FIXED]')} {f.get('title')} ({f.get('url')})")
    return 0

def _approval_prompt(action_class: str, action_name: str) -> bool:
    """Interactive CLI approval prompt; non-TTY stdin fails closed."""
    try:
        if not sys.stdin or not sys.stdin.isatty():
            return False
    except Exception:
        return False
    answer = input(
        f"Approve {action_class} actions (first: {action_name})? [y/N] "
    ).strip().lower()
    return answer in ("y", "yes")


def _execute_import(args: List[str]) -> int:
    """Import HAR/raw traffic files and print/write the redacted surface."""
    import json as json_mod
    ip = ReconArgumentParser(prog="WebRipperRecon import",
                             description="Import HAR or raw HTTP traffic as scan surface")
    ip.add_argument("files", nargs="+", help="HAR (.har/.json) or raw HTTP request files")
    ip.add_argument("-o", "--output", default="", help="Write imported surface JSON here")
    ip.add_argument("--json", dest="as_json", action="store_true", help="Print JSON")
    opts = ip.parse_args(args)
    import_errors: List[str] = []
    for path in opts.files:
        _check_input_file(import_errors, "import", path)
    _check_output_file(import_errors, "-o/--output", opts.output)
    if import_errors:
        return _print_cli_errors(import_errors)
    from .traffic_import import import_traffic_files
    surface = import_traffic_files(opts.files)
    data = surface.to_dict()
    if opts.output:
        os.makedirs(os.path.dirname(os.path.abspath(opts.output)), exist_ok=True)
        with open(opts.output, "w", encoding="utf-8") as fh:
            json_mod.dump(data, fh, indent=2, default=str)
    if opts.as_json:
        print(json_mod.dumps(data, indent=2, default=str))
    else:
        summary = data["summary"]
        print(_bold(_cyan("=== Imported Traffic Surface ===")))
        print(f"  Exchanges: {summary['exchanges']}  Endpoints: {summary['endpoints']}  "
              f"Forms: {summary['forms']}  Auth-bearing: {summary['auth_bearing_exchanges']}")
        print(f"  Hosts: {', '.join(summary['hosts']) or '-'}")
        for ep in data["endpoints"][:50]:
            params = f" params={','.join(ep['params'])}" if ep["params"] else ""
            print(f"    {ep['method']} {ep['url']}{params}")
        for err in summary["errors"]:
            print(_yellow(f"  Notice: {err}"), file=sys.stderr)
        if opts.output:
            print(f"  Surface: {_green(os.path.abspath(opts.output))}")
    return 1 if summary_errors(data) and not data["exchanges"] else 0


def summary_errors(data: dict) -> list:
    return (data.get("summary") or {}).get("errors") or []


def _execute_proxy(args: List[str]) -> int:
    """Run the local recording proxy until Ctrl-C or --max-requests."""
    import asyncio
    import json as json_mod
    pp = ReconArgumentParser(prog="WebRipperRecon proxy",
                             description="Local recording HTTP proxy (redacted ledger)")
    pp.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    pp.add_argument("--port", type=_int_range(0, 65535, "--port"), default=8899, help="Bind port, 0-65535 (default: 8899; 0 = ephemeral)")
    pp.add_argument("-o", "--output", default="", help="Write recorded surface+ledger JSON here on exit")
    pp.add_argument("--max-requests", dest="max_requests", type=_int_range(0, 1000000, "--max-requests"), default=0,
                    help="Stop after N recorded requests (0 = until Ctrl-C)")
    pp.add_argument("--allow-non-loopback", dest="allow_non_loopback",
                    action="store_true",
                    help="Allow binding a non-loopback interface (open proxy risk)")
    pp.add_argument("-q", "--quiet", action="store_true", help="Minimal output")
    opts = pp.parse_args(args)
    proxy_errors: List[str] = []
    if not str(opts.host or "").strip() or any(
            c.isspace() for c in str(opts.host)):
        proxy_errors.append(f"Invalid --host {opts.host!r}: expected a "
                            "hostname or IP address")
    _check_output_file(proxy_errors, "-o/--output", opts.output)
    if proxy_errors:
        return _print_cli_errors(proxy_errors)
    from .recording_proxy import RecordingProxy
    try:
        proxy = RecordingProxy(
            host=opts.host, port=opts.port,
            allow_non_loopback=opts.allow_non_loopback,
            max_requests=opts.max_requests)
    except ValueError as exc:
        print(_red(f"Proxy error: {exc}"), file=sys.stderr)
        return 1
    if not opts.quiet:
        print(_cyan(f"Recording proxy on http://{opts.host}:{opts.port} "
                    "(credentials redacted; Ctrl-C to stop)"))
    try:
        asyncio.run(proxy.serve_until_done())
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        print(_red(f"Proxy error: could not bind {opts.host}:{opts.port}: "
                   f"{exc.strerror or exc}"), file=sys.stderr)
        return 1
    data = proxy.to_dict()
    if opts.output:
        os.makedirs(os.path.dirname(os.path.abspath(opts.output)), exist_ok=True)
        with open(opts.output, "w", encoding="utf-8") as fh:
            json_mod.dump(data, fh, indent=2, default=str)
    if not opts.quiet:
        summary = data["surface"]["summary"]
        print(f"Recorded {summary['exchanges']} exchange(s), "
              f"{summary['endpoints']} endpoint(s).")
        if opts.output:
            print(f"  Output: {_green(os.path.abspath(opts.output))}")
    return 0




def _guarded_subcommand(name: str, fn: Callable[[], int]) -> int:
    """Run a subcommand; report failures cleanly instead of a traceback."""
    try:
        return fn()
    except (SystemExit, KeyboardInterrupt):
        raise
    except Exception as exc:
        print(_red(f"Error: {name}: {_redact_message(exc)}"),
              file=sys.stderr)
        return 1


def _handle_checks_subcommand(subargs: List[str]) -> int:
    """Handle `webripper checks list [--lane X]` (check catalog, Wave 0)."""
    import argparse as _argparse

    class _ChecksParser(_argparse.ArgumentParser):
        def error(self, message: str):  # CLI convention: errors exit 1
            self.print_usage(sys.stderr)
            sys.stderr.write(f"{self.prog}: error: {message}\n")
            sys.exit(1)

    parser = _ChecksParser(prog="webripper checks")
    subs = parser.add_subparsers(dest="checks_command",
                                 parser_class=_ChecksParser)
    list_parser = subs.add_parser(
        "list", help="List catalog checks (stable IDs per lane)")
    list_parser.add_argument(
        "--lane", default="",
        help="Only list checks for this specialist lane id")
    try:
        opts = parser.parse_args(subargs)
    except SystemExit as exc:
        return int(exc.code or 0)
    if opts.checks_command != "list":
        parser.print_help(sys.stderr)
        return 1
    lane = (opts.lane or "").strip().lower()
    from .check_catalog import format_checks_list, list_checks
    if lane and not list_checks(lane):
        print(_red(f"Error: No catalog checks for lane '{lane}'"),
              file=sys.stderr)
        return 1
    print(format_checks_list(lane or None))
    return 0

def _handle_opplan_subcommand(subargs: List[str]) -> int:
    """Handle `webripper opplan validate|run PLAN.json [--execute]`.

    Plan file: {"name", "budget", "fail_fast", "sandbox": {allowlist,
    jail_root, timeout_seconds, ...}, "tasks": [{id, deps, priority,
    cost, command: [argv...]}]}.  Dry-run is the default: validate and
    print the deterministic order.  --execute runs command tasks
    through the execution sandbox (allowlist from the plan file; an
    empty allowlist denies everything).  Tasks without a command
    cannot execute from the CLI and fail closed.
    """
    import argparse as _argparse
    import json as _json

    class _OpplanParser(_argparse.ArgumentParser):
        def error(self, message: str):  # CLI convention: errors exit 1
            self.print_usage(sys.stderr)
            sys.stderr.write(f"{self.prog}: error: {message}\n")
            sys.exit(1)

    parser = _OpplanParser(prog="webripper opplan")
    subs = parser.add_subparsers(dest="opplan_command",
                                 parser_class=_OpplanParser)
    for name, help_text in (
            ("validate", "Validate a plan file and print execution order"),
            ("run", "Run a plan file (dry-run unless --execute)")):
        sub = subs.add_parser(name, help=help_text)
        sub.add_argument("plan_file", help="Path to OPPLAN JSON file")
        sub.add_argument("--json", action="store_true",
                         help="Emit machine-readable JSON")
        if name == "run":
            sub.add_argument("--execute", action="store_true",
                             help="Actually execute command tasks through "
                                  "the sandbox (default: dry-run)")
            sub.add_argument("--ledger-out", default="",
                             help="Write the hash-chained ledger JSONL here")
            sub.add_argument("--audit-out", default="",
                             help="Append sandbox audit JSONL here")
    try:
        opts = parser.parse_args(subargs)
    except SystemExit as exc:
        return int(exc.code or 0)
    if opts.opplan_command not in ("validate", "run"):
        parser.print_help(sys.stderr)
        return 1
    try:
        with open(opts.plan_file, "r", encoding="utf-8") as fh:
            data = _json.load(fh)
    except (OSError, ValueError) as exc:
        print(_red(f"Error: cannot read plan file: {exc}"), file=sys.stderr)
        return 1
    if not isinstance(data, dict):
        print(_red("Error: plan file must contain a JSON object"),
              file=sys.stderr)
        return 1

    from .opplan import OpPlan, OpPlanError, sandbox_command_handler
    from .sandbox import Sandbox, SandboxPolicy
    from .universal import KillSwitch

    try:
        plan = OpPlan.from_dict(data, kill_switch=KillSwitch())
    except (OpPlanError, ValueError, TypeError) as exc:
        print(_red(f"Error: invalid plan: {exc}"), file=sys.stderr)
        return 1
    errors = plan.validate()
    if errors:
        if opts.json:
            print(_json.dumps({"valid": False, "errors": errors}, indent=2))
        else:
            for err in errors:
                print(_red(f"Error: {err}"), file=sys.stderr)
        return 1
    order = plan.order()
    if opts.opplan_command == "validate":
        if opts.json:
            print(_json.dumps({"valid": True, "plan": plan.name,
                               "order": order,
                               "budget": plan.budget.to_dict()}, indent=2))
        else:
            print(f"OPPLAN '{plan.name}' valid: {len(order)} task(s)")
            for i, tid in enumerate(order, 1):
                task = plan.tasks[tid]
                deps = f" (after {', '.join(task.deps)})" if task.deps else ""
                print(f"  {i}. {tid}{deps}")
        return 0

    execute = bool(opts.execute)
    if execute:
        no_command = [tid for tid in order if not plan.tasks[tid].command]
        if no_command:
            print(_red("Error: --execute needs a command argv on every "
                       f"task; missing on: {', '.join(no_command)}"),
                  file=sys.stderr)
            return 1
    policy = SandboxPolicy.from_dict(data.get("sandbox") or {})
    sandbox = Sandbox(policy, dry_run=not execute,
                      audit_path=opts.audit_out,
                      kill_switch=KillSwitch())
    result = plan.run(sandbox_command_handler(sandbox),
                      dry_run=not execute)
    if opts.ledger_out:
        with open(opts.ledger_out, "w", encoding="utf-8") as fh:
            fh.write(plan.export_ledger_jsonl())
    if opts.json:
        print(_json.dumps(result.to_dict(), indent=2, default=str))
    else:
        mode = "EXECUTED" if execute else "DRY-RUN (nothing ran; --execute to run)"
        print(f"OPPLAN '{plan.name}' {mode}")
        for tid in order:
            print(f"  {tid}: {result.states.get(tid, 'pending')}")
        if result.halted_reason:
            print(_red(f"  halted: {result.halted_reason}"))
    if not execute:
        return 0
    return 0 if result.ok else 1


def run_cli(args: Optional[List[str]] = None) -> int:
    """
    Run CLI scan. Returns semantic exit code:
      0 = Clean scan (no high/critical findings, normal execution)
      1 = Fatal error / configuration failure
      2 = Security findings discovered (CRITICAL or HIGH severity)
      3 = Target unreachable (connection refused, host down, DNS error)
      4 = Rate-limited by target (429 Too Many Requests)
      5 = Target blocked audit via WAF / Security Gateway (403 Cloudflare/Akamai)
      6 = Candidate reconciliation queue incomplete (not a clean result)
    """
    # 0. Subcommand dispatch BEFORE root parser.parse_args().  Subcommand
    # failures are reported as a clean error + exit 1, never a traceback.
    raw_args = list(args) if args is not None else list(sys.argv[1:])
    _subcommands = {
        "intel": _handle_intel_subcommand,
        "history": _execute_history,
        "plan": _handle_plan_subcommand,
        "skills": _handle_skills_subcommand,
        "import": _execute_import,
        "proxy": _execute_proxy,
        "checks": _handle_checks_subcommand,
        "opplan": _handle_opplan_subcommand,
    }
    if raw_args and raw_args[0] == "watch":
        from .watch.engine import run_watch_cli
        return run_watch_cli(raw_args[1:])
    if raw_args and raw_args[0] == "retest":
        rp = _build_retest_parser()
        r_opts = rp.parse_args(raw_args[1:])
        return _guarded_subcommand(
            "retest", lambda: _execute_retest(r_opts.report, r_opts))
    if raw_args and raw_args[0] in _subcommands:
        handler = _subcommands[raw_args[0]]
        return _guarded_subcommand(raw_args[0],
                                   lambda: handler(raw_args[1:]))

    parser = build_parser()
    opts = parser.parse_args(args)

    # 0.01 Validate everything up front: conflicts, value lists, and
    # missing-file preflight fail before any mode runs or scan starts.
    validation_errors = _validate_root_opts(opts)
    if validation_errors:
        return _print_cli_errors(validation_errors)

    # 0.02 --list-skills flag
    if getattr(opts, "list_skills", False):
        skills_args = ["list"]
        if getattr(opts, "skills_dir", ""):
            skills_args.extend(["--dir", opts.skills_dir])
        return _handle_skills_subcommand(skills_args)

    # 0.03 --plan flag on root parser
    if getattr(opts, "plan_file", ""):
        return _execute_plan_file(opts.plan_file, overrides=opts)

    # 0.05 --retest flag on root parser
    if getattr(opts, "retest_report", ""):
        return _execute_retest(opts.retest_report, opts)

    # 0.1 MCP server mode requested
    if getattr(opts, "mcp", False):
        from .mcp.server import run_mcp_server
        return run_mcp_server()

    if getattr(opts, "watch", False):
        from .watch.engine import build_watch_parser, run_watch_cli
        watch_args: List[str] = []
        watch_target = opts.target or opts.url or opts.target_flag or ""
        if watch_target:
            watch_args.append(watch_target)
        if getattr(opts, "watch_config", ""):
            watch_args.extend(["--config", opts.watch_config])
        if getattr(opts, "profile", ""):
            watch_args.extend(["--profile", opts.profile])
        if getattr(opts, "out_dir", ""):
            watch_args.extend(["--output-dir", opts.out_dir])
        if getattr(opts, "quiet", False):
            watch_args.append("--quiet")
        try:
            watch_opts_supported = set(build_watch_parser()._option_string_actions.keys())
        except Exception:
            watch_opts_supported = set()
        if getattr(opts, "authorized", False):
            if "--authorized" in watch_opts_supported:
                watch_args.append("--authorized")
            elif "--no-auth-check" in watch_opts_supported:
                watch_args.append("--no-auth-check")
        if getattr(opts, "depth", None) is not None and "--depth" in watch_opts_supported:
            watch_args.extend(["--depth", str(opts.depth)])
        if getattr(opts, "diff", "") and "--baseline" in watch_opts_supported:
            watch_args.extend(["--baseline", opts.diff])
        return run_watch_cli(watch_args)

    if getattr(opts, "intel_update", False):
        res = _run_intel_update()
        _print_intel_update_summary(res)
        return 0

    if getattr(opts, "feedback_stats", False):
        from .intelligence.feedback import get_feedback_stats
        fb_db = _resolve_feedback_db_path(getattr(opts, "feedback_profile", ""))
        stats = get_feedback_stats(db_path=fb_db) if fb_db else get_feedback_stats()
        print(_cyan("\n[*] Local False-Positive Feedback Statistics:"))
        print(f"    Total rules dismissed: {stats.get('total_dismissals', 0)}")
        print(f"    Target scopes: {len(stats.get('by_target', {}))}")
        return 0

    if getattr(opts, "dismiss", ""):
        from .intelligence.feedback import dismiss_finding
        fb_db = _resolve_feedback_db_path(getattr(opts, "feedback_profile", ""))
        dismiss_kwargs = dict(
            pattern_type="*",
            target=getattr(opts, "dismiss_target", ""),
            rule_id=opts.dismiss,
            rationale="Operator CLI dismissal",
        )
        if fb_db:
            dismiss_kwargs["db_path"] = fb_db
        dismiss_finding(**dismiss_kwargs)
        print(_green(f"[*] Rule '{opts.dismiss}' dismissed locally."))
        return 0

    # 1. Wizard mode requested
    if opts.wizard:
        return run_wizard()

    # 2. Intelligence query requested
    if opts.intel_query:
        return _handle_intel_query(opts.intel_query)

    # 3. Suppress decorative banners and stdout text when streaming ndjson
    if opts.json_stream:
        opts.quiet = True

    # 3.5 Specialist-only modes: provided-data lanes need no target URL.
    # Multiple specialist inputs (or white-box + specialist) run combined;
    # previously only the first matching lane ran and the rest were
    # silently ignored.
    primary_url = opts.target or opts.url or opts.target_flag or ""
    if not primary_url and not opts.urls:
        _lanes = _specialist_only_lanes(opts)
        if len(_lanes) > 1 or (_lanes and getattr(opts, "whitebox_source_dir", "")):
            return _execute_combined_specialists_only(opts, _lanes)
        if len(_lanes) == 1 and (
                _lanes[0] in ("cloud", "network_ad", "crypto_tls",
                              "identity_sso", "host_endpoint",
                              "cicd_pipeline", "api_security",
                              "saas_posture", "iac", "sast_whitebox",
                              "network_infra", "detection_soc", "binary_malware",
                              "backup_resilience", "ai_llm_mcp", "voip_uc",
                              "counterfactual")
                or (_lanes[0] == "container_k8s"
                    and getattr(opts, "container_image_paths", None))
                or (_lanes[0] == "mobile"
                    and getattr(opts, "live_mobile_targets", None))
                or (_lanes[0] == "container_k8s"
                    and getattr(opts, "live_container_targets", None))
                or (_lanes[0] == "email_security"
                    and (getattr(opts, "live_email_targets", None)
                         or getattr(opts, "live_smtp_targets", None)))
                or (_lanes[0] == "osint_defense"
                    and getattr(opts, "live_osint_targets", None))):
            # mobile/container with only provided data keep their
            # dedicated executors below; live targets route here so the
            # rails + report section are shared.
            return _execute_specialist_only(opts, _lanes[0])
    if getattr(opts, "whitebox_source_dir", "") and not primary_url and not opts.urls:
        return _execute_whitebox_only(opts)

    # 3.6 Mobile-only mode: an offline Android/iOS artifact needs no target URL.
    if getattr(opts, "mobile_artifact", "") and not primary_url and not opts.urls:
        return _execute_mobile_only(opts)
    # 3.6 Supply-chain-only mode: a local manifest/lockfile directory needs no target URL.
    if getattr(opts, "supply_chain_dir", "") and not primary_url and not opts.urls:
        return _execute_supply_chain_only(opts)
    # 3.7 Forensics-only mode: provided logs/artifacts need no target URL.
    if getattr(opts, "forensics_paths", []) and not primary_url and not opts.urls:
        return _execute_forensics_only(opts)

    # 3.7 Wireless-only mode: provided captures/configs need no target URL.
    if getattr(opts, "wireless_paths", []) and not primary_url and not opts.urls:
        return _execute_wireless_only(opts)
    # 3.8 OSINT-defense-only mode: provided artifacts need no target URL.
    if getattr(opts, "osint_defense_paths", []) and not primary_url and not opts.urls:
        return _execute_osint_defense_only(opts)
    # 3.8 Physical-only mode: provided hardware exports need no target URL.
    if getattr(opts, "physical_paths", []) and not primary_url and not opts.urls:
        return _execute_physical_only(opts)
    # 3.8 Privacy-only mode: provided datasets/pages/policies need no target.
    if getattr(opts, "privacy_paths", []) and not primary_url and not opts.urls:
        return _execute_privacy_only(opts)

    # 3.9 Web3-only mode: provided contract/wallet/RPC data needs no target.
    if getattr(opts, "web3_paths", []) and not primary_url and not opts.urls:
        return _execute_web3_only(opts)
    # Database-only mode: provided DB config/scan/log/backup data needs no target.
    if getattr(opts, "database_paths", []) and not primary_url and not opts.urls:
        return _execute_database_only(opts)
    # 3.8 Email/messaging-only mode: provided mail/chat data needs no target.
    if getattr(opts, "email_security_paths", []) and not primary_url and not opts.urls:
        return _execute_email_security_only(opts)

    # 3.7 Container/K8s-only mode: local container/Kubernetes configs need no target.
    if getattr(opts, "container_k8s_dir", "") and not primary_url and not opts.urls:
        return _execute_container_k8s_only(opts)

    # 3.8 IoT/OT-only mode: provided firmware/config artifacts need no target.
    if getattr(opts, "iot_ot_paths", []) and not primary_url and not opts.urls:
        return _execute_iot_ot_only(opts)

    # 4. Target resolution: validate and normalise every target before
    # scanning any of them (a bad line in --urls fails the whole run).
    if not primary_url and not opts.urls:
        # If no arguments provided in CLI invocation, guide user to wizard
        if not args:
            return run_wizard()
        print(_red("Error: Target URL or --urls file required"), file=sys.stderr)
        parser.print_help(sys.stderr)
        return 1

    targets = []
    target_errors: List[str] = []
    if primary_url:
        try:
            targets.append(validate_target_url(primary_url))
        except ValueError as exc:
            target_errors.append(str(exc))
    if opts.urls:
        try:
            with open(opts.urls, "r", encoding="utf-8") as f:
                for lineno, line in enumerate(f, 1):
                    entry = line.strip()
                    if not entry or entry.startswith("#"):
                        continue
                    try:
                        targets.append(validate_target_url(
                            entry, label=f"target in {opts.urls} line {lineno}"))
                    except ValueError as exc:
                        target_errors.append(str(exc))
        except OSError as e:
            print(_red(f"Error reading {opts.urls}: {e}"), file=sys.stderr)
            return 1
    if target_errors:
        return _print_cli_errors(target_errors)

    if not opts.quiet:
        print(_cyan(_BANNER))

    # Deduplicate while preserving order
    seen_targets = set()
    unique_targets = []
    for t in targets:
        if t not in seen_targets:
            seen_targets.add(t)
            unique_targets.append(t)
    targets = unique_targets

    if not targets:
        print(_red("Error: No valid targets found to scan."), file=sys.stderr)
        return 1

    worst_exit_code = 0
    _EXIT_CODE_PRIORITY = {2: 60, 3: 50, 5: 40, 4: 30, 6: 20, 1: 10, 0: 0}

    # One seeded-run state for the whole --urls loop: shared crawl
    # surface, scanner memo/candidate caches and origin-passive dedup
    # across targets (fresh worker per target would reset them).
    seeded_state = None
    if len(targets) > 1:
        from .perf_cache import SeededRunState
        seeded_state = SeededRunState()

    for i, url in enumerate(targets, 1):
        if len(targets) > 1 and not opts.quiet:
            print(_bold(f"\n{'='*60}"))
            print(_bold(f"  Target {i}/{len(targets)}: {_redact_url_for_display(url)}"))
            print(_bold(f"{'='*60}"))

        exit_code = _scan_target(url, opts, target_index=i, total_targets=len(targets), seeded_state=seeded_state)
        # Prioritize non-zero exit codes: 2 (Critical/High) > 3 (Unreachable) > 5 (WAF) > 4 (RateLimit) > 1 (Error) > 0
        if _EXIT_CODE_PRIORITY.get(exit_code, 0) > _EXIT_CODE_PRIORITY.get(worst_exit_code, 0):
            worst_exit_code = exit_code

    return worst_exit_code


def _handle_diff(
    current_findings: List[Finding],
    baseline_path: str,
    asset_dir: str,
    quiet: bool = False,
    emit_fn: Optional[Any] = None,
) -> dict:
    """
    Compare current scan findings against a previous recon_report.json baseline.
    Identifies new findings (regressions), resolved findings (fixed), and persisting findings.
    Writes recon_diff.json to asset_dir and returns diff summary.
    """
    import json as json_mod

    diff_result = {
        "baseline_file": baseline_path,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "summary": {"new": 0, "resolved": 0, "persisting": 0},
        "new_findings": [],
        "resolved_findings": [],
        "persisting_findings": [],
    }

    if not os.path.exists(baseline_path):
        if not quiet:
            print(_yellow(f"\n[!] Diff Warning: Baseline file not found: {baseline_path}"))
        return diff_result

    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            base_data = json_mod.load(f)
    except Exception as e:
        if not quiet:
            print(_yellow(f"\n[!] Diff Warning: Could not parse baseline JSON: {e}"))
        return diff_result

    raw_base_findings: List[Any] = []
    if isinstance(base_data, dict):
        top_findings = base_data.get("findings")
        if isinstance(top_findings, list) and top_findings:
            raw_base_findings = top_findings
        elif isinstance(base_data.get("scans"), list):
            for sr in base_data["scans"]:
                if isinstance(sr, dict) and isinstance(sr.get("findings"), list):
                    raw_base_findings.extend(sr["findings"])
    elif isinstance(base_data, list):
        raw_base_findings = base_data

    def _finding_key(item) -> tuple:
        if isinstance(item, Finding):
            loc = (item.url or item.file_path or "").strip()
            param = str((item.metadata or {}).get("parameter", "") or "").strip()
            return (item.category.strip().lower(), item.title.strip().lower(), loc, param)
        elif isinstance(item, dict):
            loc = str(item.get("url") or item.get("file_path") or "").strip()
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            param = str(item.get("parameter") or meta.get("parameter") or "").strip()
            return (
                str(item.get("category", "") or "").strip().lower(),
                str(item.get("title", "") or "").strip().lower(),
                loc,
                param,
            )
        return ("", "", "", "")

    def _secondary_key(item) -> tuple:
        if isinstance(item, Finding):
            return (
                int(getattr(item, "line_number", 0) or 0),
                str(getattr(item, "evidence", "") or "").strip()[:120],
                str(getattr(item, "description", "") or "").strip()[:120],
            )
        if isinstance(item, dict):
            return (
                int(item.get("line_number") or 0),
                str(item.get("evidence") or "").strip()[:120],
                str(item.get("description") or "").strip()[:120],
            )
        return (0, "", "")

    def _serialize_curr(cf: Finding) -> dict:
        return {
            "severity": cf.severity.value if hasattr(cf.severity, "value") else str(cf.severity),
            "category": cf.category,
            "title": cf.title,
            "description": cf.description,
        }

    def _serialize_base(bf: Any) -> dict:
        if isinstance(bf, dict):
            return {
                "severity": bf.get("severity", "INFO"),
                "category": bf.get("category", ""),
                "title": bf.get("title", ""),
                "description": bf.get("description", ""),
            }
        sev = getattr(bf, "severity", "INFO")
        return {
            "severity": sev.value if hasattr(sev, "value") else str(sev),
            "category": getattr(bf, "category", ""),
            "title": getattr(bf, "title", ""),
            "description": getattr(bf, "description", ""),
        }

    base_buckets: dict[tuple, List[Any]] = {}
    for bf in raw_base_findings:
        k = _finding_key(bf)
        if k[:2] != ("", ""):
            base_buckets.setdefault(k, []).append(bf)

    curr_buckets: dict[tuple, List[Finding]] = {}
    for cf in current_findings:
        k = _finding_key(cf)
        if k[:2] != ("", ""):
            curr_buckets.setdefault(k, []).append(cf)

    all_keys = list(curr_buckets.keys()) + [k for k in base_buckets.keys() if k not in curr_buckets]
    for k in all_keys:
        b_list = base_buckets.get(k, [])
        c_list = curr_buckets.get(k, [])
        if not b_list:
            for cf in c_list:
                diff_result["new_findings"].append(_serialize_curr(cf))
        elif not c_list:
            for bf in b_list:
                diff_result["resolved_findings"].append(_serialize_base(bf))
        elif len(b_list) == 1 and len(c_list) == 1:
            diff_result["persisting_findings"].append(_serialize_curr(c_list[0]))
        else:
            b_sub_map: dict[tuple, List[Any]] = {}
            for bf in b_list:
                b_sub_map.setdefault(_secondary_key(bf), []).append(bf)
            c_sub_map: dict[tuple, List[Finding]] = {}
            for cf in c_list:
                c_sub_map.setdefault(_secondary_key(cf), []).append(cf)

            sec_keys = list(c_sub_map.keys()) + [sk for sk in b_sub_map.keys() if sk not in c_sub_map]
            for sk in sec_keys:
                b_sub = b_sub_map.get(sk, [])
                c_sub = c_sub_map.get(sk, [])
                paired = min(len(b_sub), len(c_sub))
                for i in range(paired):
                    diff_result["persisting_findings"].append(_serialize_curr(c_sub[i]))
                for cf in c_sub[paired:]:
                    diff_result["new_findings"].append(_serialize_curr(cf))
                for bf in b_sub[paired:]:
                    diff_result["resolved_findings"].append(_serialize_base(bf))

    diff_result["summary"] = {
        "new": len(diff_result["new_findings"]),
        "resolved": len(diff_result["resolved_findings"]),
        "persisting": len(diff_result["persisting_findings"]),
    }

    if not quiet:
        print(_bold(_cyan("\n=== Security Posture Diff vs Baseline ===")))
        print(f"  {_dim('Baseline:')} {baseline_path}")
        new_cnt = diff_result["summary"]["new"]
        res_cnt = diff_result["summary"]["resolved"]
        pers_cnt = diff_result["summary"]["persisting"]

        new_str = (
            _red(f"[+] New Vulnerabilities (Regressions): {new_cnt}")
            if new_cnt > 0
            else _green("[+] New Vulnerabilities: 0")
        )
        res_str = _green(f"[-] Remediated Vulnerabilities (Resolved): {res_cnt}")
        pers_str = _yellow(f"[=] Persisting Findings: {pers_cnt}")
        print(f"  {new_str}")
        print(f"  {res_str}")
        print(f"  {pers_str}")

        if new_cnt > 0:
            print(_bold(_red("\n  New Findings:")))
            for nf in diff_result["new_findings"][:10]:
                sev = nf["severity"]
                print(f"    {_red(f'+ [{sev}]')} {nf['title']} ({nf['category']})")

        if res_cnt > 0:
            print(_bold(_green("\n  Resolved Findings:")))
            for rf in diff_result["resolved_findings"][:10]:
                sev = rf["severity"]
                print(f"    {_green(f'- [{sev}]')} {rf['title']} ({rf['category']})")

    try:
        diff_out_path = os.path.join(asset_dir, "recon_diff.json")
        os.makedirs(asset_dir, exist_ok=True)
        with open(diff_out_path, "w", encoding="utf-8") as df:
            json_mod.dump(diff_result, df, indent=2, default=str)
        if not quiet:
            print(f"  Diff Report: {_green(os.path.abspath(diff_out_path))}")
    except Exception as e:
        if not quiet:
            print(_yellow(f"Could not save recon_diff.json: {e}"))

    if emit_fn:
        emit_fn({
            "event": "diff_completed",
            "baseline": baseline_path,
            "new": diff_result["summary"]["new"],
            "resolved": diff_result["summary"]["resolved"],
            "persisting": diff_result["summary"]["persisting"],
        })

    return diff_result


def _handle_plan_subcommand(subargs: List[str]) -> int:
    """Handle `plan validate <path>` and `plan run <path>` subcommands."""
    if not subargs:
        print(_red("Error: Expected plan subcommand: validate or run"), file=sys.stderr)
        return 1
    subcmd = subargs[0].lower()
    if subcmd == "validate":
        vp = ReconArgumentParser(prog="WebRipperRecon plan validate", description="Validate a YAML/JSON automation plan")
        vp.add_argument("plan_file", help="Path to YAML/JSON automation plan file")
        v_opts = vp.parse_args(subargs[1:])
        from .automation_plan import PlanValidationError, load_plan
        try:
            plan = load_plan(v_opts.plan_file)
        except (FileNotFoundError, PlanValidationError, OSError,
                ValueError) as exc:
            print(_red(_redact_message(exc)), file=sys.stderr)
            return 1
        print(_green(f"[*] Plan valid: {plan.name or os.path.basename(v_opts.plan_file)}"))
        print(f"    Target:   {plan.target}")
        print(f"    Profile:  {plan.profile}")
        if plan.scanners:
            print(f"    Scanners: {', '.join(plan.scanners)}")
        if plan.auth_context:
            print(f"    Auth:     {plan.auth_context}")
        if plan.outputs.formats:
            print(f"    Formats:  {', '.join(plan.outputs.formats)}")
        return 0
    if subcmd == "run":
        rp = ReconArgumentParser(prog="WebRipperRecon plan run", description="Run a YAML/JSON automation plan")
        rp.add_argument("plan_file", help="Path to YAML/JSON automation plan file")
        rp.add_argument("--resume", action="store_true", help="Resume an interrupted session")
        rp.add_argument("-q", "--quiet", action="store_true", help="Minimal output")
        rp.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
        r_opts = rp.parse_args(subargs[1:])
        if r_opts.quiet and r_opts.verbose:
            print(_red("Error: --quiet and --verbose cannot be combined"),
                  file=sys.stderr)
            return 1
        return _execute_plan_file(r_opts.plan_file, overrides=r_opts)

    print(_red(f"Error: Unknown plan subcommand '{subcmd}'. Expected: validate, run"), file=sys.stderr)
    return 1


def _execute_plan_file(plan_path: str, overrides: Optional[Any] = None) -> int:
    """Load, validate, and execute an automation plan file."""
    from .automation_plan import PlanValidationError, build_auth_manager, load_plan, plan_to_cli_args
    try:
        plan = load_plan(plan_path)
    except (FileNotFoundError, PlanValidationError, OSError,
            ValueError) as exc:
        print(_red(_redact_message(exc)), file=sys.stderr)
        return 1

    if overrides is not None:
        if getattr(overrides, "resume", False):
            plan.resume = True
        if getattr(overrides, "session_db", ""):
            plan.session_db = overrides.session_db
        if getattr(overrides, "session_id", ""):
            plan.session_id = overrides.session_id
        if getattr(overrides, "out_dir", ""):
            plan.outputs.out_dir = overrides.out_dir
        if getattr(overrides, "auth_context", ""):
            if overrides.auth_context not in plan.auth_contexts:
                print(
                    _red(f"Error: --auth-context '{overrides.auth_context}' not defined in plan"),
                    file=sys.stderr,
                )
                return 1
            plan.auth_context = overrides.auth_context

    cli_args = plan_to_cli_args(plan)
    if overrides is not None:
        if getattr(overrides, "quiet", False):
            cli_args.append("--quiet")
        if getattr(overrides, "verbose", False):
            cli_args.append("--verbose")

    parser = build_parser()
    try:
        plan_opts = parser.parse_args(cli_args)
    except SystemExit:
        print(_red("Error: plan contains values outside the accepted "
                   "CLI ranges (see above)"), file=sys.stderr)
        return 1
    if plan_opts.json_stream:
        plan_opts.quiet = True
    plan_errors = _validate_root_opts(plan_opts)
    if plan_errors:
        return _print_cli_errors(plan_errors)

    auth_mgr = build_auth_manager(plan)
    targets = [plan.target] + [t for t in plan.targets if t != plan.target]
    worst_exit_code = 0
    _EXIT_CODE_PRIORITY = {2: 60, 3: 50, 5: 40, 4: 30, 6: 20, 1: 10, 0: 0}
    seeded_state = None
    if len(targets) > 1:
        from .perf_cache import SeededRunState
        seeded_state = SeededRunState()
    for i, url in enumerate(targets, 1):
        rc = _scan_target(url, plan_opts, target_index=i, total_targets=len(targets), auth_manager=auth_mgr, seeded_state=seeded_state)
        if _EXIT_CODE_PRIORITY.get(rc, 0) > _EXIT_CODE_PRIORITY.get(worst_exit_code, 0):
            worst_exit_code = rc
    return worst_exit_code


def _handle_skills_subcommand(subargs: List[str]) -> int:
    """Handle `skills list [--dir PATH]` and `skills match [--dir PATH] --report PATH`."""
    import json as json_mod
    from .skill_packs import (
        SkillPackError,
        get_default_skill_packs_dir,
        load_skill_packs,
        match_skill_packs,
    )
    from .models import FileResult, RipReport

    subcmd = subargs[0].lower() if subargs else "list"
    if subcmd == "list":
        sp = ReconArgumentParser(prog="WebRipperRecon skills list", description="List markdown skill packs")
        sp.add_argument("--dir", dest="skills_dir", default="", help="Skill packs directory")
        sp.add_argument("--json", dest="as_json", action="store_true", help="Output as JSON")
        s_opts = sp.parse_args(subargs[1:])
        packs_dir = s_opts.skills_dir or get_default_skill_packs_dir()
        try:
            packs = load_skill_packs(packs_dir)
        except (FileNotFoundError, SkillPackError) as exc:
            print(_red(f"Skill packs error: {exc}"), file=sys.stderr)
            return 1
        if s_opts.as_json:
            print(json_mod.dumps([p.to_dict() for p in packs], indent=2))
            return 0
        print(_cyan(f"\n[*] Skill Packs ({len(packs)}) from {packs_dir}:\n"))
        for p in packs:
            sc_note = f" | enables: {', '.join(p.enable_scanners)}" if p.enable_scanners else ""
            print(f"  {_bold(p.name)} v{p.version} ({len(p.checks)} checks, {len(p.proof_requirements)} proof reqs{sc_note})")
            if p.description:
                print(f"      {_dim(p.description)}")
        return 0

    if subcmd == "match":
        mp = ReconArgumentParser(prog="WebRipperRecon skills match", description="Match skill packs to a saved report")
        mp.add_argument("--dir", dest="skills_dir", default="", help="Skill packs directory")
        mp.add_argument("--report", required=True, help="Path to recon/crawl JSON report")
        mp.add_argument("--json", dest="as_json", action="store_true", help="Output as JSON")
        m_opts = mp.parse_args(subargs[1:])
        packs_dir = m_opts.skills_dir or get_default_skill_packs_dir()
        try:
            packs = load_skill_packs(packs_dir)
            with open(m_opts.report, "r", encoding="utf-8") as fh:
                raw = json_mod.load(fh)
        except (FileNotFoundError, SkillPackError, OSError, json_mod.JSONDecodeError) as exc:
            print(_red(f"Skill match error: {exc}"), file=sys.stderr)
            return 1
        if not isinstance(raw, dict):
            print(_red("Skill match error: report must be a JSON object"),
                  file=sys.stderr)
            return 1
        crawl = raw.get("crawl") if isinstance(raw.get("crawl"), dict) else raw
        raw_files = crawl.get("files") or []
        if not isinstance(raw_files, list):
            print(_red("Skill match error: report 'files' must be a list"),
                  file=sys.stderr)
            return 1
        try:
            files = [
                FileResult(
                    url=str(f.get("url") or ""),
                    status=int(f.get("status") or 0),
                    size=int(f.get("size") or 0),
                    content_type=str(f.get("content_type") or ""),
                    local_path=str(f.get("local_path") or ""),
                    error=str(f.get("error") or ""),
                    response_headers=dict(f.get("response_headers") or {}),
                )
                for f in raw_files
                if isinstance(f, dict)
            ]
        except (TypeError, ValueError) as exc:
            print(_red(f"Skill match error: malformed report file entry: "
                       f"{exc}"), file=sys.stderr)
            return 1
        rip = RipReport(
            url=str(crawl.get("url") or raw.get("target") or ""),
            pages=list(crawl.get("pages") or []),
            files=files,
            captured_requests=list(crawl.get("captured_requests") or []),
        )
        matches = match_skill_packs(packs, rip)
        if m_opts.as_json:
            print(json_mod.dumps([m.to_dict() for m in matches], indent=2))
            return 0
        print(_cyan(f"\n[*] Matched Skill Packs ({len(matches)}):"))
        for m in matches:
            print(f"  {_bold(m.pack.name)} (score={m.score}) — {', '.join(m.reasons)}")
            if m.suggested_scanners:
                print(f"      suggested scanners: {', '.join(m.suggested_scanners)}")
        return 0

    print(_red(f"Error: Unknown skills subcommand '{subcmd}'. Expected: list, match"), file=sys.stderr)
    return 1


def _specialist_only_lanes(opts) -> List[str]:
    """Specialist lane ids with provided input on the CLI namespace.

    Supply chain counts only with a directory: bare ``--supply-chain``
    without a target has nothing to analyse and keeps the historical
    "target required" behaviour.
    """
    from .specialist_registry import provided_specialists

    lanes = []
    for module in provided_specialists(opts):
        if module.id == "supply_chain" and not (
                getattr(opts, "supply_chain_dir", "") or "").strip():
            continue
        if module.id == "api_security" and not (
                getattr(opts, "api_security_paths", None)
                or getattr(opts, "live_api_security_targets", None)):
            continue
        if module.id == "osint_defense" and not (
                getattr(opts, "osint_defense_paths", None)
                or getattr(opts, "live_osint_targets", None)):
            continue
        if module.id == "counterfactual" and not (
                (getattr(opts, "counterfactual_spec", "") or "").strip()
                or getattr(opts, "counterfactual_corpus_paths",
                           None)):
            # Bare --counterfactual auto-discovers its universe from the
            # target's OpenAPI/captured surface in the worker; the
            # target-less specialist path still needs an explicit spec.
            continue
        lanes.append(module.id)
    return lanes


def _specialist_settings(opts) -> RipperSettings:
    """Settings carrying every specialist input from the CLI namespace."""
    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        whitebox_source_dir=getattr(opts, "whitebox_source_dir", "") or "",
        mobile_artifact=getattr(opts, "mobile_artifact", "") or "",
        container_k8s_dir=getattr(opts, "container_k8s_dir", "") or "",
        forensics_paths=list(getattr(opts, "forensics_paths", []) or []),
        iot_ot_paths=list(getattr(opts, "iot_ot_paths", []) or []),
        wireless_paths=list(getattr(opts, "wireless_paths", []) or []),
        osint_defense_paths=list(getattr(opts, "osint_defense_paths", []) or []),
        osint_owned_domains=list(getattr(opts, "osint_owned_domains", []) or []),
        physical_paths=list(getattr(opts, "physical_paths", []) or []),
        privacy_paths=list(getattr(opts, "privacy_paths", []) or []),
        web3_paths=list(getattr(opts, "web3_paths", []) or []),
        database_paths=list(getattr(opts, "database_paths", []) or []),
        email_security_paths=list(
            getattr(opts, "email_security_paths", []) or []),
        cloud_paths=list(getattr(opts, "cloud_paths", []) or []),
        network_ad_paths=list(getattr(opts, "network_ad_paths", []) or []),
        crypto_tls_paths=list(getattr(opts, "crypto_tls_paths", []) or []),
        identity_sso_paths=list(getattr(opts, "identity_sso_paths", []) or []),
        host_endpoint_paths=list(getattr(opts, "host_endpoint_paths", []) or []),
        cicd_pipeline_paths=list(getattr(opts, "cicd_pipeline_paths", []) or []),
        api_security_paths=list(getattr(opts, "api_security_paths", []) or []),
        saas_posture_paths=list(getattr(opts, "saas_posture_paths", []) or []),
        iac_paths=list(getattr(opts, "iac_paths", []) or []),
        sast_whitebox_paths=list(
            getattr(opts, "sast_whitebox_paths", []) or []),
        include_test_fixtures=bool(
            getattr(opts, "include_test_fixtures", False)),
        network_infra_paths=list(getattr(opts, "network_infra_paths", []) or []),
        detection_soc_paths=list(getattr(opts, "detection_soc_paths", []) or []),
        binary_malware_paths=list(getattr(opts, "binary_malware_paths", []) or []),
        backup_resilience_paths=list(
            getattr(opts, "backup_resilience_paths", []) or []),
        ai_llm_mcp_paths=list(getattr(opts, "ai_llm_mcp_paths", []) or []),
        voip_uc_paths=list(getattr(opts, "voip_uc_paths", []) or []),
        cloud_ciem_paths=list(getattr(opts, "cloud_ciem_paths", []) or []),
        container_image_paths=list(getattr(opts, "container_image_paths", []) or []),
        scan_api_security=bool(getattr(opts, "scan_api_security", False)),
        scan_cold_proof=bool(getattr(opts, "scan_cold_proof", True)),
        scan_auth_flow=getattr(opts, "auth_flow", None) is not False,
        auth_flow_explicit=getattr(opts, "auth_flow", None) is True,
        scan_supply_chain=bool(getattr(opts, "scan_supply_chain", False))
        or bool((getattr(opts, "supply_chain_dir", "") or "").strip()),
        supply_chain_dir=getattr(opts, "supply_chain_dir", "") or "",
        supply_chain_sbom_format=getattr(
            opts, "supply_chain_sbom_format", "") or "",
        supply_chain_sbom_out=getattr(opts, "supply_chain_sbom_out", "") or "",
        supply_chain_registry_catalog=getattr(
            opts, "supply_chain_registry_catalog", "") or "",
        supply_chain_advisory_feed=getattr(
            opts, "supply_chain_advisory_feed", "") or "",
        supply_chain_source_dir=getattr(
            opts, "supply_chain_source_dir", "") or "",
        supply_chain_metadata=getattr(
            opts, "supply_chain_metadata", "") or "",
        authorized=bool(getattr(opts, "authorized", False)),
        live_execute=bool(getattr(opts, "live_execute", False)),
        live_allowlist=getattr(opts, "live_allowlist", "") or "",
        live_cloud_targets=list(getattr(opts, "live_cloud_targets", [])
                                or []),
        live_mobile_targets=list(getattr(opts, "live_mobile_targets", [])
                                 or []),
        live_container_targets=list(
            getattr(opts, "live_container_targets", []) or []),
        live_email_targets=list(getattr(opts, "live_email_targets", []) or []),
        live_smtp_targets=list(getattr(opts, "live_smtp_targets", []) or []),
        live_osint_targets=list(getattr(opts, "live_osint_targets", []) or []),
        live_ct_endpoint=getattr(opts, "live_ct_endpoint", "") or "",
        live_crypto_tls_targets=list(
            getattr(opts, "live_crypto_tls_targets", []) or []),
        live_identity_sso_targets=list(
            getattr(opts, "live_identity_sso_targets", []) or []),
        live_api_security_targets=list(
            getattr(opts, "live_api_security_targets", []) or []),
        approval_policy=getattr(opts, "approval_policy", "") or "",
        approval_decider=getattr(opts, "approval_decider", "operator")
        or "operator",
        audit_log_path=getattr(opts, "audit_log_path", "") or "",
        kill_switch_file=getattr(opts, "kill_switch_file", "") or "",
        kill_switch=bool(getattr(opts, "kill_switch", False)),
        counterfactual=bool(getattr(opts, "counterfactual", False)
                            or getattr(opts, "counterfactual_execute",
                                       False)
                            or getattr(opts, "counterfactual_spec", "")
                            or getattr(opts,
                                       "counterfactual_corpus_paths",
                                       None)),
        counterfactual_execute=bool(
            getattr(opts, "counterfactual_execute", False)),
        counterfactual_spec=getattr(opts, "counterfactual_spec", "") or "",
        counterfactual_budget=max(
            1, int(getattr(opts, "counterfactual_budget", None) or 24)),
        counterfactual_budget_explicit=(
            getattr(opts, "counterfactual_budget", None) is not None),
        counterfactual_budget_ceiling=max(
            1, int(getattr(opts, "counterfactual_budget_ceiling", 96)
                   or 96)),
        counterfactual_severity_probe=bool(
            getattr(opts, "counterfactual_severity_probe", True)),
        counterfactual_auto=bool(
            getattr(opts, "counterfactual_auto", True)),
        counterfactual_max_resources=max(
            1, int(getattr(opts, "counterfactual_max_resources", 2) or 2)),
        counterfactual_live_recon=bool(
            getattr(opts, "counterfactual_live_recon", True)),
        counterfactual_corpus_paths=list(
            getattr(opts, "counterfactual_corpus_paths", []) or []),
        scope_hosts=getattr(opts, "scope_hosts", "") or "",
        auth_cookie=getattr(opts, "cookie", "") or "",
        auth_token=getattr(opts, "token", "") or "",
        identity_a_cookie=getattr(opts, "identity_a_cookie", "")
        or getattr(opts, "cookie", "") or "",
        identity_a_token=getattr(opts, "identity_a_token", "") or "",
        identity_b_cookie=getattr(opts, "identity_b_cookie", "") or "",
        identity_b_token=getattr(opts, "identity_b_token", "") or "",
    )
    from .approvals import ApprovalGate
    settings._approval_gate = ApprovalGate(
        settings.approval_policy or None,
        prompt_fn=(_approval_prompt
                   if "ask" in (settings.approval_policy or "") else None),
        decider=settings.approval_decider)
    return settings


def _specialist_scanner(lane_id: str, rip_report, settings):
    """Instantiate the scanner wrapper for a specialist lane id."""
    if lane_id == "cloud":
        from .cloud import CloudScanner
        return CloudScanner(rip_report, settings)
    if lane_id == "mobile":
        from .mobile import MobileScanner
        return MobileScanner(rip_report, settings)
    if lane_id == "supply_chain":
        from .scanners.supply_chain import SupplyChainScanner
        return SupplyChainScanner(rip_report, settings)
    if lane_id == "network_ad":
        from .network_ad import NetworkAdScanner
        return NetworkAdScanner(rip_report, settings)
    if lane_id == "container_k8s":
        from .container_k8s import ContainerK8sScanner
        return ContainerK8sScanner(rip_report, settings)
    if lane_id == "crypto_tls":
        from .crypto_tls import CryptoTlsScanner
        return CryptoTlsScanner(rip_report, settings)
    if lane_id == "forensics":
        from .forensics import ForensicsScanner
        return ForensicsScanner(rip_report, settings)
    if lane_id == "iot_ot":
        from .iot_ot import IoTOtScanner
        return IoTOtScanner(rip_report, settings)
    if lane_id == "wireless":
        from .wireless import WirelessScanner
        return WirelessScanner(rip_report, settings)
    if lane_id == "osint_defense":
        from .osint_defense import OsintDefenseScanner
        return OsintDefenseScanner(rip_report, settings)
    if lane_id == "physical":
        from .physical import PhysicalScanner
        return PhysicalScanner(rip_report, settings)
    if lane_id == "privacy":
        from .privacy import PrivacyScanner
        return PrivacyScanner(rip_report, settings)
    if lane_id == "web3":
        from .web3 import Web3Scanner
        return Web3Scanner(rip_report, settings)
    if lane_id == "database":
        from .database import DatabaseScanner
        return DatabaseScanner(rip_report, settings)
    if lane_id == "email_security":
        from .email_security import EmailSecurityScanner
        return EmailSecurityScanner(rip_report, settings)
    if lane_id == "identity_sso":
        from .identity_sso import IdentitySsoScanner
        return IdentitySsoScanner(rip_report, settings)
    if lane_id == "host_endpoint":
        from .host_endpoint import HostEndpointScanner
        return HostEndpointScanner(rip_report, settings)
    if lane_id == "cicd_pipeline":
        from .cicd_pipeline import CicdPipelineScanner
        return CicdPipelineScanner(rip_report, settings)
    if lane_id == "api_security":
        from .api_security_lane import ApiSecurityLaneScanner
        return ApiSecurityLaneScanner(rip_report, settings)
    if lane_id == "saas_posture":
        from .saas_posture import SaasPostureScanner
        return SaasPostureScanner(rip_report, settings)
    if lane_id == "iac":
        from .iac import IacScanner
        return IacScanner(rip_report, settings)
    if lane_id == "sast_whitebox":
        from .sast_whitebox import SastWhiteboxScanner
        return SastWhiteboxScanner(rip_report, settings)
    if lane_id == "network_infra":
        from .network_infra import NetworkInfraScanner
        return NetworkInfraScanner(rip_report, settings)
    if lane_id == "detection_soc":
        from .detection_soc import DetectionSocScanner
        return DetectionSocScanner(rip_report, settings)
    if lane_id == "binary_malware":
        from .binary_malware import BinaryMalwareScanner
        return BinaryMalwareScanner(rip_report, settings)
    if lane_id == "backup_resilience":
        from .backup_resilience import BackupResilienceScanner
        return BackupResilienceScanner(rip_report, settings)
    if lane_id == "ai_llm_mcp":
        from .ai_llm_mcp import AiLlmMcpScanner
        return AiLlmMcpScanner(rip_report, settings)
    if lane_id == "voip_uc":
        from .voip_uc import VoipUcScanner
        return VoipUcScanner(rip_report, settings)
    if lane_id == "counterfactual":
        from .counterfactual import CounterfactualScanner
        return CounterfactualScanner(rip_report, settings)
    raise ValueError(f"unknown specialist lane: {lane_id}")


def _write_specialist_report(opts, report) -> tuple:
    """Write HTML/JSON for a specialist-only report; return (html, json)."""
    from .report import generate_html_report, generate_json_report

    out_html = opts.output if opts.output and opts.output.lower().endswith(
        (".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json")
        else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    return out_html, out_json


def _run_specialist_lanes(opts, lane_ids: List[str]) -> int:
    """Run the given specialist lanes (plus white-box if requested) into
    one report, with per-lane sections and coverage accounting."""
    from .models import ReconReport, RipReport, ScanResult, Severity
    from .specialist_registry import build_specialist_coverage, get_specialist

    settings = _specialist_settings(opts)
    rip_report = RipReport(url="")
    results = []
    sections: Dict[str, Any] = {}
    if (getattr(opts, "whitebox_source_dir", "") or "").strip():
        try:
            from .whitebox import WhiteBoxScanner
            result = WhiteBoxScanner(rip_report, settings).scan()
        except Exception as exc:
            result = ScanResult(scanner_name="whitebox",
                                metadata={"errors": [str(exc)]})
        results.append(result)
        meta = result.metadata if isinstance(result.metadata, dict) else {}
        sections["whitebox"] = {
            k: meta.get(k) for k in (
                "source_dir", "files_scanned", "bytes_scanned",
                "skipped_files", "truncated", "errors", "routes",
                "candidates", "summary") if k in meta}
    for lane_id in lane_ids:
        module = get_specialist(lane_id)
        try:
            result = _specialist_scanner(lane_id, rip_report, settings).scan()
        except Exception as exc:  # one lane must not sink the others
            result = ScanResult(
                scanner_name=(module.scanner_names[0] if module else lane_id),
                metadata={"errors": [str(exc)]})
        results.append(result)
        # Wave 2 deepening: CIEM / image-RBAC scanners feed the same
        # report section as their parent lane.
        _deepening = []
        if lane_id == "cloud" and getattr(settings, "cloud_ciem_paths", None):
            from .cloud_ciem import CloudCiemScanner
            _deepening.append(CloudCiemScanner(rip_report, settings))
        if lane_id == "container_k8s" and getattr(
                settings, "container_image_paths", None):
            from .container_image import ContainerImageScanner
            _deepening.append(ContainerImageScanner(rip_report, settings))
        for _extra in _deepening:
            try:
                results.append(_extra.scan())
            except Exception as exc:
                results.append(ScanResult(
                    scanner_name=_extra.name,
                    metadata={"errors": [str(exc)]}))
        meta = result.metadata if isinstance(result.metadata, dict) else {}
        if module is not None:
            sections[module.report_field] = {
                k: v for k, v in meta.items()
                if k not in ("enabled", "sbom_cyclonedx", "sbom_spdx")
            } or {"summary": {"findings": len(result.findings)}}
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=rip_report,
        scan_results=results,
    )
    for field_name, section in sections.items():
        setattr(report, field_name, section)
    report.specialist_coverage = build_specialist_coverage(
        report, settings=settings)
    gate = getattr(settings, "_approval_gate", None)
    if gate is not None:
        report.approval_gates = gate.to_dict()
    out_html, out_json = _write_specialist_report(opts, report)
    if not getattr(opts, "quiet", False):
        for result in results:
            print(f"{result.scanner_name} lane: "
                  f"findings={len(result.findings)}")
        cov = report.specialist_coverage.get("summary", {})
        print(f"Specialist coverage: ran={cov.get('ran', 0)} "
              f"skipped={cov.get('skipped', 0)} "
              f"no-input={cov.get('no-input', 0)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(
        f.severity in (Severity.CRITICAL, Severity.HIGH)
        for result in results for f in result.findings)
    return 2 if has_severe else 0


def _execute_specialist_only(opts, lane_id: str) -> int:
    """Run one provided-data specialist lane (cloud/network_ad/crypto_tls)."""
    return _run_specialist_lanes(opts, [lane_id])


def _execute_combined_specialists_only(opts, lane_ids: List[str]) -> int:
    """Run every provided specialist lane into a single report."""
    return _run_specialist_lanes(opts, lane_ids)


def _execute_supply_chain_only(opts) -> int:
    """Run only the offline supply-chain analyzer against a local directory."""
    sc_dir = (getattr(opts, "supply_chain_dir", "") or "").strip()
    if not sc_dir or not os.path.isdir(sc_dir):
        print(_red(f"Error: Supply-chain directory not found: {sc_dir}"), file=sys.stderr)
        return 1
    from .models import ReconReport, RipReport, Severity
    from .report import _dumps_strict
    from .scanners.supply_chain import SupplyChainScanner

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        scan_supply_chain=True,
        supply_chain_dir=sc_dir,
        supply_chain_sbom_format=getattr(opts, "supply_chain_sbom_format", "") or "",
        supply_chain_sbom_out=getattr(opts, "supply_chain_sbom_out", "") or "",
        supply_chain_registry_catalog=getattr(opts, "supply_chain_registry_catalog", "") or "",
        supply_chain_advisory_feed=getattr(opts, "supply_chain_advisory_feed", "") or "",
        supply_chain_source_dir=getattr(opts, "supply_chain_source_dir", "") or "",
        supply_chain_metadata=getattr(opts, "supply_chain_metadata", "") or "",
        include_test_fixtures=bool(
            getattr(opts, "include_test_fixtures", False)),
    )
    result = SupplyChainScanner(RipReport(url=""), settings).scan()
    report = ReconReport(
        url="",
        start_time=time.strftime("%Y-%m-%dT%H:%M:%S"),
        end_time=time.strftime("%Y-%m-%dT%H:%M:%S"),
        settings=settings.to_dict(),
        rip_report=RipReport(url=""),
        scan_results=[result],
    )
    meta = result.metadata if isinstance(result.metadata, dict) else {}
    report.supply_chain = {
        "source_dir": meta.get("source_dir", sc_dir),
        "files_scanned": meta.get("files_scanned", 0),
        "files_matched": meta.get("files_matched", []),
        "dependencies": meta.get("dependencies", []),
        "registries": meta.get("registries", []),
        "reachability": meta.get("reachability", []),
        "registry_live": meta.get("registry_live", {}),
        "sbom_ingest": meta.get("sbom_ingest", {}),
        "include_test_fixtures": meta.get("include_test_fixtures", False),
        "excluded_test_fixture_files": meta.get(
            "excluded_test_fixture_files", []),
        "errors": meta.get("errors", []),
        "summary": meta.get("summary", {}),
    }

    sbom_out = (getattr(opts, "supply_chain_sbom_out", "") or "").strip()
    sbom_fmt = (getattr(opts, "supply_chain_sbom_format", "") or "cyclonedx").lower()
    if sbom_out:
        if sbom_fmt == "spdx":
            sbom_payload = meta.get("sbom_spdx", {})
        elif sbom_fmt == "both":
            sbom_payload = {
                "cyclonedx": meta.get("sbom_cyclonedx", {}),
                "spdx": meta.get("sbom_spdx", {}),
            }
        else:
            sbom_payload = meta.get("sbom_cyclonedx", {})
        parent = os.path.dirname(os.path.abspath(sbom_out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(sbom_out, "w", encoding="utf-8") as fh:
            fh.write(_dumps_strict(sbom_payload, indent=2))

    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None
    )
    if out_json:
        parent = os.path.dirname(os.path.abspath(out_json))
        if parent:
            os.makedirs(parent, exist_ok=True)
        data = report.to_dict()
        data["findings"] = [f.to_dict() for f in result.findings]
        data["finding_count"] = len(result.findings)
        data["supply_chain"] = report.supply_chain
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(_dumps_strict(data, indent=2))

    if not getattr(opts, "quiet", False):
        s = report.supply_chain.get("summary") or {}
        print(
            f"Supply-chain lane: {s.get('files_matched', 0)} file(s), "
            f"{s.get('dependencies', 0)} dependencies, {s.get('issues', 0)} issue(s)"
        )

    has_high = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in result.findings)
    return 2 if has_high else 0


def _execute_container_k8s_only(opts) -> int:
    """Run only the offline container/Kubernetes analyzer on local files."""
    ck_dir = (getattr(opts, "container_k8s_dir", "") or "").strip()
    if not ck_dir or not os.path.exists(ck_dir):
        print(_red(f"Error: Container/K8s path not found: {ck_dir}"), file=sys.stderr)
        return 1
    from .container_k8s import ContainerK8sScanner
    from .models import ReconReport, RipReport, Severity
    from .report import _dumps_strict, generate_html_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        container_k8s_dir=ck_dir,
    )
    result = ContainerK8sScanner(RipReport(url=""), settings).scan()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    meta = result.metadata if isinstance(result.metadata, dict) else {}
    report.container_k8s = {
        "source": meta.get("source", ck_dir),
        "files_examined": meta.get("files_examined", 0),
        "skipped_files": meta.get("skipped_files", 0),
        "truncated": meta.get("truncated", False),
        "errors": meta.get("errors", []),
        "summary": meta.get("summary", {}),
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        data = report.to_dict()
        data["findings"] = [f.to_dict() for f in result.findings]
        data["finding_count"] = len(result.findings)
        data["container_k8s"] = report.container_k8s
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(_dumps_strict(data, indent=2))
    if not getattr(opts, "quiet", False):
        summary = report.container_k8s.get("summary") or {}
        print(f"Container/K8s lane: {summary.get('files_examined', 0)} file(s), "
              f"{summary.get('k8s_resources', 0)} K8s resource(s), "
              f"findings={len(result.findings)}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0


def _execute_whitebox_only(opts) -> int:
    """Run only the opt-in white-box lane against a local source tree."""
    source_dir = (getattr(opts, "whitebox_source_dir", "") or "").strip()
    if not source_dir or not os.path.isdir(source_dir):
        print(_red(f"Error: Source directory not found: {source_dir}"), file=sys.stderr)
        return 1
    from .candidates import build_candidate_queue, queue_is_incomplete
    from .models import ReconReport, RipReport
    from .report import generate_html_report, generate_json_report
    from .whitebox import WhiteBoxScanner

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        whitebox_source_dir=source_dir,
        candidate_fail_on_incomplete=bool(
            getattr(opts, "candidate_fail_on_incomplete", True)),
        authorized=bool(getattr(opts, "authorized", False)),
        mode=getattr(opts, "mode", "scanner") or "scanner",
        redteam=bool(getattr(opts, "redteam", False)),
        universal_input_file=getattr(opts, "universal_input_file", "") or "",
        snapshot_dir=getattr(opts, "snapshot_dir", "") or "",
        scope_hosts=getattr(opts, "scope_hosts", "") or "",
        audit_log_path=getattr(opts, "audit_log_path", "") or "",
        kill_switch_file=getattr(opts, "kill_switch_file", "") or "",
        kill_switch=bool(getattr(opts, "kill_switch", False)),
        beacon_count=max(1, int(getattr(opts, "beacon_count", 5) or 5)),
        beacon_interval=max(0.0, float(getattr(opts, "beacon_interval", 0.05) or 0.0)),
        beacon_jitter=float(getattr(opts, "beacon_jitter", 0.0) or 0.0),
        evasion_payload=getattr(opts, "evasion_payload", "") or "",
        evasion_target_url=getattr(opts, "evasion_target_url", "") or "",
        live_redteam=bool(getattr(opts, "live_redteam", False)),
        live_execute=bool(getattr(opts, "live_execute", False)),
        live_cleanup=bool(getattr(opts, "live_cleanup", False)),
        live_allowlist=getattr(opts, "live_allowlist", "") or "",
        live_root=getattr(opts, "live_root", "") or "",
        live_actions=getattr(opts, "live_actions", "") or "",
        live_session_type=getattr(opts, "live_session_type", "local") or "local",
        live_host=getattr(opts, "live_host", "") or "",
        live_user=getattr(opts, "live_user", "") or "",
        live_ssh_port=int(getattr(opts, "live_ssh_port", 22) or 22),
        live_ssh_key=getattr(opts, "live_ssh_key", "") or "",
        live_command=getattr(opts, "live_command", "") or "",
        live_persistence_types=getattr(opts, "live_persistence_types", "") or "",
        live_persistence_command=getattr(opts, "live_persistence_command", "") or "",
        live_public_key=getattr(opts, "live_public_key", "") or "",
        live_cleanup_registry=getattr(opts, "live_cleanup_registry", "") or "",
        live_recording_path=getattr(opts, "live_recording_path", "") or "",
        live_c2_host=getattr(opts, "live_c2_host", "127.0.0.1") or "127.0.0.1",
        live_c2_port=int(getattr(opts, "live_c2_port", 0) or 0),
        live_c2_agent_id=getattr(opts, "live_c2_agent_id", "lab-agent") or "lab-agent",
        live_cloud_targets=list(getattr(opts, "live_cloud_targets", []) or []),
        live_mobile_targets=list(getattr(opts, "live_mobile_targets", []) or []),
        live_container_targets=list(getattr(opts, "live_container_targets", []) or []),
        live_email_targets=list(getattr(opts, "live_email_targets", []) or []),
        live_smtp_targets=list(getattr(opts, "live_smtp_targets", []) or []),
        live_osint_targets=list(getattr(opts, "live_osint_targets", []) or []),
        live_ct_endpoint=getattr(opts, "live_ct_endpoint", "") or "",
        live_crypto_tls_targets=list(getattr(opts, "live_crypto_tls_targets", []) or []),
        live_identity_sso_targets=list(getattr(opts, "live_identity_sso_targets", []) or []),
        live_api_security_targets=list(getattr(opts, "live_api_security_targets", []) or []),
        noise_profile=getattr(opts, "noise_profile", "normal") or "normal",
        ua_rotation=bool(getattr(opts, "ua_rotation", False)),
        approval_policy=getattr(opts, "approval_policy", "") or "",
        approval_decider=getattr(opts, "approval_decider", "operator") or "operator",
        import_files=list(getattr(opts, "import_files", []) or []),
        scan_client_discovery=bool(getattr(opts, "scan_client_discovery", True)),
        scan_spa_catalog=bool(getattr(opts, "scan_spa_catalog", True)),
    )
    result = WhiteBoxScanner(RipReport(url=""), settings).scan()
    report = ReconReport(
        url="",
        start_time=time.strftime("%Y-%m-%dT%H:%M:%S"),
        end_time=time.strftime("%Y-%m-%dT%H:%M:%S"),
        settings=settings.to_dict(),
        rip_report=RipReport(url=""),
        scan_results=[result],
    )
    meta = result.metadata if isinstance(result.metadata, dict) else {}
    report.whitebox = {
        "source_dir": meta.get("source_dir", source_dir),
        "files_scanned": meta.get("files_scanned", 0),
        "bytes_scanned": meta.get("bytes_scanned", 0),
        "skipped_files": meta.get("skipped_files", 0),
        "truncated": meta.get("truncated", False),
        "errors": meta.get("errors", []),
        "routes": meta.get("routes", []),
        "candidates": meta.get("candidates", []),
        "summary": meta.get("summary", {}),
    }
    report.candidate_queue = build_candidate_queue(report)
    summary = report.candidate_queue.get("summary") or {}

    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        wb = report.whitebox.get("summary") or {}
        print(f"White-box lane: {report.whitebox.get('files_scanned', 0)} file(s), "
              f"{wb.get('routes', 0)} route(s), {wb.get('candidates', 0)} candidate(s)")
        print(f"Candidate queue: {summary.get('counts', {})} "
              f"complete={summary.get('complete')} clean={summary.get('clean')}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    if settings.candidate_fail_on_incomplete and queue_is_incomplete(report.candidate_queue):
        return 6
    return 0



def _execute_forensics_only(opts) -> int:
    """Run only the opt-in offline forensics/IR lane on provided artifacts."""
    paths = [str(p) for p in (getattr(opts, "forensics_paths", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: Forensics path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .forensics import analyze_forensics_paths
    from .models import ReconReport, RipReport, Severity
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        forensics_paths=paths,
    )
    analysis = analyze_forensics_paths(paths)
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.forensics = {
        "summary": analysis.summary, "iocs": [i.to_dict() for i in analysis.iocs],
        "timeline": analysis.timeline, "sources": analysis.sources,
        "errors": analysis.errors,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"Forensics lane: events={s.get('events', 0)} "
              f"iocs={s.get('iocs', 0)} findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0


def _execute_iot_ot_only(opts) -> int:
    """Run only the opt-in offline IoT/embedded/OT lane on provided artifacts."""
    paths = [str(p) for p in (getattr(opts, "iot_ot_paths", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: IoT/OT path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .iot_ot import analyze_iot_ot_paths
    from .models import ReconReport, RipReport, Severity
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        iot_ot_paths=paths,
    )
    analysis = analyze_iot_ot_paths(paths)
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.iot_ot = {
        "summary": analysis.summary, "sources": analysis.sources,
        "errors": analysis.errors, "components": analysis.components,
        "upnp_services": analysis.upnp_services,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"IoT/OT lane: files={s.get('files_examined', 0)} "
              f"components={len(analysis.components)} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0

def _execute_wireless_only(opts) -> int:
    """Run only the opt-in offline wireless/RF lane on provided data."""
    paths = [str(p) for p in (getattr(opts, "wireless_paths", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: Wireless path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .models import ReconReport, RipReport, Severity
    from .report import generate_html_report, generate_json_report
    from .wireless import analyze_wireless_paths

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        wireless_paths=paths,
    )
    analysis = analyze_wireless_paths(paths)
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.wireless = {
        "summary": analysis.summary,
        "access_points": [ap.to_dict() for ap in analysis.access_points],
        "bluetooth_devices": [d.to_dict()
                              for d in analysis.bluetooth_devices],
        "sources": analysis.sources, "errors": analysis.errors,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"Wireless lane: access_points={s.get('access_points', 0)} "
              f"bluetooth_devices={s.get('bluetooth_devices', 0)} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0

def _execute_osint_defense_only(opts) -> int:
    """Run only the opt-in offline OSINT/social-engineering defense lane."""
    paths = [str(p) for p in (getattr(opts, "osint_defense_paths", []) or [])]
    owned = [str(d) for d in (getattr(opts, "osint_owned_domains", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: OSINT defense path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .osint_defense import analyze_osint_defense_paths
    from .models import ReconReport, RipReport, Severity
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        osint_defense_paths=paths,
        osint_owned_domains=owned,
    )
    analysis = analyze_osint_defense_paths(paths, owned_domains=owned)
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.osint_defense = {
        "summary": analysis.summary, "lookalikes": analysis.lookalikes,
        "email_auth": analysis.email_auth, "exposure": analysis.exposure,
        "sources": analysis.sources, "errors": analysis.errors,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"OSINT defense lane: lookalikes={s.get('lookalikes', 0)} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0

def _execute_physical_only(opts) -> int:
    """Run only the opt-in offline physical/hardware lane on provided exports."""
    paths = [str(p) for p in (getattr(opts, "physical_paths", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: Physical path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .models import ReconReport, RipReport, Severity
    from .physical import analyze_physical_paths
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        physical_paths=paths,
    )
    analysis = analyze_physical_paths(paths)
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.physical = {
        "summary": analysis.summary, "sources": analysis.sources,
        "errors": analysis.errors,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"Physical lane: files={s.get('files', 0)} "
              f"areas={','.join(s.get('areas_present', []))} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0

def _execute_privacy_only(opts) -> int:
    """Run only the opt-in offline privacy/compliance lane on provided data."""
    paths = [str(p) for p in (getattr(opts, "privacy_paths", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: Privacy path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .models import ReconReport, RipReport, Severity
    from .privacy import analyze_privacy_paths
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        privacy_paths=paths,
        include_test_fixtures=bool(
            getattr(opts, "include_test_fixtures", False)),
    )
    analysis = analyze_privacy_paths(
        paths,
        include_test_fixtures=bool(
            getattr(opts, "include_test_fixtures", False)))
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.privacy = {
        "summary": analysis.summary, "sources": analysis.sources,
        "errors": analysis.errors,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"Privacy lane: files={s.get('files', 0)} "
              f"areas={','.join(s.get('areas_present', []))} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0

def _execute_web3_only(opts) -> int:
    """Run only the opt-in offline blockchain/Web3 lane on provided contract/wallet/RPC data."""
    paths = [str(p) for p in (getattr(opts, "web3_paths", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: Web3 path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .models import ReconReport, RipReport, Severity
    from .web3 import analyze_web3_paths
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        web3_paths=paths,
    )
    analysis = analyze_web3_paths(paths)
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.web3 = {
        "summary": analysis.summary, "sources": analysis.sources,
        "errors": analysis.errors,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"Web3 lane: files={s.get('files', 0)} "
              f"areas={','.join(s.get('areas_present', []))} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0

def _execute_database_only(opts) -> int:
    """Run only the opt-in offline database lane on provided config/scan/log/backup data."""
    paths = [str(p) for p in (getattr(opts, "database_paths", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: Database path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .models import ReconReport, RipReport, Severity
    from .database import analyze_database_paths
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        database_paths=paths,
    )
    analysis = analyze_database_paths(paths)
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.database = {
        "summary": analysis.summary, "sources": analysis.sources,
        "errors": analysis.errors,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"Database lane: files={s.get('files', 0)} "
              f"areas={','.join(s.get('areas_present', []))} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0

def _execute_email_security_only(opts) -> int:
    """Run only the opt-in offline email/messaging security lane."""
    paths = [str(p) for p in (getattr(opts, "email_security_paths", []) or [])]
    owned = [str(d) for d in (getattr(opts, "osint_owned_domains", []) or [])]
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(_red(f"Error: Email security path not found: {missing or paths}"),
              file=sys.stderr)
        return 1
    from .email_security import analyze_email_security_paths
    from .models import ReconReport, RipReport, Severity
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        email_security_paths=paths,
        osint_owned_domains=owned,
    )
    analysis = analyze_email_security_paths(paths, owned_domains=owned)
    result = analysis.to_scan_result()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="", start_time=now_iso, end_time=now_iso,
        settings=settings.to_dict(), rip_report=RipReport(url=""),
        scan_results=[result],
    )
    report.email_security = {
        "summary": analysis.summary, "mail_auth": analysis.mail_auth,
        "sources": analysis.sources, "errors": analysis.errors,
    }
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        s = analysis.summary
        print(f"Email security lane: areas={','.join(s.get('areas_present', []))} "
              f"messages={s.get('messages_examined', 0)} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH)
                     for f in result.findings)
    return 2 if has_severe else 0

def _execute_mobile_only(opts) -> int:
    """Run only the opt-in offline mobile package analyzer."""
    artifact = (getattr(opts, "mobile_artifact", "") or "").strip()
    if not artifact or not os.path.exists(artifact):
        print(_red(f"Error: Mobile artifact not found: {artifact}"), file=sys.stderr)
        return 1
    from .mobile import MobileScanner
    from .models import ReconReport, RipReport, Severity
    from .report import generate_html_report, generate_json_report

    settings = RipperSettings(
        url="",
        output_dir=getattr(opts, "out_dir", "") or "",
        profile=getattr(opts, "profile", "standard") or "standard",
        mobile_artifact=artifact,
    )
    result = MobileScanner(RipReport(url=""), settings).scan()
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    report = ReconReport(
        url="",
        start_time=now_iso,
        end_time=now_iso,
        settings=settings.to_dict(),
        rip_report=RipReport(url=""),
        scan_results=[result],
    )
    out_html = opts.output if opts.output and opts.output.lower().endswith((".html", ".htm")) else None
    out_json = getattr(opts, "json_output", None) or (
        opts.output if opts.output and opts.output.lower().endswith(".json") else None)
    if getattr(opts, "out_dir", ""):
        os.makedirs(opts.out_dir, exist_ok=True)
        out_html = out_html or os.path.join(opts.out_dir, "recon_report.html")
        out_json = out_json or os.path.join(opts.out_dir, "recon_report.json")
    if out_html:
        os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
        with open(out_html, "w", encoding="utf-8") as fh:
            fh.write(generate_html_report(report))
    if out_json:
        os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            fh.write(generate_json_report(report))
    if not getattr(opts, "quiet", False):
        meta = result.metadata if isinstance(result.metadata, dict) else {}
        print(f"Mobile lane: platform={meta.get('platform', 'unknown')} "
              f"package={meta.get('package_id', '') or '(unknown)'} "
              f"files={meta.get('files_examined', 0)} "
              f"findings={len(result.findings)}")
        if out_html:
            print(f"  Report: {_green(os.path.abspath(out_html))}")
        if out_json:
            print(f"  JSON:   {_green(os.path.abspath(out_json))}")
    has_severe = any(
        f.severity in (Severity.CRITICAL, Severity.HIGH) for f in result.findings
    )
    return 2 if has_severe else 0


def _scan_target(
    url: str,
    opts,
    target_index: int = 1,
    total_targets: int = 1,
    auth_manager: Optional[Any] = None,
    seeded_state: Optional[Any] = None,
) -> int:
    """Scan a single target. Returns semantic exit code."""
    try:
        url = validate_target_url(url)
    except ValueError as exc:
        print(_red(f"Error: {exc}"), file=sys.stderr)
        return 1
    display_url = _redact_url_for_display(url)

    parsed_url = urlparse(url)
    host = parsed_url.hostname or f"target{target_index}"
    port_suffix = f"_{parsed_url.port}" if parsed_url.port else ""
    dom_slug = f"{target_index}_{host}{port_suffix}".replace(".", "_")

    # Resolve output file paths for multi-target execution
    output_is_json = bool(opts.output and opts.output.lower().endswith(".json"))
    output_is_sarif = bool(opts.output and opts.output.lower().endswith(".sarif"))
    output_is_html = bool(opts.output and opts.output.lower().endswith((".html", ".htm")))
    output_is_dir = bool(opts.output and not output_is_json and not output_is_html and not output_is_sarif)
    out_html = opts.output if output_is_html else None
    out_json = opts.json_output or (opts.output if output_is_json else None)
    out_sarif = getattr(opts, "sarif_output", None) or (opts.output if output_is_sarif else None)
    if total_targets > 1:
        if out_html:
            base, ext = os.path.splitext(out_html)
            out_html = f"{base}_{dom_slug}{ext}"
        if out_json:
            base, ext = os.path.splitext(out_json)
            out_json = f"{base}_{dom_slug}{ext}"
        if out_sarif:
            base, ext = os.path.splitext(out_sarif)
            out_sarif = f"{base}_{dom_slug}{ext}"

    # Resolve asset output directory with isolation for multi-target execution
    if opts.out_dir:
        base_asset_dir = opts.out_dir
    elif output_is_dir and opts.output:
        base_asset_dir = opts.output
    elif out_json and os.path.dirname(out_json):
        base_asset_dir = os.path.dirname(os.path.abspath(out_json))
    elif out_sarif and os.path.dirname(out_sarif):
        base_asset_dir = os.path.dirname(os.path.abspath(out_sarif))
    elif out_html and os.path.dirname(out_html):
        base_asset_dir = os.path.dirname(os.path.abspath(out_html))
    else:
        base_asset_dir = os.path.join(os.getcwd(), "webripper_output")

    asset_dir = os.path.join(base_asset_dir, dom_slug) if total_targets > 1 else base_asset_dir

    if not out_html:
        default_html = f"recon_report_{dom_slug}.html" if total_targets > 1 else "recon_report.html"
        out_html = os.path.join(asset_dir, default_html)

    # Parse active scanners if supplied
    active_scanners_list = []
    if opts.scanners:
        active_scanners_list = [s.strip() for s in opts.scanners.split(",") if s.strip()]

    include_ext = bool(getattr(opts, "include_external", False))
    settings_kwargs = dict(
        url=url,
        output_dir=asset_dir,
        depth=opts.depth,
        timeout=opts.timeout,
        profile=opts.profile,
        delay=opts.delay,
        workers=max(1, getattr(opts, "workers", 3)),
        max_files=max(1, getattr(opts, "max_files", 1000)),
        max_pages_per_pattern=max(0, int(getattr(opts, "max_pages_per_pattern", 0) or 0)),
        suppress_duplicate_content=bool(getattr(opts, "suppress_duplicates", False)),
        session_db=getattr(opts, "session_db", "") or "",
        session_id=getattr(opts, "session_id", "") or "",
        resume_session=bool(getattr(opts, "resume", False)),
        skill_packs_dir=getattr(opts, "skills_dir", "") or "",
        auto_skills=bool(getattr(opts, "auto_skills", False)),
        auth_context_name=getattr(opts, "auth_context", "") or "",
        auth_contexts_file=getattr(opts, "auth_contexts_file", "") or "",
        auth_probe_url=getattr(opts, "auth_probe_url", "") or "",
        auth_probe_marker=getattr(opts, "auth_probe_marker", "") or "",
        browser_session_file=getattr(opts, "browser_session_file", "") or "",
        renderer_dir=getattr(opts, "renderer_dir", "") or "",
        renderer_formats=getattr(opts, "renderer_formats", "") or "",
        respect_robots=bool(getattr(opts, "respect_robots", False)),
        dynamic_capture=not getattr(opts, "no_dynamic", False),
        include_external=include_ext,
        same_origin_only=not include_ext,
        proxy=getattr(opts, "proxy", "") or "",
        use_external_tools=not opts.no_tools,
        enable_zap=not getattr(opts, "no_zap", False),
        tool_timeout=max(1, getattr(opts, "tool_timeout", 120)),
        wordlist_path=getattr(opts, "wordlist", "") or "",
        enable_ai=bool(getattr(opts, "enable_ai", False)),
        enable_llm_hypothesis_proposer=bool(getattr(opts, "enable_llm_hypothesis_proposer", False)),
        budget_discovery_requests=max(0, int(getattr(opts, "budget_discovery_requests", 0) or 0)),
        chain_executor=bool(getattr(opts, "chain_executor", False)),
        chain_execute=bool(getattr(opts, "chain_execute", False)),
        counterfactual=bool(getattr(opts, "counterfactual", False)
                            or getattr(opts, "counterfactual_execute", False)
                            or getattr(opts, "counterfactual_spec", "")
                            or getattr(opts,
                                       "counterfactual_corpus_paths",
                                       None)),
        counterfactual_execute=bool(
            getattr(opts, "counterfactual_execute", False)),
        counterfactual_spec=getattr(opts, "counterfactual_spec", "") or "",
        counterfactual_budget=max(
            1, int(getattr(opts, "counterfactual_budget", None) or 24)),
        counterfactual_budget_explicit=(
            getattr(opts, "counterfactual_budget", None) is not None),
        counterfactual_budget_ceiling=max(
            1, int(getattr(opts, "counterfactual_budget_ceiling", 96)
                   or 96)),
        counterfactual_severity_probe=bool(
            getattr(opts, "counterfactual_severity_probe", True)),
        counterfactual_auto=bool(
            getattr(opts, "counterfactual_auto", True)),
        counterfactual_max_resources=max(
            1, int(getattr(opts, "counterfactual_max_resources", 2) or 2)),
        counterfactual_live_recon=bool(
            getattr(opts, "counterfactual_live_recon", True)),
        counterfactual_corpus_paths=list(
            getattr(opts, "counterfactual_corpus_paths", []) or []),
        steering_file=getattr(opts, "steering_file", "") or "",
        ai_model=getattr(opts, "ai_model", "dolphin3-cyber:8b") or "dolphin3-cyber:8b",
        ai_endpoint=getattr(opts, "ai_endpoint", "http://127.0.0.1:11434") or "http://127.0.0.1:11434",
        scan_scenarios=not opts.no_scenarios,
        active_scanners=active_scanners_list,
        auth_cookie=opts.cookie or "",
        custom_cookies=getattr(opts, "custom_cookies", "") or "",
        auth_token=opts.token or "",
        identity_a_cookie=getattr(opts, "identity_a_cookie", "") or opts.cookie or "",
        identity_a_token=getattr(opts, "identity_a_token", "") or opts.token or "",
        identity_b_cookie=getattr(opts, "identity_b_cookie", "") or "",
        identity_b_token=getattr(opts, "identity_b_token", "") or "",
        identity_a_tenant_marker=getattr(opts, "identity_a_tenant_marker", "") or "",
        identity_b_tenant_marker=getattr(opts, "identity_b_tenant_marker", "") or "",
        scan_bola=bool(
            getattr(opts, "bola", False)
            or getattr(opts, "identity_a_cookie", "")
            or getattr(opts, "identity_a_token", "")
            or getattr(opts, "identity_b_cookie", "")
            or getattr(opts, "identity_b_token", "")
        ),
        scan_access=bool(getattr(opts, "scan_access", True)),
        scan_cold_proof=bool(getattr(opts, "scan_cold_proof", True)),
        scan_business_logic=bool(getattr(opts, "scan_business_logic", False)),
        hypothesis_planner_enabled=not bool(getattr(opts, "no_planner", False)),
        hypothesis_max=max(1, int(getattr(opts, "hypothesis_max", 250) or 250)),
        hypothesis_request_budget=max(0, int(getattr(opts, "hypothesis_request_budget", 0) or 0)),
        hypothesis_time_budget_seconds=max(0.0, float(getattr(opts, "hypothesis_time_budget_seconds", 0.0) or 0.0)),
        voi_planner_enabled=bool(getattr(opts, "voi_planner", False)),
        voi_marginal_threshold=max(0.0, float(getattr(opts, "voi_marginal_threshold", 0.0015) or 0.0)),
        specialist_orchestration_enabled=not bool(getattr(opts, "no_specialists", False)),
        specialist_lane_budgets=getattr(opts, "specialist_lane_budgets", "") or "",
        graph_db_path=getattr(opts, "graph_db_path", "") or "",
        lease_db_path=getattr(opts, "lease_db_path", "") or "",
        lease_seconds=max(1.0, float(getattr(opts, "lease_seconds", 300.0) or 300.0)),
        scan_graphql=bool(getattr(opts, "graphql", False)),
        scan_api_security=bool(getattr(opts, "scan_api_security", False)),
        scan_auth_flow=getattr(opts, "auth_flow", None) is not False,
        auth_flow_explicit=getattr(opts, "auth_flow", None) is True,
        scan_jwt=bool(getattr(opts, "scan_jwt", True)),
        scan_oauth=bool(getattr(opts, "scan_oauth", True)),
        scan_auth_session=bool(getattr(opts, "scan_auth_session", False)),
        auth_login_url=getattr(opts, "auth_login_url", "") or "",
        auth_logout_url=getattr(opts, "auth_logout_url", "") or "",
        auth_reset_url=getattr(opts, "auth_reset_url", "") or "",
        auth_reset_confirm_url=getattr(opts, "auth_reset_confirm_url", "") or "",
        auth_mfa_url=getattr(opts, "auth_mfa_url", "") or "",
        auth_timing_url=getattr(opts, "auth_timing_url", "") or "",
        auth_test_username=getattr(opts, "auth_test_username", "") or "",
        auth_test_password=getattr(opts, "auth_test_password", "") or "",
        auth_mfa_pending_cookie=getattr(opts, "auth_mfa_pending_cookie", "") or "",
        auth_mfa_pending_token=getattr(opts, "auth_mfa_pending_token", "") or "",
        auth_timing_samples=int(getattr(opts, "auth_timing_samples", 8) or 8),
        auth_timing_min_delta_ms=float(getattr(opts, "auth_timing_min_delta_ms", 40.0) or 40.0),
        engagement_memory=bool(getattr(opts, "engagement_memory", True)),
        engagement_db_path=getattr(opts, "engagement_db_path", "") or "",
        scan_llmapp=bool(getattr(opts, "llmapp", False)),
        scan_mcptarget=bool(getattr(opts, "mcptarget", False)),
        template_dir=getattr(opts, "template_dir", "") or "",
        template_corpus=bool(getattr(opts, "template_corpus", False)),
        template_tags=getattr(opts, "template_tags", "") or "",
        template_severity=getattr(opts, "template_severity", "") or "",
        template_kev_only=bool(getattr(opts, "template_kev_only", False)),
        template_budget=max(0, int(getattr(opts, "template_budget", 500))),
        template_clustering=bool(getattr(opts, "template_clustering", True)),
        template_calibration=bool(getattr(opts, "template_calibration", True)),
        seeded_perf_cache=bool(getattr(opts, "seeded_perf_cache", True)),
        whitebox_source_dir=getattr(opts, "whitebox_source_dir", "") or "",
        mobile_artifact=getattr(opts, "mobile_artifact", "") or "",
        container_k8s_dir=getattr(opts, "container_k8s_dir", "") or "",
        forensics_paths=list(getattr(opts, "forensics_paths", []) or []),
        iot_ot_paths=list(getattr(opts, "iot_ot_paths", []) or []),
        wireless_paths=list(getattr(opts, "wireless_paths", []) or []),
        osint_defense_paths=list(getattr(opts, "osint_defense_paths", []) or []),
        osint_owned_domains=list(getattr(opts, "osint_owned_domains", []) or []),
        physical_paths=list(getattr(opts, "physical_paths", []) or []),
        privacy_paths=list(getattr(opts, "privacy_paths", []) or []),
        web3_paths=list(getattr(opts, "web3_paths", []) or []),
        database_paths=list(getattr(opts, "database_paths", []) or []),
        email_security_paths=list(getattr(opts, "email_security_paths", []) or []),
        cloud_paths=list(getattr(opts, "cloud_paths", []) or []),
        network_ad_paths=list(getattr(opts, "network_ad_paths", []) or []),
        crypto_tls_paths=list(getattr(opts, "crypto_tls_paths", []) or []),
        identity_sso_paths=list(getattr(opts, "identity_sso_paths", []) or []),
        host_endpoint_paths=list(getattr(opts, "host_endpoint_paths", []) or []),
        cicd_pipeline_paths=list(getattr(opts, "cicd_pipeline_paths", []) or []),
        api_security_paths=list(getattr(opts, "api_security_paths", []) or []),
        saas_posture_paths=list(getattr(opts, "saas_posture_paths", []) or []),
        iac_paths=list(getattr(opts, "iac_paths", []) or []),
        sast_whitebox_paths=list(
            getattr(opts, "sast_whitebox_paths", []) or []),
        include_test_fixtures=bool(
            getattr(opts, "include_test_fixtures", False)),
        network_infra_paths=list(getattr(opts, "network_infra_paths", []) or []),
        detection_soc_paths=list(getattr(opts, "detection_soc_paths", []) or []),
        binary_malware_paths=list(getattr(opts, "binary_malware_paths", []) or []),
        backup_resilience_paths=list(
            getattr(opts, "backup_resilience_paths", []) or []),
        ai_llm_mcp_paths=list(getattr(opts, "ai_llm_mcp_paths", []) or []),
        voip_uc_paths=list(getattr(opts, "voip_uc_paths", []) or []),
        cloud_ciem_paths=list(getattr(opts, "cloud_ciem_paths", []) or []),
        container_image_paths=list(getattr(opts, "container_image_paths", []) or []),
        scan_supply_chain=bool(getattr(opts, "scan_supply_chain", False)),
        supply_chain_dir=getattr(opts, "supply_chain_dir", "") or "",
        supply_chain_sbom_format=getattr(opts, "supply_chain_sbom_format", "") or "",
        supply_chain_sbom_out=getattr(opts, "supply_chain_sbom_out", "") or "",
        supply_chain_registry_catalog=getattr(opts, "supply_chain_registry_catalog", "") or "",
        supply_chain_advisory_feed=getattr(opts, "supply_chain_advisory_feed", "") or "",
        supply_chain_source_dir=getattr(opts, "supply_chain_source_dir", "") or "",
        supply_chain_metadata=getattr(opts, "supply_chain_metadata", "") or "",
        candidate_fail_on_incomplete=bool(getattr(opts, "candidate_fail_on_incomplete", True)),
        authorized=bool(getattr(opts, "authorized", False)),
        mode=getattr(opts, "mode", "scanner") or "scanner",
        redteam=bool(getattr(opts, "redteam", False)),
        universal_input_file=getattr(opts, "universal_input_file", "") or "",
        snapshot_dir=getattr(opts, "snapshot_dir", "") or "",
        scope_hosts=getattr(opts, "scope_hosts", "") or "",
        audit_log_path=getattr(opts, "audit_log_path", "") or "",
        kill_switch_file=getattr(opts, "kill_switch_file", "") or "",
        kill_switch=bool(getattr(opts, "kill_switch", False)),
        beacon_count=max(1, int(getattr(opts, "beacon_count", 5) or 5)),
        beacon_interval=max(0.0, float(getattr(opts, "beacon_interval", 0.05) or 0.0)),
        beacon_jitter=float(getattr(opts, "beacon_jitter", 0.0) or 0.0),
        evasion_payload=getattr(opts, "evasion_payload", "") or "",
        evasion_target_url=getattr(opts, "evasion_target_url", "") or "",
        live_redteam=bool(getattr(opts, "live_redteam", False)),
        live_execute=bool(getattr(opts, "live_execute", False)),
        live_cleanup=bool(getattr(opts, "live_cleanup", False)),
        live_allowlist=getattr(opts, "live_allowlist", "") or "",
        live_root=getattr(opts, "live_root", "") or "",
        live_actions=getattr(opts, "live_actions", "") or "",
        live_session_type=getattr(opts, "live_session_type", "local") or "local",
        live_host=getattr(opts, "live_host", "") or "",
        live_user=getattr(opts, "live_user", "") or "",
        live_ssh_port=int(getattr(opts, "live_ssh_port", 22) or 22),
        live_ssh_key=getattr(opts, "live_ssh_key", "") or "",
        live_command=getattr(opts, "live_command", "") or "",
        live_persistence_types=getattr(opts, "live_persistence_types", "") or "",
        live_persistence_command=getattr(opts, "live_persistence_command", "") or "",
        live_public_key=getattr(opts, "live_public_key", "") or "",
        live_cleanup_registry=getattr(opts, "live_cleanup_registry", "") or "",
        live_recording_path=getattr(opts, "live_recording_path", "") or "",
        live_c2_host=getattr(opts, "live_c2_host", "127.0.0.1") or "127.0.0.1",
        live_c2_port=int(getattr(opts, "live_c2_port", 0) or 0),
        live_c2_agent_id=getattr(opts, "live_c2_agent_id", "lab-agent") or "lab-agent",
        live_cloud_targets=list(getattr(opts, "live_cloud_targets", []) or []),
        live_mobile_targets=list(getattr(opts, "live_mobile_targets", []) or []),
        live_container_targets=list(getattr(opts, "live_container_targets", []) or []),
        live_email_targets=list(getattr(opts, "live_email_targets", []) or []),
        live_smtp_targets=list(getattr(opts, "live_smtp_targets", []) or []),
        live_osint_targets=list(getattr(opts, "live_osint_targets", []) or []),
        live_ct_endpoint=getattr(opts, "live_ct_endpoint", "") or "",
        live_crypto_tls_targets=list(getattr(opts, "live_crypto_tls_targets", []) or []),
        live_identity_sso_targets=list(getattr(opts, "live_identity_sso_targets", []) or []),
        live_api_security_targets=list(getattr(opts, "live_api_security_targets", []) or []),
        noise_profile=getattr(opts, "noise_profile", "normal") or "normal",
        ua_rotation=bool(getattr(opts, "ua_rotation", False)),
        approval_policy=getattr(opts, "approval_policy", "") or "",
        approval_decider=getattr(opts, "approval_decider", "operator") or "operator",
        import_files=list(getattr(opts, "import_files", []) or []),
        scan_client_discovery=bool(getattr(opts, "scan_client_discovery", True)),
        scan_spa_catalog=bool(getattr(opts, "scan_spa_catalog", True)),
        enable_dedup=not getattr(opts, "no_dedup", False),
        scope_path_containment=not getattr(opts, "no_scope_path", False),
        feedback_profile=getattr(opts, "feedback_profile", "") or "",
        custom_headers=_parse_headers(opts.header),
    )
    if getattr(opts, "user_agent", ""):
        settings_kwargs["user_agent"] = opts.user_agent
    settings = RipperSettings(**settings_kwargs)
    if seeded_state is not None:
        # Shared across this run's seeded targets; worker adopts it.
        settings._seeded_run_state = seeded_state

    _cleanup_warn = _cleanup_dry_run_warning(
        bool(getattr(opts, "live_cleanup", False)),
        bool(getattr(opts, "live_execute", False)))
    if _cleanup_warn:
        print(_yellow(_cleanup_warn), file=sys.stderr)
    if not opts.quiet:
        print(f"\n{_cyan('Target:')} {display_url}")
        print(f"{_cyan('Profile:')} {opts.profile}")
        print(f"{_cyan('Depth:')} {opts.depth}")
        print(f"{_cyan('Tools:')} {'disabled' if opts.no_tools else 'enabled'}")
        print(f"{_cyan('Scenario Probes:')} {'disabled' if opts.no_scenarios else 'active (Bug Bounty Intel)'}")
        if active_scanners_list:
            print(f"{_cyan('Filtered Scanners:')} {', '.join(active_scanners_list)}")
        print()

    try:
        from .worker import RipperWorker
        from .report import generate_html_report
        from . import history

        # Telemetry streamer for agent / CI-CD pipeline integration
        def emit_stream(data: dict):
            if not (getattr(opts, "json_stream", False) or getattr(opts, "stream_file", None)):
                return
            import json as json_mod
            line = json_mod.dumps(data, default=str)
            if getattr(opts, "json_stream", False):
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
            if getattr(opts, "stream_file", None):
                try:
                    stream_dir = os.path.dirname(os.path.abspath(opts.stream_file))
                    if stream_dir:
                        os.makedirs(stream_dir, exist_ok=True)
                    with open(opts.stream_file, "a", encoding="utf-8") as sf:
                        sf.write(line + "\n")
                except Exception:
                    pass

        emit_stream({
            "event": "scan_started",
            "target": display_url,
            "profile": opts.profile,
            "depth": opts.depth,
            "timestamp": time.time(),
        })

        # Offline intel freshness check (never auto-downloads during scans)
        intel_warning_printed = False
        try:
            from .intelligence.updater import check_intel_freshness
            from .report import _strip_userinfo
            freshness = check_intel_freshness()
            if freshness.get("stale") and freshness.get("warning"):
                intel_warn_msg = freshness["warning"]
                emit_stream({
                    "event": "intel_stale",
                    "target": _strip_userinfo(url),
                    "age_days": freshness.get("age_days"),
                    "max_age_days": freshness.get("max_age_days"),
                    "kev_version": freshness.get("kev_version"),
                    "refresh_command": freshness.get("refresh_command"),
                    "warning": intel_warn_msg,
                    "timestamp": time.time(),
                })
                if not opts.quiet:
                    print(_yellow(f"[!] WARNING: {intel_warn_msg}"), file=sys.stderr)
                    intel_warning_printed = True
        except Exception:
            pass

        worker_kwargs: Dict[str, Any] = {}
        if auth_manager is not None:
            worker_kwargs["auth_manager"] = auth_manager
        if "ask" in (getattr(settings, "approval_policy", "") or ""):
            worker_kwargs["approval_prompt"] = _approval_prompt
        try:
            worker = RipperWorker(settings, **worker_kwargs)
        except TypeError:
            # Older/mocked worker signatures without approval_prompt.
            worker_kwargs.pop("approval_prompt", None)
            worker = RipperWorker(settings, **worker_kwargs)

        # Track WAF and rate limit indicators
        rate_limited = False
        waf_blocked = False

        # Connect progress to stdout
        def on_progress(event):
            nonlocal rate_limited, waf_blocked
            msg = (event.message or "").lower()
            if "http 429" in msg or "too many requests" in msg or "rate limited on" in msg:
                rate_limited = True
            if "waf block" in msg or "waf challenge" in msg or "access denied by waf" in msg:
                waf_blocked = True

            # Emit streaming NDJSON event
            if event.event_type == EventType.PHASE_CHANGE:
                emit_stream({
                    "event": "phase_change",
                    "target": display_url,
                    "phase": event.phase,
                    "message": event.message,
                    "timestamp": time.time(),
                })
            elif event.event_type == EventType.SCAN_FINDING and event.finding:
                f = event.finding
                emit_stream({
                    "event": "finding_discovered",
                    "target": display_url,
                    "severity": f.severity.value,
                    "category": f.category,
                    "title": f.title,
                    "url": _redact_url_for_display(f.url),
                    "timestamp": time.time(),
                })
            elif event.event_type == EventType.FILE_DOWNLOADED:
                emit_stream({
                    "event": "crawl_progress",
                    "target": display_url,
                    "downloaded": event.downloaded,
                    "total": event.total,
                    "timestamp": time.time(),
                })

            if opts.quiet:
                return
            if event.event_type == EventType.PHASE_CHANGE:
                print(f"\n{_bold(_cyan(f'[{event.phase}]'))}")
            elif event.event_type == EventType.LOG:
                msg_text = event.message or ""
                if msg_text.startswith(("Scan Plan Estimate", "Scan Plan Actuals")):
                    print(f"\n{_cyan(msg_text)}")
                elif opts.verbose and not (intel_warning_printed and "intel data is stale" in msg_text.lower()):
                    print(f"  {_dim(msg_text)}")
            elif event.event_type == EventType.SCAN_PROGRESS:
                # Scanner _log lines (phase budgets, catalog counts):
                # verbose only, previously dropped entirely.
                if opts.verbose:
                    print(f"  {_dim(event.message or '')}")
            elif event.event_type == EventType.SCAN_FINDING:
                f = event.finding
                if f:
                    sev = f.severity.value
                    color_fn = _red if sev in ("CRITICAL", "HIGH") else (_yellow if sev == "MEDIUM" else _dim)
                    print(f"  {color_fn(f'[{sev}]')} {f.title}")
            elif event.event_type == EventType.FILE_DOWNLOADED:
                if opts.verbose:
                    print(f"  {_dim(f'Downloaded: {event.downloaded}/{event.total}')}")

        worker_errors: List[str] = []
        worker.error.connect(lambda err: worker_errors.append(str(err)))
        worker.progress.connect(on_progress)

        # Run the scan
        start = time.time()
        try:
            worker.run()
        except KeyboardInterrupt:
            worker.cancel()
            raise
        elapsed = time.time() - start

        report = worker.report
        if not report:
            if worker_errors:
                for werr in worker_errors:
                    print(_red(f"Scan error: {_redact_message(werr)}"), file=sys.stderr)
            else:
                print(_red("Scan produced no report"), file=sys.stderr)
            return 1

        # Check for unreachable target
        if getattr(report, "unreachable", False) is True or (
            getattr(report, "rip_report", None) and getattr(report.rip_report, "unreachable", False) is True
        ):
            print(_red(f"\nTarget unreachable: Could not connect to {display_url}"), file=sys.stderr)
            emit_stream({
                "event": "target_unreachable",
                "target": display_url,
                "error": "Connection failed / Target unreachable",
                "timestamp": time.time(),
            })
            return 3

        # Gather findings
        all_findings = []
        for sr in report.scan_results:
            all_findings.extend(sr.findings)

        attack_chains = getattr(report, "attack_chains", []) or []

        # Save to history
        try:
            history.save_scan(all_findings, url, attack_chains=attack_chains)
        except Exception:
            pass

        # Engagement memory: record run + diff vs previous run for target
        if getattr(settings, "engagement_memory", True):
            try:
                from .engagement import EngagementStore
                store = EngagementStore(
                    getattr(settings, "engagement_db_path", "") or None)
                report.engagement = store.record_run(report, url)
                if not opts.quiet:
                    d = report.engagement.get("diff", {}).get("summary", {})
                    if d.get("first_run"):
                        print(f"  Engagement memory: first recorded run for this target "
                              f"(run #{report.engagement.get('run_id')})")
                    else:
                        print(f"  Engagement diff vs previous run: "
                              f"{d.get('new', 0)} new, {d.get('fixed', 0)} fixed, "
                              f"{d.get('persisting', 0)} persisting")
            except Exception as exc:
                if not opts.quiet:
                    print(_yellow(f"  Engagement memory notice: {exc}"), file=sys.stderr)

        # Print summary
        crit = sum(1 for f in all_findings if f.severity.value == "CRITICAL")
        high = sum(1 for f in all_findings if f.severity.value == "HIGH")
        med = sum(1 for f in all_findings if f.severity.value == "MEDIUM")
        low = sum(1 for f in all_findings if f.severity.value == "LOW")
        info = sum(1 for f in all_findings if f.severity.value == "INFO")

        emit_stream({
            "event": "scan_completed",
            "target": display_url,
            "elapsed_seconds": round(elapsed, 2),
            "findings_count": len(all_findings),
            "critical": crit,
            "high": high,
            "medium": med,
            "low": low,
            "info": info,
            "attack_chains": len(attack_chains),
            "timestamp": time.time(),
        })

        # Detect WAF block or Rate limiting in findings
        for f in all_findings:
            title_lower = f.title.lower()
            cat_lower = f.category.lower()
            if "http 429" in title_lower or "too many requests" in title_lower or "rate limit encountered" in title_lower:
                rate_limited = True
            if ("waf" in cat_lower or "waf" in title_lower) and any(kw in title_lower for kw in ("challenge", "blocked", "access denied", "block", "enforced")):
                waf_blocked = True
            if f.metadata and f.metadata.get("waf_blocked") is True:
                waf_blocked = True

        if report.rip_report:
            for fr in report.rip_report.files:
                if fr.status == 429 or "rate limited" in (fr.error or "").lower():
                    rate_limited = True
                elif fr.status == 403 and any(w in (fr.error or "").lower() for w in ("waf", "cloudflare", "akamai", "blocked", "challenge")):
                    waf_blocked = True

            if report.rip_report.pages_crawled == 0 and not waf_blocked and not rate_limited:
                for fr in report.rip_report.files:
                    if fr.status == 403:
                        waf_blocked = True
                        break

        if not opts.quiet:
            from .report import _effective_confidence
            verified_findings = [f for f in all_findings if _effective_confidence(f)[0] == "VERIFIED"]
            print(f"\n{_bold('Scan Complete')} ({elapsed:.1f}s)")
            print(f"  {_red(f'CRITICAL: {crit}')}  {_red(f'HIGH: {high}')}  "
                  f"{_yellow(f'MEDIUM: {med}')}  LOW: {low}  INFO: {info}")
            ver_note = f" ({len(verified_findings)} verified with machine proof)" if verified_findings else ""
            print(f"  Total: {len(all_findings)} findings{_green(ver_note)}")
            if verified_findings:
                print(f"  {_green(f'Verified Vulnerabilities ({len(verified_findings)}):')}")
                for vf in verified_findings:
                    vf_sev = getattr(vf.severity, "value", str(vf.severity))
                    sev_col = _red if vf_sev in ("CRITICAL", "HIGH") else _yellow
                    v_name = (vf.metadata or {}).get("proof", {}).get("validator", "proof-layer")
                    print(f"    ✓ {sev_col(f'[{vf_sev}]')} {vf.title} {_dim(f'[{v_name}: proof attached]')}")
            if attack_chains:
                print(f"  {_red(f'Attack Chains ({len(attack_chains)}):')}")
                for ch in attack_chains:
                    ch_sev = getattr(ch.severity, "value", str(ch.severity))
                    color_fn = _red if ch_sev in ("CRITICAL", "HIGH") else _yellow
                    step_count = len(getattr(ch, "steps", []))
                    print(f"    ➜ {color_fn(f'[{ch_sev}]')} {ch.name} ({step_count} steps)")

        # Generate HTML report
        if out_html:
            os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
            html = generate_html_report(report)
            with open(out_html, "w", encoding="utf-8") as f:
                f.write(html)
            if not opts.quiet:
                print(f"\n  Report: {_green(os.path.abspath(out_html))}")

            if opts.open:
                try:
                    webbrowser.open(f"file://{os.path.abspath(out_html)}")
                except Exception as wb_err:
                    if opts.verbose:
                        print(_yellow(f"Could not open browser: {wb_err}"))

        # Generate JSON report
        if out_json:
            import json as json_mod
            from .report import (_dumps_strict, _normalize_finding_for_report,
                                 _strip_userinfo, build_findings_summary)
            os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
            risk_score_val = getattr(report, "risk_score", "N/A")
            if not isinstance(risk_score_val, (str, int, float, bool)):
                risk_score_val = str(risk_score_val)

            chains_export = []
            for ch in attack_chains:
                if hasattr(ch, "to_dict"):
                    chains_export.append(ch.to_dict())
                elif isinstance(ch, dict):
                    chains_export.append(ch)

            findings_summary = build_findings_summary(all_findings)
            exported_findings = []
            for f in all_findings:
                item = _normalize_finding_for_report(f, evidence_max_len=500)
                meta_clean = {}
                for k, v in (item.get("metadata") or {}).items():
                    if k == "proof":
                        continue
                    if isinstance(v, (str, int, float, bool, dict, list)):
                        meta_clean[k] = v
                if "proof" in item:
                    meta_clean["proof"] = item["proof"]
                    meta_clean["proof_attached"] = True
                else:
                    meta_clean["proof_attached"] = False
                item["metadata"] = meta_clean
                exported_findings.append(item)

            from .anomalies import build_anomaly_summary
            anomaly_summary = build_anomaly_summary(getattr(report, "all_anomalies", []) or [])
            data = {
                "target": _strip_userinfo(url),
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "elapsed_seconds": round(elapsed, 1),
                "risk_score": risk_score_val,
                "finding_count": len(all_findings),
                "verified_count": findings_summary["counts_by_confidence"]["VERIFIED"],
                "findings_summary": findings_summary,
                "anomaly_summary": anomaly_summary,
                "anomalies": anomaly_summary["items"],
                "attack_chains": chains_export,
                "findings": exported_findings,
            }
            if getattr(report, "scan_plan", None):
                data["scan_plan"] = report.scan_plan
            data["candidate_queue"] = getattr(report, "candidate_queue", {}) or {}
            data["whitebox"] = getattr(report, "whitebox", {}) or {}
            from .specialist_registry import (
                SPECIALIST_MODULES as _SPECIALISTS,
                build_specialist_coverage as _coverage)
            for _m in _SPECIALISTS:
                data[_m.report_field] = getattr(report, _m.report_field, {}) or {}
            data["specialist_coverage"] = (
                getattr(report, "specialist_coverage", None)
                or _coverage(report, settings=settings))
            data["hypothesis_ledger"] = getattr(report, "hypothesis_ledger", {}) or {}
            data["noise_profile"] = getattr(report, "noise_profile", {}) or {}
            data["approval_gates"] = getattr(report, "approval_gates", {}) or {}
            data["imported_surface"] = getattr(report, "imported_surface", {}) or {}
            data["specialist_orchestration"] = getattr(report, "specialist_orchestration", {}) or {}
            data["asset_graph"] = getattr(report, "asset_graph", {}) or {}
            data["task_leases"] = getattr(report, "task_leases", {}) or {}
            data["ai_summary"] = getattr(report, "ai_summary", "") or ""
            data["http_budget"] = getattr(report, "http_budget", {}) or {}
            data["chain_execution"] = getattr(report, "chain_execution", {}) or {}
            data["counterfactual_experiments"] = getattr(report, "counterfactual_experiments", {}) or {}
            with open(out_json, "w", encoding="utf-8") as f:
                f.write(_dumps_strict(data, indent=2))
            if not opts.quiet:
                print(f"  JSON:   {_green(os.path.abspath(out_json))}")

        # Generate SARIF 2.1.0 report
        if out_sarif:
            from .sarif import save_sarif_report
            save_sarif_report(report, out_sarif, include_all=bool(getattr(opts, "sarif_all", False)))
            if not opts.quiet:
                print(f"  SARIF:  {_green(os.path.abspath(out_sarif))}")

        # Human-review renderer drafts (files only, never submitted)
        renderer_dir = getattr(opts, "renderer_dir", "") or ""
        if renderer_dir:
            from .renderers import write_renderers
            formats = [f for f in (getattr(opts, "renderer_formats", "") or "").split(",") if f.strip()] or None
            written = write_renderers(report, renderer_dir, formats=formats)
            if not opts.quiet:
                for fmt, paths in written.items():
                    print(f"  {fmt}: {len(paths)} draft file(s) in {_green(os.path.abspath(renderer_dir))}")

        # Baseline Diffing
        if getattr(opts, "diff", None):
            _handle_diff(
                all_findings,
                opts.diff,
                asset_dir,
                quiet=opts.quiet,
                emit_fn=emit_stream,
            )

        # Semantic Exit Code Resolution:
        # 2 = CRITICAL or HIGH findings present
        # 3 = Target unreachable (connection refused, DNS failure, timeout)
        # 4 = Rate limited (429)
        # 5 = WAF blocked (403)
        # 6 = Candidate queue incomplete (unresolved leads; not clean)
        # 0 = Clean scan
        if crit > 0 or high > 0:
            return 2
        if waf_blocked:
            return 5
        if rate_limited:
            return 4
        if getattr(settings, "candidate_fail_on_incomplete", True):
            try:
                from .candidates import build_candidate_queue, queue_is_incomplete
                queue = getattr(report, "candidate_queue", None) or {}
                if not queue:
                    queue = build_candidate_queue(report, scan_complete=True)
                    report.candidate_queue = queue
                if queue_is_incomplete(queue):
                    if not opts.quiet:
                        summary = queue.get("summary") or {}
                        print(_yellow(
                            f"  Candidate queue incomplete: {summary.get('incomplete', 0)} "
                            "unresolved candidate(s); result is not clean (exit 6)."))
                    return 6
            except Exception:
                pass
        return 0

    except Exception as e:
        print(_red(f"Scan error: {_redact_message(e)}"), file=sys.stderr)
        if opts.verbose:
            import traceback
            traceback.print_exc()
        return 1


cli_main = run_cli
