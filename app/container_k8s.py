"""Offline container & Kubernetes posture analyzer.

Evaluates operator-provided local files only -- Dockerfiles, container image
config JSON (``docker inspect`` / OCI image config), docker-compose files,
and Kubernetes manifests (multi-document YAML or JSON, including RBAC and
NetworkPolicy) -- without contacting a registry, daemon, or cluster.

All findings carry ``tier="observed"`` (proof is a feature, not a limiter:
static configuration evidence is reported as observed, never dressed up as
dynamically verified).  Secret values are redacted to a SHA-256 fingerprint
before they can reach evidence, metadata, summaries, or error strings.

Wave 31 D4 adds offline corpus discovery over cluster/workload/image/
registry snapshots plus admission/deploy/pull activity aggregates and a
snapshot differential (``app.container_diff``); aggregates are provided
data, never VERIFIED, and discovery makes no cluster/registry calls and
uses no credentials.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .models import Finding, ScanResult, Severity
from .scanners.base import BaseScanner
from .templates.yaml_loader import YamlParseError, load_yaml

# ---------------------------------------------------------------------------
# Shared helpers: redaction, secret detection, image references
# ---------------------------------------------------------------------------

_SECRET_NAME_RE = re.compile(
    r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|client[_-]?secret|auth[_-]?key|"
    r"session[_-]?key|encryption[_-]?key|signing[_-]?key|dsn|"
    r"connection[_-]?string)"
)
_SECRET_VALUE_RES = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                       # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),             # GitHub token
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),                  # API secret key
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),           # Slack token
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"),
)
_PLACEHOLDER_VALUES = {
    "", "null", "none", "changeme", "change-me", "example", "placeholder",
    "redacted", "xxx", "xxxx", "todo", "your-secret", "your_secret",
    "insert-here", "not-set", "unset", "default",
}

_SENSITIVE_PORTS = {
    22: "SSH", 23: "Telnet", 2375: "Docker daemon (plaintext)",
    2376: "Docker daemon (TLS)", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 6443: "Kubernetes API", 9200: "Elasticsearch",
    10250: "kubelet", 11211: "memcached", 27017: "MongoDB",
    2379: "etcd", 2380: "etcd peer", 8500: "Consul", 15672: "RabbitMQ mgmt",
}

_DANGEROUS_CAPS = {
    "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE",
    "DAC_READ_SEARCH", "SETUID", "SETGID", "SYS_MODULE", "SYS_RAWIO",
    "SYS_TIME", "NET_RAW", "MKNOD", "AUDIT_CONTROL", "MAC_ADMIN",
    "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "LEASE", "LINUX_IMMUTABLE",
}


def _redact(value: Any) -> str:
    text = str(value or "")
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"[redacted sha256:{digest} len={len(text)}]"


def _is_placeholder(value: str) -> bool:
    text = str(value or "").strip().strip("'\"")
    if text.lower() in _PLACEHOLDER_VALUES:
        return True
    # Variable / template references are not literal secrets.
    if text.startswith(("$", "{{", "<")) or "${" in text:
        return True
    return False


def _looks_like_secret(name: str, value: Any) -> bool:
    """True for a literal secret value (by name or by value shape)."""
    if value is None or isinstance(value, (dict, list)):
        return False
    text = str(value).strip()
    if _is_placeholder(text) or len(text) < 4:
        return False
    if _SECRET_NAME_RE.search(str(name or "")):
        return True
    return any(rx.search(text) for rx in _SECRET_VALUE_RES)


def _secret_value_shape(text: str) -> bool:
    return any(rx.search(text or "") for rx in _SECRET_VALUE_RES)


def _parse_image_ref(image: str) -> Tuple[str, str, str]:
    """Return (repository, tag, digest) for an image reference."""
    ref = str(image or "").strip()
    digest = ""
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        repo, tag = ref.rsplit(":", 1)
    else:
        repo, tag = ref, ""
    return repo, tag, digest


def _image_pin_state(image: str) -> str:
    """'digest' | 'tag' | 'unpinned' | 'unknown' (variable/scratch/empty)."""
    ref = str(image or "").strip()
    if not ref or ref == "scratch" or "$" in ref or "{{" in ref:
        return "unknown"
    _repo, tag, digest = _parse_image_ref(ref)
    if digest:
        return "digest"
    if tag and tag.lower() != "latest":
        return "tag"
    return "unpinned"


_MAX_LIST = 10000
_MAX_FINDINGS = 10000
_MAX_DOCS = 10000


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value[:_MAX_LIST]
    if isinstance(value, tuple):
        return list(value)[:_MAX_LIST]
    return [value]


def _as_str_list(value: Any) -> List[str]:
    return [str(v) for v in _as_list(value) if v is not None]


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    return False


def _finding(
    findings: List[Finding],
    *,
    check_id: str,
    severity: Severity,
    title: str,
    description: str,
    resource: str = "",
    evidence: str = "",
    remediation: str = "",
    cwe: str = "CWE-276",
    file_path: str = "",
    line_number: int = 0,
    confidence: str = "LIKELY",
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    meta: Dict[str, Any] = {
        "tier": "observed",
        "mode_lane": "container_k8s",
        "check_id": check_id,
        "resource": resource,
        "cwe": cwe,
    }
    if extra:
        meta.update(extra)
    if len(findings) >= _MAX_FINDINGS:
        return
    findings.append(
        Finding(
            severity=severity,
            category="container_k8s",
            title=title,
            description=description,
            evidence=str(evidence or "")[:500],
            file_path=file_path,
            line_number=int(line_number or 0),
            remediation=remediation,
            confidence=confidence,
            metadata=meta,
            tier="observed",
        )
    )


# ---------------------------------------------------------------------------
# Dockerfile analysis
# ---------------------------------------------------------------------------

_SECRET_FILE_RE = re.compile(
    r"(?i)(^|/)(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)(\..*)?|"
    r".*\.(pem|key|p12|pfx|keystore|jks)|credentials(\..*)?|"
    r"\.aws/credentials|kubeconfig|\.kube/config|\.npmrc|\.pypirc|"
    r"\.docker/config\.json)$"
)
_CURL_PIPE_RE = re.compile(
    r"(?i)\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|python\d?|perl|ruby|node)\b"
    r"|\b(sh|bash)\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"
    r"|\b(sh|bash)\s+<\(\s*(curl|wget)\b"
)
_ASSIGN_RE = re.compile(r"(?i)\b([A-Za-z_][A-Za-z0-9_]*)=([^\s'\";|&]+)")
_BEARER_RE = re.compile(r"(?i)authorization:\s*bearer\s+([^\s'\"]+)")


def _dockerfile_instructions(text: str) -> List[Tuple[str, str, int]]:
    """Parse (instruction, args, start_line), joining continuations."""
    out: List[Tuple[str, str, int]] = []
    lines = str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    buf = ""
    start = 0
    for idx, raw in enumerate(lines, start=1):
        line = raw.rstrip()
        if not buf:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            start = idx
            buf = line
        else:
            buf += "\n" + line
        if line.endswith("\\"):
            buf = buf[:-1] + " "
            continue
        m = re.match(r"\s*([A-Za-z]+)\s+(.*)$", buf, re.S)
        if m:
            out.append((m.group(1).upper(), " ".join(m.group(2).split()), start))
        buf = ""
    if buf.strip():
        m = re.match(r"\s*([A-Za-z]+)\s+(.*)$", buf, re.S)
        if m:
            out.append((m.group(1).upper(), " ".join(m.group(2).split()), start))
    return out


def _split_shell_args(args: str) -> List[str]:
    """Split COPY/ADD args honoring JSON-array form and --flags."""
    text = args.strip()
    flags: List[str] = []
    while text.startswith("--"):
        parts = text.split(None, 1)
        flags.append(parts[0])
        text = parts[1].strip() if len(parts) > 1 else ""
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return flags + [str(p) for p in parsed]
        except (ValueError, TypeError, RecursionError):
            pass
    return flags + text.split()


def analyze_dockerfile(text: str, file_path: str = "Dockerfile") -> List[Finding]:
    findings: List[Finding] = []
    instructions = _dockerfile_instructions(text)
    if not instructions:
        return findings

    # Stage tracking: final stage decides USER / HEALTHCHECK.
    stage_names: Set[str] = set()
    stage_index = -1
    final_user: Optional[Tuple[str, int]] = None
    final_healthcheck = False
    seen_from = False

    for instr, args, line in instructions:
        if instr == "FROM":
            seen_from = True
            stage_index += 1
            final_user = None
            final_healthcheck = False
            tokens = [t for t in args.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stage_names.add(tokens[2].lower())
            if image.lower() not in stage_names and _image_pin_state(image) == "unpinned":
                _finding(
                    findings, check_id="dockerfile.base_image_unpinned",
                    severity=Severity.MEDIUM,
                    title=f"Unpinned base image: {image}",
                    description="Base image has no tag/digest or uses 'latest'; "
                                "builds are not reproducible and can silently "
                                "pull a compromised or breaking image.",
                    resource=image, evidence=f"FROM {image}",
                    remediation="Pin the base image to a specific version tag, "
                                "ideally with a sha256 digest.",
                    cwe="CWE-829", file_path=file_path, line_number=line,
                )
        elif instr == "USER":
            final_user = (args.split()[0] if args.split() else "", line)
        elif instr == "HEALTHCHECK":
            if not args.strip().upper().startswith("NONE"):
                final_healthcheck = True
            else:
                final_healthcheck = False
        elif instr in ("ENV", "ARG"):
            pairs: List[Tuple[str, str]] = []
            if "=" in args:
                for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S*)", args):
                    pairs.append((m.group(1), m.group(2).strip("'\"")))
            else:
                parts = args.split(None, 1)
                if len(parts) == 2:
                    pairs.append((parts[0], parts[1]))
            for name, value in pairs:
                if _looks_like_secret(name, value):
                    _finding(
                        findings,
                        check_id="dockerfile.secret_env" if instr == "ENV"
                        else "dockerfile.secret_arg",
                        severity=Severity.HIGH,
                        title=f"Secret baked into image via {instr} {name}",
                        description=f"{instr} values persist in image config/history "
                                    "and are readable by anyone who can pull the image.",
                        resource=name,
                        evidence=f"{instr} {name}={_redact(value)}",
                        remediation="Inject secrets at runtime (orchestrator secrets) "
                                    "or via BuildKit secret mounts; rotate the value.",
                        cwe="CWE-798", file_path=file_path, line_number=line,
                    )
        elif instr == "LABEL":
            for m in re.finditer(r"([A-Za-z0-9_.\-/]+)=(\"[^\"]*\"|'[^']*'|\S*)", args):
                if _looks_like_secret(m.group(1), m.group(2).strip("'\"")):
                    _finding(
                        findings, check_id="dockerfile.secret_label",
                        severity=Severity.HIGH,
                        title=f"Secret in image LABEL {m.group(1)}",
                        description="Labels are stored in image config and readable "
                                    "by anyone who can pull the image.",
                        resource=m.group(1),
                        evidence=f"LABEL {m.group(1)}={_redact(m.group(2))}",
                        remediation="Remove the secret from labels and rotate it.",
                        cwe="CWE-798", file_path=file_path, line_number=line,
                    )
        elif instr == "RUN":
            _analyze_dockerfile_run(findings, args, file_path, line)
        elif instr in ("COPY", "ADD"):
            parts = _split_shell_args(args)
            operands = [p for p in parts if not p.startswith("--")]
            sources = operands[:-1] if len(operands) >= 2 else []
            for src in sources:
                if instr == "ADD" and re.match(r"(?i)https?://", src):
                    _finding(
                        findings, check_id="dockerfile.add_remote",
                        severity=Severity.MEDIUM,
                        title="ADD fetches a remote URL without checksum verification",
                        description="Remote ADD content is not integrity-checked; a "
                                    "compromised or MITM'd source lands in the image.",
                        resource=src.split("?")[0],
                        evidence=f"ADD {src.split('?')[0]}",
                        remediation="Download with a pinned checksum/signature check, "
                                    "or vendor the artifact.",
                        cwe="CWE-494", file_path=file_path, line_number=line,
                    )
                elif _SECRET_FILE_RE.search(src) and not src.lower().endswith(
                        (".env.example", ".env.sample", ".env.template")):
                    _finding(
                        findings, check_id="dockerfile.secret_file_copy",
                        severity=Severity.HIGH,
                        title=f"Secret file copied into image: {src}",
                        description="Credential files baked into image layers remain "
                                    "recoverable from the image even if deleted later.",
                        resource=src, evidence=f"{instr} {src} ...",
                        remediation="Mount secrets at runtime; add the file to "
                                    ".dockerignore and rotate the credential.",
                        cwe="CWE-798", file_path=file_path, line_number=line,
                    )
                elif src in (".", "./", "*"):
                    _finding(
                        findings, check_id="dockerfile.copy_entire_context",
                        severity=Severity.MEDIUM,
                        title="Entire build context copied into image",
                        description="COPY of the whole context can sweep .git, local "
                                    "secrets, and credentials into the image unless "
                                    ".dockerignore is exhaustive.",
                        resource=src, evidence=f"{instr} {src} ...",
                        remediation="Copy only required paths and maintain a strict "
                                    ".dockerignore.",
                        cwe="CWE-200", file_path=file_path, line_number=line,
                    )
        elif instr == "EXPOSE":
            for token in args.split():
                port_text = token.split("/")[0]
                if port_text.isdigit() and int(port_text) in _SENSITIVE_PORTS:
                    port = int(port_text)
                    _finding(
                        findings, check_id="dockerfile.sensitive_port_exposed",
                        severity=Severity.MEDIUM,
                        title=f"Sensitive port exposed: {port} ({_SENSITIVE_PORTS[port]})",
                        description="The image declares a sensitive service port; "
                                    "publishing it can expose an admin/data service.",
                        resource=str(port), evidence=f"EXPOSE {token}",
                        remediation="Do not expose admin/data ports from application "
                                    "images; bind internal-only where required.",
                        cwe="CWE-200", file_path=file_path, line_number=line,
                    )
        elif instr == "VOLUME":
            for token in re.findall(r"[\"']?(/[A-Za-z0-9_.\-/]*)", args):
                if token.rstrip("/") in ("", "/etc", "/root", "/usr", "/bin",
                                         "/sbin", "/var", "/proc", "/sys"):
                    _finding(
                        findings, check_id="dockerfile.writable_sensitive_path",
                        severity=Severity.MEDIUM,
                        title=f"VOLUME over sensitive path: {token}",
                        description="Declaring a volume over a sensitive system path "
                                    "makes it writable/shared in ways that weaken the "
                                    "image's filesystem guarantees.",
                        resource=token, evidence=f"VOLUME {token}",
                        remediation="Use a dedicated data directory for volumes.",
                        cwe="CWE-732", file_path=file_path, line_number=line,
                    )
        elif instr in ("ENTRYPOINT", "CMD"):
            if not args.strip().startswith("["):
                _finding(
                    findings, check_id="dockerfile.shell_command",
                    severity=Severity.LOW,
                    title=f"{instr} uses shell form",
                    description="Shell-form commands run via /bin/sh -c, which "
                                "mishandles signals and widens injection surface.",
                    resource=instr, evidence=f"{instr} {args[:80]}",
                    remediation="Use exec (JSON array) form.",
                    cwe="CWE-78", file_path=file_path, line_number=line,
                    confidence="POSSIBLE",
                )

    if seen_from:
        if final_user is None:
            _finding(
                findings, check_id="dockerfile.root_user",
                severity=Severity.MEDIUM,
                title="No USER instruction in final stage (runs as root)",
                description="Without USER, the container process runs as root; a "
                            "compromise starts with full in-container privilege.",
                resource=file_path, evidence="final stage has no USER",
                remediation="Create a dedicated non-root user and set USER.",
                cwe="CWE-250", file_path=file_path,
            )
        else:
            user, line = final_user
            if user.split(":")[0] in ("root", "0", ""):
                _finding(
                    findings, check_id="dockerfile.root_user",
                    severity=Severity.HIGH,
                    title=f"Container runs as root (USER {user})",
                    description="Root in-container eases privilege escalation and "
                                "host impact after a compromise.",
                    resource=user, evidence=f"USER {user}",
                    remediation="Run as a dedicated non-root user (numeric UID).",
                    cwe="CWE-250", file_path=file_path, line_number=line,
                )
        if not final_healthcheck:
            _finding(
                findings, check_id="dockerfile.no_healthcheck",
                severity=Severity.LOW,
                title="No HEALTHCHECK in final stage",
                description="Without a healthcheck, orchestrators cannot tell a "
                            "wedged process from a healthy one.",
                resource=file_path, evidence="final stage has no HEALTHCHECK",
                remediation="Add a HEALTHCHECK probing the real service endpoint.",
                cwe="CWE-693", file_path=file_path, confidence="POSSIBLE",
            )
    return findings


def _analyze_dockerfile_run(
    findings: List[Finding], args: str, file_path: str, line: int
) -> None:
    # Privileged BuildKit instructions.
    for flag in ("--security=insecure", "--network=host"):
        if flag in args:
            _finding(
                findings, check_id="dockerfile.privileged_instruction",
                severity=Severity.HIGH,
                title=f"Privileged build instruction: RUN {flag}",
                description="This grants the build step host-level network or "
                            "disables build sandboxing.",
                resource=flag, evidence=f"RUN {flag} ...",
                remediation="Remove the privileged build flag; builds should be "
                            "sandboxed and offline-capable.",
                cwe="CWE-250", file_path=file_path, line_number=line,
            )
    if _CURL_PIPE_RE.search(args):
        _finding(
            findings, check_id="dockerfile.curl_pipe_shell",
            severity=Severity.HIGH,
            title="Remote script piped directly into a shell/interpreter",
            description="curl|sh executes unverified remote code at build time; "
                        "compromise of the source compromises the image.",
            resource="RUN", evidence="curl/wget ... | sh (URL redacted)",
            remediation="Download, verify checksum/signature, then execute.",
            cwe="CWE-494", file_path=file_path, line_number=line,
        )
    # Secrets embedded in the layer command itself.
    secret_hit: Optional[Tuple[str, str]] = None
    for m in _ASSIGN_RE.finditer(args):
        if _looks_like_secret(m.group(1), m.group(2)):
            secret_hit = (m.group(1), m.group(2))
            break
    if secret_hit is None:
        m = _BEARER_RE.search(args)
        if m and not _is_placeholder(m.group(1)):
            secret_hit = ("Authorization", m.group(1))
    if secret_hit is None and _secret_value_shape(args):
        secret_hit = ("credential", args)
    if secret_hit is not None:
        _finding(
            findings, check_id="dockerfile.secret_in_layer",
            severity=Severity.HIGH,
            title=f"Secret embedded in RUN layer ({secret_hit[0]})",
            description="RUN commands are stored in image history; the secret is "
                        "recoverable by anyone who can pull the image.",
            resource=secret_hit[0],
            evidence=f"RUN ... {secret_hit[0]}={_redact(secret_hit[1])} ...",
            remediation="Use BuildKit secret mounts and rotate the value.",
            cwe="CWE-798", file_path=file_path, line_number=line,
        )
    # Package manager hygiene.
    apt = re.search(r"\bapt(?:-get)?\s+install\b([^;&|]*)", args)
    if apt:
        packages = [t for t in apt.group(1).split()
                    if not t.startswith("-") and t not in ("\\",)]
        if "rm -rf /var/lib/apt/lists" not in args and \
                "rm -rf /var/lib/apt/lists/*" not in args:
            _finding(
                findings, check_id="dockerfile.apt_no_cleanup",
                severity=Severity.LOW,
                title="apt install without cleaning package lists",
                description="Leftover apt lists bloat the layer and leave stale "
                            "package metadata in the image.",
                resource="apt", evidence="apt-get install ... (no rm of lists)",
                remediation="Append 'rm -rf /var/lib/apt/lists/*' in the same RUN.",
                cwe="CWE-693", file_path=file_path, line_number=line,
                confidence="POSSIBLE",
            )
        unpinned = [p for p in packages if "=" not in p]
        if unpinned:
            _finding(
                findings, check_id="dockerfile.apt_unpinned",
                severity=Severity.LOW,
                title=f"apt packages installed without version pinning: "
                      f"{', '.join(unpinned[:6])}",
                description="Unpinned packages make builds non-reproducible and "
                            "can pull unexpected versions.",
                resource="apt", evidence=f"apt-get install {' '.join(unpinned[:6])}",
                remediation="Pin package versions (pkg=version) where feasible.",
                cwe="CWE-829", file_path=file_path, line_number=line,
                confidence="POSSIBLE",
            )
    if re.search(r"\bapk\s+add\b", args) and "--no-cache" not in args:
        _finding(
            findings, check_id="dockerfile.apk_no_cache",
            severity=Severity.LOW,
            title="apk add without --no-cache",
            description="The apk cache is left in the image layer.",
            resource="apk", evidence="apk add ... (no --no-cache)",
            remediation="Use 'apk add --no-cache'.",
            cwe="CWE-693", file_path=file_path, line_number=line,
            confidence="POSSIBLE",
        )
    # World-writable / setuid.
    for m in re.finditer(r"\bchmod\s+(?:-R\s+)?([0-7]{3,4}|[ugoa]*\+[rwxst]+|a\+w|o\+w)\s+([^\s;&|]+)", args):
        mode, path = m.group(1), m.group(2)
        is_setuid = (len(mode) == 4 and mode[0] in "4567") or "+s" in mode
        is_world_writable = (
            (mode.isdigit() and mode[-1] in "2367") or mode in ("a+w", "o+w")
            or "+w" in mode and ("a" in mode or "o" in mode)
        )
        if is_setuid:
            _finding(
                findings, check_id="dockerfile.setuid_binary",
                severity=Severity.HIGH,
                title=f"Setuid/setgid bit set on {path}",
                description="Setuid binaries are a classic in-container privilege "
                            "escalation primitive.",
                resource=path, evidence=f"chmod {mode} {path}",
                remediation="Remove setuid/setgid; use capabilities or a helper "
                            "service instead.",
                cwe="CWE-250", file_path=file_path, line_number=line,
            )
        elif is_world_writable:
            sensitive = path.startswith(("/etc", "/usr", "/bin", "/sbin",
                                          "/root", "/var", "/proc", "/sys"))
            _finding(
                findings, check_id="dockerfile.world_writable",
                severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                title=f"World-writable permissions on {path}",
                description="World-writable paths let any in-container user (or a "
                            "compromised process) tamper with code/config.",
                resource=path, evidence=f"chmod {mode} {path}",
                remediation="Grant least-privilege ownership/mode (e.g. 750/640).",
                cwe="CWE-732", file_path=file_path, line_number=line,
            )


# ---------------------------------------------------------------------------
# Image config JSON analysis (docker inspect / OCI image config)
# ---------------------------------------------------------------------------

_IMAGE_CONFIG_KEYS = {
    "User", "Env", "Entrypoint", "Cmd", "ExposedPorts", "Labels",
    "Healthcheck", "Volumes", "WorkingDir", "OnBuild",
}


def _image_config_of(data: Any) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """Return (outer, config) if *data* looks like an image config/inspect."""
    if isinstance(data, list):
        for item in data:
            found = _image_config_of(item)
            if found:
                return found
        return None
    if not isinstance(data, dict):
        return None
    for key in ("Config", "config"):
        cfg = data.get(key)
        if isinstance(cfg, dict) and (_IMAGE_CONFIG_KEYS & set(cfg.keys())):
            return data, cfg
    if _IMAGE_CONFIG_KEYS & set(data.keys()) and (
            "Env" in data or "Entrypoint" in data or "ExposedPorts" in data):
        return data, data
    return None


def analyze_image_config(data: Any, file_path: str = "image-config.json") -> List[Finding]:
    findings: List[Finding] = []
    found = _image_config_of(data)
    if not found:
        return findings
    outer, cfg = found
    resource = file_path

    user = str(cfg.get("User") or "").strip()
    if user.split(":")[0] in ("", "root", "0"):
        _finding(
            findings, check_id="image.root_user",
            severity=Severity.HIGH if user else Severity.MEDIUM,
            title="Image config runs as root" + (f" (User={user})" if user else " (no User set)"),
            description="Containers from this image start as root unless the "
                        "orchestrator overrides the user.",
            resource=resource, evidence=f"User={user or '(empty)'}",
            remediation="Set a non-root USER in the Dockerfile and rebuild.",
            cwe="CWE-250", file_path=file_path,
        )
    for entry in _as_str_list(cfg.get("Env")):
        if "=" in entry:
            name, value = entry.split("=", 1)
            if _looks_like_secret(name, value):
                _finding(
                    findings, check_id="image.secret_env",
                    severity=Severity.HIGH,
                    title=f"Secret in image config Env: {name}",
                    description="Env values in image config are readable by anyone "
                                "who can pull/inspect the image.",
                    resource=name, evidence=f"{name}={_redact(value)}",
                    remediation="Remove from image, inject at runtime, rotate it.",
                    cwe="CWE-798", file_path=file_path,
                )
    labels = cfg.get("Labels") if isinstance(cfg.get("Labels"), dict) else {}
    for name, value in labels.items():
        if _looks_like_secret(str(name), value):
            _finding(
                findings, check_id="image.label_secret",
                severity=Severity.HIGH,
                title=f"Secret in image label: {name}",
                description="Labels are stored in image config and readable by "
                            "anyone who can pull the image.",
                resource=str(name), evidence=f"{name}={_redact(value)}",
                remediation="Remove the secret from labels and rotate it.",
                cwe="CWE-798", file_path=file_path,
            )
    exposed = cfg.get("ExposedPorts") if isinstance(cfg.get("ExposedPorts"), dict) else {}
    for port_key in exposed:
        port_text = str(port_key).split("/")[0]
        if port_text.isdigit() and int(port_text) in _SENSITIVE_PORTS:
            port = int(port_text)
            _finding(
                findings, check_id="image.sensitive_port_exposed",
                severity=Severity.MEDIUM,
                title=f"Sensitive port exposed in image config: {port} "
                      f"({_SENSITIVE_PORTS[port]})",
                description="Publishing this port can expose an admin/data service.",
                resource=str(port), evidence=f"ExposedPorts: {port_key}",
                remediation="Do not expose admin/data ports from app images.",
                cwe="CWE-200", file_path=file_path,
            )
    for field_name in ("Entrypoint", "Cmd"):
        value = cfg.get(field_name)
        shell_form = isinstance(value, str) and bool(value.strip())
        shell_wrap = (
            isinstance(value, list) and len(value) >= 2
            and str(value[0]).rsplit("/", 1)[-1] in ("sh", "bash", "zsh")
            and str(value[1]) == "-c"
        )
        if shell_form or shell_wrap:
            _finding(
                findings, check_id="image.entrypoint_shell",
                severity=Severity.LOW,
                title=f"Image {field_name} runs through a shell",
                description="Shell-wrapped entrypoints mishandle signals and widen "
                            "injection surface if arguments are interpolated.",
                resource=field_name,
                evidence=f"{field_name}: shell form",
                remediation="Use exec form with the binary directly.",
                cwe="CWE-78", file_path=file_path, confidence="POSSIBLE",
            )
            break
    if not cfg.get("Healthcheck"):
        _finding(
            findings, check_id="image.no_healthcheck",
            severity=Severity.LOW,
            title="Image config has no healthcheck",
            description="Orchestrators cannot tell a wedged process from a "
                        "healthy one without a healthcheck.",
            resource=resource, evidence="Healthcheck: (absent)",
            remediation="Add a HEALTHCHECK probing the real service endpoint.",
            cwe="CWE-693", file_path=file_path, confidence="POSSIBLE",
        )
    volumes = cfg.get("Volumes") if isinstance(cfg.get("Volumes"), dict) else {}
    for vol in volumes:
        if str(vol).rstrip("/") in ("", "/etc", "/root", "/usr", "/var",
                                     "/proc", "/sys"):
            _finding(
                findings, check_id="image.writable_sensitive_volume",
                severity=Severity.MEDIUM,
                title=f"Image declares volume over sensitive path: {vol}",
                description="Volumes over sensitive system paths weaken filesystem "
                            "guarantees and share state unexpectedly.",
                resource=str(vol), evidence=f"Volumes: {vol}",
                remediation="Use a dedicated data directory for volumes.",
                cwe="CWE-732", file_path=file_path,
            )
    tags = _as_str_list(outer.get("RepoTags"))
    if cfg.get("Image"):
        tags.append(str(cfg["Image"]))
    for tag in tags:
        if _image_pin_state(tag) == "unpinned":
            _finding(
                findings, check_id="image.unpinned_tag",
                severity=Severity.MEDIUM,
                title=f"Image reference is unpinned: {tag}",
                description="'latest'/untagged references are mutable; what runs "
                            "can change without a config change.",
                resource=tag, evidence=f"RepoTags: {tag}",
                remediation="Pin to a version tag, ideally with a sha256 digest.",
                cwe="CWE-829", file_path=file_path,
            )
    for layer in _as_list(outer.get("history")):
        if not isinstance(layer, dict):
            continue
        created_by = str(layer.get("created_by") or "")
        hit: Optional[Tuple[str, str]] = None
        for m in _ASSIGN_RE.finditer(created_by):
            if _looks_like_secret(m.group(1), m.group(2)):
                hit = (m.group(1), m.group(2))
                break
        if hit is None and _secret_value_shape(created_by):
            hit = ("credential", created_by)
        if hit is not None:
            _finding(
                findings, check_id="image.history_secret",
                severity=Severity.HIGH,
                title=f"Secret in image layer history ({hit[0]})",
                description="Layer history (created_by) is stored in the image "
                            "config and readable by anyone who can pull it.",
                resource=hit[0],
                evidence=f"history created_by ... {hit[0]}={_redact(hit[1])} ...",
                remediation="Rebuild without the secret in build commands; rotate it.",
                cwe="CWE-798", file_path=file_path,
            )
        if _CURL_PIPE_RE.search(created_by):
            _finding(
                findings, check_id="image.history_curl_pipe_shell",
                severity=Severity.MEDIUM,
                title="Image layer history shows curl|sh build step",
                description="A layer was built by piping a remote script into a "
                            "shell without integrity verification.",
                resource="history", evidence="history created_by: curl/wget ... | sh",
                remediation="Rebuild with checksum/signature-verified downloads.",
                cwe="CWE-494", file_path=file_path, confidence="POSSIBLE",
            )
    return findings


# ---------------------------------------------------------------------------
# docker-compose analysis
# ---------------------------------------------------------------------------

def _compose_env_pairs(environment: Any) -> List[Tuple[str, Optional[str]]]:
    pairs: List[Tuple[str, Optional[str]]] = []
    if isinstance(environment, dict):
        for name, value in environment.items():
            pairs.append((str(name), None if value is None else str(value)))
    elif isinstance(environment, list):
        for entry in environment:
            text = str(entry)
            if "=" in text:
                name, value = text.split("=", 1)
                pairs.append((name, value))
            else:
                pairs.append((text, None))  # passthrough from host env
    return pairs


def _compose_volume_source(volume: Any) -> Tuple[str, str, bool]:
    """Return (source, target, read_only) for short/long volume syntax."""
    if isinstance(volume, dict):
        source = str(volume.get("source") or volume.get("src") or "")
        target = str(volume.get("target") or volume.get("dst") or
                     volume.get("destination") or "")
        return source, target, _truthy(volume.get("read_only"))
    text = str(volume)
    parts = text.split(":")
    if len(parts) == 1:
        return "", parts[0], False
    # Windows drive letters aside, source:target[:mode]
    source, target = parts[0], parts[1]
    mode = parts[2] if len(parts) > 2 else ""
    return source, target, "ro" in mode.split(",")


def _is_host_path(source: str) -> bool:
    return source.startswith(("/", "~")) or source.startswith(".")


_SENSITIVE_HOST_PATHS = (
    "/etc", "/root", "/proc", "/sys", "/var/run", "/run", "/home",
    "/var/lib/docker", "/usr", "/bin", "/sbin", "/boot", "/dev",
)


def analyze_compose(doc: Dict[str, Any], file_path: str,
                    line_hint: Optional[Dict[str, int]] = None) -> List[Finding]:
    findings: List[Finding] = []
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return findings
    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        resource = f"compose/{svc_name}"
        line = (line_hint or {}).get(str(svc_name), 0)

        def add(check_id: str, severity: Severity, title: str, description: str,
                evidence: str, remediation: str, cwe: str = "CWE-250",
                confidence: str = "LIKELY") -> None:
            _finding(findings, check_id=check_id, severity=severity, title=title,
                     description=description, resource=resource, evidence=evidence,
                     remediation=remediation, cwe=cwe, file_path=file_path,
                     line_number=line, confidence=confidence)

        if _truthy(svc.get("privileged")):
            add("compose.privileged", Severity.CRITICAL,
                f"Compose service '{svc_name}' runs privileged",
                "Privileged containers have near-host access (all capabilities, "
                "device access); compromise is effectively host compromise.",
                "privileged: true",
                "Remove privileged; grant only the specific capability/device needed.")
        if str(svc.get("network_mode") or "").strip().lower() == "host":
            add("compose.host_network", Severity.HIGH,
                f"Compose service '{svc_name}' uses host network",
                "Host networking removes network isolation and exposes every "
                "listening socket on the host namespace.",
                "network_mode: host",
                "Use bridge networking with explicit published ports.")
        for key, check_id, label in (
                ("pid", "compose.host_pid", "PID"),
                ("ipc", "compose.host_ipc", "IPC")):
            if str(svc.get(key) or "").strip().lower() == "host":
                add(check_id, Severity.HIGH,
                    f"Compose service '{svc_name}' shares host {label} namespace",
                    f"Sharing the host {label} namespace lets the container see/"
                    "interfere with host processes and shared memory.",
                    f"{key}: host",
                    f"Remove '{key}: host' unless strictly required.")
        for key in ("uts", "cgroup"):
            if str(svc.get(key) or "").strip().lower() == "host":
                add("compose.host_namespace", Severity.MEDIUM,
                    f"Compose service '{svc_name}' shares host {key} namespace",
                    "Sharing host namespaces weakens container isolation.",
                    f"{key}: host", f"Remove '{key}: host'.")
        user = str(svc.get("user") or "").strip()
        if user and user.split(":")[0] in ("root", "0"):
            add("compose.root_user", Severity.HIGH,
                f"Compose service '{svc_name}' runs as root",
                "Root in-container eases privilege escalation after compromise.",
                f"user: {user}", "Run as a dedicated non-root UID.")
        caps = [c.upper() for c in _as_str_list(svc.get("cap_add"))]
        dangerous = [c for c in caps if c in _DANGEROUS_CAPS]
        if dangerous:
            add("compose.dangerous_capability",
                Severity.CRITICAL if "ALL" in dangerous else Severity.HIGH,
                f"Compose service '{svc_name}' adds dangerous capabilities: "
                f"{', '.join(dangerous)}",
                "Capabilities like SYS_ADMIN/ALL are close to privileged and "
                "enable container escape techniques.",
                f"cap_add: {', '.join(dangerous)}",
                "Drop ALL and add back only the minimum required capability.")
        devices = _as_str_list(svc.get("devices"))
        if devices:
            add("compose.devices", Severity.HIGH,
                f"Compose service '{svc_name}' maps host devices",
                "Direct device access can bypass filesystem/namespace isolation "
                "(e.g. raw disk or GPU/memory devices).",
                f"devices: {', '.join(devices[:4])}",
                "Remove device mappings or scope to the single required device.")
        for volume in _as_list(svc.get("volumes")):
            source, target, read_only = _compose_volume_source(volume)
            if "docker.sock" in source or "docker.sock" in target:
                add("compose.docker_sock_mount", Severity.CRITICAL,
                    f"Compose service '{svc_name}' mounts the Docker socket",
                    "Docker socket access is root-equivalent on the host: the "
                    "container can start privileged containers at will.",
                    f"volumes: {source}:{target}",
                    "Never mount docker.sock into app containers; use a scoped "
                    "proxy/API if orchestration access is truly required.")
            elif source.rstrip("/") == "" and source.startswith("/"):
                add("compose.host_root_volume",
                    Severity.HIGH if read_only else Severity.CRITICAL,
                    f"Compose service '{svc_name}' mounts host root filesystem",
                    "Mounting / gives the container the entire host filesystem"
                    + (" (read-only still exposes all host secrets)." if read_only
                       else " read-write."),
                    f"volumes: {source}:{target}" + (":ro" if read_only else ""),
                    "Mount only the specific data directory the service needs.")
            elif _is_host_path(source) and any(
                    source.rstrip("/") == p or source.startswith(p + "/")
                    for p in _SENSITIVE_HOST_PATHS):
                add("compose.host_sensitive_volume",
                    Severity.MEDIUM if read_only else Severity.HIGH,
                    f"Compose service '{svc_name}' mounts sensitive host path {source}",
                    "Sensitive host paths expose credentials/config or allow "
                    "tampering with the host.",
                    f"volumes: {source}:{target}" + (":ro" if read_only else ""),
                    "Mount a dedicated data directory instead.")
        for name, value in _compose_env_pairs(svc.get("environment")):
            if value is not None and _looks_like_secret(name, value):
                add("compose.env_secret", Severity.HIGH,
                    f"Compose service '{svc_name}' has literal secret in environment: {name}",
                    "Literal secrets in compose files end up in version control "
                    "and container inspection output.",
                    f"environment {name}={_redact(value)}",
                    "Use compose secrets / env_file outside VCS, or orchestrator "
                    "secrets; rotate the value.",
                    cwe="CWE-798")
        image = str(svc.get("image") or "").strip()
        if image and not svc.get("build") and _image_pin_state(image) == "unpinned":
            add("compose.image_unpinned", Severity.MEDIUM,
                f"Compose service '{svc_name}' uses unpinned image: {image}",
                "'latest'/untagged images are mutable; deploys can silently "
                "change what runs.",
                f"image: {image}",
                "Pin to a version tag, ideally with a sha256 digest.",
                cwe="CWE-829")
        for opt in _as_str_list(svc.get("security_opt")):
            low = opt.lower()
            if "unconfined" in low or low.startswith("label:disable"):
                add("compose.security_opt_unconfined", Severity.HIGH,
                    f"Compose service '{svc_name}' disables confinement: {opt}",
                    "seccomp/AppArmor/label confinement is explicitly disabled, "
                    "removing a kernel-enforced isolation layer.",
                    f"security_opt: {opt}",
                    "Use the default (or a scoped custom) seccomp/AppArmor profile.")
        for port_entry in _as_list(svc.get("ports")):
            published, host_ip = _compose_published_port(port_entry)
            if published in _SENSITIVE_PORTS:
                add("compose.sensitive_port_published",
                    Severity.MEDIUM if host_ip in ("127.0.0.1", "::1")
                    else Severity.HIGH,
                    f"Compose service '{svc_name}' publishes sensitive port "
                    f"{published} ({_SENSITIVE_PORTS[published]})",
                    "Publishing admin/data ports exposes them beyond the "
                    "container network.",
                    f"ports: {published}" + (f" on {host_ip}" if host_ip else ""),
                    "Bind to loopback or keep the port internal to the compose "
                    "network.",
                    cwe="CWE-200")
    return findings


def _compose_published_port(entry: Any) -> Tuple[Optional[int], str]:
    if isinstance(entry, dict):
        published = entry.get("published")
        host_ip = str(entry.get("host_ip") or "")
        try:
            return (int(published), host_ip) if published is not None else (None, host_ip)
        except (TypeError, ValueError):
            return None, host_ip
    if isinstance(entry, int):
        return entry, ""
    text = str(entry).split("/")[0]
    parts = text.split(":")
    try:
        if len(parts) >= 3:
            return int(parts[-2]), ":".join(parts[:-2]).strip("[]")
        if len(parts) == 2:
            return int(parts[0]), ""
    except ValueError:
        return None, ""
    return None, ""


# ---------------------------------------------------------------------------
# Kubernetes manifests
# ---------------------------------------------------------------------------

@dataclass
class _K8sDoc:
    doc: Dict[str, Any]
    file_path: str
    line: int = 0

    @property
    def kind(self) -> str:
        return str(self.doc.get("kind") or "")

    @property
    def name(self) -> str:
        meta = self.doc.get("metadata") if isinstance(self.doc.get("metadata"), dict) else {}
        return str(meta.get("name") or meta.get("generateName") or "(unnamed)")

    @property
    def namespace(self) -> str:
        meta = self.doc.get("metadata") if isinstance(self.doc.get("metadata"), dict) else {}
        return str(meta.get("namespace") or "default")

    @property
    def ref(self) -> str:
        if self.kind in _CLUSTER_SCOPED_KINDS:
            return f"{self.kind}/{self.name}"
        return f"{self.kind}/{self.namespace}/{self.name}"


_CLUSTER_SCOPED_KINDS = {
    "ClusterRole", "ClusterRoleBinding", "Namespace", "Node",
    "PersistentVolume", "CustomResourceDefinition", "APIService",
    "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration",
    "StorageClass", "PriorityClass", "PodSecurityPolicy",
}
_WORKLOAD_KINDS = {
    "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
    "ReplicationController", "Job", "CronJob",
}


def _pod_spec_of(doc: Dict[str, Any]) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """Return (pod_spec, pod_template_metadata) for workload kinds."""
    kind = str(doc.get("kind") or "")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    if kind == "Pod":
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        return spec, meta
    if kind == "CronJob":
        template = (((spec.get("jobTemplate") or {}).get("spec") or {})
                    .get("template") or {})
    else:
        template = spec.get("template") or {}
    if not isinstance(template, dict):
        return None
    pod_spec = template.get("spec") if isinstance(template.get("spec"), dict) else None
    meta = template.get("metadata") if isinstance(template.get("metadata"), dict) else {}
    if pod_spec is None:
        return None
    return pod_spec, meta


def _analyze_k8s_workload(findings: List[Finding], item: _K8sDoc) -> None:
    found = _pod_spec_of(item.doc)
    if not found:
        return
    pod_spec, pod_meta = found
    ref, file_path, line = item.ref, item.file_path, item.line
    is_job = item.kind in ("Job", "CronJob")

    def add(check_id: str, severity: Severity, title: str, description: str,
            evidence: str, remediation: str, cwe: str = "CWE-250",
            confidence: str = "LIKELY", resource: str = "") -> None:
        _finding(findings, check_id=check_id, severity=severity, title=title,
                 description=description, resource=resource or ref,
                 evidence=evidence, remediation=remediation, cwe=cwe,
                 file_path=file_path, line_number=line, confidence=confidence)

    for key, check_id, label, severity in (
            ("hostNetwork", "k8s.host_network", "host network", Severity.MEDIUM),
            ("hostPID", "k8s.host_pid", "host PID namespace", Severity.HIGH),
            ("hostIPC", "k8s.host_ipc", "host IPC namespace", Severity.HIGH),
            ("hostUsers", "k8s.host_users", "host user namespace", Severity.MEDIUM),
            ("shareProcessNamespace", "k8s.shared_process_namespace",
             "shared process namespace", Severity.MEDIUM)):
        if _truthy(pod_spec.get(key)):
            add(check_id, severity,
                f"{ref} uses {label}",
                f"{label.capitalize()} removes a core isolation boundary "
                "between the pod and the node/other pods.",
                f"{key}: true",
                f"Remove {key} unless the workload is a node agent that "
                "strictly requires it.")
    automount = pod_spec.get("automountServiceAccountToken")
    if automount is True:
        add("k8s.sa_token_automount", Severity.MEDIUM,
            f"{ref} explicitly automounts the service-account token",
            "A mounted SA token gives a compromised pod API credentials it "
            "may not need.",
            "automountServiceAccountToken: true",
            "Set automountServiceAccountToken: false unless the pod calls "
            "the Kubernetes API.", cwe="CWE-552")
    elif automount is None:
        add("k8s.sa_token_automount", Severity.LOW,
            f"{ref} does not disable service-account token automount",
            "By default the SA token is mounted into the pod, giving a "
            "compromised pod API credentials it may not need.",
            "automountServiceAccountToken: (unset, defaults to true)",
            "Set automountServiceAccountToken: false unless the pod calls "
            "the Kubernetes API.", cwe="CWE-552", confidence="POSSIBLE")

    pod_sc = pod_spec.get("securityContext") \
        if isinstance(pod_spec.get("securityContext"), dict) else {}
    annotations = pod_meta.get("annotations") \
        if isinstance(pod_meta.get("annotations"), dict) else {}
    for ann_key, ann_val in annotations.items():
        if "apparmor" in str(ann_key).lower() and \
                str(ann_val).strip().lower() == "unconfined":
            add("k8s.apparmor_unconfined", Severity.MEDIUM,
                f"{ref} runs with AppArmor unconfined",
                "AppArmor confinement is explicitly disabled for a container.",
                f"{ann_key}: unconfined",
                "Use RuntimeDefault or a scoped AppArmor profile.")

    # Volumes: hostPath exposure.
    for volume in _as_list(pod_spec.get("volumes")):
        if not isinstance(volume, dict):
            continue
        host_path = volume.get("hostPath")
        if isinstance(host_path, dict):
            path = str(host_path.get("path") or "")
            if "docker.sock" in path or "containerd.sock" in path or \
                    "crio.sock" in path:
                add("k8s.docker_sock_hostpath", Severity.CRITICAL,
                    f"{ref} mounts container-runtime socket via hostPath: {path}",
                    "Runtime socket access is node-root-equivalent: the pod can "
                    "start privileged containers on the node.",
                    f"hostPath: {path}",
                    "Never mount runtime sockets into workloads.")
            else:
                sensitive = path.rstrip("/") in ("", "/etc", "/root", "/proc",
                                                  "/sys", "/var", "/home") or \
                    any(path.startswith(p + "/") for p in
                        ("/etc", "/root", "/proc", "/sys", "/var/lib"))
                add("k8s.host_path",
                    Severity.HIGH if sensitive else Severity.MEDIUM,
                    f"{ref} mounts hostPath volume: {path}",
                    "hostPath bypasses volume isolation and exposes node "
                    "filesystem content to the pod"
                    + (" (sensitive path)." if sensitive else "."),
                    f"hostPath: {path}",
                    "Use PersistentVolumes/config/secret volumes instead of "
                    "hostPath.", cwe="CWE-552")

    containers: List[Tuple[Dict[str, Any], bool]] = []
    for c in _as_list(pod_spec.get("containers")):
        if isinstance(c, dict):
            containers.append((c, False))
    for c in _as_list(pod_spec.get("initContainers")):
        if isinstance(c, dict):
            containers.append((c, True))
    for c in _as_list(pod_spec.get("ephemeralContainers")):
        if isinstance(c, dict):
            containers.append((c, True))

    for container, is_init in containers:
        cname = str(container.get("name") or "(unnamed)")
        cref = f"{ref}/{cname}"
        csc = container.get("securityContext") \
            if isinstance(container.get("securityContext"), dict) else {}

        def cadd(check_id: str, severity: Severity, title: str,
                 description: str, evidence: str, remediation: str,
                 cwe: str = "CWE-250", confidence: str = "LIKELY") -> None:
            add(check_id, severity, title, description, evidence, remediation,
                cwe=cwe, confidence=confidence, resource=cref)

        if _truthy(csc.get("privileged")):
            cadd("k8s.privileged_container", Severity.CRITICAL,
                 f"Privileged container {cref}",
                 "Privileged containers have near-node-root access; compromise "
                 "is effectively node compromise.",
                 "securityContext.privileged: true",
                 "Remove privileged; grant only the specific capability/device.")
        run_as_user = csc.get("runAsUser", pod_sc.get("runAsUser"))
        run_as_non_root = csc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        if run_as_user == 0 or run_as_non_root is False:
            cadd("k8s.run_as_root", Severity.HIGH,
                 f"Container {cref} runs as root",
                 "Root in-container eases privilege escalation and node impact.",
                 f"runAsUser: {run_as_user}, runAsNonRoot: {run_as_non_root}",
                 "Set runAsNonRoot: true and a non-zero runAsUser.")
        ape = csc.get("allowPrivilegeEscalation")
        if ape is True:
            cadd("k8s.allow_privilege_escalation", Severity.MEDIUM,
                 f"Container {cref} allows privilege escalation",
                 "allowPrivilegeEscalation: true permits setuid binaries to "
                 "gain privileges inside the container.",
                 "allowPrivilegeEscalation: true",
                 "Set allowPrivilegeEscalation: false.")
        caps = csc.get("capabilities") \
            if isinstance(csc.get("capabilities"), dict) else {}
        added = [c.upper() for c in _as_str_list(caps.get("add"))]
        dangerous = [c for c in added if c in _DANGEROUS_CAPS]
        if dangerous:
            cadd("k8s.dangerous_capability",
                 Severity.CRITICAL if "ALL" in dangerous else Severity.HIGH,
                 f"Container {cref} adds dangerous capabilities: "
                 f"{', '.join(dangerous)}",
                 "Capabilities like SYS_ADMIN/ALL are close to privileged and "
                 "enable container escape techniques.",
                 f"capabilities.add: {', '.join(dangerous)}",
                 "Drop ALL and add back only the minimum required capability.")
        seccomp = csc.get("seccompProfile") or pod_sc.get("seccompProfile")
        seccomp_type = str(seccomp.get("type") or "") \
            if isinstance(seccomp, dict) else ""
        if seccomp_type.lower() == "unconfined":
            cadd("k8s.seccomp_unconfined", Severity.HIGH,
                 f"Container {cref} runs with seccomp Unconfined",
                 "Seccomp syscall filtering is explicitly disabled.",
                 "seccompProfile.type: Unconfined",
                 "Use RuntimeDefault or a scoped Localhost profile.")
        selinux = csc.get("seLinuxOptions") or pod_sc.get("seLinuxOptions")
        if isinstance(selinux, dict) and \
                str(selinux.get("type") or "") in ("spc_t", "super_t"):
            cadd("k8s.selinux_privileged_type", Severity.HIGH,
                 f"Container {cref} uses privileged SELinux type "
                 f"{selinux.get('type')}",
                 "spc_t/super_t effectively disables SELinux confinement.",
                 f"seLinuxOptions.type: {selinux.get('type')}",
                 "Use the default container SELinux type.")

        # Absent hardening, aggregated into one low-noise finding.
        gaps: List[str] = []
        if run_as_non_root is not True and run_as_user in (None,):
            gaps.append("runAsNonRoot not set")
        if ape is None:
            gaps.append("allowPrivilegeEscalation not set false")
        if csc.get("readOnlyRootFilesystem") is not True:
            gaps.append("readOnlyRootFilesystem not set")
        dropped = [c.upper() for c in _as_str_list(caps.get("drop"))]
        if "ALL" not in dropped:
            gaps.append("capabilities.drop does not include ALL")
        if not seccomp_type:
            gaps.append("seccompProfile not set")
        if gaps:
            cadd("k8s.pod_security_context_incomplete", Severity.LOW,
                 f"Container {cref} has incomplete pod security context",
                 "Missing hardening: " + "; ".join(gaps) + ".",
                 "; ".join(gaps),
                 "Set runAsNonRoot, allowPrivilegeEscalation: false, "
                 "readOnlyRootFilesystem, drop ALL capabilities, and a "
                 "RuntimeDefault seccomp profile.",
                 cwe="CWE-693", confidence="POSSIBLE")

        image = str(container.get("image") or "")
        pin = _image_pin_state(image)
        if pin == "unpinned":
            cadd("k8s.image_unpinned", Severity.MEDIUM,
                 f"Container {cref} uses unpinned image: {image}",
                 "'latest'/untagged images are mutable; what runs can change "
                 "without a manifest change.",
                 f"image: {image}",
                 "Pin to a version tag, ideally with a sha256 digest.",
                 cwe="CWE-829")
        elif pin == "tag":
            cadd("k8s.image_no_digest", Severity.LOW,
                 f"Container {cref} image pinned by tag only (no digest): {image}",
                 "Tags are mutable in most registries; a digest pin makes the "
                 "exact image content verifiable.",
                 f"image: {image}",
                 "Pin by sha256 digest in addition to the tag.",
                 cwe="CWE-829", confidence="POSSIBLE")

        resources = container.get("resources") \
            if isinstance(container.get("resources"), dict) else {}
        limits = resources.get("limits") \
            if isinstance(resources.get("limits"), dict) else {}
        requests = resources.get("requests") \
            if isinstance(resources.get("requests"), dict) else {}
        missing_limits = [k for k in ("cpu", "memory") if k not in limits]
        missing_requests = [k for k in ("cpu", "memory") if k not in requests]
        if missing_limits:
            cadd("k8s.no_resource_limits", Severity.MEDIUM,
                 f"Container {cref} has no {'/'.join(missing_limits)} limit",
                 "Without limits a container can starve the node (noisy "
                 "neighbour / resource-exhaustion DoS).",
                 f"resources.limits missing: {', '.join(missing_limits)}",
                 "Set CPU and memory limits (and requests) per container.",
                 cwe="CWE-400")
        elif missing_requests:
            cadd("k8s.no_resource_requests", Severity.LOW,
                 f"Container {cref} has no {'/'.join(missing_requests)} request",
                 "Without requests the scheduler cannot place the pod safely.",
                 f"resources.requests missing: {', '.join(missing_requests)}",
                 "Set CPU and memory requests per container.",
                 cwe="CWE-400", confidence="POSSIBLE")

        for env in _as_list(container.get("env")):
            if not isinstance(env, dict):
                continue
            name = str(env.get("name") or "")
            if "value" in env and _looks_like_secret(name, env.get("value")):
                cadd("k8s.env_secret", Severity.HIGH,
                     f"Container {cref} has literal secret in env: {name}",
                     "Literal env secrets land in version control and are "
                     "visible via the API to anyone who can read the workload.",
                     f"env {name}={_redact(env.get('value'))}",
                     "Use valueFrom.secretKeyRef / external secrets; rotate it.",
                     cwe="CWE-798")
        for port_entry in _as_list(container.get("ports")):
            if isinstance(port_entry, dict) and port_entry.get("hostPort"):
                cadd("k8s.host_port", Severity.MEDIUM,
                     f"Container {cref} binds hostPort {port_entry.get('hostPort')}",
                     "hostPort binds directly on the node, bypassing Service/"
                     "NetworkPolicy controls.",
                     f"hostPort: {port_entry.get('hostPort')}",
                     "Expose via a Service instead of hostPort.", cwe="CWE-200")
        if not is_init and not is_job:
            missing_probes = [p for p in ("livenessProbe", "readinessProbe")
                              if not container.get(p)]
            if missing_probes:
                cadd("k8s.missing_probes", Severity.LOW,
                     f"Container {cref} missing "
                     f"{' and '.join(missing_probes)}",
                     "Without probes, wedged containers keep receiving traffic "
                     "and are not restarted.",
                     f"missing: {', '.join(missing_probes)}",
                     "Add liveness/readiness probes against the real endpoint.",
                     cwe="CWE-693", confidence="POSSIBLE")


def _analyze_k8s_simple_resources(findings: List[Finding], item: _K8sDoc) -> None:
    """Secret / ConfigMap / Service / Ingress / ServiceAccount checks."""
    doc, ref = item.doc, item.ref
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    def add(check_id: str, severity: Severity, title: str, description: str,
            evidence: str, remediation: str, cwe: str = "CWE-200",
            confidence: str = "LIKELY") -> None:
        _finding(findings, check_id=check_id, severity=severity, title=title,
                 description=description, resource=ref, evidence=evidence,
                 remediation=remediation, cwe=cwe, file_path=item.file_path,
                 line_number=item.line, confidence=confidence)

    if item.kind == "Secret":
        for section in ("stringData", "data"):
            values = doc.get(section)
            if isinstance(values, dict) and values:
                keys = sorted(str(k) for k in values.keys())
                add("k8s.secret_plaintext", Severity.HIGH,
                    f"Secret {ref} contains plaintext values in manifest",
                    "Secret values in manifests (base64 in 'data' is encoding, "
                    "not encryption) end up in version control.",
                    f"{section} keys: {', '.join(keys[:8])} (values redacted)",
                    "Use an external secrets manager / sealed secrets; rotate "
                    "the values.", cwe="CWE-798")
    elif item.kind == "ConfigMap":
        data = doc.get("data") if isinstance(doc.get("data"), dict) else {}
        for name, value in data.items():
            if _looks_like_secret(str(name), value):
                add("k8s.configmap_secret", Severity.HIGH,
                    f"ConfigMap {ref} contains secret-like value: {name}",
                    "ConfigMaps are not access-controlled like Secrets and are "
                    "often broadly readable.",
                    f"{name}={_redact(value)}",
                    "Move the value to a Secret / external secrets manager and "
                    "rotate it.", cwe="CWE-798")
    elif item.kind == "ServiceAccount":
        if doc.get("automountServiceAccountToken") is True:
            add("k8s.sa_token_automount", Severity.MEDIUM,
                f"ServiceAccount {ref} automounts its token by default",
                "Every pod using this SA receives API credentials whether it "
                "needs them or not.",
                "automountServiceAccountToken: true",
                "Set automountServiceAccountToken: false on the SA and opt in "
                "per pod.", cwe="CWE-552")
    elif item.kind == "Service":
        svc_type = str(spec.get("type") or "ClusterIP")
        ports = [p for p in _as_list(spec.get("ports")) if isinstance(p, dict)]
        sensitive = [int(p["port"]) for p in ports
                     if str(p.get("port", "")).isdigit()
                     and int(p["port"]) in _SENSITIVE_PORTS]
        if svc_type in ("LoadBalancer", "NodePort"):
            add("k8s.service_exposure",
                Severity.HIGH if sensitive else Severity.MEDIUM,
                f"Service {ref} is exposed via {svc_type}"
                + (f" on sensitive port(s) {sensitive}" if sensitive else ""),
                f"{svc_type} services are reachable from outside the cluster"
                + ("; sensitive admin/data ports must never be published."
                   if sensitive else "; confirm this exposure is intended and "
                   "fronted by appropriate controls."),
                f"type: {svc_type}, ports: "
                f"{[p.get('port') for p in ports]}",
                "Prefer ClusterIP + Ingress/Gateway with auth/TLS; never "
                "publish admin/data ports.")
        if spec.get("externalIPs"):
            add("k8s.service_external_ips", Severity.MEDIUM,
                f"Service {ref} claims externalIPs",
                "externalIPs can hijack traffic for addresses the cluster may "
                "not own (CVE-2020-8554 class).",
                f"externalIPs: {_as_str_list(spec.get('externalIPs'))}",
                "Remove externalIPs; use LoadBalancer/Ingress instead.")
    elif item.kind == "Ingress":
        tls = _as_list(spec.get("tls"))
        if not tls:
            add("k8s.ingress_no_tls", Severity.MEDIUM,
                f"Ingress {ref} has no TLS configuration",
                "Traffic to this ingress is plaintext HTTP unless TLS is "
                "terminated elsewhere.",
                "spec.tls: (absent)",
                "Configure TLS with a managed certificate (secretName).",
                cwe="CWE-319")
        else:
            for entry in tls:
                if isinstance(entry, dict) and not entry.get("secretName"):
                    add("k8s.ingress_tls_no_secret", Severity.LOW,
                        f"Ingress {ref} TLS entry has no secretName",
                        "TLS without a secret falls back to the controller's "
                        "default (often self-signed) certificate.",
                        "spec.tls entry without secretName",
                        "Reference a managed TLS secret.", cwe="CWE-319",
                        confidence="POSSIBLE")
        for rule in _as_list(spec.get("rules")):
            if isinstance(rule, dict) and str(rule.get("host") or "").startswith("*."):
                add("k8s.ingress_wildcard_host", Severity.LOW,
                    f"Ingress {ref} matches wildcard host {rule.get('host')}",
                    "Wildcard hosts can shadow other services and widen the "
                    "attack surface.",
                    f"host: {rule.get('host')}",
                    "Enumerate explicit hosts.", confidence="POSSIBLE")
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        annotations = meta.get("annotations") \
            if isinstance(meta.get("annotations"), dict) else {}
        for key, value in annotations.items():
            if "ssl-redirect" in str(key).lower() and \
                    str(value).strip().lower() == "false":
                add("k8s.ingress_tls_redirect_disabled", Severity.LOW,
                    f"Ingress {ref} disables SSL redirect",
                    "Plaintext HTTP is served instead of redirecting to HTTPS.",
                    f"{key}: false",
                    "Enable HTTPS redirect.", cwe="CWE-319",
                    confidence="POSSIBLE")


# ---------------------------------------------------------------------------
# RBAC analysis (cross-document: roles resolved through bindings)
# ---------------------------------------------------------------------------

_CAPABILITY_WEIGHTS = {
    "cluster-admin": 100, "wildcard-all": 60, "impersonate": 45,
    "escalate/bind": 45, "secrets-read": 35, "pods/exec": 35,
    "sa-token-create": 35, "webhook-config-write": 35,
    "workload-create": 30, "rbac-write": 30, "nodes/proxy": 30,
    "csr-approve": 30, "pv-create": 20, "services/proxy": 15,
}
_WRITE_VERBS = {"create", "update", "patch", "delete", "deletecollection", "*"}
_READ_VERBS = {"get", "list", "watch", "*"}


def _rule_capabilities(rule: Dict[str, Any]) -> Set[str]:
    verbs = {v.lower() for v in _as_str_list(rule.get("verbs"))}
    resources = {r.lower() for r in _as_str_list(rule.get("resources"))}
    caps: Set[str] = set()
    if "*" in verbs and "*" in resources:
        caps.add("wildcard-all")
    if "secrets" in resources and verbs & _READ_VERBS:
        caps.add("secrets-read")
    if resources & {"pods/exec", "pods/attach"} and verbs & {"create", "get", "*"}:
        caps.add("pods/exec")
    if "impersonate" in verbs:
        caps.add("impersonate")
    if verbs & {"escalate", "bind"}:
        caps.add("escalate/bind")
    if resources & {"pods", "deployments", "statefulsets", "daemonsets",
                    "replicasets", "jobs", "cronjobs"} and "create" in verbs:
        caps.add("workload-create")
    if "serviceaccounts/token" in resources and verbs & {"create", "*"}:
        caps.add("sa-token-create")
    if resources & {"mutatingwebhookconfigurations",
                    "validatingwebhookconfigurations"} and verbs & _WRITE_VERBS:
        caps.add("webhook-config-write")
    if resources & {"roles", "clusterroles", "rolebindings",
                    "clusterrolebindings"} and verbs & _WRITE_VERBS:
        caps.add("rbac-write")
    if "nodes/proxy" in resources:
        caps.add("nodes/proxy")
    if "services/proxy" in resources:
        caps.add("services/proxy")
    if resources & {"certificatesigningrequests/approval", "signers"} and \
            verbs & {"approve", "update", "*"}:
        caps.add("csr-approve")
    if "persistentvolumes" in resources and verbs & {"create", "*"}:
        caps.add("pv-create")
    return caps


_CAPABILITY_FINDINGS = {
    "wildcard-all": ("rbac.wildcard_permissions", Severity.CRITICAL,
                     "wildcard verbs on wildcard resources (cluster-admin equivalent)"),
    "secrets-read": ("rbac.secrets_access", Severity.HIGH,
                     "read access to Secrets"),
    "pods/exec": ("rbac.pods_exec", Severity.HIGH,
                  "pods/exec (or attach) access"),
    "impersonate": ("rbac.impersonate", Severity.CRITICAL,
                    "impersonate permission"),
    "escalate/bind": ("rbac.escalate_bind", Severity.CRITICAL,
                      "escalate/bind permission on RBAC objects"),
    "workload-create": ("rbac.workload_create", Severity.HIGH,
                        "workload creation (can run arbitrary/privileged pods)"),
    "sa-token-create": ("rbac.sa_token_create", Severity.HIGH,
                        "service-account token creation"),
    "webhook-config-write": ("rbac.webhook_config_write", Severity.HIGH,
                             "admission webhook configuration write access"),
    "rbac-write": ("rbac.rbac_write", Severity.HIGH,
                   "RBAC object write access"),
    "nodes/proxy": ("rbac.nodes_proxy", Severity.HIGH, "nodes/proxy access"),
    "csr-approve": ("rbac.csr_approve", Severity.HIGH,
                    "certificate signing request approval"),
    "pv-create": ("rbac.pv_create", Severity.MEDIUM,
                  "PersistentVolume creation (hostPath escape)"),
    "services/proxy": ("rbac.services_proxy", Severity.MEDIUM,
                       "services/proxy access"),
}


def _subject_key(subject: Dict[str, Any], binding_ns: str) -> str:
    kind = str(subject.get("kind") or "User")
    name = str(subject.get("name") or "(unnamed)")
    if kind == "ServiceAccount":
        ns = str(subject.get("namespace") or binding_ns or "default")
        return f"ServiceAccount/{ns}/{name}"
    return f"{kind}/{name}"


def _analyze_rbac(findings: List[Finding], docs: List[_K8sDoc]) -> List[Dict[str, Any]]:
    """Analyze roles/bindings; return per-subject risk aggregates."""
    roles: Dict[Tuple[str, str, str], Tuple[_K8sDoc, Set[str]]] = {}
    for item in docs:
        if item.kind in ("Role", "ClusterRole"):
            caps: Set[str] = set()
            for rule in _as_list(item.doc.get("rules")):
                if isinstance(rule, dict):
                    caps |= _rule_capabilities(rule)
            ns = item.namespace if item.kind == "Role" else ""
            roles[(item.kind, ns, item.name)] = (item, caps)
            scope = "cluster-wide" if item.kind == "ClusterRole" \
                else f"namespace {item.namespace}"
            for cap in sorted(caps):
                check_id, severity, label = _CAPABILITY_FINDINGS[cap]
                if item.kind == "Role" and severity == Severity.CRITICAL:
                    severity = Severity.HIGH  # namespace-scoped
                _finding(
                    findings, check_id=check_id, severity=severity,
                    title=f"{item.ref} grants {label}",
                    description=f"This {item.kind} ({scope}) grants {label}; "
                                "any subject bound to it inherits the capability.",
                    resource=item.ref, evidence=f"capability: {cap} ({scope})",
                    remediation="Scope verbs/resources to the minimum required; "
                                "avoid wildcards and sensitive subresources.",
                    cwe="CWE-862", file_path=item.file_path,
                    line_number=item.line,
                )
            # Wildcard in only one dimension is still worth flagging.
            for rule in _as_list(item.doc.get("rules")):
                if not isinstance(rule, dict):
                    continue
                verbs = _as_str_list(rule.get("verbs"))
                resources = _as_str_list(rule.get("resources"))
                groups = _as_str_list(rule.get("apiGroups"))
                if ("*" in verbs) != ("*" in resources) or \
                        ("*" in groups and "*" in resources):
                    _finding(
                        findings, check_id="rbac.wildcard_permissions",
                        severity=Severity.HIGH if item.kind == "ClusterRole"
                        else Severity.MEDIUM,
                        title=f"{item.ref} uses wildcard RBAC rule",
                        description="Wildcard verbs/resources/apiGroups grant "
                                    "more than intended and silently include "
                                    "future resources.",
                        resource=item.ref,
                        evidence=f"verbs={verbs} resources={resources} "
                                 f"apiGroups={groups}",
                        remediation="Enumerate explicit verbs, resources, and "
                                    "apiGroups.",
                        cwe="CWE-862", file_path=item.file_path,
                        line_number=item.line, confidence="POSSIBLE",
                    )
                    break

    subjects: Dict[str, Dict[str, Any]] = {}
    for item in docs:
        if item.kind not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        role_ref = item.doc.get("roleRef") \
            if isinstance(item.doc.get("roleRef"), dict) else {}
        role_kind = str(role_ref.get("kind") or "")
        role_name = str(role_ref.get("name") or "")
        binding_ns = item.namespace if item.kind == "RoleBinding" else ""
        subject_dicts = [s for s in _as_list(item.doc.get("subjects"))
                         if isinstance(s, dict)]
        subject_keys = [_subject_key(s, binding_ns) for s in subject_dicts]

        caps: Set[str] = set()
        if role_name == "cluster-admin":
            caps = {"cluster-admin"}
            _finding(
                findings, check_id="rbac.cluster_admin_binding",
                severity=Severity.CRITICAL,
                title=f"{item.ref} binds cluster-admin",
                description="cluster-admin is unrestricted cluster control; "
                            "bound subjects: "
                            + (", ".join(subject_keys) or "(none)") + ".",
                resource=item.ref,
                evidence=f"roleRef: cluster-admin; subjects: "
                         f"{', '.join(subject_keys)}",
                remediation="Replace with a least-privilege role scoped to the "
                            "actual task/namespace.",
                cwe="CWE-862", file_path=item.file_path, line_number=item.line,
            )
        else:
            lookup_ns = binding_ns if role_kind == "Role" else ""
            entry = roles.get((role_kind, lookup_ns, role_name))
            if entry:
                caps = set(entry[1])
        for subject, key in zip(subject_dicts, subject_keys):
            name = str(subject.get("name") or "")
            if name in ("system:anonymous", "system:unauthenticated"):
                _finding(
                    findings, check_id="rbac.anonymous_subject",
                    severity=Severity.CRITICAL,
                    title=f"{item.ref} grants permissions to {name}",
                    description="Unauthenticated/anonymous subjects receive "
                                "these permissions without any credential.",
                    resource=item.ref,
                    evidence=f"subject: {key}; role: {role_kind}/{role_name}",
                    remediation="Remove anonymous/unauthenticated subjects from "
                                "bindings.",
                    cwe="CWE-862", file_path=item.file_path,
                    line_number=item.line,
                )
            if name == "system:masters":
                _finding(
                    findings, check_id="rbac.system_masters_subject",
                    severity=Severity.CRITICAL,
                    title=f"{item.ref} grants permissions to system:masters",
                    description="system:masters bypasses RBAC authorization "
                                "checks entirely.",
                    resource=item.ref,
                    evidence=f"subject: {key}; role: {role_kind}/{role_name}",
                    remediation="Do not bind system:masters; use scoped roles.",
                    cwe="CWE-862", file_path=item.file_path,
                    line_number=item.line,
                )
            agg = subjects.setdefault(key, {
                "subject": key, "capabilities": set(), "bindings": [],
            })
            agg["capabilities"] |= caps
            agg["bindings"].append(item.ref)

    aggregates: List[Dict[str, Any]] = []
    for key in sorted(subjects):
        agg = subjects[key]
        caps = sorted(agg["capabilities"])
        score = sum(_CAPABILITY_WEIGHTS.get(c, 10) for c in caps)
        aggregates.append({
            "subject": key, "capabilities": caps, "score": score,
            "bindings": sorted(set(agg["bindings"])),
        })
        if score >= 40 or len(caps) >= 3:
            _finding(
                findings, check_id="rbac.subject_risk_aggregate",
                severity=Severity.CRITICAL if score >= 80 else Severity.HIGH,
                title=f"High aggregated RBAC risk for {key}",
                description="Combined across bindings this subject can: "
                            + ", ".join(caps)
                            + ". Chained together these capabilities typically "
                              "reach cluster compromise.",
                resource=key,
                evidence=f"subject {key}: score={score}, "
                         f"capabilities={', '.join(caps)}, "
                         f"bindings={', '.join(sorted(set(agg['bindings'])))}",
                remediation="Split duties across subjects and remove the most "
                            "dangerous capabilities (impersonate, escalate, "
                            "secrets, exec, wildcard).",
                cwe="CWE-862",
                extra={"subject": key, "capabilities": caps, "score": score},
            )
    return aggregates


# ---------------------------------------------------------------------------
# NetworkPolicy analysis (cross-document, per namespace)
# ---------------------------------------------------------------------------

def _policy_types(policy_spec: Dict[str, Any]) -> Set[str]:
    declared = {str(t) for t in _as_str_list(policy_spec.get("policyTypes"))}
    if declared:
        return declared
    types = {"Ingress"}
    if policy_spec.get("egress") is not None:
        types.add("Egress")
    return types


def _rule_ports(rule: Dict[str, Any]) -> List[int]:
    ports: List[int] = []
    for entry in _as_list(rule.get("ports")):
        if isinstance(entry, dict) and str(entry.get("port", "")).isdigit():
            ports.append(int(entry["port"]))
    return ports


def _analyze_network_policies(
    findings: List[Finding], docs: List[_K8sDoc]
) -> None:
    namespaces: Set[str] = set()
    for item in docs:
        if item.kind not in _CLUSTER_SCOPED_KINDS and item.kind:
            namespaces.add(item.namespace)
    policies = [d for d in docs if d.kind == "NetworkPolicy"]

    deny_coverage: Dict[str, Set[str]] = {}
    for item in policies:
        spec = item.doc.get("spec") if isinstance(item.doc.get("spec"), dict) else {}
        selector = spec.get("podSelector")
        selects_all = isinstance(selector, dict) and not selector
        types = _policy_types(spec)
        if selects_all:
            covered = deny_coverage.setdefault(item.namespace, set())
            if "Ingress" in types and not spec.get("ingress"):
                covered.add("Ingress")
            if "Egress" in types and not spec.get("egress"):
                covered.add("Egress")

        def add(check_id: str, severity: Severity, title: str,
                description: str, evidence: str, remediation: str) -> None:
            _finding(findings, check_id=check_id, severity=severity,
                     title=title, description=description, resource=item.ref,
                     evidence=evidence, remediation=remediation, cwe="CWE-200",
                     file_path=item.file_path, line_number=item.line)

        for rule in _as_list(spec.get("ingress")):
            if not isinstance(rule, dict):
                continue
            sources = _as_list(rule.get("from"))
            ports = _rule_ports(rule)
            open_cidrs = [
                str((s.get("ipBlock") or {}).get("cidr"))
                for s in sources if isinstance(s, dict)
                and isinstance(s.get("ipBlock"), dict)
                and str((s.get("ipBlock") or {}).get("cidr")) in
                ("0.0.0.0/0", "::/0")
            ]
            if not sources and not ports:
                add("netpol.allow_all_ingress", Severity.HIGH,
                    f"NetworkPolicy {item.ref} allows all ingress",
                    "An empty ingress rule allows traffic from every source "
                    "to every port, negating network isolation.",
                    "ingress: [{}]",
                    "Restrict sources (namespace/pod selectors) and ports.")
            elif open_cidrs and not ports:
                add("netpol.allow_all_ingress", Severity.HIGH,
                    f"NetworkPolicy {item.ref} allows ingress from "
                    f"{', '.join(open_cidrs)} on all ports",
                    "World-open ingress on all ports exposes every listening "
                    "service in the selected pods.",
                    f"from ipBlock {', '.join(open_cidrs)}, ports: all",
                    "Restrict source CIDRs and enumerate ports.")
            sensitive = [p for p in ports if p in _SENSITIVE_PORTS]
            if sensitive and (open_cidrs or not sources):
                add("netpol.sensitive_port_exposure", Severity.HIGH,
                    f"NetworkPolicy {item.ref} exposes sensitive port(s) "
                    f"{sensitive} to broad sources",
                    "Admin/data ports (" +
                    ", ".join(_SENSITIVE_PORTS[p] for p in sensitive) +
                    ") are reachable from "
                    + ("the internet (0.0.0.0/0)." if open_cidrs
                       else "all sources."),
                    f"ingress ports: {sensitive}, "
                    f"from: {'0.0.0.0/0' if open_cidrs else 'all'}",
                    "Restrict admin/data ports to specific namespaces/pods.")
            elif open_cidrs and ports:
                add("netpol.public_ingress", Severity.MEDIUM,
                    f"NetworkPolicy {item.ref} allows public ingress on "
                    f"port(s) {ports}",
                    "Ingress from 0.0.0.0/0 should be limited to intentional "
                    "public entry points behind an ingress/gateway.",
                    f"from ipBlock {', '.join(open_cidrs)}, ports: {ports}",
                    "Confirm intentional public exposure; prefer ingress "
                    "namespace selectors.")
        for rule in _as_list(spec.get("egress")):
            if not isinstance(rule, dict):
                continue
            destinations = _as_list(rule.get("to"))
            ports = _rule_ports(rule)
            cidrs = [
                str((d.get("ipBlock") or {}).get("cidr"))
                for d in destinations if isinstance(d, dict)
                and isinstance(d.get("ipBlock"), dict)
            ]
            open_cidrs = [c for c in cidrs if c in ("0.0.0.0/0", "::/0")]
            if not destinations and not ports:
                add("netpol.allow_all_egress", Severity.HIGH,
                    f"NetworkPolicy {item.ref} allows all egress",
                    "Unrestricted egress enables data exfiltration and "
                    "cloud metadata-service access from compromised pods.",
                    "egress: [{}]",
                    "Restrict egress to required destinations/ports; block "
                    "169.254.169.254.")
            elif open_cidrs and not ports:
                add("netpol.allow_all_egress", Severity.HIGH,
                    f"NetworkPolicy {item.ref} allows egress to "
                    f"{', '.join(open_cidrs)} on all ports",
                    "World-open egress enables exfiltration and metadata "
                    "access from compromised pods.",
                    f"to ipBlock {', '.join(open_cidrs)}, ports: all",
                    "Restrict egress destinations/ports; except the metadata "
                    "IP 169.254.169.254/32.")
            if any(c.startswith("169.254.169.254") for c in cidrs):
                add("netpol.metadata_egress", Severity.HIGH,
                    f"NetworkPolicy {item.ref} allows egress to cloud "
                    "metadata service",
                    "169.254.169.254 is the cloud instance metadata endpoint; "
                    "pod access can yield node/cloud credentials (SSRF).",
                    "egress to ipBlock 169.254.169.254",
                    "Block metadata egress from workloads; use workload "
                    "identity instead.")

    for namespace in sorted(namespaces):
        covered = deny_coverage.get(namespace, set())
        missing = [d for d in ("Ingress", "Egress") if d not in covered]
        if missing:
            _finding(
                findings, check_id="netpol.no_default_deny",
                severity=Severity.MEDIUM if len(missing) == 2 else Severity.LOW,
                title=f"Namespace '{namespace}' has no default-deny "
                      f"NetworkPolicy for {' and '.join(missing)}",
                description="Without a default-deny policy, pods in this "
                            "namespace accept/originate traffic freely unless "
                            "every workload ships its own policy.",
                resource=f"Namespace/{namespace}",
                evidence=f"missing default-deny: {', '.join(missing)}",
                remediation="Add a NetworkPolicy with podSelector: {} and "
                            "policyTypes [Ingress, Egress] (no rules), then "
                            "allow explicitly.",
                cwe="CWE-200", confidence="POSSIBLE",
            )


# ---------------------------------------------------------------------------
# Collection: classify files, accumulate docs, run cross-document passes
# ---------------------------------------------------------------------------

_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_FILES = 2000
_SKIP_DIRS = {".git", "node_modules", "vendor", ".terraform", "__pycache__",
              ".venv", "venv"}


@dataclass
class ContainerK8sAnalysis:
    source: str = ""
    findings: List[Finding] = field(default_factory=list)
    files_examined: int = 0
    skipped_files: int = 0
    truncated: bool = False
    errors: List[str] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    # Wave 31: corpus discovery / snapshot differential inventories
    # (provided-data, corpus-seeded offline; empty when no bundle).
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "files_examined": self.files_examined,
            "skipped_files": self.skipped_files,
            "truncated": self.truncated,
            "errors": list(self.errors),
            "summary": self.summary,
            "discovery": dict(self.discovery),
            "differential": dict(self.differential),
            "findings": [f.to_dict() for f in self.findings],
        }


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self.docs: List[_K8sDoc] = []
        self.errors: List[str] = []
        self.files_examined = 0
        self.truncated = False
        self.dockerfiles = 0
        self.compose_files = 0
        self.compose_services = 0
        self.image_configs = 0

    # -- YAML document splitting with line tracking ----------------------
    @staticmethod
    def _split_yaml(text: str) -> List[Tuple[str, int]]:
        segments: List[Tuple[str, int]] = []
        current: List[str] = []
        start = 1
        for idx, line in enumerate(text.split("\n"), start=1):
            if re.match(r"^---\s*$", line):
                if any(l.strip() for l in current):
                    segments.append(("\n".join(current), start))
                current = []
                start = idx + 1
            else:
                current.append(line)
        if any(l.strip() for l in current):
            segments.append(("\n".join(current), start))
        return segments

    @staticmethod
    def _line_map(segment: str, start: int) -> Dict[str, int]:
        """First ``name:`` line per name, in one pass over the segment.

        Scanning the whole segment for every document in a List is
        O(docs x lines); this map is built once per segment instead.
        """
        out: Dict[str, int] = {}
        for offset, line in enumerate(segment.split("\n")):
            m = re.match(r"\s*name:\s*[\"']?([^\"\s']+)[\"']?\s*$", line)
            if m and m.group(1) not in out:
                out[m.group(1)] = start + offset
        return out

    def _add_k8s_doc(self, doc: Any, file_path: str, segment: str,
                     start: int) -> None:
        # Iterative List expansion: nesting depth is attacker-controlled,
        # recursion here would raise RecursionError on a crafted bundle.
        line_map: Optional[Dict[str, int]] = None
        stack = [doc]
        while stack:
            entry = stack.pop()
            if isinstance(entry, dict) \
                    and str(entry.get("kind") or "").endswith("List") \
                    and isinstance(entry.get("items"), list):
                stack.extend(reversed(entry["items"][:_MAX_DOCS]))
                continue
            if not isinstance(entry, dict) or not entry.get("kind"):
                continue
            if len(self.docs) >= _MAX_DOCS:
                self.truncated = True
                return
            if line_map is None:
                line_map = self._line_map(segment, start)
            meta = entry.get("metadata") \
                if isinstance(entry.get("metadata"), dict) else {}
            name = str(meta.get("name") or "")
            item = _K8sDoc(doc=entry, file_path=file_path,
                           line=line_map.get(name, start))
            self.docs.append(item)
            if item.kind in _WORKLOAD_KINDS:
                _analyze_k8s_workload(self.findings, item)
            else:
                _analyze_k8s_simple_resources(self.findings, item)

    def add_text(self, name: str, text: str) -> None:
        if len(text) > _MAX_FILE_BYTES:
            text = text[:_MAX_FILE_BYTES]
            self.truncated = True
        base = Path(name).name
        lower = base.lower()
        self.files_examined += 1
        if lower in ("dockerfile", "containerfile") or \
                lower.startswith(("dockerfile.", "containerfile.")) or \
                lower.endswith((".dockerfile", ".containerfile")):
            self.dockerfiles += 1
            self.findings.extend(analyze_dockerfile(text, name))
            return
        if lower.endswith(".json"):
            try:
                data = json.loads(text)
            except (ValueError, RecursionError):
                self.errors.append(f"{name}: invalid JSON (content not shown)")
                return
            self._add_structured(data, name, text, 1)
            return
        if lower.endswith((".yaml", ".yml")) or "compose" in lower:
            for segment, start in self._split_yaml(text):
                try:
                    doc = load_yaml(segment)
                except RecursionError:
                    self.errors.append(
                        f"{name}: YAML nesting too deep (content not shown)")
                    continue
                except YamlParseError as exc:
                    line_match = re.search(r"Line (\d+)", str(exc))
                    where = f" line {start + int(line_match.group(1)) - 1}" \
                        if line_match else ""
                    self.errors.append(
                        f"{name}: YAML parse error{where} (content not shown)")
                    continue
                self._add_structured(doc, name, segment, start)
            return
        # Unknown extension: sniff for Dockerfile instructions.
        if re.search(r"(?m)^FROM\s+\S+", text):
            self.dockerfiles += 1
            self.findings.extend(analyze_dockerfile(text, name))

    def _add_structured(self, doc: Any, name: str, segment: str,
                        start: int) -> None:
        if isinstance(doc, dict) and isinstance(doc.get("services"), dict) \
                and not doc.get("kind"):
            self.compose_files += 1
            self.compose_services += len(doc["services"])
            line_hint: Dict[str, int] = {}
            svc_names = {str(svc) for svc in doc["services"]}
            for offset, line in enumerate(segment.split("\n")):
                m = re.match(r"\s{2}([^\s:]+):\s*$", line)
                if m and m.group(1) in svc_names \
                        and m.group(1) not in line_hint:
                    line_hint[m.group(1)] = start + offset
                    if len(line_hint) == len(svc_names):
                        break
            self.findings.extend(analyze_compose(doc, name, line_hint))
            return
        if _image_config_of(doc):
            self.image_configs += 1
            self.findings.extend(analyze_image_config(doc, name))
            return
        self._add_k8s_doc(doc, name, segment, start)

    def finalize(self, source: str) -> ContainerK8sAnalysis:
        subject_risk = _analyze_rbac(self.findings, self.docs)
        _analyze_network_policies(self.findings, self.docs)
        kinds: Dict[str, int] = {}
        namespaces: Set[str] = set()
        for item in self.docs:
            kinds[item.kind] = kinds.get(item.kind, 0) + 1
            if item.kind not in _CLUSTER_SCOPED_KINDS:
                namespaces.add(item.namespace)
        by_severity: Dict[str, int] = {}
        by_lane: Dict[str, int] = {}
        for finding in self.findings:
            sev = finding.severity.value
            by_severity[sev] = by_severity.get(sev, 0) + 1
            lane = str(finding.metadata.get("check_id", "")).split(".")[0]
            by_lane[lane] = by_lane.get(lane, 0) + 1
        summary = {
            "total_findings": len(self.findings),
            "by_severity": by_severity,
            "by_lane": by_lane,
            "dockerfiles": self.dockerfiles,
            "compose_files": self.compose_files,
            "compose_services": self.compose_services,
            "image_configs": self.image_configs,
            "k8s_resources": len(self.docs),
            "k8s_kinds": kinds,
            "namespaces": sorted(namespaces),
            "rbac_subject_risk": subject_risk,
            "files_examined": self.files_examined,
            "errors": len(self.errors),
        }
        return ContainerK8sAnalysis(
            source=source, findings=self.findings,
            files_examined=self.files_examined, errors=self.errors,
            truncated=self.truncated,
            summary=summary,
        )


# ---------------------------------------------------------------------------
# Wave 31 D4 bundle routing (app.container_diff)
# ---------------------------------------------------------------------------

_CORPUS_KEYS = ("container_corpus", "container_k8s_corpus",
                "workload_snapshots", "cluster_snapshots")
_AGGREGATE_KEYS = ("container_activity_aggregates",
                   "activity_aggregates", "admission_aggregates",
                   "deploy_aggregates", "pull_aggregates")
_BASELINE_KEYS = ("container_baseline_snapshot",
                  "baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("container_current_snapshot", "current_snapshot",
                 "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _AGGREGATE_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_container_corpus(corpus, *, events=()):
    """Corpus discovery over workload snapshots + activity
    aggregates (app.container_diff, corpus-seeded offline,
    provided data only, no cluster/registry API called, no
    credential used)."""
    from .container_diff import discover_container_corpus as _d
    return _d(corpus, events=events)


def analyze_container_differential(baseline, current):
    """Snapshot differential between two workload corpora
    (app.container_diff)."""
    from .container_diff import analyze_container_differential as _d
    return _d(baseline, current)


# Lane-name aliases.
discover_container_k8s_corpus = discover_container_corpus
analyze_container_k8s_differential = analyze_container_differential


def _split_bundle(data):
    """Split a corpus/differential bundle dict.

    Returns (discovery, differential, extra_findings).  The bundle
    keys are consumed here only; manifest analysis of the
    surrounding files is untouched.
    """
    bundle = dict(data) if isinstance(data, dict) else {}
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    aggregates = []
    for key in _AGGREGATE_KEYS:
        if bundle.get(key):
            aggregates = bundle.pop(key)
            break
        bundle.pop(key, None)
    baseline = current = None
    for key in _BASELINE_KEYS:
        if bundle.get(key) is not None:
            baseline = bundle.pop(key)
            break
        bundle.pop(key, None)
    for key in _CURRENT_KEYS:
        if bundle.get(key) is not None:
            current = bundle.pop(key)
            break
        bundle.pop(key, None)
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra: List[Finding] = []
    if corpus is not None or aggregates:
        found, discovery = discover_container_corpus(
            corpus if corpus is not None else [],
            events=aggregates if isinstance(aggregates, list)
            else [aggregates])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_container_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra


def _merge_bundle_findings(findings, extra):
    """Additive merge: bundle findings appended, deduplicated by
    (check_id, subject/title) against base findings and each
    other; base findings are never altered or dropped."""
    seen = set()
    for finding in findings:
        meta = finding.metadata if isinstance(
            finding.metadata, dict) else {}
        seen.add((str(meta.get("check_id", "")),
                  str(meta.get("subject", "") or finding.title)))
    for finding in extra:
        meta = finding.metadata if isinstance(
            finding.metadata, dict) else {}
        key = (str(meta.get("check_id", "")),
               str(meta.get("subject", "") or finding.title))
        if key in seen:
            continue
        seen.add(key)
        findings.append(finding)


def _bundles_from_files(files):
    """Bounded bundle-JSON detection inside a files mapping.

    Only ``.json`` files whose head names a bundle key are parsed
    (size-capped); anything else is left to the manifest lanes
    exactly as before.
    """
    bundles = []
    for rel_path, content in sorted(files.items()):
        if not rel_path.replace("\\", "/").lower().endswith(
                ".json"):
            continue
        if len(content) > _MAX_FILE_BYTES:
            continue
        head = content[:8192]
        if not any(f'"{key}"' in head for key in _BUNDLE_KEYS):
            continue
        try:
            doc = json.loads(content)
        except (ValueError, RecursionError):
            continue
        if isinstance(doc, dict) and any(
                key in doc for key in _BUNDLE_KEYS):
            bundles.append(doc)
        if len(bundles) >= 20:
            break
    return bundles


def _apply_bundles(analysis, bundles):
    for bundle in bundles:
        discovery, differential, extra = _split_bundle(bundle)
        if discovery:
            analysis.discovery = discovery
        if differential:
            analysis.differential = differential
        _merge_bundle_findings(analysis.findings, extra)
    if bundles:
        by_severity: Dict[str, int] = {}
        by_lane: Dict[str, int] = {}
        for finding in analysis.findings:
            sev = finding.severity.value
            by_severity[sev] = by_severity.get(sev, 0) + 1
            lane = str(finding.metadata.get(
                "check_id", "")).split(".")[0]
            by_lane[lane] = by_lane.get(lane, 0) + 1
        analysis.summary["total_findings"] = len(analysis.findings)
        analysis.summary["by_severity"] = by_severity
        analysis.summary["by_lane"] = by_lane
        analysis.summary["discovery"] = dict(analysis.discovery)
        analysis.summary["differential"] = dict(
            analysis.differential)
    return analysis


def _kw_bundle(container_corpus=None,
               container_activity_aggregates=None,
               container_baseline_snapshot=None,
               container_current_snapshot=None):
    bundle: Dict[str, Any] = {}
    if container_corpus is not None:
        bundle["container_corpus"] = container_corpus
    if container_activity_aggregates is not None:
        bundle["container_activity_aggregates"] = \
            container_activity_aggregates
    if container_baseline_snapshot is not None:
        bundle["container_baseline_snapshot"] = \
            container_baseline_snapshot
    if container_current_snapshot is not None:
        bundle["container_current_snapshot"] = \
            container_current_snapshot
    return bundle



def analyze_container_k8s_text(name: str, text: str) -> List[Finding]:
    """Analyze one in-memory file (Dockerfile/compose/K8s/image JSON)."""
    collector = _Collector()
    collector.add_text(name, text or "")
    return collector.finalize(name).findings


def analyze_container_k8s_files(
        files: Dict[str, str], container_corpus: Any = None,
        container_activity_aggregates: Any = None,
        container_baseline_snapshot: Any = None,
        container_current_snapshot: Any = None,
) -> ContainerK8sAnalysis:
    """Analyze a {filename: text} map with cross-file RBAC/netpol passes.

    Wave 31 provided-data inputs (all offline, corpus-seeded):
    ``container_corpus`` (cluster/workload/image/registry snapshot
    exports), ``container_activity_aggregates`` (admission/deploy/
    pull aggregates), and ``container_baseline_snapshot``/
    ``container_current_snapshot`` for the snapshot differential
    (``app.container_diff``).  The same bundle may instead arrive
    as a JSON file inside ``files`` (``container_corpus``/
    ``workload_snapshots``/``container_activity_aggregates``/
    ``baseline_snapshot``/``current_snapshot`` keys).  Bundle
    findings merge additively with dedup; base findings are
    untouched, aggregates are provided data and never VERIFIED,
    and no cluster/registry call is made and no credential used.
    """
    collector = _Collector()
    names = sorted(files)
    if len(names) > _MAX_FILES:
        collector.truncated = True
        names = names[:_MAX_FILES]
    for name in names:
        collector.add_text(name, files[name] or "")
    bundles = _bundles_from_files(files)
    kw = _kw_bundle(container_corpus,
                    container_activity_aggregates,
                    container_baseline_snapshot,
                    container_current_snapshot)
    if kw:
        bundles.append(kw)
    return _apply_bundles(
        collector.finalize("<provided-files>"), bundles)


def _iter_candidate_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    # Depth-first with sorted entries; the caller stops at _MAX_FILES, so
    # a huge tree is never fully materialised/sorted up front.
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            lower = filename.lower()
            if lower in ("dockerfile", "containerfile") or \
                    lower.startswith(("dockerfile.", "containerfile.")) or \
                    lower.endswith((".dockerfile", ".containerfile",
                                    ".yaml", ".yml", ".json")):
                yield path


def analyze_container_k8s(
        path: str, container_corpus: Any = None,
        container_activity_aggregates: Any = None,
        container_baseline_snapshot: Any = None,
        container_current_snapshot: Any = None,
) -> ContainerK8sAnalysis:
    """Analyze a local file or directory tree of container/K8s configs.

    Wave 31 bundle JSON files (``container_corpus`` et al.) inside
    the tree route to corpus discovery/differential additively;
    the keyword inputs do the same for in-memory snapshots.
    """
    root = Path(path)
    collector = _Collector()
    bundle_files: Dict[str, str] = {}
    skipped = 0
    truncated = False
    if not root.exists():
        analysis = collector.finalize(str(path))
        analysis.errors.append(f"{path}: path does not exist")
        return analysis
    for candidate in _iter_candidate_files(root):
        if collector.files_examined >= _MAX_FILES:
            truncated = True
            break
        try:
            if candidate.stat().st_size > _MAX_FILE_BYTES:
                skipped += 1
                continue
            text = candidate.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            skipped += 1
            continue
        try:
            rel = str(candidate.relative_to(root)) if root.is_dir() \
                else candidate.name
        except ValueError:
            rel = candidate.name
        collector.add_text(rel, text)
        if rel.lower().endswith(".json") and any(
                f'"{key}"' in text[:8192] for key in _BUNDLE_KEYS):
            bundle_files[rel] = text
    analysis = collector.finalize(str(path))
    analysis.skipped_files = skipped
    analysis.truncated = truncated or analysis.truncated
    analysis.summary["skipped_files"] = skipped
    analysis.summary["truncated"] = truncated
    bundles = _bundles_from_files(bundle_files)
    kw = _kw_bundle(container_corpus,
                    container_activity_aggregates,
                    container_baseline_snapshot,
                    container_current_snapshot)
    if kw:
        bundles.append(kw)
    return _apply_bundles(analysis, bundles)


class ContainerK8sScanner(BaseScanner):
    """Offline container/Kubernetes analyzer wrapped as a BaseScanner."""

    @property
    def name(self) -> str:
        return "container_k8s"

    @property
    def description(self) -> str:
        return (
            "Audits Dockerfiles, image configs, docker-compose, and "
            "Kubernetes manifests (pod security, RBAC, NetworkPolicy) offline; "
            "Wave 31 D4 corpus discovery over cluster/workload/image/"
            "registry snapshots + admission/deploy/pull aggregates and "
            "snapshot differential in app.container_diff (corpus-seeded "
            "offline, aggregates provided data never VERIFIED, no "
            "cluster/registry calls or credentials)"
        )

    def scan(self) -> ScanResult:
        start = time.time()
        local_dir = (getattr(self._settings, "container_k8s_dir", "") or "").strip()
        live_targets = [str(t) for t in
                        (getattr(self._settings, "live_container_targets", [])
                         or []) if str(t or "").strip()]
        if not local_dir and not live_targets:
            return self._build_result(start, enabled=False, findings_count=0,
                                      summary={})
        if local_dir:
            analysis = analyze_container_k8s(local_dir)
            for finding in analysis.findings:
                self._add_finding(finding)
            meta = {
                "source": analysis.source,
                "files_examined": analysis.files_examined,
                "skipped_files": analysis.skipped_files,
                "truncated": analysis.truncated,
                "errors": analysis.errors,
                "summary": analysis.summary,
                "discovery": analysis.discovery,
                "differential": analysis.differential,
            }
        else:
            meta = {"source": "", "files_examined": 0, "skipped_files": 0,
                    "truncated": False, "errors": [], "summary": {}}
        live_meta: Dict[str, Any] = {}
        if live_targets:
            from .live_specialists import (LiveCheckContext,
                                           live_denied_metadata)
            live_ctx = LiveCheckContext.from_settings(self._settings)
            try:
                live_result = analyze_container_live(live_targets,
                                                     ctx=live_ctx)
                for finding in live_result.findings:
                    self._add_finding(finding)
                live_meta = live_result.metadata.get("live") or {}
            except Exception as exc:  # rails denial recorded, not a crash
                live_meta = live_denied_metadata(
                    "container_k8s", "live_container_k8s", live_targets,
                    exc, live_ctx)
        return self._build_result(start, enabled=True, live=live_meta, **meta)


# ---------------------------------------------------------------------------
# Authorized live checks (bounded, approval-gated; see live_specialists)
# ---------------------------------------------------------------------------

# Fixed read-only discovery surface.  Deliberately excludes anything that
# returns secrets or can mutate/execute (no /api/v1/secrets, no exec/logs,
# no Docker POST endpoints): anonymous *exposure* is the check, and the
# response bodies are reduced to markers/counts, never stored.
_CONTAINER_LIVE_PATHS = (
    "/version", "/api", "/healthz", "/v2/", "/v2/_catalog",
    "/containers/json", "/pods", "/metrics",
)


def _container_live_urls(targets) -> List[str]:
    from .live_specialists import normalize_live_target
    from urllib.parse import urlparse as _up, urlunparse as _uu
    urls: List[str] = []
    for raw in targets or []:
        url = normalize_live_target(raw)
        parsed = _up(url)
        if parsed.path.rstrip("/") in _CONTAINER_LIVE_PATHS or \
                parsed.path in _CONTAINER_LIVE_PATHS:
            urls.append(url)
        else:
            origin = _uu((parsed.scheme, parsed.netloc, "", "", "", ""))
            base = origin + parsed.path.rstrip("/")
            urls.extend(base + p for p in _CONTAINER_LIVE_PATHS)
    return list(dict.fromkeys(urls))


def _json_doc(resp) -> Any:
    try:
        return json.loads(resp.text)
    except (ValueError, RecursionError):
        return None


def analyze_container_live(targets, ctx=None, transport=None) -> ScanResult:
    """Anonymous-exposure check of Docker / kubelet / registry / K8s APIs.

    Bounded read-only GETs against a fixed discovery surface on
    operator-named base URLs.  Findings require content markers (JSON
    shape / metric exposition), so soft-404 HTML cannot false-positive.
    Raises on rails denial; scanners record that as ``denied``.
    """
    from .live_specialists import LiveCheckContext, LiveChecker
    from urllib.parse import urlparse as _up
    ctx = ctx or LiveCheckContext()
    checker = LiveChecker("container_k8s", "live_container_k8s", ctx,
                          transport)
    planned = _container_live_urls(list(targets or []))
    checker.prepare(list(targets or []), planned)
    started = time.time()
    findings: List[Finding] = []
    for url in planned:
        resp = checker.get(url)
        if resp is None or resp.status != 200:
            continue
        path = _up(url).path
        doc = _json_doc(resp)
        if path.endswith("/containers/json") and isinstance(doc, list):
            findings.append(checker.finding(
                Severity.HIGH, "container.live.docker_containers_anonymous",
                f"Docker container list anonymously readable: {url}",
                "Unauthenticated GET /containers/json returned the "
                "container inventory; an exposed Docker API is "
                "effectively host root once write access is reached.",
                url=url, category="container_k8s",
                evidence=f"status=200 containers={len(doc)}",
                remediation="Bind the Docker daemon to the unix socket "
                            "or require TLS client certificates; never "
                            "expose 2375."))
        elif path.endswith("/pods") and isinstance(doc, dict) and \
                (doc.get("kind") == "PodList"
                 or isinstance(doc.get("items"), list)):
            items = doc.get("items") or []
            findings.append(checker.finding(
                Severity.HIGH, "container.live.kubelet_pods_anonymous",
                f"Kubelet pod list anonymously readable: {url}",
                "Unauthenticated GET /pods returned the node's pod "
                "inventory (namespaces, images, env surface).",
                url=url, category="container_k8s",
                evidence=f"status=200 pods={len(items)}",
                remediation="Set kubelet --anonymous-auth=false and "
                            "require webhook/token authentication."))
        elif path.endswith("/v2/_catalog") and isinstance(doc, dict) and \
                isinstance(doc.get("repositories"), list):
            findings.append(checker.finding(
                Severity.MEDIUM,
                "container.live.registry_catalog_anonymous",
                f"Container registry catalog anonymously readable: {url}",
                "Unauthenticated GET /v2/_catalog enumerated every "
                "repository in the registry.",
                url=url, category="container_k8s",
                evidence=f"status=200 repositories="
                         f"{len(doc['repositories'])}",
                remediation="Require registry authentication and disable "
                            "anonymous catalog access."))
        elif path.endswith("/version") and isinstance(doc, dict) and \
                any(k in doc for k in ("ApiVersion", "GitVersion",
                                       "Version", "Platform")):
            version = str(doc.get("GitVersion") or doc.get("Version")
                          or doc.get("ApiVersion") or "")[:60]
            findings.append(checker.finding(
                Severity.MEDIUM, "container.live.version_anonymous",
                f"Container/Kubernetes version anonymously readable: {url}",
                "Unauthenticated GET /version disclosed the exact "
                "daemon/cluster version for CVE targeting.",
                url=url, category="container_k8s",
                evidence=f"status=200 version={version}",
                remediation="Require authentication for /version or "
                            "restrict the API to trusted networks."))
        elif path.endswith("/api") and isinstance(doc, dict) and \
                (doc.get("kind") == "APIVersions"
                 or isinstance(doc.get("versions"), list)):
            findings.append(checker.finding(
                Severity.MEDIUM, "container.live.k8s_api_anonymous",
                f"Kubernetes API discovery anonymously readable: {url}",
                "Unauthenticated GET /api returned API versions; "
                "anonymous discovery usually pairs with over-broad "
                "system:anonymous bindings.",
                url=url, category="container_k8s",
                evidence=f"status=200 versions="
                         f"{len(doc.get('versions') or [])}",
                remediation="Remove system:anonymous bindings beyond "
                            "health endpoints."))
        elif path.endswith("/metrics") and (
                "# HELP" in resp.text or "# TYPE" in resp.text):
            findings.append(checker.finding(
                Severity.MEDIUM, "container.live.metrics_anonymous",
                f"Metrics endpoint anonymously readable: {url}",
                "Unauthenticated GET /metrics returned Prometheus "
                "exposition (workload, namespace and resource detail).",
                url=url, category="container_k8s",
                evidence=f"status=200 bytes={len(resp.body)}",
                remediation="Require authentication or network-restrict "
                            "the metrics endpoint."))
        elif path.rstrip("/").endswith("/v2") and \
                resp.header("Docker-Distribution-Api-Version"):
            findings.append(checker.finding(
                Severity.LOW, "container.live.registry_anonymous",
                f"Container registry API anonymously reachable: {url}",
                "Unauthenticated GET /v2/ answered as a Docker "
                "registry; confirm pull access requires auth.",
                url=url, category="container_k8s", confidence="POSSIBLE",
                evidence="status=200 docker-distribution-api-version="
                         + resp.header(
                             "Docker-Distribution-Api-Version")[:40],
                remediation="Require registry authentication."))
        # /healthz 200 "ok" is an observation only (recorded in checks).
    return ScanResult(
        scanner_name="container_k8s",
        description="Authorized live container/Kubernetes anonymous-"
                    "exposure checks (read-only GET, observed tier)",
        scan_time=time.time() - started, findings=findings,
        metadata={"tier": "observed", "live": checker.metadata()})
