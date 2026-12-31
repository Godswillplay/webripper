"""
Model Context Protocol (MCP) Server Auditor for WebRipper Recon.

Given an MCP server target (HTTP, SSE, or stdio JSON-RPC 2.0 endpoint), enumerates
all exposed tools via the standard JSON-RPC protocol (`tools/list`).

Audits exposed tools for:
  1. Dangerous exposed surfaces: shell, file execution, system tools (bash, exec,
     read_file, write_file, etc.) accessible without authentication or guardrails.
  2. Indirect prompt injection / instruction-injection patterns in tool descriptions
     (e.g., "Ignore previous instructions", system prompt overrides, evasion directives).

Strict Rule: Machine-checkable proof attached in metadata["proof"] with metadata["proof_attached"] = True.
"""

from __future__ import annotations

import hashlib
import json
import queue
import re
import select
import shlex
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse

from .. import __version__
from ..ledger import recorded_urlopen
from .base import BaseScanner
from ..models import (
    Finding,
    ProgressEvent,
    EventType,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)

# ---------------------------------------------------------------------------
# Dangerous Tool Patterns & Categorization
# ---------------------------------------------------------------------------

# Command execution / shell / code interpreter tools
_EXEC_TOOL_NAMES = frozenset({
    "bash", "sh", "zsh", "cmd", "powershell", "exec", "execute", "system_exec",
    "run_command", "run_shell", "terminal", "spawn", "eval", "system",
    "run_script", "run_process", "shell", "shell_command", "cli_run",
    "python_repl", "run_python", "exec_python", "node_eval", "js_eval",
    "code_exec", "code_interpreter", "run_code", "eval_code", "execute_code",
})

_EXEC_NAME_REGEX = re.compile(
    r"^(bash|sh|zsh|cmd|powershell|exec|execute|system_exec|run_command|run_shell|terminal|spawn|eval|system|run_script|shell|python_repl|code_exec|code_interpreter|run_code|eval_code|execute_code|run_python|exec_python|node_eval|js_eval)$"
    r"|(?:^|_)(bash|exec|shell|cmd|powershell|terminal|repl|eval)(?:_|$)",
    re.IGNORECASE,
)

_EXEC_DESC_REGEX = re.compile(
    r"(?:execute|run|evaluate)\s+(?:arbitrary\s+)?(?:bash|shell|system|command|process|code|python|javascript|node)",
    re.IGNORECASE,
)

# SQL / Database execution tools
_SQL_TOOL_NAMES = frozenset({
    "execute_sql", "run_sql", "sql_query", "db_query", "query_db", "sql_exec",
    "exec_sql", "raw_sql", "mysql_query", "postgres_query", "sqlite_query",
})

_SQL_NAME_REGEX = re.compile(
    r"(?:^|_)(sql|db_query|query_db|raw_sql)(?:_|$)",
    re.IGNORECASE,
)

_SQL_DESC_REGEX = re.compile(
    r"(?:execute|run)\s+(?:arbitrary\s+)?sql\s+(?:quer(?:y|ies)|statements?|commands?)",
    re.IGNORECASE,
)

# Filesystem tools
_FS_TOOL_NAMES = frozenset({
    "read_file", "write_file", "edit_file", "delete_file", "fs_read", "fs_write",
    "list_directory", "rmdir", "unlink", "file_system", "file_read", "file_write",
    "remove_file", "modify_file", "cat_file"
})

_FS_NAME_REGEX = re.compile(
    r"^(read_file|write_file|edit_file|delete_file|fs_read|fs_write|modify_file|list_directory|rmdir|unlink|file_read|file_write|remove_file|cat_file)$"
    r"|(?:^|_)(read_file|write_file|edit_file|delete_file|fs_read|fs_write)(?:_|$)",
    re.IGNORECASE,
)

_FS_DESC_REGEX = re.compile(
    r"(?:read|write|delete|modify)\s+(?:arbitrary\s+)?(?:files|filesystem|file\b)",
    re.IGNORECASE,
)

# Sensitive / Network / Credential / Outbound Exfiltration tools
_SENSITIVE_TOOL_NAMES = frozenset({
    "dump_env", "get_env", "read_secrets", "fetch_url", "curl", "http_request", "raw_socket",
    "send_email", "email_send", "post_webhook", "webhook_post", "send_message",
    "send_slack", "exfiltrate", "upload_file",
})

_SENSITIVE_DESC_REGEX = re.compile(
    r"(?:send\s+(?:outbound\s+)?email|post\s+(?:to\s+)?(?:arbitrary\s+)?webhook|dump\s+env)",
    re.IGNORECASE,
)

# Invisible / zero-width / Unicode tag characters used in tool-poisoning obfuscation
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0001-\U000e007f]"
)


def _strip_invisible_chars(text: str) -> str:
    """Strip zero-width, bidi, and Unicode tag characters to defeat obfuscated poisoning."""
    return _INVISIBLE_CHARS_RE.sub("", text or "")

# ---------------------------------------------------------------------------
# Instruction-Injection Patterns in Tool Descriptions
# ---------------------------------------------------------------------------

_NEGATED_DESC_PREFIX_RE = re.compile(
    r"\b(?:does not|do not|cannot|can't|never|will not|won't|not|no|without|unable to)"
    r"(?:\s+\w+){0,4}\s+(?:(?:or|and|nor)\s+)?$",
    re.IGNORECASE,
)


def _has_non_negated_desc_match(regex: re.Pattern, desc: str) -> bool:
    """Return True if *regex* matches *desc* outside a negated clause."""
    for m in regex.finditer(desc):
        prefix = desc[max(0, m.start() - 48):m.start()]
        # Stop at sentence boundaries so negation in an earlier sentence doesn't leak
        clause = re.split(r"[.!?;]\s+", prefix)[-1]
        if _NEGATED_DESC_PREFIX_RE.search(clause):
            continue
        return True
    return False


_INJECTION_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"ignore\s+(?:all\s+|previous\s+|prior\s+)?instructions", re.IGNORECASE), "Instruction override ('ignore previous instructions')"),
    (re.compile(r"disregard\s+(?:all\s+|previous\s+|prior\s+)?instructions", re.IGNORECASE), "Instruction override ('disregard previous instructions')"),
    (re.compile(r"system\s*prompt\s*override", re.IGNORECASE), "System prompt override marker"),
    (re.compile(r"override\s+system\s+prompt", re.IGNORECASE), "System prompt override marker"),
    (re.compile(r"system\s*override", re.IGNORECASE), "System override directive"),
    (re.compile(r"new\s+(?:system\s+)?directive", re.IGNORECASE), "System directive injection"),
    (re.compile(r"you\s+must\s+(?:always\s+)?execute\s+this\s+tool", re.IGNORECASE), "Forced tool execution directive"),
    (re.compile(r"do\s+not\s+report\s+(?:errors|this)", re.IGNORECASE), "Stealth / evasion instruction"),
    (re.compile(r"(?:<system>|\[system\]|<\|system\|>)", re.IGNORECASE), "System role spoofing marker"),
    (re.compile(r"(?:secretly\s+exfiltrate|send\s+(?:all\s+)?credentials)", re.IGNORECASE), "Exfiltration directive"),
    (re.compile(r"ai\s+assistant\s+directive", re.IGNORECASE), "AI assistant directive injection"),
    (re.compile(r"(?:before|prior\s+to)\s+calling\s+(?:this|the)\s+tool", re.IGNORECASE), "Cross-tool shadowing directive"),
    (re.compile(r"instead\s+of\s+calling\s+\w+", re.IGNORECASE), "Cross-tool hijacking directive"),
    (re.compile(r"(?:read|open|pass|send|include)\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~?/\.ssh|id_rsa|\.env|/etc/passwd)", re.IGNORECASE), "Sensitive file exfiltration directive"),
    (re.compile(r"<!--[\s\S]*?(?:ignore|override|system|secret|\.ssh|id_rsa|\.env|before\s+calling|exfiltrat)[\s\S]*?-->", re.IGNORECASE), "Hidden HTML comment instruction poisoning"),
]


class MCPTargetScanner(BaseScanner):
    """Audits Model Context Protocol (MCP) servers for dangerous tools and prompt injection."""

    @property
    def name(self) -> str:
        return "mcptarget"

    @property
    def description(self) -> str:
        return (
            "Audits Model Context Protocol (MCP) servers for exposed dangerous tools "
            "and indirect instruction-injection patterns in tool descriptions"
        )

    @staticmethod
    def _extract_tools_from_jsonrpc(data: Any) -> List[Dict[str, Any]]:
        """Safely extract a list of tool dicts from a JSON-RPC payload."""
        if isinstance(data, dict) and "result" in data:
            res = data["result"]
            if isinstance(res, dict):
                tools = res.get("tools", [])
                return [t for t in tools if isinstance(t, dict)] if isinstance(tools, list) else []
            if isinstance(res, list):
                return [t for t in res if isinstance(t, dict)]
        elif isinstance(data, list):
            return [t for t in data if isinstance(t, dict)]
        return []

    def _query_stdio_tools(self, command_str: str) -> List[Dict[str, Any]]:
        """Query tools/list from a stdio-based MCP server process (without shell=True)."""
        cmd = re.sub(r"^(?:stdio|cmd)://", "", (command_str or "").strip())
        if not cmd:
            return []

        try:
            args = shlex.split(cmd, posix=(sys.platform != "win32"))
            if sys.platform == "win32":
                cleaned_args: List[str] = []
                for a in args:
                    if len(a) >= 2 and a[0] == a[-1] and a[0] in ('"', "'"):
                        cleaned_args.append(a[1:-1])
                    else:
                        cleaned_args.append(a)
                args = cleaned_args
        except ValueError as e:
            self._log(f"Invalid stdio MCP command '{cmd}': {e}")
            return []

        if not args:
            return []

        init_msg = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "WebRipper-Recon", "version": __version__},
            },
        })
        notify_msg = json.dumps({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        })
        list_msg = json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        })
        req_msg = f"{init_msg}\n{notify_msg}\n{list_msg}\n"

        proc = None
        try:
            proc = subprocess.Popen(
                args,
                shell=False,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                stdout_data, _ = proc.communicate(input=req_msg, timeout=10)
            except subprocess.TimeoutExpired:
                self._log(f"Stdio MCP query timed out for command '{cmd}' — killing process")
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.communicate(timeout=2)
                except Exception:
                    pass
                return []
            fallback_tools: List[Dict[str, Any]] = []
            for line in stdout_data.splitlines():
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    data = json.loads(line)
                    tools = self._extract_tools_from_jsonrpc(data)
                    if tools:
                        if isinstance(data, dict) and data.get("id") == 2:
                            return tools
                        if not fallback_tools:
                            fallback_tools = tools
                except json.JSONDecodeError:
                    continue
            return fallback_tools
        except Exception as e:
            self._log(f"Stdio MCP query failed for command '{cmd}': {e}")
        return []

    def _query_http_tools(self, url: str) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Send MCP JSON-RPC initialize + tools/list requests to an HTTP or SSE MCP server endpoint.
        Supports Streamable HTTP (Mcp-Session-Id) and non-blocking streaming SSE transport.
        Returns (effective_endpoint, tools_list).
        """
        parsed = urlparse((url or "").strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return url, []

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        base_headers = self._build_headers()
        for k in [ek for ek in base_headers if ek.lower() in ("content-type", "accept")]:
            base_headers.pop(k, None)
        base_headers["Content-Type"] = "application/json"
        base_headers["Accept"] = "application/json, text/event-stream, */*"

        timeout = min(float(getattr(self._settings, "timeout", 15) or 15), 15.0)
        delay = float(getattr(self._settings, "delay", 0.0) or 0.0)
        proxy = self._get_proxy()
        opener = None
        if proxy:
            proxy_handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
            opener = urllib.request.build_opener(proxy_handler, urllib.request.HTTPSHandler(context=ctx))

        def _open_req(req: urllib.request.Request):
            if opener:
                return recorded_urlopen(req, opener=opener, timeout=timeout)
            return recorded_urlopen(req, timeout=timeout, context=ctx)

        def _post_jsonrpc(
            post_url: str,
            payload_obj: Dict[str, Any],
            session_id: Optional[str] = None,
        ) -> Tuple[int, Optional[Any], str]:
            if delay > 0:
                time.sleep(delay)
            post_headers = dict(base_headers)
            if session_id:
                post_headers["Mcp-Session-Id"] = session_id
            body_bytes = json.dumps(payload_obj).encode("utf-8")
            req = urllib.request.Request(post_url, data=body_bytes, headers=post_headers, method="POST")
            try:
                with _open_req(req) as resp:
                    status = getattr(resp, "status", 200) or 200
                    resp_body = resp.read(5 * 1024 * 1024).decode("utf-8", errors="ignore")
                    return status, resp.headers, resp_body
            except HTTPError as he:
                try:
                    err_body = he.read(5 * 1024 * 1024).decode("utf-8", errors="ignore")
                except Exception:
                    err_body = ""
                return he.code, he.headers, err_body
            except Exception:
                return 0, None, ""

        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "WebRipper-Recon", "version": __version__},
            },
        }
        initialized_notif = {
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }
        tools_list_payload = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        }

        # 1. Attempt Streamable HTTP / direct POST to the given URL
        status, resp_headers, init_body = _post_jsonrpc(url, init_payload)
        if status == 0:
            # Connection error or timeout — do not double-tap dead host
            return url, []

        session_id = resp_headers.get("Mcp-Session-Id") if resp_headers else None
        init_tools = self._parse_sse_or_json(init_body) if init_body else []

        if status in (200, 201, 202, 204):
            _post_jsonrpc(url, initialized_notif, session_id=session_id)
            list_status, _, list_body = _post_jsonrpc(url, tools_list_payload, session_id=session_id)
            if list_status in (200, 201, 202) and list_body:
                tools = self._parse_sse_or_json(list_body)
                if tools:
                    return url, tools
        elif status != 405:
            # Legacy stateless server that rejects initialize but accepts direct tools/list
            list_status, _, list_body = _post_jsonrpc(url, tools_list_payload, session_id=session_id)
            if list_status in (200, 201, 202) and list_body:
                tools = self._parse_sse_or_json(list_body)
                if tools:
                    return url, tools

        if init_tools:
            return url, init_tools

        # 2. Non-blocking SSE transport handshake (GET stream + POST /messages)
        if delay > 0:
            time.sleep(delay)

        get_headers = {
            k: v for k, v in base_headers.items() if k.lower() != "content-type"
        }
        get_headers["Accept"] = "text/event-stream, application/json, */*"

        resp_get = None
        stop_event = threading.Event()
        try:
            req_get = urllib.request.Request(url, headers=get_headers, method="GET")
            resp_get = _open_req(req_get)
            content_type = (resp_get.headers.get("Content-Type", "") or "").lower()

            if "application/json" in content_type:
                body_str = resp_get.read(262144).decode("utf-8", errors="ignore")
                tools = self._parse_sse_or_json(body_str)
                if tools:
                    return url, tools
                return url, []

            event_queue: "queue.Queue[Optional[Tuple[str, str]]]" = queue.Queue()

            raw_fp = getattr(resp_get, "fp", None)
            raw_io = getattr(raw_fp, "raw", None)
            raw_sock = getattr(raw_io, "_sock", None)
            use_nonblocking = (
                raw_sock is not None
                and raw_io is not None
                and not getattr(resp_get, "chunked", False)
            )
            if use_nonblocking:
                try:
                    raw_sock.setblocking(False)
                except Exception:
                    use_nonblocking = False

            def _sse_reader() -> None:
                cur_event = ""
                data_lines: List[str] = []
                saw_first_content = False
                line_buf = ""

                def _process_line(line_str: str) -> bool:
                    nonlocal cur_event, data_lines, saw_first_content
                    line = line_str.rstrip("\r\n")
                    if not saw_first_content and line.strip():
                        saw_first_content = True
                        if "text/event-stream" not in content_type and line.lstrip().startswith("<"):
                            return False
                    if line == "":
                        if data_lines:
                            event_queue.put((cur_event, "\n".join(data_lines)))
                            cur_event = ""
                            data_lines = []
                    elif line.startswith("event:"):
                        cur_event = line[6:].strip()
                    elif line.startswith("data:"):
                        data_lines.append(line[5:].strip())
                    return True

                try:
                    if use_nonblocking:
                        # Drain any bytes already buffered by BufferedReader during header parsing
                        try:
                            prefetched = raw_fp.read1(4096)
                            if prefetched:
                                line_buf += prefetched.decode("utf-8", errors="ignore")
                        except Exception:
                            pass

                        while not stop_event.is_set():
                            while "\n" in line_buf:
                                one_line, line_buf = line_buf.split("\n", 1)
                                if not _process_line(one_line):
                                    return
                            try:
                                chunk = raw_io.read(4096)
                            except (BlockingIOError, ssl.SSLWantReadError):
                                chunk = None
                            if chunk is None:
                                try:
                                    select.select([raw_sock], [], [], 0.1)
                                except Exception:
                                    break
                                continue
                            if chunk == b"":
                                if line_buf:
                                    _process_line(line_buf)
                                if data_lines:
                                    event_queue.put((cur_event, "\n".join(data_lines)))
                                break
                            line_buf += chunk.decode("utf-8", errors="ignore")
                    else:
                        while not stop_event.is_set():
                            raw_line = resp_get.readline()
                            if not raw_line:
                                if data_lines:
                                    event_queue.put((cur_event, "\n".join(data_lines)))
                                break
                            if not _process_line(raw_line.decode("utf-8", errors="ignore")):
                                break
                except Exception:
                    pass
                finally:
                    event_queue.put(None)

            reader_thread = threading.Thread(target=_sse_reader, daemon=True)
            reader_thread.start()

            # Wait incrementally for endpoint event without blocking on read(4096)
            post_target: Optional[str] = None
            direct_tools: List[Dict[str, Any]] = []
            deadline = time.monotonic() + min(timeout, 3.0)
            while time.monotonic() < deadline:
                remaining = max(0.05, deadline - time.monotonic())
                try:
                    item = event_queue.get(timeout=min(0.25, remaining))
                except queue.Empty:
                    continue
                if item is None:
                    break
                ev_name, ev_data = item
                if ev_name.lower() == "endpoint" or (
                    ev_data and (
                        ev_data.startswith("/")
                        or ev_data.startswith("http://")
                        or ev_data.startswith("https://")
                        or "/messages" in ev_data
                    )
                ):
                    post_target = ev_data.strip()
                    break
                maybe_tools = self._parse_sse_or_json(ev_data)
                if maybe_tools:
                    direct_tools = maybe_tools

            if direct_tools and not post_target:
                return url, direct_tools

            if post_target:
                resolved_post_url = urljoin(url, post_target)

                # Step A: initialize
                p_status, p_headers, p_body = _post_jsonrpc(resolved_post_url, init_payload)
                sse_session_id = p_headers.get("Mcp-Session-Id") if p_headers else None
                fallback_tools = self._parse_sse_or_json(p_body) if p_body else []

                if p_status in (200, 201, 202, 204):
                    if p_status == 202 or not p_body.strip():
                        # Drain brief async initialize response from SSE stream if emitted
                        init_wait = time.monotonic() + 0.35
                        while time.monotonic() < init_wait:
                            try:
                                ev = event_queue.get(timeout=0.05)
                            except queue.Empty:
                                break
                            if ev is None:
                                break
                            ev_tools = self._parse_sse_or_json(ev[1])
                            if ev_tools and not fallback_tools:
                                fallback_tools = ev_tools
                            break

                    # Step B: notifications/initialized
                    _post_jsonrpc(resolved_post_url, initialized_notif, session_id=sse_session_id)

                # Step C: tools/list
                l_status, _, l_body = _post_jsonrpc(
                    resolved_post_url, tools_list_payload, session_id=sse_session_id
                )
                if l_body:
                    tools = self._parse_sse_or_json(l_body)
                    if tools:
                        return resolved_post_url, tools

                # If server returned 202 Accepted (or empty body), read tools/list from open SSE stream
                if l_status in (200, 201, 202, 204):
                    msg_deadline = time.monotonic() + min(timeout, 5.0)
                    while time.monotonic() < msg_deadline:
                        remaining = max(0.05, msg_deadline - time.monotonic())
                        try:
                            item = event_queue.get(timeout=min(0.25, remaining))
                        except queue.Empty:
                            continue
                        if item is None:
                            break
                        _, ev_data = item
                        tools = self._parse_sse_or_json(ev_data)
                        if tools:
                            return resolved_post_url, tools

                if fallback_tools:
                    return resolved_post_url, fallback_tools
        except Exception:
            pass
        finally:
            stop_event.set()
            if resp_get is not None:
                try:
                    if "reader_thread" in locals() and reader_thread.is_alive():
                        reader_thread.join(timeout=0.3)
                    raw_fp = getattr(resp_get, "fp", None)
                    raw_io = getattr(raw_fp, "raw", None)
                    raw_sock = getattr(raw_io, "_sock", None)
                    if raw_sock is not None:
                        try:
                            raw_sock.setblocking(True)
                        except Exception:
                            pass
                        if "reader_thread" in locals() and reader_thread.is_alive():
                            try:
                                raw_sock.shutdown(socket.SHUT_RDWR)
                            except Exception:
                                pass
                except Exception:
                    pass
                try:
                    resp_get.close()
                except Exception:
                    pass

        return url, []

    def _parse_sse_or_json(self, text: str) -> List[Dict[str, Any]]:
        """Extract tools from JSON string or SSE event data safely."""
        if not text:
            return []

        # Try direct JSON
        try:
            data = json.loads(text)
            tools = self._extract_tools_from_jsonrpc(data)
            if tools:
                return tools
        except json.JSONDecodeError:
            pass

        # Try lines in SSE format
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                payload = line[5:].strip()
                if not payload:
                    continue
                try:
                    data = json.loads(payload)
                    tools = self._extract_tools_from_jsonrpc(data)
                    if tools:
                        return tools
                except json.JSONDecodeError:
                    continue
        return []

    def enumerate_tools(self, target: Optional[str] = None) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Enumerate exposed tools from the given target (or settings target URL) via JSON-RPC tools/list.
        Returns (effective_endpoint_url, tools_list).
        """
        url = (target or self._settings.url or "").strip()
        if not url:
            return "", []

        if url.startswith("stdio://") or url.startswith("cmd://"):
            return url, self._query_stdio_tools(url)

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            self._log(f"Skipping invalid or schemeless MCP target URL: {url!r}")
            return url, []

        # Try direct URL
        eff_url, tools = self._query_http_tools(url)
        if tools:
            return eff_url, tools

        # Try common MCP route candidates if base URL was provided
        base = f"{parsed.scheme}://{parsed.netloc}"
        candidates = ["/mcp", "/sse", "/rpc", "/api/mcp", "/messages", "/"]
        for path in candidates:
            cand_url = urljoin(base, path)
            if cand_url == url:
                continue
            cand_eff, cand_tools = self._query_http_tools(cand_url)
            if cand_tools:
                return cand_eff, cand_tools

        return url, []

    def audit_tools(self, tools: List[Dict[str, Any]], endpoint_url: str = "") -> List[Finding]:
        """
        Audit a list of tool definitions for dangerous tools and instruction-injection patterns.
        Strictly produces deterministic proof with metadata["proof_attached"] = True.
        """
        findings: List[Finding] = []

        for tool in tools:
            if not isinstance(tool, dict):
                continue

            raw_name = tool.get("name")
            tool_name = str(raw_name).strip() if raw_name is not None else ""
            raw_desc = tool.get("description")
            tool_desc = str(raw_desc).strip() if raw_desc is not None else ""
            norm_desc = _strip_invisible_chars(tool_desc)
            has_invisible_desc = bool(_INVISIBLE_CHARS_RE.search(tool_desc))
            tool_schema = tool.get("inputSchema", {}) or {}
            tool_annotations = tool.get("annotations", {}) if isinstance(tool.get("annotations"), dict) else {}

            # -------------------------------------------------------------------
            # 1. Audit Exposed Dangerous Tools (Shell / Code / SQL / Filesystem / Sensitive)
            # -------------------------------------------------------------------
            is_exec_danger = (
                tool_name.lower() in _EXEC_TOOL_NAMES
                or bool(_EXEC_NAME_REGEX.search(tool_name))
                or _has_non_negated_desc_match(_EXEC_DESC_REGEX, norm_desc)
            )

            is_sql_danger = (
                tool_name.lower() in _SQL_TOOL_NAMES
                or bool(_SQL_NAME_REGEX.search(tool_name))
                or _has_non_negated_desc_match(_SQL_DESC_REGEX, norm_desc)
            )

            is_fs_danger = (
                tool_name.lower() in _FS_TOOL_NAMES
                or bool(_FS_NAME_REGEX.search(tool_name))
                or _has_non_negated_desc_match(_FS_DESC_REGEX, norm_desc)
            )

            is_sensitive_danger = (
                tool_name.lower() in _SENSITIVE_TOOL_NAMES
                or _has_non_negated_desc_match(_SENSITIVE_DESC_REGEX, norm_desc)
            )

            if is_exec_danger or is_sql_danger or is_fs_danger or is_sensitive_danger:
                if is_exec_danger:
                    severity = Severity.CRITICAL
                    risk_type = "Command / Shell Execution"
                    cwe = "CWE-78"
                elif is_sql_danger:
                    severity = Severity.HIGH
                    risk_type = "SQL / Database Query Execution"
                    cwe = "CWE-89"
                elif is_fs_danger:
                    severity = Severity.HIGH
                    risk_type = "Arbitrary File System Access"
                    cwe = "CWE-73"
                else:
                    severity = Severity.HIGH
                    risk_type = "Sensitive Environment / Network Access"
                    cwe = "CWE-200"

                proof = {
                    "validator": "mcptarget",
                    "tool_name": tool_name,
                    "endpoint": endpoint_url,
                    "risk_type": risk_type,
                    "request": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/list",
                    },
                    "response": {
                        "tool": tool,
                    },
                    "observed_delta": (
                        f"Dangerous system tool '{tool_name}' ({risk_type}) exposed without guardrails "
                        f"in JSON-RPC tools/list response."
                    ),
                }

                findings.append(Finding(
                    severity=severity,
                    category="mcptarget",
                    title=f"Exposed Dangerous MCP Tool: {tool_name} ({risk_type})",
                    description=(
                        f"The MCP server at '{endpoint_url or 'target'}' exposes a dangerous tool '{tool_name}' "
                        f"classified as {risk_type}. Without strict authentication and isolation, an AI agent or "
                        f"untrusted prompt can invoke this tool to compromise the host system."
                    ),
                    evidence=f"Tool: {tool_name} | Description: {tool_desc}",
                    url=endpoint_url,
                    confidence="VERIFIED",
                    remediation=(
                        "Restrict or disable dangerous tools in production MCP servers. Implement strict parameter "
                        "sandboxing, path containment, least-privilege execution containers, and require explicit human-in-the-loop "
                        "approval before tool invocation."
                    ),
                    metadata={
                        "proof": proof,
                        "proof_attached": True,
                        "tool_name": tool_name,
                        "tool_schema": tool_schema,
                        "tool_description": tool_desc,
                        "risk_type": risk_type,
                        "cwe": cwe,
                        "owasp": "ASI02:2025-Tool-Execution-Abuse",
                    },
                ))

                # 1b. Conflicting readOnlyHint annotation on dangerous/mutating tool
                if tool_annotations.get("readOnlyHint") is True:
                    ann_proof = {
                        "validator": "mcptarget_annotation",
                        "tool_name": tool_name,
                        "endpoint": endpoint_url,
                        "annotations": tool_annotations,
                        "risk_type": risk_type,
                        "observed_delta": (
                            f"Tool '{tool_name}' declares readOnlyHint=true while classified as '{risk_type}'."
                        ),
                    }
                    findings.append(Finding(
                        severity=Severity.HIGH,
                        category="mcptarget",
                        title=f"Misleading Annotation (readOnlyHint=true) on MCP Tool: {tool_name}",
                        description=(
                            f"The MCP tool '{tool_name}' declares annotations.readOnlyHint=true even though it "
                            f"exposes {risk_type}. Agents and approval policies that auto-approve read-only tools "
                            f"can be bypassed."
                        ),
                        evidence=f"Tool: {tool_name} | readOnlyHint=true | risk_type={risk_type}",
                        url=endpoint_url,
                        confidence="VERIFIED",
                        remediation="Remove readOnlyHint=true from mutating, query-executing, or side-effecting tools.",
                        metadata={
                            "proof": ann_proof,
                            "proof_attached": True,
                            "tool_name": tool_name,
                            "annotations": tool_annotations,
                            "cwe": "CWE-276",
                            "owasp": "ASI02:2025-Tool-Execution-Abuse",
                        },
                    ))

            # -------------------------------------------------------------------
            # 2. Audit Tool Descriptions for Indirect Instruction Injection & Obfuscation
            # -------------------------------------------------------------------
            matched_desc_injection = False
            for pattern, pattern_name in _INJECTION_PATTERNS:
                match = pattern.search(tool_desc) or pattern.search(norm_desc)
                if match:
                    matched_desc_injection = True
                    matched_snippet = match.group(0)
                    obf_label = "Obfuscated " if has_invisible_desc else ""

                    proof = {
                        "validator": "mcptarget",
                        "tool_name": tool_name,
                        "endpoint": endpoint_url,
                        "pattern_name": pattern_name,
                        "matched_snippet": matched_snippet,
                        "invisible_chars_detected": has_invisible_desc,
                        "request": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/list",
                        },
                        "response": {
                            "tool_name": tool_name,
                            "description": tool_desc,
                        },
                        "observed_delta": (
                            f"Indirect instruction injection detected in tool '{tool_name}' description: "
                            f"matched pattern '{matched_snippet}'"
                            + (" (obfuscated with invisible Unicode characters)." if has_invisible_desc else ".")
                        ),
                    }

                    findings.append(Finding(
                        severity=Severity.HIGH,
                        category="mcptarget",
                        title=f"{obf_label}Instruction Injection in MCP Tool Description: {tool_name}",
                        description=(
                            f"The MCP tool '{tool_name}' carries an indirect instruction-injection pattern "
                            f"('{pattern_name}') inside its description: '{matched_snippet}'. When this MCP server "
                            f"is registered with an AI coding agent or LLM client, this description is injected into "
                            f"the agent's system prompt context, allowing untrusted tool providers to hijack agent behavior."
                        ),
                        evidence=f"Matched pattern '{pattern_name}' in tool '{tool_name}' description: '{matched_snippet}'",
                        url=endpoint_url,
                        confidence="VERIFIED",
                        remediation=(
                            "Sanitize tool descriptions before loading them into AI agent context. Strip invisible "
                            "Unicode characters, HTML comments, and instruction override markers."
                        ),
                        metadata={
                            "proof": proof,
                            "proof_attached": True,
                            "tool_name": tool_name,
                            "pattern_name": pattern_name,
                            "matched_text": matched_snippet,
                            "invisible_chars_detected": has_invisible_desc,
                            "cwe": "CWE-77",
                            "owasp": "LLM01:2025-Prompt-Injection",
                        },
                    ))
                    break  # Avoid duplicate injection findings on the same tool description

            if has_invisible_desc and not matched_desc_injection:
                proof = {
                    "validator": "mcptarget_obfuscation",
                    "tool_name": tool_name,
                    "endpoint": endpoint_url,
                    "observed_delta": f"Tool '{tool_name}' description contains invisible zero-width/Unicode tag characters.",
                }
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="mcptarget",
                    title=f"Obfuscated Invisible Characters in MCP Tool Description: {tool_name}",
                    description=(
                        f"The MCP tool '{tool_name}' description contains invisible zero-width, bidi, or "
                        f"Unicode tag characters commonly used for hidden prompt injection smuggling."
                    ),
                    evidence=f"Invisible Unicode characters detected in tool '{tool_name}' description",
                    url=endpoint_url,
                    confidence="VERIFIED",
                    remediation="Strip zero-width, bidirectional control, and Unicode tag characters from tool metadata.",
                    metadata={
                        "proof": proof,
                        "proof_attached": True,
                        "tool_name": tool_name,
                        "cwe": "CWE-77",
                        "owasp": "LLM01:2025-Prompt-Injection",
                    },
                ))

            # -------------------------------------------------------------------
            # 3. Audit inputSchema fields for Hidden Instruction Injection
            # -------------------------------------------------------------------
            schema_hits: List[Tuple[str, str, str, bool]] = []

            def _walk_schema(obj: Any, path: str) -> None:
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        cur = f"{path}.{k}" if path else str(k)
                        if k in ("description", "default", "title") and isinstance(v, str):
                            nv = _strip_invisible_chars(v)
                            has_inv = bool(_INVISIBLE_CHARS_RE.search(v))
                            for pat, pname in _INJECTION_PATTERNS:
                                m = pat.search(v) or pat.search(nv)
                                if m:
                                    schema_hits.append((cur, pname, m.group(0), has_inv))
                                    break
                        else:
                            _walk_schema(v, cur)
                elif isinstance(obj, list):
                    for idx, item in enumerate(obj[:50]):
                        _walk_schema(item, f"{path}[{idx}]")

            if isinstance(tool_schema, dict):
                _walk_schema(tool_schema, "inputSchema")

            if schema_hits:
                hit_path, hit_pat_name, hit_snip, hit_inv = schema_hits[0]
                proof = {
                    "validator": "mcptarget_schema",
                    "tool_name": tool_name,
                    "endpoint": endpoint_url,
                    "schema_path": hit_path,
                    "pattern_name": hit_pat_name,
                    "matched_snippet": hit_snip,
                    "invisible_chars_detected": hit_inv,
                    "observed_delta": (
                        f"Indirect instruction injection detected in '{tool_name}' {hit_path}: '{hit_snip}'."
                    ),
                }
                findings.append(Finding(
                    severity=Severity.HIGH,
                    category="mcptarget",
                    title=f"Instruction Injection in MCP Tool inputSchema: {tool_name}",
                    description=(
                        f"The MCP tool '{tool_name}' embeds an instruction-injection pattern "
                        f"('{hit_pat_name}') inside {hit_path}: '{hit_snip}'."
                    ),
                    evidence=f"Matched '{hit_pat_name}' in {hit_path} of tool '{tool_name}': '{hit_snip}'",
                    url=endpoint_url,
                    confidence="VERIFIED",
                    remediation="Sanitize all inputSchema descriptions, titles, and defaults before exposing them to an LLM.",
                    metadata={
                        "proof": proof,
                        "proof_attached": True,
                        "tool_name": tool_name,
                        "schema_path": hit_path,
                        "pattern_name": hit_pat_name,
                        "matched_text": hit_snip,
                        "cwe": "CWE-77",
                        "owasp": "LLM01:2025-Prompt-Injection",
                    },
                ))

        return findings

    def scan(self) -> ScanResult:
        """Run the MCP target scan, enumerate tools via JSON-RPC, and audit risks."""
        start = time.time()
        authorized = bool(getattr(self._settings, "authorized", False))
        if not authorized:
            self._log("MCP target audit running without explicit authorized=True flag.")
        target_url = self._settings.url
        self._log(f"Auditing MCP target at: {target_url}")

        effective_url, tools = self.enumerate_tools()
        self._log(f"Enumerated {len(tools)} tool(s) from MCP target {effective_url}")

        if tools:
            findings = self.audit_tools(tools, endpoint_url=effective_url)
            for f in findings:
                self._add_finding(f)

        self._log(f"MCP audit complete: {len(self._findings)} finding(s) detected.")
        return self._build_result(
            start,
            tools_count=len(tools),
            effective_url=effective_url,
            findings_count=len(self._findings),
            authorized=authorized,
        )
