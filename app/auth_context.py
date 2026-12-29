"""
Named authentication context management for WebRipper Recon.

Supports:
  - Named auth contexts (cookie, header, basic, bearer, none)
  - Session-validity probe (URL + expected marker / negative marker / status)
  - Automatic re-authentication callback hook when a session expires mid-scan
  - Tagging findings with the auth context name used
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union
from urllib.parse import urlparse

from .ledger import recorded_urlopen
from .models import Finding, RipperSettings

VALID_AUTH_TYPES = frozenset({"none", "cookie", "header", "basic", "bearer"})
_MAX_PROBE_BODY_BYTES = 1 * 1024 * 1024  # 1MB safety cap for auth validity probes

ProbeFetcher = Callable[[str, Dict[str, str], float], Tuple[int, Dict[str, str], str]]
ReauthHook = Callable[["AuthContext"], Optional[Union["AuthContext", Dict[str, Any]]]]


def _default_probe_fetcher(url: str, headers: Dict[str, str], timeout: float) -> Tuple[int, Dict[str, str], str]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with recorded_urlopen(req, timeout=timeout, context=ctx, source="auth") as resp:
            status = int(getattr(resp, "status", 200) or 200)
            resp_headers = {k: v for k, v in resp.headers.items()}
            body = resp.read(_MAX_PROBE_BODY_BYTES).decode("utf-8", errors="replace")
            return status, resp_headers, body
    except urllib.error.HTTPError as exc:
        resp_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
        body = exc.read(_MAX_PROBE_BODY_BYTES).decode("utf-8", errors="replace") if exc.fp else ""
        return int(exc.code), resp_headers, body


def _clean_cookie_header(raw: str) -> str:
    cleaned = (raw or "").strip()
    if cleaned.lower().startswith("cookie:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    parts = [p.strip() for p in cleaned.split(";") if p.strip()]
    return "; ".join(parts)


@dataclass
class AuthContext:
    """A named authentication context for crawling and scanning."""

    name: str
    auth_type: str = "cookie"  # none | cookie | header | basic | bearer
    cookies: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    username: str = ""
    password: str = ""
    token: str = ""
    probe_url: str = ""
    probe_marker: str = ""
    probe_negative_marker: str = ""
    probe_expected_status: int = 200
    max_reauth_attempts: int = 3
    reauth_hook: Optional[ReauthHook] = field(default=None, repr=False, compare=False)
    reauth_attempts: int = 0

    def __post_init__(self) -> None:
        self.name = (self.name or "").strip()
        self.auth_type = (self.auth_type or "none").strip().lower()
        if self.auth_type not in VALID_AUTH_TYPES:
            raise ValueError(
                f"Invalid auth_type '{self.auth_type}' for context '{self.name}'. "
                f"Expected one of: {', '.join(sorted(VALID_AUTH_TYPES))}"
            )
        if not self.name:
            raise ValueError("Auth context name cannot be empty")
        if self.headers is None:
            self.headers = {}
        self.cookies = _clean_cookie_header(self.cookies)
        if self.probe_url:
            parsed = urlparse(self.probe_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError(f"Auth context '{self.name}': probe_url must be a valid http:// or https:// URL")
        if self.auth_type == "basic" and not self.username:
            raise ValueError(f"Auth context '{self.name}': basic auth requires 'username'")
        if self.auth_type == "cookie" and not self.cookies and not any(
            k.lower() == "cookie" for k in self.headers
        ):
            raise ValueError(f"Auth context '{self.name}': cookie auth requires 'cookies'")
        if self.auth_type == "header" and not self.headers:
            raise ValueError(f"Auth context '{self.name}': header auth requires 'headers'")
        if self.auth_type == "bearer" and not self.token:
            raise ValueError(f"Auth context '{self.name}': bearer auth requires 'token'")
        self.max_reauth_attempts = max(0, int(self.max_reauth_attempts))

    def build_headers(self) -> Dict[str, str]:
        """Build HTTP headers for this auth context with case-insensitive dedup."""
        out: Dict[str, str] = {}
        cookie_parts: List[str] = []

        for k, v in (self.headers or {}).items():
            kl = k.lower()
            if kl == "cookie":
                cleaned = _clean_cookie_header(str(v or ""))
                if cleaned:
                    cookie_parts.append(cleaned)
                continue
            for existing in [ek for ek in out if ek.lower() == kl]:
                out.pop(existing, None)
            out[k] = str(v)

        if self.cookies:
            cookie_parts.append(_clean_cookie_header(self.cookies))
        if cookie_parts:
            out["Cookie"] = "; ".join(p for p in cookie_parts if p)

        if self.auth_type == "basic" and self.username:
            for existing in [ek for ek in out if ek.lower() == "authorization"]:
                out.pop(existing, None)
            creds = f"{self.username}:{self.password}".encode("utf-8")
            encoded = base64.b64encode(creds).decode("ascii")
            out["Authorization"] = f"Basic {encoded}"
        elif self.token and not any(ek.lower() == "authorization" for ek in out):
            tok = self.token.strip()
            out["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"

        return out

    def apply_to_settings(self, settings: RipperSettings) -> RipperSettings:
        """Apply this auth context's credentials and probe metadata to RipperSettings."""
        headers = dict(settings.custom_headers or {})
        # Remove previously injected auth headers that belong to this context
        ctx_headers = self.build_headers()
        if "Cookie" in ctx_headers:
            for existing in [ek for ek in headers if ek.lower() == "cookie"]:
                headers.pop(existing, None)
            settings.auth_cookie = ctx_headers["Cookie"]
        elif self.auth_type in ("none", "basic", "bearer"):
            settings.auth_cookie = ""

        if "Authorization" in ctx_headers:
            auth_val = ctx_headers["Authorization"]
            for existing in [ek for ek in headers if ek.lower() == "authorization"]:
                headers.pop(existing, None)
            if auth_val.lower().startswith("bearer "):
                settings.auth_token = auth_val[7:].strip()
            else:
                settings.auth_token = ""
                headers["Authorization"] = auth_val
        elif self.auth_type in ("none", "cookie"):
            for existing in [ek for ek in headers if ek.lower() == "authorization"]:
                headers.pop(existing, None)
            settings.auth_token = ""

        for k, v in ctx_headers.items():
            if k in ("Cookie", "Authorization"):
                continue
            for existing in [ek for ek in headers if ek.lower() == k.lower()]:
                headers.pop(existing, None)
            headers[k] = v

        settings.custom_headers = headers
        settings.auth_context_name = self.name
        if self.probe_url:
            settings.auth_probe_url = self.probe_url
        if self.probe_marker:
            settings.auth_probe_marker = self.probe_marker
        return settings

    def update_from(self, updated: Union["AuthContext", Dict[str, Any]]) -> None:
        """Apply refreshed credential values returned by a re-auth hook."""
        if isinstance(updated, AuthContext):
            self.auth_type = updated.auth_type
            self.cookies = updated.cookies
            self.headers = dict(updated.headers)
            self.username = updated.username
            self.password = updated.password
            self.token = updated.token
            return
        if not isinstance(updated, dict):
            return
        if "auth_type" in updated and updated["auth_type"]:
            auth_type = str(updated["auth_type"]).strip().lower()
            if auth_type not in VALID_AUTH_TYPES:
                raise ValueError(f"Invalid auth_type '{auth_type}' returned by reauth hook")
            self.auth_type = auth_type
        if "cookies" in updated:
            self.cookies = _clean_cookie_header(str(updated["cookies"] or ""))
            # Drop stale Cookie headers unless the refresh payload explicitly replaced headers.
            if not ("headers" in updated and isinstance(updated["headers"], dict) and any(
                str(k).lower() == "cookie" for k in updated["headers"]
            )):
                for ek in [k for k in self.headers if k.lower() == "cookie"]:
                    self.headers.pop(ek, None)
        if "headers" in updated and isinstance(updated["headers"], dict):
            self.headers = {str(k): str(v) for k, v in updated["headers"].items()}
        if "username" in updated:
            self.username = str(updated["username"] or "")
        if "password" in updated:
            self.password = str(updated["password"] or "")
        if "token" in updated:
            self.token = str(updated["token"] or "")
            # Drop stale Authorization headers unless the refresh payload explicitly replaced headers.
            if not ("headers" in updated and isinstance(updated["headers"], dict) and any(
                str(k).lower() == "authorization" for k in updated["headers"]
            )):
                for ek in [k for k in self.headers if k.lower() == "authorization"]:
                    self.headers.pop(ek, None)

    def to_dict(self, *, redact_secrets: bool = True) -> Dict[str, Any]:
        """Serialize auth context safely (redacting secret values by default)."""
        def _redact(val: str) -> str:
            if not val:
                return ""
            return "<redacted>" if redact_secrets else val

        out: Dict[str, Any] = {
            "name": self.name,
            "auth_type": self.auth_type,
        }
        if self.cookies:
            out["cookies"] = _redact(self.cookies)
        if self.headers:
            out["headers"] = {
                k: (_redact(v) if redact_secrets and k.lower() in ("authorization", "cookie", "x-api-key", "x-auth-token") else v)
                for k, v in self.headers.items()
            }
        if self.username:
            out["username"] = self.username
        if self.password:
            out["password"] = _redact(self.password)
        if self.token:
            out["token"] = _redact(self.token)
        if self.probe_url:
            out["probe_url"] = self.probe_url
        if self.probe_marker:
            out["probe_marker"] = self.probe_marker
        if self.probe_negative_marker:
            out["probe_negative_marker"] = self.probe_negative_marker
        if self.probe_expected_status != 200:
            out["probe_expected_status"] = self.probe_expected_status
        return out

    @classmethod
    def from_dict(cls, name: str, data: Dict[str, Any]) -> "AuthContext":
        if not isinstance(data, dict):
            raise ValueError(f"Auth context '{name}' must be a mapping/object")
        auth_type = str(data.get("type") or data.get("auth_type") or "").strip().lower()
        if not auth_type:
            if data.get("cookies") or data.get("cookie"):
                auth_type = "cookie"
            elif data.get("username"):
                auth_type = "basic"
            elif data.get("token"):
                auth_type = "bearer"
            elif data.get("headers"):
                auth_type = "header"
            else:
                auth_type = "none"

        raw_headers = data.get("headers") or {}
        if not isinstance(raw_headers, dict):
            raise ValueError(f"Auth context '{name}': 'headers' must be a mapping/object")

        probe = data.get("probe") if isinstance(data.get("probe"), dict) else {}
        probe_url = str(data.get("probe_url") or probe.get("url") or "").strip()
        probe_marker = str(data.get("probe_marker") or probe.get("marker") or "").strip()
        probe_neg = str(data.get("probe_negative_marker") or probe.get("negative_marker") or "").strip()
        raw_probe_status = data.get("probe_expected_status", probe.get("expected_status", 200))
        if raw_probe_status is None or raw_probe_status == "":
            raw_probe_status = 200
        if isinstance(raw_probe_status, bool):
            raise ValueError(f"Auth context '{name}': 'probe_expected_status' must be an integer")
        try:
            probe_status = int(raw_probe_status)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Auth context '{name}': 'probe_expected_status' must be an integer") from exc

        raw_max_reauth = data.get("max_reauth_attempts", 3)
        if raw_max_reauth is None or raw_max_reauth == "":
            raw_max_reauth = 3
        if isinstance(raw_max_reauth, bool):
            raise ValueError(f"Auth context '{name}': 'max_reauth_attempts' must be an integer")
        try:
            max_reauth = int(raw_max_reauth)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Auth context '{name}': 'max_reauth_attempts' must be an integer") from exc

        return cls(
            name=name,
            auth_type=auth_type,
            cookies=str(data.get("cookies") or data.get("cookie") or ""),
            headers={str(k): str(v) for k, v in raw_headers.items()},
            username=str(data.get("username") or ""),
            password=str(data.get("password") or ""),
            token=str(data.get("token") or ""),
            probe_url=probe_url,
            probe_marker=probe_marker,
            probe_negative_marker=probe_neg,
            probe_expected_status=probe_status,
            max_reauth_attempts=max_reauth,
        )


class AuthContextManager:
    """Registry and runtime lifecycle manager for named AuthContext objects."""

    def __init__(
        self,
        contexts: Optional[Dict[str, AuthContext]] = None,
        *,
        active_name: str = "",
        fetcher: Optional[ProbeFetcher] = None,
    ) -> None:
        self._contexts: Dict[str, AuthContext] = {}
        self.events: List[Dict[str, Any]] = []
        self._fetcher: ProbeFetcher = fetcher or _default_probe_fetcher
        if contexts:
            for k, v in contexts.items():
                self.register(v, key=k)
        self.active_name = active_name
        if self.active_name and self.active_name not in self._contexts:
            raise ValueError(f"Unknown active auth context '{self.active_name}'")
        if not self.active_name and self._contexts:
            self.active_name = next(iter(self._contexts))

    def register(self, ctx: AuthContext, *, key: Optional[str] = None) -> None:
        name = (key or ctx.name).strip()
        if not name:
            raise ValueError("Auth context name cannot be empty")
        ctx.name = name
        self._contexts[name] = ctx

    def get(self, name: str) -> Optional[AuthContext]:
        return self._contexts.get((name or "").strip())

    def list_names(self) -> List[str]:
        return list(self._contexts.keys())

    @property
    def active(self) -> Optional[AuthContext]:
        if not self.active_name:
            return None
        return self._contexts.get(self.active_name)

    def set_active(self, name: str) -> AuthContext:
        ctx = self.get(name)
        if ctx is None:
            raise ValueError(f"Unknown auth context '{name}'. Available: {', '.join(self.list_names()) or '(none)'}")
        self.active_name = ctx.name
        return ctx

    def register_reauth_hook(self, name: str, hook: ReauthHook) -> None:
        ctx = self.get(name)
        if ctx is None:
            raise ValueError(f"Unknown auth context '{name}'")
        if not callable(hook):
            raise TypeError("reauth_hook must be callable")
        ctx.reauth_hook = hook

    def _record_event(self, event_type: str, context_name: str, detail: str = "") -> None:
        self.events.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event_type,
            "context": context_name,
            "detail": detail,
        })

    def is_session_valid(
        self,
        context_name: Optional[str] = None,
        *,
        fetcher: Optional[ProbeFetcher] = None,
        timeout: float = 10.0,
    ) -> Tuple[bool, str]:
        """Probe session validity using the context's probe_url and marker."""
        ctx = self.get(context_name) if context_name else self.active
        if ctx is None:
            return True, "no_context"
        if not ctx.probe_url:
            return True, "no_probe_configured"

        fetch = fetcher or self._fetcher
        try:
            status, resp_headers, body = fetch(ctx.probe_url, ctx.build_headers(), timeout)
        except Exception as exc:
            reason = f"probe_error:{exc}"
            self._record_event("probe_error", ctx.name, reason)
            return False, reason

        if ctx.probe_expected_status and status != ctx.probe_expected_status:
            reason = f"status_mismatch:{status}!={ctx.probe_expected_status}"
            self._record_event("session_expired", ctx.name, reason)
            return False, reason

        if isinstance(body, (bytes, bytearray)):
            body_text = body.decode("utf-8", errors="replace")
        elif body is None:
            body_text = ""
        else:
            body_text = str(body)
        haystack = body_text + "\n" + "\n".join(f"{k}: {v}" for k, v in (resp_headers or {}).items())
        if ctx.probe_negative_marker and ctx.probe_negative_marker in haystack:
            reason = f"negative_marker_present:{ctx.probe_negative_marker}"
            self._record_event("session_expired", ctx.name, reason)
            return False, reason

        if ctx.probe_marker and ctx.probe_marker not in haystack:
            reason = f"marker_missing:{ctx.probe_marker}"
            self._record_event("session_expired", ctx.name, reason)
            return False, reason

        self._record_event("probe_valid", ctx.name, f"status={status}")
        return True, "valid"

    def ensure_valid(
        self,
        context_name: Optional[str] = None,
        *,
        fetcher: Optional[ProbeFetcher] = None,
        timeout: float = 10.0,
    ) -> Tuple[bool, bool]:
        """Verify session validity and invoke reauth_hook automatically if expired.

        Returns ``(is_valid, reauthenticated)``.
        """
        ctx = self.get(context_name) if context_name else self.active
        if ctx is None:
            return True, False

        valid, _reason = self.is_session_valid(ctx.name, fetcher=fetcher, timeout=timeout)
        if valid:
            return True, False

        if ctx.reauth_hook is None:
            return False, False

        if ctx.reauth_attempts >= ctx.max_reauth_attempts:
            self._record_event("reauth_exhausted", ctx.name, f"max_attempts={ctx.max_reauth_attempts}")
            return False, False

        ctx.reauth_attempts += 1
        try:
            refreshed = ctx.reauth_hook(ctx)
        except Exception as exc:
            self._record_event("reauth_failed", ctx.name, f"hook_error:{exc}")
            return False, False

        if refreshed is None:
            self._record_event("reauth_failed", ctx.name, "hook_returned_none")
            return False, False

        try:
            ctx.update_from(refreshed)
        except Exception as exc:
            self._record_event("reauth_failed", ctx.name, f"invalid_update:{exc}")
            return False, False

        re_valid, re_reason = self.is_session_valid(ctx.name, fetcher=fetcher, timeout=timeout)
        if re_valid:
            self._record_event("reauth_succeeded", ctx.name, f"attempt={ctx.reauth_attempts}")
            return True, True
        self._record_event("reauth_still_invalid", ctx.name, re_reason)
        return False, True

    def tag_finding(self, finding: Finding, context_name: Optional[str] = None) -> Finding:
        """Tag a Finding's metadata with the auth context name used."""
        name = (context_name or self.active_name or "").strip()
        if not name:
            return finding
        if finding.metadata is None:
            finding.metadata = {}
        finding.metadata["auth_context"] = name
        return finding

    def tag_findings(self, findings: Iterable[Finding], context_name: Optional[str] = None) -> None:
        for f in findings:
            self.tag_finding(f, context_name=context_name)

    def to_summary(self) -> Dict[str, Any]:
        return {
            "active_context": self.active_name,
            "contexts": {k: v.to_dict(redact_secrets=True) for k, v in self._contexts.items()},
            "events": list(self.events),
        }


def load_auth_contexts_file(path: str) -> Dict[str, AuthContext]:
    """Load named AuthContext definitions from a JSON or YAML file."""
    if not path or not os.path.isfile(path):
        raise FileNotFoundError(f"Auth contexts file not found: {path}")
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        raw = fh.read()

    lower = path.lower()
    if lower.endswith(".json"):
        data = json.loads(raw)
    elif lower.endswith((".yaml", ".yml")):
        from .templates.yaml_loader import load_yaml
        data = load_yaml(raw)
    else:
        stripped = raw.lstrip()
        if stripped.startswith("{"):
            data = json.loads(raw)
        else:
            from .templates.yaml_loader import load_yaml
            data = load_yaml(raw)

    if not isinstance(data, dict):
        raise ValueError(f"Auth contexts file '{path}' must contain a top-level mapping/object")
    mapping = data.get("auth_contexts", data)
    if not isinstance(mapping, dict):
        raise ValueError(f"Auth contexts file '{path}': 'auth_contexts' must be a mapping/object")

    contexts: Dict[str, AuthContext] = {}
    for ctx_name, ctx_cfg in mapping.items():
        contexts[str(ctx_name)] = AuthContext.from_dict(str(ctx_name), ctx_cfg)
    return contexts
