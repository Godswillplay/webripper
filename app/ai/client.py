"""
Universal Local LLM Client for WebRipper Recon.
Communicates with Ollama (native API) or any OpenAI-compatible local endpoint
(LM Studio, llama.cpp, LocalAI, vLLM).
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


_MAX_LLM_RESPONSE_BYTES = 10 * 1024 * 1024  # 10MB safety cap


def _read_capped(resp: Any, max_bytes: int = _MAX_LLM_RESPONSE_BYTES) -> bytes:
    """Read at most *max_bytes* from an HTTP response, supporting zero-arg stub readers."""
    try:
        data = resp.read(max_bytes)
    except TypeError:
        data = resp.read()
    return data[:max_bytes] if isinstance(data, (bytes, bytearray)) else data


class OllamaClient:
    """Synchronous client for Ollama and OpenAI-compatible local inference APIs."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "dolphin3-cyber:8b",
        timeout: int = 120,
        api_key: Optional[str] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.api_key = api_key

    @property
    def is_ollama(self) -> bool:
        """Check if base_url is an Ollama endpoint or OpenAI-compatible endpoint."""
        parsed = urlparse(self.base_url)
        path_lower = (parsed.path or "").lower()
        host_lower = (parsed.hostname or "").lower()
        try:
            port = parsed.port
        except ValueError:
            port = None

        if path_lower.endswith("/v1") or "/v1/" in path_lower:
            return False
        if port == 11434 or "ollama" in host_lower or "ollama" in path_lower:
            return True
        # Common local OpenAI-compatible inference ports (LM Studio, vLLM, text-generation-webui, llama.cpp)
        if port in (1234, 8000, 5000, 8080, 8081):
            return False
        return True

    @staticmethod
    def _resolve_model_name(model_name: str) -> str:
        """Map friendly model aliases to canonical runtime model identifiers."""
        if (model_name or "").strip().lower() in ("dolphin3-cyber:8b", "dolphin3-cyber"):
            return "hf.co/bartowski/Dolphin3-Cyber-8B-GGUF:Q4_K_M"
        return model_name

    def _openai_url(self, endpoint_suffix: str) -> str:
        """Build OpenAI-compatible endpoint URL respecting whether base_url ends with /v1."""
        suffix = endpoint_suffix.lstrip("/")
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/{suffix}"
        return f"{self.base_url}/v1/{suffix}"

    def _build_headers(self, include_json: bool = False) -> Dict[str, str]:
        """Construct HTTP headers including Bearer auth if api_key is configured."""
        headers = {"User-Agent": "WebRipper-AI"}
        if include_json:
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def set_base_url(self, base_url: str) -> None:
        """Update base URL for Ollama / OpenAI-compatible endpoint."""
        self.base_url = base_url.rstrip("/")

    def ping(self, timeout: float = 2.0) -> tuple[bool, float, str]:
        """
        Ping the local LLM server and return (is_online, latency_ms, status_message).
        """
        import time
        start = time.perf_counter()
        try:
            if self.is_ollama:
                url = f"{self.base_url}/api/tags"
            else:
                url = self._openai_url("models")
            req = Request(url, headers=self._build_headers())

            with urlopen(req, timeout=timeout) as resp:
                latency = (time.perf_counter() - start) * 1000.0
                if resp.status == 200:
                    return (True, latency, f"ONLINE // {latency:.1f}MS")
                return (False, latency, f"HTTP {resp.status}")
        except Exception as exc:
            latency = (time.perf_counter() - start) * 1000.0
            # Simplify common Windows socket errors
            err = str(exc)
            if "10061" in err or "refused" in err.lower():
                err = "CONNECTION REFUSED (OLLAMA NOT RUNNING)"
            elif "timed out" in err.lower():
                err = "CONNECTION TIMED OUT"
            return (False, latency, err)

    def is_server_running(self, timeout: float = 2.0) -> bool:
        """Check if the local LLM server is up and responding."""
        try:
            if self.is_ollama:
                url = f"{self.base_url}/api/tags"
            else:
                url = self._openai_url("models")
            req = Request(url, headers=self._build_headers())

            with urlopen(req, timeout=timeout) as resp:
                return resp.status == 200
        except Exception:
            return False

    def list_models(self, timeout: float = 3.0) -> List[str]:
        """List all models currently installed in the local runtime."""
        models: List[str] = []
        try:
            if self.is_ollama:
                req = Request(f"{self.base_url}/api/tags", headers=self._build_headers())
                with urlopen(req, timeout=timeout) as resp:
                    data = json.loads(_read_capped(resp, _MAX_LLM_RESPONSE_BYTES).decode("utf-8"))
                    for m in data.get("models", []):
                        name = m.get("name", "")
                        if name:
                            models.append(name)
            else:
                req = Request(self._openai_url("models"), headers=self._build_headers())
                with urlopen(req, timeout=timeout) as resp:
                    data = json.loads(_read_capped(resp, _MAX_LLM_RESPONSE_BYTES).decode("utf-8"))
                    for m in data.get("data", []):
                        mid = m.get("id", "")
                        if mid:
                            models.append(mid)
        except Exception:
            pass
        return models

    def pull_model(
        self,
        model_name: str,
        progress_cb: Optional[Callable[[str, int], None]] = None,
    ) -> bool:
        """Pull a model via Ollama REST API with streaming progress."""
        if not self.is_ollama:
            return False

        # Map friendly name to HF repository alias if needed
        actual_model = self._resolve_model_name(model_name)

        cb = progress_cb or (lambda msg, pct: None)
        cb(f"Starting download of {model_name}...", 0)

        url = f"{self.base_url}/api/pull"
        payload = json.dumps({"name": actual_model, "stream": True}).encode("utf-8")
        req = Request(
            url,
            data=payload,
            headers=self._build_headers(include_json=True),
            method="POST",
        )

        try:
            with urlopen(req, timeout=1800) as resp:  # 30 minute timeout for large downloads
                for line in resp:
                    if not line:
                        continue
                    try:
                        chunk = json.loads(line.decode("utf-8", errors="ignore"))
                        if "error" in chunk:
                            cb(f"Error pulling model: {chunk['error']}", 0)
                            return False

                        status = chunk.get("status", "")
                        total = chunk.get("total", 0)
                        completed = chunk.get("completed", 0)

                        pct = 0
                        if total > 0:
                            pct = min(100, int((completed / total) * 100))
                            msg = f"{status}: {completed // (1024*1024)}MB / {total // (1024*1024)}MB ({pct}%)"
                        else:
                            msg = status

                        cb(msg, pct)
                        if status == "success":
                            cb(f"Model {model_name} pulled successfully!", 100)
                            return True
                    except Exception:
                        continue
            return False
        except Exception as exc:
            cb(f"Failed to pull model: {exc}", 0)
            return False

    @staticmethod
    def _extract_error_detail(exc: HTTPError) -> str:
        """Extract clean error message from an HTTP error response."""
        try:
            body = exc.read().decode("utf-8", errors="ignore")
            parsed = json.loads(body)
            if isinstance(parsed, dict) and "error" in parsed:
                err = parsed["error"]
                return str(err.get("message", err)) if isinstance(err, dict) else str(err)
            return body[:300] or f"HTTP {exc.code}"
        except Exception:
            return f"HTTP {exc.code}: {exc.reason}"

    def chat(
        self,
        messages: List[Dict[str, str]],
        system_prompt: Optional[str] = None,
        temperature: float = 0.2,
    ) -> str:
        """Send chat messages and return the assistant response string."""
        formatted_messages = []
        if system_prompt:
            formatted_messages.append({"role": "system", "content": system_prompt})
        formatted_messages.extend(messages)

        req_headers = self._build_headers(include_json=True)
        resolved_model = self._resolve_model_name(self.model) if self.is_ollama else self.model

        if self.is_ollama:
            url = f"{self.base_url}/api/chat"
            payload = json.dumps({
                "model": resolved_model,
                "messages": formatted_messages,
                "stream": False,
                "options": {
                    "temperature": temperature,
                    "num_ctx": 8192,
                },
            }).encode("utf-8")
        else:
            url = self._openai_url("chat/completions")
            payload = json.dumps({
                "model": resolved_model,
                "messages": formatted_messages,
                "temperature": temperature,
                "max_tokens": 4096,
                "top_p": 0.9,
            }).encode("utf-8")

        req = Request(
            url,
            data=payload,
            headers=req_headers,
            method="POST",
        )

        try:
            with urlopen(req, timeout=self.timeout) as resp:
                raw_text = _read_capped(resp, _MAX_LLM_RESPONSE_BYTES).decode("utf-8", errors="ignore")
        except HTTPError as exc:
            raise RuntimeError(f"LLM API error ({exc.code}): {self._extract_error_detail(exc)}") from exc

        try:
            data = json.loads(raw_text)
        except (ValueError, TypeError) as exc:
            raise RuntimeError(f"LLM API returned malformed JSON: {exc}") from exc

        if not isinstance(data, dict):
            raise RuntimeError(f"LLM API returned unexpected JSON type: {type(data).__name__}")

        if "error" in data:
            err = data["error"]
            detail = str(err.get("message", err)) if isinstance(err, dict) else str(err)
            raise RuntimeError(f"LLM API error: {detail}")

        if self.is_ollama:
            msg = data.get("message")
            return str(msg.get("content", "")) if isinstance(msg, dict) else ""
        choices = data.get("choices")
        if isinstance(choices, list) and choices:
            first = choices[0]
            if not isinstance(first, dict):
                raise RuntimeError("LLM API returned malformed choice entry")
            msg = first.get("message")
            return str(msg.get("content", "")) if isinstance(msg, dict) else ""
        return ""

    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.2,
    ) -> str:
        """Single prompt completion method for Ollama and OpenAI-compatible endpoints."""
        if not self.is_ollama:
            return self.chat([{"role": "user", "content": prompt}], system_prompt=system_prompt, temperature=temperature)

        url = f"{self.base_url}/api/generate"
        payload = json.dumps({
            "model": self._resolve_model_name(self.model),
            "prompt": prompt,
            "system": system_prompt or "",
            "stream": False,
            "options": {"temperature": temperature},
        }).encode("utf-8")

        req = Request(url, data=payload, headers=self._build_headers(include_json=True), method="POST")
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                raw_text = _read_capped(resp, _MAX_LLM_RESPONSE_BYTES).decode("utf-8", errors="ignore")
        except HTTPError as exc:
            raise RuntimeError(f"LLM API error ({exc.code}): {self._extract_error_detail(exc)}") from exc

        try:
            data = json.loads(raw_text)
        except (ValueError, TypeError) as exc:
            raise RuntimeError(f"LLM API returned malformed JSON: {exc}") from exc

        if not isinstance(data, dict):
            raise RuntimeError(f"LLM API returned unexpected JSON type: {type(data).__name__}")

        if "error" in data:
            err = data["error"]
            detail = str(err.get("message", err)) if isinstance(err, dict) else str(err)
            raise RuntimeError(f"LLM API error: {detail}")
        return str(data.get("response", "") or "")

