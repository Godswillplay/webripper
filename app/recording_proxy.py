"""Local recording HTTP proxy.

Sits between the operator's browser/tooling and the target, forwards
traffic unchanged, and records redacted exchange rows into the traffic
ledger plus an imported-surface view for discovery.  Plain HTTP is
recorded in full shape (names, sizes, hashes); ``CONNECT`` tunnels are
relayed byte-for-byte without decryption and recorded as metadata only --
this proxy never terminates TLS and never persists credentials.

Binds loopback by default.  Binding a non-loopback interface requires an
explicit opt-in, because an open forwarding proxy is an abuse magnet.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from .ledger import TrafficLedger
from .traffic_import import ImportedExchange, ImportedSurface, _exchange_from_parts

MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_CHUNK_LINE_BYTES = 8 * 1024
_HOP_HEADERS = {"connection", "keep-alive", "proxy-connection",
                "proxy-authorization", "te", "trailer",
                "transfer-encoding", "upgrade"}


def _parse_host_port(authority: str, default_port: int) -> Tuple[str, int]:
    """Parse IPv4/hostname/IPv6 authority like '[::1]:8080', '[::1]', or 'host:80'."""
    raw = (authority or "").strip()
    if not raw:
        return "", default_port
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return "", default_port
        host = raw[1:end]
        rest = raw[end + 1:]
        if rest.startswith(":"):
            try:
                port = int(rest[1:])
                if 1 <= port <= 65535:
                    return host, port
            except ValueError:
                pass
        return host, default_port
    if raw.count(":") == 1:
        host, port_text = raw.split(":", 1)
        try:
            port = int(port_text)
            if 1 <= port <= 65535:
                return host, port
        except ValueError:
            pass
        return host, default_port
    return raw, default_port


def _format_host_header(host: str, port: int, default_port: int = 80) -> str:
    display = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{display}:{port}" if port != default_port else display


def _is_loopback(host: str) -> bool:
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


async def _read_headers(reader: asyncio.StreamReader) -> Tuple[bytes, Dict[str, str]]:
    raw = b""
    while b"\r\n\r\n" not in raw and len(raw) < MAX_HEADER_BYTES:
        chunk = await reader.read(4096)
        if not chunk:
            break
        raw += chunk
    head, _, _ = raw.partition(b"\r\n\r\n")
    headers: Dict[str, str] = {}
    for line in head.decode("iso-8859-1", "ignore").split("\r\n")[1:]:
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip()] = value.strip()
    return raw, headers


async def _read_body(reader: asyncio.StreamReader, headers: Dict[str, str],
                     already: bytes = b"") -> bytes:
    lowered = {k.lower(): v for k, v in headers.items()}
    body = already
    if "chunked" in lowered.get("transfer-encoding", "").lower():
        # Dechunk for recording/forwarding simplicity with strict size bounds.
        out = bytearray()
        buffer = body
        while True:
            while b"\r\n" not in buffer:
                if len(buffer) > MAX_CHUNK_LINE_BYTES:
                    return bytes(out)
                chunk = await reader.read(4096)
                if not chunk:
                    return bytes(out)
                buffer += chunk
            line, _, buffer = buffer.partition(b"\r\n")
            if len(line) > MAX_CHUNK_LINE_BYTES:
                return bytes(out)
            size_tok = line.strip().split(b";")[0] or b"0"
            if size_tok.startswith((b"-", b"+")):
                return bytes(out)
            try:
                size = int(size_tok, 16)
            except ValueError:
                return bytes(out)
            if size < 0:
                return bytes(out)
            if size == 0:
                return bytes(out)
            remaining_cap = MAX_BODY_BYTES - len(out)
            if remaining_cap <= 0:
                return bytes(out[:MAX_BODY_BYTES])
            read_target = min(size, remaining_cap)
            while len(buffer) < read_target:
                chunk = await reader.read(min(8192, read_target - len(buffer)))
                if not chunk:
                    out += buffer[:read_target]
                    return bytes(out[:MAX_BODY_BYTES])
                buffer += chunk
            out += buffer[:read_target]
            if size > remaining_cap or len(out) >= MAX_BODY_BYTES:
                return bytes(out[:MAX_BODY_BYTES])
            buffer = buffer[size:]
            while len(buffer) < 2:
                chunk = await reader.read(2 - len(buffer))
                if not chunk:
                    return bytes(out)
                buffer += chunk
            buffer = buffer[2:]
    try:
        length = max(0, int(lowered.get("content-length") or 0))
    except ValueError:
        length = 0
    while len(body) < min(length, MAX_BODY_BYTES):
        chunk = await reader.read(min(8192, length - len(body)))
        if not chunk:
            break
        body += chunk
    return body[:MAX_BODY_BYTES]


class RecordingProxy:
    """Asyncio forwarding proxy recording redacted exchanges."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8899,
        *,
        ledger: Optional[TrafficLedger] = None,
        allow_non_loopback: bool = False,
        timeout: float = 30.0,
        max_requests: int = 0,
        max_exchanges: int = 5000,
    ) -> None:
        if not _is_loopback(host) and not allow_non_loopback:
            raise ValueError(
                f"Refusing to bind recording proxy to non-loopback {host!r} "
                "without allow_non_loopback=True")
        self.host = host
        self.port = int(port)
        self.ledger = ledger or TrafficLedger()
        self.surface = ImportedSurface(source="recording-proxy")
        self.timeout = float(timeout)
        self.max_requests = int(max_requests or 0)
        self.max_exchanges = max(1, int(max_exchanges or 5000))
        self._server: Optional[asyncio.AbstractServer] = None
        self._client_tasks: Set[asyncio.Task] = set()
        self._served = 0
        self._done = asyncio.Event()

    @property
    def bound_port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self.port

    @staticmethod
    async def _close_writer(writer: Any) -> None:
        if writer is None:
            return
        try:
            writer.close()
        except Exception:
            return
        wait_closed = getattr(writer, "wait_closed", None)
        if callable(wait_closed):
            try:
                await asyncio.wait_for(wait_closed(), timeout=0.5)
            except Exception:
                pass

    async def start(self) -> "RecordingProxy":
        self._server = await asyncio.start_server(
            self._handle_tracked, self.host, self.port)
        return self

    async def _handle_tracked(self, reader: asyncio.StreamReader,
                              writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._client_tasks.add(task)
        try:
            await self._handle(reader, writer)
        finally:
            if task is not None:
                self._client_tasks.discard(task)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            finally:
                self._server = None
        if self._client_tasks:
            pending = [t for t in list(self._client_tasks) if not t.done()]
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            self._client_tasks.clear()

    async def serve_until_done(self) -> None:
        """Serve until max_requests reached (or forever if unset)."""
        if self._server is None:
            await self.start()
        if self.max_requests:
            await self._done.wait()
            await self.stop()
        else:
            assert self._server is not None
            async with self._server:
                await self._server.serve_forever()

    def _record(self, exchange: Optional[ImportedExchange], *,
                elapsed_ms: float = 0.0, error: str = "") -> None:
        if exchange is None:
            return
        self.surface.exchanges.append(exchange)
        if len(self.surface.exchanges) > self.max_exchanges:
            del self.surface.exchanges[: len(self.surface.exchanges) - self.max_exchanges]
        self.ledger.record(
            method=exchange.method, url=exchange.url, status=exchange.status,
            source="recording-proxy",
            request_bytes=exchange.request_bytes,
            response_bytes=exchange.response_bytes,
            body_sha256=exchange.response_sha256,
            elapsed_ms=elapsed_ms, error=error,
            request_headers={n: "[redacted]"
                             for n in exchange.request_header_names},
            response_headers={n: "" for n in exchange.response_header_names},
        )
        self._served += 1
        if self.max_requests and self._served >= self.max_requests:
            self._done.set()

    async def _handle(self, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
        started = time.perf_counter()
        try:
            raw, headers = await asyncio.wait_for(
                _read_headers(reader), timeout=self.timeout)
            if not raw:
                return
            if b"\r\n\r\n" not in raw and len(raw) >= MAX_HEADER_BYTES:
                writer.write(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            head, _, rest = raw.partition(b"\r\n\r\n")
            request_line = head.decode("iso-8859-1", "ignore").split("\r\n")[0]
            parts = request_line.split(" ")
            if len(parts) < 2:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            method, target = parts[0].upper(), parts[1]
            if method == "CONNECT":
                await self._handle_connect(target, headers, reader, writer,
                                           started)
                return
            body = await asyncio.wait_for(
                _read_body(reader, headers, rest), timeout=self.timeout)
            await self._forward(method, target, headers, body, writer, started)
        except Exception:
            try:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
            except Exception:
                pass
        finally:
            await self._close_writer(writer)

    async def _forward(self, method: str, target: str,
                       headers: Dict[str, str], body: bytes,
                       writer: asyncio.StreamWriter, started: float) -> None:
        if target.startswith(("http://", "https://")):
            url = target
            split = urlsplit(target)
            host = split.hostname or ""
            port = split.port or (443 if split.scheme == "https" else 80)
            path = split.path or "/"
            if split.query:
                path = f"{path}?{split.query}"
        else:
            host_header = next((v for k, v in headers.items()
                                if k.lower() == "host"), "")
            host, port = _parse_host_port(host_header, 80)
            path = target if target.startswith("/") else "/" + target
            formatted_host = _format_host_header(host, port, 80) if host else host_header
            url = f"http://{formatted_host}{path}"
        if not host:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=self.timeout)
        try:
            forward_headers = {
                k: v for k, v in headers.items()
                if k.lower() not in _HOP_HEADERS}
            forward_headers.setdefault("Host", _format_host_header(host, port, 80))
            forward_headers["Content-Length"] = str(len(body))
            forward_headers["Connection"] = "close"
            lines = [f"{method} {path} HTTP/1.1"]
            lines += [f"{k}: {v}" for k, v in forward_headers.items()]
            upstream_writer.write(
                ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1", "ignore")
                + body)
            await upstream_writer.drain()

            raw_resp, resp_headers = await asyncio.wait_for(
                _read_headers(upstream_reader), timeout=self.timeout)
            resp_head, _, resp_rest = raw_resp.partition(b"\r\n\r\n")
            status_line = resp_head.decode("iso-8859-1", "ignore").split("\r\n")[0]
            status = 0
            bits = status_line.split(" ")
            if len(bits) > 1 and bits[1].isdigit():
                status = int(bits[1])
            resp_body = await asyncio.wait_for(
                _read_body(upstream_reader, resp_headers, resp_rest),
                timeout=self.timeout)
            out_headers = {
                k: v for k, v in resp_headers.items()
                if k.lower() not in _HOP_HEADERS}
            out_headers["Content-Length"] = str(len(resp_body))
            out_headers["Connection"] = "close"
            out_lines = [status_line or "HTTP/1.1 200 OK"]
            out_lines += [f"{k}: {v}" for k, v in out_headers.items()]
            writer.write(
                ("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1", "ignore")
                + resp_body)
            await writer.drain()
            exchange = _exchange_from_parts(
                method=method, url=url, status=status,
                request_headers=headers, response_headers=resp_headers,
                request_body=body.decode("utf-8", "ignore"),
                response_body=resp_body,
                content_type=resp_headers.get("Content-Type", ""),
                source="recording-proxy",
            )
            self._record(exchange,
                         elapsed_ms=(time.perf_counter() - started) * 1000.0)
        finally:
            await self._close_writer(upstream_writer)

    async def _handle_connect(self, target: str, headers: Dict[str, str],
                              reader: asyncio.StreamReader,
                              writer: asyncio.StreamWriter,
                              started: float) -> None:
        host, port = _parse_host_port(target, 443)
        if not host:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=self.timeout)
        try:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            async def _pump(src: asyncio.StreamReader,
                            dst: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        chunk = await asyncio.wait_for(
                            src.read(8192), timeout=self.timeout)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                except Exception:
                    pass
                finally:
                    await self._close_writer(dst)

            # Metadata only: TLS payload is relayed, never inspected/stored.
            host_display = f"[{host}]" if ":" in host and not host.startswith("[") else host
            exchange = _exchange_from_parts(
                method="CONNECT", url=f"https://{host_display}:{port}/", status=200,
                request_headers=headers, response_headers={},
                request_body="", response_body=b"",
                content_type="", source="recording-proxy",
            )
            self._record(exchange,
                         elapsed_ms=(time.perf_counter() - started) * 1000.0)
            await asyncio.gather(_pump(reader, upstream_writer),
                                 _pump(upstream_reader, writer))
        finally:
            await self._close_writer(upstream_writer)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proxy": {"host": self.host, "port": self.bound_port,
                      "served": self._served},
            "surface": self.surface.to_dict(),
            "exchange_ledger": self.ledger.to_dict(),
        }
