"""Round 3 Resilience regression tests.

Covers:
  - Cancellation during Retry-After backoff, pacing sleep, and root fallback
  - Flaky network retries (502/503/504, ServerDisconnectedError, TimeoutError)
  - Streaming asset downloads (bounded RAM, no partial files on cancel/failure)
  - Memory bounds (discovered URL cap, source map entry cap, pattern/domain caps,
    RecordingProxy exchange cap, WatchEngine briefings cap)
  - RipperWorker pause/cancel race deadlock, SQLite store closing, session status
    on cancel/unreachable, multi-target resume isolation
  - ScanSessionStore corrupt JSON row recovery & WAL setup
  - RecordingProxy idle timeout on CONNECT, writer close/task cleanup in stop()
  - TrafficLedger O(1) amend_body lookup under long-scan volume
  - Subprocess kill/reap on TimeoutExpired (mcptarget) and cleanup (dependencies)
  - Bounded HTTP resp.read() caps (bola, mcptarget, llmapp, cves, github_dork,
    ai client, wordlists)
  - TaskLeaseStore / DualGraphStore busy_timeout and safe ROLLBACK
  - WatchEngine atomic baseline persistence
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import sqlite3
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import aiohttp
import pytest

from app.ai.client import OllamaClient
from app.dependencies import BrowserManager
from app.graphs import DualGraphStore
from app.ledger import TrafficLedger
from app.models import (
    EventType,
    FileResult,
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from app.recording_proxy import RecordingProxy
from app.ripper import WebRipper
from app.scanners.bola import BOLAScanner
from app.scanners.cves import CVEScanner
from app.scanners.github_dork import GitHubDorkScanner
from app.scanners.llmapp import LLMAppScanner
from app.scanners.mcptarget import MCPTargetScanner
from app.session_store import ScanSessionStore
from app.task_leases import TaskLeaseStore
from app.watch.engine import TargetConfig, WatchConfig, WatchEngine
from app.worker import RipperWorker


def _start_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


def _stop_server(server):
    server.shutdown()
    server.server_close()


# ---------------------------------------------------------------------------
# 1. WebRipper: cancellation, flaky network, streaming, memory bounds
# ---------------------------------------------------------------------------


class TestWebRipperResilience:
    def test_cancel_interrupts_retry_after_backoff_promptly(self, tmp_path: Path):
        """Calling cancel() during a 429 Retry-After sleep must stop promptly, not hang 15s."""
        entered_backoff = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_HEAD(self):
                self.send_response(404)
                self.end_headers()

            def do_GET(self):
                if self.path == "/":
                    body = b"<html><body><img src='/slow.png'></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/slow.png":
                    self.send_response(429)
                    self.send_header("Retry-After", "60")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    entered_backoff.set()
                else:
                    self.send_response(404)
                    self.end_headers()

        server, base = _start_server(Handler)
        try:
            settings = RipperSettings(
                url=base + "/",
                output_dir=str(tmp_path / "out"),
                dynamic_capture=False,
                respect_robots=False,
                delay=0.0,
                workers=2,
                timeout=10,
            )
            events = []
            ripper = WebRipper(settings, events.append)

            def _canceller():
                if entered_backoff.wait(timeout=5.0):
                    time.sleep(0.1)
                    ripper.cancel()

            t = threading.Thread(target=_canceller, daemon=True)
            t.start()

            t0 = time.monotonic()
            asyncio.run(ripper.run())
            elapsed = time.monotonic() - t0
            t.join(timeout=2.0)

            assert entered_backoff.is_set(), "Never hit 429 backoff"
            assert elapsed < 3.0, f"cancel() waited {elapsed:.2f}s during Retry-After sleep"
            assert any(e.event_type == EventType.CANCELLED for e in events)
        finally:
            _stop_server(server)

    def test_cancel_skips_root_fallback(self, tmp_path: Path):
        """If cancelled while root fetch is failing, _fetch_root_fallback must not run."""
        settings = RipperSettings(
            url="http://127.0.0.1:1/",
            output_dir=str(tmp_path / "out"),
            dynamic_capture=True,
            timeout=5,
        )
        ripper = WebRipper(settings, lambda e: None)
        ripper.cancel()

        async def _run():
            return await ripper._fetch_root_fallback(status_code=503)

        with patch("aiohttp.ClientSession.get") as mock_get:
            ok = asyncio.run(_run())
            assert ok is False
            assert not mock_get.called

    def test_download_one_retries_transient_502_and_succeeds(self, tmp_path: Path):
        """Transient 502/504 responses should be retried and succeed when server recovers."""
        attempts = {"count": 0}
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                with lock:
                    attempts["count"] += 1
                    n = attempts["count"]
                if n == 1:
                    self.send_response(502)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"recovered-payload"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base = _start_server(Handler)
        try:
            settings = RipperSettings(
                url=base + "/",
                output_dir=str(tmp_path / "out"),
                delay=0.0,
                timeout=5,
            )
            ripper = WebRipper(settings, lambda e: None)

            async def _run():
                with patch.object(ripper, "_cancellable_sleep", return_value=False):
                    async with aiohttp.ClientSession() as session:
                        return await ripper._download_one(session, base + "/flaky.txt")

            res = asyncio.run(_run())
            assert res.status == 200
            assert not res.error
            assert attempts["count"] == 2
            assert Path(res.local_path).read_bytes() == b"recovered-payload"
        finally:
            _stop_server(server)

    def test_download_one_retries_server_disconnected_and_no_partial_file(self, tmp_path: Path):
        """A dropped connection mid-transfer should retry and never leave a partial file on disk."""
        calls = {"n": 0}

        class _FakeContent:
            def __init__(self, fail: bool):
                self._fail = fail

            async def iter_chunked(self, size: int):
                yield b"partial-data-"
                if self._fail:
                    raise aiohttp.ClientPayloadError("connection reset mid-body")
                yield b"complete"

        class _FakeResp:
            def __init__(self, fail: bool):
                self.status = 200
                self.headers = {"Content-Type": "application/octet-stream"}
                self.url = "http://127.0.0.1/asset.bin"
                self.history = ()
                self.content = _FakeContent(fail)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class _FakeSession:
            def get(self, url, proxy=None):
                calls["n"] += 1
                return _FakeResp(fail=(calls["n"] == 1))

        settings = RipperSettings(
            url="http://127.0.0.1/",
            output_dir=str(tmp_path / "out"),
            delay=0.0,
            timeout=5,
        )
        ripper = WebRipper(settings, lambda e: None)

        async def _run():
            with patch.object(ripper, "_cancellable_sleep", return_value=False):
                return await ripper._download_one(_FakeSession(), "http://127.0.0.1/asset.bin")

        res = asyncio.run(_run())
        assert calls["n"] == 2
        assert res.status == 200
        assert Path(res.local_path).read_bytes() == b"partial-data-complete"
        # No leftover temp files
        leftover_tmp = list((tmp_path / "out").rglob("*.__wr_tmp__*"))
        assert leftover_tmp == []

    def test_download_one_cleans_temp_file_on_permanent_failure(self, tmp_path: Path):
        """When download fails after retries, no partial or temp file remains on disk."""
        class _FailContent:
            async def iter_chunked(self, size: int):
                yield b"half-written"
                raise aiohttp.ServerDisconnectedError("dropped")

        class _FailResp:
            status = 200
            headers = {"Content-Type": "text/plain"}
            url = "http://127.0.0.1/broken.txt"
            history = ()
            content = _FailContent()

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class _FailSession:
            def get(self, url, proxy=None):
                return _FailResp()

        settings = RipperSettings(
            url="http://127.0.0.1/",
            output_dir=str(tmp_path / "out"),
            delay=0.0,
            timeout=5,
        )
        ripper = WebRipper(settings, lambda e: None)

        async def _run():
            with patch.object(ripper, "_cancellable_sleep", return_value=False):
                return await ripper._download_one(_FailSession(), "http://127.0.0.1/broken.txt")

        res = asyncio.run(_run())
        assert res.error
        out_files = list((tmp_path / "out").rglob("*"))
        assert all(p.is_dir() for p in out_files), f"Leftover files found: {out_files}"

    def test_discovered_urls_are_capped_against_spider_trap(self, tmp_path: Path):
        """Huge link farms must not grow _discovered without bound."""
        settings = RipperSettings(
            url="http://127.0.0.1/",
            output_dir=str(tmp_path / "out"),
            max_files=10,
        )
        ripper = WebRipper(settings, lambda e: None)
        for i in range(15000):
            ripper._add(f"http://127.0.0.1/trap/{i}.js", "http://127.0.0.1/")
        assert len(ripper._discovered) <= 10000

    def test_source_map_respects_max_files_cap(self, tmp_path: Path):
        """A huge source map must not bypass settings.max_files."""
        settings = RipperSettings(
            url="http://127.0.0.1/",
            output_dir=str(tmp_path / "out"),
            max_files=5,
        )
        ripper = WebRipper(settings, lambda e: None)
        payload = json.dumps({
            "version": 3,
            "sources": [f"src/mod_{i}.js" for i in range(50)],
            "sourcesContent": [f"export const x = {i};" for i in range(50)],
        })
        asyncio.run(ripper._handle_source_map(payload, "http://127.0.0.1/app.js.map"))
        assert ripper._downloaded_count <= 5
        assert len(ripper._results) <= 5


# ---------------------------------------------------------------------------
# 2. RipperWorker: pause/cancel race, store leaks, session status, multi-target
# ---------------------------------------------------------------------------


class TestRipperWorkerResilience:
    def test_pause_after_cancel_does_not_deadlock(self):
        """Calling pause() after or racing with cancel() must not re-block _pause_event."""
        worker = RipperWorker(RipperSettings(url="http://127.0.0.1:1/"))
        worker.cancel()
        worker.pause()
        assert not worker.is_paused()
        assert worker._pause_event.is_set()

    def test_worker_closes_graph_and_lease_stores_and_marks_unreachable_session(self, tmp_path: Path):
        """SQLite graph/lease stores must be closed on exit and session status must leave 'running'."""
        graph_db = tmp_path / "graph.db"
        lease_db = tmp_path / "lease.db"
        session_db = tmp_path / "session.db"

        settings = RipperSettings(
            url="http://127.0.0.1:1/",
            output_dir=str(tmp_path / "out"),
            profile="quick",
            use_external_tools=False,
            enable_zap=False,
            timeout=1,
            graph_db_path=str(graph_db),
            lease_db_path=str(lease_db),
            session_db=str(session_db),
            session_id="unreach-sess",
        )
        worker = RipperWorker(settings)
        worker.run()

        # Verify session is no longer stuck in 'running'
        store = ScanSessionStore(str(session_db))
        sess = store.get_session("unreach-sess")
        assert sess is not None
        assert sess["status"] != "running"

        # Verify graph & lease DB connections were closed (calling execute must raise ProgrammingError)
        assert worker._graph_store is not None
        assert worker._lease_store is not None
        with pytest.raises(sqlite3.ProgrammingError):
            worker._graph_store._conn.execute("SELECT 1")
        with pytest.raises(sqlite3.ProgrammingError):
            worker._lease_store._conn.execute("SELECT 1")

    def test_worker_marks_session_interrupted_on_post_crawl_cancel(self, tmp_path: Path):
        """Cancelling after crawl (e.g. before validation) must mark session status 'interrupted'."""
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_HEAD(self):
                self.send_response(404)
                self.end_headers()

            def do_GET(self):
                body = b"<html><body>ok</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base = _start_server(Handler)
        try:
            session_db = tmp_path / "session.db"
            settings = RipperSettings(
                url=base + "/",
                output_dir=str(tmp_path / "out"),
                profile="quick",
                dynamic_capture=False,
                use_external_tools=False,
                enable_zap=False,
                scan_headers=True,
                scan_secrets=False,
                scan_tech=False,
                scan_endpoints=False,
                scan_paths=False,
                scan_cors=False,
                scan_access=False,
                scan_javascript=False,
                scan_client_discovery=False,
                scan_forms=False,
                scan_tls=False,
                scan_cookies=False,
                scan_waf=False,
                scan_emails=False,
                scan_cves=False,
                scan_scenarios=False,
                scan_jwt=False,
                scan_oauth=False,
                session_db=str(session_db),
                session_id="post-crawl-cancel",
            )
            worker = RipperWorker(settings)

            def _on_prog(ev):
                if ev.event_type == EventType.PHASE_CHANGE and "Validating" in (ev.phase or ""):
                    worker.cancel()

            worker.progress.connect(_on_prog)
            worker.run()

            store = ScanSessionStore(str(session_db))
            sess = store.get_session("post-crawl-cancel")
            assert sess is not None
            assert sess["status"] == "interrupted"
        finally:
            _stop_server(server)

    def test_multi_target_resume_does_not_skip_scanners_for_second_target(self, tmp_path: Path):
        """Resume completed_scanners from target 0 must not skip scanners on target 1."""
        session_db = tmp_path / "mt.db"
        store = ScanSessionStore(str(session_db))
        sid = "mt-sess"
        store.create_or_load(sid, "http://127.0.0.1:1001/", profile="quick")
        store.save_scanner_result(
            sid,
            ScanResult(scanner_name="headers", description="h", findings=[]),
            family="passive",
        )
        store.mark_family_completed(sid, "passive")

        settings = RipperSettings(
            url="http://127.0.0.1:1001/",
            multi_targets=["http://127.0.0.1:1002/"],
            profile="quick",
            resume_session=True,
            session_db=str(session_db),
            session_id=sid,
            scan_headers=True,
            scan_secrets=False,
            scan_tech=False,
            scan_endpoints=False,
            scan_paths=False,
            scan_cors=False,
            scan_access=False,
            scan_javascript=False,
            scan_client_discovery=False,
            scan_forms=False,
            scan_tls=False,
            scan_cookies=False,
            scan_waf=False,
            scan_emails=False,
            scan_cves=False,
            scan_scenarios=False,
            scan_jwt=False,
            scan_oauth=False,
        )
        worker = RipperWorker(settings)
        worker._init_session_store("http://127.0.0.1:1001/")
        recon0 = ReconReport(url="http://127.0.0.1:1001/")
        recon1 = ReconReport(url="http://127.0.0.1:1002/")
        rip = RipReport(url="http://127.0.0.1:1002/")

        # Target 0 skips headers (resumed)
        worker._is_primary_target = True
        worker._run_scanners(recon0, rip, settings)
        assert not any(sr.scanner_name == "headers" for sr in recon0.scan_results)

        # Target 1 MUST still run headers
        worker._is_primary_target = False
        worker._run_scanners(recon1, rip, settings)
        assert any(sr.scanner_name == "headers" for sr in recon1.scan_results)


# ---------------------------------------------------------------------------
# 3. ScanSessionStore: corrupt JSON recovery
# ---------------------------------------------------------------------------


class TestSessionStoreRecovery:
    def test_corrupt_json_rows_do_not_crash_recovery(self, tmp_path: Path):
        """A single corrupted JSON row in findings/captured_requests/ledgers must not break resume."""
        db_path = tmp_path / "corrupt.db"
        store = ScanSessionStore(str(db_path))
        sid = "corrupt-1"
        store.create_or_load(sid, "http://127.0.0.1/", profile="quick")

        rip = RipReport(
            url="http://127.0.0.1/",
            pages_crawled=1,
            pages=["http://127.0.0.1/"],
            files=[FileResult(url="http://127.0.0.1/", status=200, local_path="a.html", response_headers={"X-A": "1"})],
            captured_requests=[{"url": "http://127.0.0.1/ok", "method": "GET"}],
        )
        store.save_surface(sid, rip)
        sr = ScanResult(
            scanner_name="headers",
            description="ok",
            findings=[Finding(severity=Severity.LOW, category="headers", title="Good Finding", description="d")],
        )
        store.save_scanner_result(sid, sr, family="passive")
        store.save_ledger(sid, "good_ledger", {"ok": True})

        # Inject corrupt JSON rows directly
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("INSERT INTO captured_requests (session_id, request_json) VALUES (?, ?)", (sid, "{truncated"))
            conn.execute("INSERT INTO findings (session_id, scanner_name, finding_json) VALUES (?, ?, ?)", (sid, "headers", "{bad"))
            conn.execute("INSERT INTO anomalies (session_id, scanner_name, anomaly_json) VALUES (?, ?, ?)", (sid, "headers", "[broken"))
            conn.execute(
                "INSERT INTO ledgers (session_id, ledger_key, value_json, updated_at) VALUES (?, ?, ?, ?)",
                (sid, "bad_ledger", "{oops", "2026-01-01T00:00:00Z"),
            )
            conn.commit()
        finally:
            conn.close()

        loaded_surface = store.load_surface(sid)
        assert loaded_surface is not None
        assert len(loaded_surface.captured_requests) == 1
        assert loaded_surface.captured_requests[0]["url"] == "http://127.0.0.1/ok"

        results = store.load_scan_results(sid)
        assert len(results) == 1
        assert len(results[0].findings) == 1
        assert results[0].findings[0].title == "Good Finding"

        assert len(store.load_findings(sid)) == 1
        assert store.load_ledger(sid, "bad_ledger", default="fallback") == "fallback"
        all_ledgers = store.load_all_ledgers(sid)
        assert all_ledgers == {"good_ledger": {"ok": True}}


# ---------------------------------------------------------------------------
# 4. RecordingProxy: exchange cap, idle timeout on CONNECT, stop() cleanup
# ---------------------------------------------------------------------------


class TestRecordingProxyResilience:
    def test_surface_exchanges_are_capped(self):
        """Long proxy sessions must not grow surface.exchanges without bound."""
        proxy = RecordingProxy(host="127.0.0.1", port=0, max_exchanges=5)
        from app.traffic_import import _exchange_from_parts

        for i in range(25):
            ex = _exchange_from_parts(
                method="GET",
                url=f"http://127.0.0.1/{i}",
                status=200,
                request_headers={},
                response_headers={},
                request_body="",
                response_body=b"ok",
                content_type="text/plain",
                source="recording-proxy",
            )
            proxy._record(ex)
        assert len(proxy.surface.exchanges) == 5
        assert proxy.surface.exchanges[-1].url.endswith("/24")

    def test_connect_pump_times_out_on_idle_peer(self):
        """CONNECT tunnel must terminate after idle timeout instead of hanging forever."""
        async def _run():
            proxy = RecordingProxy(host="127.0.0.1", port=0, timeout=0.15)
            # Local TCP echo-less sink that never sends data; handler must
            # close its writer or server.wait_closed() hangs on Python 3.12.
            async def _sink(reader, writer):
                try:
                    await asyncio.sleep(5)
                finally:
                    writer.close()

            server = await asyncio.start_server(_sink, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            try:
                cr = asyncio.StreamReader()

                class _CW:
                    def write(self, d):
                        pass

                    async def drain(self):
                        pass

                    def close(self):
                        pass

                    async def wait_closed(self):
                        pass

                t0 = time.monotonic()
                await asyncio.wait_for(
                    proxy._handle_connect(f"127.0.0.1:{port}", {}, cr, _CW(), time.perf_counter()),
                    timeout=2.0,
                )
                return time.monotonic() - t0
            finally:
                server.close()
                try:
                    await asyncio.wait_for(server.wait_closed(), timeout=1.0)
                except Exception:
                    pass

        elapsed = asyncio.run(_run())
        assert elapsed < 1.5

    def test_stop_cancels_active_client_tasks(self):
        """RecordingProxy.stop() must cancel and await lingering client handler tasks."""
        async def _run():
            proxy = RecordingProxy(host="127.0.0.1", port=0, timeout=10.0)
            await proxy.start()
            hung_task = asyncio.create_task(asyncio.sleep(30))
            proxy._client_tasks.add(hung_task)
            hung_task.add_done_callback(proxy._client_tasks.discard)
            t0 = time.monotonic()
            await proxy.stop()
            elapsed = time.monotonic() - t0
            assert hung_task.done()
            assert elapsed < 2.0

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. TrafficLedger: O(1) amend_body lookup
# ---------------------------------------------------------------------------


class TestTrafficLedgerResilience:
    def test_amend_body_uses_index_and_stays_accurate(self):
        """amend_body must update the exact row in O(1) even with thousands of rows."""
        ledger = TrafficLedger(max_rows=5000)
        ids = []
        for i in range(500):
            rid = ledger.record(method="GET", url=f"http://127.0.0.1/{i}", status=200)
            ids.append(rid)

        target_id = ids[-1]
        ledger.amend_body(target_id, response_bytes=42, body_sha256="abc123", snippet=b"hello-world")
        assert ledger.rows[-1].response_bytes == 42
        assert ledger.rows[-1].body_sha256 == "abc123"
        assert ledger.rows[-1].body_snippet == "hello-world"
        assert hasattr(ledger, "_row_index")
        assert ledger._row_index[target_id] is ledger.rows[-1]


# ---------------------------------------------------------------------------
# 6. Subprocess cleanup & bounded HTTP reads
# ---------------------------------------------------------------------------


class TestSubprocessAndReadBounds:
    def test_mcptarget_kills_hung_subprocess_on_timeout(self):
        """When stdio MCP process times out, it must be killed and reaped (no zombie leak)."""
        scanner = MCPTargetScanner(RipReport(url="http://127.0.0.1/"), RipperSettings(url="http://127.0.0.1/"))
        mock_proc = MagicMock()
        mock_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="fake", timeout=10),
            ("", ""),
        ]
        with patch("app.scanners.mcptarget.subprocess.Popen", return_value=mock_proc):
            tools = scanner._query_stdio_tools("fake-mcp-server")
        assert tools == []
        assert mock_proc.kill.called
        assert mock_proc.communicate.call_count >= 2

    def test_dependencies_cleans_up_popen_on_error(self, tmp_path: Path):
        """BrowserManager.install_playwright must terminate & close pipe if reading raises."""
        mgr = BrowserManager()
        mgr.BROWSER_DIR = tmp_path / "browsers"
        mock_proc = MagicMock()
        mock_proc.stdout.readline.side_effect = RuntimeError("stream boom")
        mock_proc.poll.return_value = None
        with patch("app.dependencies.subprocess.Popen", return_value=mock_proc):
            ok = mgr.install_chromium()
        assert ok is False
        assert mock_proc.terminate.called
        assert mock_proc.stdout.close.called

    def test_bola_read_is_capped(self):
        """BOLAScanner._send_replay_request must pass a byte cap to resp.read()."""
        scanner = BOLAScanner(RipReport(url="http://127.0.0.1/"), RipperSettings(url="http://127.0.0.1/"))
        seen_sizes = []

        class _Resp:
            status = 200
            headers = {"Content-Type": "text/plain"}

            def read(self, n=-1):
                seen_sizes.append(n)
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        mock_opener = MagicMock()
        mock_opener.open.return_value = _Resp()
        with patch("urllib.request.build_opener", return_value=mock_opener):
            scanner._send_replay_request("http://127.0.0.1/item/1")
        assert seen_sizes and seen_sizes[0] > 0

    def test_ai_client_read_is_capped(self):
        """OllamaClient.chat and generate must pass a byte cap to resp.read()."""
        client = OllamaClient(base_url="http://127.0.0.1:11434")
        seen_sizes = []

        class _Resp:
            status = 200

            def read(self, n=-1):
                seen_sizes.append(n)
                return json.dumps({"message": {"content": "hi"}, "response": "hi"}).encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with patch("app.ai.client.urlopen", return_value=_Resp()):
            assert client.chat([{"role": "user", "content": "ping"}]) == "hi"
            assert client.generate("ping") == "hi"
        assert len(seen_sizes) == 2
        assert all(s > 0 for s in seen_sizes)

    def test_mcptarget_cves_github_dork_llmapp_wordlists_reads_are_capped(self, tmp_path: Path):
        """HTTP response reads in scanners/wordlists must pass explicit byte caps."""
        from app.wordlists import paths as wl_paths

        seen = []

        class _Resp:
            status = 200
            headers = {"Content-Type": "application/json"}

            def read(self, n=-1):
                seen.append(n)
                return b'{"vulnerabilities":[],"total_count":0,"items":[],"result":{"tools":[]}}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        # CVE scanner
        seen.clear()
        cve = CVEScanner(RipReport(url="http://127.0.0.1/"), RipperSettings(url="http://127.0.0.1/"))
        with patch("app.scanners.cves.recorded_urlopen", return_value=_Resp()):
            cve._query_nvd("nginx", "1.20.0")
        assert seen and seen[0] > 0

        # GitHub dork scanner
        seen.clear()
        gd = GitHubDorkScanner(RipReport(url="http://127.0.0.1/"), RipperSettings(url="http://127.0.0.1/"))
        with patch("app.scanners.github_dork.recorded_urlopen", return_value=_Resp()):
            gd._search_github("test")
        assert seen and seen[0] > 0

        # MCPTarget HTTP query
        seen.clear()
        mcp = MCPTargetScanner(RipReport(url="http://127.0.0.1/"), RipperSettings(url="http://127.0.0.1/"))
        with patch("app.scanners.mcptarget.recorded_urlopen", return_value=_Resp()):
            mcp._query_http_tools("http://127.0.0.1:9/mcp")
        assert seen and all(s > 0 for s in seen)

        # LLMApp scanner
        seen.clear()
        llm = LLMAppScanner(RipReport(url="http://127.0.0.1/"), RipperSettings(url="http://127.0.0.1/"))
        with patch("app.scanners.llmapp.recorded_urlopen", return_value=_Resp()):
            llm.probe_endpoint("http://127.0.0.1:9/chat")
        assert seen and all(s > 0 for s in seen)

        # SecLists downloader
        seen.clear()
        with patch("app.wordlists.paths.get_seclists_dir", return_value=tmp_path / "seclists"), \
             patch("app.wordlists.paths.urlopen", return_value=_Resp()):
            assert wl_paths.download_seclists() is True
        assert seen and all(s > 0 for s in seen)


# ---------------------------------------------------------------------------
# 7. TaskLeaseStore & DualGraphStore SQLite resilience
# ---------------------------------------------------------------------------


class TestSQLiteStoreResilience:
    def test_lease_store_sets_busy_timeout_and_guards_rollback(self, tmp_path: Path):
        """TaskLeaseStore must set busy_timeout > 0 and not mask errors on rollback."""
        store = TaskLeaseStore(str(tmp_path / "leases.db"))
        try:
            bt = store._conn.execute("PRAGMA busy_timeout").fetchone()[0]
            assert bt >= 5000

            # Trigger an exception inside claim()'s try block while no transaction is active
            with patch.object(store, "reclaim_expired", side_effect=RuntimeError("boom")):
                with pytest.raises(RuntimeError, match="boom"):
                    store.claim("worker-1")
        finally:
            store.close()

    def test_graph_store_sets_busy_timeout(self, tmp_path: Path):
        """DualGraphStore must set busy_timeout > 0 for concurrent access."""
        store = DualGraphStore(str(tmp_path / "graphs.db"))
        try:
            bt = store._conn.execute("PRAGMA busy_timeout").fetchone()[0]
            assert bt >= 5000
        finally:
            store.close()


# ---------------------------------------------------------------------------
# 8. WatchEngine: atomic baseline write & bounded briefings
# ---------------------------------------------------------------------------


class TestWatchEngineResilience:
    def test_set_baseline_writes_atomically_without_corrupting_existing(self, tmp_path: Path):
        """If serializing/writing a new baseline fails, the previous baseline.json remains intact."""
        engine = WatchEngine(output_dir=str(tmp_path))
        target = "http://127.0.0.1:9999"
        engine.set_baseline(target, {"url": target, "findings": [{"title": "old"}]})

        b_path = engine._baseline_path(target)
        assert b_path is not None and b_path.is_file()

        with patch("app.watch.engine.json.dump", side_effect=RuntimeError("disk full")):
            with pytest.raises(RuntimeError, match="disk full"):
                engine.set_baseline(target, {"url": target, "findings": [{"title": "broken"}]})

        # Existing file on disk must still be valid JSON with old baseline
        persisted = json.loads(b_path.read_text(encoding="utf-8"))
        assert persisted["findings"][0]["title"] == "old"

    def test_watch_loop_bounds_collected_briefings(self, tmp_path: Path):
        """Long-running watch_loop must cap returned briefings list."""
        tcfg = TargetConfig(url="http://127.0.0.1:9999", interval_seconds=0.01, authorised=True, max_runs=15)
        cfg = WatchConfig(targets=[tcfg], output_dir=str(tmp_path))
        engine = WatchEngine(config=cfg, output_dir=str(tmp_path))
        briefings = engine.watch_loop(
            scan_fn=lambda tc: {"url": tc.url, "findings": []},
            max_briefings=5,
        )
        assert len(briefings) == 5
