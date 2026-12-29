"""
Background worker thread for running the ripper + scanners + tools + correlator.
Bridges async ripper with pure-Python callback signals.
"""

import asyncio
import inspect
import ipaddress
import os
import threading
import traceback
from datetime import datetime
from typing import Any, Callable, List, Optional
from urllib.parse import urlparse

from .models import (
    RipperSettings, ProgressEvent, EventType,
    RipReport, ReconReport, Severity,
)
from .ledger import (OutcomeMatrix, TrafficLedger, bind_finding_exchanges,
                     build_outcome_matrix, ledger_context, source_context)
from .ripper import WebRipper


def _resolve_feedback_db_path(feedback_profile: str = "") -> Optional[str]:
    """Resolve local feedback SQLite DB path for a profile name (None = default DB)."""
    prof = (feedback_profile or "").strip()
    if not prof or prof.lower() == "default":
        return None
    try:
        from .intelligence import feedback as _fb
        resolver = getattr(_fb, "resolve_feedback_db_path", None)
        if callable(resolver):
            resolved = resolver(prof)
            return str(resolved) if resolved is not None else None
    except Exception:
        pass
    if os.path.isfile(prof) or os.sep in prof or "/" in prof:
        return prof
    safe_prof = "".join(c if c.isalnum() or c in "._-" else "_" for c in prof)
    return os.path.join(os.path.expanduser("~"), ".webripper", f"feedback_{safe_prof}.db")


class CallbackSignal:
    """Pure-Python callback signal dispatcher (zero-Qt dependency)."""

    def __init__(self):
        self._callbacks: List[Callable] = []
        self._lock = threading.Lock()

    def connect(self, slot: Callable) -> None:
        if not callable(slot):
            raise TypeError("Signal slot must be a callable")
        with self._lock:
            if slot not in self._callbacks:
                self._callbacks.append(slot)

    def disconnect(self, slot: Optional[Callable] = None) -> None:
        with self._lock:
            if slot is None:
                self._callbacks.clear()
            elif slot in self._callbacks:
                self._callbacks.remove(slot)

    def emit(self, *args: Any, **kwargs: Any) -> None:
        with self._lock:
            handlers = list(self._callbacks)
        for h in handlers:
            try:
                h(*args, **kwargs)
            except Exception:
                pass


class RipperWorker(threading.Thread):
    """
    Runs the WebRipper extraction engine + scanner pipeline + external tools
    + correlation engine in a pure Python background thread (headless & agent-native).

    Signals:
        progress: Emits ProgressEvent updates during the rip/scan.
        finished: Emits the final ReconReport when done.
        error: Emits an error message string on fatal failure.
    """

    def __init__(self, settings: RipperSettings, parent=None):
        super().__init__(daemon=True)
        self.progress = CallbackSignal()
        self.finished = CallbackSignal()
        self.error = CallbackSignal()
        self.settings = settings
        self._ripper: WebRipper | None = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._zap_ran_in_session: bool = False
        self.report: ReconReport | None = None  # stored for CLI access
        self._is_cancelled = False
        self._pause_event = threading.Event()
        self._pause_event.set()
        self._lock = threading.Lock()

    def pause(self):
        """Pause worker thread execution."""
        self._pause_event.clear()

    def resume(self):
        """Resume worker thread execution."""
        self._pause_event.set()

    def is_paused(self) -> bool:
        """Check if worker is currently paused."""
        return not self._pause_event.is_set()

    def cancel(self):
        """Signal the ripper and scanners to stop immediately (thread-safe)."""
        with self._lock:
            self._is_cancelled = True
            self._pause_event.set()  # Unblock if paused
            ripper = self._ripper
            loop = self._loop
        if ripper is not None:
            if loop is not None and not loop.is_closed() and loop.is_running():
                try:
                    loop.call_soon_threadsafe(ripper.cancel)
                    return
                except RuntimeError:
                    pass
            ripper.cancel()

    def _emit_cancelled(self) -> None:
        """Emit cancellation progress event."""
        self._on_progress(ProgressEvent(
            event_type=EventType.CANCELLED,
            message="Reconnaissance mission aborted by operator.",
            phase="Aborted",
        ))

    def run(self):
        """Thread entry point. Runs crawl then scanners then tools then correlator."""
        try:
            prev_loop = asyncio.get_event_loop()
        except RuntimeError:
            prev_loop = None

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._zap_ran_in_session = False

        try:
            start_time = datetime.now().isoformat()

            targets = [t.strip() for t in self.settings.multi_targets if t.strip()]
            if not targets:
                targets = [self.settings.url] if self.settings.url else []
            elif self.settings.url and self.settings.url not in targets:
                targets = [self.settings.url] + targets

            if not targets:
                self.error.emit("No valid target URL specified.")
                return

            # Offline intel freshness check (never auto-downloads during scans)
            try:
                from .intelligence.updater import check_intel_freshness
                freshness = check_intel_freshness()
                if freshness.get("stale") and freshness.get("warning"):
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=f"[!] {freshness['warning']}",
                    ))
            except Exception:
                pass

            # Primary recon report
            recon = ReconReport(
                url=targets[0],
                start_time=start_time,
                settings=self.settings.to_dict(),
            )
            reachable_count = 0
            any_http_block = False
            self._traffic_ledger = TrafficLedger()
            self._outcome_matrix = OutcomeMatrix()
            from .hypothesis import IntentPlanner
            self._planner = IntentPlanner(settings=self.settings)

            for i, target_url in enumerate(targets):
                if self._is_cancelled:
                    self._emit_cancelled()
                    return

                self._pause_event.wait()

                if len(targets) > 1:
                    self._on_progress(ProgressEvent(
                        event_type=EventType.PHASE_CHANGE,
                        message=f"Target [{i+1}/{len(targets)}]: {target_url}",
                        phase=f"Target {i+1}/{len(targets)}",
                    ))

                # Configure settings for this target
                import copy
                target_settings = copy.deepcopy(self.settings)
                target_settings.url = target_url

                zap_ctx = None
                zap_session = None
                use_zap = (
                    getattr(self.settings, "use_external_tools", True)
                    and getattr(self.settings, "enable_zap", True)
                    and getattr(self.settings, "profile", "standard") != "quick"
                )

                if use_zap:
                    try:
                        from .tools.zap import ZAPManager, ZAPSessionContext
                        zap_mgr = ZAPManager()
                        zap_detect = zap_mgr.detect_zap()
                        if zap_detect.get("installed") or zap_mgr.is_proxy_running():
                            zap_ctx = ZAPSessionContext(
                                target_url=target_url,
                                progress_cb=lambda msg, pct=0: self._on_progress(ProgressEvent(
                                    event_type=EventType.LOG,
                                    message=f"[ZAP] {msg}",
                                )),
                                zap_manager=zap_mgr,
                            )
                            zap_session = zap_ctx.__enter__()
                            if zap_session and zap_session.is_proxy_running():
                                self._zap_ran_in_session = True
                                if not target_settings.proxy:
                                    target_settings.proxy = zap_session.proxy_url
                                    self._on_progress(ProgressEvent(
                                        event_type=EventType.LOG,
                                        message=f"Routing crawl and scanner traffic through OWASP ZAP ({zap_session.proxy_url})",
                                    ))
                                else:
                                    self._on_progress(ProgressEvent(
                                        event_type=EventType.LOG,
                                        message=f"Preserving explicit user proxy ({target_settings.proxy}); ZAP passive harvesting enabled.",
                                    ))
                        else:
                            self._on_progress(ProgressEvent(
                                event_type=EventType.LOG,
                                message="OWASP ZAP not detected on system; skipping ZAP passive scan.",
                            ))
                    except Exception as zap_err:
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"OWASP ZAP initialization notice: {zap_err}",
                        ))
                        if zap_ctx:
                            try:
                                zap_ctx.__exit__(None, None, None)
                            except Exception:
                                pass
                            zap_ctx = None
                            zap_session = None

                try:
                    # Phase 1: Crawl
                    with self._lock:
                        if self._is_cancelled:
                            self._emit_cancelled()
                            return
                        self._ripper = WebRipper(
                            settings=target_settings,
                            progress_callback=self._on_progress,
                        )
                        if self._is_cancelled:
                            self._ripper.cancel()
                            self._emit_cancelled()
                            return

                    with ledger_context(self._traffic_ledger, "crawler"):
                        rip_report = loop.run_until_complete(self._ripper.run())

                    if self._is_cancelled:
                        self._emit_cancelled()
                        return

                    self._pause_event.wait()

                    # Check if root fetch succeeded, received an HTTP 403/429 block, or target is unreachable
                    has_http_block = bool(
                        rip_report
                        and any(getattr(fr, "status", 0) in (403, 429) for fr in rip_report.files)
                    )
                    target_unreachable = False
                    if not rip_report or getattr(rip_report, "unreachable", False) is True:
                        target_unreachable = True
                    elif (
                        not has_http_block
                        and rip_report.pages_crawled == 0
                        and rip_report.total_downloaded == 0
                        and (rip_report.errors or rip_report.total_failed > 0)
                    ):
                        target_unreachable = True

                    if recon.rip_report is None:
                        recon.rip_report = rip_report
                    elif rip_report:
                        recon.rip_report.files.extend(rip_report.files)
                        recon.rip_report.captured_requests.extend(rip_report.captured_requests)
                        recon.rip_report.pages.extend(rip_report.pages)
                        recon.rip_report.errors.extend(rip_report.errors)
                        recon.rip_report.pages_crawled += rip_report.pages_crawled
                        recon.rip_report.total_downloaded += rip_report.total_downloaded
                        recon.rip_report.total_failed += rip_report.total_failed
                        recon.rip_report.total_size += rip_report.total_size

                    if target_unreachable:
                        if rip_report:
                            rip_report.unreachable = True
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"Target {target_url} was unreachable — skipping scanners for this target.",
                        ))
                        continue

                    if has_http_block and rip_report.pages_crawled == 0:
                        any_http_block = True
                        if recon.rip_report:
                            recon.rip_report.unreachable = False
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"Target {target_url} responded with HTTP 403/429 block — skipping active scanners.",
                        ))
                        continue

                    reachable_count += 1
                    if recon.rip_report:
                        recon.rip_report.unreachable = False
                    if not recon.url:
                        recon.url = target_url

                    # Phase 2: Run scanners for this target with target_settings
                    self._run_scanners(recon, rip_report, target_settings)
                    # Restore the worker thread's event loop in case an async scanner replaced/closed it
                    try:
                        if loop.is_closed():
                            loop = asyncio.new_event_loop()
                            self._loop = loop
                        asyncio.set_event_loop(loop)
                    except Exception:
                        pass

                    # Harvest ZAP passive findings after Phase 2 scanners finish
                    if zap_session:
                        try:
                            self._on_progress(ProgressEvent(
                                event_type=EventType.LOG,
                                message="Draining ZAP passive scan queue...",
                            ))
                            zap_session.drain_passive_scan(timeout=20.0, settle_delay=1.0)
                            zap_findings = zap_session.get_alerts(base_url=target_url)
                            if zap_findings:
                                from .models import ScanResult
                                recon.scan_results.append(ScanResult(
                                    scanner_name="zap",
                                    description="OWASP ZAP passive audit findings",
                                    findings=zap_findings,
                                ))
                                self._on_progress(ProgressEvent(
                                    event_type=EventType.LOG,
                                    message=f"ZAP passive scan: {len(zap_findings)} candidate findings harvested",
                                ))
                        except Exception as zap_drain_err:
                            self._on_progress(ProgressEvent(
                                event_type=EventType.LOG,
                                message=f"ZAP passive scan harvesting notice: {zap_drain_err}",
                            ))

                    if self._is_cancelled:
                        self._emit_cancelled()
                        return

                    self._pause_event.wait()

                finally:
                    if zap_ctx:
                        try:
                            zap_ctx.__exit__(None, None, None)
                        except Exception:
                            pass
                        zap_ctx = None
                        zap_session = None

            # Abort post-processing ONLY if zero targets were reachable
            if reachable_count == 0:
                recon.unreachable = not any_http_block
                if recon.rip_report:
                    recon.rip_report.unreachable = not any_http_block
                self._finalize_ledgers(recon)
                self.report = recon
                self.finished.emit(recon)
                return

            effective_url = recon.url or self.settings.url or targets[0]

            # Phase 2.3: Local User Feedback Profile Filtering
            try:
                from .intelligence.feedback import suppress_or_downrank_findings
                fb_profile = (getattr(self.settings, "feedback_profile", "") or "").strip()
                fb_kwargs: dict[str, Any] = {"target": effective_url}
                if fb_profile and fb_profile.lower() != "default":
                    fb_sig = inspect.signature(suppress_or_downrank_findings)
                    if "feedback_profile" in fb_sig.parameters:
                        fb_kwargs["feedback_profile"] = fb_profile
                    elif "db_path" in fb_sig.parameters:
                        resolved_fb = _resolve_feedback_db_path(fb_profile)
                        if resolved_fb:
                            fb_kwargs["db_path"] = resolved_fb
                for sr in recon.scan_results:
                    if sr.findings:
                        sr.findings = suppress_or_downrank_findings(sr.findings, **fb_kwargs)
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Feedback filtering notice: {exc}",
                ))

            # Phase 2.5: Proof-Based Validation Engine
            self._pause_event.wait()
            if self._is_cancelled:
                self._emit_cancelled()
                return

            self._on_progress(ProgressEvent(
                event_type=EventType.PHASE_CHANGE,
                message="Validating candidate findings with proof-based verification engine",
                phase="Validating",
            ))
            try:
                from .validation import ValidationEngine
                val_engine = ValidationEngine(
                    settings=self.settings,
                    progress_callback=self._on_progress,
                )
                with ledger_context(getattr(self, "_traffic_ledger", None), "validator"):
                    val_engine.validate_report(recon)
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Validation engine notice: {exc}",
                ))

            # Phase 2.7: Deduplication & Submission Quality Guard
            if getattr(self.settings, "enable_dedup", True):
                try:
                    from .dedup import (
                        cluster_findings,
                        collapse_systemic_scan_results,
                        deduplicate_scan_results,
                        DuplicateRiskScorer,
                    )
                    scorer = DuplicateRiskScorer()
                    for sr in recon.scan_results:
                        if sr.findings:
                            sr.findings = cluster_findings(sr.findings)
                    # Cross-scanner deduplication for security-header/cookie findings (same URL+issue)
                    deduplicate_scan_results(recon.scan_results)
                    # Systemic collapse: same header/cookie issue across many URLs -> one finding
                    collapse_systemic_scan_results(recon.scan_results)
                    for sr in recon.scan_results:
                        for f in sr.findings:
                            scorer.score_finding(f, tech_stack=recon.technologies)
                except Exception as exc:
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=f"Deduplication notice: {exc}",
                    ))

            if self._is_cancelled:
                self._emit_cancelled()
                return

            # Phase 3: Detect and run external tools
            if self.settings.use_external_tools and self.settings.profile != "quick":
                self._run_external_tools(recon)

            if self._is_cancelled:
                self._on_progress(ProgressEvent(
                    event_type=EventType.CANCELLED,
                    message="Reconnaissance mission aborted by operator.",
                    phase="Aborted",
                ))
                return

            self._pause_event.wait()

            # Phase 4: Correlate findings into attack chains & active step verification
            self._on_progress(ProgressEvent(
                event_type=EventType.PHASE_CHANGE,
                message="Correlating findings into attack chains and verifying steps",
                phase="Correlating",
            ))
            try:
                from .correlator import correlate
                chains = correlate(recon)
                if chains and not getattr(recon, "unreachable", False):
                    try:
                        from .chains import verify_attack_chains
                        chain_headers = dict(self.settings.custom_headers or {})
                        cookie_parts = []
                        existing_cookie_key = next((k for k in chain_headers if k.lower() == "cookie"), None)
                        if existing_cookie_key and chain_headers[existing_cookie_key]:
                            cookie_parts.append(chain_headers[existing_cookie_key])
                        if getattr(self.settings, "auth_cookie", ""):
                            cookie_parts.append(self.settings.auth_cookie)
                        if getattr(self.settings, "custom_cookies", ""):
                            cookie_parts.append(self.settings.custom_cookies)
                        if cookie_parts:
                            if existing_cookie_key and existing_cookie_key != "Cookie":
                                del chain_headers[existing_cookie_key]
                            chain_headers["Cookie"] = "; ".join(p.strip().rstrip(";") for p in cookie_parts if p and p.strip())
                        if getattr(self.settings, "auth_token", "") and not any(k.lower() == "authorization" for k in chain_headers):
                            tok = self.settings.auth_token.strip()
                            chain_headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
                        ua_val = (getattr(self.settings, "user_agent", "") or "").strip()
                        if ua_val and ua_val.lower() != "webripper-recon/5.0" and not any(k.lower() == "user-agent" for k in chain_headers):
                            chain_headers["User-Agent"] = ua_val

                        vc_sig = inspect.signature(verify_attack_chains)
                        vc_timeout = max(float(getattr(self.settings, "timeout", 5) or 5), 5.0)
                        vc_kwargs: dict[str, Any] = {
                            "base_url": effective_url,
                            "timeout": vc_timeout,
                        }
                        if "proxy" in vc_sig.parameters:
                            vc_kwargs["proxy"] = self.settings.proxy
                        if "user_agent" in vc_sig.parameters:
                            vc_kwargs["user_agent"] = self.settings.user_agent
                        if "custom_headers" in vc_sig.parameters:
                            vc_kwargs["custom_headers"] = chain_headers
                        if "auth_cookie" in vc_sig.parameters:
                            vc_kwargs["auth_cookie"] = self.settings.auth_cookie
                        if "auth_token" in vc_sig.parameters:
                            vc_kwargs["auth_token"] = self.settings.auth_token
                        if "custom_cookies" in vc_sig.parameters:
                            vc_kwargs["custom_cookies"] = self.settings.custom_cookies
                        chains = verify_attack_chains(chains, **vc_kwargs)
                    except Exception as vc_err:
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"Chain verification notice: {vc_err}",
                        ))
                recon.attack_chains = chains
                self._on_progress(ProgressEvent(
                    event_type=EventType.CORRELATION_COMPLETE,
                    message=f"Found {len(chains)} attack chains",
                ))
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Correlation error: {exc}",
                ))

            recon.end_time = datetime.now().isoformat()

            if self._is_cancelled:
                self._on_progress(ProgressEvent(
                    event_type=EventType.CANCELLED,
                    message="Reconnaissance mission aborted by operator.",
                    phase="Aborted",
                ))
                return

            self._pause_event.wait()

            # Phase 4.5: AI Threat Narrative & Executive Summary (if enabled)
            if self.settings.enable_ai:
                self._on_progress(ProgressEvent(
                    event_type=EventType.PHASE_CHANGE,
                    message="AI analyzing attack surface and synthesizing executive threat narrative",
                    phase="AI Analysis",
                ))
                try:
                    from .ai import AIAgent, AgentToolbox, OllamaClient
                    client = OllamaClient(
                        base_url=self.settings.ai_endpoint,
                        model=self.settings.ai_model,
                        timeout=self.settings.timeout,
                    )
                    if client.is_server_running(timeout=1.5):
                        toolbox = AgentToolbox(
                            output_dir=self.settings.output_dir,
                            recon_report=recon,
                            burp_proxy=self.settings.proxy,
                        )
                        agent = AIAgent(toolbox=toolbox, client=client)
                        recon.ai_summary = agent.generate_executive_report()
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message="AI executive threat narrative generated successfully",
                        ))
                    else:
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"AI endpoint {self.settings.ai_endpoint} not reachable; skipping AI summary",
                        ))
                except Exception as ai_err:
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=f"AI generation notice: {ai_err}",
                    ))

            if self._is_cancelled:
                self._on_progress(ProgressEvent(
                    event_type=EventType.CANCELLED,
                    message="Reconnaissance mission aborted by operator.",
                    phase="Aborted",
                ))
                return

            self._pause_event.wait()

            self._finalize_ledgers(recon)

            # Phase 5: Generate HTML/JSON reports
            self._on_progress(ProgressEvent(
                event_type=EventType.PHASE_CHANGE,
                message="Generating reports",
                phase="Generating reports",
            ))

            try:
                from .report import save_report
                save_report(recon, self.settings.output_dir)
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Report generation error: {exc}",
                ))

            self.report = recon
            self.finished.emit(recon)

        except Exception as e:
            tb = traceback.format_exc()
            self.error.emit(f"{e}\n\n{tb}")

        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            finally:
                try:
                    loop.close()
                except Exception:
                    pass
                try:
                    asyncio.set_event_loop(prev_loop if prev_loop is not None and not prev_loop.is_closed() else None)
                except Exception:
                    pass
                self._loop = None

    def _finalize_ledgers(self, recon: ReconReport) -> None:
        """Bind findings to recorded exchanges and build coverage outcomes.

        Each ledger is finalized and assigned independently: a failure in
        one step (e.g. coverage derivation) must never leave the others
        as ``{}`` in the report or strand hypotheses non-terminal.
        """
        ledger = getattr(self, "_traffic_ledger", None)
        if ledger is None:
            ledger = TrafficLedger()
            self._traffic_ledger = ledger
        matrix = getattr(self, "_outcome_matrix", None) or OutcomeMatrix()
        self._outcome_matrix = matrix
        planner = getattr(self, "_planner", None)

        def _notice(step: str, exc: Exception) -> None:
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"Ledger finalization notice ({step}): {exc}",
            ))

        try:
            bind_finding_exchanges(recon, ledger)
        except Exception as exc:
            _notice("bind exchanges", exc)
        try:
            recon.exchange_ledger = ledger.to_dict()
        except Exception as exc:
            _notice("exchange ledger", exc)
        try:
            matrix = build_outcome_matrix(recon, ledger, matrix)
            self._outcome_matrix = matrix
        except Exception as exc:
            _notice("coverage matrix", exc)
        if planner is not None and planner.enabled:
            try:
                if not planner.ledger.hypotheses:
                    planner.ingest(recon, getattr(recon, "rip_report", None),
                                   recon.url)
                planner.resolve(
                    recon, ledger, final=True,
                    wrap_reason="cancelled" if self._is_cancelled else "scan complete")
            except Exception as exc:
                _notice("hypothesis resolve", exc)
            # Forced wrap-up even if resolve() failed partway.
            try:
                planner.force_terminal(
                    "cancelled" if self._is_cancelled else "scan complete")
                planner.apply_to_coverage(matrix)
            except Exception as exc:
                _notice("hypothesis wrap-up", exc)
            try:
                recon.hypothesis_ledger = planner.ledger.to_dict()
            except Exception as exc:
                _notice("hypothesis ledger", exc)
        try:
            recon.coverage_ledger = matrix.to_dict()
        except Exception as exc:
            _notice("coverage ledger", exc)

    def _on_progress(self, event: ProgressEvent):
        """Forward progress events from the ripper to callback signals."""
        self.progress.emit(event)

    def _run_scanners(
        self,
        recon: ReconReport,
        rip_report: RipReport,
        settings: Optional[RipperSettings] = None,
    ) -> None:
        """Run all enabled security scanners using target-specific configuration."""
        scanners = []
        cfg = settings or self.settings
        profile = cfg.profile
        active_set = {s.strip().lower() for s in getattr(cfg, "active_scanners", []) if s.strip()}

        parsed_target = urlparse(cfg.url)
        target_host = (parsed_target.hostname or "").lower().strip("[]")
        is_ip_addr = False
        if target_host:
            try:
                ipaddress.ip_address(target_host.split("%", 1)[0])
                is_ip_addr = True
            except ValueError:
                is_ip_addr = False
        is_ip_or_local = (
            is_ip_addr
            or target_host in ("localhost", "127.0.0.1", "::1", "0.0.0.0")
            or target_host.endswith(".local")
            or target_host.endswith(".internal")
        )

        # Original scanners (always run)
        if cfg.scan_secrets:
            try:
                from .scanners.secrets import SecretScanner
                scanners.append(SecretScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_headers:
            try:
                from .scanners.headers import HeaderScanner
                scanners.append(HeaderScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_tech:
            try:
                from .scanners.tech import TechScanner
                scanners.append(TechScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_endpoints:
            try:
                from .scanners.endpoints import EndpointScanner
                scanners.append(
                    EndpointScanner(
                        rip_report,
                        cfg,
                        self._on_progress,
                        fetch_discovered=bool(getattr(cfg, "scan_paths", False) and profile != "quick"),
                    )
                )
            except ImportError:
                pass

        if cfg.scan_paths:
            try:
                from .scanners.paths import PathScanner
                scanners.append(PathScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # New v4.0 scanners
        if cfg.scan_cors:
            try:
                from .scanners.cors import CORSScanner
                scanners.append(CORSScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if getattr(cfg, "scan_access", True) and (profile != "quick" or "access" in active_set):
            try:
                from .scanners.access import AccessScanner
                scanners.append(AccessScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Business-logic checks are state-changing (cart/profile): opt-in only.
        if getattr(cfg, "scan_business_logic", False) or \
                active_set & {"business_logic", "business", "logic"}:
            try:
                from .scanners.business import BusinessLogicScanner
                scanners.append(BusinessLogicScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_javascript:
            try:
                from .scanners.javascript import JavaScriptScanner
                scanners.append(JavaScriptScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_forms:
            try:
                from .scanners.forms import FormScanner
                scanners.append(FormScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_tls:
            try:
                from .scanners.tls import TLSScanner
                scanners.append(TLSScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_cookies:
            try:
                from .scanners.cookies import CookieScanner
                scanners.append(CookieScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_subdomains and not is_ip_or_local and (profile != "quick" or "subdomains" in active_set):
            try:
                from .scanners.subdomains import SubdomainScanner
                scanners.append(SubdomainScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_ports and (profile != "quick" or "portscan" in active_set or "ports" in active_set):
            try:
                from .scanners.portscan import PortScanner
                scanners.append(PortScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # New v5.0 scanners
        if cfg.scan_waf:
            try:
                from .scanners.waf import WAFScanner
                scanners.append(WAFScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_dns and not is_ip_or_local and (profile != "quick" or "dns" in active_set):
            try:
                from .scanners.dns import DNSScanner
                scanners.append(DNSScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_emails:
            try:
                from .scanners.emails import EmailHarvester
                scanners.append(EmailHarvester(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_screenshots and (profile != "quick" or "screenshots" in active_set):
            try:
                from .scanners.screenshots import ScreenshotScanner
                scanners.append(ScreenshotScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if cfg.scan_github_dork and not is_ip_or_local and (profile == "aggressive" or "github_dork" in active_set):
            try:
                from .scanners.github_dork import GitHubDorkScanner
                scanners.append(GitHubDorkScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # CVE mapper — runs before vulns so we have tech context
        if cfg.scan_cves:
            try:
                from .scanners.cves import CVEScanner
                scanners.append(CVEScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Active vulnerability scanner — sends payloads, only on standard+aggressive or explicit
        if cfg.scan_vulns and (profile != "quick" or "vulns" in active_set):
            try:
                from .scanners.vulns import VulnScanner
                scanners.append(VulnScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Scenario Intelligence Scanner (#21) — Bug bounty canary probes
        if getattr(cfg, "scan_scenarios", True):
            try:
                from .scanners.scenarios import ScenarioScanner
                scanners.append(ScenarioScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Dual-Identity Differential Engine (BOLA/IDOR & BFLA)
        has_identities = bool(
            getattr(cfg, "identity_a_cookie", "")
            or getattr(cfg, "identity_a_token", "")
            or getattr(cfg, "identity_b_cookie", "")
            or getattr(cfg, "identity_b_token", "")
            or getattr(cfg, "auth_cookie", "")
            or getattr(cfg, "auth_token", "")
        )
        if getattr(cfg, "scan_bola", False) or "bola" in active_set:
            if not has_identities:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message="BOLA scanner enabled/requested without authentication credentials or identities; running adjacent-ID check only (identity-based checks skipped).",
                ))
            try:
                from .scanners.bola import BOLAScanner
                scanners.append(BOLAScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # GraphQL Reconnaissance & Schema Auditor
        if getattr(cfg, "scan_graphql", False) or "graphql" in active_set:
            try:
                from .scanners.graphql import GraphQLScanner
                scanners.append(GraphQLScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # JWT inspection (passive decode + offline weak-secret; alg=none
        # replay only when authorized)
        if getattr(cfg, "scan_jwt", True) or "jwt" in active_set:
            try:
                from .scanners.jwt import JWTScanner
                scanners.append(JWTScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # OAuth/OIDC configuration checks (redirect probe only when authorized)
        if getattr(cfg, "scan_oauth", True) or "oauth" in active_set or "oidc" in active_set:
            try:
                from .scanners.oauth import OAuthScanner
                scanners.append(OAuthScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # LLM Application Prompt Injection Canary Scanner
        if getattr(cfg, "scan_llmapp", False) or "llmapp" in active_set or "llm" in active_set:
            try:
                from .scanners.llmapp import LLMAppScanner
                scanners.append(LLMAppScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # MCP Target Auditor (active module requires explicit toggle or opt-in)
        if getattr(cfg, "scan_mcptarget", False) or "mcptarget" in active_set or "mcp" in active_set or "mcp-target" in active_set:
            try:
                from .scanners.mcptarget import MCPTargetScanner
                scanners.append(MCPTargetScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Native YAML HTTP Template-Check Engine
        if (getattr(cfg, "template_dir", "") or "").strip() or "templates" in active_set:
            try:
                from .templates.runner import TemplateScanner
                scanners.append(TemplateScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Selective scanner filtering if active_scanners list is configured
        if active_set:
            _scanner_aliases = {
                "llm": "llmapp",
                "mcp": "mcptarget",
                "mcp-target": "mcptarget",
                "ports": "portscan",
                "business": "business_logic",
                "oidc": "oauth",
                "logic": "business_logic",
            }
            normalized_active = {_scanner_aliases.get(a, a) for a in active_set}
            scanners = [
                s for s in scanners
                if s.name.lower() in normalized_active
            ]

        # Build and emit pre-scan plan estimate based on discovered surface & profile
        try:
            from .scan_plan import estimate_scan_plan, format_scan_plan_estimate
            plan = estimate_scan_plan(
                rip_report,
                cfg,
                [s.name for s in scanners],
            )
            recon.scan_plan = plan
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=format_scan_plan_estimate(plan),
                phase="Scan Plan",
            ))
        except Exception as exc:
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"Scan plan estimate notice: {exc}",
            ))

        # Hypothesis ledger + deterministic planner: rank what the surface
        # suggests, price it against budgets, and let it order execution.
        planner = getattr(self, "_planner", None)
        if planner is None:
            from .hypothesis import IntentPlanner
            planner = IntentPlanner(settings=cfg)
            self._planner = planner
        if planner.enabled:
            try:
                planner.ingest(recon, rip_report, cfg.url)
                top = planner.ledger.hypotheses[:3]
                summary = planner.ledger.summary()
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=(
                        f"Hypothesis planner: {summary['total']} hypotheses, "
                        f"~{summary['estimated_requests']} planned requests"
                        + ("; top: " + "; ".join(
                            f"{h.check_family} {h.endpoint} ({h.priority:.0f})"
                            for h in top) if top else "")
                    ),
                    phase="Hypothesis Planner",
                ))
                recon.hypothesis_ledger = planner.ledger.to_dict()
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Hypothesis planner notice: {exc}",
                ))

        remaining = list(scanners)
        while remaining:
            if planner.enabled:
                remaining = planner.order_scanners(remaining)
            scanner = remaining.pop(0)
            scanner._recon = recon
            self._pause_event.wait()
            if self._is_cancelled:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message="Audit scan aborted by operator.",
                ))
                break

            if planner.enabled:
                from .hypothesis import ACTIVE_SCANNERS
                actual_requests = len(
                    getattr(getattr(self, "_traffic_ledger", None), "rows", [])
                    or [])
                exhausted = planner.budget_exhausted(actual_requests)
                if exhausted and scanner.name.lower() in ACTIVE_SCANNERS:
                    planner.skip_scanner(scanner.name.lower(), exhausted)
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=(
                            f"Hypothesis planner wrap-up: skipping "
                            f"{scanner.name} ({exhausted})"),
                        phase="Hypothesis Planner",
                    ))
                    continue
                planner.mark_testing(scanner.name.lower())

            self._on_progress(ProgressEvent(
                event_type=EventType.PHASE_CHANGE,
                message=f"Running {scanner.name} scanner",
                phase=f"Scanning: {scanner.name}",
            ))
            try:
                with ledger_context(getattr(self, "_traffic_ledger", None), scanner.name):
                    result = scanner.scan()
                recon.scan_results.append(result)
                count = len(result.findings)
                self._on_progress(ProgressEvent(
                    event_type=EventType.SCAN_COMPLETE,
                    message=f"{scanner.name}: {count} findings ({result.critical_count} critical, {result.high_count} high)",
                ))
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Scanner error ({scanner.name}): {exc}",
                ))

            # New surface (discovery findings, technologies) can raise new
            # hypotheses; merge and re-price before choosing what runs next.
            if planner.enabled and remaining:
                try:
                    planner.ingest(recon, rip_report, cfg.url)
                    planner.resolve(recon, getattr(self, "_traffic_ledger", None))
                    recon.hypothesis_ledger = planner.ledger.to_dict()
                except Exception:
                    pass

        # Permanent / Stored XSS rescan: revisit render pages if stored-content probes were submitted
        if not self._is_cancelled:
            try:
                from .scanners.stored_xss import (
                    StoredXSSRescanner,
                    collect_stored_probes_from_results,
                )
                stored_probes = collect_stored_probes_from_results(recon.scan_results)
                if stored_probes:
                    self._on_progress(ProgressEvent(
                        event_type=EventType.PHASE_CHANGE,
                        message=f"Rescanning render pages for {len(stored_probes)} stored-XSS canary probe(s)",
                        phase="Scanning: stored_xss",
                    ))
                    rescanner = StoredXSSRescanner(
                        rip_report,
                        cfg,
                        self._on_progress,
                        probes=stored_probes,
                        recon=recon,
                    )
                    rescan_result = rescanner.scan()
                    recon.scan_results.append(rescan_result)
                    self._on_progress(ProgressEvent(
                        event_type=EventType.SCAN_COMPLETE,
                        message=(
                            f"stored_xss: {len(rescan_result.findings)} findings "
                            f"({rescan_result.metadata.get('pages_revisited', 0)} pages revisited)"
                        ),
                    ))
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Stored-XSS rescan notice: {exc}",
                ))

        # Finalize scan plan with actual requests/time per scanner family
        try:
            from .scan_plan import finalize_scan_plan, format_scan_plan_actual
            recon.scan_plan = finalize_scan_plan(
                getattr(recon, "scan_plan", None),
                recon.scan_results,
            )
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=format_scan_plan_actual(recon.scan_plan),
                phase="Scan Plan Complete",
            ))
        except Exception as exc:
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"Scan plan actuals notice: {exc}",
            ))

    def _run_external_tools(self, recon: ReconReport) -> None:
        """Detect and run external security tools."""
        self._pause_event.wait()
        if self._is_cancelled:
            return

        self._on_progress(ProgressEvent(
            event_type=EventType.PHASE_CHANGE,
            message="Detecting external security tools",
            phase="External tools",
        ))

        # Detect installed tools
        try:
            from .tools.detector import detect_all_tools
            tool_statuses = detect_all_tools()
            recon.tool_status = tool_statuses

            installed = [t for t in tool_statuses if t.installed]
            not_installed = [t for t in tool_statuses if not t.installed]

            self._on_progress(ProgressEvent(
                event_type=EventType.TOOL_PROGRESS,
                message=f"Tools detected: {len(installed)} installed, {len(not_installed)} missing",
            ))

            for t in installed:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"  ● {t.name} {t.version} — {t.path}",
                ))
            for t in not_installed:
                reason_suffix = f" ({t.reason})" if getattr(t, "reason", "") else ""
                dl_suffix = " (downloadable)" if t.installable else ""
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"  ○ {t.name} — not installed{reason_suffix}{dl_suffix}",
                ))

        except Exception as exc:
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"Tool detection error: {exc}",
            ))
            return

        if self._is_cancelled:
            return

        # Run tools
        try:
            from .tools.runner import run_all_tools

            # Collect endpoints from existing scan results
            endpoints = []
            for sr in recon.scan_results:
                for f in sr.findings:
                    if f.url and "?" in f.url and "=" in f.url:
                        endpoints.append(f.url)

            target = recon.url or self.settings.url
            tool_sig = inspect.signature(run_all_tools)
            tool_kwargs: dict[str, Any] = {
                "target": target,
                "output_dir": self.settings.output_dir,
                "endpoints": endpoints,
                "timeout": self.settings.tool_timeout,
                "progress_cb": lambda msg: self._on_progress(ProgressEvent(
                    event_type=EventType.TOOL_PROGRESS,
                    message=msg,
                )),
            }
            if "wordlist_path" in tool_sig.parameters and getattr(self.settings, "wordlist_path", ""):
                tool_kwargs["wordlist_path"] = self.settings.wordlist_path
            if "skip_zap" in tool_sig.parameters:
                tool_kwargs["skip_zap"] = (not getattr(self.settings, "enable_zap", True)) or self._zap_ran_in_session
            for opt_key, opt_val in (
                ("proxy", getattr(self.settings, "proxy", "") or ""),
                ("user_agent", getattr(self.settings, "user_agent", "") or ""),
                ("auth_cookie", getattr(self.settings, "auth_cookie", "") or ""),
                ("auth_token", getattr(self.settings, "auth_token", "") or ""),
                ("custom_headers", dict(getattr(self.settings, "custom_headers", {}) or {})),
            ):
                if opt_key in tool_sig.parameters:
                    tool_kwargs[opt_key] = opt_val

            findings, manual_cmds = run_all_tools(**tool_kwargs)
            if self._zap_ran_in_session and findings:
                findings = [f for f in findings if str(getattr(f, "category", "") or "").lower() != "zap"]

            # Add tool findings as a scan result
            if findings:
                from .models import ScanResult
                recon.scan_results.append(ScanResult(
                    scanner_name="external_tools",
                    description="Findings from external security tools (nmap, nikto, nuclei, etc.)",
                    findings=findings,
                ))

            recon.tool_commands = manual_cmds

            self._on_progress(ProgressEvent(
                event_type=EventType.TOOL_COMPLETE,
                message=f"External tools: {len(findings)} findings, {len(manual_cmds)} manual commands generated",
            ))

        except Exception as exc:
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"Tool runner error: {exc}",
            ))
