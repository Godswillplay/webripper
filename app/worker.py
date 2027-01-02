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

from . import DEFAULT_USER_AGENT
from .models import (
    RipperSettings, ProgressEvent, EventType,
    RipReport, ReconReport, Severity, resolve_output_dir,
)
from .ledger import (OutcomeMatrix, TrafficLedger, bind_finding_exchanges,
                     build_outcome_matrix, ledger_context, source_context)
from .ripper import WebRipper

# Origin-passive scanners: their surface is the origin (headers,
# cookies, TLS, WAF, tech/CVE fingerprint, DNS/port, JWT token,
# common-path and template corpora), not the seeded URL. In
# multi-target (--urls) seeded mode they run once per origin;
# per-target discovery/active scanners (endpoints, vulns, forms,
# client_discovery, cors, access, bola, ...) still run per URL.
_ORIGIN_PASSIVE_SCANNERS = frozenset({
    "headers", "cookies", "tech", "tls", "waf", "cves", "dns",
    "portscan", "paths", "templates", "jwt",
})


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

    def __init__(
        self,
        settings: RipperSettings,
        parent=None,
        *,
        auth_manager: Optional[Any] = None,
        session_store: Optional[Any] = None,
        approval_prompt: Optional[Callable[[str, str], bool]] = None,
    ):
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
        self._auth_manager = auth_manager
        self._session_store = session_store
        self._session_id: str = ""
        self._completed_families: set = set()
        self._completed_scanners: set = set()
        self._is_primary_target: bool = True
        # Wave 44: True once an executing counterfactual experiment
        # has been disposed of inside the scanner tranche (run or
        # skipped by a rail), so Phase 2.95 never re-runs it late
        # against state the active lanes may have poisoned.
        self._counterfactual_handled: bool = False
        self._approval_prompt = approval_prompt
        self._approval_gate = None
        self._imported_surface = None
        self._orchestrator = None
        self._shared_origin_dedup = False
        self._origin_passive_done: dict = {}
        self._origin_passive_skipped: dict = {}
        self._perf_cache = None
        self._last_auth_probe_at: float = 0.0
        self._skill_packs_cache: dict = {}
        self._graph_store = None
        self._lease_store = None

    def pause(self):
        """Pause worker thread execution (no-op once cancelled to avoid deadlock)."""
        with self._lock:
            if self._is_cancelled:
                return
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
        """Mark persisted session interrupted (if any) and emit cancellation event."""
        self._mark_session_status("interrupted")
        self._on_progress(ProgressEvent(
            event_type=EventType.CANCELLED,
            message="Reconnaissance mission aborted by operator.",
            phase="Aborted",
        ))

    @staticmethod
    def _counterfactual_enabled(cfg: Any) -> bool:
        return bool(
            getattr(cfg, "counterfactual", False)
            or getattr(cfg, "counterfactual_corpus_paths", None)
            or {"counterfactual", "counterfactual-authz"} & {
                str(s).strip().lower() for s in
                (getattr(cfg, "active_scanners", []) or [])})

    @staticmethod
    def _counterfactual_early(cfg: Any) -> bool:
        """Wave 44 ordering policy: an *executing* counterfactual
        experiment is scheduled inside the scanner tranche, after
        discovery/auth bootstrap and before stateful active lanes
        that can poison shared assignment/tracker state.  Dry-run
        plans and corpus-only offline bundles send no requests and
        keep the late Phase 2.95 slot with its richer surface."""
        if not getattr(cfg, "counterfactual_execute", False):
            return False
        return bool(
            getattr(cfg, "counterfactual", False)
            or {"counterfactual", "counterfactual-authz"} & {
                str(s).strip().lower() for s in
                (getattr(cfg, "active_scanners", []) or [])})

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

        # Steering directives (tighten-only) + hard HTTP budget.
        self._steering_applied = {}
        try:
            from .steering import apply_steering, load_steering
            directives = load_steering(
                getattr(self.settings, "steering_file", "") or "")
            if directives:
                self._steering_applied = apply_steering(
                    self.settings, directives)
        except Exception:
            self._steering_applied = {}
        from .http_budget import budget_from_settings, _active_budget
        self._http_budget = budget_from_settings(self.settings)
        self.settings._http_budget = self._http_budget
        self._budget_token = _active_budget.set(self._http_budget)
        if self._http_budget.enabled:
            # Uncountable request sources are disabled, not exempted:
            # external-tool subprocesses, ZAP proxying and browser
            # capture would silently break the hard cap.
            self.settings.use_external_tools = False
            self.settings.enable_zap = False
            self.settings.dynamic_capture = False

        try:
            start_time = datetime.now().isoformat()

            targets = [t.strip() for t in self.settings.multi_targets if t.strip()]
            # Seeded multi-URL mode: origin-passive work is shared
            # across same-origin targets instead of rescanned per URL.
            # The CLI loops --urls with a fresh worker per target and
            # passes one SeededRunState through settings; without
            # adopting it here the dedup/caches never engage via CLI.
            seeded_state = getattr(self.settings, "_seeded_run_state", None)
            self._shared_origin_dedup = seeded_state is not None or \
                len(targets) > 1 or bool(
                    getattr(self.settings, "url", "")
                    and targets
                    and self.settings.url not in targets)
            # Seeded request economy: shared crawl/surface/candidate
            # caches across same-origin seeded URLs (opt-out flag).
            self._perf_cache = None
            if self._shared_origin_dedup and getattr(
                    self.settings, "seeded_perf_cache", True):
                from .perf_cache import SeededPerfCache
                if seeded_state is not None:
                    if seeded_state.perf_cache is None:
                        seeded_state.perf_cache = SeededPerfCache()
                    self._perf_cache = seeded_state.perf_cache
                else:
                    self._perf_cache = SeededPerfCache()
            if seeded_state is not None:
                self._origin_passive_done = \
                    seeded_state.origin_passive_done
                self._origin_passive_skipped = \
                    seeded_state.origin_passive_skipped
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

            # Approval gate + imported traffic surface (HAR / raw requests)
            from .approvals import ApprovalGate
            self._approval_gate = ApprovalGate(
                getattr(self.settings, "approval_policy", "") or None,
                prompt_fn=self._approval_prompt,
                decider=getattr(self.settings, "approval_decider", "operator"),
            )
            # Live specialist lanes share this gate so their active-probe
            # decisions land in the report's approval_gates section.
            self.settings._approval_gate = self._approval_gate
            self.settings._approval_prompt = self._approval_prompt
            import_files = list(getattr(self.settings, "import_files", []) or [])
            if import_files:
                try:
                    from .traffic_import import import_traffic_files
                    self._imported_surface = import_traffic_files(import_files)
                    summary = self._imported_surface.summary()
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=(
                            f"Imported traffic: {summary['exchanges']} exchange(s), "
                            f"{summary['endpoints']} endpoint(s) from "
                            f"{len(import_files)} file(s)"),
                    ))
                    for err in summary["errors"]:
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"Import notice: {err}"))
                except Exception as exc:
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=f"Traffic import notice: {exc}"))

            # Initialize optional auth context manager and resumable session store
            self._init_auth_manager()
            self._init_session_store(targets[0])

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
            # Specialist lanes + leased objectives + dual graph.  Each is
            # independent: a store failure must not break scanning.
            try:
                from .graphs import DualGraphStore
                self._graph_store = DualGraphStore(
                    getattr(self.settings, "graph_db_path", "") or ":memory:")
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Graph store notice: {exc}"))
            try:
                from .task_leases import TaskLeaseStore
                self._lease_store = TaskLeaseStore(
                    getattr(self.settings, "lease_db_path", "") or ":memory:")
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Lease store notice: {exc}"))
            try:
                from .specialists import SpecialistOrchestrator
                self._orchestrator = SpecialistOrchestrator(
                    settings=self.settings, lease_store=self._lease_store)
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Specialist orchestrator notice: {exc}"))

            for i, target_url in enumerate(targets):
                if i > 0:
                    exhausted = self._http_budget.exhausted() \
                        if getattr(self, "_http_budget", None) else ""
                    if exhausted:
                        if self._perf_cache is not None:
                            self._perf_cache.stats[
                                "budget_early_terminations"] += 1
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=(
                                f"Hard budget {exhausted}: stopping "
                                f"before seeded target {i + 1}/"
                                f"{len(targets)} ({target_url}); "
                                f"finalizing partial report"),
                            phase="Budget",
                        ))
                        break
                if self._is_cancelled:
                    self._mark_session_status("interrupted")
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

                # Apply active auth context credentials and probe session validity
                if self._auth_manager and self._auth_manager.active:
                    try:
                        self._auth_manager.active.apply_to_settings(target_settings)
                        self._ensure_auth_valid(target_settings, force=True)
                    except Exception as auth_err:
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"Auth context notice: {auth_err}",
                        ))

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
                    # Phase 1: Crawl (or restore persisted surface on --resume)
                    rip_report = None
                    resumed_surface = False
                    if (
                        self._session_store is not None
                        and self._session_id
                        and getattr(self.settings, "resume_session", False)
                        and i == 0
                    ):
                        saved_surface = self._session_store.load_surface(self._session_id)
                        if saved_surface and saved_surface.pages_crawled > 0:
                            rip_report = saved_surface
                            resumed_surface = True
                            self._on_progress(ProgressEvent(
                                event_type=EventType.LOG,
                                message=(
                                    f"Resuming session '{self._session_id}': restored {saved_surface.pages_crawled} "
                                    f"page(s), {len(saved_surface.files)} file(s), "
                                    f"{len(self._completed_families)} completed family(ies)."
                                ),
                            ))
                            prev_results = self._session_store.load_scan_results(self._session_id)
                            if prev_results:
                                recon.scan_results.extend(prev_results)

                    # Seeded shared crawl: reuse the first crawl of this
                    # origin+auth; a seeded URL outside that surface gets
                    # a depth-1 mini-crawl merged into it, not a full
                    # origin re-crawl per seeded URL.
                    shared_surface = False
                    mini_surface_key = None
                    crawl_delta = None  # (pages, downloaded, failed, size)
                    crawl_settings = target_settings
                    perf = getattr(self, "_perf_cache", None)
                    if perf is not None and not resumed_surface:
                        from .perf_cache import auth_fingerprint, origin_of
                        crawl_key = (origin_of(target_url),
                                     auth_fingerprint(target_settings))
                        cached_surface = perf.crawl_surfaces.get(crawl_key)
                        if cached_surface is not None:
                            surface_urls = {
                                (getattr(f, "url", "") or "").split("#")[0]
                                for f in cached_surface.files or []}
                            surface_urls.update(
                                (p or "").split("#")[0]
                                for p in cached_surface.pages or [])
                            seeded_norm = target_url.split("#")[0]
                            if seeded_norm in surface_urls or \
                                    seeded_norm.rstrip("/") in {
                                        u.rstrip("/")
                                        for u in surface_urls}:
                                rip_report = self._surface_copy(
                                    cached_surface, target_url)
                                shared_surface = True
                                crawl_delta = (0, 0, 0, 0)
                                perf.stats["crawl_reused"] += 1
                                self._on_progress(ProgressEvent(
                                    event_type=EventType.LOG,
                                    message=(
                                        "Seeded cache: reusing shared "
                                        f"crawl surface for {target_url} "
                                        f"({len(rip_report.files)} files)"),
                                ))
                            else:
                                mini_surface_key = crawl_key
                                import copy as _copy
                                crawl_settings = _copy.deepcopy(
                                    target_settings)
                                crawl_settings.depth = 1
                                crawl_settings.dynamic_capture = False
                                crawl_settings._perf_known_urls = \
                                    set(surface_urls)
                                perf.stats["crawl_mini"] += 1
                                self._on_progress(ProgressEvent(
                                    event_type=EventType.LOG,
                                    message=(
                                        "Seeded cache: mini-crawl of new "
                                        f"seeded URL {target_url} into "
                                        "shared surface"),
                                ))
                    if not resumed_surface and not shared_surface:
                        with self._lock:
                            if self._is_cancelled:
                                self._mark_session_status("interrupted")
                                self._emit_cancelled()
                                return
                            self._ripper = WebRipper(
                                settings=crawl_settings,
                                progress_callback=self._on_progress,
                            )
                            if self._is_cancelled:
                                self._ripper.cancel()
                                self._mark_session_status("interrupted")
                                self._emit_cancelled()
                                return

                        if self._approval_gate is not None and not self._approval_gate.check("crawler"):
                            self._on_progress(ProgressEvent(
                                event_type=EventType.LOG,
                                message="Approval gate denied crawler (active-probe); "
                                        "continuing with imported surface only."))
                            rip_report = RipReport(url=target_url)
                        else:
                            with ledger_context(self._traffic_ledger, "crawler"):
                                rip_report = loop.run_until_complete(self._ripper.run())
                        with self._lock:
                            finished_ripper = self._ripper
                            self._ripper = None
                        if self._session_store is not None and self._session_id and rip_report:
                            try:
                                self._session_store.save_surface(self._session_id, rip_report)
                                if finished_ripper is not None and hasattr(finished_ripper, "get_crawl_ledger"):
                                    self._session_store.save_ledger(
                                        self._session_id,
                                        "crawl",
                                        finished_ripper.get_crawl_ledger(),
                                    )
                            except Exception as sess_err:
                                self._on_progress(ProgressEvent(
                                    event_type=EventType.LOG,
                                    message=f"Session persist notice: {sess_err}",
                                ))

                    # Record/merge the shared crawl surface for later
                    # seeded URLs of this origin+auth. Unreachable or
                    # blocked surfaces are never cached (a later seeded
                    # URL may still be reachable).
                    if perf is not None and rip_report is not None and \
                            not shared_surface and not resumed_surface:
                        from .perf_cache import auth_fingerprint, origin_of
                        crawl_key = mini_surface_key or (
                            origin_of(target_url),
                            auth_fingerprint(target_settings))
                        reachable_surface = (
                            not getattr(rip_report, "unreachable", False)
                            and (rip_report.pages_crawled > 0
                                 or rip_report.files))
                        crawl_delta = (
                            rip_report.pages_crawled,
                            rip_report.total_downloaded,
                            rip_report.total_failed,
                            rip_report.total_size)
                        if mini_surface_key is not None:
                            cached_surface = perf.crawl_surfaces.get(
                                mini_surface_key)
                            if cached_surface is not None and \
                                    reachable_surface:
                                self._merge_into_surface(
                                    cached_surface, rip_report)
                                cached_surface.pages_crawled += \
                                    crawl_delta[0]
                                cached_surface.total_downloaded += \
                                    crawl_delta[1]
                                cached_surface.total_failed += \
                                    crawl_delta[2]
                                cached_surface.total_size += \
                                    crawl_delta[3]
                                rip_report = self._surface_copy(
                                    cached_surface, target_url)
                        elif reachable_surface:
                            perf.crawl_surfaces[crawl_key] = \
                                self._surface_copy(rip_report, target_url)
                            perf.stats["crawl_full"] += 1

                    if self._is_cancelled:
                        self._mark_session_status("interrupted")
                        self._emit_cancelled()
                        return

                    self._pause_event.wait()

                    # Imported traffic feeds discovery regardless of crawl outcome
                    if self._imported_surface is not None and rip_report is not None:
                        try:
                            added = self._imported_surface.merge_into_rip_report(rip_report)
                            if not getattr(self, "_import_recorded", False):
                                self._imported_surface.record_into_ledger(self._traffic_ledger)
                                self._import_recorded = True
                            if added:
                                self._on_progress(ProgressEvent(
                                    event_type=EventType.LOG,
                                    message=f"Imported surface merged: {added} captured request(s)"))
                        except Exception as exc:
                            self._on_progress(ProgressEvent(
                                event_type=EventType.LOG,
                                message=f"Imported surface merge notice: {exc}"))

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
                        if perf is not None:
                            # Shared surface: merge only what is new so
                            # counts/files do not multiply per seeded URL.
                            self._merge_into_surface(
                                recon.rip_report, rip_report)
                            recon.rip_report.errors.extend(
                                e for e in rip_report.errors
                                if e not in recon.rip_report.errors)
                            if crawl_delta is not None:
                                recon.rip_report.pages_crawled += \
                                    crawl_delta[0]
                                recon.rip_report.total_downloaded += \
                                    crawl_delta[1]
                                recon.rip_report.total_failed += \
                                    crawl_delta[2]
                                recon.rip_report.total_size += \
                                    crawl_delta[3]
                        else:
                            recon.rip_report.files.extend(rip_report.files)
                            recon.rip_report.captured_requests.extend(rip_report.captured_requests)
                            recon.rip_report.pages.extend(rip_report.pages)
                            recon.rip_report.errors.extend(rip_report.errors)
                            recon.rip_report.pages_crawled += rip_report.pages_crawled
                            recon.rip_report.total_downloaded += rip_report.total_downloaded
                            recon.rip_report.total_failed += rip_report.total_failed
                            recon.rip_report.total_size += rip_report.total_size

                    if target_unreachable and self._imported_surface is not None \
                            and self._imported_surface.exchanges:
                        target_unreachable = False
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message="Target crawl unreachable; scanning imported surface only."))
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

                    # Phase 1.5: Match Markdown skill packs to discovered surface
                    matched_packs_summary = self._apply_skill_packs(rip_report, target_settings)

                    # Phase 2: Run scanners for this target with target_settings
                    self._is_primary_target = (i == 0)
                    try:
                        self._run_scanners(recon, rip_report, target_settings)
                    finally:
                        self._is_primary_target = True
                    if matched_packs_summary and isinstance(recon.scan_plan, dict):
                        recon.scan_plan["skill_packs"] = matched_packs_summary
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
                self._mark_session_status("completed" if any_http_block else "unreachable")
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
                if self._approval_gate is not None and not self._approval_gate.check("validator"):
                    raise PermissionError("approval gate denied validator (active-probe)")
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
                        collapse_identical_content_scan_results,
                        collapse_systemic_scan_results,
                        deduplicate_bfla_exposure_duplicates,
                        deduplicate_scan_results,
                        DuplicateRiskScorer,
                    )
                    scorer = DuplicateRiskScorer()
                    # Identical content findings (same inline-script
                    # sink / secret value on every crawled page)
                    # collapse to one with count + URL sample first,
                    # so SimHash clustering sees representatives only.
                    collapse_identical_content_scan_results(
                        recon.scan_results)
                    for sr in recon.scan_results:
                        if sr.findings:
                            sr.findings = cluster_findings(sr.findings)
                    # Cross-scanner deduplication for security-header/cookie findings (same URL+issue)
                    deduplicate_scan_results(recon.scan_results)
                    # Systemic collapse: same header/cookie issue across many URLs -> one finding
                    collapse_systemic_scan_results(recon.scan_results)
                    # BFLA duplicates of an exposure finding (bare /metrics,
                    # username segment) are severity inflation, not a
                    # second finding.
                    deduplicate_bfla_exposure_duplicates(recon.scan_results)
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

            # Phase 2.9: Stateful chain executor (opt-in, dry-run
            # default): leaked creds -> login -> authenticated
            # re-crawl -> authz intents, state carried between steps.
            if getattr(self.settings, "chain_executor", False):
                try:
                    from .chain_executor import (chain_scan_result,
                                                 run_chain_executor)
                    with ledger_context(
                            getattr(self, "_traffic_ledger", None),
                            "chain_executor"):
                        chain_result = run_chain_executor(
                            recon, self.settings,
                            approval_gate=self._approval_gate)
                    recon.scan_results.append(
                        chain_scan_result(chain_result))
                    recon.chain_execution = {
                        k: v for k, v in chain_result.items()
                        if k != "findings"}
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=(
                            "Chain executor verdict: "
                            f"{chain_result.get('verdict')} "
                            f"({chain_result.get('requests_sent', 0)} "
                            "requests)"),
                        phase="Chain Executor"))
                    planner = getattr(self, "_planner", None)
                    if planner is not None and planner.enabled:
                        planner.ingest(recon, recon.rip_report,
                                       effective_url)
                        planner.resolve(
                            recon, getattr(self, "_traffic_ledger", None))
                        recon.hypothesis_ledger = planner.ledger.to_dict()
                except Exception as exc:
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=f"Chain executor notice: {exc}",
                        phase="Chain Executor"))

            # Phase 2.95: Twin-calibrated counterfactual authorization
            # experiments (opt-in, dry-run default): manufactured ground
            # truth over a disposable identity universe, cheapest
            # decisive adaptive probe tree behind rails.  Wave 44:
            # executing experiments already ran inside the scanner
            # tranche (before stateful lanes could poison shared
            # tracker state); this late slot remains for dry-run /
            # corpus-only runs and primary-target-unreachable cases.
            if not getattr(self, "_counterfactual_handled", False) \
                    and self._counterfactual_enabled(self.settings):
                try:
                    from .counterfactual import (
                        add_counterfactual_hypotheses,
                        counterfactual_scan_result, run_counterfactual)
                    with ledger_context(
                            getattr(self, "_traffic_ledger", None),
                            "counterfactual"):
                        cf_result = run_counterfactual(
                            recon, self.settings,
                            approval_gate=self._approval_gate)
                    recon.scan_results.append(
                        counterfactual_scan_result(cf_result))
                    recon.counterfactual_experiments = {
                        k: v for k, v in cf_result.items()
                        if k != "findings"}
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=(
                            "Counterfactual experiments: "
                            f"{cf_result['summary'].get('outcomes', {})} "
                            f"({cf_result['summary'].get('requests_sent', 0)} "
                            "requests)"),
                        phase="Counterfactual"))
                    planner = getattr(self, "_planner", None)
                    if planner is not None and planner.enabled:
                        add_counterfactual_hypotheses(planner, cf_result)
                        planner.ingest(recon, recon.rip_report,
                                       effective_url)
                        planner.resolve(
                            recon, getattr(self, "_traffic_ledger", None))
                        recon.hypothesis_ledger = planner.ledger.to_dict()
                except Exception as exc:
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=f"Counterfactual notice: {exc}",
                        phase="Counterfactual"))

            # Phase 3: Detect and run external tools
            if self.settings.use_external_tools and self.settings.profile != "quick":
                self._run_external_tools(recon)

            if self._is_cancelled:
                self._emit_cancelled()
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
                if chains and not getattr(recon, "unreachable", False) and \
                        (self._approval_gate is None or self._approval_gate.check("chains")):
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
                            cleaned_cookies = []
                            for p in cookie_parts:
                                cp = (p or "").strip()
                                if cp.lower().startswith("cookie:"):
                                    cp = cp.split(":", 1)[1].strip()
                                cp = cp.rstrip(";").strip()
                                if cp:
                                    cleaned_cookies.append(cp)
                            if cleaned_cookies:
                                chain_headers["Cookie"] = "; ".join(cleaned_cookies)
                        if getattr(self.settings, "auth_token", "") and not any(k.lower() == "authorization" for k in chain_headers):
                            tok = self.settings.auth_token.strip()
                            chain_headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
                        ua_val = (getattr(self.settings, "user_agent", "") or "").strip()
                        if ua_val and ua_val.lower() != DEFAULT_USER_AGENT.lower() and not any(k.lower() == "user-agent" for k in chain_headers):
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
                        with ledger_context(getattr(self, "_traffic_ledger", None), "chains"):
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
                self._emit_cancelled()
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
                self._emit_cancelled()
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

            self._mark_session_status("completed")
            self.report = recon
            self.finished.emit(recon)

        except Exception as e:
            self._mark_session_status("failed", last_error=str(e))
            tb = traceback.format_exc()
            self.error.emit(f"{e}\n\n{tb}")

        finally:
            try:
                from .http_budget import _active_budget
                _active_budget.reset(self._budget_token)
            except Exception:
                pass
            with self._lock:
                self._ripper = None
            for store_attr in ("_graph_store", "_lease_store"):
                store = getattr(self, store_attr, None)
                if store is not None and hasattr(store, "close"):
                    try:
                        store.close()
                    except Exception:
                        pass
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

    @staticmethod
    def _surface_copy(surface: RipReport, url: str) -> RipReport:
        """Copy of a shared crawl surface retargeted at a seeded URL."""
        return RipReport(
            url=url,
            start_time=surface.start_time,
            end_time=surface.end_time,
            settings=dict(surface.settings or {}),
            files=list(surface.files or []),
            total_downloaded=surface.total_downloaded,
            total_failed=surface.total_failed,
            total_size=surface.total_size,
            pages_crawled=surface.pages_crawled,
            pages=list(surface.pages or []),
            errors=list(surface.errors or []),
            captured_requests=list(surface.captured_requests or []),
            unreachable=False,
        )

    @staticmethod
    def _merge_into_surface(surface: RipReport,
                            extra: RipReport) -> None:
        """Merge a mini-crawl into the shared surface, deduped by URL."""
        known_files = {(getattr(f, "url", ""), getattr(f, "status", 0))
                       for f in surface.files or []}
        for f in extra.files or []:
            key = (getattr(f, "url", ""), getattr(f, "status", 0))
            if key not in known_files:
                known_files.add(key)
                surface.files.append(f)
        known_pages = set(surface.pages or [])
        for page in extra.pages or []:
            if page not in known_pages:
                known_pages.add(page)
                surface.pages.append(page)
        known_captured = {
            (str(r.get("method", "GET")), str(r.get("url", "")))
            if isinstance(r, dict) else
            (str(getattr(r, "method", "GET")), str(getattr(r, "url", "")))
            for r in surface.captured_requests or []}
        for req in extra.captured_requests or []:
            key = (str(req.get("method", "GET")), str(req.get("url", ""))) \
                if isinstance(req, dict) else \
                (str(getattr(req, "method", "GET")),
                 str(getattr(req, "url", "")))
            if key not in known_captured:
                known_captured.add(key)
                surface.captured_requests.append(req)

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
            _cf_outcomes = {"confirmed": "finding",
                            "refuted": "tested-clean",
                            "inconclusive": "inconclusive",
                            "denied": "inconclusive",
                            "planned": "skipped"}
            for _exp in (getattr(recon, "counterfactual_experiments", {})
                         or {}).get("experiments") or []:
                _spec = _exp.get("spec") or {}
                _primary = next(
                    (o for o in _spec.get("objects") or []
                     if o.get("label") == _spec.get("primary_object")), None)
                if _primary and _exp.get("outcome") in _cf_outcomes:
                    matrix.record(
                        _primary.get("url", ""), "counterfactual-authz",
                        _cf_outcomes[_exp["outcome"]],
                        reason=str(_exp.get("reason", ""))[:256],
                        exchange_ids=[o.get("exchange_id", "")
                                      for o in _exp.get("observations") or []
                                      if o.get("exchange_id")])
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
            perf = getattr(self, "_perf_cache", None)
            if perf is not None:
                recon.seeded_perf = perf.to_dict()
            elif getattr(self, "_shared_origin_dedup", False):
                recon.seeded_perf = {"enabled": False}
        except Exception as exc:
            _notice("seeded perf", exc)
        try:
            budget = getattr(self, "_http_budget", None)
            if budget is not None:
                recon.http_budget = budget.to_dict()
                if getattr(self, "_steering_applied", None):
                    recon.http_budget["steering_applied"] = \
                        self._steering_applied
        except Exception as exc:
            _notice("http budget", exc)
        try:
            recon.coverage_ledger = matrix.to_dict()
        except Exception as exc:
            _notice("coverage ledger", exc)
        # White-box lane may not have run when every target was unreachable;
        # static candidates must still enter the reconciliation queue.
        try:
            source_dir = (getattr(self.settings, "whitebox_source_dir", "") or "").strip()
            has_whitebox = any(
                str(getattr(sr, "scanner_name", "")).lower() == "whitebox"
                for sr in recon.scan_results)
            if source_dir and not has_whitebox:
                from .whitebox import WhiteBoxScanner
                scanner = WhiteBoxScanner(
                    getattr(recon, "rip_report", None) or RipReport(url=recon.url),
                    self.settings, self._on_progress)
                recon.scan_results.append(scanner.scan())
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "whitebox":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    recon.whitebox = {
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
                    break
        except Exception as exc:
            _notice("white-box lane", exc)
        try:
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "container_k8s":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    recon.container_k8s = {
                        "source": meta.get("source", ""),
                        "files_examined": meta.get("files_examined", 0),
                        "skipped_files": meta.get("skipped_files", 0),
                        "truncated": meta.get("truncated", False),
                        "errors": meta.get("errors", []),
                        "summary": meta.get("summary", {}),
                        "live": meta.get("live", {}),
                    }
                    break
        except Exception as exc:
            _notice("container/k8s lane", exc)
        try:
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "iot_ot":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    recon.iot_ot = {
                        "summary": meta.get("summary", {}),
                        "sources": meta.get("sources", []),
                        "errors": meta.get("errors", []),
                        "components": meta.get("components", []),
                        "upnp_services": meta.get("upnp_services", []),
                    }
                    break
        except Exception as exc:
            _notice("iot/ot lane", exc)
        try:
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "osint_defense":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    recon.osint_defense = {
                        "summary": meta.get("summary", {}),
                        "lookalikes": meta.get("lookalikes", []),
                        "email_auth": meta.get("email_auth", {}),
                        "exposure": meta.get("exposure", {}),
                        "sources": meta.get("sources", []),
                        "errors": meta.get("errors", []),
                        "live": meta.get("live", {}),
                    }
                    break
        except Exception as exc:
            _notice("osint defense lane", exc)
        try:
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "physical":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    if meta.get("summary"):
                        recon.physical = {
                            "summary": meta.get("summary", {}),
                            "sources": meta.get("sources", []),
                            "errors": meta.get("errors", []),
                        }
                    break
        except Exception as exc:
            _notice("physical lane", exc)
        try:
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "privacy":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    if meta.get("summary"):
                        recon.privacy = {
                            "summary": meta.get("summary", {}),
                            "sources": meta.get("sources", []),
                            "errors": meta.get("errors", []),
                        }
                    break
        except Exception as exc:
            _notice("privacy lane", exc)
        try:
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "web3":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    if meta.get("summary"):
                        recon.web3 = {
                            "summary": meta.get("summary", {}),
                            "sources": meta.get("sources", []),
                            "errors": meta.get("errors", []),
                        }
                    break
        except Exception as exc:
            _notice("web3 lane", exc)
        try:
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "database":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    if meta.get("summary"):
                        recon.database = {
                            "summary": meta.get("summary", {}),
                            "sources": meta.get("sources", []),
                            "errors": meta.get("errors", []),
                        }
                    break
        except Exception as exc:
            _notice("database lane", exc)
        try:
            for sr in recon.scan_results:
                if str(getattr(sr, "scanner_name", "")).lower() == "email_security":
                    meta = sr.metadata if isinstance(sr.metadata, dict) else {}
                    if meta.get("summary") or meta.get("live"):
                        recon.email_security = {
                            "summary": meta.get("summary", {}),
                            "mail_auth": meta.get("mail_auth", {}),
                            "sources": meta.get("sources", []),
                            "errors": meta.get("errors", []),
                            "live": meta.get("live", {}),
                        }
                    break
        except Exception as exc:
            _notice("email security lane", exc)
        # Wave 1 lanes: registry-driven section fill (only when empty,
        # so dedicated blocks above keep their richer shapes).
        try:
            from .specialist_registry import SPECIALIST_MODULES
            for _m in SPECIALIST_MODULES:
                if getattr(recon, _m.report_field, None):
                    continue
                for sr in recon.scan_results:
                    if str(getattr(sr, "scanner_name", "")).lower() in \
                            _m.scanner_names:
                        meta = sr.metadata if isinstance(
                            sr.metadata, dict) else {}
                        if meta.get("summary"):
                            setattr(recon, _m.report_field, {
                                "summary": meta.get("summary", {}),
                                "sources": meta.get("sources", []),
                                "errors": meta.get("errors", []),
                            })
                        break
        except Exception as exc:
            _notice("wave1 specialist lanes", exc)
        # Scan-plan actuals are first finalized after the scanner phase,
        # but validation / chain verification / external tools send more
        # traffic afterwards.  Re-reconcile against the full ledger so
        # the report total matches recorded exchanges.
        try:
            from .scan_plan import finalize_scan_plan
            recon.scan_plan = finalize_scan_plan(
                getattr(recon, "scan_plan", None),
                recon.scan_results,
                traffic_rows=getattr(ledger, "rows", []) or [],
                ledger_dropped=getattr(ledger, "dropped", 0) or 0,
            )
        except Exception as exc:
            _notice("scan plan reconciliation", exc)
        # Universal toolkit lanes (redteam/audit/simulate): proof is a
        # feature, not a limiter -- tiers reported as-is.
        try:
            from .universal import run_universal_lanes
            recon.mode = str(getattr(self.settings, "mode", "scanner") or "scanner")
            universal = {} if getattr(recon, "universal", None) else run_universal_lanes(
                self.settings,
                approval_gate=getattr(self, "_approval_gate", None))
            if universal:
                recon.scan_results.extend(universal.pop("scan_results", []))
                recon.universal = universal
            for _sr in recon.scan_results:
                if _sr.scanner_name == "forensics" and isinstance(
                        _sr.metadata, dict) and _sr.metadata.get("summary"):
                    recon.forensics = {
                        "summary": _sr.metadata.get("summary", {}),
                        "iocs": _sr.metadata.get("iocs", []),
                        "timeline": _sr.metadata.get("timeline", {}),
                        "sources": _sr.metadata.get("sources", []),
                        "errors": _sr.metadata.get("errors", []),
                    }
                if _sr.scanner_name == "wireless" and isinstance(
                        _sr.metadata, dict) and _sr.metadata.get("summary"):
                    recon.wireless = {
                        "summary": _sr.metadata.get("summary", {}),
                        "access_points": _sr.metadata.get("access_points", []),
                        "bluetooth_devices": _sr.metadata.get(
                            "bluetooth_devices", []),
                        "sources": _sr.metadata.get("sources", []),
                        "errors": _sr.metadata.get("errors", []),
                    }
        except Exception as exc:
            _notice("universal lanes", exc)
        # Specialist report sections + coverage from the unified registry:
        # fill any lane section the hand-written blocks above did not
        # populate (cloud/mobile/network_ad/crypto_tls/supply_chain were
        # never populated in worker runs), then stamp ran/skipped/no-input
        # coverage for every lane.
        try:
            from .specialist_registry import (
                SPECIALIST_MODULES, build_specialist_coverage)
            for _m in SPECIALIST_MODULES:
                if getattr(recon, _m.report_field, None):
                    continue
                for _sr in recon.scan_results:
                    if str(getattr(_sr, "scanner_name", "")).lower() \
                            in _m.scanner_names:
                        _meta = _sr.metadata if isinstance(
                            _sr.metadata, dict) else {}
                        if _meta.get("enabled") is False:
                            break
                        setattr(recon, _m.report_field, {
                            k: v for k, v in _meta.items()
                            if k not in ("enabled", "sbom_cyclonedx",
                                         "sbom_spdx")
                        } or {"summary": {"findings": len(_sr.findings)}})
                        break
            recon.specialist_coverage = build_specialist_coverage(
                recon, settings=self.settings)
        except Exception as exc:
            _notice("specialist coverage", exc)
        try:
            from .candidates import build_candidate_queue
            recon.candidate_queue = build_candidate_queue(
                recon, scan_complete=not self._is_cancelled)
        except Exception as exc:
            _notice("candidate queue", exc)
        try:
            from .noise import noise_summary
            recon.noise_profile = noise_summary(self.settings)
        except Exception as exc:
            _notice("noise profile", exc)
        try:
            gate = getattr(self, "_approval_gate", None)
            if gate is not None:
                recon.approval_gates = gate.to_dict()
        except Exception as exc:
            _notice("approval gates", exc)
        try:
            imported = getattr(self, "_imported_surface", None)
            if imported is not None:
                recon.imported_surface = imported.to_dict()
        except Exception as exc:
            _notice("imported surface", exc)
        # Specialist orchestration + leases: cancel objectives that never
        # ran so the queue reaches a terminal, resumable state, then
        # record lane budgets/outcomes and the lease ledger.
        orchestrator = getattr(self, "_orchestrator", None)
        if orchestrator is not None and orchestrator.enabled:
            try:
                if planner is not None and planner.enabled:
                    orchestrator.dispatch(
                        planner.ledger.hypotheses, target_url=recon.url,
                        voi_planner=getattr(planner, "voi", None))
                orchestrator.cancel_unfinished(
                    "cancelled" if self._is_cancelled else "scan complete")
                # Late objectives (generated from findings) are now
                # assigned; re-tag findings so lane/objective/proof-gate
                # metadata matches the final ledger state.
                orchestrator.retag_findings(recon)
            except Exception as exc:
                _notice("specialist wrap-up", exc)
            try:
                recon.specialist_orchestration = orchestrator.to_dict(
                    getattr(ledger, "rows", []) or [])
            except Exception as exc:
                _notice("specialist orchestration", exc)
        lease_store = getattr(self, "_lease_store", None)
        if lease_store is not None:
            try:
                recon.task_leases = lease_store.to_dict()
            except Exception as exc:
                _notice("task leases", exc)
        # Dual graph: assets + exploration objectives anchored to them,
        # coverage computed from the graph itself.
        graph_store = getattr(self, "_graph_store", None)
        if graph_store is not None:
            try:
                hypotheses = planner.ledger.hypotheses \
                    if planner is not None and planner.enabled else []
                graph_store.ingest_recon(
                    recon, traffic_ledger=ledger, hypotheses=hypotheses)
                recon.asset_graph = graph_store.to_dict()
            except Exception as exc:
                _notice("asset graph", exc)

    def _on_progress(self, event: ProgressEvent):
        """Forward progress events from the ripper to callback signals."""
        self.progress.emit(event)

    def _init_auth_manager(self) -> None:
        """Initialize AuthContextManager from settings when not already injected."""
        if self._auth_manager is not None:
            return
        ctx_file = (getattr(self.settings, "auth_contexts_file", "") or "").strip()
        browser_session = (getattr(self.settings, "browser_session_file", "") or "").strip()
        probe_url = (getattr(self.settings, "auth_probe_url", "") or "").strip()
        probe_marker = (getattr(self.settings, "auth_probe_marker", "") or "").strip()
        active_name = (getattr(self.settings, "auth_context_name", "") or "").strip()
        if not ctx_file and not probe_url and not browser_session:
            return
        try:
            from .auth_context import AuthContext, AuthContextManager, load_auth_contexts_file
            if ctx_file or browser_session:
                contexts = load_auth_contexts_file(ctx_file) if ctx_file else {}
                self._auth_manager = AuthContextManager(
                    contexts, active_name=active_name if active_name in contexts else "")
                if browser_session:
                    from .browser_session import (
                        load_browser_session_file, register_imported_session)
                    imported = load_browser_session_file(
                        browser_session,
                        probe_url=probe_url,
                        probe_marker=probe_marker,
                    )
                    register_imported_session(
                        self._auth_manager, imported,
                        activate=not active_name)
                    if active_name and self._auth_manager.get(active_name):
                        self._auth_manager.set_active(active_name)
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=(
                            "Imported browser session: "
                            f"{len(imported.cookie_names)} cookie(s) across "
                            f"{len(imported.domains)} domain(s), "
                            f"{len(imported.expired_names)} expired dropped "
                            "(values redacted)."
                        ),
                    ))
            elif probe_url:
                name = active_name or "default"
                auth_cookie = getattr(self.settings, "auth_cookie", "") or getattr(self.settings, "custom_cookies", "") or ""
                auth_token = getattr(self.settings, "auth_token", "") or ""
                custom_hdrs = dict(getattr(self.settings, "custom_headers", {}) or {})
                if auth_cookie:
                    auth_type = "cookie"
                elif auth_token:
                    auth_type = "bearer"
                elif custom_hdrs:
                    auth_type = "header"
                else:
                    auth_type = "none"
                ctx = AuthContext(
                    name=name,
                    auth_type=auth_type,
                    cookies=auth_cookie,
                    headers=custom_hdrs,
                    token=auth_token,
                    probe_url=probe_url,
                    probe_marker=probe_marker,
                )
                self._auth_manager = AuthContextManager({name: ctx}, active_name=name)
        except Exception as exc:
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"Auth context initialization notice: {exc}",
            ))

    def _ensure_auth_valid(self, target_settings: RipperSettings,
                           force: bool = False) -> None:
        """Probe active auth context and re-apply refreshed credentials if re-authenticated.

        Scanner-loop probes are throttled to one per 10s (a probe per
        scanner per seeded URL is pure request waste); the per-target
        probe is forced so session death between seeded URLs is caught.
        """
        if not self._auth_manager or not self._auth_manager.active:
            return
        active = self._auth_manager.active
        if not active.probe_url:
            return
        import time as _time
        now = _time.monotonic()
        if not force and now - getattr(
                self, "_last_auth_probe_at", 0.0) < 10.0:
            if getattr(self, "_perf_cache", None) is not None:
                self._perf_cache.stats["auth_probe_skipped"] += 1
            return
        self._last_auth_probe_at = now
        with ledger_context(getattr(self, "_traffic_ledger", None), "auth"):
            is_valid, reauthed = self._auth_manager.ensure_valid(
                active.name,
                timeout=max(5.0, float(getattr(target_settings, "timeout", 10) or 10)),
            )
        if reauthed and is_valid:
            active.apply_to_settings(target_settings)
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"Auth context '{active.name}' expired and was re-authenticated automatically.",
            ))
        elif not is_valid:
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"[!] Auth context '{active.name}' session probe failed (continuing with current context).",
            ))
        if self._session_store is not None and self._session_id:
            try:
                self._session_store.save_ledger(
                    self._session_id,
                    "auth_events",
                    self._auth_manager.to_summary().get("events", []),
                )
            except Exception:
                pass

    def _init_session_store(self, primary_target: str) -> None:
        """Initialize SQLite session store if configured or injected."""
        db_path = (getattr(self.settings, "session_db", "") or "").strip()
        resume = bool(getattr(self.settings, "resume_session", False))
        explicit_id = (getattr(self.settings, "session_id", "") or "").strip()
        if self._session_store is None:
            if not db_path and not resume and not explicit_id:
                return
            if not db_path:
                out_dir = resolve_output_dir(getattr(self.settings, "output_dir", ""))
                db_path = os.path.join(out_dir, "webripper_session.db")
            from .session_store import ScanSessionStore
            self._session_store = ScanSessionStore(db_path)

        from .session_store import compute_session_id
        self._session_id = explicit_id or compute_session_id(primary_target, getattr(self.settings, "profile", "standard"))
        self._session_store.create_or_load(
            self._session_id,
            primary_target,
            profile=getattr(self.settings, "profile", "standard"),
            settings_dict=self.settings.to_dict(),
        )
        if resume:
            self._completed_families = self._session_store.get_completed_families(self._session_id)
            self._completed_scanners = self._session_store.get_completed_scanners(self._session_id)
        else:
            self._completed_families = set()
            self._completed_scanners = set()

    def _mark_session_status(self, status: str, last_error: str = "") -> None:
        if self._session_store is not None and self._session_id:
            try:
                self._session_store.set_status(self._session_id, status, last_error=last_error)
            except Exception:
                pass

    def _apply_skill_packs(self, rip_report: RipReport, target_settings: RipperSettings) -> List[dict]:
        """Load and match markdown skill packs to discovered surface when configured."""
        packs_dir = (getattr(target_settings, "skill_packs_dir", "") or "").strip()
        auto_skills = bool(getattr(target_settings, "auto_skills", False))
        if not packs_dir and not auto_skills:
            return []
        try:
            from .skill_packs import (
                apply_matched_skill_packs,
                get_default_skill_packs_dir,
                load_skill_packs,
                match_skill_packs,
            )
            effective_dir = packs_dir or get_default_skill_packs_dir()
            packs = self._skill_packs_cache.get(effective_dir)
            if packs is None:
                packs = load_skill_packs(effective_dir)
                self._skill_packs_cache[effective_dir] = packs
            matches = match_skill_packs(
                packs,
                rip_report,
                enabled_scanners=getattr(target_settings, "active_scanners", None) or None,
            )
            if matches:
                names = ", ".join(f"{m.pack.name}(score={m.score})" for m in matches)
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Matched skill packs: {names}",
                ))
                if auto_skills:
                    enabled = apply_matched_skill_packs(matches, target_settings)
                    if enabled:
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"Skill packs suggested/enabled scanners: {', '.join(enabled)}",
                        ))
            summary = [m.to_dict() for m in matches]
            if self._session_store is not None and self._session_id:
                self._session_store.save_ledger(self._session_id, "matched_skill_packs", summary)
            return summary
        except Exception as exc:
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message=f"Skill packs notice: {exc}",
            ))
            return []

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
        if getattr(self, "_perf_cache", None) is None and \
                getattr(self, "_shared_origin_dedup", False) and \
                getattr(cfg, "seeded_perf_cache", True):
            from .perf_cache import SeededPerfCache
            self._perf_cache = SeededPerfCache()
        perf = getattr(self, "_perf_cache", None)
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

        # Cold auth-flow bootstrap: disposable accounts + session proofs.
        # State-changing, so it needs --authorized -- or the seeded+auth
        # shape (operator-supplied distinct identity pair, which is
        # already an active-testing opt-in) -- plus an auth-consuming
        # lane opt-in (or explicit --auth-flow); runs right after
        # discovery so downstream lanes inherit the identities.
        _auth_lane = bool(
            getattr(cfg, "auth_flow_explicit", False)
            or getattr(cfg, "scan_bola", False)
            or getattr(cfg, "scan_api_security", False)
            or getattr(cfg, "scan_business_logic", False)
            or getattr(cfg, "scan_auth_session", False)
            or active_set & {"auth_flow", "bola", "api_security", "api",
                             "business_logic", "business", "auth_session"}
        )
        if "auth_flow" in active_set:
            cfg.auth_flow_explicit = True
        _identity_pair = bool(
            getattr(cfg, "identity_a_token", "")
            and getattr(cfg, "identity_b_token", "")
            and cfg.identity_a_token != cfg.identity_b_token)
        if getattr(cfg, "scan_auth_flow", True) and _auth_lane and \
                (getattr(cfg, "authorized", False) or _identity_pair):
            try:
                from .scanners.auth_flow import AuthFlowScanner
                scanners.append(AuthFlowScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # New v4.0 scanners
        if cfg.scan_cors:
            try:
                from .scanners.cors import CORSScanner
                scanners.append(CORSScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        if getattr(cfg, "scan_cold_proof", True) and \
                (profile != "quick" or active_set & {"cold_proof", "cold-proof"}):
            try:
                from .scanners.cold_proof import ColdProofScanner
                scanners.append(ColdProofScanner(rip_report, cfg, self._on_progress))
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

        if getattr(cfg, "scan_client_discovery", True):
            try:
                from .scanners.client_discovery import ClientDiscoveryScanner
                scanners.append(ClientDiscoveryScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Authenticated SPA catalog enumeration: after auth_flow (tier 1,
        # stable order) + client discovery, before vulns/access/bola
        # consume the endpoints surface.
        if getattr(cfg, "scan_spa_catalog", True) and \
                (profile != "quick" or "spa_catalog" in active_set):
            try:
                from .scanners.spa_catalog import SpaCatalogScanner
                scanners.append(SpaCatalogScanner(rip_report, cfg, self._on_progress))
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

        # API Security Depth Scanner (excessive data exposure / BOPLA + rate-limit absence)
        if getattr(cfg, "scan_api_security", False) or active_set & {"api_security", "api"}:
            try:
                from .scanners.api_security import APISecurityScanner
                scanners.append(APISecurityScanner(rip_report, cfg, self._on_progress))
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

        # Auth/session depth checks (opt-in; active probes require authorized)
        if (
            getattr(cfg, "scan_auth_session", False)
            or "auth_session" in active_set
            or "auth-session" in active_set
        ):
            try:
                from .scanners.auth_session import AuthSessionScanner
                scanners.append(AuthSessionScanner(rip_report, cfg, self._on_progress, recon=recon))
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
        if (getattr(cfg, "template_dir", "") or "").strip() or getattr(cfg, "template_corpus", False) or "templates" in active_set:
            try:
                from .templates.runner import TemplateScanner
                scanners.append(TemplateScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in supply-chain lane: dependency confusion, lockfile integrity, SBOM, offline intel.
        if (
            getattr(cfg, "scan_supply_chain", False)
            or (getattr(cfg, "supply_chain_dir", "") or "").strip()
            or active_set & {"supply_chain", "supply-chain", "sbom", "deps"}
        ):
            try:
                from .scanners.supply_chain import SupplyChainScanner
                scanners.append(SupplyChainScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in white-box lane: local source candidates feed the planner.
        if (getattr(cfg, "whitebox_source_dir", "") or "").strip() or \
                active_set & {"whitebox", "white-box", "source"}:
            try:
                from .whitebox import WhiteBoxScanner
                scanners.append(WhiteBoxScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in mobile artifact lane: offline Android/iOS package analysis.
        if (getattr(cfg, "mobile_artifact", "") or "").strip() or \
                getattr(cfg, "live_mobile_targets", None) or \
                active_set & {"mobile", "apk", "ipa"}:
            try:
                from .mobile import MobileScanner
                scanners.append(MobileScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in container/Kubernetes lane: offline Dockerfile/compose/K8s audit.
        if (getattr(cfg, "container_k8s_dir", "") or "").strip() or \
                getattr(cfg, "live_container_targets", None) or \
                active_set & {"container_k8s", "container-k8s", "k8s",
                              "kubernetes", "container"}:
            try:
                from .container_k8s import ContainerK8sScanner
                scanners.append(ContainerK8sScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in forensics/IR lane: provided logs/events/listings only.
        if (getattr(cfg, "forensics_paths", None) or
                active_set & {"forensics", "ir", "dfir"}):
            try:
                from .forensics import ForensicsScanner
                scanners.append(ForensicsScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in IoT/embedded/OT lane: provided artifacts only, offline.
        if (getattr(cfg, "iot_ot_paths", None) or
                active_set & {"iot_ot", "iot", "ot", "embedded",
                              "firmware"}):
            try:
                from .iot_ot import IoTOtScanner
                scanners.append(IoTOtScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass
        # Opt-in wireless/RF lane: provided captures/configs/exports only.
        if (getattr(cfg, "wireless_paths", None) or
                active_set & {"wireless", "wifi", "wi-fi", "bluetooth",
                              "ble", "rf"}):
            try:
                from .wireless import WirelessScanner
                scanners.append(WirelessScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass
        # Opt-in OSINT/social-engineering defense lane: provided data or authorized live.
        if (getattr(cfg, "osint_defense_paths", None) or
                getattr(cfg, "live_osint_targets", None) or
                active_set & {"osint_defense", "osint-defense",
                              "phishing-defense", "impersonation"}):
            try:
                from .osint_defense import OsintDefenseScanner
                scanners.append(OsintDefenseScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass
        # Opt-in privacy/compliance lane: provided data only, offline.
        if (getattr(cfg, "privacy_paths", None) or
                active_set & {"privacy", "gdpr", "ccpa", "consent", "pii"}):
            try:
                from .privacy import PrivacyScanner
                scanners.append(PrivacyScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass
        # Opt-in physical/hardware lane: provided exports only, offline.
        if (getattr(cfg, "physical_paths", None) or
                active_set & {"physical", "hardware", "badge",
                              "access-control", "bios", "usb"}):
            try:
                from .physical import PhysicalScanner
                scanners.append(PhysicalScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass
        # Opt-in blockchain/Web3 lane: provided contract/wallet/RPC
        # data only, offline, no chain interaction.
        if (getattr(cfg, "web3_paths", None) or
                active_set & {"web3", "blockchain", "smart-contract",
                              "smart_contract", "solidity"}):
            try:
                from .web3 import Web3Scanner
                scanners.append(Web3Scanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in database lane: provided config/scan/log/backup data only.
        if (getattr(cfg, "database_paths", None) or
                active_set & {"database", "db", "sql", "nosql"}):
            try:
                from .database import DatabaseScanner
                scanners.append(DatabaseScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in email/messaging lane: provided mail/chat data or authorized live.
        if (getattr(cfg, "email_security_paths", None) or
                getattr(cfg, "live_email_targets", None) or
                getattr(cfg, "live_smtp_targets", None) or
                active_set & {"email_security", "email-security",
                              "messaging-security", "messaging", "bec",
                              "mail"}):
            try:
                from .email_security import EmailSecurityScanner
                scanners.append(EmailSecurityScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass

        # Opt-in cloud / network-AD / crypto-TLS lanes: provided data
        # (cloud also has authorized live checks),
        # offline (previously reachable only via --universal-input or not
        # at all; now first-class like every other specialist lane).
        if (getattr(cfg, "cloud_paths", None) or
                getattr(cfg, "live_cloud_targets", None) or
                active_set & {"cloud", "cloud_posture", "cloud-posture",
                              "aws", "azure", "gcp"}):
            try:
                from .cloud import CloudScanner
                scanners.append(CloudScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass
        if (getattr(cfg, "network_ad_paths", None) or
                active_set & {"network_ad", "network-ad", "ad",
                              "kerberos", "ldap", "smb"}):
            try:
                from .network_ad import NetworkAdScanner
                scanners.append(NetworkAdScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass
        if (getattr(cfg, "crypto_tls_paths", None) or
                getattr(cfg, "live_crypto_tls_targets", None) or
                active_set & {"crypto_tls", "crypto-tls", "crypto",
                              "tls-posture"}):
            try:
                from .crypto_tls import CryptoTlsScanner
                scanners.append(CryptoTlsScanner(rip_report, cfg, self._on_progress))
            except ImportError:
                pass
        # Wave 1 lanes: identity/SSO, host/endpoint, CI/CD, API schema.
        if (getattr(cfg, "identity_sso_paths", None) or
                getattr(cfg, "live_identity_sso_targets", None) or
                active_set & {"identity_sso", "identity-sso", "sso",
                              "saml", "scim", "idp"}):
            try:
                from .identity_sso import IdentitySsoScanner
                scanners.append(IdentitySsoScanner(rip_report, cfg))
            except ImportError:
                pass
        if (getattr(cfg, "host_endpoint_paths", None) or
                active_set & {"host_endpoint", "host-endpoint",
                              "endpoint", "host", "edr"}):
            try:
                from .host_endpoint import HostEndpointScanner
                scanners.append(HostEndpointScanner(rip_report, cfg))
            except ImportError:
                pass
        if (getattr(cfg, "cicd_pipeline_paths", None) or
                active_set & {"cicd_pipeline", "cicd-pipeline", "cicd",
                              "ci-cd", "pipeline", "github-actions"}):
            try:
                from .cicd_pipeline import CicdPipelineScanner
                scanners.append(CicdPipelineScanner(rip_report, cfg))
            except ImportError:
                pass
        if (getattr(cfg, "api_security_paths", None) or
                getattr(cfg, "live_api_security_targets", None)):
            try:
                from .api_security_lane import ApiSecurityLaneScanner
                scanners.append(ApiSecurityLaneScanner(rip_report, cfg))
            except ImportError:
                pass
        # Wave 2 lanes + deepening scanners.
        if (getattr(cfg, "saas_posture_paths", None) or
                active_set & {"saas_posture", "saas-posture", "saas",
                              "sspm"}):
            try:
                from .saas_posture import SaasPostureScanner
                scanners.append(SaasPostureScanner(rip_report, cfg))
            except ImportError:
                pass
        if (getattr(cfg, "iac_paths", None) or
                active_set & {"iac", "terraform", "ansible"}):
            try:
                from .iac import IacScanner
                scanners.append(IacScanner(rip_report, cfg))
            except ImportError:
                pass
        if (getattr(cfg, "network_infra_paths", None) or
                active_set & {"network_infra", "network-infra", "net-infra",
                              "netinfra", "segmentation", "reachability",
                              "firewall"}):
            try:
                from .network_infra import NetworkInfraScanner
                scanners.append(NetworkInfraScanner(rip_report, cfg))
            except ImportError:
                pass
        if (getattr(cfg, "detection_soc_paths", None) or
                active_set & {"detection_soc", "detection-soc", "soc",
                              "siem", "sigma", "detection"}):
            try:
                from .detection_soc import DetectionSocScanner
                scanners.append(DetectionSocScanner(rip_report, cfg))
            except ImportError:
                pass
        if (getattr(cfg, "binary_malware_paths", None) or
                active_set & {"binary_malware", "binary-malware",
                              "binary-triage", "malware", "binary", "yara"}):
            try:
                from .binary_malware import BinaryMalwareScanner
                scanners.append(BinaryMalwareScanner(rip_report, cfg))
            except ImportError:
                pass
        if getattr(cfg, "cloud_ciem_paths", None):
            try:
                from .cloud_ciem import CloudCiemScanner
                scanners.append(CloudCiemScanner(rip_report, cfg))
            except ImportError:
                pass
        # Wave 3 lane: SAST white-box taint analysis of provided source.
        if (getattr(cfg, "sast_whitebox_paths", None) or
                active_set & {"sast_whitebox", "sast", "sast-whitebox"}):
            try:
                from .sast_whitebox import SastWhiteboxScanner
                scanners.append(SastWhiteboxScanner(rip_report, cfg))
            except ImportError:
                pass
        # Wave 5 lanes: backup_resilience + promoted ai_llm_mcp (offline).
        if (getattr(cfg, "backup_resilience_paths", None) or
                active_set & {"backup_resilience", "backup-resilience",
                              "backup", "dr", "disaster-recovery",
                              "resilience"}):
            try:
                from .backup_resilience import BackupResilienceScanner
                scanners.append(BackupResilienceScanner(rip_report, cfg))
            except ImportError:
                pass
        if (getattr(cfg, "ai_llm_mcp_paths", None) or
                active_set & {"ai_llm_mcp", "ai-llm-mcp", "ai-security",
                              "ai", "llm-security", "mcp-config",
                              "mcp-security"}):
            try:
                from .ai_llm_mcp import AiLlmMcpScanner
                scanners.append(AiLlmMcpScanner(rip_report, cfg))
            except ImportError:
                pass
        # Wave 6 lane: voip_uc (provided data only, offline).
        if (getattr(cfg, "voip_uc_paths", None) or
                active_set & {"voip_uc", "voip-uc", "voip", "sip", "uc",
                              "pbx", "sbc", "unified-communications"}):
            try:
                from .voip_uc import VoipUcScanner
                scanners.append(VoipUcScanner(rip_report, cfg))
            except ImportError:
                pass
        if getattr(cfg, "container_image_paths", None):
            try:
                from .container_image import ContainerImageScanner
                scanners.append(ContainerImageScanner(rip_report, cfg))
            except ImportError:
                pass

        # Wave 44: executing counterfactual experiment joins the
        # scanner tranche on the primary target; the orchestration
        # tier ordering (app.hypothesis) places it after discovery /
        # auth bootstrap and before stateful active lanes.  One
        # experiment per scan (primary surface), same rails/budget
        # as the late phase it replaces.
        if self._counterfactual_early(cfg) and \
                getattr(self, "_is_primary_target", True) and \
                not getattr(self, "_counterfactual_handled", False):
            try:
                from .counterfactual import CounterfactualScanner
                scanners.append(CounterfactualScanner(
                    rip_report, cfg,
                    approval_gate=getattr(
                        self, "_approval_gate", None),
                    progress_callback=self._on_progress))
            except ImportError:
                pass

        # Selective scanner filtering if active_scanners list is configured
        if active_set:
            _scanner_aliases = {
                "api": "api_security",
                "llm": "llmapp",
                "mcp": "mcptarget",
                "mcp-target": "mcptarget",
                "ports": "portscan",
                "business": "business_logic",
                "oidc": "oauth",
                "logic": "business_logic",
                "white-box": "whitebox",
                "source": "whitebox",
                "apk": "mobile",
                "ipa": "mobile",
                "cold-proof": "cold_proof",
                "client": "client_discovery",
                "client-discovery": "client_discovery",
                "spa-catalog": "spa_catalog",
                "catalog": "spa_catalog",
                "supply-chain": "supply_chain",
                "ir": "forensics",
                "osint-defense": "osint_defense",
                "phishing-defense": "osint_defense",
                "impersonation": "osint_defense",
                "dfir": "forensics",
                "sbom": "supply_chain",
                "deps": "supply_chain",
                "container-k8s": "container_k8s",
                "k8s": "container_k8s",
                "kubernetes": "container_k8s",
                "container": "container_k8s",
                "iot": "iot_ot",
                "ot": "iot_ot",
                "embedded": "iot_ot",
                "firmware": "iot_ot",
                "wifi": "wireless",
                "wi-fi": "wireless",
                "bluetooth": "wireless",
                "ble": "wireless",
                "rf": "wireless",
                "hardware": "physical",
                "badge": "physical",
                "access-control": "physical",
                "bios": "physical",
                "usb": "physical",
                "gdpr": "privacy",
                "ccpa": "privacy",
                "consent": "privacy",
                "pii": "privacy",
                "blockchain": "web3",
                "smart-contract": "web3",
                "smart_contract": "web3",
                "solidity": "web3",
                "db": "database",
                "sql": "database",
                "nosql": "database",
                "email-security": "email_security",
                "messaging-security": "email_security",
                "messaging": "email_security",
                "bec": "email_security",
                "mail": "email_security",
            }
            from .specialist_registry import specialist_alias_map
            _scanner_aliases.update(specialist_alias_map())
            # CloudScanner.name is the lane id; its results are cloud_posture.
            _scanner_aliases["cloud_posture"] = "cloud"
            normalized_active = {_scanner_aliases.get(a, a) for a in active_set}
            scanners = [
                s for s in scanners
                if s.name.lower() in normalized_active
                or _scanner_aliases.get(s.name.lower(), "") in normalized_active
                # An explicitly enabled executing counterfactual
                # experiment is not a scanner-selection item: it
                # ran in Phase 2.95 regardless of active_scanners
                # before Wave 44 and keeps that contract early.
                or (s.name.lower() == "counterfactual"
                    and getattr(cfg, "counterfactual", False))
            ]

        if getattr(self, "_shared_origin_dedup", False):
            parsed_cfg = urlparse(cfg.url or "")
            origin = f"{parsed_cfg.scheme.lower()}://{parsed_cfg.netloc.lower()}"
            if parsed_cfg.netloc:
                done = self._origin_passive_done.setdefault(origin, set())
                kept = []
                for s in scanners:
                    s_name = s.name.lower()
                    if s_name in _ORIGIN_PASSIVE_SCANNERS:
                        # paths/templates probe relative to the target
                        # subpath: only a root run covers the origin,
                        # a subpath run dedups only itself.
                        if s_name in ("paths", "templates") and \
                                (parsed_cfg.path or "/") not in ("", "/"):
                            key = f"{s_name}:{parsed_cfg.path.rstrip('/')}"
                        else:
                            key = s_name
                        # A root paths/templates run (bare key) covers
                        # every seeded subpath repeat.
                        if key in done or s_name in done:
                            self._origin_passive_skipped[s_name] = \
                                self._origin_passive_skipped.get(s_name, 0) + 1
                            self._on_progress(ProgressEvent(
                                event_type=EventType.LOG,
                                message=(
                                    f"Shared-surface dedup: skipping repeat "
                                    f"{s_name} for origin {origin} "
                                    f"(already run for a seeded URL)"),
                            ))
                            continue
                        done.add(key)
                    kept.append(s)
                scanners = kept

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
        # Steering: prioritise families (boost) -- tighten-only, the
        # planner still prices everything against the hard budget.
        _prio = (getattr(self, "_steering_applied", {}) or {}).get(
            "prioritize_families") or []
        if _prio and planner.enabled:
            for _hyp in planner.ledger.hypotheses:
                if _hyp.check_family in _prio and _hyp.state == "pending":
                    _hyp.priority = min(100.0, _hyp.priority + 15.0)
            recon.hypothesis_ledger = planner.ledger.to_dict()
        orchestrator = getattr(self, "_orchestrator", None)
        if orchestrator is not None and orchestrator.enabled \
                and planner.enabled:
            try:
                dispatched = orchestrator.dispatch(
                    planner.ledger.hypotheses, target_url=cfg.url,
                    voi_planner=getattr(planner, "voi", None))
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=(
                        f"Specialist dispatch: {dispatched['total_assigned']} "
                        f"objective(s) across lanes, "
                        f"{dispatched['total_skipped']} lane-budget skipped"),
                    phase="Specialist Orchestration",
                ))
            except Exception as exc:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Specialist dispatch notice: {exc}",
                ))

        from .scan_plan import get_scanner_family

        # Track remaining scanners per family so a family is only marked completed
        # once every scheduled scanner in that family finishes cleanly.
        family_remaining: dict[str, int] = {}
        resume_active = bool(
            getattr(self, "_is_primary_target", True)
            and getattr(cfg, "resume_session", False)
            and self._session_store is not None
        )
        for s in scanners:
            s_fam = get_scanner_family(s.name)
            s_name_low = s.name.lower()
            if resume_active and (s_fam in self._completed_families or s_name_low in self._completed_scanners):
                continue
            family_remaining[s_fam] = family_remaining.get(s_fam, 0) + 1

        if self._session_store is not None and self._session_id and getattr(recon, "scan_plan", None):
            try:
                self._session_store.save_scan_plan(self._session_id, recon.scan_plan)
            except Exception:
                pass

        remaining = list(scanners)
        while remaining:
            if planner.enabled:
                remaining = planner.order_scanners(remaining)
            else:
                # Ordering policy (discovery -> counterfactual ->
                # stateful active) holds with the planner off too.
                from .hypothesis import orchestration_order
                remaining = orchestration_order(remaining)
            scanner = remaining.pop(0)
            scanner_name_low = scanner.name.lower()
            fam = get_scanner_family(scanner.name)
            if resume_active and (fam in self._completed_families or scanner_name_low in self._completed_scanners):
                # Leave this scanner's hypotheses pending: prior results
                # restored into recon let final resolution confirm/refute
                # them instead of settling them as skipped.
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Resume: skipping already-completed scanner '{scanner.name}' (family '{fam}')",
                ))
                continue
            if scanner_name_low == "counterfactual":
                # Disposed of in-tranche from here (run or rail
                # skip): Phase 2.95 must not re-run it late.
                self._counterfactual_handled = True
            scanner._recon = recon
            scanner._planner = planner
            scanner._perf_cache = perf
            # Seeded memoization: identical (origin, path-shape, surface,
            # auth) scanner inputs already ran for a previous seeded URL.
            memo_key = None
            if perf is not None:
                memo_key = perf.scanner_memo_key(
                    scanner.name, cfg, rip_report, recon)
                if perf.scanner_seen(memo_key):
                    perf.note_scanner_skipped(scanner.name)
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=(
                            f"Seeded cache: skipping {scanner.name} "
                            f"(identical surface already scanned for a "
                            f"previous seeded URL)"),
                    ))
                    if planner.enabled:
                        planner.skip_scanner(
                            scanner_name_low,
                            "seeded cache: identical surface already "
                            "scanned")
                    continue
            # Hard-budget early termination: once the global cap is
            # spent, network scanners cannot send anything; skip them
            # outright instead of grinding through per-request denials.
            # Surface/offline scanners still run (they cost no requests).
            budget = getattr(self, "_http_budget", None)
            if budget is not None:
                from .perf_cache import NETWORK_SCANNERS
                exhausted = budget.exhausted()
                if exhausted and scanner_name_low in NETWORK_SCANNERS:
                    if perf is not None:
                        perf.stats["budget_early_terminations"] += 1
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=(
                            f"Hard budget {exhausted}: skipping "
                            f"{scanner.name}"),
                        phase="Budget",
                    ))
                    if planner.enabled:
                        planner.skip_scanner(scanner_name_low, exhausted)
                    continue
            self._pause_event.wait()
            if self._is_cancelled:
                self._mark_session_status("interrupted")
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

            # Specialist lane budget: a scanner whose every objective was
            # lane-budget-skipped does not run (discovery/passive scanners
            # with no objectives are never blocked by this).
            orchestrator = getattr(self, "_orchestrator", None)
            lane_contexts = []
            if orchestrator is not None and orchestrator.enabled:
                blocked = orchestrator.scanner_blocked(scanner.name.lower())
                if blocked:
                    if planner.enabled:
                        planner.skip_scanner(scanner.name.lower(), blocked)
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=f"Specialist lane budget: skipping "
                                f"{scanner.name} ({blocked})",
                        phase="Specialist Orchestration",
                    ))
                    continue
                try:
                    lane_contexts = orchestrator.claim_scanner_objectives(
                        scanner.name.lower())
                except Exception:
                    lane_contexts = []
            scanner._lane_contexts = lane_contexts

            _skip = (getattr(self, "_steering_applied", {}) or {}).get(
                "skip_scanners") or []
            if scanner_name_low in _skip:
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Steering directive: skipping {scanner.name}",
                    phase="Steering"))
                if planner.enabled:
                    planner.skip_scanner(scanner_name_low,
                                         "steering directive")
                continue

            # Approval gate: deny blocks the whole action class.
            # Counterfactual self-gates inside run_counterfactual
            # (active-probe + state-changing manufacture) and
            # records a proven abstention on denial, as the late
            # phase always did; a loop-level skip would lose that
            # record without tightening any rail.
            if scanner_name_low != "counterfactual" and \
                    getattr(self, "_approval_gate", None) is not None and \
                    not self._approval_gate.check(scanner.name):
                self._on_progress(ProgressEvent(
                    event_type=EventType.LOG,
                    message=f"Approval gate denied {scanner.name}; skipping."))
                if planner.enabled:
                    planner.skip_scanner(scanner.name.lower(), "approval denied")
                if orchestrator is not None and orchestrator.enabled:
                    try:
                        orchestrator.cancel_scanner_objectives(
                            scanner.name.lower(), reason="approval denied")
                    except Exception:
                        pass
                continue

            # Mid-scan session validity probe + auto re-auth hook
            self._ensure_auth_valid(cfg)
            # Disposable-session preservation: if an earlier probe
            # invalidated/destroyed the auto-bootstrapped identity,
            # re-authenticate (or re-register) before the next scanner
            # instead of scanning on a dead session.
            if scanner_name_low not in ("auth_flow", "endpoints", "paths",
                                        "client_discovery", "tech", "forms",
                                        "javascript") and \
                    getattr(cfg, "auto_auth_flow", False):
                try:
                    from .scanners.auth_flow import refresh_auto_session
                    if not refresh_auto_session(cfg):
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message="Disposable session could not be refreshed; "
                                    "continuing with current identities.",
                        ))
                except Exception:
                    pass
            scanner._settings = cfg

            self._on_progress(ProgressEvent(
                event_type=EventType.PHASE_CHANGE,
                message=f"Running {scanner.name} scanner",
                phase=f"Scanning: {scanner.name}",
            ))
            cand_snapshot = perf.snapshot_all_candidates() \
                if perf is not None else None
            denied_before = budget.requests_denied \
                if budget is not None else 0
            try:
                with ledger_context(getattr(self, "_traffic_ledger", None), scanner.name):
                    result = scanner.scan()
                if scanner_name_low == "counterfactual" and \
                        (result.metadata or {}).get(
                            "deferred_to_late_phase"):
                    # No lesson/tracker shape on the early
                    # surface: zero requests spent, Phase 2.95
                    # runs the experiment on the late surface.
                    self._counterfactual_handled = False
                    if perf is not None and cand_snapshot is not None:
                        perf.rollback_all_candidates(cand_snapshot)
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message=("Counterfactual deferred to late "
                                 "phase (no lesson/tracker shape "
                                 "modelled early)"),
                        phase="Counterfactual"))
                    continue
                if perf is not None:
                    if budget is not None and \
                            budget.requests_denied > denied_before:
                        # Budget denied some probes: candidates may not
                        # all have been tested, so do not memoize them.
                        perf.rollback_all_candidates(cand_snapshot)
                    else:
                        perf.mark_scanner(memo_key)
                # Tag findings with active auth context name if present
                auth_ctx_name = (
                    self._auth_manager.active_name
                    if (self._auth_manager and self._auth_manager.active_name)
                    else (getattr(cfg, "auth_context_name", "") or "").strip()
                )
                if auth_ctx_name and result.findings:
                    for f in result.findings:
                        if f.metadata is None:
                            f.metadata = {}
                        f.metadata.setdefault("auth_context", auth_ctx_name)
                if orchestrator is not None and orchestrator.enabled:
                    try:
                        orchestrator.merge_result(scanner.name.lower(), result)
                        orchestrator.complete_scanner_objectives(
                            scanner.name.lower(),
                            findings=len(result.findings))
                    except Exception:
                        pass
                recon.scan_results.append(result)
                count = len(result.findings)
                self._on_progress(ProgressEvent(
                    event_type=EventType.SCAN_COMPLETE,
                    message=f"{scanner.name}: {count} findings ({result.critical_count} critical, {result.high_count} high)",
                ))
                if self._session_store is not None and self._session_id:
                    try:
                        self._session_store.save_scanner_result(self._session_id, result, family=fam)
                        self._completed_scanners.add(scanner_name_low)
                        rem = family_remaining.get(fam, 1) - 1
                        family_remaining[fam] = rem
                        if rem <= 0:
                            self._session_store.mark_family_completed(self._session_id, fam)
                            self._completed_families.add(fam)
                        self._session_store.save_ledger(
                            self._session_id,
                            "completed_scanners",
                            sorted(self._completed_scanners),
                        )
                        self._session_store.save_ledger(
                            self._session_id,
                            "completed_families",
                            sorted(self._completed_families),
                        )
                    except Exception as sess_err:
                        self._on_progress(ProgressEvent(
                            event_type=EventType.LOG,
                            message=f"Session checkpoint notice ({scanner.name}): {sess_err}",
                        ))
            except Exception as exc:
                if perf is not None and cand_snapshot is not None:
                    perf.rollback_all_candidates(cand_snapshot)
                if orchestrator is not None and orchestrator.enabled:
                    try:
                        orchestrator.fail_scanner_objectives(
                            scanner.name.lower(), error=str(exc))
                    except Exception:
                        pass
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
                    if orchestrator is not None and orchestrator.enabled:
                        orchestrator.dispatch(
                            planner.ledger.hypotheses, target_url=cfg.url,
                            voi_planner=getattr(planner, "voi", None))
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
                if perf is not None and stored_probes:
                    stored_probes, _ = perf.filter_candidates(
                        "stored_xss", stored_probes,
                        key=lambda p: str(p.get("canary") or ""))
                if stored_probes and getattr(self, "_approval_gate", None) is not None \
                        and not self._approval_gate.check("stored_xss"):
                    self._on_progress(ProgressEvent(
                        event_type=EventType.LOG,
                        message="Approval gate denied stored-XSS rescan (state-changing)."))
                    stored_probes = []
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
                    with ledger_context(getattr(self, "_traffic_ledger", None), "stored_xss"):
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
            _ledger = getattr(self, "_traffic_ledger", None)
            recon.scan_plan = finalize_scan_plan(
                getattr(recon, "scan_plan", None),
                recon.scan_results,
                traffic_rows=getattr(_ledger, "rows", []) or [],
                ledger_dropped=getattr(_ledger, "dropped", 0) or 0,
            )
            if self._session_store is not None and self._session_id:
                self._session_store.save_scan_plan(self._session_id, recon.scan_plan)
                self._session_store.save_ledger(
                    self._session_id,
                    "request_totals",
                    {
                        "total_requests": (recon.scan_plan.get("actual") or {}).get("total_requests", 0),
                        "total_time_seconds": (recon.scan_plan.get("actual") or {}).get("total_time_seconds", 0.0),
                    },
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

        if getattr(self, "_approval_gate", None) is not None and \
                not self._approval_gate.check("external_tools"):
            self._on_progress(ProgressEvent(
                event_type=EventType.LOG,
                message="Approval gate denied external tools (active-probe)."))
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
