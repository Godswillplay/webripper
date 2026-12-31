"""Hard HTTP request/time budgets enforced in the HTTP layer.

The planner budget used to price hypotheses while discovery and the
first active scanner ran unbounded (measured: ``--budget-requests 5``
still made 210 requests).  This module is the hard cap: every target
request that goes through the shared HTTP paths (aiohttp trace hook,
``recorded_urlopen``, validator/BOLA replay senders) must acquire a
slot *before* it is sent.  Discovery sources additionally obey an
explicit sub-cap so crawling cannot starve active checks.

Fail-closed: when a cap is spent, :class:`BudgetExceeded` is raised
before any bytes leave the process and the denial is counted, so the
report can show measured used/denied numbers instead of estimates.
External-tool subprocesses and browser capture cannot be counted
here; the worker disables them while a hard cap is set rather than
pretending the cap covers them.
"""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Dict, Iterator, Optional

# Sources whose traffic counts against the discovery sub-cap.
DISCOVERY_SOURCES = frozenset({
    "crawler", "endpoints", "paths", "client_discovery", "javascript",
    "spa_catalog",
    "forms", "tech", "subdomains", "dns", "waf", "screenshots",
    "github_dork", "discovery", "auth",
})


class BudgetExceeded(RuntimeError):
    """Raised before sending when a hard HTTP budget is spent."""

    def __init__(self, reason: str, source: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.source = source


class HardHttpBudget:
    """Thread-safe global request cap + discovery sub-cap + deadline."""

    def __init__(self, request_cap: int = 0, discovery_cap: int = 0,
                 time_cap_seconds: float = 0.0) -> None:
        self.request_cap = max(0, int(request_cap or 0))
        self.discovery_cap = max(0, int(discovery_cap or 0))
        self.time_cap_seconds = max(0.0, float(time_cap_seconds or 0.0))
        self._started = time.monotonic()
        self._lock = threading.Lock()
        self.requests_used = 0
        self.requests_denied = 0
        self.discovery_used = 0
        self.by_source: Dict[str, int] = {}
        self.denied_by_source: Dict[str, int] = {}
        self.exhausted_reason = ""

    # Shared run state: copying settings must keep the same budget.
    def __copy__(self) -> "HardHttpBudget":
        return self

    def __deepcopy__(self, memo: Any) -> "HardHttpBudget":
        return self

    @property
    def enabled(self) -> bool:
        return bool(self.request_cap or self.discovery_cap
                    or self.time_cap_seconds)

    def acquire(self, source: str = "") -> None:
        """Reserve one request slot or raise BudgetExceeded (pre-send)."""
        if not self.enabled:
            return
        src = str(source or "unknown").strip().lower() or "unknown"
        with self._lock:
            reason = ""
            if self.time_cap_seconds and \
                    time.monotonic() - self._started >= self.time_cap_seconds:
                reason = "time budget exhausted"
            elif src in DISCOVERY_SOURCES and self.discovery_cap and \
                    self.discovery_used >= self.discovery_cap:
                reason = "discovery request budget exhausted"
            elif self.request_cap and \
                    self.requests_used >= self.request_cap:
                reason = "request budget exhausted"
            if reason:
                self.requests_denied += 1
                self.denied_by_source[src] = \
                    self.denied_by_source.get(src, 0) + 1
                self.exhausted_reason = reason
                raise BudgetExceeded(reason, src)
            self.requests_used += 1
            if src in DISCOVERY_SOURCES:
                self.discovery_used += 1
            self.by_source[src] = self.by_source.get(src, 0) + 1

    def exhausted(self) -> str:
        """Reason the global cap is spent ('' if requests may still run).

        The discovery sub-cap alone does not exhaust the budget: active
        checks may still spend the remaining global allowance.
        """
        if not self.enabled:
            return ""
        with self._lock:
            if self.time_cap_seconds and \
                    time.monotonic() - self._started >= \
                    self.time_cap_seconds:
                return "time budget exhausted"
            if self.request_cap and \
                    self.requests_used >= self.request_cap:
                return "request budget exhausted"
        return ""

    def remaining(self) -> Optional[int]:
        if not self.request_cap:
            return None
        with self._lock:
            return max(0, self.request_cap - self.requests_used)

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "request_cap": self.request_cap or None,
                "discovery_cap": self.discovery_cap or None,
                "time_cap_seconds": self.time_cap_seconds or None,
                "requests_used": self.requests_used,
                "requests_denied": self.requests_denied,
                "discovery_used": self.discovery_used,
                "by_source": dict(sorted(self.by_source.items())),
                "denied_by_source": dict(sorted(
                    self.denied_by_source.items())),
                "exhausted_reason": self.exhausted_reason,
                "elapsed_seconds": round(time.monotonic() - self._started, 3),
                "enforcement": "http-layer pre-send (aiohttp trace + "
                               "recorded_urlopen + replay senders); "
                               "external tools/browser capture disabled "
                               "while a cap is set",
            }


_active_budget: ContextVar[Optional[HardHttpBudget]] = ContextVar(
    "webripper_http_budget", default=None)


def current_budget() -> Optional[HardHttpBudget]:
    return _active_budget.get()


@contextmanager
def budget_context(budget: Optional[HardHttpBudget]) -> Iterator[None]:
    token = _active_budget.set(budget)
    try:
        yield
    finally:
        _active_budget.reset(token)


def acquire_budget(source: str = "", settings: Any = None) -> None:
    """Acquire from the active budget if one is installed.

    Falls back to ``settings._http_budget`` for senders that may run
    outside the worker context (validators, replay senders).
    """
    budget = _active_budget.get()
    if budget is None and settings is not None:
        budget = getattr(settings, "_http_budget", None)
    if budget is not None:
        budget.acquire(source)


def budget_from_settings(settings: Any) -> HardHttpBudget:
    """Build the hard budget from RipperSettings budget fields."""
    return HardHttpBudget(
        request_cap=int(getattr(settings, "hypothesis_request_budget", 0)
                        or 0),
        discovery_cap=int(getattr(settings, "budget_discovery_requests", 0)
                          or 0),
        time_cap_seconds=float(
            getattr(settings, "hypothesis_time_budget_seconds", 0.0) or 0.0),
    )
