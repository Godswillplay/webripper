"""Noise profiles: bounded pacing/concurrency presets for a scan.

A profile never *loosens* an operator-supplied limit.  It only imposes a
delay floor and a concurrency cap, so a rate limit the operator set for a
programme (for example ``--delay 0.25``) survives every profile, including
``loud``.  Absolute hard caps sit above all profiles so no combination of
flags can produce an unbounded request rate from this layer.

User-Agent rotation is off unless explicitly enabled; a stable identity is
the honest default for authorized testing.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any, Dict, Optional

from . import DEFAULT_USER_AGENT

# Absolute ceilings, independent of profile or flags.
HARD_MAX_WORKERS = 20
HARD_MAX_JITTER = 0.5
HARD_MIN_DELAY = 0.0

_PROFILES: Dict[str, Dict[str, Any]] = {
    # delay_floor: minimum seconds between requests from pacing-aware code
    # worker_cap:  maximum crawl concurrency
    # jitter:      +/- fraction applied to pacing delays
    "quiet": {"delay_floor": 1.0, "worker_cap": 1, "jitter": 0.35},
    "normal": {"delay_floor": 0.0, "worker_cap": 10, "jitter": 0.15},
    "loud": {"delay_floor": 0.0, "worker_cap": 20, "jitter": 0.05},
}

PROFILE_NAMES = tuple(_PROFILES)

# Small, ordinary browser identities used only when rotation is opted into.
ROTATION_USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) "
    "Gecko/20100101 Firefox/127.0",
)


@dataclass(frozen=True)
class NoiseProfile:
    name: str
    delay_floor: float
    worker_cap: int
    jitter: float
    ua_rotation: bool = False

    def effective_delay(self, requested: float) -> float:
        """Operator delay wins when larger; profile floor otherwise."""
        try:
            req = float(requested or 0.0)
        except (TypeError, ValueError):
            req = 0.0
        return max(HARD_MIN_DELAY, req, self.delay_floor)

    def effective_workers(self, requested: int) -> int:
        try:
            req = int(requested or 1)
        except (TypeError, ValueError):
            req = 1
        return max(1, min(req, self.worker_cap, HARD_MAX_WORKERS))

    def paced_delay(self, requested: float,
                    rng: Optional[random.Random] = None) -> float:
        """Effective delay with bounded jitter; never below the floor."""
        base = self.effective_delay(requested)
        if base <= 0 or self.jitter <= 0:
            return base
        frac = min(self.jitter, HARD_MAX_JITTER)
        factor = (rng or random).uniform(1.0 - frac, 1.0 + frac)
        # Jitter may stretch a delay, never shrink it under the floor or
        # under an operator-set rate limit.
        return max(base, base * factor)

    def user_agent_for(self, index: int, configured: str = "") -> str:
        """Configured UA always wins; rotation only when opted in."""
        if configured and configured.strip() and \
                configured.strip().lower() != DEFAULT_USER_AGENT.lower():
            return configured
        if not self.ua_rotation:
            return configured or DEFAULT_USER_AGENT
        return ROTATION_USER_AGENTS[int(index or 0) % len(ROTATION_USER_AGENTS)]

    def to_dict(self, *, requested_delay: float = 0.0,
                requested_workers: int = 0) -> Dict[str, Any]:
        return {
            "name": self.name,
            "delay_floor_seconds": self.delay_floor,
            "worker_cap": self.worker_cap,
            "jitter_fraction": self.jitter,
            "ua_rotation": self.ua_rotation,
            "effective_delay_seconds": self.effective_delay(requested_delay),
            "effective_workers": self.effective_workers(requested_workers or 1),
            "hard_caps": {
                "max_workers": HARD_MAX_WORKERS,
                "max_jitter_fraction": HARD_MAX_JITTER,
            },
        }


def resolve_noise_profile(name: str = "normal",
                          ua_rotation: bool = False) -> NoiseProfile:
    key = str(name or "normal").strip().lower()
    if key not in _PROFILES:
        raise ValueError(
            f"Unknown noise profile {name!r}; expected one of "
            f"{', '.join(PROFILE_NAMES)}")
    spec = _PROFILES[key]
    return NoiseProfile(
        name=key,
        delay_floor=float(spec["delay_floor"]),
        worker_cap=int(spec["worker_cap"]),
        jitter=min(float(spec["jitter"]), HARD_MAX_JITTER),
        ua_rotation=bool(ua_rotation),
    )


def apply_noise_profile(settings: Any) -> NoiseProfile:
    """Clamp ``settings`` delay/workers in place; return the profile.

    Idempotent: re-applying (deepcopy, plan reload) keeps the same values
    because floors/caps only ever tighten.
    """
    profile = resolve_noise_profile(
        getattr(settings, "noise_profile", "normal") or "normal",
        ua_rotation=bool(getattr(settings, "ua_rotation", False)),
    )
    requested_delay = getattr(settings, "delay", 0.0) or 0.0
    # Remember the pre-profile request once, for honest reporting.
    if not hasattr(settings, "_requested_delay"):
        settings._requested_delay = float(requested_delay or 0.0)
    if not hasattr(settings, "_requested_workers"):
        settings._requested_workers = int(getattr(settings, "workers", 1) or 1)
    settings.delay = profile.effective_delay(requested_delay)
    if getattr(settings, "rate_limit_delay", None) is not None:
        settings.rate_limit_delay = settings.delay
    settings.workers = profile.effective_workers(
        getattr(settings, "workers", 1) or 1)
    settings.noise_profile = profile.name
    return profile


def noise_summary(settings: Any) -> Dict[str, Any]:
    profile = resolve_noise_profile(
        getattr(settings, "noise_profile", "normal") or "normal",
        ua_rotation=bool(getattr(settings, "ua_rotation", False)),
    )
    return profile.to_dict(
        requested_delay=float(getattr(settings, "_requested_delay",
                                      getattr(settings, "delay", 0.0)) or 0.0),
        requested_workers=int(getattr(settings, "_requested_workers",
                                      getattr(settings, "workers", 1)) or 1),
    )
