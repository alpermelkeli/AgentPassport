"""Rule penalties, trust score and actions.

Differences from the formula in design document v0.3, each covered by a test:
  * recovery depends on elapsed time, not on the number of events. With per-event
    recovery an agent could win trust back faster by sending more harmless requests;
  * "budget > 80 % used" and "new action type" are charged once per task (and action),
    otherwise a legitimate task near the end of its budget would be suspended;
  * a "rate-spike" rule is added. An isolation forest reacts weakly to one extreme feature,
    so a flood of varied, allowed requests stays below the anomaly tolerance;
  * an event about an already seen request_id is dropped, so redelivery by the queue is
    harmless. Exactly one component must therefore report the outcome of a request: the
    verifier where there is one, the signing proxy otherwise.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

import numpy as np

from .events import EGRESS_DENIED, OUT_OF_SCOPE, REQUEST_DENIED, Event
from .features import FeatureWindow, ImageProfile
from .model import ImageModel

NORMAL, STEP_UP, SUSPEND = "normal", "step-up", "suspend"


@dataclass(frozen=True)
class Config:
    s0: float = 0.8
    recovery_half_life: float = 600.0  # seconds
    egress_denied: float = 0.15
    out_of_scope: float = 0.20
    new_action: float = 0.10
    budget_high: float = 0.10
    budget_threshold: float = 0.8
    rate_spike: float = 0.02           # per request while the spike lasts
    rate_spike_count: int = 60         # requests in the short window ...
    rate_spike_ratio: float = 3.0      # ... and log2 of the ratio to the task's own baseline
    beta: float = 0.15
    tau: float = 0.5
    step_up_below: float = 0.6
    suspend_below: float = 0.4
    use_rules: bool = True


@dataclass
class Decision:
    score: float
    action: str
    reasons: list[tuple[str, float]] = field(default_factory=list)


class TaskTrust:
    """Trust state of one running task."""

    def __init__(self, profile: ImageProfile, model: ImageModel | None = None, config: Config = Config()):
        self.config = config
        self.model = model
        self.window = FeatureWindow(profile)
        self.score = config.s0
        self.last_ts: float | None = None
        self.suspended = False
        self._requests: set[str] = set()
        self._charged: set[tuple] = set()

    def observe(self, e: Event, anomaly: float | None = None) -> Decision:
        """Update the score. `anomaly` may be passed in when scores were computed in a batch."""
        c = self.config
        if self.suspended:
            return Decision(self.score, SUSPEND)
        if e.request_id is not None:
            if e.request_id in self._requests:
                return Decision(self.score, self._action())
            self._requests.add(e.request_id)

        dt = 0.0 if self.last_ts is None else max(0.0, e.ts - self.last_ts)
        self.last_ts = e.ts if self.last_ts is None else max(self.last_ts, e.ts)
        recovery = 1 - math.exp(-math.log(2) * dt / c.recovery_half_life)

        x = self.window.update(e)
        reasons = self._rules(e, x) if c.use_rules else []
        if anomaly is None and self.model is not None:
            anomaly = float(self.model.score(x)[0])
        if anomaly is not None and anomaly > c.tau:
            reasons.append(("anomaly", c.beta * (anomaly - c.tau)))

        s = self.score + recovery * (c.s0 - self.score) - sum(p for _, p in reasons)
        self.score = float(np.clip(s, 0.0, 1.0))
        action = self._action()
        self.suspended = action == SUSPEND
        return Decision(self.score, action, reasons)

    def _rules(self, e: Event, x: np.ndarray) -> list[tuple[str, float]]:
        c, out = self.config, []
        if e.type == EGRESS_DENIED:
            out.append(("egress-denied", c.egress_denied))
        if e.type == REQUEST_DENIED and e.reason in OUT_OF_SCOPE:
            out.append(("out-of-scope", c.out_of_scope))
        if e.action and e.action not in self.window.profile.actions:
            self._once(out, ("new-action", e.action), "new-action", c.new_action)
        if e.budget_total and (e.budget_spent or 0) / e.budget_total > c.budget_threshold:
            self._once(out, ("budget",), "budget-high", c.budget_high)
        if self.window.short_count >= c.rate_spike_count and x[0] > c.rate_spike_ratio:
            out.append(("rate-spike", c.rate_spike))
        return out

    def _once(self, out: list, key: tuple, name: str, penalty: float) -> None:
        if key not in self._charged:
            self._charged.add(key)
            out.append((name, penalty))

    def _action(self) -> str:
        # Rounding keeps 0.8 - 0.2 on the "normal" side of the 0.6 threshold.
        s = round(self.score, 9)
        if s < self.config.suspend_below:
            return SUSPEND
        return STEP_UP if s < self.config.step_up_below else NORMAL
