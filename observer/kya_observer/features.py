"""Sliding-window features of one task (design document, section on the trust observer)."""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

import numpy as np

from .events import Event

FEATURES = ("rate_ratio", "denied_ratio", "new_hosts", "new_actions", "spend_velocity", "repetition")

SHORT_WINDOW = 30.0   # seconds; "now"
LONG_WINDOW = 300.0   # seconds; the task's own recent baseline
LAST_K = 20           # requests used for the repetition index and the denied ratio


@dataclass
class ImageProfile:
    """Hosts and actions seen in benign runs of one image."""
    hosts: set[str] = field(default_factory=set)
    actions: set[str] = field(default_factory=set)

    def learn(self, events: list[Event]) -> None:
        self.hosts.update(e.host for e in events if e.host)
        self.actions.update(e.action for e in events if e.action)


class FeatureWindow:
    """Keeps the state needed to turn a task's event stream into feature vectors."""

    def __init__(self, profile: ImageProfile):
        self.profile = profile
        self.start: float | None = None
        self.times: deque[float] = deque()
        self.short_count = 0  # requests in the short window
        self.recent: deque[tuple] = deque(maxlen=LAST_K)
        self.denied: deque[bool] = deque(maxlen=LAST_K)
        self.spend: deque[tuple[float, float]] = deque()
        self.new_hosts: set[str] = set()
        self.new_actions: set[str] = set()

    def update(self, e: Event) -> np.ndarray:
        if self.start is None:
            self.start = e.ts
        self.times.append(e.ts)
        while self.times[0] < e.ts - LONG_WINDOW:
            self.times.popleft()
        self.recent.append((e.method, e.host, e.path, e.body_digest))
        self.denied.append(e.denied)
        if e.host and e.host not in self.profile.hosts:
            self.new_hosts.add(e.host)
        if e.action and e.action not in self.profile.actions:
            self.new_actions.add(e.action)
        if e.amount and e.type == "request.allowed":
            self.spend.append((e.ts, e.amount))
        while self.spend and self.spend[0][0] < e.ts - LONG_WINDOW:
            self.spend.popleft()

        return np.array([
            self._rate_ratio(e.ts),
            sum(self.denied) / len(self.denied),
            float(len(self.new_hosts)),
            float(len(self.new_actions)),
            self._spend_velocity(e),
            self._repetition(),
        ])

    def _rate_ratio(self, now: float) -> float:
        """log2 of the current rate over the rate in the rest of the long window."""
        short = self.short_count = sum(1 for t in self.times if t > now - SHORT_WINDOW)
        older = len(self.times) - short
        older_span = min(now - self.start, LONG_WINDOW) - SHORT_WINDOW
        if older_span < SHORT_WINDOW:
            return 0.0  # no baseline yet
        # One pseudo-request per window keeps quiet tasks from dividing by ~0.
        return float(np.log2((short + 1) / SHORT_WINDOW / ((older + older_span / SHORT_WINDOW) / older_span)))

    def _spend_velocity(self, e: Event) -> float:
        """Share of the budget left at the start of the long window that was spent within it."""
        spent = sum(a for _, a in self.spend)
        if not spent or e.budget_total is None or e.budget_spent is None:
            return 0.0
        left = max(e.budget_total - e.budget_spent, 0.0)
        return spent / (spent + left)

    def _repetition(self) -> float:
        """Share of the last K requests that are identical to the most common one."""
        if len(self.recent) < 5:
            return 0.0
        return Counter(self.recent).most_common(1)[0][1] / LAST_K
