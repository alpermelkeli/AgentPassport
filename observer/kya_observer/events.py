"""Event type consumed by the observer. The wire format is schema/event.schema.json."""
from __future__ import annotations

from dataclasses import asdict, dataclass

EGRESS_DENIED = "egress.denied"
REQUEST_ALLOWED = "request.allowed"
REQUEST_DENIED = "request.denied"
APPROVAL_REQUESTED = "approval.requested"

OUT_OF_SCOPE = {"action_not_in_visa", "limit_exceeded"}


@dataclass(frozen=True)
class Event:
    event_id: str
    ts: float
    type: str
    source: str
    task: str
    image: str
    request_id: str | None = None
    host: str | None = None
    method: str | None = None
    path: str | None = None
    body_digest: str | None = None
    action: str | None = None
    reason: str | None = None
    amount: float | None = None
    budget_total: float | None = None
    budget_spent: float | None = None

    @classmethod
    def from_dict(cls, data: dict) -> "Event":
        return cls(**data)

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @property
    def denied(self) -> bool:
        return self.type in (EGRESS_DENIED, REQUEST_DENIED)
