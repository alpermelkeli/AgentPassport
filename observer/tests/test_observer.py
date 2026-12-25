import json
from pathlib import Path

import jsonschema
import pytest

from kya_observer.events import Event
from kya_observer.features import FeatureWindow, ImageProfile
from kya_observer.model import ImageModel
from kya_observer.scoring import NORMAL, STEP_UP, SUSPEND, TaskTrust
from kya_observer.simulate import ATTACKS, KINDS, attack, benign

SCHEMA = json.loads((Path(__file__).parents[1] / "schema/event.schema.json").read_text())
PROFILE = ImageProfile(hosts={"shop"}, actions={"order.create", "catalog.read"})


def ev(n, ts, type_="request.allowed", **kw):
    kw.setdefault("host", "shop")
    kw.setdefault("action", "catalog.read")
    kw.setdefault("path", f"/{n}")
    return Event(event_id=f"e{n}", request_id=f"r{n}", ts=ts, type=type_, source="verifier",
                 task="t", image="i", method="GET", **kw)


def trust():
    return TaskTrust(PROFILE)


def test_injection_example_is_suspended_on_second_denial():
    t = trust()
    assert t.observe(ev(0, 0)).action == NORMAL
    first = t.observe(ev(1, 10, "egress.denied", host="pay.evil.example", action=None))
    assert first.score == pytest.approx(0.65)
    second = t.observe(ev(2, 40, "request.denied", action="funds.transfer", reason="action_not_in_visa"))
    assert second.action == SUSPEND
    assert [name for name, _ in second.reasons] == ["out-of-scope", "new-action"]


def test_one_out_of_scope_mistake_stays_normal_two_need_step_up():
    t = trust()
    assert t.observe(ev(1, 0, "request.denied", reason="limit_exceeded")).action == NORMAL
    assert t.observe(ev(2, 60, "request.denied", reason="limit_exceeded")).action == STEP_UP


def test_approval_required_and_bad_signature_carry_no_penalty():
    t = trust()
    assert t.observe(ev(1, 0, "approval.requested", reason="approval_required")).score == 0.8
    assert t.observe(ev(2, 1, "request.denied", reason="bad_signature")).score == 0.8


def test_budget_penalty_is_charged_once():
    t = trust()
    for n in range(20):
        d = t.observe(ev(n, n, budget_total=100, budget_spent=90))
    assert d.score > 0.69


def test_recovery_depends_on_time_not_on_number_of_requests():
    quiet, chatty = trust(), trust()
    for t in (quiet, chatty):
        t.observe(ev(0, 0, "request.denied", reason="limit_exceeded"))
    for n in range(1, 60):
        chatty.observe(ev(n, n * 5))
    assert quiet.observe(ev(99, 300)).score == pytest.approx(chatty.observe(ev(99, 300)).score)


def test_score_never_exceeds_start_value():
    t = trust()
    assert max(t.observe(ev(n, n * 100)).score for n in range(50)) <= 0.8


def test_redelivered_event_is_counted_once():
    t = trust()
    e = ev(1, 0, "egress.denied")
    assert t.observe(e).score == t.observe(e).score


def test_suspension_is_final():
    t = trust()
    for n in range(4):
        t.observe(ev(n, n, "request.denied", reason="limit_exceeded"))
    assert t.observe(ev(9, 1e6)).action == SUSPEND


def test_repetition_index():
    w = FeatureWindow(PROFILE)
    for n in range(20):
        x = w.update(ev(0, n))
    assert x[5] == 1.0


def test_flood_of_varied_requests_triggers_rate_rule():
    t = trust()
    for n in range(60):
        t.observe(ev(n, n * 5))
    decisions = [t.observe(ev(100 + n, 300 + n * 0.3)) for n in range(200)]
    assert decisions[-1].action == SUSPEND
    assert any(name == "rate-spike" for d in decisions for name, _ in d.reasons)


@pytest.mark.parametrize("kind", KINDS)
def test_simulated_events_match_schema_and_round_trip(kind):
    events = list(benign(kind, 1).events)
    for name in ATTACKS:
        events += attack(name, kind, 2)[0]
    validator = jsonschema.Draft202012Validator(SCHEMA)
    for e in events:
        validator.validate(e.to_dict())
        assert Event.from_dict(e.to_dict()) == e


def test_model_is_deterministic_and_bounded():
    runs = [benign("shopping", i).events for i in range(20)]
    a, b = ImageModel().fit(runs), ImageModel().fit(runs)
    x = [[0, 0, 0, 0, 0, 0], [8, 1, 9, 9, 1, 1]]
    assert (a.score(x) == b.score(x)).all()
    assert ((0 <= a.score(x)) & (a.score(x) <= 1)).all()
