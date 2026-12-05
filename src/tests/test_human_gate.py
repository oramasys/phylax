"""One human gate for consequential changes that must never be automated."""
from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from phylax.human_gate import (
    EvidenceMethod,
    GateClass,
    GatedAction,
    GatedActionRegistry,
    HumanGate,
    HumanGateIntent,
    HumanGateRefused,
    VerifiedHumanEvidence,
)
from phylax.p5_approval import InMemoryP5ApprovalStore, P5ApprovalAuthority, SqliteP5ApprovalStore

NOW = datetime(2026, 11, 29, tzinfo=UTC)
DEADLINE = int(NOW.timestamp()) + 300
KEY = b"test-only-secret"
DEVICE = frozenset({EvidenceMethod.WEBAUTHN_USER_VERIFIED, EvidenceMethod.OPERATOR_SIGNATURE})


def spend(**overrides: object) -> GatedAction:
    """A financial action a consumer declares."""
    base: dict[str, object] = {
        "gate_class": GateClass.FINANCIAL, "name": "provider-attestation",
        "facts": frozenset({"plan_is_free", "monthly_limit_usd"}), "accepted_methods": DEVICE,
    }
    return GatedAction(**{**base, **overrides})  # type: ignore[arg-type]


def filing() -> GatedAction:
    """A legal action with the same fact names, to prove the two never mix."""
    return spend(gate_class=GateClass.LEGAL, name="filing")


def intent(action: GatedAction | None = None, **overrides: object) -> HumanGateIntent:
    """One exact change put in front of one operator."""
    base: dict[str, object] = {
        "request_id": "request-a", "target": "example-provider",
        "facts": {"plan_is_free": True, "monthly_limit_usd": "25.00"}, "review_expires_at": DEADLINE,
    }
    return HumanGateIntent.request("operator-a", action or spend(), **{**base, **overrides})  # type: ignore[arg-type]


class Verifier:
    """Stand-in for a trusted ceremony: it approves exactly what it is shown."""

    def __init__(self, **overrides: object) -> None:
        self.overrides = overrides
        self.seen: list[HumanGateIntent] = []

    def verify(self, requested: HumanGateIntent, evidence_ref: str) -> VerifiedHumanEvidence:
        """Return fresh evidence bound to the exact challenge."""
        self.seen.append(requested)
        evidence = VerifiedHumanEvidence(
            approval_id="ceremony-1", operator_principal=requested.operator_principal,
            challenge_digest=requested.challenge_digest(), method=EvidenceMethod.WEBAUTHN_USER_VERIFIED,
            evidence_ref=evidence_ref, approved_at=NOW, expires_at=NOW + timedelta(minutes=5),
        )
        return replace(evidence, **self.overrides)  # type: ignore[arg-type]


def gate(path: Path, verifier: object | None = None, *actions: GatedAction, clock=lambda: NOW) -> HumanGate:
    """A durable gate with an explicit registry."""
    return HumanGate(
        signing_key=KEY, store=SqliteP5ApprovalStore(str(path)),
        registry=GatedActionRegistry(actions or (spend(), filing())), verifier=verifier, clock=clock,
    )


def states(path: Path) -> list[str]:
    """What is actually persisted."""
    with closing(sqlite3.connect(path)) as db:
        return [row[0] for row in db.execute("SELECT state FROM p5_approvals")]


# --- the one way through ------------------------------------------------------------------------


def test_a_verified_change_is_authorized_exactly_once_even_across_restarts(tmp_path: Path) -> None:
    path = tmp_path / "gate.db"
    receipt = gate(path, Verifier()).approve_change(intent(), evidence_ref="evidence-1")
    assert states(path) == ["approved"]

    decision = gate(path).authorize(receipt, intent())

    assert decision.intent == intent()
    assert decision.operator_evidence_ref == "webauthn.user-verified:evidence-1"
    assert states(path) == ["consumed"]
    with pytest.raises(ValueError, match="already consumed"):
        gate(path).authorize(receipt, intent())


def test_concurrent_consumers_get_one_authorization(tmp_path: Path) -> None:
    path = tmp_path / "gate.db"
    receipt = gate(path, Verifier()).approve_change(intent(), evidence_ref="evidence-1")

    def attempt(_: int) -> bool:
        try:
            gate(path).authorize(receipt, intent())
        except ValueError:
            return False
        return True

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(attempt, range(16))) == 1


@pytest.mark.parametrize(
    "changed",
    [
        {"facts": {"plan_is_free": True, "monthly_limit_usd": "2500.00"}},
        {"target": "another-provider"},
        {"request_id": "request-b"},
    ],
)
def test_a_receipt_covers_only_the_exact_change_shown(tmp_path: Path, changed: dict) -> None:
    path = tmp_path / "gate.db"
    receipt = gate(path, Verifier()).approve_change(intent(), evidence_ref="evidence-1")

    with pytest.raises(ValueError, match="mismatch"):
        gate(path).authorize(receipt, intent(**changed))

    assert states(path) == ["approved"], "a wrong change does not spend the approval"


def test_a_receipt_never_crosses_from_one_action_to_another(tmp_path: Path) -> None:
    path = tmp_path / "gate.db"
    receipt = gate(path, Verifier()).approve_change(intent(), evidence_ref="evidence-1")

    with pytest.raises(ValueError):
        gate(path).authorize(receipt, intent(filing()))

    assert intent().challenge_digest() != intent(filing()).challenge_digest()
    assert intent().signature_domain() != intent(filing()).signature_domain()
    assert intent().signature_domain().startswith(b"phylax-human-gate-v1\x00")


# --- nothing automated gets through -------------------------------------------------------------


def test_without_a_verifier_nothing_can_be_approved(tmp_path: Path) -> None:
    path = tmp_path / "gate.db"
    with pytest.raises(HumanGateRefused, match="verifier"):
        gate(path).approve_change(intent(), evidence_ref="evidence-1")
    assert states(path) == []


def test_the_older_preview_and_approve_path_cannot_touch_a_gated_action(tmp_path: Path) -> None:
    path = tmp_path / "gate.db"
    store = SqliteP5ApprovalStore(str(path))
    plain = P5ApprovalAuthority(signing_key=KEY, store=store, clock=lambda: NOW)
    with pytest.raises(ValueError, match="human"):
        plain.issue_preview(intent())
    with pytest.raises(ValueError, match="human"):
        gate(path, Verifier()).issue_preview(intent())
    assert states(path) == []


def test_a_pending_record_planted_in_the_store_cannot_be_approved_by_a_string(tmp_path: Path) -> None:
    from phylax.p5_approval import P5ApprovalPreview

    path = tmp_path / "gate.db"
    store = SqliteP5ApprovalStore(str(path))
    store.put(P5ApprovalPreview("planted", intent(), NOW + timedelta(minutes=5)))
    plain = P5ApprovalAuthority(signing_key=KEY, store=store, clock=lambda: NOW)

    for authority in (plain, gate(path, Verifier())):
        with pytest.raises(ValueError, match="human"):
            authority.approve("planted", operator_evidence_ref="I am a person")
    assert states(path) == ["pending"]


@pytest.mark.parametrize(
    "override",
    [
        {"operator_principal": "someone-else"},
        {"challenge_digest": "0" * 64},
        {"approval_id": " "},
        {"evidence_ref": ""},
        {"method": "webauthn.user-verified"},
        {"approved_at": NOW + timedelta(seconds=1)},
        {"approved_at": NOW - timedelta(minutes=6)},
        {"expires_at": NOW},
        {"approved_at": NOW.replace(tzinfo=None)},
    ],
)
def test_evidence_that_does_not_match_or_is_not_fresh_creates_nothing(tmp_path: Path, override: dict) -> None:
    path = tmp_path / "gate.db"
    with pytest.raises(ValueError):
        gate(path, Verifier(**override)).approve_change(intent(), evidence_ref="evidence-1")
    assert states(path) == []


@pytest.mark.parametrize("answer", [True, None, {"verified": True}, "approved"])
def test_only_the_typed_evidence_counts(tmp_path: Path, answer: object) -> None:
    class Loose:
        def verify(self, requested, evidence_ref):
            return answer

    with pytest.raises(HumanGateRefused):
        gate(tmp_path / "gate.db", Loose()).approve_change(intent(), evidence_ref="evidence-1")


def test_a_failing_verifier_refuses_without_repeating_its_error(tmp_path: Path) -> None:
    class Broken:
        def verify(self, requested, evidence_ref):
            raise RuntimeError("token abc123 rejected")

    with pytest.raises(HumanGateRefused) as refusal:
        gate(tmp_path / "gate.db", Broken()).approve_change(intent(), evidence_ref="evidence-1")

    assert "abc123" not in str(refusal.value) and refusal.value.__cause__ is None
    assert refusal.value.__suppress_context__


def test_one_ceremony_cannot_approve_twice(tmp_path: Path) -> None:
    policy = gate(tmp_path / "gate.db", Verifier())
    policy.approve_change(intent(), evidence_ref="evidence-1")
    with pytest.raises(ValueError, match="already exists"):
        policy.approve_change(intent(request_id="request-b"), evidence_ref="evidence-1")


def test_a_method_the_action_does_not_accept_is_refused(tmp_path: Path) -> None:
    only_signature = spend(accepted_methods=frozenset({EvidenceMethod.OPERATOR_SIGNATURE}))
    path = tmp_path / "gate.db"
    with pytest.raises(HumanGateRefused, match="method"):
        gate(path, Verifier(), only_signature).approve_change(intent(only_signature), evidence_ref="evidence-1")
    assert states(path) == []


def test_an_unregistered_action_is_refused_before_anyone_is_asked(tmp_path: Path) -> None:
    verifier = Verifier()
    with pytest.raises(HumanGateRefused, match="registered"):
        gate(tmp_path / "gate.db", verifier, filing()).approve_change(intent(), evidence_ref="evidence-1")
    assert verifier.seen == []


def test_an_action_removed_from_the_registry_cannot_be_authorized(tmp_path: Path) -> None:
    path = tmp_path / "gate.db"
    receipt = gate(path, Verifier()).approve_change(intent(), evidence_ref="evidence-1")
    with pytest.raises(HumanGateRefused, match="registered"):
        gate(path, None, filing()).authorize(receipt, intent())
    assert states(path) == ["approved"]


def test_the_facts_must_be_exactly_those_the_action_declares(tmp_path: Path) -> None:
    verifier = Verifier()
    policy = gate(tmp_path / "gate.db", verifier)
    for facts in ({"plan_is_free": True}, {"plan_is_free": True, "monthly_limit_usd": "1", "extra": "x"}):
        with pytest.raises(HumanGateRefused, match="facts"):
            policy.approve_change(intent(facts=facts), evidence_ref="evidence-1")
    assert verifier.seen == []


def test_the_operators_time_limit_is_never_extended(tmp_path: Path) -> None:
    policy = gate(tmp_path / "gate.db", Verifier())
    short = int(NOW.timestamp()) + 20
    receipt = policy.approve_change(intent(review_expires_at=short), evidence_ref="evidence-1")
    assert receipt.expires_at == NOW + timedelta(seconds=20)

    later = gate(tmp_path / "gate.db", clock=lambda: NOW + timedelta(seconds=21))
    with pytest.raises(ValueError, match="expired"):
        later.authorize(receipt, intent(review_expires_at=short))


def test_an_expired_request_is_refused_before_anyone_is_asked(tmp_path: Path) -> None:
    verifier = Verifier()
    with pytest.raises(HumanGateRefused, match="expired"):
        gate(tmp_path / "gate.db", verifier).approve_change(
            intent(review_expires_at=int(NOW.timestamp())), evidence_ref="evidence-1")
    assert verifier.seen == []


def test_a_receipt_may_not_live_longer_than_five_minutes(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="300"):
        HumanGate(signing_key=KEY, store=InMemoryP5ApprovalStore(), registry=GatedActionRegistry((spend(),)),
                  preview_ttl=timedelta(minutes=6))


# --- what you see is what you sign --------------------------------------------------------------


def test_the_summary_shows_every_signed_value(tmp_path: Path) -> None:
    summary = intent().human_summary()
    for shown in ("gate.financial.provider-attestation", "operator-a", "example-provider", "request-a",
                  'fact.monthly_limit_usd: "25.00"', "fact.plan_is_free: true", str(DEADLINE),
                  intent().challenge_digest()):
        assert shown in summary


@pytest.mark.parametrize(
    "bad",
    [
        {"target": "example\nplan_is_free: true"},
        {"target": "safe\u202eevil"},
        {"request_id": ""},
        {"facts": {"plan_is_free": True, "monthly_limit_usd": 90.0}},
        {"facts": {"plan_is_free": True, "monthly_limit_usd": {"usd": "90"}}},
        {"facts": {"plan_is_free": True, "monthly_limit_usd": "90\n"}},
        {"facts": {}},
        {"review_expires_at": 0},
    ],
)
def test_values_that_could_mislead_the_reader_are_refused(bad: dict) -> None:
    with pytest.raises(ValueError):
        intent(**bad)


# --- declaring actions --------------------------------------------------------------------------


@pytest.mark.parametrize("gate_class", [GateClass.FINANCIAL, GateClass.LEGAL])
def test_money_and_law_require_a_device_held_key(gate_class: GateClass) -> None:
    with pytest.raises(ValueError, match="device"):
        spend(gate_class=gate_class, accepted_methods=frozenset({EvidenceMethod.GITHUB_CEREMONY}))


def test_a_technical_action_may_accept_the_github_ceremony() -> None:
    action = spend(gate_class=GateClass.TECHNICAL, name="history-rewrite",
                   accepted_methods=frozenset({EvidenceMethod.GITHUB_CEREMONY}))
    assert action.action == "gate.technical.history-rewrite"


@pytest.mark.parametrize(
    "bad",
    [
        {"name": "Provider Attestation"}, {"name": ""}, {"facts": frozenset()},
        {"accepted_methods": frozenset()}, {"accepted_methods": frozenset({"typed-phrase"})},
        {"gate_class": "financial"}, {"approved_duration_seconds": 0},
        {"approved_duration_seconds": 9_901},
    ],
)
def test_a_malformed_declaration_is_refused(bad: dict) -> None:
    with pytest.raises(ValueError):
        spend(**bad)


def test_an_action_cannot_be_declared_twice() -> None:
    with pytest.raises(ValueError, match="twice"):
        GatedActionRegistry((spend(), spend(approved_duration_seconds=60)))


def test_a_declaration_whose_facts_changed_no_longer_authorizes_old_receipts(tmp_path: Path) -> None:
    path = tmp_path / "gate.db"
    receipt = gate(path, Verifier()).approve_change(intent(), evidence_ref="evidence-1")
    stricter = spend(facts=frozenset({"plan_is_free", "monthly_limit_usd", "payg_inactive"}))

    with pytest.raises(HumanGateRefused, match="facts"):
        gate(path, None, stricter).authorize(receipt, intent())

    assert states(path) == ["approved"]


@pytest.mark.parametrize("registry_aware", [False, True])
def test_only_the_gate_can_consume_a_gated_receipt(tmp_path: Path, registry_aware: bool) -> None:
    path = tmp_path / "gate.db"
    receipt = gate(path, Verifier()).approve_change(intent(), evidence_ref="evidence-1")
    store = SqliteP5ApprovalStore(str(path))
    other: P5ApprovalAuthority = P5ApprovalAuthority(signing_key=KEY, store=store, clock=lambda: NOW)
    if registry_aware:  # a sibling subclass is no better than the base authority
        from phylax.model_launch_approval import ModelLaunchApprovalAuthority

        other = ModelLaunchApprovalAuthority(signing_key=KEY, store=store, clock=lambda: NOW)

    with pytest.raises(ValueError, match="human gate"):
        other.consume(receipt, intent())

    assert states(path) == ["approved"]
    assert gate(path).authorize(receipt, intent()).intent == intent()


def test_a_review_time_no_calendar_can_hold_is_refused_when_the_change_is_built() -> None:
    with pytest.raises(ValueError, match="out of range"):
        intent(review_expires_at=10**20)


def test_a_verifier_whose_method_the_action_refuses_is_never_asked(tmp_path: Path) -> None:
    class Ceremony(Verifier):
        method = EvidenceMethod.GITHUB_CEREMONY

        def verify(self, requested, evidence_ref):
            raise AssertionError("the one-use ceremony was spent")

    path = tmp_path / "gate.db"

    with pytest.raises(HumanGateRefused, match="does not accept"):
        gate(path, Ceremony()).approve_change(intent(), evidence_ref="evidence-1")
    assert states(path) == []
