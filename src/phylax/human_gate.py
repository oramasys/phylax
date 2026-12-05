"""One human gate for consequential changes that must never be automated.

A consumer declares each financial, legal or technical action it protects. A change is approved only when a
trusted ceremony verifier proves that the named operator approved exactly what was shown, and the resulting
HMAC receipt authorizes that one change once. There is no pending preview, no approval by string, no policy
or autonomous path, and no verifier by default, so an unconfigured gate refuses everything.

The HMAC receipt protects integrity between this gate and its consumer. It is not the proof of a human:
anything that can read the signing key or write the store can forge it, so a deployment must keep both where
agents cannot. Contract: ``docs/human-gate.md``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from types import MappingProxyType
from typing import Callable, Final, Protocol

from .p5_approval import (
    P5ApprovalAuthority,
    P5ApprovalDecision,
    P5ApprovalIntent,
    P5ApprovalPreview,
    P5ApprovalReceipt,
    P5ApprovalStore,
    _canonical_bytes,
    _require_positive_int,
    _utc_timestamp,
)

ACTION_PREFIX: Final = "gate."
_DOMAIN: Final = b"phylax-human-gate-v1\x00"
_MAX_RECEIPT_TTL: Final = timedelta(minutes=5)
_MAX_USE_SECONDS: Final = 9_900
_MAX_TEXT: Final = 512
_NAME: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_FACT: Final = re.compile(r"[a-z][a-z0-9_]*")
_PAYLOAD: Final = frozenset({"request_id", "target", "facts", "review_expires_at"})


class HumanGateRefused(ValueError):
    """The change is not authorized. The message never carries verifier or evidence detail."""


class GateClass(str, Enum):
    """What kind of consequence the operator is accepting."""

    FINANCIAL = "financial"
    LEGAL = "legal"
    TECHNICAL = "technical"


class EvidenceMethod(str, Enum):
    """The ceremonies a verifier may report. A typed phrase, a click or a bearer token cannot be expressed."""

    WEBAUTHN_USER_VERIFIED = "webauthn.user-verified"
    OPERATOR_SIGNATURE = "operator.signed-assertion"
    GITHUB_CEREMONY = "github.device-ceremony"


DEVICE_METHODS: Final = frozenset({EvidenceMethod.WEBAUTHN_USER_VERIFIED, EvidenceMethod.OPERATOR_SIGNATURE})
_DEVICE_ONLY: Final = frozenset({GateClass.FINANCIAL, GateClass.LEGAL})


def _text(value: object, name: str) -> str:
    """Return a short single line with no control or direction-changing characters."""
    if not isinstance(value, str) or not value.strip() or len(value) > _MAX_TEXT or not value.isprintable():
        raise ValueError(f"{name} must be one short printable line")
    return value


@dataclass(frozen=True, slots=True)
class GatedAction:
    """One protected action as its owner declares it."""

    gate_class: GateClass
    name: str
    facts: frozenset[str]
    accepted_methods: frozenset[EvidenceMethod]
    approved_duration_seconds: int = 300

    def __post_init__(self) -> None:
        """Refuse a declaration that is vague, open-ended or weaker than its class allows."""
        if not isinstance(self.gate_class, GateClass):
            raise ValueError("a gated action needs a gate class")
        if not isinstance(self.name, str) or not _NAME.fullmatch(self.name):
            raise ValueError("a gated action name is lowercase words joined by hyphens")
        if (not isinstance(self.facts, frozenset) or not self.facts
                or any(not isinstance(fact, str) or not _FACT.fullmatch(fact) for fact in self.facts)):
            raise ValueError("a gated action declares the facts the operator approves")
        methods = self.accepted_methods
        if (not isinstance(methods, frozenset) or not methods
                or any(not isinstance(method, EvidenceMethod) for method in methods)):
            raise ValueError("a gated action names the evidence methods it accepts")
        if self.gate_class in _DEVICE_ONLY and not methods <= DEVICE_METHODS:
            raise ValueError("financial and legal actions accept only a device-held key")
        if _require_positive_int(self.approved_duration_seconds, "approved duration") > _MAX_USE_SECONDS:
            raise ValueError(f"approved duration must not exceed {_MAX_USE_SECONDS} seconds")

    @property
    def action(self) -> str:
        """The signed action identifier."""
        return f"{ACTION_PREFIX}{self.gate_class.value}.{self.name}"


class GatedActionRegistry:
    """The closed set of actions one deployment protects, fixed by its composition root."""

    def __init__(self, actions: Iterable[GatedAction]) -> None:
        """Index the declarations; the same action twice is a configuration error."""
        declared: dict[str, GatedAction] = {}
        for item in actions:
            if item.action in declared:
                raise ValueError(f"gated action declared twice: {item.action}")
            declared[item.action] = item
        self._actions: Mapping[str, GatedAction] = MappingProxyType(declared)

    def require(self, action: str) -> GatedAction:
        """Return the declaration, or refuse."""
        declared = self._actions.get(action)
        if declared is None:
            raise HumanGateRefused("the action is not registered with this gate")
        return declared


@dataclass(frozen=True, slots=True)
class HumanGateIntent(P5ApprovalIntent):
    """The exact change put in front of one operator."""

    action: str = ""

    def __post_init__(self) -> None:
        """Accept only canonical, flat, printable values: what is shown is what is signed."""
        _text(self.operator_principal, "operator_principal")
        parts = self.action.split(".") if isinstance(self.action, str) else []
        if (len(parts) != 3 or not self.action.startswith(ACTION_PREFIX)
                or parts[1] not in {item.value for item in GateClass} or not _NAME.fullmatch(parts[2])):
            raise ValueError("a gated action identifier is required")
        try:
            payload = json.loads(self.canonical_preview_json)
        except (TypeError, ValueError) as exc:
            raise ValueError("canonical change JSON is required") from exc
        if (not isinstance(payload, dict) or set(payload) != _PAYLOAD
                or _canonical_bytes(payload).decode("utf-8") != self.canonical_preview_json):
            raise ValueError("the change must use canonical JSON with exactly its four fields")
        _text(payload["request_id"], "request_id")
        _text(payload["target"], "target")
        review_at = _require_positive_int(payload["review_expires_at"], "review_expires_at")
        try:
            datetime.fromtimestamp(review_at, tz=UTC)
        except (OverflowError, OSError, ValueError):
            raise ValueError("review_expires_at is out of range") from None
        facts = payload["facts"]
        if not isinstance(facts, dict) or not facts:
            raise ValueError("the change must state its facts")
        for key, value in facts.items():
            if not _FACT.fullmatch(key):
                raise ValueError("fact names are lowercase identifiers")
            if isinstance(value, str):
                _text(value, key)
            elif not isinstance(value, int):  # bool is an int; floats, nulls and containers are refused
                raise ValueError("a fact is text, a whole number or true/false")

    @classmethod
    def request(
        cls, operator_principal: str, action: GatedAction, *, request_id: str, target: str,
        facts: Mapping[str, object], review_expires_at: int,
    ) -> HumanGateIntent:
        """Freeze one change for one declared action."""
        payload: dict[str, object] = {
            "request_id": request_id, "target": target, "facts": dict(facts),
            "review_expires_at": review_expires_at,
        }
        return cls(operator_principal, _canonical_bytes(payload).decode("utf-8"), action.action)

    def signature_domain(self) -> bytes:
        """Separate every action's receipts from each other and from all older ones."""
        return _DOMAIN + self.action.encode("ascii") + b"\x00"

    def challenge_digest(self) -> str:
        """The value a ceremony must bind: the action, the operator and every shown value."""
        return hashlib.sha256(self.signature_domain() + _canonical_bytes(dict(self.claims()))).hexdigest()

    def human_summary(self) -> str:
        """The text an operator reads. Every signed value appears once, on its own line."""
        payload = self.preview_payload()
        facts = payload["facts"]
        assert isinstance(facts, dict)
        return "\n".join((
            f"action: {self.action}",
            f"operator_principal: {self.operator_principal}",
            f"target: {json.dumps(payload['target'], ensure_ascii=False)}",
            f"request_id: {json.dumps(payload['request_id'], ensure_ascii=False)}",
            *(f"fact.{key}: {json.dumps(facts[key], ensure_ascii=False)}" for key in sorted(facts)),
            f"review_expires_at: {payload['review_expires_at']}",
            f"challenge: {self.challenge_digest()}",
        ))


@dataclass(frozen=True, slots=True)
class VerifiedHumanEvidence:
    """Facts returned only by the configured trusted verifier, never from a client body."""

    approval_id: str
    operator_principal: str
    challenge_digest: str
    method: EvidenceMethod
    evidence_ref: str
    approved_at: datetime
    expires_at: datetime


class HumanEvidenceVerifier(Protocol):
    """Authenticate an operator's ceremony and bind it to this exact change.

    A verifier with one fixed method also declares it as ``method``: the gate then refuses an action that does not
    accept it before the one-use ceremony is spent. The evidence is checked again after verification either way.
    """

    def verify(self, intent: HumanGateIntent, evidence_ref: str) -> VerifiedHumanEvidence:
        """Return fresh, single-use ceremony facts, or raise."""
        ...


class HumanGate(P5ApprovalAuthority):
    """Approve a declared change after verified human evidence, then authorize it exactly once."""

    _consumes_gated_actions = True  # consume() below checks the declaration first

    def __init__(
        self, *, signing_key: bytes, store: P5ApprovalStore, registry: GatedActionRegistry,
        verifier: HumanEvidenceVerifier | None = None, clock: Callable[[], datetime] | None = None,
        preview_ttl: timedelta = _MAX_RECEIPT_TTL,
    ) -> None:
        """Without a verifier the gate can still consume receipts, but can approve nothing."""
        if preview_ttl > _MAX_RECEIPT_TTL:
            raise ValueError("a gated receipt must not exceed 300 seconds")
        super().__init__(signing_key=signing_key, store=store, clock=clock, preview_ttl=preview_ttl)
        self._registry = registry
        self._verifier = verifier

    def issue_preview(self, intent: P5ApprovalIntent) -> P5ApprovalPreview:
        """Refuse: nothing is recorded before a human has been verified."""
        raise HumanGateRefused("a gated action needs verified human evidence before creation")

    def approve(
        self, preview_id: str, *, operator_evidence_ref: str, approved_duration_seconds: int | None = None,
    ) -> P5ApprovalReceipt:
        """Refuse: a string is not human evidence."""
        raise HumanGateRefused("human evidence is accepted only through approve_change")

    def approve_change(self, intent: HumanGateIntent, *, evidence_ref: str) -> P5ApprovalReceipt:
        """Verify the operator's decision on exactly this change, then record approved authority."""
        action = self._declared(intent)
        payload = intent.preview_payload()
        review_deadline = datetime.fromtimestamp(int(str(payload["review_expires_at"])), tz=UTC)
        if review_deadline <= self._now():
            raise HumanGateRefused("the request has expired")
        if self._verifier is None:
            raise HumanGateRefused("no human-evidence verifier is configured")
        if not isinstance(evidence_ref, str) or not evidence_ref.strip():
            raise HumanGateRefused("human evidence is required")
        declared_method = getattr(self._verifier, "method", None)
        if declared_method is not None and declared_method not in action.accepted_methods:
            raise HumanGateRefused("this action does not accept that evidence method")
        try:
            evidence = self._verifier.verify(intent, evidence_ref)
        except Exception:
            raise HumanGateRefused("the human evidence was not verified") from None
        now = self._now()  # a ceremony takes time: judge freshness after it
        self._check_evidence(evidence, intent, action, now)
        deadline = min(now + self._preview_ttl, evidence.expires_at, review_deadline)
        if deadline <= now:
            raise HumanGateRefused("the approval expired before it could be recorded")
        recorded = f"{evidence.method.value}:{evidence.evidence_ref}"
        preview = P5ApprovalPreview(evidence.approval_id, intent, deadline)
        receipt = self._make_receipt(preview, recorded, action.approved_duration_seconds, evidence.approved_at)
        self._store.put_approved(preview, receipt, recorded, evidence.approved_at, clock=self._now)
        return receipt

    def authorize(self, receipt: P5ApprovalReceipt, intent: HumanGateIntent) -> P5ApprovalDecision:
        """Spend the receipt on this exact change. The caller performs the change only if this returns."""
        return self.consume(receipt, intent)

    def consume(self, receipt: P5ApprovalReceipt, intent: P5ApprovalIntent) -> P5ApprovalDecision:
        """Consume once, only while the action is still declared."""
        self._declared(intent)
        return super().consume(receipt, intent)

    def _declared(self, intent: P5ApprovalIntent) -> GatedAction:
        """Return the current declaration for a change made by this module, with exactly its facts."""
        if type(intent) is not HumanGateIntent:
            raise HumanGateRefused("a gated change is required")
        action = self._registry.require(intent.action)
        facts = intent.preview_payload()["facts"]
        assert isinstance(facts, dict)
        if set(facts) != action.facts:
            raise HumanGateRefused("the facts are not those the action declares")
        return action

    def _check_evidence(
        self, evidence: object, intent: HumanGateIntent, action: GatedAction, now: datetime,
    ) -> None:
        """Hold the verifier's answer to the exact change, an accepted method and a fresh moment."""
        if not isinstance(evidence, VerifiedHumanEvidence):
            raise HumanGateRefused("the verifier returned no human evidence")
        if not isinstance(evidence.method, EvidenceMethod) or evidence.method not in action.accepted_methods:
            raise HumanGateRefused("this action does not accept that evidence method")
        digest = evidence.challenge_digest
        if (
            evidence.operator_principal != intent.operator_principal
            or not isinstance(digest, str) or not digest.isascii()
            or not hmac.compare_digest(digest, intent.challenge_digest())
            or not isinstance(evidence.approval_id, str) or not evidence.approval_id.strip()
            or not isinstance(evidence.evidence_ref, str) or not evidence.evidence_ref.strip()
        ):
            raise HumanGateRefused("the human evidence does not match this change")
        if not isinstance(evidence.approved_at, datetime) or not isinstance(evidence.expires_at, datetime):
            raise HumanGateRefused("the human evidence carries no usable times")
        _utc_timestamp(evidence.approved_at)
        _utc_timestamp(evidence.expires_at)
        if evidence.approved_at > now or now - evidence.approved_at >= self._preview_ttl:
            raise HumanGateRefused("the human evidence is not fresh")
