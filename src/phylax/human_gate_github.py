"""The GitHub device ceremony as a human-gate evidence verifier.

A human performs a fresh isolated ``gh`` login and posts one exact, unedited comment containing the change.
This reuses :func:`phylax.github_device_approval.verify_comment_ceremony` unchanged.

Assurance, stated plainly: **procedural evidence** that a mapped GitHub account made the decision, not an
independently attested MFA claim. The gate therefore lets only technical actions declare it. The comment
contains every fact of the change, so use a private repository.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar, Final

from .github_device_approval import _resolve_gh, _run, verify_comment_ceremony
from .human_gate import EvidenceMethod, HumanGateIntent, VerifiedHumanEvidence

SCHEMA: Final = "oramasys-human-gate-approval: v1"
ASSURANCE_LINE: Final = (
    "assurance: procedural-github-device-ceremony; not an independently attested MFA claim"
)


def gate_approval_body(intent: HumanGateIntent) -> str:
    """Render the exact comment the operator must post for this change.

    Every signed value sits in an indented code block, which GitHub shows literally: no value can open an HTML
    comment, start markup or close the block and so hide a fact from the operator.
    """
    shown = ("    " + line for line in intent.human_summary().split("\n"))
    return "\n".join((SCHEMA, ASSURANCE_LINE, "", *shown)) + "\n"


@dataclass(frozen=True, slots=True)
class GitHubCeremonyHumanVerifier:
    """Verify a fresh isolated-gh login plus the exact unedited comment for one change."""

    method: ClassVar[EvidenceMethod] = EvidenceMethod.GITHUB_CEREMONY

    config_dir: Path
    repository: str
    approvers: Mapping[int, str]
    runner: Callable[..., str] = _run
    gh_executable: Path | None = None
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)

    def __post_init__(self) -> None:
        """Resolve the CLI once so later PATH changes cannot redirect calls."""
        object.__setattr__(self, "gh_executable", _resolve_gh(self.gh_executable))

    def verify(self, intent: HumanGateIntent, evidence_ref: str) -> VerifiedHumanEvidence:
        """Spend the fresh login and prove the comment states exactly this change."""
        proof = verify_comment_ceremony(
            self,
            evidence_ref=evidence_ref,
            operator_principal=intent.operator_principal,
            expected_body=gate_approval_body(intent),
            review_expires_at=int(str(intent.preview_payload()["review_expires_at"])),
        )
        return VerifiedHumanEvidence(
            approval_id="github-ceremony:" + hashlib.sha256(evidence_ref.encode("utf-8")).hexdigest(),
            operator_principal=proof.principal,
            challenge_digest=intent.challenge_digest(),
            method=self.method,
            evidence_ref=evidence_ref,
            approved_at=proof.approved_at,
            expires_at=proof.expires_at,
        )
