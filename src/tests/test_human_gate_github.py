"""The existing GitHub device ceremony as one evidence verifier for the human gate (technical actions)."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from phylax.github_device_approval import MODEL_AUTH_MARKER
from phylax.human_gate import (
    EvidenceMethod,
    GateClass,
    GatedAction,
    GatedActionRegistry,
    HumanGate,
    HumanGateIntent,
    HumanGateRefused,
)
from phylax.human_gate_github import GitHubCeremonyHumanVerifier, gate_approval_body
from phylax.p5_approval import InMemoryP5ApprovalStore

NOW = datetime(2026, 11, 29, tzinfo=UTC)
EVIDENCE = "https://github.com/acme/control/issues/7#issuecomment-17"
ACCOUNT = json.dumps({"login": "operator", "id": 7})
REWRITE = GatedAction(
    gate_class=GateClass.TECHNICAL, name="history-rewrite", facts=frozenset({"branch", "commits"}),
    accepted_methods=frozenset({EvidenceMethod.GITHUB_CEREMONY}),
)


@pytest.fixture(autouse=True)
def no_ambient_github_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the ceremony independent of workstation token exports."""
    for name in (
        "GH_TOKEN", "GITHUB_TOKEN", "GITHUB_PERSONAL_ACCESS_TOKEN", "GITHUB_COPILOT_PAT",
        "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_HOST", "GITHUB_HOST", "GH_REPO",
        "GH_PROMPT_DISABLED", "GH_NO_UPDATE_NOTIFIER", "GH_DEBUG", "GH_PAGER", "PAGER",
        "CLICOLOR_FORCE", "NO_COLOR",
    ):
        monkeypatch.delenv(name, raising=False)


def change(commits: int = 3) -> HumanGateIntent:
    """One technical change awaiting its operator."""
    return HumanGateIntent.request(
        "operator-a", REWRITE, request_id="request-a", target="acme/control",
        facts={"branch": "main", "commits": commits}, review_expires_at=int(NOW.timestamp()) + 300,
    )


def comment(body: str, user_id: int = 7) -> str:
    """The GitHub readback of one unedited comment."""
    return json.dumps({
        "id": 17, "html_url": EVIDENCE, "user": {"login": "operator", "id": user_id}, "body": body,
        "created_at": "2026-11-29T00:00:00Z", "updated_at": "2026-11-29T00:00:00Z",
    })


def build(tmp_path: Path, responses: list[str]) -> HumanGate:
    """A real gate and a real verifier around a fake CLI."""
    config = tmp_path / "isolated"
    config.mkdir(mode=0o700, exist_ok=True)
    marker = config / MODEL_AUTH_MARKER
    marker.write_text(json.dumps({
        "schema": 1, "account": "operator", "account_id": 7, "issued_at": int(NOW.timestamp()),
    }), encoding="utf-8")
    marker.chmod(0o600)
    gh = tmp_path / "gh"
    gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    gh.chmod(0o700)
    queue = iter(responses)
    verifier = GitHubCeremonyHumanVerifier(
        config_dir=config, repository="acme/control", approvers={7: "operator-a"},
        runner=lambda command, *, env, capture_output, timeout: next(queue), gh_executable=gh,
        clock=lambda: NOW,
    )
    return HumanGate(
        signing_key=b"test-only-secret", store=InMemoryP5ApprovalStore(),
        registry=GatedActionRegistry((REWRITE,)), verifier=verifier, clock=lambda: NOW,
    )


def test_the_exact_comment_authorizes_the_change_once(tmp_path: Path) -> None:
    gate = build(tmp_path, [ACCOUNT, comment(gate_approval_body(change()))])

    receipt = gate.approve_change(change(), evidence_ref=EVIDENCE)
    decision = gate.authorize(receipt, change())

    assert decision.operator_evidence_ref == f"github.device-ceremony:{EVIDENCE}"
    with pytest.raises(ValueError, match="already consumed"):
        gate.authorize(receipt, change())


def test_the_comment_states_the_change_and_how_weak_the_proof_is() -> None:
    body = gate_approval_body(change())

    assert "not an independently attested MFA claim" in body
    assert "\n".join("    " + line for line in change().human_summary().split("\n")) in body


def test_a_comment_for_a_different_change_approves_nothing(tmp_path: Path) -> None:
    gate = build(tmp_path, [ACCOUNT, comment(gate_approval_body(change(commits=1)))])

    with pytest.raises(HumanGateRefused):
        gate.approve_change(change(commits=300), evidence_ref=EVIDENCE)


def test_an_account_that_is_not_the_named_operator_approves_nothing(tmp_path: Path) -> None:
    other = json.dumps({"login": "someone", "id": 8})
    gate = build(tmp_path, [other, comment(gate_approval_body(change()), user_id=8)])

    with pytest.raises(HumanGateRefused):
        gate.approve_change(change(), evidence_ref=EVIDENCE)


def test_one_login_cannot_be_used_twice(tmp_path: Path) -> None:
    gate = build(tmp_path, [ACCOUNT, comment(gate_approval_body(change())), ACCOUNT, comment("x")])
    gate.approve_change(change(), evidence_ref=EVIDENCE)

    with pytest.raises(HumanGateRefused):
        gate.approve_change(change(commits=4), evidence_ref=EVIDENCE)


def test_no_signed_value_can_hide_text_from_the_operator() -> None:
    """GitHub shows an indented block literally: no value can open a comment or close the block."""
    hostile = HumanGateIntent.request(
        "operator-a", REWRITE, request_id="``` -->", target="acme/control <!--",
        facts={"branch": "<details><summary>", "commits": 3}, review_expires_at=int(NOW.timestamp()) + 300,
    )

    lines = gate_approval_body(hostile).split("\n")

    assert lines[2] == "" and lines[-1] == ""
    assert lines[3:-1] == ["    " + line for line in hostile.human_summary().split("\n")]
    assert not any(mark in line for line in lines[:2] for mark in ("<", "`"))


def test_the_github_verifier_declares_the_method_it_reports() -> None:
    assert GitHubCeremonyHumanVerifier.method is EvidenceMethod.GITHUB_CEREMONY
