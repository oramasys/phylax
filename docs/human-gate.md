# The human gate

**Status:** implementation contract for review. Dark by default: no verifier ships configured and no
consumer is wired to it. Code: `src/phylax/human_gate.py`; tests: `src/tests/test_human_gate.py`.

One gate for financial, legal and technical changes that cannot and should not be automated. It generalizes
the approved-only pattern of [model launch approval](model-launch-approval.md) to any declared action, over
the same one-use P5 ledger.

## Use

```python
action = GatedAction(
    gate_class=GateClass.FINANCIAL, name="provider-attestation",
    facts=frozenset({"plan_is_free", "monthly_limit_usd"}),
    accepted_methods=frozenset({EvidenceMethod.WEBAUTHN_USER_VERIFIED}),
)
gate = HumanGate(signing_key=key, store=store, registry=GatedActionRegistry((action,)), verifier=verifier)

intent = HumanGateIntent.request(operator, action, request_id=..., target=..., facts=..., review_expires_at=...)
show(intent.human_summary())                      # what the operator reads
receipt = gate.approve_change(intent, evidence_ref=ref)   # after the ceremony
gate.authorize(receipt, intent)                   # once; perform the change only if this returns
```

The consuming domain declares its actions. Phylax holds no domain meaning.

## Guarantees

| Property | Enforcement |
| -------- | ----------- |
| Closed set | an undeclared action, or facts other than those declared, is refused before anyone is asked and again at consume |
| What you see is what you sign | flat, single-line, printable facts; the summary lists every signed value; the challenge digest binds action, operator and values |
| Exact change only | changed facts, target, request or action never spend the receipt |
| Shown literally | the GitHub approval comment puts every signed line in an indented code block, so no value can hide another |
| No wasted ceremony | a verifier that declares a method the action refuses is never asked |
| Human evidence first | no pending preview and no approval by string, through this gate or the older P5 authority |
| Closed methods | a typed phrase, a click or a bearer token cannot be expressed |
| Money and law | accept only `webauthn.user-verified` or `operator.signed-assertion` |
| Once | one durable receipt, consumed atomically; one ceremony approves one change |
| One door | only the gate consumes a `gate.` receipt, so the registry check cannot be skipped |
| Short-lived | at most 300 seconds, and never past the request's own deadline |
| Deny by default | no verifier means nothing can be approved |

## What it does not do

- **It does not verify a human by itself.** The verifier does. Today only the
  [GitHub device ceremony](github-effect-approval.md) adapter exists
  (`src/phylax/human_gate_github.py`), for technical actions only; it is procedural evidence, not an attested
  MFA claim.
- **No WebAuthn verifier ships.** It needs a signature library Phylax does not yet depend on. Until it or an
  operator-signature adapter exists, financial and legal actions cannot be approved.
- **The HMAC receipt is not human proof.** It protects the receipt between gate and consumer. A process that
  can read the signing key or write the ledger can forge one, so both must live under an account or on a host
  that agents cannot write, as `orama-system/docs/v2/77-d7-cross-host-operator-login.md` section 7 requires.
- It performs no change, keeps no balance and holds no domain state.
- **Which methods each class accepts is not ratified.** Limiting financial and legal actions to device-held keys
  is a proposal in this change. It leaves them unable to use the GitHub ceremony, and is open for the operator.
- A device-held key proves possession. Whether a signature required a person present depends on how that key is
  kept and which flags its verifier checks.
