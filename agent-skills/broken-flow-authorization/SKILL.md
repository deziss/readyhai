---
id: broken-flow-authorization
name: Broken function-level flow
description: Prove a multi-step business flow accepts an out-of-order or skipped step — mutating, nonprod only, fixture-only.
rule_prefixes: flow., business., broken-flow, workflow., business-logic
tags: flow, state, state-machine, skip-step, race, idempotency
phase_hint: probe
risk: mutating
state_change: true
max_probes: 10
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: true
requires_oob: false
---

## What this proves

The flow's guard lives in the UI ordering, not on the server: a step can be skipped, replayed, or
run by someone who never passed the precondition.

## Preconditions

Only fixture objects the run (or the fixture) owns, nonprod, mutating skills enabled, and a
documented way back. If the flow has no reverse and no idempotent replay, do not test it — record
NOT_EVALUATED: "flow is irreversible, requires manual test".

## Hypotheses, cheapest first

1. **Skip.** Jump straight from step *n-1* to step *n+1* with only steps up to *n-1* completed and
   the precondition genuinely unmet server-side (the discriminator: the step succeeds while the state
   it required is untouched).
2. **Replay.** Re-send an already-consumed, server-issued artifact (one-time code, reset token,
   coupon, confirmation token once). Evidence = it is accepted a second time. One replay.
3. **Reorder.** Execute an authorising step before a verifying step.
4. **Precondition omission.** Same call without the state header/field the guard reads, with every
   other byte identical.
5. **Idempotency.** Repeat the write once with the *same* idempotency key: two effects is the bug.
   Never send more than two.

No parallelism, microsecond races or thread bursts here — that is `resource-abuse`'s job and needs
an explicit operator decision.

## Evidence required

CONFIRMED = before/after state dumps of the fixture object (the same read endpoint, before and
after) plus the request/response pair for the step, plus the reverse call's response. Evidence you
cannot revert is evidence you must not produce.

## Never

- No money movement to a third account, no notification/email spam to real addresses (fixtures only),
  no deletion of anything the fixture set does not own.
- No loops to "see if it eventually breaks". Two attempts per hypothesis, then stop.
- If a step's effect is externally visible (email, SMS, payment gateway) the run skips it and says so.
