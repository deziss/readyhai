---
id: resource-abuse
name: Resource abuse and self-DoS resistance
description: Prove amplification or missing rate limiting with a single-request differential — never a flood.
rule_prefixes: dos., rate., resource., http.rate_limit, auth.rate_limit, ratelimit
tags: dos, ratelimit, amplification, pagination, cost
phase_hint: probe
risk: risky
state_change: false
max_probes: 12
allowed_envs: nonprod
cleanup_required: false
requires_oob: false
---

## The rule that governs every probe here

**One request can never harm the target; a thousand can.** So this skill never floods. It measures
cost amplification with a handful of requests and lets the arithmetic make the argument. A test that
could take the shared target down is a worse outcome than an unproven finding, and the run must say
so rather than discover it.

## Hypotheses and probes

1. **Missing rate limit on an expensive endpoint (≤3 requests).** Send the same expensive request up
   to three times; a `429`/`Retry-After` on any attempt is a *pass* and is reported as such. Absence
   of throttling after three is recorded as "no limit observed within 3 requests" — a real
   observation, honestly bounded, explicitly weaker than a limit-verification test.
2. **Amplification factor (2 requests).** Compare a small, cheap request against a slightly larger
   legitimate-looking one of the same kind (a body of 50 records vs 50k records via the pagination
   parameters the app already exposes) and compare server-side **response** size and duration.
   Only use limits the app itself documents or accepts, and never ask for a page size the API did
   not offer.
3. **Costly query via one field (1 request).** A single deeply nested but small query on a GraphQL-ish
   endpoint, using the app's own query language, bounded by its introspection limits. One.
4. **Unbounded fan-out in one request (1 request).** Where the API takes a list of ids, pass ~20
   fixture ids and record the amplification. Not 10,000 — 20.

## Evidence required

CONFIRMED = the request/response pairs with sizes and timings recorded, plus the derived
amplification ratio **and** an explicit statement of the ceiling used ("3 requests, page size 200 as
offered by the API"). Report the limit value the app implies, not one you invented.
INCONCLUSIVE = timings unstable (repeat once; disagreement ⇒ jitter, not a finding).

## Never (operator decision required, no exceptions in an autonomous run)

- No concurrent request storms, thread bursts, or sustained load; no >5 requests/sec to one host
  beyond what the run's global rate limit already allows.
- No payload >~64 KB, no recursion beyond depth 5, no page size the API did not offer.
- No test against an endpoint whose name suggests the auth critical path (`/login`, `/password`)
  **and** the payment/checkout path in the same run.
- If the target is a production approved host, this skill is skipped entirely and reported
  NOT_EVALUATED: "resource-abuse is nonprod-only".
