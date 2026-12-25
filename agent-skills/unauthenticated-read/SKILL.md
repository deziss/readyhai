---
id: unauthenticated-read
name: Unauthenticated read
description: Prove a request that should require authentication succeeds (or leaks real data) with no credentials at all.
rule_prefixes: auth.unauth-, access-control.unauthenticated, api.unauthenticated, http.unauth, auth.unauthenticated-read
tags: auth, anonymous, 200-ok, endpoint
phase_hint: probe
risk: safe
state_change: false
max_probes: 14
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: false
requires_oob: false
---

## What this proves

A read that must be authenticated is served to an anonymous caller. The common failure is not the
obvious 401-vs-200 miss — it is the endpoint that answers `200 OK` with an empty-looking body that
actually contains records, or the same resource reachable under a different case, trailing slash,
`.json`/`.csv` suffix, or `GET` where only `POST` was intended.

## Hypotheses, in order

1. **Wrong baseline.** The comparator had a credential it did not need, or the endpoint is public by
   design. Settle this first; everything else is noise.
2. **Variant reachability.** The protected resource also answers at a neighbouring path form.
3. **Method/representation swap.** Same handler, different verb or content type, different guard.
4. **Empty-but-real.** Status and length look harmless; the body has identifiers.

## Probes (read-only, in this order) — stop at the first one that produces evidence

- Replay the recorded request verbatim with every credential header removed
  (`Authorization`, `X-Auth-Token`, `Cookie`, `X-Session-*`). Expect 401/403.
- Same request with authentication headers only (`Cookie` dropped, and vice versa) — split-brain
  guards are common.
- Same path with: trailing `/`; `%2e`; upper-case last segment; `.json` / `.csv` / `;q=1` suffix;
  `/api/v1/...` ↔ `/api/...`.
- `HEAD`, then `OPTIONS`, on the authenticated path.
- One method swap (`GET`↔`POST`) **on a read path only**. Never send a mutating verb to a path the
  discovery phase did not classify as a read.

## Evidence required

CONFIRMED only with **all** of:

- baseline is 401/403 (or the endpoint is proven non-public), **and**
- the anonymous response is 2xx/3xx with a body longer than ~50 bytes **and** it contains a
  structure the baseline also contains (record shape match: id-like keys, row count > 0, or an email
  / phone / uuid pattern), **and**
- the response differs from a known-empty response for that route, so a 200-with-nothing is not
  counted as a leak.

Anything weaker is INCONCLUSIVE with the reason stated ("200 but body is an empty list",
"baseline also 200 — endpoint is public"). Do not report a finding because a status code is wrong
if the payload shows no data crossed the boundary.

## Never

- Never enumerate other tenants' identifiers to make the proof prettier.
- Never brute-force IDs or paths: one variant per shape, not a wordlist.
- Never send a mutating verb to prove a read.
