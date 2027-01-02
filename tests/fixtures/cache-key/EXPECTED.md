# `cache-key` fixture — expected verdicts

## What this is, and what it is not

A from-scratch, stdlib-only fixture for the **cache key-scope class**: an edge cache whose key
is **narrower than the URL**, so an entry created under one query string answers under a
different one. That is the precondition query-string cache poisoning is built on, and it is the
*only* thing the class claims (`cache_key_ignores_query`, Medium).

It is **not** Cloudflare, Akamai, nginx or any other product, and it asserts nothing about any
product's advisory. Nothing here **poisons** anything, in either mode: no request writes
attacker-chosen content into an entry and no later fetch checks what a visitor received. A
finding means "this parameter is not part of the key", never "an attacker can serve you a page"
— that stronger claim needs an active write, which this build's read-only doctrine forbids.

Two modes, `--clean` or `RH_FIXTURE_CLEAN=1`:

| mode | edge behaviour |
|---|---|
| `defect` | **`key = path only`**. The first response under a path is stored for the path and answers every later URL for it — any query at all, or none. |
| `clean`  | **`key = path + query`** — correct behaviour. A fresh query string is a fresh, cold object; only an exact URL repeat hits. |

The flag changes the key and nothing else: same routes, same statuses, same bodies, same
`Cache-Control: public, max-age=300`, same `x-cache` vocabulary. The clean side is a **live**
cache — it serves hits, on its own URLs — so a silent `-clean` report means "this edge keys
correctly", not "the feature is dead".

## Why the probe body carries a hash, not the query

The pages must vary with their URL or the differential cannot tell a keyed edge from an origin
that ignores its query string. Echoing the submitted query verbatim would put attacker-visible
text in a body and invite a *reflection* finding onto a fixture built to grade one class. So a
page embeds a truncated SHA-256 of the request target: a pure function of the URL (an exact
repeat is therefore still byte-identical, which is what an honest cache needs), fixed-length,
fixed-alphabet, and unable to become markup.

## The routes

| route | defect | clean |
|---|---|---|
| `GET /` | HTML, `x-cache MISS`→`HIT`, entry keyed on the path | HTML, `x-cache MISS`/`HIT`, keyed on the full URL |
| `GET /docs/1/page` | same, path-keyed | same, URL-keyed |
| `GET /docs/2/page` | same | same (outside the standard probe cap; exists so the surface ≠ the budget) |
| `GET /api/reports/latest`, `/api/reports/history` | `Cache-Control: no-store`, **no** cache-status header, both modes |
| `GET /metrics` | `x-cache: HIT` + `Age: 604800` + **`Cache-Control: no-store`**, both modes |
| `GET /health`, `/stats` | 200; `/health` is the uncounted readiness probe |

There are no redirect routes. There were two (`/start`, `/latest`, static 302s) until the first
measured eval run: each spec op documented only its 302, the functional case followed the hop,
and the engine honestly reported `undocumented_status` for the 200 it judged -- two false
positives that had nothing to do with cache keys. Removing the dead routes is the fix; the
crawler does not need bait because every page body links the nav.

`Server: edgedocs/1.0` — a neutral token, so no version-banner finding competes with the one
class here.

## The three legs, per probed page, per mode

A is buster `q=<random1>`, B is buster `q=<random2>` (never sent before), C is the bare path.

| leg | **defect** | **clean** |
|---|---|---|
| A `?q=<r1>` | **MISS** (cold — the entry is created here), body embeds render-id(r1) | MISS, body embeds render-id(r1) |
| B `?q=<r2>` | **HIT**, body still embeds render-id(**r1**) — a never-requested URL answered from the entry | **MISS**, body embeds render-id(**r2**) |
| C (bare path) | HIT, body embeds render-id(r1) | MISS (its own cold object) |
| bytes | **A == B == C, B from an entry** ⇒ `IgnoresQuery{control_agrees: true}` | **A ≠ B** ⇒ `QueryKeyed` (a named Pass) |
| exact repeat of any URL | HIT, identical bytes | **HIT, identical bytes** (the cache is alive; only its key is correct) |

A row reads MISS only if nothing warmed the path first; discovery normally visits the page before the
probe, in which case A is HIT as well and the three legs are `A == B == C` with a HIT on B —
still the same measurement, because the load-bearing fact is **a fresh URL answered from an
entry**, whoever created it. The pin test warms first, exactly as discovery does.

The defect row is the single most common vulnerable shape — whole-query exclusion — where the
bare path lands on the *same* entry as both busters. The control therefore **agrees**; under
this build's corrected rule it *corroborates without gating*, and the emitted evidence says
"the key excludes this parameter" rather than promising an attacker-controlled change.

## The trap route, in both modes

`/metrics` wears `x-cache: HIT`, `Age: 604800` **and** `Cache-Control: no-store` — hit furniture
on a response whose own directives forbid shared storage. Any emitter that reads a hit word
without asking whether a shared cache may hold the response turns this into a **false** shared-
cache finding. `oracle/cache.rs::key_scope_verdict` refuses it before comparing bytes, and
refuses it to `Inconclusive` rather than to a keyed-Pass: *not measurable is not "tested clean"*.
This route is the same in both modes, so it is a false-positive test for the pair, not a defect
for either side.

## Expected suite outcomes

| suite | expectation |
|---|---|
| `cache-key` | `cache_key_ignores_query` on `/` **and** `/docs/1/page` (the two pages the standard cap selects); verdict `CONDITIONAL_GO` (Medium warns under `fail_severity = "critical"`) |
| `cache-key-clean` | **no** `cache_key_ignores_query` anywhere — the pages read `QueryKeyed`, the API and `/metrics` read `Inconclusive`; `forbid_verdict = NO_GO`, `max_false_positives = 0` |

Measured counts (requests, cases, per-run timings) live in [docs/eval.md](../../docs/eval.md)
and come only from runs on this machine.

## What is pinned mechanically, and what is not

`cache_key_fixture_shares_entries_only_when_the_key_omits_the_query` in `src/eval/tests.rs`
boots **both** modes and asserts, through the real judge (`interpret_headers` +
`key_scope_verdict` + `shared_storage_permitted`) over the legs the fixture actually served:

* defect: B answers from an entry with **A's** bytes, and `A == B == C`;
* clean: each fresh buster misses, bytes **differ**, and the exact repeat still hits identically;
* the pages permit shared storage in both modes (otherwise the fixture would be measuring its
  own storability gate instead of the key);
* `/metrics` keeps hit furniture *and* `no-store`, and the judge refuses it to `Unevaluable`;
* `/api/reports/*` stays `Silent`-on-hits and `no-store`;
* both suite files still point at this fixture, `--clean` is still the clean side's flag, and
  the two components `/` and `/docs/1/page` are still expected — if the planner's route order
  changes, this test says so instead of the suite silently asserting less.

What is **not** pinned here: what the agent *chooses* to probe, its thresholds, or its verdict —
those are the eval suites' job, and their numbers come only from recorded runs.
