---
id: injection-parameter
name: Injection via unvalidated input
description: Prove an injected value changed behaviour in a measurable, non-destructive way — blind-first, never string-out.
rule_prefixes: inject., injection., iinjection, sqli, command-injection, http.reflected_xss, blind-boolean-injection, ssti, injection-parameter
tags: injection, sqli, xss, blind, differential, timing, oob
phase_hint: probe
risk: safe
state_change: false
max_probes: 14
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: false
requires_oob: false
---

## What this proves

An attacker-controlled value reaches a sink. **This skill never extracts data.** Dumping rows,
reading files or popping a shell is out of scope for an autonomous scanner: it is unnecessary for a
finding, it is unrecoverable against a real database, and on a shared system it destroys the very
evidence a fix needs. Proof is *behaviour changed in a way only the sink explains*.

## Rule: blind first, cheap first

Try in this order and stop as soon as one discriminates:

1. **Syntax break.** Append a single quote / unmatched bracket to a numeric-looking parameter.
   Evidence: the response *changes shape* — a different status, a database error string, or a body
   length delta far beyond the input delta. A 500 whose body is the app's generic 500 page is not
   evidence; a 500 quoting `SQLSTATE[` or `sqlite3_prepare` is.
2. **Differential boolean.** Two inputs that are identical except one is logically true and one false
   (`' OR 1=1--` vs `' OR 1=2--`, `1 AND 1=1` vs `1 AND 1=2`). Evidence: a **stable** content delta
   between them, measured as identical-length inputs producing different body lengths or record
   counts. Lengths must be equal on both sides, or the comparison is meaningless.
3. **Out-of-band.** Where a callback channel exists, an OOB hit is the strongest cheap proof and is
   strictly safer than inference (see `ssrf-oob-callback`).
4. **Time.** Last resort only, and only when the environment has a real timing floor and the budget
   has slack. Use two timings (`+3s` vs `+0s`) with repeats, never a single sleep; report it as
   weaker than a differential because a slow shared target lies.

## Evidence required

CONFIRMED requires a **repeat**: run the discriminating pair at least twice and require agreement
(jitter rejection — one flaky delta is noise, agreement is signal). Record the exact pair, both
statuses, both lengths, and the delta. Then state the *sink class* you believe was hit, and keep it
provisional — the report says "query sink reachable via `id`", not "SQL injection with full dump".

Refuted requires the pair to produce byte-identical bodies across repeats *on a parameter the app
actually reads*. If you cannot show the parameter is read (a control value changes something),
report INCONCLUSIVE: unvalidated, not absent.

Template injection (`ssti`) routes here and is proved the same way: an arithmetic probe whose result
appears in the output (`EvaluatedExpression`) proves the server *evaluated a caller-supplied
expression*, and that is the claim you may make. It does not prove a template engine, a sandbox
escape, or code execution — do not upgrade it. Engine fingerprinting and `{{7*7}}`-style variants are the
model's hypotheses to write, not something this loop ships payloads for.

## Never

- No `UNION SELECT`, no `LOAD_FILE`, no `INTO OUTFILE`, no `; DROP`, no `xp_cmdshell`, no stacked
  queries, no `BENCHMARK`/`SLEEP` above 5 seconds, no more than 2 timed repeats.
- No `OR 1=1` against a bulk list endpoint on a mutating route.
- No XSS payload that calls an external host; use a harmless unique marker and check for its exact
  echo in the response body/attribute context.
- No more than one injected parameter per case, and never inject into a header that authenticates.
