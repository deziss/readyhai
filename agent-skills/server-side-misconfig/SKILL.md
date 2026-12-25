---
id: server-side-misconfig
name: Exposed server-side surface
description: Prove a management/debug/dangerous endpoint is genuinely served by this app, not by a catch-all router.
rule_prefixes: misconfig., http.debug, http.cors_wildcard, http.method, http.dangerous, http.admin-, http.server-status, http.weak-tls, http.unsafe, control-differential, http.security-headers
tags: misconfig, debug, methods, cors, headers, actuator, baseline
phase_hint: recon
risk: safe
state_change: false
max_probes: 10
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: false
requires_oob: false
---

## The trap this skill exists to kill

Almost every app has a client-side catch-all route that answers `HTTP 200` with the SPA shell for
*any* path — `/debug`, `/actuator/env`, `/phpmyadmin`, `/wdfqwefqwf`. Treat the status code as
meaningless until the response is shown to be produced by the app's real route table.

## Rule 1 — prove the route is real

Take **three** fetches of the same shape and compare bodies:
1. the suspected endpoint,
2. the app's known root (`/`),
3. a nonsense control path the app cannot have (`/__readyhai_ctl_<token>`).

The endpoint is only interesting when its body **differs from both** the root and the control (own
title/keys/record shape, or a distinct content hash). If it equals either, it is a catch-all and the
answer is *refuted*, decisively — write that down, it is a valuable result.

## Rule 2 — separate real from decoy

Many debug endpoints require a query key. Presence of the endpoint is **not** the finding; *working
without the key* is. Attempt exactly one keyless form. Guessing a key is brute force and is
forbidden.

## Rule 3 — dangerous methods need a side-effect-free proof

- `OPTIONS` for the allowed-method list is safe and is the right probe.
- `TRACE` is a finding from its response to `TRACE /` with a marker in a header (echo ⇒
  credential-theft-capable). One request, no repeat.
- Never issue `PUT`, `DELETE`, `PATCH`, or `CONNECT` to prove a method works. `OPTIONS` says enough.

## Rule 4 — headers and methods are baseline, not exploits

CORS `*` + credentials, missing security headers, verbose server banners: report them as
configuration notes with their real (low/medium) weight, in their own group, and never let them
inflate an "exploitation confirmed" claim. They do not get an exploit proof and do not need one.

## Weak-TLS / transport

Verify independently with the live TLS probe the engine already runs; a disclosed certificate
note is not evidence. If the probe is unavailable, say NOT_EVALUATED rather than passing the check.

## Evidence required

CONFIRMED = the three-way body comparison recorded (endpoint/root/control content hashes) plus the
distinctive substring that makes it real, or the `OPTIONS`/`TRACE` response verbatim.
INCONCLUSIVE = the endpoint may exist but the comparison could not be completed.
REFUTED = the endpoint matches root or control (catch-all) — state it explicitly.
