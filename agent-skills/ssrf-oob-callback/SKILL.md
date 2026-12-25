---
id: ssrf-oob-callback
name: SSRF and callback-based proof
description: Prove a server-side fetch happens using a callback the run itself owns — never an attacker-chosen or third-party host.
rule_prefixes: http.ssrf, ssrf, url., webhook., oast-callback, oob, ssrf.
tags: ssrf, oob, oast, callback, webhook, blind
phase_hint: probe
risk: safe
state_change: false
max_probes: 10
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: false
requires_oob: true
---

## What this proves

The target made a request that *it* chose, at a location only this run knows about. A callback is
the cleanest proof in the whole catalogue: nothing is exfiltrated, the evidence is an event with a
timestamp, and it works on blind endpoints where the response says nothing.

## Setup, always first

Ask the run for its **own callback channel** (the in-run OAST listener) and take only its URL. It
hands out a unique token per probe. If no channel is available, this skill must return
INCONCLUSIVE — "no callback channel in this environment" — and must not substitute a public
interceptor service.

## Hypotheses and probes

1. **Direct fetch.** Put the callback URL where the endpoint says a URL goes
   (`url=`, `webhook=`, `target=`, `imageUrl=`, `callback=`). One request, then wait for the hit.
2. **Host-restricted shape.** If a filter rejects the channel, test whether the *filter* proves the
   sink: does the response distinguish a loopback URL from the callback URL from a random hostname
   (`127.0.0.1:1`, `localhost`, `169.254.169.254`) — with **only** the harmless ones attempted and
   never more than once each? A filter error message naming your URL is evidence you reached a parser.
3. **Indirect.** Where the run itself registered a webhook pointing at the callback URL, confirm the
   callback arrived with the target's user agent / headers, matching this run's registration id.

Wait the full short window (a few seconds) before concluding; a miss with no window waited is not a
refutation, it is untested.

## Evidence required

CONFIRMED = a recorded hit for this probe's token whose arrival postdates the request, with the
hit's method/path/headers recorded. Correlate token→request explicitly in the note.
INCONCLUSIVE when: no channel, no hit within the window, or a hit that cannot be tied to a sent
request.

## Never

- Never use an external collaborator domain, and never a URL whose scheme is `file://`, `gopher://`,
  `dict://` or `data:`.
- Never aim at cloud metadata, internal admin hosts, or port sweeps. One loopback probe max, and it
  must be a closed port so it cannot touch a real service.
- Never treat "the endpoint returned 200 quickly" as proof of a fetch.
- Never re-send a webhook payload more than twice.
