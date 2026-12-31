---
id: information-disclosure
name: Information disclosure
description: Prove a response actually leaks secret-bearing content rather than merely looking interesting.
rule_prefixes: http.disclosure, http.secret, info., disclosure., secrets-, sensitive-exposure, sensitive-exposure., info.exposure
tags: disclosure, secrets, git, env, debug, actuator, stack, headers
phase_hint: prove
risk: safe
state_change: false
max_probes: 10
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: false
requires_oob: false
---

## What this proves

Real secrets or real personal data left the server. The failure mode to resist is treating an
interesting-looking response as a leak: a `robots.txt` with paths, a 404 page that quotes a class
name, or an actuator `health` endpoint are not findings on their own.

## Hypotheses

1. The reported path serves file contents (`.env`, `.git/config`, `.aws/credentials`, backups).
2. A debug/diagnostic endpoint is on and returns config, not a stub.
3. A response echoes a credential-bearing request header (`Authorization`, cookie) back into the body.
4. A server error dumps a stack with a DSN/connection string.
5. Security headers are absent (baseline hygiene, NOT a disclosure — keep it separate and lower).

## Probes (read-only, ≤3 per case)

- Fetch the reported path and, if the rule claims a file, look for its **format markers**, not the
  filename: `AWS_SECRET_ACCESS_KEY=`, `password=`, `-----BEGIN PRIVATE KEY-----`, `[core]` +
  `repositoryformatversion` for git config, `AKIA[0-9A-Z]{16}` for AWS keys.
- For actuator-ish endpoints: prefer the non-secret shapes (`health`, `info`) before
  `env`/`configprops`/`heapdump`. `env` without a `sanitized` marker counts; `health` alone does not.
- Compare the response with a control fetch of a path that certainly does not exist on this app.
  "Interesting and 200" must be differentiated from the framework's generic page.
- Header echo: request with a deliberately fake secret marker in a header and see if that exact
  marker comes back. Never use a real credential as the probe token.

## Evidence required

CONFIRMED requires a **pattern match on the response body**, recorded verbatim (truncated, with the
secret masked to its first 4 chars) — plus one of: the marker is secret-shaped, or it is fixture
personal data (`session-h1@example.com` or similar), or a control-path comparison shows the content
is unique to the reported path. Absent-header cases are a **baseline note**, always reported with
severity `low`, never as a disclosure.

## Never

- Do not copy secrets into the report unmasked. Mask before storing; the report is shared.
- Do not follow disclosed URLs to new hosts; record them instead.
- Do not escalate from "config endpoint reachable" to "credentials exposed" without a credential
  pattern in the body.
