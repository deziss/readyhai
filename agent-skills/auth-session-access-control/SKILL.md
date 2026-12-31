---
id: auth-session-access-control
name: Auth, session and object-boundary defects
description: Prove a caller reads or acts on an object they do not own, or keeps a session that should be dead.
rule_prefixes: auth., access-control., idor, bol-, session., authz
tags: auth, idor, bola, session, csrf, rotation, revocation
phase_hint: probe
risk: safe
state_change: false
max_probes: 14
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: false
requires_oob: false
---

## What this proves

Authorisation is decided somewhere that a caller can influence: the object id in the URL, the role
claim in a token, the absence of a check on a secondary route, or a session that outlives its
credentials.

## Roles, always, from fixture users — never invented

Build three positions before probing anything: **owner** (the fixture that created the object),
**other** (a second non-admin fixture with its own credentials, freshly authenticated), and
**anonymous**. A test with only one fixture cannot prove a boundary defect: if there is no second
identity, everything this skill could conclude comes out INCONCLUSIVE-with-reason, and saying so is
the correct answer, not a failure.

## Hypotheses

1. **ID swap (classic IDOR).** `other` requests the owner's object and gets it.
2. **Indirection swap.** The guard looks at a query/body id while the handler loads a path id (or the
   reverse); change one, not both.
3. **Sibling route.** The list endpoint is guarded, the export/summary/print variant is not.
4. **Secondary verb.** `PUT`/`DELETE` guarded, `PATCH`/`POST ?_method=` not.
5. **Session lifetime.** Login → change password/role → the OLD token still works.
6. **Role claim is advisory.** A member-role token reaches an admin-role route.
7. **Revocation.** Logout → replay the pre-logout token.

## Probes (read-only)

- `other` GETs the owner's recorded resource URL. Compare against `other` GETs its **own** equivalent
  resource: a 200 for both is only interesting if the bodies differ and one contains owner data.
- Swap exactly one identifier in one position. **Never** iterate ids.
- Request the sibling of the recorded path sharing ≥2 segments (the export/summary shape).
- Replay the recorded mutating request **unchanged**; it targets the fixture's own object, which is
  exactly why nonprod-only.
- For session cases, replay the pre-change token **once** and compare identity (a whoami/self call,
  never a bulk list).

## Evidence required

CONFIRMED needs the response to **discriminate**: it must contain an owner-scoped marker from the
fixture (the owner's own email/uuid/name/id as a substring) that `other`'s own-resource response
does not contain. `200` versus `200` with identical generic bodies proves nothing.
For revocation/rotation: the replayed pre-change credential must return the *same identity* as
before the change — a 200 from an anonymous fallback page is not a session.

## Never

- No state change outside the fixtures the run created, and never a `DELETE`/password change on a
  fixture the run created unless the run also owns the cleanup.
- Never read another tenant's *bulk* list endpoint to make a point.
- Never conclude a role escalation from a status code alone.
