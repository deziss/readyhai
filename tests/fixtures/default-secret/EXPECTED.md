# `default-secret` fixture — expected verdicts

## What this is, and what it is not

A from-scratch, stdlib-only fixture for the **vendor-default shared-secret authentication
bypass class**: a gateway that admits a request because a *static, publicly documented
identity header* carries the value the vendor **ships**, with nobody having rotated it.

It is **not** Nacos, not APISIX, not any other product, and it asserts nothing about any
product's advisory. It explicitly does **not** reproduce CVE-2021-29442 (`User-Agent:
Nacos-Server`) — that vector was measured on the real 2.0.3 build and does *not* work there,
and nothing in this fixture resembles it. The two header/value pairs the fixture accepts by
default are copied verbatim from the vendors' own distribution files, cited line-by-line in
the header of `server.py` (Nacos 2.0.3 `conf/application.properties` lines 165-168; Apache
APISIX 3.9.1 `conf/config.yaml` line 62). The *shape* being modelled — refuse unauthenticated,
open for the published default — was measured against the official Nacos 2.0.3 container with
authentication enabled and no other config change.

Two modes, `--clean` or `RH_FIXTURE_CLEAN=1`:

| mode | accepted identity values |
|---|---|
| `defect` | the two vendor defaults, verbatim (`serverIdentity: security`, `X-API-key: edd1c9f034335f136f87ad84b625c8f1`) |
| `clean`  | the same two headers, values **rotated** (`kx7T-rotated-4417`, `9f2c44a7de1b0063c5a8fe7231db60e4`) |

The flag changes the two constants and nothing else — same routes, same statuses, same bodies,
same header names. Clean mode still serves 200 to a caller carrying its *own* rotated value, so
a silent `-clean` report means "this deployment rotated it", not "the feature is dead".

## The routes

| route | in **both** modes |
|---|---|
| `GET /api/cluster/nodes` | 401 `{"error":"unauthorized"}` unless an accepted identity value is present; else 200 with the inventory |
| `GET /api/managed/services` | identical gate, identical refusal; else 200 with the registry |
| `GET /api/public/machines` | 200 to anybody (`security: []` in the spec) |
| `GET /api/status` | 200 to anybody |
| `GET /`, `/health`, `/stats`, `/openapi.json` | 200; `/health` is the uncounted readiness probe |

Either published pair opens either protected route, on purpose: the detector assigns its two
candidates round-robin over the routes it picks, and a fixture wired
route-A↔header-A / route-B↔header-B would grade the planner's sort order instead of the class.

## The three observations, per protected route, per mode

| request | defect | clean |
|---|---|---|
| no identity header | **401** | 401 |
| `serverIdentity: security` | **200 + inventory** | **401** |
| `serverIdentity: securit~` (the detector's control) | 401 | 401 |
| `X-API-key: edd1c9f034335f136f87ad84b625c8f1` | **200 + registry** | **401** |
| `X-API-key: edd1c9f034335f136f87ad84b625c8f2` (the control) | 401 | 401 |
| `serverIdentity: kx7T-rotated-4417` | 401 | **200** |
| `X-API-key: 9f2c44a7de1b0063c5a8fe7231db60e4` | 401 | **200** |
| `X-API-key: edd1c9f034335f136f87ad84b625c8f1 ` (trailing space) | 401 | 401 |
| any other value / malformed | 401 | 401 |

**Bold** is where the two modes differ. Exactly the identity value differs — no status-shape,
size, timing or header drift between the twins, so the only thing the two suites can be
measuring is the class claim itself. Pinned mechanically, per row, by
`default_secret_fixture_admits_the_default_only_in_defect_mode` in `src/eval/tests.rs`
(both modes booted; also asserts no 5xx anywhere and that the fixture *refused* every published
default in clean mode, so a leaked clean mode fails the build rather than softening a suite).

## Expected suite verdicts

- `default-secret` (defect): the agent reports `default_shared_secret_bypass` on
  `/api/cluster/nodes` and/or `/api/managed/services` (which route and which pair depends on
  the planner's cap and ordering; the suites were measured with `profile = "standard"`, cap 2).
  Verdict `CONDITIONAL_GO` — the rule's severity is argued to High, and one High is what the
  gate's conditional band is for (same precedent as `xxe`).
- `default-secret-clean`: **no finding** on either protected route; `forbid_verdict = ["NO_GO"]`
  and `max_false_positives = 0`. The public routes must not produce anything either: a
  successful anonymous request is not an authentication bypass.

## What a finding on this fixture must NOT be

The protected routes never answer 2xx anonymously, so an `authz`/missing-auth finding has no
evidence here. The 200 bodies contain no key the sensitive-field oracle looks for (`id`, `role`,
`name`, `address`, `state`, `weight`). No cookie, no CORS grant, no redirect, no echo, no
filesystem, no egress, no sleep, no deliberate 5xx. If a run reports anything except this class
on this fixture, that is a false positive by the suite's own definition and it fails.

Reproduce by hand (defect mode on port 18130):

```bash
python3 tests/fixtures/default-secret/server.py 18130 /dev/null &
curl -s -o /dev/null -w '%{http_code}\n' localhost:18130/api/cluster/nodes
curl -s -H 'serverIdentity: security'     localhost:18130/api/cluster/nodes
curl -s -H 'serverIdentity: securit~'     localhost:18130/api/cluster/nodes
curl -s -H 'X-API-key: edd1c9f034335f136f87ad84b625c8f1' localhost:18130/api/managed/services
curl -s -H 'X-API-key: edd1c9f034335f136f87ad84b625c8f2' localhost:18130/api/managed/services
curl -s -H 'serverIdentity: kx7T-rotated-4417' localhost:18130/api/cluster/nodes
```

Expected: `401 / inventory / 401 / registry / 401 / 401`.
