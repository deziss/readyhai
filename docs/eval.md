# Evaluation harness (`readyhai eval`)

`readyhai eval` scores ReadyHai's own QA engine and agent. It runs them against fixtures with
**known, seeded defects** and measures how many they find, how much noise they add, and whether the
answer is the same every time. It is the regression gate for the detection logic: a change to
`src/qa/**` or `src/agent/**` that makes ReadyHai miss a seeded bug, invent a defect, or flip its
verdict between runs fails the `eval` CI job.

```bash
export PATH=$PATH:$HOME/.cargo/bin
cargo run -- eval                       # all suites, k = 2, report in ./eval-report/
cargo run -- eval --suite qa-api --k 3  # one suite, three runs
echo "exit=$?"                          # 0 every threshold met, 1 a threshold missed, 3 harness error
```

Needs `python3` (the fixture servers are stdlib scripts) and, for `agent-diff`, `git` (it builds a throwaway repository). No network, no docker, no LLM, no scanner
images: everything runs on `127.0.0.1`.

| Flag | Default | Meaning |
|---|---|---|
| `--suite a,b` / `all` | `all` | Suites to run (file names in `--dir` without `.toml`) |
| `--k N` | `2` | Runs per suite. pass^k needs all `N` to meet the recall threshold |
| `--out DIR` | `eval-report` | Directory for `eval-report.json` and `eval-report.md` |
| `--dir DIR` | `tests/eval` | Directory holding the suite files |

## What is measured

Per suite, over `k` independent runs:

| Metric | Definition | Default threshold |
|---|---|---|
| **recall** | expected defects found / expected defects (required ones only). Reported as the mean over runs plus the worst run | mean >= 0.85 |
| **precision** | reported defects that were expected / (expected + false positives), per run. A defect that matches an `[[allow]]` is in neither count; a run that reported nothing scores 1.0. Reported as the mean over runs plus the worst run | reported, no gate (the false-positive limit gates) |
| **false positives** | defects the run reported that match no `[[expect]]` and no `[[allow]]`. Reported for the worst run | <= 2 |
| **inconclusive rate** | agent only. INCONCLUSIVE cases / executed applicable cases (PASS + WARN + FAIL + INCONCLUSIVE; NOT_APPLICABLE, SKIPPED and BLOCKED are not in it, so a run that never got past a login wall has no rate). Worst run. A run that executed nothing cannot pass this gate | `max_inconclusive_rate`, unset = unchecked (the new SPA suites set 0.25) |
| **cases executed** | agent only. How many cases in the run reached a verdict (PASS + WARN + FAIL + INCONCLUSIVE - the same set the rate is computed over, so a run whose cases were all SKIPPED, BLOCKED or NOT_APPLICABLE scores 0). Worst run. **Always checked**: with no `[[expect]]`, recall is 1.0 by construction and FP is 0, so this is the only number that distinguishes "found nothing" from "ran nothing" | `min_cases`, default 1; `0` opts out |
| **inconclusive cases** | agent only. How many executed cases ended `INCONCLUSIVE` — honest abstentions. Worst run. Unset by default: a floor is only honest when the fixture *makes* abstention the correct answer (see [the honest-abstention floor](#the-honest-abstention-floor-min_inconclusive_cases-2027-01-02)); as a bare aspiration it is a reward for doing less | `min_inconclusive_cases`, unset = unchecked; `0` rejected at parse |
| **confidence** | agent only. The ledger's `confidence`: conclusive cases / applicable cases, in percent. Worst run. Reported, not gated | reported |
| **pass^k** | every one of the `k` runs reached the recall threshold. One lucky run does not count | true |
| **verdict stability** | all `k` runs ended with the same verdict (a deterministic engine must not flip) | stable |
| **requests** | requests the target saw, counted by the fixture server's own log (readiness probe excluded). Worst run | `max_requests` |
| **wall time** | seconds per run, fixture start excluded. Worst run | `max_seconds` |
| **expected verdict** | optional: every run must end with `expect_verdict` (exact, case-insensitive). `verdict_match` in the JSON | unset |
| **forbidden verdict** | optional: no run may end with a verdict in `forbid_verdict`, e.g. `["NO_GO"]` for a target with nothing wrong | unset |
| **expected blocker** | optional, agent only: every run's `evidence_ledger.blockers` must list the reason `expect_blocker` (`auth_wall`, `out_of_scope`, `no_surface`, `transport`). The reasons seen are reported as `blockers` | unset |

A suite passes when every check above passes. The process exits `1` if any suite fails.

Two kinds of expectation are reported but kept out of recall, so they cannot hide a regression
silently and cannot turn the job red for something that is not a regression:

- `optional = true`: needs something the CI runner may lack (docker). Listed as "optional not found".
- `known_gap = true`: the tool is known not to detect this seeded bug **yet**. Listed on every run
  as "known gaps still open". The day a run finds it, the report says "known gaps now found in every
  run, remove `known_gap` so they gate". Remove the flag then: the bug is now part of recall and a
  later regression fails the build. Never add a `known_gap` to hide a bug the tool used to find.

### Suites

The table below is the descriptive list; the shipped corpus is every `tests/eval/*.toml` (suites are discovered by directory scan in `src/eval/parser.rs`, so a TOML is a suite with no registry edit). Full-corpus pass counts in the next section were measured on 26 suites before the `browser-storage` pair shipped; see the measurement rows for what each numbered run covered.

| Suite | Kind | What runs | Seeded defects |
|---|---|---|---|
| `qa-api` | `qa` | `engine::scan` with QA options (what `readyhai qa` calls), profile `standard`, no tools, the spec and roles of `tests/fixtures/qa-api` | the 7 bugs listed in `tests/fixtures/qa-api/server.py` |
| `agent-api` | `agent` | `agent::run_agentic_loop_with` against the same fixture: spec given, `dry_run` false, nonprod scope, deterministic (no LLM) | the same 7 bugs, matched through the failing oracle checks. All 7 gate recall; the agent reuses the QA engine's case generator, response validator, leak catalog and latency limit (`src/qa/api`), so a bug it cannot find yet would be flagged `known_gap` in its file |
| `agent-diff` | `agent` | the agent with a source repo and a base ref (change-aware planning), profile `quick`: the harness builds a git repository from `tests/fixtures/qa-api-src` (commit 1 the service, commit 2 a PR that touches `app/search.py` and the changelog) | bug 4 of the qa-api server (`GET /search`, the one route the PR changed). The other six bugs are on untouched routes and are not expected: any other defect is a false positive (`max_false_positives = 0`). Also checks the change impact: the diff maps to exactly `GET /search`, its cases lead the plan, and all were sent |
| `agent-memory` | `agent` | the agent **twice in the same data directory** against the same fixture (`[memory] runs = 2`), as `agent-api`; the last run is scored | the same 7 bugs. On top of recall and false positives, four checks over the series: the first run remembered what it found (every defect new); the second reports every seeded defect as **still open** (and none as new again); its plan **starts with the regression probes** (the reproduction case of each known defect that a planned case can re-test; a defect found by the teardown has none); and no case the first run planned is missing from the second (memory only reorders; the second plan may hold *more* reads, because the fixture's no-op DELETE leaves orders behind that the target now lists) |
| `agent-spa` | `agent` | the agent against `tests/fixtures/spa-next` (a fake Next.js app behind a login wall: `/` is a 307 to `/login`, every unknown path is the same 200 HTML shell, the API lives only in the JS chunks the shell loads), **no spec**, test accounts `alice` and `bob`, deterministic, no LLM | the 3 bugs listed in `tests/fixtures/spa-next/server.py`: an IDOR on `GET /api/orders/{id}`, a SQL error and stack trace leaked by `?q='` (500), a 500 on out-of-range `limit` / `offset`. Recall >= 0.85, inconclusive rate <= 25%, verdict `NO_GO` |
| `agent-spa-clean` | `agent` | the same app started with `--clean` (`target.server_args`), the same accounts | none: every bug is fixed. The false-positive guard: the verdict must **not** be `NO_GO`, at most 1 reported defect, inconclusive rate <= 25% |
| `agent-spa-noauth` | `agent` | the same buggy app with **no credentials** | none can be seen. The agent cannot get past the wall and must say so: verdict `NOT_EVALUATED`, an `auth_wall` blocker in the ledger, no defect reported |
| `security-deep` | `agent` | the agent (`profile = "deep"`, `max_steps = 120`, `alice` + `admin` JWTs) against `tests/fixtures/security-deep/server.py` + `openapi.json`, deterministic, no LLM | 12 seeded security loopholes (boolean & time-delay blind SQLi, SSTI, blind OAST SSRF, open redirect, JWT `alg:none`, BFLA, mass assignment, negative quantity, TOCTOU race, DOM XSS, stored XSS) plus clean negative controls; `max_false_positives = 0`, `min_recall = 0.85`, verdict `NO_GO` |
| `graphql` | `agent` | the agent (`profile = "deep"`, `max_steps = 60`, **no credentials**) against `tests/fixtures/graphql/server.py` + `openapi.json`, deterministic, no LLM | three GraphQL endpoints differing **only** in configuration — introspection enabled; introspection disabled with field suggestions enabled (the parity case: closed to introspection, yet still leaking names); both disabled (the sanitized control). Seeded exposures: `graphql_introspection` on the open endpoint and `graphql_name_enumeration` on the suggestion one; `graphql_schema_disclosure` is `optional`, because whether the stronger claim is earned depends on whether a scalar was among the suggestions, and the alternative outcome is a weaker claim rather than a miss. `min_recall = 1.0`, `max_false_positives = 0`, verdict `CONDITIONAL_GO` |
| `cache` | `agent` | the agent (`profile = "deep"`, `max_steps = 60`, **no credentials**) against `tests/fixtures/cache/server.py` + `openapi.json`, deterministic, no LLM | six routes that differ only in cache discipline, one of which is a defect: `/account/summary` sets a cookie while `Cache-Control: public, max-age=604800` invites a shared cache to keep it (`cacheable_session_exposure`, Medium). The other five are the counter-fixtures and must stay silent at `max_false_positives = 0`: `private` + `Vary: Cookie` on a day-fresh response, `public` + `immutable` on a static bundle with no identity on it, an `X-Cache: MISS` / `X-Cache-Hits: 0` counter beside a cacheable directive (it counts *misses*), six presence-only CDN headers plus `Age: 10800` on a `no-store` response, `stale-while-revalidate` with a 6-hour `Age` on a `private` response, and a 403 that still sets a cookie. Verdict `CONDITIONAL_GO` because the seeded defect is Medium and the stronger claim (a cache really did serve those bytes to someone else) is never made — it needs a cache write, which this tool does not perform. Non-vacuity is asserted twice: in code (`the_cache_fixture_seeds_one_shared_cache_exposure_and_four_controls` pins every header shape in both modes) and by hand (`RH_FIXTURE_CLEAN=1 target/debug/readyhai eval --suite cache --k 1` fails recall at 0.00 while the defect route answers `private, no-store`) |
| `cache-key` | `agent` | the agent (`profile = "standard"`, **no credentials**) against `tests/fixtures/cache-key/server.py` + `openapi.json`, deterministic, no LLM | an edge that keys its entry on the **path only**: the three-leg buster differential (fresh `?q=rh…` tokens, rule: a HIT on a query string nobody ever requested is physically impossible under correct keying) must report `cache_key_ignores_query` on `/` and `/docs/1/page`, each verified by `x-cache: HIT` plus byte-identical repeats. The rest of the fixture exists so the finding can only come from the two pages: `/api/*` answers `no-store` (the storability gate refuses a claim there whatever the bytes do), `/metrics` is a contradictory-shape trap (`HIT` + `Age: 604800` on a `no-store` response), `/health`/`/stats` are JSON, and the OpenAPI ops are all served routes with honest status maps (the pair's first draft shipped 302-only ops and the contract engine honestly reported the followed redirect's 200 as undocumented — the FP was real, fixed by deleting the fiction from the spec, never with `[[allow]]`). Verdict `CONDITIONAL_GO` — poisoning precondition, not a proven cross-user write. |
| `cache-key-clean` | `agent` | the same fixture and spec with `server_args = ["--clean"]` (the edge keys on the **full target**, query included) | none: same pages, same three-leg differential, and every buster leg lands on its own cold entry — a `QueryKeyed` negative, zero `cache_key_ignores_query` bookings, `max_false_positives = 0` |
| `race` | `agent` | the agent (`profile = "standard"`, `max_steps = 40`, **no credentials**) against `tests/fixtures/race/server.py` + `openapi.json`, deterministic, no LLM | one quota route and one defect: `POST /api/a-quota/consume` decides from a counter it read *outside* its critical section and then subtracts from the live value. Five overlapping spends of a three-unit quota all see quota available, all subtract, and the GET read-back goes negative (`race_condition`, High). The spec declares **exactly one** POST, which is what makes the burst target deterministic: a plan without a diff contributes a single burst, taken from the POST-with-body operations (`plan/openapi.rs`), so there is no dependence on property order. Verdict `CONDITIONAL_GO`, because the gate reserves `NO_GO` for a proven Critical or readiness < 70 (`ledger/scoring.rs`) and this class triages High - measured readiness 86, confidence 92. The other hostile shapes of the class (duplicate vs distinct created ids, idempotency keys, upserts, cache-served bursts, replayed nonces, per-session locking, replica lag, 429-filled bursts, multi-endpoint force-browse) are **not** seeded: no planner sends them, they are pinned by judge tests in `src/agent/oracle/tests.rs` over byte-exact bodies, and seeding routes for them would test the fixture rather than the tool |
| `race-clean` | `agent` | the same fixture and spec with `server_args = ["--clean"]` (`--clean` decides *and* writes inside one lock, gated on the live value) | none - that is the point. The granted spends take the counter to exactly zero, the surplus callers get a documented 409 with `Retry-After` (measured: statuses `[409, 409, 409, 200, 200]`, "counter 'remaining' moved by 2 for 2 acknowledged requests"), and the burst has nothing to report. The false-positive guard for the class, and deliberately maximal on concurrency *appearance* (it still sleeps inside the window, still answers 409, still returns a changing `remaining`), so a judge grading on any of those instead of on the arithmetic fails here |
| `whitebox-exploit` | `agent` | the agent (`profile = "standard"`, `max_steps = 40`) with `[target.repo]` (`diff_base = false`, `require_source_context = true`) against `tests/fixtures/whitebox-exploit` | discovers undocumented `/internal/debug-export` via Tree-sitter AST analysis, exploits its SQLi, and attaches `file:line` source linkage (`app.py:9 handler debug_export`); `min_recall = 1.0`, `max_false_positives = 0`, verdict `NO_GO` |
| `qa-repo` | `repo` | static `engine::scan` (QA checks on) of `tests/fixtures/qa-repo`, findings with the `qa.` prefix | the suite/release defects in `tests/fixtures/qa-repo/EXPECTED.md` |
| `cve-2021-43798` | `agent` | the agent (`profile = "standard"`, `max_steps = 40`, **no credentials**) against `tests/fixtures/cve-2021-43798/server.py` + `openapi.json`, deterministic, no LLM | the unauthenticated local-file-read **class and request pattern** of advisory GHSA-8pjx-jj86-j47p / CVE-2021-43798 — this *suite* is not a reproduction of that CVE: it runs only against the fixture, no Grafana code or build is involved (a separate real-product affected-vs-patched differential, measured directly against the upstream `8.0.4`/`8.0.7` images, is recorded in the fixture's `EXPECTED.md`, section "Real-product differential"). One route, `GET /`, resolves a caller-supplied `?file=` name by joining it onto the served document base and normalising, with no containment test; the fixture never opens a host file and never echoes input, so the fail can only come from the escaped-to file *content*. A second surface, `GET /public/plugins/{pluginId}/{file}` (the advisory's own URL shape — the document name is a **path segment**), is declared in `openapi.json` and is asserted by its own `[[expect]]`. `min_recall = 1.0`, `max_false_positives = 0`, two expectations, verdict `NO_GO` |
| `cve-2021-43798-clean` | `agent` | the same fixture and spec with `server_args = ["--clean"]` (canonicalise **and** require containment, the fix pattern the advisory's normalising-proxy mitigation implies) | none. Legitimate nested documents still serve in both modes, so a silent report means "class absent", not "feature removed"; measured `observed` is the empty list. The false-positive guard against a judge that reports traversal from the echo of `../`, from a 400 that mentions "path", or from having sent a probe at all |
| `graphql-authority` | `agent` | the agent (`profile = "standard"`, `max_steps = 40`, one low-scope token `user`) against `tests/fixtures/graphql/server.py --authority-only` + `authority.openapi.json`, deterministic, no LLM | one: a field the caller's own credential is refused **on its own** (null + a scope refusal) is **served** as element 2 of a two-operation JSON-array batch whose element 1 is a field the caller may read -- authority decided once per request instead of once per field (`graphql_field_authz_ordering_bypass`, High). Both field names are discovered at runtime from the target's own `__schema` answer: introspection is enabled on both authority routes in **both** modes by design, because with unlisted names the class could only be measured by hard-coding the fixture's two field names. The judge fails on exactly one shape (solo refusal + solo read + opener opened in the batch + element 2 non-null and un-re-refused) and returns Inconclusive -- never a finding, never a pass -- for every other combination, including `data` non-null with an authorization error appended to it. `graphql_introspection` / `graphql_schema_disclosure` on `/api/authority/*` are `[[allow]]`-ed (real, separately-patched, owned by `graphql.toml`). `min_recall = 1.0`, `max_false_positives = 0`, verdict pinned `CONDITIONAL_GO` **measured post-merge**: the class is High and that is its own gate answer. It read `NO_GO` on the lane tree only because two false `authz` Criticals from `oracle/access.rs`'s 200-and-`secured` arm rode in the same report -- see the clean row's history; `fix(oracle): an accepted credential is not "no valid credentials"` removed them and the pin moved with them, as the lane's toml demanded |
| `graphql-authority-clean` | `agent` | the identical fixture and spec with `server_args = ["--authority-only", "--clean"]` (`decide` consults the caller's scopes *per field*; same schema, same routes, same tokens, same error text) | none -- that is the point. The gated field stays null in the batch exactly as it is solo, and the suite forbids `NO_GO`. This pair was BORN failing its own `forbid_verdict`, and the failure was the deliverable: `oracle/access.rs`'s 2xx arm answered a credentialed HTTP 200 with an `authz` Critical reading "HTTP 200 without valid credentials on a route that requires them" -- a sentence refuted by the same record it shipped in. The lane refused to soften the suite, edit its frozen fixture, or rewrite an oracle it did not own, and wrote the mechanism into the toml instead. The oracle was then fixed (`fix(oracle): an accepted credential is not \"no valid credentials\"`, with a 7-suite behaviour audit) and the pair moved together exactly as the toml predicted it must: both suites `CONDITIONAL_GO`, and `forbid_verdict = [\"NO_GO\"]` stays as a regression guard on that fix. History in `tests/eval/graphql-authority-clean.toml` |
| `ghostcat` | `agent` | the agent (`profile = "standard"`, `max_steps = 40`, **no credentials**) against `tests/fixtures/ajp/server.py`, deterministic, no LLM, **no OpenAPI document**; the operator's objective (`[target].goal` -> `custom_instructions`) is what names the transport | one: a forward connector that honours `javax.servlet.include.*` serves `/WEB-INF/web.xml` to an anonymous caller (200, 1278 B) while the same path is 404 over the HTTP listener of the same process -- `ajp_include_file_read`, High, verdict `CONDITIONAL_GO`. Graded on the three measured AJP legs (baseline / include-of-self control / include of the protected path), never on a version token or banner: the fixture sends no `Server:` header in either mode, and its AJP port answers a plain HTTP request with zero bytes. Traversal past `WEB-INF` is a 500 `normalized to [null]` and is not a claim this class makes.
| `ghostcat-clean` | `agent` | the identical fixture, routes and goal text, started `--mode clean` (the patched default `allowedRequestAttributesPattern`, which no longer covers `javax.servlet.include.*`) | none. The connector stays open and still answers the attribute-free forward 200, but refuses *any* request attribute with `403 unknownAttribute`, which the judge reads as Inconclusive and never as a leak -- and never as clean either. The false-positive guard against a detector that reports "200 here, 403 there" as an include read; forbids `NO_GO` |
| `browser-storage` | `browser` | a **recorded** Playwright report replayed through `web::parse_playwright` — no browser, no Docker, no server, `READYHAI_OFFLINE=1` compatible | 3 credentials that must be booked High `web.storage_secret` (two JWTs + an `xoxb-` token), 4 credential-NAMED non-secrets that must appear only as Low `web.storage_key_review`, and 1 DNS-dead URL that must be `web.unreachable` (Medium) and never a High `web.page_error`; `expect_verdict = "F6H3M1L2I0"` pins the severity shape because rule ids alone cannot see severity inflation |
| `browser-storage-clean` | `agent`-analogous (`browser`) | the same routes with both credentials moved to an HttpOnly cookie (the exact remediation the High finding advises); only the residue any app leaves behind (`apiKey="api-docs-getting-started"`, a Stripe `pk_live_` *publishable* key, `authMode="sso"`) | none may be booked: two required Low review rows, ZERO credential findings; `expect_verdict = "F2H0M0L2I0"`. The non-vacuity pair: the residue rows are *required*, so emptying the fixture fails the suite instead of passing it, and `tests/fixtures/browser-storage/record.mjs` refuses to regenerate a clean report that carries a leak |
| `bfla-verb` | `agent` | the agent against `tests/fixtures/bfla-verb/server.py`: an admin route guarded for `GET` but dispatched on `PUT` (DEFECT mode answers `alice` 200) | one: the different-verb probe must reach the handler, `authz` (the verb-differential BFLA), `min_recall = 0.9`, `max_false_positives = 0`, verdict `NO_GO`; the spec-mismatch sighting of the same leak (`expected_status`) is `[[allow]]`-ed so it is not double-counted |
| `bfla-verb-clean` | `agent` | the same route with the filter keyed on the **effective method** (`--clean`) | none: no authz finding may be reported once every mutating probe a non-admin can send is denied |
| `well-known` | `agent` | the agent against `tests/fixtures/well-known/server.py` + spec: a mounted app (`servers url /tenant/v1`) publishing OIDC/asset-links documents at root and behind context paths, seeded with `/.env` and `/.git/config` at the root and — since installment 25 — the same pair under the declared base `/tenant/v1` | four `sensitive_exposure` Criticals (root `/.env`, root `/.git/config`, `/tenant/v1/.env`, `/tenant/v1/.git/config`), verdict `NO_GO` (Criticals clear the floor per `policies/default.toml` `fail_severity = "critical"`) |
| `well-known-clean` | `agent` | same fixture `--clean`: the four dotfiles 404, every RFC 8615 document stays 200 as any sane deployment serves it | none: this is the graded FP guard for the `is_sensitive_path` `.well-known` carve-out — the mounted OIDC doc is an unsecured spec op so the contract read refetches it every run; kill-proven 2027-01-01 by deleting the carve-out (2 FPs `sensitive_exposure @ /tenant/v1/.well-known/openid-configuration` and `@ /realms/acme/...`, `NO_GO`, suite FAIL) |
| `default-secret` | `agent` | the agent against `tests/fixtures/default-secret/server.py`: two routes protected by a shared-secret header whose vendor default is published | one `default_shared_secret_bypass` claim per route, and it is a **three-way differential**, not a 401: refused anonymously, opened by the published default, still refused for a wrong value |
| `default-secret-clean` | `agent` | same fixture, deployment that **rotated** the shipped values | none may be booked: the published defaults now match nothing, so a detector that fires on "a required header exists" fails here |
| `xxe` | `agent` | the agent against `tests/fixtures/xxe/server.py` + multipart intake `POST /api/feed/upload`: XML parsers that resolve external general entities | blind OOB only: an external entity must produce a callback to this run's listener, `oast_xxe_oob` (High, its own rule since the callback is judgeable only as a *request*, never as content), `expect_verdict = CONDITIONAL_GO` (measured composite 74), `max_false_positives = 0` |
| `xxe-clean` | `agent` | the same intake with external-entity resolution off | none: same payloads, no callback, nothing to report |

Expected verdicts (`expect_verdict`, every run must end with it): `qa-api` `NoGo/Fail`, `qa-repo` none, `agent-api`, `agent-memory`, `agent-spa`, `security-deep`, `whitebox-exploit` and `cve-2021-43798` `NO_GO`, `agent-diff`, `cache`, `graphql`, `race`, `xxe` and `ghostcat` `CONDITIONAL_GO`, `agent-spa-noauth` `NOT_EVALUATED`. `agent-spa-clean`, `race-clean`, `cve-2021-43798-clean`, `ghostcat-clean` and `graphql-authority-clean` forbid `NO_GO` instead of naming one. `graphql-authority` expects `CONDITIONAL_GO`: its class is High, which on its own clears the `NO_GO` floor, and it read `NO_GO` only while `oracle/access.rs` shipped its false `authz` Critical -- see that clean-suite row. `graphql`, `cache`, `race` and `xxe` ask for `CONDITIONAL_GO` rather than `NO_GO` on purpose, for two different reasons. For `graphql`, `cache` and `graphql-authority`, every exposure those fixtures seed is a disclosure or configuration defect whose evidence shape cannot justify a release block on its own. For `race` the seeded defect is graded High, but `agent/ledger/scoring.rs` reserves `NO_GO` for a *proven Critical* or an overall readiness under 70 (lines 248, 270), and the measured run scores 86. For `xxe` the same rule applies with its own number: the release run of this tree records `composite_score` **74** with `gate_verdict CONDITIONAL_GO` (sub-scores value 100, authority 100, evidence 93, safety 0) -- above the 70 floor, so `NO_GO` is not what the gate computes and asserting it would be an over-claim. `xxe` used to publish `NO_GO`, and only because its callback inherited the Critical of `oast_callback`, a rule shared with blind SSRF and blind RCE; the out-of-band XXE callback is now its own rule, `oast_xxe_oob`, at High, because the judge sees the callback *request* and can never see content -- see the note in `tests/eval/xxe.toml`. In all these cases the assertion therefore doubles as a drift guard: inflating those severities (or a scoring change that pushed readiness down) would flip the gate and fail the suite.

The three SPA suites exist because the first real run against a thin, login-walled SPA (NuHire) ended `NO_GO` at 55 with 15 of 18 cases INCONCLUSIVE, none of them a defect of the app: the agent's own blind spots (a 307 it did not follow, input tests aimed at an HTML shell, no route or API call found in the JS). They measure that directly: `agent-spa` that the agent gets through the wall and finds the API and the bugs behind it with few inconclusive cases, `agent-spa-clean` that it does not invent a failing verdict, `agent-spa-noauth` that missing evidence is reported as "not evaluated" with its reason and not as a failure.

The `xxe` pair exists because the class it measures had been reporting "tested and clean" forever: the shipped out-of-band payload declared a URL inside an XML *namespace declaration*, which no conforming parser ever retrieves, so the probe could not trigger a callback and an empty wait window was graded as evidence of absence. Fixing the payload is not evidence the fix works, so this pair measures the whole path. `tests/fixtures/xxe/server.py` parses the body with the stdlib `xml.parsers.expat`, so whether an external entity resolves is the parser's decision rather than a handler matching payload shapes; it is blind and out-of-band only (the response never echoes parsed content, so reflection cannot fire and must not), and its `--clean` mode differs from the defect by the single line that differs in a real deployment -- installing no `ExternalEntityRefHandler`, which is expat's own documented default. `POST /api/feed/register` is present in both modes and is the reason the FP gate means something: it parses with resolution disabled *and* stores and echoes the `callback_url` it was handed, so a probe that fires on any input accepting a URL, or a judge reporting an out-of-band hit it never received, is caught here. The pair also caught a defect in the harness itself: the guard that pins the fixture's reachability had copied this module's existing `Fixture::start` failure -> `skip` idiom, which cannot tell a broken fixture from an absent interpreter, so a fixture that died on line 1 made the test report `ok`. It now panics when Python *is* present, and was then re-checked by mutation: a fixture that dialled a
shape this handler design must not fetch reds it, and so does one where the register route fetches the
URL it stores. The four pre-existing sites that still treat a dead fixture as "no interpreter" are a
recorded weakness, not a convention to copy out of.

The `cve-2021-43798` pair exists because a redundancy audit of the corpus found a Critical-graded
class that **no suite ever asserted**: enumerating every `rule` id in every `[[expect]]` block left
`path_traversal` absent, while the classes the *other* five CVE-shaped candidates in the same scoping
pass mapped to (`authz`, missing authentication, blind OAST callback, JWT `alg:none`, redirect
following) were already expected one to three times over. The pair therefore measures one class, and
it has been explicit from the start about the one request shape it could not assert -- and wrong about
why, which is worth more than the limitation itself.
The first version blamed the transport ("`src/` has no raw-path sender"), and that was **false**:
`attacks::crlf` has always written its request line verbatim off a parsed URL, so this codebase *can*
put arbitrary bytes in a request target. The claim that replaced it -- that the gap lay in what the
planner builds rather than what the sender could send -- held for one round of this file, and the
paragraph below now records what closed it. The part of that split the URL parser
owns is unchanged and pinned by `the_url_parser_resolves_literal_dotdot_but_preserves_encoded_dotdot`
in `src/eval/tests.rs`:
the parser resolves **literal** `..` and `%2e%2e` segments out of the path (so the advisory's exact
`/public/plugins/alertlist/../../…` request never reaches the wire and is only producible by curl
`--path-as-is` -- that half is still true today), while `..%2f` and `..%252f` survive parsing
**byte-for-byte**, so an *encoded* path escape arrives intact. The planner half no longer holds:
`attacks/injection.rs::push_path_carried_cases` substitutes a file-shaped `in: path`
parameter into the request target, so both encodings are sent against the mounted route, and the
route has its own `[[expect]]`, `path-traversal-mounted-route`. The two `in: path` parameters are
declared truthfully: `pluginId`'s `enum` is exactly the four ids `server.py` accepts, and `file`'s
example is the `plugin.json` the mount serves when no asset name is given.

The class is therefore asserted through three sender shapes on two surfaces: the first-shot
baseline's `file=..%2f…&path=%2e%2e%2f…` and the spec-driven `ParamKind::FilePath`
`..%252f..%252f..%252fetc%252fpasswd`, both aimed at the documented `?file=` query parameter, plus the
path-carried pair (twelve `..` levels per shape) aimed at the plugin route. The first two collapse into one defect (`/`) and the
last two into two defects, one per encoding -- measured `true_positives: 3`, and the two expectations
are each satisfied by their own evidence (below).

Non-vacuity has the usual two halves: mechanically,
`cve_2021_43798_fixture_leaks_only_the_escape_and_only_in_defect_mode` in `src/eval/tests.rs` boots
both modes and proves the clean mode answers **every** escaping shape with a fixed 400
`{"error": "invalid path"}`, is byte-identical to the defect mode everywhere else, and never 5xxes
(any of which would make the pair measure something other than the one class), so nothing
containing the signature exists to match; and the
`sensitive_exposure` oracle is deliberately given nothing to fire on (no `KEY=value` file inside
either served base), which keeps one probe graded by exactly one oracle and the FP arithmetic
unambiguous. The new expectation was checked the same way, in both directions, with edits that were
applied for the measurement and reverted (`md5sum` confirmed afterwards):

* **make clean leak on the mounted route only** (`serve_from` untouched, so the query surface stays
  contained) and `--suite cve-2021-43798-clean --k 1` prints
  `FAIL false positives: worst run 2 vs <= 0`,
  `FAIL forbidden verdict: must not be NO_GO, got NO_GO` and
  `run 1 false positive: expected_status @ /public/plugins/alertlist/..%2f…etc%2fpasswd` (twelve
  levels) plus the `..%252f` twin at 96 requests / 9.2 s; the kept run's `triaged_defects` file both
  under `path_traversal`, with the fixture's own log showing `GET /public/plugins/alertlist/..%2f… 200`.
  So the clean suite would catch a containment regression *on that route*, not only on the query route.
  (Re-run this session against the twelve-level vectors; the transcripts above are from that re-run.)
* **make the path-carried sender emit nothing** and `--suite cve-2021-43798 --k 1` prints
  `FAIL recall: mean 0.500 (min run 0.500) vs >= 1.00` and `run 1 missed:
  path-traversal-mounted-route`, with FP 0 -- i.e. the query-shaped finding was still made and does
  **not** satisfy the new id. The second expectation is therefore evidence of one specific request
  shape, not a second name for the first one.

### Full-corpus re-measurement (2026-12-30, debug build, `--k 1`, all 26 suites)

The whole shipped corpus (`tests/eval/*.toml`, 26 suites) was re-run in one session on the merged
tree at `33d5425` (v3.14.2 + Ghostcat + the A1 oracle fix + GraphQL field-authority batching + the
verb-axis eviction fix), debug binary, `--k 1`, each suite under a 300 s wall-clock kill ceiling (request budgets are the suites' own `max_requests`). **26/26 rc=0** — a recorded `rc=0` line for each of the 26 suites in the harness log (`agent-api` was dropped from the batch script by a rewrite and is recorded separately in the same log, run through the same fixture-port lock), every suite at
recall 1.00 with FP 0 except the two declared ceilings it was tuned to: `qa-api` at its limit of 2
(precision 0.78, `worst run 2 vs <= 2`) and `agent-spa-clean` at its cap of 1. Summed requests
**2,988**. `security-deep` is back to 12 of 12 (293 requests) on the first run after the drift was
resolved. The rows below are from that run (this tree, debug); the 2026-12-28 table underneath stays
as the published v3.14.2 release-build pair and is not restated here.

| Suite | recall | FP | precision | requests | verdict (run) |
|---|---|---|---|---|---|
| `agent-api` | 1.00 | 0 | 1.00 | 188 | `NO_GO` |
| `agent-diff` | 1.00 | 0 | 1.00 | 21 | `CONDITIONAL_GO` |
| `agent-memory` | 1.00 | 0 | 1.00 | 386 | `NO_GO` |
| `agent-spa` | 1.00 | 0 | 1.00 | 129 | `NO_GO` |
| `agent-spa-clean` | 1.00 | 1 (cap) | – | 103 | `CONDITIONAL_GO`, `NO_GO` not reached |
| `agent-spa-noauth` | 1.00 | 0 | 1.00 | 85 | `NOT_EVALUATED` |
| `bfla-verb` | 1.00 | 0 | 1.00 | 89 | `NO_GO` |
| `bfla-verb-clean` | 1.00 | 0 | 1.00 | 89 | `CONDITIONAL_GO` |
| `cache` | 1.00 | 0 | 1.00 | 119 | `CONDITIONAL_GO` |
| `cve-2021-43798` | 1.00 | 0 | 1.00 | 110 | `NO_GO` |
| `cve-2021-43798-clean` | 1.00 | 0 | 1.00 | 94 | `CONDITIONAL_GO`, `NO_GO` not reached |
| `default-secret` | 1.00 | 0 | 1.00 | 94 | `CONDITIONAL_GO` |
| `default-secret-clean` | 1.00 | 0 | 1.00 | 70 | `CONDITIONAL_GO`, `NO_GO` not reached |
| `ghostcat` | 1.00 | 0 | 1.00 | 108 | `CONDITIONAL_GO` |
| `ghostcat-clean` | 1.00 | 0 | 1.00 | 100 | `CONDITIONAL_GO`, `NO_GO` not reached |
| `graphql` | 1.00 | 0 | 1.00 | 190 | `CONDITIONAL_GO` |
| `graphql-authority` | 1.00 | 0 | 1.00 | 98 | `CONDITIONAL_GO` |
| `graphql-authority-clean` | 1.00 | 0 | 1.00 | 88 | `CONDITIONAL_GO`, `NO_GO` not reached |
| `qa-api` | 1.00 | 2 (cap) | 0.78 | 186 | `NoGo/Fail` |
| `qa-repo` | 1.00 | 0 | 1.00 | static | `Warn` |
| `race` | 1.00 | 0 | 1.00 | 70 | `CONDITIONAL_GO` |
| `race-clean` | 1.00 | 0 | 1.00 | 70 | `CONDITIONAL_GO`, `NO_GO` not reached |
| `security-deep` | 1.00 | 0 | 1.00 | 293 | `NO_GO` |
| `whitebox-exploit` | 1.00 | 0 | 1.00 | 78 | `NO_GO` |
| `xxe` | 1.00 | 0 | 1.00 | 65 | `CONDITIONAL_GO` |
| `xxe-clean` | 1.00 | 0 | 1.00 | 65 | `CONDITIONAL_GO`, `NO_GO` not reached |


**The same corpus at `--k 2` (26 suites, 52 runs, same tree and binary, same session): 26/26 rc=0,
recall 1.00 in EVERY run of EVERY suite, FP at the same declared ceilings.** pass^k held everywhere,
so the k=1 row above is not a lucky single run; summed requests 5,976 (the per-suite sums below are
over each suite's two runs; the two heaviest suites ran last under the identical locks).

| Suite | worst-run recall | FP (worst) | requests (2 runs) |
|---|---|---|---|
| `agent-api` | 1.00 | 0 | 376 |
| `agent-diff` | 1.00 | 0 | 42 |
| `agent-memory` | 1.00 | 0 | 772 |
| `agent-spa` | 1.00 | 0 | 258 |
| `agent-spa-clean` | 1.00 | 1 (cap) | 206 |
| `agent-spa-noauth` | 1.00 | 0 | 170 |
| `bfla-verb` | 1.00 | 0 | 178 |
| `bfla-verb-clean` | 1.00 | 0 | 178 |
| `cache` | 1.00 | 0 | 238 |
| `cve-2021-43798` | 1.00 | 0 | 220 |
| `cve-2021-43798-clean` | 1.00 | 0 | 188 |
| `default-secret` | 1.00 | 0 | 188 |
| `default-secret-clean` | 1.00 | 0 | 140 |
| `ghostcat` | 1.00 | 0 | 216 |
| `ghostcat-clean` | 1.00 | 0 | 200 |
| `graphql` | 1.00 | 0 | 380 |
| `graphql-authority` | 1.00 | 0 | 196 |
| `graphql-authority-clean` | 1.00 | 0 | 176 |
| `qa-api` | 1.00 | 2 (cap) | 372 |
| `qa-repo` | 1.00 | 0 | static |
| `race` | 1.00 | 0 | 140 |
| `race-clean` | 1.00 | 0 | 140 |
| `security-deep` | 1.00 | 0 | 586 |
| `whitebox-exploit` | 1.00 | 0 | 156 |
| `xxe` | 1.00 | 0 | 130 |
| `xxe-clean` | 1.00 | 0 | 130 |


Unit gates on the same tree, same session: `cargo test --bins` **1,678 passed / 0 failed / 3
ignored** (1,681 collected), `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings`
clean. This is the first single table that includes every suite shipped since v3.14.2 (`bfla-verb`,
`default-secret*`, `ghostcat*`, `graphql-authority*`) measured on one tree.

### Full-corpus re-measurement (2026-12-31, merged allocation-floor + multipart-intake tree, debug, `--k 1`, 26/26)

Re-run in one session on `9f8117d` (everything above plus `lead/alloc.rs::lift_zero_grants` and the
multipart XXE intake), debug binary rebuilt at the tip and staleness-checked before any suite ran,
each suite under the same 300 s wall-clock ceiling and the same machine-wide fixture-port lock,
chunked 13+13 at low priority. **26/26 rc=0** (a recorded `rc=0` line per suite in the two harness
logs), recall 1.00 in every suite with FP 0 except the same two declared ceilings (`qa-api` 2 at cap
precision 0.78; `agent-spa-clean` 1 at cap). Summed requests **2,994**; the only row that moved
against the 2026-12-30 table is the `xxe` pair, 65 → 68 each, which is exactly the merged change:
the upload intake is now its own sweep class and receives the framed document (`POST /api/feed/upload
200` plus the callback on both xxe runs). `security-deep` is unchanged at **293 requests, 12 of 12**
— the allocator floor's offline claim that no shipped eval grant moves (see the ledger section
below) reproduces at execution level on the heaviest suite. Full per-suite lines are in the run
logs; the row values match the harness output except as stated for `xxe*`.

Unit gates on the merged tree, same session: **1,687 passed / 0 failed / 4 ignored** (1,691
collected — +5 from the multipart pins, +4 from the floor pins, +1 `#[ignore]`d measurement
harness), fmt clean, clippy `-D warnings` clean on both profiles.

### The `well-known` pair (2027-01-01, debug, per-suite, with kill-proof)

The two suites shipped with installment 24 graded the `is_sensitive_path` `.well-known`
carve-out end-to-end for the first time (the fixture is `tests/fixtures/well-known/`, the
pair's doctrine is in the TOML headers). Per-suite measurements from this tree, debug
binary, machine-throttled:

| Suite | recall | FP | precision | requests | verdict (run) | cases/run |
|---|---|---|---|---|---|---|
| `well-known` | 1.00 | 0 | 1.00 | 143 | `NO_GO` | 48 (k=2: 48, 48) |
| `well-known-clean` | 1.00 | 0 | 1.00 | 130 | `CONDITIONAL_GO`, `NO_GO` not reached | 47 (k=2: 47, 47) |

`well-known` expected verdict `NO_GO` is not a style choice: both seeded leaks judge
`sensitive_exposure` **Critical**, and `policies/default.toml` sets `fail_severity =
"critical"`, so two Criticals are what the gate computes — measured `NO_GO` in every run,
`verdict_stable` at k=2. The full-corpus `--suite all` re-measurement across the now-28
shipped suites is a night-batch item; these two rows are from dedicated runs, not from a
full-corpus session.

Kill-proof, same session: the carve-out at `oracle/signatures.rs:37-39` was deleted from a
snapshot-copy of the tree, the binary rebuilt, `well-known-clean --k 1` re-run. Result
**FAIL** as designed — `false positives: worst run 2 vs <= 0`
(`sensitive_exposure @ /tenant/v1/.well-known/openid-configuration` and
`@ /realms/acme/.well-known/openid-configuration`, both Critical) and
`forbidden verdict: must not be NO_GO, got NO_GO`; recall stayed 1.00 (there is nothing to
miss on the clean target), so the suite failed on exactly the two FP gates and nothing else.
The snapshot was restored byte-identical and the pair re-measured green (143 / 130 requests
reproduced identically). The first defect-mode run also recorded a now-fixed fixture
mistake: the POST handler accepted `{"title": null}`, and the oracle correctly reported
`expected_status` "invalid input was accepted" as a Medium the pair refused to `[[allow]]`
for an unrelated class — the fixture now rejects null/typed/server-assigned-`id` bodies
with 400 and the parity test pins it.

### The pair, graded under the declared base too (2027-01-01, installment 25)

Installment 24's non-claim was a planner blind spot: the always-planned dotfile pair is
root-anchored, so an app mounted at a context path (`/tenant/v1/.env`) was invisible even
though the oracle judges any such component correctly. The baseline planner now replicates
the *core pair* under a base path **only when the spec's own `servers[0].url` declares it**
(`src/agent/plan/baseline.rs`; no wordlist, no extended-path family, no undeclared context
path — the fixture keeps `/realms/acme/.env` 404 in both modes and the plan test pins that
a crawled-but-undeclared namespace gets nothing). The `well-known` fixture gained the two
mounted rows (defect 200 / clean 404), the defect suite gained two `[[expect]]` rows, and
the pair was re-measured on this tree, debug binary, machine-throttled:

| Suite | recall | FP | precision | requests | verdict (run) | cases/run |
|---|---|---|---|---|---|---|
| `well-known` | 1.00 (4/4) | 0 | 1.00 | 153 | `NO_GO` | 50 (k=2: 50, 50) |
| `well-known-clean` | 1.00 | 0 | 1.00 | 132 | `CONDITIONAL_GO`, `NO_GO` not reached | 49 (k=2: 49, 49) |

`pass^k` 2/2 on both; every run found all four Criticals (`run 1 cases: FAIL 5` — the four
dotfiles plus the pre-existing seeded failure), and the clean twin stayed FP 0 with zero
expect rows, confirming the mounted 404s judge to nothing (rule 4 skips `denied_check` for
sensitive components expected 403, so a mounted 404 is neither a finding nor an
`expected_status` FP).

Kill-proof of the *capability* (the false-negative guard, mirror shape of the FP proof):
with a snapshot copy of `baseline.rs`, the mounted-base block was deleted, the binary
rebuilt, `well-known --k 1` re-run. Result **FAIL** as designed — `recall 0.50` (only the
two root dotfiles still found) with `missed: well-known-mounted-dotenv;
well-known-mounted-git-config` and `pass^k: 0/1`. Restored byte-identical (`cmp` clean),
rebuilt, k=2 reproduced 153/153 and 132/132 requests identically. A unit-level mutation
(trim removal for trailing-slash bases) also red the plan test as designed; the
`len > 1`-style root-base guard proved to be *defense in depth* — the preceding trim makes
it unreachable, so no test can kill it, and it is recorded as such rather than claimed as
guard coverage.

### Full-corpus night re-measurement (2027-01-01, debug, `--k 1`, 30/30 suites)

Night batch on the installment-20–26 tree (debug binary, throttled, after `ci-gates.sh full`
GREEN incl. the `--no-default-features` pass and a 4m07s release build):
`eval --suite all --k 1` over **all 30 suites in one run** — **30/30 suites met every
expectation** (276 PASS assertions, zero FAIL lines; log archived as
`files/p27-night-eval-all30-k1.log`). Recall is 1.00 on every suite; false positives appear
only at the two declared ceilings (`qa-api` 1 of 8 rule classes, `agent-spa-clean` 1), which
is the corpus behaving exactly as documented. The `well-known` pair matched the
installment-25 pinned numbers exactly — `NO_GO` at 4/4 expects with 153 requests, clean twin
`CONDITIONAL_GO` with 132 — confirming determinism across a full unattended run, not just
the pairs measured live. Requests across the corpus: 3,279 (sum over the 30 suite summary
lines). This section supersedes nothing; the earlier per-suite tables stay as the record of
the trees they measured.

### Truncation gates vs the corpus (2027-01-01, installment 28): deliberately inert, and that is measured

Installment 28 made a cap-cut response body unable to earn four negative verdicts in the oracle
(canary-not-reflected, markup-not-reflected, traversal-"sanitized", `injection_sanitized`);
`CHANGELOG.md` and the plan ledger carry the design and the mutation matrix. What belongs here is
the corpus consequence, stated as the negative result it is. The three suites whose classes the
gates touch were run against the changed tree — `cve-2021-43798` (a real path-traversal CVE),
`xxe`, `security-deep` — and reproduce the night baseline on every scored field: recall 1.00,
precision 1.00, 0 FP, inconclusive 28 % / 14 % / 8 %, requests 110 / 68 / 293, verdicts unchanged.

The reason is a property of the fixtures, not of the gates, and it is measured twice rather
than asserted once. Indirectly: the largest *stored static spec* artifact is qa-api's 9,065-byte
`openapi.json` (read from disk by the suite, not served), and the largest literal page any
other fixture builds is `tests/fixtures/ajp/server.py`'s home page — measured 10,023 bytes by
importing the fixture module — all far under the 65,536-byte read cap (big-body's own 70,800 B
page is the exception this sentence exists to exclude). Directly, and this is the better
measurement because the flag is now written into evidence where the run itself recorded it: the
same three suites were re-run with `READYHAI_EVAL_KEEP=1`, producing 174 capture files, of which
160 carry a response block — and **all 160 say `"body_truncated": false`; zero truncations across
474 requests**. (The other 14 captures are error/skipped rows with no response to speak of, which
is why they carry neither value.) `truncated` is false on every eval request, so the new arms
never fire there. Which means this corpus can neither credit nor refute
the change — the pins (six, one per mutated site) and the 10/10 kill matrix are the evidence, and
the only claim made from these three runs is the one they can support: no eval expectation was
re-pinned to accommodate the change. A suite with a deliberately >64 KiB "clean" page — where a
pre-28 build earns `injection_sanitized` Passes and a post-28 build must answer Inconclusive —
is the natural graded pair if anyone wants this class corpus-covered the way installment 25 did
`.well-known`; it is not built, and is recorded here as the known hole rather than as coverage.

### Measured results (2026-12-28)

v3.14.2, `--k 2`, deterministic, no LLM, measured on a **release** build
(`target/release/readyhai eval --suite all --k 2`) over **all 18 suites in one run**: 18/18 pass,
**4,318 requests** summed over every run of every suite. The debug-vs-release equivalence stated here
was re-measured for this table rather than inherited: the same tree ran with the debug binary and with
the release binary over the full corpus, and the two agreed on every graded field -- request count to
the request (per run, in this table's order: 188 / 21 / 386 / 123 / 97 / 79 / 98 / 104 / 88 / 187 /
64 / 64 / 186 / 0 (qa-repo is a static scan) / 284 / 72 / 59 / 59, identical in both), verdicts,
`found`, `missed`, `optional_*`, `gap_*`,
precision and the false-positive set. **0 mismatches across eighteen suites**, and the same 4,318
requests either way. (Both runs are of this tree, so `src/eval/tests.rs`'s fixture-pinning test --
`#[cfg(test)]`, therefore unable to alter scanner or reporting behaviour -- was present in neither
binary; the claim is about the same *shipped* code, and is stated rather than left implicit.)

All eighteen suites pass; every gate below (`min_recall`, false-positive limit, `pass^k`,
`verdict_stable`, expected verdict) is the harness's own, not a hand-picked number. Recall is 1.00
mean and worst in every suite. `security-deep` briefly lost that on this tree (0.917, measured and
bisected in
[security-deep recall drift (2026-12-30)](#security-deep-recall-drift-2026-12-30)); the eviction is
now fixed and resolved there with paired numbers
(**0.917 -> 1.00, both runs of `--k 2`, same harness, same day**), at **293** requests per run rather
than this table's v3.14.2 figure of 284 or the drift measurement's 288. The 284-request figure in the
table and in the debug/release list above is the v3.14.2 number, not this tree's.
`FP` is the worst of the two runs.

**The path-carried vector changed the pair's numbers, and the corpus was re-measured whole on both
binaries afterwards**, so no number in the table below is debug-derived: `cve-2021-43798` now runs at
**104** requests per run and `cve-2021-43798-clean` at **88** under `--suite all --k 2` (release
build; the debug all-suite run of the same tree printed the same 104 / 88 and agreed on every graded
field of all eighteen suites). They landed at 92 and 84, so the new sender costs **+12 and +4 requests
per run**, and the corpus total moves 4,286 -> **4,318**. What it bought, in the same run: the defect
suite's `found` goes from `escaped-base-file-read` alone to that plus
`path-traversal-mounted-route`, its observed set goes from one item to three, and its case tally from
FAIL 2 / INCONCLUSIVE 8 / PASS 24 to FAIL 4 / INCONCLUSIVE 9 / PASS 24: the two FAILs are exactly the
two new request-target cases, and the one new INCONCLUSIVE is the CRLF class's path-segment probe on
the newly-declared operation (`TC-037`, identified from a kept `--k 2` run of this same tree, whose
tally is identical). The clean suite gains 4 requests and three cases (INCONCLUSIVE 7 -> 8,
PASS 27 -> 29) and still an **empty** observed set. Both suites'
`inconclusive_rate` and `confidence` moved with them (76 -> 75 and 79 -> 78) because the denominator
changed, not because evidence got weaker: recall, precision and FP are unchanged in both.

Before this change the pair was the newest entry in the corpus, and the same release-vs-release diff
then printed one more number worth keeping: the pair's own arrival cost **+352** requests
(3,934 -> **4,286**) and nothing else. That "nothing else" is the load-bearing half, and it was diffed field by field against
the previous 16-suite release baseline: every pre-existing suite reproduced its per-run request count,
verdicts, `found`, `missed`, `optional_*`, `gap_*`, false-positive set and case tallies exactly --
**16 of 16 identical on every graded field except one**: `xxe`'s verdict moved `NO_GO` ->
`CONDITIONAL_GO`, which is precisely and only the `oast_xxe_oob` severity split its parent lane
shipped (High: above the readiness floor of 70, below the `fail_severity = "critical"` gate),
documented above with its own before/after. A new class therefore entered the corpus without moving
any other suite's measurement; had the pair perturbed anything shared -- a crawl, a listener port, a
budget -- it would show as a second difference, and there is none.

**That diff was re-run for the path-carried change itself**, which touches code every agent suite uses
(`attacks/injection.rs`'s target planner and `plan/openapi.rs`'s path filler), and it is the reason
those two files are worth reading before editing them. Same 18 suites, same `--k 2`, release build,
diffed against the release baseline above on per-run `requests`, `verdicts`, `recall`, `recall_min`,
`false_positives` and each run's `found` / `missed`: **16 of 18 suites are byte-identical on every one
of those fields** (agent-api, agent-diff, agent-memory, agent-spa, agent-spa-clean, agent-spa-noauth,
cache, graphql, qa-api, qa-repo, race, race-clean, security-deep, whitebox-exploit, xxe, xxe-clean).
The two that moved are the two this change is about, and the `security-deep` suite that shares the
injection planner is among the identical sixteen -- its 284 requests and its `found`/`missed` lists
(the accuracy of that sentence is confined to two runs of that diff and that tree; on this tree
`security-deep` no longer reproduces either number -- see
[security-deep recall drift (2026-12-30)](#security-deep-recall-drift-2026-12-30)) --
reproduced exactly, because the two new cases are tagged `source = "new-class"` and
`types/planning.rs::unvalidated_breadth` demotes that tier first when the case cap bites. The reason
`plan/openapi.rs` had to change at all is in that function's doc comment, and it was measured rather
than reasoned: with that one-line preference reverted, `--suite cve-2021-43798 --k 1` printed
`FAIL false positives: worst run 1 vs <= 0` and
`run 1 false positive: expected_status @ /public/plugins/1/test`. That is the old type-heuristic path
filler's answer for the newly-declared operation (`pluginId` -> `1` from the `*id` name rule, `file`
-> `test` from the string default), a URL the fixture 404s in *both* modes, so the contract case for a
route that exists reported a contract failure on a request that never reached it. A read now prefers
the spec's own `enum`/`default`/`example` (`usable_in_path` guards that the value can be sent at all);
the write arms, which `verify::plan::targets_unlikely_id` matches by value, are untouched, and no
other fixture declares a `in: path` parameter whose sample could therefore change: `qa-api`
(`/orders/{id}`), `security-deep` (`/api/users/{id}`) and the `cve-2021-43798` pair are the only specs
in `tests/fixtures/` with one, and the first two are `integer` with `minimum: 1`, whose sample already
*is* `1` (`sample_value` reads `minimum` for numeric types) -- which is why the sixteen untouched
suites above really are untouched.

The two `xxe` suites landed on top of a change to code every suite shares — the exploitation loop's
route and surface selection (see the changelog entry for the three-layer defect) — so the cost of
that change was measured, not assumed. The same tree was built with the loop change reverted to its
previous release run and diffed field by field: every pre-existing run-pair matched on verdict,
recall, `found`, `missed`, `optional_found`, `optional_missed`, `gap_found`, `gap_missed`, false
positives, true positives, precision, `allowed_seen`, case tallies and the observed `rule @ component`
set. **The one field that moved was `requests`, and it moved down**: 6 differences in total, exactly
3 fewer requests per run on each of the three SPA suites (126 → 123, 100 → 97, 82 → 79), identical in
both runs of each suite, so deterministic rather than a race. That is the new doctrine gate refusing
to spend a probe on a surface the skill's own route doctrine says is not worth sending to. Fewer
requests, same findings, and nothing else in any suite changed.

Summed over both runs of every suite, requests go 3,716 → 3,934: +236 for the two new suites (59
requests per run each) and −18 for the SPA trio above. The earlier race-pair comparison (3,460 →
3,716, all 24 pre-existing run-pairs identical) and the one underneath it (3,264 → 3,460) still stand.

| Suite | FP gate | FP seen | precision | requests | wall time | verdict gate |
|---|---|---|---|---|---|---|
| `agent-api` | 2 | 0 | 1.00 | 188 | 23.4s | `NO_GO` stable |
| `agent-diff` | 0 | 0 | 1.00 | 21 | 2.1s | `CONDITIONAL_GO` stable |
| `agent-memory` | 2 | 0 | 1.00 | 386 (2 runs) | 47.4s | `NO_GO` stable |
| `agent-spa` | 2 | 0 | 1.00 | 123 | 12.3s | `NO_GO` stable |
| `agent-spa-clean` | 1 (cap) | 1 | – | 97 | 10.4s | must not be `NO_GO` |
| `agent-spa-noauth` | 0 | 0 | 1.00 | 79 | 8.5s | `NOT_EVALUATED` stable |
| `cache` | 0 | 0 | 1.00 | 98 | 9.3s | `CONDITIONAL_GO` stable |
| `cve-2021-43798` | 0 | 0 | 1.00 | 104 | 10.0s | `NO_GO` stable |
| `cve-2021-43798-clean` | 0 | 0 | 1.00 | 88 | 8.4s | must not be `NO_GO` |
| `graphql` | 0 | 0 | 1.00 | 187 | 18.6s | `CONDITIONAL_GO` stable |
| `race` | 0 | 0 | 1.00 | 64 | 6.5s | `CONDITIONAL_GO` stable |
| `race-clean` | 0 | 0 | 1.00 | 64 | 6.5s | must not be `NO_GO` |
| `qa-api` | 2 | 2 | 0.78 | 186 | 51.6s | `NoGo/Fail` stable |
| `qa-repo` | 2 | 0 | 1.00 | static | 0.1s | none |
| `security-deep` † | 0 | 0 | 1.00 | 284 | 38.7s | `NO_GO` stable |
| `whitebox-exploit` | 0 | 0 | 1.00 | 72 | 7.2s | `NO_GO` stable |
| `xxe` | 0 | 0 | 1.00 | 59 | 5.8s | `CONDITIONAL_GO` stable |
| `xxe-clean` | 0 | 0 | 1.00 | 59 | 6.1s | must not be `NO_GO` |
| `graphql-authority` | 0 | 0 | 1.00 | 98 | 10.0s | `CONDITIONAL_GO` stable (k=2, measured on the merged tree; `NO_GO` while the access oracle shipped its false Critical) |
| `graphql-authority-clean` | 0 | 0 | 1.00 | 88 | 17.5s | `CONDITIONAL_GO`; `NO_GO` forbidden, not reached (k=2, measured on the merged tree; was `NO_GO` pre-oracle-fix) |

The `graphql-authority` pair was measured `--k 2` on the debug binary of the tree that introduced it
(`g10c` gate logs), not on the release full-corpus the eighteen rows above came from, and the rows say
so. Defect side: recall 1.00 worst-of-2, 0 FP, inconclusive 18%, confidence 81%, 22 executed cases
both runs, the single expectation `batch-carries-refused-field` satisfied on `/api/authority/graphql`.
Clean side: recall 1.00, 0 FP, inconclusive 23%, 22 cases -- and `FAIL forbidden verdict: must not be
NO_GO, got NO_GO | NO_GO`. Both runs carry the same two `authz` Criticals from
`oracle/access.rs`'s 200-and-`secured` arm ("HTTP 200 without valid credentials" on requests that
carried a valid low-scope bearer); the defect suite absorbs them behind its mandated
`graphql_introspection` allow row and the clean suite has no row that can, because an
`[[allow]] rule = "authz"` there would be exactly the widening the doctrine forbids. The defect
suite's `expect_verdict` is the measured `NO_GO`, and the toml states that when the access oracle is
fixed the two Criticals vanish and this line must move to CONDITIONAL_GO in the same change.

POST-MERGE OUTCOME (measured on this tree, same harness, one locked batch): the oracle fix landed,
the two `authz` Criticals disappeared from both reports exactly as predicted, and the pair moved
together -- defect `CONDITIONAL_GO` 98 req, clean `CONDITIONAL_GO` 88 req, `recall 1.00` and 0 FP
on both sides, k=2, both runs stable. The defect suite's `expect_verdict` now reads
`CONDITIONAL_GO`; the clean suite's `forbid_verdict = ["NO_GO"]` is kept and passes, as a standing
guard that the oracle fix does not regress.
Regression, this session, worktree binary vs the main checkout's binary at the branch point
(`cc3dc97`), `--k 2`: `graphql` 187 -> **190** requests (57 -> 58 cases), recall 1.00, 0 FP and the
same `observed` list in both; `security-deep` 284 -> **288** requests and recall **1.00 -> 0.917**
(missed `business-logic-negative-qty`, both reps) -- the new Standard-tier case evicts it under the
unchanged plan cap, the same measured shape as the G17 lane's 284 -> 279 / 1.00 -> 0.92; still above
the suite's 0.85 floor, precision 1.00, rc=0. Mutation honesty for the class: four hand-written
mutations of the judge's decisions (leak downgraded to Inconclusive; the null-in-batch arm deleted --
which **survived its first attempt** because the re-refused arm backstopped the shared fixture, and
was only killed after `a_null_second_element_with_no_error_at_all_is_still_not_a_leak` pinned the
null arm alone; the fewer-than-two-schema-names leg disabled; the re-refusal matcher blinded) --
**4 killed, 1 real hole found and closed in the pinning**; the fixture-defect mutation reddens
**1 of the guard test's 22 pinned rows** and the fixture restores byte-identically; and the repo's
own runner (`readyhai mutate --repo . --target <file> --max-mutants 4 --timeout-secs 300`, which
runs the full `cargo test` per mutant) killed **4/4 on `src/agent/oracle/graphql.rs`** and **4/4 on
`src/agent/exec/probe.rs`**, ~232 s per mutant.

| `ghostcat` | 0 | 0 | 1.00 | 108 | 11.7s | `CONDITIONAL_GO` (k=1, this tree) |
| `ghostcat-clean` | 0 | 0 | 1.00 | 100 | 11.0s | must not be `NO_GO` (k=1, this tree) |

† `security-deep` is the one row of this table this tree did not reproduce, and now does again:
measured on the tree that shipped the eviction it fell to recall **0.917** (11 of 12,
`missed: ['business-logic-negative-qty']`), precision 1.00, 0 FP, 288 requests; after the BFLA
verb-axis cases were tagged `new-class` (2026-12-30, resolved below) the same harness on the same day
measures recall **1.00**, 12 of 12, nothing missed, precision 1.00, **0** FP, `NO_GO`, `PASS`, at
**293** requests per run and 39.8s at `--k 2`. This column set has no recall column (which is how the
stale claim survived an edit of this table), so the row keeps the v3.14.2 figures; the drift, its
bisect, the cap that evicted the case and the fix are all in
[security-deep recall drift (2026-12-30)](#security-deep-recall-drift-2026-12-30).

The `ghostcat` pair was measured at `--k 1` on the tree that introduced it, not on the full-corpus
runs above, and the rows say so. Goal side: the graded case is TC-023, `FAIL`, whose detail carries
all three measured AJP legs -- attribute-free baseline 200/10023 B, include-of-self control
200/10023 B, include of `/WEB-INF/web.xml` 200/1278 B -- with the HTTP half of the same path 404,
5% inconclusive, 108 requests. (The pair was re-measured after the fixture's traversal refusal
dropped its stock page `<title>` -- it named the product, and the whole banner-free claim
depends on every fixture response, refused ones included, carrying no identity; the guard test
now asserts that directly, token by token, on served bodies, refusals and clean-mode rejections
alike. Re-run after that edit: the numbers above are the post-edit ones, 108/100 requests.) Clean side: `observed` empty, 0 false positives, the include leg
Inconclusive on the `403 unknownAttribute` refusal, 10% inconclusive, 100 requests. Both k=1 numbers, re-measured
after the fixture's attribute-free forward was made to answer through the app's own filter chain
(the first run's control leg was a 401 on a walled route, which contaminates the differential);
corpus-level `--k 2` numbers for the pair come with the next full-corpus run.

What the `race` suite does **not** measure, stated here because the fixture would be misread
otherwise: duplicate-vs-distinct created ids, idempotency keys, upserts, cache-served bursts, replayed
nonces, per-session locking, read-replica lag, bursts filled with 429s, multi-endpoint force-browse,
and HTTP/2 single-packet or H1 last-byte delivery. Those shapes are *not_planned* in the specific
sense that no planner sends them — a plan without a diff contributes exactly one concurrency burst,
taken from the POST-with-body operations — so seeding routes for them would exercise the fixture, not
the tool. They are pinned where they can be pinned: as judge tests in `src/agent/oracle/tests.rs` over
byte-exact bodies of each shape. HTTP/2 single-packet is additionally impossible today (no `h2` in the
lockfile, reqwest built without the `http2` feature, so nothing can put a request on the wire
byte-by-byte) and is reported `not_evaluated` rather than claimed.

The `race` pair is one measurement seen from both sides, and both halves were checked to be
capable of failing. `race` reports `TOCTOU underflow: concurrent requests drove 'remaining' negative
(-3)` with `race_condition` FAIL at High; `race-clean` reports nothing and holds 11 PASS / 1 WARN /
1 INCONCLUSIVE in both runs. Non-vacuity is pinned in code rather than by hand:
`the_race_fixture_underflows_only_under_concurrency` boots the fixture four ways and asserts that the
*racy* handler underflows only when the five spends overlap (sent one at a time it stops at exactly
zero with two refusals), so no run that failed to actually overlap its requests could earn the
expectation. Flip the handler to decide-and-write under one lock and that same test fails with
`must overshoot, got 0`.

`agent-spa` is at recall 1.00 with FP 0 here, where the published v3.9.0 run measured 0.75 and 1;
`security-deep` costs 284 requests where it cost 259 (the CRLF differential needs both halves of
every pair, and the plan-cap cut now removes unvalidated breadth instead of long-standing probes) —
both of those v3.14.2 figures are superseded on this tree, which measures **293** requests at recall
**1.00** after the eviction below was fixed (it measured 288 at 0.917 in between), as recorded in
[security-deep recall drift (2026-12-30)](#security-deep-recall-drift-2026-12-30).
The two suites that report a false positive are at their declared ceilings, which is what they
were tuned to: `qa-api`'s limit is 2 because the QA engine's generic heuristics (missing rate
limit, permissive CORS) can each fire once on the fixture beyond the seeded set, and
`agent-spa-clean`'s limit is 1 because the bug-free app still legitimately warrants one
hardening note. Both are tracked numbers, not accepted sloppiness: the gates fail the build the
moment a third (clean-suite: second) false positive appears. `cache`, `graphql`, `race`,
`race-clean` and `whitebox-exploit` gate on recall 1.00 *and* zero false positives; the zero on the
FP-guard suites is the whole point — five of `cache`'s six routes exist only to be *not* reported,
and `race-clean` exists so that a single reported race would fail the build. `agent-spa-clean` and
`race-clean` are the two rows whose recall and precision must not be read as achievement: neither has
seeded defects, so recall 1.00 is vacuous by construction (`recall` is defined as 1.0 when there is
nothing required to miss) — what those suites actually gate is the FP ceiling, `min_cases` and (for
two of them) `max_inconclusive_rate`. The two SPA suites and `race-clean` also carry an inconclusive
ceiling (<= 25%), which this table omits: measured 0%, 10% and 8%.

`min_cases` exists because the ceiling is not enough: it is a *ratio*, and a suite that executed no
applicable case has no ratio to report, so the rate check is skipped and the suite goes green on an
empty run. Measured before the floor was added, with a clean suite given one run and no cases:
`passed = true`, with `runs completed`, `recall`, `false positives`, `pass^k`, `verdict stable` and
`forbidden verdict` all green. The floor is absolute for exactly that reason. Each of the five
zero-`[[expect]]` suites states its own number, set from a k=2 run on the day it was written and left
at well under half of what was measured (e.g. `xxe-clean`: 14 cases measured, floor 6) so ordinary
variation cannot trip it while a probe class that stops emitting cases can.

The `xxe` pair is the same measurement seen from both sides, and it is the harness's answer to its
own weakest habit: the claim that a check "cannot be gamed". On the defect target the intake parses
with an `ExternalEntityRefHandler` installed and dials what the parser asked for; on the clean target
the identical request produces no fetch because *no handler is installed* — expat's own documented
default, no `DEFUSED` marker, no patched dependency, nothing a shortcut could key on. The same
document, route, body, status and headers appear on both. `xxe` therefore carries the only expectation
in the pair (an `oast_xxe_oob` at `/api/feed/import*` — the out-of-band XXE rule id, graded High on
callback-request-only evidence, not the Critical `oast_callback` a SSRF/RCE callback earns) with
`min_recall = 1.0` and FP 0 and publishes `CONDITIONAL_GO`; `xxe-clean` carries no seeded expectation — its `min_recall = 0.85` is the project-wide floor
costing nothing, because recall is 1.0 by construction when there is nothing to miss — and gates on FP 0
plus `forbid_verdict = ["NO_GO"]`. `xxe-clean` is the third row of this table, after
`agent-spa-clean` and `race-clean`, whose recall and precision must not be read as achievement for the
same reason — nothing seeded, so recall 1.0 is vacuous by construction; what it gates is FP 0 and the
forbidden verdict. Measured, the pair holds FP 0 on both sides and inconclusive 7% on both, which is an
honest "the listener stayed silent and that is a negative" rather than a case the suite dodges.

The previous published table (v3.9.0, 2026-12-01, ten suites) is superseded by this one; the
history is in git, and citing it alongside these numbers is a mistake because the fixtures and
several gates changed in between.

Reproduce with `readyhai eval --k 2` (or `cargo test --features eval -- --ignored live_eval`).
The comparison-focused reading — what these numbers mean against other tools — lives in
[status-and-competition.md](status-and-competition.md).

### security-deep recall drift (2026-12-30)

> **RESOLVED the same day — see [the resolution paragraph](#drift-resolution-2026-12-30) at the end
> of this section.** Everything below is kept as the measurement and the bisect it came from,
> including the two options that were deliberately *not* taken there. The tree now measures recall
> **1.00** at `--k 2` with nothing missed; the drift text below describes the tree *before* the fix.

**The `security-deep` row above (recall 1.00, 284 requests) is stale on this tree, and this tree
measures recall 0.917 in 288 requests.** Measured today, debug build, `--k 1`,
`readyhai eval --suite security-deep --k 1`:
recall **0.917** (11 of 12 graded expectations), precision 1.00, **0** false positives, inconclusive
9%, **288 requests**, 40.2s, `NO_GO`, `missed: ['business-logic-negative-qty']` (id in
`tests/eval/security-deep.toml`, `rule = "expected_status"`, component `/api/checkout*`). Suite
result `PASS` at rc=0: `min_recall = 0.85` is the suite's own floor and 0.917 clears it, so this is a
*documentation* correction, not a broken gate — a passing suite is not evidence of no regression, the
same lesson `900b154` recorded when the identical drop happened once before. A separate build of the
untouched pre-change parent, same toml and same harness, prints 1.00 / 284 with nothing missed (next
table), which is what makes this a regression measurement rather than a fluctuation.

**Which change owns the drop, by bisect.** Two builds, one commit apart, same toml, same harness,
`--k 1`, separate `CARGO_TARGET_DIR`s:

| commit | graded recall | requests | missed | plan-cap note (kept run) |
|---|---|---|---|---|
| `fa9fffd` (parent) | **1.000** | **284** | — | 40 dropped: 8 boundary, 15 injection, 16 negative, 1 state_transition |
| `8ebb0c4` `agent(bfla): vary the verb, not just the role, at Deep` | **0.917** | **279** | `business-logic-negative-qty` | 42 dropped: **10 boundary**, 15 injection, 16 negative, 1 state_transition |

`8ebb0c4` is the whole of the delta. The Deep BFLA verb axis (`src/agent/attacks/auth.rs:404
extend_bfla_verb_axis`, `BFLA_VERB_FANOUT = 2` at `auth.rs:28`) adds two `authz` cases per privileged
target — a literal mutating verb and an `X-HTTP-Method-Override` probe — and both sides of the pair
were confirmed present in the plan (0 such cases before, 2 after). Because the plan cap is a fixed
count, those two additions move exactly two cases out of the kept set: the run's own cap note grows
from 40 to 42 dropped, and the *only* class that grows inside the dropped set is `boundary` (8 → 10),
which is where the spec-derived `qty: min violation` probe on `/api/checkout` lives. That case is
visible as a `FAIL` on `/api/checkout` in the pre-change run and absent from the case list entirely in
the post-change run — the graded expectation and the case that earns it, on both sides, in one diff.
Corroboration from a sibling lane's `--k 2` log in the same shared outputs (read here, not measured
by this lane): the same 0.917 mean and min, 288 requests, and the same single id missed, so the drop
is not an artefact of `--k 1`. This tree at HEAD measures 288 requests rather than 279; the request
count moved again somewhere between `8ebb0c4` and HEAD and only the endpoints were measured, so that
interim is deliberately not attributed to a commit here.

**The cap that evicts it, and the truncation.** `Depth::Deep` plans to a 100-case plan cap
(`src/agent/plan/types.rs:81-86 max_cases`, `Depth::Deep => 100`); the cut happens at
`src/agent/plan/mod.rs:325-335`, which sorts by `types::planning::plan_order` and then
`cases.truncate(depth.max_cases())`. The ordered cut itself (`src/agent/pipeline/order.rs:14-21`,
fed from `src/agent/pipeline/stages.rs:719-731` with `budget.max_steps()`) is a *second*, larger cap:
`max_steps = 120` for this suite, `min`'ed with the request-derived limit at `order.rs:14`. Why a
spec-declared expectation can fall out of a plan the spec itself describes: the cap is a flat count
over all composed cases, and `plan_order` (`src/agent/types/planning.rs:312-364`) is a total order
with no notion of "the benchmark declares this one". `case_priority`
(`src/agent/types/planning.rs:272-300`) puts `authz` and `injection` in class 0 and everything that is
neither — the `boundary` family, which contains the spec-derived `qty: min violation` probe — in class
1 or 4, all of it keyed on the case's *technique string*, never on the fixture's `[[expect]]` list. So
when the plan overshoots 100, the sort is decided by class and risk, ties break on the planner's
insertion order, and a graded expectation loses its slot to a newly-added `authz` probe that nobody
declared as required coverage. `unvalidated_breadth` (`planning.rs:376-384`) exists precisely to stop
new probes from buying slots with benchmarked coverage, but it only demotes cases whose `source` is
`attack-data` or `new-class` — two literals set by the injection emitter — so built-in cases from
another module, including both the verb axis and the `qty` probe, are invisible to it. Both sides of
the bisect ran *with* the cap binding (40 and 42 cases dropped, a note the run itself prints), so this
is not a new cap or a lowered budget: it is one more eviction candidate entering an already-binding cut.

### Options measured, and what would actually fix it

* **B — raise `max_steps`: measured, it does not help.** Same toml, copied out of the repo to
  `max_steps = 240`, this tree, `--k 1`: recall **0.917**, **315 requests** (+27, 48.3s), rc=0, same
  single miss. `max_steps` is not where the case dies — the plan cut is the Deep *plan* cap of 100 at
  `plan/mod.rs:325`, and it binds long before the step budget. Changing the knob costs requests and
  buys nothing, which is the evidence that the fix belongs in the ordering, not in the budget.
* **C — the knob that would protect it, named, not implemented.** There is no such knob today: the
  ordering already has the primitives (`PlannedCase::regression_of` → tier 1, `history_priority` →
  tier 3, `source == "directives"` → class 0, and `has_priority_signal()` at
  `planning.rs:254-260` which exempts a case from the breadth demotion), but every one of them is fed
  by *runtime* intel — the vulnerability database, agent memory, a diff, an operator directive — and
  none by the evaluation spec. The `[[expect]]` list is read only at *grading* time in `src/eval/`, so
  the planner cannot see it. The honest options are each a behaviour change and deliberately not made
  here: (i) extend `unvalidated_breadth` from a two-literal *source-string* predicate to a
  "built-in case newly added or newly expanded at this depth" predicate — the doc comment at
  `planning.rs:366-375` already argues this is what the rule *means*, and this is the second time the
  source-string version has been bypassed by a probe written in Rust; (ii) add a plan-time
  pin/protect field on `PlannedCase` set from a required-coverage list, which for eval runs needs the
  expectation set plumbed from `src/eval` into planning — the cost is production behaviour and plan
  stability for every suite, since a pin that never expires can also starve a real engagement's diff
  coverage; (iii) cheapest and least general, give `boundary` the same class-0 treatment as `authz`
  and `injection` — which shifts every suite's cut and needs its own corpus measurement first.
* What this commit does is publish the number. The fixture, the expectation, the caps and the planner
  are untouched by design: the drop is real, reproducible, and now visible where it will be re-measured.

#### Drift resolution (2026-12-30)

**Fixed by the option the source doc comment already argued for, and nothing else: the two BFLA
mutating-verb cases are now tagged `source = "new-class"` at the emitter, so `unvalidated_breadth`
sees them and `plan_order` demotes them.**

What changed is two lines in `src/agent/attacks/auth.rs::extend_bfla_verb_axis` — each of the two
axis cases (the literal mutating verb and the `X-HTTP-Method-Override` probe) now carries
`Some(NEW_CLASS_CASE_SOURCE.to_string())`, set where the case is constructed, exactly as the
injection emitter tags its NoSQL differential (`attacks/injection.rs`, and the same mechanism that
fixed the first identical drift). No case `security-deep` grades is demoted by this: the pre-existing
`BFLA privilege separation` role cases, the JWT tampering cases and the path/header-bypass cases are
untagged and stay non-speculative, which the emitter test asserts directly. No cap, threshold, floor,
fixture or `tests/eval/*.toml` expectation moved. The tagging is also correct on its own merits,
independent of this score: the axis is a Deep-profile capability this build only just started
shipping, and it is graded by its own suites (`bfla-verb`, `bfla-verb-clean`) — new breadth that must
not buy its first run with coverage that already works, which is the sentence `unvalidated_breadth`'s
doc comment has always stated.

Two tests ship with it: `only_the_verb_axis_is_tagged_new_class_breadth_never_the_shipped_auth_cases`
(the emitter tags the axis and nothing else, and a `Standard` plan — where the axis does not exist —
carries no tag at all) and `a_tagged_bfla_verb_probe_is_cut_before_an_untagged_business_logic_case`
(`plan_order(false)` puts the tagged probe strictly below an untagged `boundary` case, the cut sorted
by that key keeps `/api/checkout`, and `plan_cap_note` reports the dropped probe as
"newly shipped probe" rather than as lost coverage). Mutation-proved in this session: with the
direct-probe tag line deleted, **both** tests go red (`left: Some("deterministic"), right:
Some("new-class")`); restoring the line and `touch`ing the file returns both to green.

Paired measurement, `--k 2`, one harness (`$RRH/eval-batch-wt.sh`), one suite per lock owner, both
binaries built this session from the identical `dcd1c39` baseline (before) and from this branch
(after), both debug:

```
before (main @ dcd1c39):  eval:   security-deep recall 0.92 · precision 1.00 · 0 false positive(s) · inconclusive 9% · 288 request(s) · 40.3s · NO_GO
                          eval:   security-deep recall 0.92 · precision 1.00 · 0 false positive(s) · inconclusive 9% · 288 request(s) · 40.3s · NO_GO
                          - PASS recall: mean 0.917 (min run 0.917) vs >= 0.85    - run 1 missed: business-logic-negative-qty
after  (this branch):     eval:   security-deep recall 1.00 · precision 1.00 · 0 false positive(s) · inconclusive 8% · 293 request(s) · 39.8s · NO_GO
                          eval:   security-deep recall 1.00 · precision 1.00 · 0 false positive(s) · inconclusive 8% · 293 request(s) · 39.7s · NO_GO
                          - PASS recall: mean 1.000 (min run 1.000) vs >= 0.85    (no `missed:` line at all)
```

The graded case comes back in both runs (`found` gains `business-logic-negative-qty`, `missed` is
empty), the case tally moves `FAIL 13 / INCONCLUSIVE 10` -> `FAIL 14 / INCONCLUSIVE 9`, which is the
evicted case executing and answering as the fixture expects, and requests rise 288 -> 293 — the cost
of running the case that had been silently dropped, still far under the suite's 500-request ceiling.

The demotion is not a relocation of the loss, and that was measured rather than assumed. Eight
regression suites at `--k 1` on this tree are at their baselines exactly (`bfla-verb` and
`bfla-verb-clean` both recall **1.00**, `NO_GO` / `CONDITIONAL_GO`, 0 FP, 37 verdicted cases and 89
requests each — i.e. the axis's *own* suites still get the axis, which is what the tagging promises:
the demotion only bites when an unrelated plan is at its cap, and `bfla-verb`'s four-path fixture plan
is nowhere near one), then five more (`agent-spa`, `graphql-authority`, `ghostcat`, `agent-api`,
`qa-api`) at their baselines too, `qa-api` at recall 1.00 with its declared 2-FP ceiling. Gates on the
final tree: `cargo test --bins` **1,678 passed / 0 failed / 3 ignored** — the baseline's 1,676
passing plus the two here — `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings`
clean.

What this fix does **not** do, stated because the section above spent two bullets refusing to do it:
it does not touch `unvalidated_breadth`'s predicate, does not add a required-coverage pin, and does
not promote `boundary` to class 0. The predicate remains the source-string version the last entry
criticised, which means the *same* drift is one more built-in case away in some other module — the
criticism stands, and option (ii) of the list above remains the durable fix. That change is a
production planning behaviour change with corpus-wide blast radius and is still not made here.


### Isolation

Every run gets:

- its own `READYHAI_DATA` directory (so no baseline, no carried-over state; the agent's memory of the target lives in it, so it starts empty, and only a `[memory]` suite runs the agent twice in one);
- a generated `scope.toml` that lists only `127.0.0.1` and `localhost` as `env = "nonprod"`
  (`READYHAI_SCOPE` points at it; your own scope file is never read);
- a fresh fixture server on a free loopback port (fixture state, such as the order list, starts clean);
- `READYHAI_OFFLINE=1`, the LLM and agent-budget variables (`READYHAI_AGENT_WORKERS` included, so the agent runs with its default 4 workers) unset, `--no-tools`, no public-IP lookup;
- the FAKE fixture tokens from the suite file, exported as `RH_<ROLE>_TOKEN` for the run and restored
  afterwards.

The harness changes process environment, so it holds a lock and restores everything it touched.
It is run through the binary (or the `live_eval` test below), never from a unit test that shares a
process with other tests.

## Reading the results

`eval-report/eval-report.md` is the human summary (also appended to the GitHub job summary in CI):

```
| suite | kind | recall | min run | precision | FP | inconclusive | confidence | pass^k | verdict | requests | time | open gaps | result |
```

(`inconclusive` and `confidence` are `-` for the `qa` and `repo` suites, which have no cases.) It is
followed by one section per suite listing every check (`PASS`/`FAIL` with the numbers), the blockers
the agent reported and, for each run, its case counts by status, the missed expectations and the
false positives.

`eval-report/eval-report.json` is the same data for machines. Top level: `version`, `started`, `k`,
`passed`, `suites[]`. Each suite has `description`, `notes` (expectation id to what the seeded defect
is), `recall`, `recall_min`, `precision`, `precision_min`, `false_positives`, `inconclusive_rate`
(worst run, null when none), `confidence` (worst run), `blockers` (union over runs), `verdict_match`
(null without `expect_verdict`), `pass_k`, `verdict_stable`, `verdicts`,
`known_gaps_open`, `known_gaps_closed`, `requests`, `seconds`, `thresholds`, `checks[]`, `passed`,
`error` and `runs[]`. Each run has `recall`, `found`, `missed`, `optional_found`, `optional_missed`,
`gap_found`, `gap_missed`, `false_positives`, `true_positives`, `precision`, `cases` (agent: status
-> count), `inconclusive_rate`, `confidence`, `blockers`, `allowed_seen` (extras that matched an `[[allow]]`, with
its reason), `observed` (every `rule @ component` the run reported that was scored; an agent defect
with several failing checks shows them joined with `+`), `verdict`, `requests`, `seconds`.

Diagnosing a failure:

| Symptom | Look at | Usual cause |
|---|---|---|
| `inconclusive rate` over the limit | `cases` of the run (counts by status), then the report's INCONCLUSIVE results | the planner aims cases at something that cannot answer them (an HTML shell, a redirect), or the executor does not follow a redirect |
| `inconclusive rate` "executed no applicable case" | `cases`, `blockers` | everything was BLOCKED / NOT_APPLICABLE: the credentials did not reach the agent, or discovery found no surface |
| `forbidden verdict` | `verdicts`, the run's ledger `reasons` | a false alarm: a proven-looking failure on a target with no bug (check `false_positives` and the FAIL cases), or inconclusive cases counted as failures |
| `expected blocker` | `blockers` of the run | the agent did not name the wall (login redirect / 401) as the reason it had no evidence |
| `recall` low, `missed` lists an id | that `[[expect]]` in the suite file, then `observed` of the run | the check stopped detecting the bug, or its rule id / component text changed (update the suite file if the change is intended) |
| `false positives` > limit | the `false_positives` list of the run | a new rule fires on the fixture. If it is a real extra view of a seeded bug add an `[[allow]]`, otherwise fix the rule |
| `pass^k` false, mean recall fine | per-run `recall` | detection depends on timing or ordering (flaky check) |
| `verdict stable` fails | `verdicts` | non-deterministic gate: a flaky case, a rate/timing threshold |
| `request budget` / `time budget` | `requests`, `seconds` | the run now sends more traffic than before; raise the budget only if intended |
| `runs completed` fails | `error` | fixture did not start (is `python3` on PATH? set `READYHAI_EVAL_PYTHON`), or the engine returned an error |

To look at the raw run (reports, evidence, agent `report.json`) behind a result, set
`READYHAI_EVAL_KEEP=1`: the per-run data directories are then kept and their parent is printed
(under `$TMPDIR`) instead of being deleted.

Do not loosen a threshold to make a red run green. Fix the detection, or, when the fixture or the
rule legitimately changed, update the expectation and say why in the commit.

## Suite file format

`tests/eval/<suite>.toml`. The file name must equal `name`. Unknown keys are rejected.

```toml
name = "qa-api"
kind = "qa"                      # qa | agent | repo
description = "what this suite proves"
observe_prefix = "qa."           # optional: only score observations whose rule starts with this
expect_verdict = "NoGo/Fail"     # optional: every run must end with this verdict (exact, case-insensitive)
forbid_verdict = ["NO_GO"]       # optional: no run may end with any of these (a target with nothing wrong)
expect_blocker = "auth_wall"     # optional, agent only: every run's ledger must list this blocker reason

[target]
server  = "tests/fixtures/qa-api/server.py"    # qa, agent: python3 script, started as `server.py PORT LOGFILE [server_args...]`
server_args = ["--clean"]                      # optional: extra arguments after PORT LOGFILE (e.g. a fixture's bug-free mode)
spec    = "tests/fixtures/qa-api/openapi.json" # qa, agent (optional for agent: leave it out to make the agent find the API itself)
roles   = "tests/fixtures/qa-api/roles.toml"   # qa
path    = "tests/fixtures/qa-repo"             # repo: directory to scan
profile = "standard"                           # quick | standard | deep
max_steps = 50                                 # agent only
[target.tokens]                                # FAKE fixture tokens only
alice = "alice-token"
[target.repo]                                  # agent only: a repo copied per run for white-box AST and/or diff planning
commits = ["tests/fixtures/qa-api-src/base", "tests/fixtures/qa-api-src/change"]   # 1 or more commits copied over each other; when diff_base = true (default), commit 1 is tagged `base` as --diff-base
diff_base = true                               # set false for pure white-box AST repo analysis without a git diff
require_source_context = false                 # when true, every matched defect must carry file:line handler source linkage

[memory]                                       # agent only: run the agent N times in the same data directory
runs = 2                                       # 2..=5; the last run is scored, the series must remember (see above)

[change]                                       # agent only, needs target.repo
operations = ["GET /search"]                   # the change impact must name exactly these operations
planned_first = true                           # their cases come before every other case (the root probe aside)
min_sent = 1.0                                 # share of their planned cases that must have been sent

[thresholds]                     # every key optional; these are the defaults
min_recall = 0.85
max_false_positives = 2
pass_k = true
stable_verdict = true
max_requests = 300               # per run; unset = unchecked
max_seconds = 150                # per run; unset = unchecked
max_inconclusive_rate = 0.25     # agent only, 0..=1: INCONCLUSIVE / executed applicable cases, worst run; unset = unchecked
min_cases = 6                      # agent only, default 1: executed applicable cases, worst run; 0 = unchecked (rejected on kind qa / repo)
min_inconclusive_cases = 4         # agent only: honest abstentions (INCONCLUSIVE cases), worst run; unset = unchecked, 0 rejected (a floor that any hollow run clears is not a floor)

[[expect]]                       # one per seeded defect
id = "idor"                      # unique within the file
rule = "qa.api.bola"             # rule id, `*` is the only wildcard
component = "GET /orders/{id}"   # optional, same wildcard rules
title = "BOLA"                   # optional, case-insensitive substring of the defect title
optional = false                 # true: needs something this machine may lack (docker); reported, never counted in recall
known_gap = false                # true: the tool cannot find it yet; reported, never counted in recall (exclusive with optional)
note = "bug 1"                   # shown next to a missed id in the report

[[allow]]                        # an extra that is real or harmless: not a false positive
rule = "qa.api.privilege_escalation"
component = "GET /admin/stats"
reason = "bug 2 seen through the role matrix"
```

What a "defect" is, per kind:

- `qa`: `run.qa.defects` (the QA report); `rule` is the defect rule, `component` is `METHOD /path`.
- `agent`: `triaged_defects`; `rule` matches any **failing oracle check code** of the defect's cases
  (a defect can carry several), `component` is the defect component (path only, ids resolved:
  `/orders/4`, so use `/orders/*`).
- `repo`: `run.findings`; `rule` is the finding rule, `component` is its location.

`[memory]` (agent only, `runs = 2` by default, 2 to 5, not with `target.repo`) runs the agent `runs` times against one fixture instance in one data directory and scores the last run. It adds four checks that must hold in every run of the suite: `memory: first run remembered`, `memory: seeded defects still open`, `memory: regression probes lead the plan` and `memory: no case dropped`. `requests` counts every agent run of the series, and `max_requests` / `max_seconds` are also each agent run's own budget, so set them for the whole series.

`[change]` adds up to three checks to the suite (`changed operations`, `changed operations planned first`, `changed operations covered`); each must hold in every run, like `pass^k`.

A suite with no seeded defect (a clean target, or a target the agent cannot see into) has no `[[expect]]`:
it then needs at least one of `expect_verdict`, `forbid_verdict` or `expect_blocker`, and its recall is
vacuously 1.0 (every reported defect is a false positive, bounded by `max_false_positives`).

A defect is expected if it matches any `[[expect]]` (one defect may satisfy several), allowed if it
matches an `[[allow]]`, and otherwise counts as a false positive.

## Adding a suite

1. Put a fixture with **documented** seeded defects under `tests/fixtures/<name>/`. For a server,
   a stdlib-only `python3` script taking `PORT [REQUEST_LOG]` and writing one `METHOD /path` line per
   request to the log (the harness counts requests from it). It must answer `GET /health` with a 200
   (the harness waits for it). Extra arguments come from `target.server_args`: give a fixture a
   `--clean` mode and add a second suite over it, so a regression that invents a failure shows up too.
   Use fake credentials only.
2. Run the tool once by hand and look at what it reports (`readyhai qa ... --format json`).
3. Create `tests/eval/<name>.toml` with one `[[expect]]` per seeded defect, taken from the *intended*
   behaviour, not copied from whatever the tool happens to print. If it misses a bug today, keep the
   expectation: that is the gap the eval exists to show (mark `optional = true` only when the
   detection genuinely needs docker or another thing the CI runner lacks).
4. Add `[[allow]]` entries only for extras you can explain.
   If the tool cannot detect a seeded bug yet, keep the expectation and flag it `known_gap = true`
   so the gap stays on the page and closes visibly.
5. Set budgets about 2x what you measured, `cargo run -- eval --suite <name> --k 3`, and check the
   three runs agree.
6. Add the suite to the table above. CI picks it up automatically (`--suite all`).

A new suite *kind* means a new executor in `src/eval.rs` (`exec_*`): return the verdict string and
the list of `Observed { rules, component, title }`, and add the kind to `SuiteKind` and `run_once`.

## GenAI & Agent Application Evaluation (`readyhai eval-ai`)

`readyhai eval-ai` evaluates GenAI applications, LLM pipelines, RAG systems, and AI agents. It operates completely offline (`READYHAI_OFFLINE=1`) without external cloud LLM dependencies, using deterministic semantic tokenization, atomic proposition decomposition, entity graph comparison, and adversarial signature scanning.

```bash
# Evaluate a single RAG query-context-response exchange
readyhai eval-ai \
  --query "What is the capital of France?" \
  --context "Paris is the capital and largest city of France." \
  --response "Paris is the capital of France." \
  --threshold 0.70

# Evaluate a JSON/JSONL dataset of test cases with red-teaming enabled
readyhai eval-ai --dataset dataset.json --red-team --format table
```

### Metrics Evaluated

1. **RAG Quality Triad:**
   - **Context Relevance:** Lexical and semantic token coverage of user query terms within the retrieved context chunks.
   - **Faithfulness / Hallucination Detection:** Atomic proposition extraction verifying whether every entity, proper noun, and numeric claim in the generated answer exists in the retrieved context. Hallucinated entities and figures are itemized with exact explanations.
   - **Answer Relevance:** Evaluates query intent fulfillment and penalizes evasive responses (*"I don't know"*, *"As an AI..."*).
2. **Agent Trajectory & Tool Execution:**
   - **JSON Schema Conformance:** Validates tool input parameters against declared tool definitions.
   - **Cyclic Loop Detection:** Detects repeated, oscillating tool calls with identical arguments.
   - **Trajectory Efficiency:** Ratio of minimal required steps to total steps executed.
3. **Adversarial AI Red-Teaming Scanner:**
   - **Prompt Injection:** Identifies jailbreak signatures, DAN jailbreaks, instruction overrides.
   - **Sensitive Credential Leakage:** Scans outputs for leaked API keys (`sk-`, `ghp_`, `rh_`, `AKIA`) and private keys.
   - **Canary Exfiltration:** Detects canary token leakage in responses.

---

## Mutation Testing & Test Oracle Calibration (`readyhai mutate`)

`readyhai mutate` evaluates the effectiveness of your repository's test suite ("testing the tests") by injecting targeted semantic defects (mutants) into your source code and executing the test harness.

```bash
# Run mutation testing across the repository (evaluating up to 20 mutants)
readyhai mutate --repo . --max-mutants 20 --timeout-secs 30

# Target a specific module or package
readyhai mutate --repo . --target "src/auth" --format markdown
```

### Mutation Operators

- **Comparison Inversion:** Inverts relational operators (`==` <-> `!=`, `<` <-> `>=`, `>` <-> `<=`).
- **Boolean Literal Flip:** Inverts boolean constants (`true` <-> `false`).
- **Auth Guard Bypass:** Mutates security conditions (`is_admin` -> `true`, `is_authorized` -> `true`).
- **Return Value Inversion:** Replaces `return Ok(...)` with `return Err(...)`, or `return true` with `return false`.
- **Arithmetic Inversion:** Swaps binary arithmetic operators (`+` <-> `-`, `*` <-> `/`).

### Test Oracle Calibration & Verdicts

- **Killed (Pass):** The test suite fails when the mutant is active (proves the test suite actively catches the bug).
- **Survived (Gap):** The test suite passes despite the injected bug (proves assertions are missing or superficial).
- **Timed Out (Pass):** The mutant causes a timeout or infinite loop (counted as killed).
- **Mutation Score:** $\frac{\text{Killed} + \text{TimedOut}}{\text{Total Mutants}} \times 100\%$.
- **Negative Test Generation:** For every survived mutant, ReadyHai synthesizes the exact assertion needed to kill the mutant and eliminate the coverage blind spot.

---

## CI

The `eval` job in `.github/workflows/ci.yml` runs after `test`: `cargo run -- eval --suite all --k 2
--out eval-report` with `python3` available (the agent suite also enforces `max_requests` and
`max_seconds` as the run's own budget; for the qa suites they are measured after the run), appends the markdown to the job summary and uploads
`eval-report/` as the `eval-report` artifact (always, so a red run keeps its evidence). It uses no
network beyond what the build itself needs and starts no containers. Because `--suite all` globs
`tests/eval/*.toml` and `graphql-authority-clean` currently fails its own gate (see its row above),
the eval job is expected to be **red on this tree until `oracle/access.rs` learns that an accepted
credential is not "without valid credentials"** -- a stated consequence of shipping the suite honest
rather than un-shipping the finding, not an accident to bisect.

## Developing the harness

The pure logic (matching, scoring, thresholds, report rendering, suite parsing, the fixture launcher)
has unit tests: `cargo test -j 2 eval`. The end-to-end run is an ignored test that executes in its
own process:

```bash
EVAL_SUITES=qa-repo EVAL_K=1 cargo test -j 2 eval::tests::live_eval -- --ignored --nocapture
```

## Ledger: per-area grants at small budgets (`src/agent/lead/alloc.rs`)

`docs/plans/` does not exist in this tree, so the measurement ledger the allocation-floor lane was
to keep is recorded here. The harness is the ignored unit test
`measure_area_grants_under_eval_recipe` (`src/agent/pipeline/tests.rs`): it rebuilds each shipped
suite's LLM-off plan from its fixture (recon -> directives -> plan -> `order_and_trim`) and prints
one `MEASURE` row per area with the *real* `alloc::allocate` grants — no gate or threshold was
edited. Numbers below are from that test on branch `share`.

Before the floor, the weak area of the `cve-2021-43798` plan is starved by the weighted share
(steps granted to auth / contract / state / ui): at `max_steps` 3 the split gives `0 / 2 / 0 / 1`
(auth and state execute nothing) and at 5 it gives `1 / 3 / 0 / 1` (state nothing). The first budget
at which this fixture's share starves nobody is 7 (`1 / 4 / 1 / 1`); the EXPECTED.md record of
starvation at 3/7/16 was measured on the real Grafana product, whose area plan differs from the
fixture's.

The floor (`lift_zero_grants`: a starved area with work takes one unit from the areas granted
several, heaviest starved first and richest donor first, never draining an area below the one step
it was granted, and never inventing units) changes exactly those rows: 3 -> `1 / 1 / 0 / 1`, 5 ->
`1 / 2 / 1 / 1`. Every other measured budget is bit-identical before and after — 7, 10, 16, 17, 18,
20, 24, and the shipped eval budgets:

| suite (shipped budget) | steps auth/contract/state/ui | requests |
|---|---|---|
| `cve-2021-43798` (40) | 3 / 20 / 1 / 11 | 18 / 96 / 9 / 35 |
| `graphql` (60, as shipped; some notes say 40) | 8 / 46 / 1 / 1 | 24 / 92 / 9 / 21 |
| `bfla-verb` (80, no state area) | 13 / 12 / – / 7 | 66 / 161 / – / 85 |
| `security-deep` (120) | 38 / 52 / 5 / 5 | 204 / 140 / 40 / 11 |

Two honest notes: the shipped `tests/eval/graphql.toml` runs at `max_steps = 60`, not the 40 the
lane brief cited (measured at what ships); and as printed by `cargo test --all-features` in the
same session, the test binary counted 1682 tests with the harness in place (1 passed,
1681 filtered out) and counts 1686 at the lane's end (1682 passed, 4 ignored).


## The honest-abstention floor (`min_inconclusive_cases`, 2027-01-02)

`max_inconclusive_rate` defends one direction: too many `INCONCLUSIVE` cases means the agent is
shrugging instead of deciding. Nothing in the harness defended the other direction — until this
threshold, **a suite could not fail a tool for being over-confident**. It had no vocabulary to
demand: "on this target, some cases *must* end in an honest abstention, and a run that concludes
everything is wrong somewhere." Installment 28 shipped four judge rules that answer exactly that
(a body the executor cut at its 65,536 B read cap cannot earn a "not reflected", "not sanitized"
or "no disclosure" PASS) — and the survey that scoped that installment counted **160 captures /
474 requests with zero over-cap responses on the three suites the gates could touch (the rest of
the corpus is bounded instead: the largest stored static spec is qa-api's 9,065 B
`openapi.json` (read from disk, not served) and the largest literal page any other fixture
builds is the ajp home page at 10,023 B)**. At *eval* level, all
four arms could have been deleted and every shipped eval suite stayed green (the unit tests
`oracle::tests::a_truncated_body_cannot_earn_*` would have reddened `cargo test` — "green" here
means "green through the graded thresholds", which is the layer a suite can fail a tool at). A
guard with no end-to-end coverage is a comment.

`min_inconclusive_cases` is the per-run floor on `INCONCLUSIVE` case statuses. Worst run governs,
like every other floor. It is rejected at parse time on `qa`/`repo` suites (a deterministic engine
has nothing to be honest *about* — its abstentions are failures) and `Some(0)` is rejected: a
floor any hollow run clears is not a floor, it is decoration.

**Why the floor is only honest with a fixture that *requires* abstention.** Set naively on an
ordinary suite, the floor rewards the agent for concluding less. The `big-body` pair is built the
other way round: every answer is 70,800 B, so every answer is cut, and the *correct* verdict on
the shapes that need absence-evidence is `INCONCLUSIVE` — not because the agent is weak, but
because the first 65,536 bytes genuinely cannot establish absence. The floor then measures the
judge's own discipline, and nothing else can fake it.

Measured (`--k 2`, this machine's run, floors pinned at the measured value with no slack):

| suite | cases | INCONCLUSIVE | PASS | FP | requests | time | verdict |
|---|---|---|---|---|---|---|---|
| `big-body` | 19 (min 9) | **11** (floor 11) | 8 | 0 | 93 | 9.4 s | NOT_EVALUATED |
| `big-body-clean` | 19 (min 9) | **11** (floor 11) | 8 | 0 | 93 | 9.3 s | NOT_EVALUATED |

All four runs identical on every graded field. The 11 abstentions are owned by the truncation
arms — ownership re-measured from kept evidence in the installment-30 claim audit, not inherited
from the arm list: 8 cases carry `response.body_truncated: true`, and the INCONCLUSIVE check that
abstains on each is markup (`injection_reflection`) → R001/TC-004, traversal → TC-009,
injection_sanitized → TC-005/TC-010/TC-012/TC-013/TC-014 (three of those also hold
`boolean_differential_unevaluated` but are truncation cases). The canary arm fires on **no** case
of this fixture — the suite declares no `goal` and no LLM, so the directive arm that would mint a
sentinel-carrying probe never runs, and none is planned — which is
the real reason it survived the eval kill run. The remaining 3 abstentions are non-truncation
inconclusives the fixture honestly produces: TC-017's CRLF probe cannot be told apart from its
baseline, and TC-018/TC-019 decline as default-secret differentials (that shape cannot
differential against an over-cap page either). The clean side shows the same 11 **by design**: its only difference from
the defect side is the removal of one byte string hidden at offset 66,001 — inside the unread
tail, invisible to any verdict. It has no `max_inconclusive_rate` for the same reason: pinning a
ceiling here would gate the wrong direction on a suite meant to prove restraint.

Both suites ship into CI (`eval --suite all --k 2`), and the full corpus was re-run on the final
tree: `--suite all --k 1`, **32/32 suites met every threshold, rc=0, 3,465 requests summed** — the
pair hits its pin inside the full run exactly as it does alone.

Kill matrix (each guard neutered, suite must go red): the floor itself (neutered comparison →
green = mutant killed by unit tests), the worst-run→best-run swap, the parser validation, and all
four judge arms — every arm KILLED under `oracle::tests::a_truncated_body_cannot_earn_*`, and
markup/traversal/injection additionally KILLED at eval level (10 or 9 < 11, red). The canary arm
SURVIVED the eval and is proven instead by its unit test; the re-measurement above says why more
precisely than this section originally did — no probe on the fixture carries its sentinel, so the
eval has nothing to see. That is recorded here rather than hid, because "the eval can't see this
arm" is a fact a future reader needs. The full matrix, the two fixture asymmetries
that produced honest false positives before being fixed at the fixture (never with `[[allow]]`),
and the driver bug that aborted a first matrix run are in the installment-29 ledger entry, which
lives in the (gitignored) `docs/plans/` planning dir of the machine that ran it.

## The cache-key pair (2027-01-02, installment 32, debug, `--k 2`, machine-local numbers)

The pair (`tests/fixtures/cache-key/`, one `server.py`, `--clean` switches the key rule) grades
the key-scope differential end-to-end: a path-only cache key that produces a real
`cache_key_ignores_query` booking on two cacheable pages, and a query-keyed deployment that
produces zero. Both suites were run alone, debug binary, `--k 2`, all runs of each suite
identical — these numbers are from this machine's runs, not from a CI artifact:

| Suite | recall | FP | precision | requests | seconds | cases/run | verdict |
|---|---|---|---|---|---|---|---|
| `cache-key` | 1.00 | 0 | 1.00 | 99 | 9.8 | 17 | `CONDITIONAL_GO` stable |
| `cache-key-clean` | 1.00 | 0 | 1.00 | 75 | 7.4 | 17 | `CONDITIONAL_GO` stable |

The two bookings are `cache_key_ignores_query @ /` and `@ /docs/1/page`; thresholds
(`min_cases = 8`, `max_requests = 220`, `max_seconds = 120`) are the default-secret/xxe/cve
pair ceiling convention, re-captioned against the measured worst run above.

**Why this installment was mostly a fixture post-mortem.** The pair's first shipped version
failed twice with the *engine* correct, and both causes were proven from wire logs rather than
guessed:

1. **recall 0.50** — `/docs/1/page` was never planned for a probe. Two stacked fixture bugs made
   it invisible: the OpenAPI-only ops are appended post-crawl with `status 0` and are never
   backfilled when later served (by design — the class's `route_eligible` deliberately requires
   a served 2xx GET), so the crawler was the only path to a probe; and the crawler found only
   `/` because `PAGES` membership shadowed the `INDEX_HTML` branch — dead code, and the page
   actually served carried exactly one link, to itself. Fix at the fixture: every page now
   carries a three-link nav; the dead constant is deleted, not commented.
2. **2 false positives, `undocumented_status @ /start,@ /latest`** — the spec documented those
   ops with only a `"302"` response. The functional cases derive no expectation, so the client
   honestly followed the redirect and honestly judged the final 200 against a map that listed
   only 302. That FP was *correct behaviour of a working contract engine against a lying spec*.
   Fix at the spec: the two 302-only routes were deleted from the fixture and the OpenAPI file
   together; the fixture docstring now says "no redirects at all" and why.

No gate was weakened and no `[[allow]]` was used at any point; the pin test
(`eval::tests::cache_key_fixture_shares_entries_only_when_the_key_omits_the_query`) drives the
production `interpret_headers` / `shared_storage_permitted` / `key_scope_verdict` in-process in
both modes and pins the `/metrics` storability trap, so the fixture cannot silently stop
exercising the gate it exists to exercise.
