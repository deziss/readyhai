# Senior-QA guide (`readyhai qa`)

Increment 2 (2026-10-25), accuracy passes 2026-10-29 and 2026-11-05, live verification of UI, PDF and resilience 2026-10-30. Describes what the code in `src/qa/**` does today. Live-verified vs unit-only status is in [status-and-competition.md](status-and-competition.md).

```
readyhai qa <url> [--repo ./svc] [--spec openapi.json|URL] [--roles roles.toml] [--journeys journeys.yaml]
                  [--scope scope.toml] [--profile quick|standard|deep] [--policy P] [--config C] [--baseline B]
                  [--format html,json,pdf,md,jira,gitlab,testrail,xray] [--out DIR] [--no-tools] [--plugins DIR]
```

`--roles` also reads `READYHAI_ROLES`; `--scope` reads `READYHAI_SCOPE`. The URL goes through the scope policy: a public host needs no entry and counts as nonprod, an internal host (localhost, RFC1918, metadata) must be listed or matched by a `*` entry, a host listed `prod` gets read-only tests, and a scope file that cannot be used is an error (exit 3). With `--repo`, the normal repo/image/readiness checks run in the same run, so one verdict covers security, readiness and functional QA.

## Pipeline

Plan (`plan.rs`: spec operations x roles, risk = impact x likelihood, request budget) -> Generate (`api/synth.rs`) -> Execute (API executor, Playwright runner, k6, compose fault injection, repo checks) -> Verify (contract, status, leak, persistence checks) -> Triage (`triage.rs`: dedupe by component and kind, group 5xx root causes by status + error-body fingerprint, severity = impact, priority = severity x exposure) -> Report (`recommend.rs`, `report.rs`).

Every `Defect` becomes exactly one `Finding` with rule `qa.<area>.<kind>`, so the gate, baseline, SARIF and JUnit work unchanged.

## Profiles

| Profile | QA content | Host requirement |
|---|---|---|
| `quick` | Read-only API tests (GET/HEAD/OPTIONS), contract, auth matrix reads, UI crawl + responsive + a11y + vitals, repo suite/release checks | any host in scope |
| `standard` | Adds API writes (stateful CRUD), UI forms, journeys, visual baselines, k6 smoke + baseline, migrations up/down/up | writes/forms/load only on a nonprod host (a public host not listed `prod`, or an entry with `env = "nonprod"`) |
| `deep` | Adds resilience fault injection (`qa.resilience`, the one intrusive check) | nonprod + `[hosts.resilience]` allow-list |

## API testing (`src/qa/api/`, native Rust over reqwest)

Spec: OpenAPI 3.x JSON or YAML; local `$ref` only, ref depth <= 4, <= 500 operations. Unsupported operations are listed `untested`, never silently passed.

| Technique | What is sent | Rule(s) |
|---|---|---|
| positive | valid request from examples/defaults/synthesized values | `qa.api.server_error`, `qa.api.undocumented_status`, `qa.api.contract_violation` |
| boundary | min/max length and value +-1, enum edges, format edges (email, uuid, date) | `qa.api.validation_missing`, `qa.api.server_error` |
| negative | missing required, wrong type, null, extra property, 1 MB string, unicode | same |
| inert markers | harmless marker strings in body/query; detect reflection or 5xx, never exploit | `qa.api.reflection` |
| auth matrix | every operation with no auth, invalid token, each role; expectations from spec `security` + `allow`/`deny` globs in roles.toml | `qa.api.authz_missing`, `qa.api.privilege_escalation` |
| stateful CRUD | create -> read -> update -> delete -> read=404 by path templates; IDs from `Location`, `id` field; replay with another role (BOLA, see below) | `qa.api.persistence_failure`, `qa.api.delete_not_effective`, `qa.api.bola`, `qa.api.idempotency` |
| contract | response status documented + body checked against JSON-schema subset (types, required, enum, formats); spec compared with the baseline spec for removed endpoints/fields and new required fields | `qa.api.contract_violation`, `qa.api.breaking_change` |
| error leak | error responses (status >= 400 only) whose body shows a stack-trace signature: Python `Traceback`, Java/Node/.NET frames with a source file, SQLSTATE, `ORA-nnnnn`, `Exception in thread`, a `stackTrace` key, server source paths with a file extension. HTML attribute values (`href="/home/..."`) and prose are ignored, so nav links on a 404 page are not a leak | `qa.api.error_leak` |
| GraphQL fuzzer | automatic schema introspection query against `/graphql`, circular relationship query DoS probing (`qa.graphql.circular_dos`), and field-level permission auditing | `qa.graphql.circular_dos`, `qa.graphql.unauthorized_field` |
| W3C trace context | every outbound probe injects `traceparent: 00-{trace_id}-{span_id}-01`, `tracestate`, and `baggage` headers to correlate errors with OTel APM backends | N/A (distributed observability) |
| malformed input vs crash | a timeout or connection reset on a non-positive case while the target answered before is a possible crash/hang (High; Critical when the target no longer answers afterwards). A target that never answered is Blocked, not a crash | `qa.api.crash_on_input` |
| pagination / idempotency | page values 0, -1, huge; PUT twice | `qa.api.validation_missing`, `qa.api.idempotency` |
| latency | p95 per operation (needs >= 2 samples) | `qa.api.slow_response` |

Rules (severity as coded): `authz_missing` High P1, `privilege_escalation` High P1, `bola` Critical P1, `server_error` High P2, `crash_on_input` High P2 (Critical P1 when the target stops answering), `delete_not_effective` High P2, `access_denied` Medium P2 (a role that roles.toml allows gets 401/403), `error_leak` Medium P2, `persistence_failure` Medium P2, `contract_violation` Medium P3, `validation_missing` Medium P3, `breaking_change` Medium P3, `reflection` Low P3, `slow_response` Low P3 (p95 > 1000 ms), `idempotency` Low P3, `positive_failed` Low P4 (generated valid input rejected), `undocumented_status` Low P4.

### Execution order, budget and coverage

- **Order.** The checks run `qa.api.authz` (P1 cases), then `qa.api.functional`, then `qa.api.stateful`, so the shared request budget (2000) cannot starve the auth matrix. Inside each check operations run by plan risk (`qa.plan`: impact x likelihood), highest first; the plan budget of an operation caps its generated cases (the cases beyond it are listed under *untested*). The auth matrix stops at 60% of the budget and the functional check keeps 10% (max 200) for the stateful lifecycle on nonprod standard+ runs.
- **Budget exhaustion.** An operation the budget did not reach is still planned: its cases are recorded as Skipped ("request budget exhausted"), its coverage cell is Untested and it is listed under *untested*. The "cases executed" criterion therefore drops instead of the run looking complete. Cleanup DELETEs of data this run created may exceed the cap.
- **Blocked is not Pass.** A response that says nothing about the case is Blocked: 401/403 (no authorized role), 404 on a path parameter without a harvested id, 429, an unfollowed redirect, a transport error. This applies to boundary/negative/marker cases too, so a 401 is never a "validation pass". The `functional` cell of an operation is Pass only when at least one case passed; with every case skipped or blocked it is Untested.
- **Writes never touch real records.** Real (harvested) ids are used by GET cases only. A PUT/PATCH case runs against a resource this run created for it (POST on the collection, DELETE cleanup registered at once; needs a nonprod host and a DELETE operation in the spec). Every other write (DELETE, or a PUT/PATCH with nothing to create) uses the unlikely id `999999` (a fixed uuid for `format: uuid`), for every path parameter, and the auth matrix does the same. A 404/400/405/422 for such an id says nothing about validation or protection: functional cases are Blocked ("no valid resource id"), and an anonymous / invalid-token / denied-role auth case that got one is Blocked, not Pass.
- **Check status follows the evidence.** `qa.api.authz` and `qa.api.functional` end Errored when no planned case executed (the gate fails: a required check errored), Partial when more than half of their cases were blocked or skipped (WARN, with the most common reason), and Skipped when nothing was planned or the only unexecuted cases are the read-only skips of a non-nonprod host. `qa.api.stateful` is Partial in both of the first two situations. Otherwise the status is derived from the findings as before.
- **Failures have defects.** A failed case always carries a defect: `positive_failed` for a rejected valid request, `access_denied` for an allowed role that is denied, plus the specific rules above. The recommendation additionally blocks on any failed case without a defect (see exit criteria).
- **Flaky detection.** A failed read-only case (GET functional cases, pagination probes, GET auth-matrix cases) is re-run up to 2 times. The result records `attempts` (1 + re-runs); the defect records `reproduced` N of M. All attempts failing = Fail, otherwise Flaky (an intermittent failure is still a defect). Writes and the stateful lifecycle are never repeated.
- **Response bodies.** Up to 1 MiB of each response is read and JSON is parsed from the whole body (schema validation, id harvesting); only the stored/evidence copy is cut to 8 KB. Larger bodies are not parsed. `{data:{...}}`-style wrappers (and JSON:API `attributes`) are looked through for ids and the stateful echo/persistence checks.
- **Generated values** are capped at 64 KB per string whatever `minLength`/`maxLength` the spec claims.
- **Spec baselines.** The spec snapshot (`<key>.spec-full.json`, breaking changes) and operation list (`<key>.spec.json`, "new since baseline" risk) are seeded on the first run; every run also stages its own copy under `<run>/artifacts/qa-baseline/`, and `baseline accept <run>` promotes it.

### Stateful lifecycle, BOLA and cleanup

- **BOLA only when the resource is not public.** The second role replays GET (and the PUT/PATCH update) on the first role's resource. It is skipped, with a note, for an operation that is unsecured in the spec and for a GET that an anonymous caller can read (2xx). Role B's answer must be heard: a 401 (its credential was refused), 429, a redirect, or a 400/405/415/422 (input rejected before ownership could matter) is Blocked, not Pass, and a blocked case does not count that role toward "Authorization tested with >= 2 roles". Only 403/404 are a pass; 2xx is `qa.api.bola`.
- **Skipped steps keep coverage honest.** Update mutation skips body keys the PUT schema does not declare and tries the next key. Any lifecycle step that was planned but could not run (blocked, budget, no mutable field, no second role) is listed in a note (`N lifecycle step(s) skipped`) and the `stateful` coverage cell is Untested, never Pass. A failed update/delete/gone step is Fail.
- **Cleanup is registered the moment the resource exists.** The DELETE is queued right after create (before any later step can fail or the budget run out) and dropped again only when the lifecycle's own DELETE was followed by a 404/410 re-read. Whatever cannot be removed (the DELETE fails, or the spec has no DELETE for the created resource) is recorded as LEAKED: a note naming each `DELETE <url>` and a medium "QA test data left in the target" risk.
- **A corrupt baseline spec is never silently replaced.** An unparseable `<key>.spec-full.json` is copied to `<key>.spec-full.json.corrupt-<run>`, the run notes it, and only then is a fresh baseline stored; an unreadable one (permissions) is left untouched and the comparison is skipped.

Each defect carries steps to reproduce as a curl command; tokens appear only as `$RH_<ROLE>_TOKEN`. Evidence bodies are redacted and capped at 8 KB.

Note on AI execution: In `readyhai qa`, AI-proposed cases are recorded as advisory report notes. For fully autonomous end-to-end synthesis, execution, triage, and Evidence Ledger gating of AI test scenarios, use `readyhai agent <target>` (see [usage.md](usage.md)). Schemathesis remains an optional separate fuzzer (see [checks.md](checks.md)).

## GraphQL testing (`src/qa/graphql.rs`, native Rust over reqwest)

Discovers active GraphQL endpoints (`/graphql`, `/api/graphql`, `/query`, `/v1/graphql`) or tests explicit GraphQL target URLs.

| Check | What is tested | Rule (severity) |
|---|---|---|
| Introspection | Standard `__schema` introspection probe. Returned schema content is a disclosure, and on a production host it is reported. When **no** schema comes back, the engine sends one companion `query ExecutabilityControl { __typename }` request: only if that resolves does "introspection is not servable here" become a Pass, because `null`, a 400, `Schema is not configured for introspection.`, a non-JSON body and a 200-shaped login wall are all byte-compatible with an endpoint that never handled GraphQL. Without a resolved control the case is Blocked and says it claims nothing | `qa.graphql.introspection_enabled` (Low P4) |
| Query depth DoS | One 10-level nested `__schema` document. A defect is claimed only on an effect the server produced: 5xx or timeout. A validator rejection is **not** credited as a depth limit — `graphql-js`'s built-in `MaxIntrospectionDepthRule` rejects this document on every Node/Apollo server whether or not a limit is configured — so anything else is Blocked, naming the missing measurement (a cost differential just under and just over one budget) | `qa.graphql.deep_nesting_dos` (High P2) |
| Field authorization (FLA) | Queries sensitive fields (`admin`, `users`, `token`, `secret`, `audit`, `billing`) without token | `qa.graphql.authz_missing` (High P1) |
| Robustness & syntax | Malformed query syntax (`query { broken (`). Must return sanitized 400 without stack trace leaks | `qa.graphql.server_error` (High P2), `qa.graphql.error_leak` (Medium P2) |

## UI testing (`src/qa/ui.rs` + `runners/playwright/qa.mjs`)

Needs the runner image: `READYHAI_PLAYWRIGHT_IMAGE`, else a local `readyhai/playwright-runner:local` (`docker build -t readyhai/playwright-runner:local runners/playwright`; CI builds it on pull requests without pushing), else `ghcr.io/deziss/readyhai-playwright-runner:latest`. The image installs the `lighthouse` package, so a local build made before it has to be rebuilt with that same command before the Lighthouse audit can run. Without Docker the check is skipped with a hint. Live verification (2026-10-30): all 6 seeded UI bugs found and a valid PDF produced.

**Resilient Self-Healing Locators:** Journeys employ a 4-tier fallback locator tree:
1. Primary target selector (`page.locator(sel).first()`).
2. QA test attributes (`[data-testid]`, `[data-qa]`, `[data-cy]`, `[data-test]`).
3. Semantic accessibility roles (`getByRole('button')`, `getByRole('textbox')`, `getByLabel()`, `getByPlaceholder()`).
4. Exact and substring text matching (`text="..."`, `[aria-label]`).
When an element's selector changes, the engine self-heals, completes the action, and logs a diagnostic healing event rather than failing the journey.

**Autonomous Markov State Graph:**
During crawling and exploration, ReadyHai dynamically models user navigation as a Markov state graph:
- Computes SHA-256 DOM fingerprints capturing route pathnames, headings, interactive buttons, links, forms, and dialog states.
- Maps directed transitions across states.
- Automatically flags **Dead-End Views** (`qa.ui.dead_end`, Medium P2) where a user enters a view or modal dialog that provides no links, buttons, or escape paths back.

**Cross-browser matrix (opt-in):**
`--browsers chromium,firefox,webkit` (or `READYHAI_UI_BROWSERS=chromium,firefox,webkit` — the flag wins; the variable is read only without it) picks the engines each crawled page is driven in (`Profile::Deep` defaults to all three; otherwise Chromium only). Each extra engine re-visits every page, so three engines is roughly three times the load on the target — enable it deliberately. At one desktop viewport per engine the runner records console errors, uncaught exceptions, horizontal overflow, tap-target counts, a screenshot and a pixel diff against Chromium (`browsers/` under the run's artifacts). Findings: `qa.ui.cross_browser_error` (High) for errors only one engine reports, `qa.ui.cross_browser_regression` (Medium) when a page differs from Chromium by more than 5% of pixels or overflows only in that engine. An engine that cannot start is reported as untested in the coverage matrix — never as a pass.

**Attach to your own browser (`READYHAI_CDP_URL`):**
Start a Chromium-family browser with a DevTools endpoint and point ReadyHai at it:

```bash
# Always a *dedicated* profile: a scan inside your everyday profile runs inside your logged-in session.
google-chrome --remote-debugging-port=9222 --user-data-dir="$HOME/.readyhai-cdp"
READYHAI_CDP_URL=http://127.0.0.1:9222 readyhai qa --target http://localhost:3000
```

The run then drives *that* browser: your profile, extensions and logged-in sessions, and you can watch the pages in real time and inspect them in devtools afterwards (only one browser hits the target instead of several headless ones). A `localhost` endpoint is rewritten to the Docker host gateway. When attached, Playwright tracing is unavailable (a Playwright-owned-context feature) — screenshots, vitals and console capture still work — and the run disconnects without closing your browser or tabs. Firefox and WebKit expose no CDP endpoint, so they always come from the runner image.

Chromium also answers its own DevTools session — headless in the container or your attached browser — which plain Playwright listeners cannot see: console messages **with the source position the browser blamed** (`ui.<path>.devtools` evidence), subresources the browser itself blocked (CSP, extension) and requests that failed in the network stack with no HTTP status to log — three or more on one page is `qa.ui.broken_subresource` (Low). Firefox and WebKit answer no DevTools session, so their pages report the case as untested, never clean. The vitals case gains FCP, DCL, load, Total Blocking Time, JS heap and the slowest subresource whenever the browser reports them, and long-task time above 200 ms is reported as render-blocking work (`qa.ui.slow_page`) even when LCP looks fine. A metric the browser did not report is absent from the report, never 0, and a page no browser watched is `Untested` rather than clean. Because an attached browser is warm and un-throttled, its timings are not comparable with the Lighthouse lab audit, and the report says so. `READYHAI_USE_USER_BROWSER=1` finds such a browser by itself instead of you naming the endpoint: [Reusing your own browser](configuration.md#reusing-your-own-browser-qaui).

On Linux Docker two things stand between the container and your browser, and the report says which one failed. A modern Chrome answers its DevTools endpoint on `127.0.0.1` no matter what you pass to `--remote-debugging-address`, and it refuses any request that names it through a host that is not an IP or `localhost` — while the container's route to the host is exactly that name (`host.docker.internal`). Both come back as "endpoint unreachable", so forward the port on an *IP address of the docker bridge* and name that instead (this is how the attach was verified here):

```bash
# 172.23.0.1 = the docker0 / bridge address on this machine (`ip -4 addr show docker0`)
socat TCP-LISTEN:9223,fork,bind=172.23.0.1,reuseaddr TCP:127.0.0.1:9222 &
READYHAI_CDP_URL=http://172.23.0.1:9223 readyhai qa http://localhost:3000
```

Windows and macOS users normally need none of this — there the container reaches the host over a name the browser serves. Note also that *an endpoint answering ReadyHai's probe is not the same as a run happening in your browser*: the probe runs on this machine, the attach from inside the container, so on Linux the first can succeed while the second is refused. When that happens the UI note says plainly that nothing was measured in your browser rather than claiming your browser ran. One consequence worth knowing: while attached, the browser opens the address **you** typed on the command line (the report keeps that address too), because a browser sitting on your machine cannot resolve container-only names. A target that is reachable *only* from inside a container network therefore cannot be driven by your own browser; leave the attach off and the runner's containerised browser reaches it fine.

**Lighthouse lab audit (`READYHAI_LIGHTHOUSE`):**
`runners/playwright/lighthouse.mjs` + `src/qa/ui/lighthouse.rs` run a lab Lighthouse pass over at most 3 key routes (the site root plus discovered pages) as a second container invocation, on Chrome of Lighthouse's own. It does not use the attached `READYHAI_CDP_URL` browser: Lighthouse needs a Chrome it launched itself for CPU throttling, and a real profile measures that profile's extensions instead of the product. On by default from Standard up; `READYHAI_LIGHTHOUSE=0` turns it off, `=1` forces it on for Quick. `--lighthouse` forces it on and `--lighthouse=off` forces it off, but only when that variable is unset or unparseable: a value pinned in the environment wins, because that one is the kill-switch. Whichever knob skipped the audit, the report note says so. It reloads each page several times, so it costs extra minutes. On mobile emulation with Lighthouse's own throttled profile, four category scores become findings under their default bars — performance 80%, accessibility 90%, best practices 80%, SEO 80% (`qa.ui.lighthouse_*`) — and severity escalates far below the bar (performance under 50%, accessibility under 70%: High). Independently of them, Core Web Vitals in the poor range are their own finding (`qa.ui.lighthouse_web_vitals`: LCP > 2500 ms, CLS > 0.10, TBT > 200 ms), because a page can score 85 and still feel broken. A page Lighthouse could not audit (connection refused, interstitial, out of budget) is Untested, never a pass, and if Lighthouse itself could not run the report says so instead of going quiet. Each audited page can leave a full Lighthouse HTML report under `ui/lh/` in the run's artifacts (the first 5), and findings name the failing audits, so the report shows what to fix. `READYHAI_LH_A11Y_ONLY=1` skips performance, best practices, SEO **and** Core Web Vitals: those fields are absent rather than zero and the report states they were not measured. Variables and defaults: [configuration.md](configuration.md).

**Vision-model UI/UX rating (`--vl-ui`, advisory):**
`readyhai qa --vl-ui` rates this run's screenshots with a vision LLM (`READYHAI_VL_URL` / `READYHAI_VL_MODEL`, default `qwen3-vl-8b`, falling back to the generic `READYHAI_LLM_URL`): UI, UX and overall scores, a grade, the seven visual/UX dimensions, a summary and findings (`vl_eval.rs`, prompt in `src/agent/prompts/ui_ux.rs`). It is **advice, not a verdict** — it can add P3/P4 findings and never change the recommendation, pass a case or gate anything, and every score and sentence of it carries the model's provenance in the report. A score the model did not give stays absent rather than becoming 0, and with no endpoint configured (or no usable screenshot) the report records that the rating was skipped instead of inventing one. At most a handful of screenshots are rated per run (one desktop and one mobile shot per engine), because each is a vision call.

**The three UI/UX sections:**
`wire.rs` computes these rollups once, in Rust, so the HTML report, the Markdown report, `run.json` and `GET /api/agent/runs/{id}` all show the same numbers: Lighthouse category means over the pages that actually produced a score, and one cross-browser row per selected engine with the worst pixel difference against Chromium as a percentage (Chromium has none against itself, and an engine that never rendered a page carries no numbers at all). A section whose engine never ran is absent from the JSON and prints "not measured" in the reports — never a row of zeroes, never an empty pass.

**Multi-Persona Synchronized Testing:**
Journeys support `sync_personas: ["admin", "member"]` with step-level persona routing (`persona: "admin"` vs `persona: "member"`). The engine spins up concurrent browser contexts with independent auth `storageState` files to verify real-time permission revocations, session lockouts, and cross-tenant data isolation.

**W3C Distributed Trace Context & APM Correlation:**
Every probe, fuzzing payload, and Playwright browser request automatically injects standard W3C distributed tracing headers:
- `traceparent`: `00-{trace_id}-{span_id}-01` (32-hex trace ID, 16-hex span ID)
- `tracestate`: `readyhai=origin:tester`
- `baggage`: `readyhai.client=api_fuzzer|playwright,readyhai.target=...`
Recorded in exchange artifacts (`artifacts/api/*.json`). When `READYHAI_APM_URL` is set (e.g. `http://jaeger:16686/trace`), ReadyHai directly correlates failing test cases with deep backend APM traces and database execution spans.

| Mode | Profile | Behaviour | Rule |
|---|---|---|---|
| crawl | quick | same-origin crawl, max 20 pages | web.* findings, `qa.ui.dead_end` |
| responsive | quick | viewports 375x812, 768x1024, 1366x768: horizontal overflow, clipped elements, small tap targets | `qa.ui.responsive_overflow` (Low) |
| a11y | quick | axe-core bundled in the image (offline). critical/serious -> Medium, others Low | `qa.ui.a11y` |
| vitals | quick | LCP, CLS, long tasks, page weight, request count. A page that answered an error status (>= 400 or no response) or painted nothing (LCP 0) has no measurable vitals: the case is Blocked and the cell Untested, never a pass | `qa.ui.slow_page` (LCP Medium, CLS Low) |
| forms | standard + nonprod | fills each field with boundary/invalid values and submits; skips cross-origin and destructive-looking actions (logout, delete, pay, checkout...). Accepting invalid input without a validation message is a gap | `qa.ui.validation_gap` (Medium) |
| journeys | standard | steps per role (or multi-persona synchronized) using `storageState`; read-only journeys run anywhere, mutating ones are skipped unless nonprod. Trace/video on failure | `qa.ui.journey_failed` (High) |
| visual | standard | screenshots per page and viewport vs stored PNGs (pixelmatch); > 0.5% pixels changed needs review | `qa.ui.visual_change` (Low) |
| interact | standard (or `--interact`) | clicks visible non-destructive buttons/tabs/menus/toggles, checks document/container scrolling & horizontal overflow, traverses `Tab`/`Arrow`/`Escape` focus states | console/page/HTTP/trap findings + `interactions_summary` |
| llm_browser | opt-in (`POST /api/scans` or `POST /api/agent/browser/run`) | autonomous Observe-Decide-Act browser loop via Playwright or attached `host_cdp` driven by configured reasoning model (default `qwen3.8-flash-next`) | `browser_agent` report |

Visual baselines live in `<data>/baselines/<target-key>/visual/`. The first run stores the screenshots as the baseline (and records the visual case as Skipped / coverage Untested: nothing was compared); the next run compares. `baseline accept <run>` promotes that run's screenshots (`<run>/artifacts/ui/shots`, diff images excluded) to the new baseline.

a11y defects are one per (axe rule, page) and visual defects one per (page, viewport): a new violation on a new page, or a new viewport regression, is a new fingerprint and gates even when the rule already had an accepted finding elsewhere.

### Journeys file (YAML or JSON; a list, or `{journeys: [...]}`)

```yaml
- name: checkout-smoke
  roles: [alice]            # optional; default = all roles in roles.toml (or "anon")
  steps:
    - goto: /login
    - fill: "#email"
      value: "alice@example.test"
    - fill: "#password"
      value: "from-your-test-account"
    - click: "button[type=submit]"
    - expect_url: /dashboard
    - expect_text: "Welcome"
    - select: "#country"
      value: "IN"
    - press: Enter
    - wait: 500              # ms (max 10 s), or a selector
```

Step keys: `goto` (same-origin only), `click`, `fill`, `select`, `press`, `expect_text`, `expect_url`, `wait`; `selector` and `value` are alternatives to the inline form. Do not put real secrets in the journeys file; prefer `storageState` from the role.

## Performance (`src/qa/perf.rs`, k6 container)

Standard profile, nonprod only. Hits up to 8 GET endpoints without path parameters or required query/header inputs (health endpoints included) per role-persona. Spec paths are prefixed with the `servers[0].url` base path. Only 2xx/3xx count as success: a 401/403/404 (broken credentials, wrong base path) is a failed request. The anonymous persona only requests endpoints the spec declares public; secured endpoints need a role credential, and a run where nothing is reachable is skipped with a note instead of reporting 100% errors.

| Limit | Value |
|---|---|
| Default | 5 VUs, 60 s |
| Hard cap | 10 VUs, 120 s (unless `allow_heavy = true` in scope) |
| Abort | `http_req_failed` rate over 5% (`max_error_rate`, configurable) |

Override per host in `scope.toml`:

```toml
[[hosts]]
host = "app.nonprod.example"
env  = "nonprod"
[hosts.perf]
vus = 8
duration_secs = 90
max_error_rate = 0.05
allow_heavy = false
```

First run stores `<data>/baselines/<key>.perf.json`. Later runs compare p95 against it. The latest healthy result is kept as `<key>.perf.last.json`; `readyhai baseline accept <run-id>` promotes it to the new baseline.

| Rule | Severity | Trigger |
|---|---|---|
| `qa.perf.regression` | Medium | p95 more than 20% worse than baseline (ignores deltas under 20 ms) |
| `qa.perf.errors` | High | error rate over 1% (run aborted above the limit) |
| `qa.perf.slow` | Low | p95 above 1000 ms |

Credentials reach k6 only as container env, never in the script file.

## Resilience (`src/qa/resilience.rs`, deep profile)

Only for docker-compose targets on a nonprod host with an allow-list:

```toml
[hosts.resilience]
compose_project = "shop"
services = ["postgres", "redis"]      # max 4 used
```

A container is touched only if it carries both the compose project label and an allow-listed service label, and the lookup must match exactly one container. It is `docker pause`d for 30 s while the health endpoint (`/health`, `/healthz`, `/api/health`, `/ready`) and an API path are probed every 3 s; it is unpaused by a Drop guard even on panic or early return, and by a signal thread on SIGINT/SIGTERM/SIGHUP (verified live), then recovery is awaited up to 60 s.

| Rule | Severity |
|---|---|
| `qa.resilience.hang` (requests hang instead of failing fast) | High |
| `qa.resilience.no_degraded_status` (no 503/degraded response) | Medium |
| `qa.resilience.no_recovery` (does not recover within 60 s) | Critical |
| `qa.resilience.health_lies` (health stays 2xx while dependency is down) | Medium |

Status: decision logic is unit-tested, and pause, detection and unpause were verified live on 2026-10-30 against the compose fixture in `tests/fixtures/resilience` (app + redis); unpause also runs on SIGINT, SIGTERM and SIGHUP. It has not been run against a real application stack.

## Suite and release quality (`src/qa/suite.rs`, needs `--repo`)

| Check | What | Rule (severity) |
|---|---|---|
| `qa.suite.coverage` | reads Cobertura `coverage.xml`/`cobertura.xml`, `lcov.info`, `jacoco.xml` from the repo or from the `[test]` run; below 60%. A report without line data (`LF:0` everywhere, `lines-valid="0"`, JaCoCo with no LINE counters) is "no data": the check is Skipped, never 100% | `qa.suite.low_coverage` (Medium), `qa.suite.critical_uncovered` (Medium) |
| `qa.suite.routes` | regex-extracts FastAPI/Flask/Express/Spring routes and looks for tests referencing them; one defect per untested route | `qa.suite.untested_routes` (Medium) |
| `qa.suite.smells` | tests without asserts, skipped tests, sleeps; one defect per smell | `qa.suite.test_smells` (Low) |
| `qa.release.eol` | Dockerfile FROM + SBOM versions vs the endoflife snapshot (see [offline.md](offline.md)) | `qa.release.eol_runtime` (High past EOL, Medium within 180 days, Low when only the declared minimum) |
| `qa.release.migrations` | alembic up -> down -> up against an ephemeral Postgres 16 on a per-run network; needs a `[test]` image in readyhai.toml. Prisma and Flyway are detected but reported untested. Exit codes 125/126/127/137/143 (docker error, command not found in the image, OOM/kill) are tooling failures: the case is Blocked and the check Errored, never a migration defect | `qa.release.migration_failure` (High) |
| `qa.release.licenses` | SBOM licences vs deny list; one defect per denied package | `qa.release.license` (High) |

**Per-item fingerprints.** Every suite defect has its own fingerprint so that a NEW item in an already-accepted bucket is new and gates: untested route (`route:<METHOD path>`), test smell (no-assert test: file + test name; skipped/sleep: file + ordinal, never a line number), denied licence (`license:<package>:<licence>`, version excluded), critical-uncovered file, low overall coverage (`overall:<report>:<10-point band>`, so a drop into a lower band is new). More than 100 items of a kind collapse into one roll-up defect.

Licence deny list: `[license] deny = ["AGPL-3.0*", "GPL-3.0*"]` in `readyhai.toml`, or `READYHAI_LICENSE_DENY` (comma separated) in the environment. Needs `sbom.cdx.json`, i.e. the syft tool must have run (not with `--no-tools`); otherwise the check records "not evaluated". Without a deny list the licences are listed but nothing is judged: the check is Skipped (result Skipped, an *untested* note), not a green "licences comply".

## Pentest probes (`src/qa/pentest/`, safe WSTG checks)

Probe checks bring classic web-application pentest items into the QA run. They send
only benign marker payloads, are bounded by the shared request budget, and never attempt
exploitation or data access. Each finding maps to WSTG / API Top 10 / ASVS via `qa::wstg`.

| Check | What | Rules (examples) |
|---|---|---|
| `qa.pentest.files` | sensitive files (`.env`, backups, `.git`), path traversal in params | `qa.pentest.sensitive_file`, `qa.pentest.path_traversal` |
| `qa.pentest.methods` | dangerous HTTP methods (PUT/DELETE/TRACE unauthenticated) | `qa.pentest.dangerous_method` |
| `qa.pentest.jwt` / `qa.pentest.jwt_tamper` | weak/missing JWT on auth endpoints; tampered signature still accepted | `qa.pentest.weak_jwt`, `qa.pentest.jwt_tamper` |
| `qa.pentest.input` | benign injection/SSRF/redirect markers: reflection, 5xx or canary callback only | `qa.pentest.injection_reflected`, `qa.pentest.open_redirect`, `qa.pentest.ssrf_canary` |
| `qa.pentest.session` | session fixation, logout does not revoke, low-entropy tokens | `qa.pentest.session_fixation`, `qa.pentest.session_not_revoked` |
| `qa.pentest.headers` | missing security headers, unsafe cookie flags, cacheable private pages, missing CSRF | `qa.pentest.csrf_missing`, `qa.pentest.private_cacheable` |
| `qa.pentest.ratelimit` | auth endpoints without rate limiting (bounded probe) | `qa.pentest.no_rate_limit` |
| `qa.pentest.apilogic` | BOLA-style object-id swaps, mass assignment, verbose errors, auth bypass on API ops | `qa.pentest.auth_bypass` |
| `qa.pentest.cors` | CORS policy: wildcard with credentials, probe origin reflected back, `null` origin accepted | `qa.pentest.cors_wildcard`, `qa.pentest.cors_null_origin`, `qa.pentest.cors_unvalidated_origin` |
| `qa.pentest.cookies` | Set-Cookie attribute audit (attributes only — values are redacted before inspection) | `qa.pentest.cookie_flags`, `qa.pentest.cookie_no_httponly`, `qa.pentest.cookie_no_secure`, `qa.pentest.cookie_samesite_none_insecure` |

## Data quality (`src/qa/data/`, repo-side, no live systems)

QA checks over the fixtures/seed data feeding tests (files matching fixture/seed/sample/testdata with `.csv/.json/.sql`):
`qa.data.duplicate-key`, `qa.data.null-violation`, `qa.data.invalid-format`, `qa.data.pii-exposed`,
`qa.data.stale-dates`, `qa.data.orphan-reference`, `qa.data.sql-fixture`. See `src/qa/data/README.md`.

## Test-design techniques (`src/qa/design/`, spec-driven case generation)

From the OpenAPI spec the engine generates classic black-box design cases — boundary-value
analysis (`qa.design.boundary`), equivalence partitions (`qa.design.equivalence`), greedy
all-pairs covering arrays (`qa.design.pairwise`, Deep) and decision tables
(`qa.design.decision-table`, Deep) — and writes an operation x technique
`CoverageMatrix` (`qa.design.matrix`). Generated cases are **planned only**: they are
registered as TestCases with `Skipped` results and matrix cells stay `Untested` until
executed elsewhere, so design gaps are visible without fabricating evidence.

## Standards traceability (`src/qa/wstg.rs`)

Every security/QA rule maps to OWASP WSTG v4.1 work products, OWASP API Security Top 10
2023 ids and ASVS v4.2 requirements as data. The QA report renders a coverage matrix
per WSTG group, and the recommendation notes list which mapped rules were actually
executed (`QaCollector::executed_rules`), so sign-off follows the standard, not an ad-hoc
check list.

## roles.toml

Keep it outside the target repo, `chmod 600` (a looser mode logs a warning). Secrets are env-var references, resolved at request time, never stored in run.json.

```toml
[[role]]
name = "alice"                 # [A-Za-z0-9_-], unique
auth = "bearer"                # bearer | basic | header | cookie | none
token_env = "RH_ALICE_TOKEN"   # bearer/header
allow = ["/orders", "/orders/**", "/health"]
deny  = ["/admin/**"]

[[role]]
name = "svc"
auth = "header"
header_name = "X-API-Key"      # default X-API-Key
token_env = "RH_SVC_KEY"

[[role]]
name = "legacy"
auth = "basic"
username_env = "RH_LEGACY_USER"
password_env = "RH_LEGACY_PASS"

[[role]]
name = "webuser"
auth = "cookie"
storage_state = "webuser.state.json"   # Playwright storageState, relative to roles.toml
```

`allow`/`deny` are glob patterns that define the expected-access matrix. At least two roles are needed for BOLA and the "Authorization tested with >= 2 roles" exit criterion. Fixture example: `tests/fixtures/qa-api/roles.toml` (fake tokens `alice-token` etc.).

## Safety model

| Rule | Enforcement |
|---|---|
| Writes only on nonprod | POST/PUT/PATCH/DELETE, UI form submits, mutating journeys, k6 and fault injection run only on a nonprod host: a public host not listed `prod`, or an entry with `env = "nonprod"`. A host listed `prod` is read-only (an `env` that is not literally `nonprod` counts as prod) |
| Rate limit | 5 requests/s global (`QaCtx::throttle`) |
| Request cap | 2000 requests per run; then remaining cases are blocked |
| Real ids are read-only | writes target a resource this run created or the unlikely id `999999`, never a harvested record |
| Tagged data + cleanup | created records are tagged and deleted at the end; leftovers are reported as LEAKED (note + risk) |
| Scope | every URL is checked against scope.toml (SSRF/rules-of-engagement guard) |
| Evidence | redacted (set-cookie, tokens) |

Live check: a prod-tagged run of the qa-api fixture issued 70 GET requests and no writes.

## Recommendation and exit criteria

Computed in `recommend.rs`, never chosen by the LLM.

| Exit criterion | Blocking |
|---|---|
| No open P1 defects | yes |
| No new critical/high security findings | yes |
| Gate verdict not FAIL | yes |
| Every failed case is traced to a defect | yes |
| Sufficient test evidence: >= 50% of planned cases executed, and a requested core area (the API, when a spec was given or an API check ran) executed at least one case | yes, but it yields Inconclusive, not No-Go |
| >= 90% of planned cases executed | no |
| No failed test cases (open ones; a failure behind a suppressed defect is accepted) | no |
| No flaky tests | no |
| Authorization tested with >= 2 roles: distinct configured roles that executed role-specific auth-matrix (or BOLA) cases; anonymous/invalid-token cases, blocked/skipped cases and roles with no credential do not count | no |
| API contract violations = 0 | no |

**No-Go** if the verdict is FAIL or any blocking criterion other than evidence is unmet (a known problem beats a missing proof). **Inconclusive** (insufficient evidence) when nothing is known to be wrong but too little ran: no planned case, fewer than half executed, or a requested core area never ran; the first condition says which. **Conditional Go** (conditions listed: unmet criteria, areas that did not run, open defects, WARN reasons) if any non-blocking criterion is unmet, the verdict is WARN, or a requested UI/performance/suite/resilience check ended Skipped, Errored or Partial. **Go** otherwise. Running without roles (fewer than 2) alone yields Conditional Go.

UI, performance and suite quality that executed no case are listed as conditions (with the check's skip reason) whenever the recommendation is not Go, and stay listed under *out of scope*.

### Exit codes of `readyhai qa`

| Recommendation | Exit code |
|---|---|
| Go | 0 |
| Conditional Go | 1 |
| No-Go, Inconclusive | 2 |

The process exits with the worse of this and the gate verdict code (PASS 0, WARN 1, FAIL 2); `main.rs` applies `Recommendation::exit_code` to the `qa` arm. Errors exit 3.

## Reports (`--format`, `--out`)

| Format | File | Notes |
|---|---|---|
| `html` (or `qa`) | `qa-report.html` | test summary: cover, executive summary + badge, scope, results, coverage matrix, UI/UX rating (advisory), Lighthouse, cross-browser, defects (steps, expected/actual, evidence), risks, exit criteria, security summary, appendix. Auto-escaped |
| `pdf` | `qa-report.pdf` | renders the HTML with the Playwright runner image (`pdf.mjs`, network none, read-only). If the image is missing: note printed, HTML still written |
| `md` | `qa-report.md` | summary + defects |
| `jira` | `defects.jira.csv` | Summary, Issue Type=Bug, Priority, Labels, Component, Description (Jira markup) |
| `gitlab` | `defects.gitlab.json` | issue objects |
| `testrail` | `testcases.testrail.csv` | cases |
| `xray` | `testcases.xray.csv` | cases |
| `json`, `sarif`, `junit` | as for `scan` | `run.json` contains `qa`. JUnit: findings are grouped under their check id; every new QA defect (any severity) is a `<failure>`, baselined ones are not; a failing finding whose check names no registered check goes to an `unattributed` suite instead of vanishing |

Tracker exports are files only; no API calls are made. QA formats on a non-QA run are skipped with a note.

Defect text comes from specs and pages the tool does not control, so exports neutralise it: Markdown/GitLab text is escaped (no emphasis, links, images, raw HTML, headings, list markers or @mentions) and curl/code steps sit in a fence longer than any backtick run inside them; Jira text escapes wiki markup and neutralises `{code` inside `{code}` blocks; every CSV cell starting with `=`, `+`, `-`, `@`, TAB or CR gets a leading apostrophe (formula injection).

**SARIF locations.** A finding's location that is an HTTP operation (`GET /x`, `GET /a, GET /b`) is emitted as a SARIF logical location and repeated in the message, never as an artifact URI; file paths and URLs are percent-escaped so every `artifactLocation.uri` is a valid URI reference.

**Dashboard:** every run appends one line to `<data>/index.jsonl` (target, date, verdict, recommendation, severity counts, pass rate, coverage, p95). The p95 column reads the notes the engine emits: `perf p95=<ms>ms` (k6, canonical), else the p95 in the `perf: ...` summary note of older runs, else the worst `latency <op> p95=<ms>ms` note of the API checks. `readyhai dashboard --out DIR` (default `readyhai-dashboard`) renders static HTML with inline SVG sparklines, no JavaScript, no network.

## Fixtures (acceptance set)

| Fixture | Seeded bugs | Result |
|---|---|---|
| `tests/fixtures/qa-api/` | IDOR on `/orders/{id}`, unauthenticated `/admin/stats`, 500 on `note` > 100 chars, traceback leak on `/search?q='`, missing required `total` on `/orders/2`, no-op DELETE, slow `/reports/slow` | 7/7 found by `readyhai qa` (live) and by `readyhai agent`; the `qa-api` and `agent-api` eval suites gate this in CI |
| `tests/fixtures/qa-ui/` | no form validation, overflow at 375 px, a11y errors, console error, broken link, v1 -> v2 visual change | 6/6 found live on 2026-10-30 (expected defects in `EXPECTED.md`; needs the runner image) |
| `tests/fixtures/qa-repo/` | 42% coverage, untested routes, test smells, `python:3.8`, alembic down-migration raising | expected in `EXPECTED.md`; unit-tested and gated by the `qa-repo` eval suite |
| `tests/fixtures/qa-perf/k6-summary.json` | recorded k6 summary for parser tests | unit |

The fixtures contain fake tokens (`alice-token`, ...) that may trip secret scanners.

## Known gaps in this guide's features

- Flaky re-runs cover read-only API cases only (writes and the stateful lifecycle are never repeated); UI journeys are not re-run.
- AI-proposed API cases are only listed as report notes in `qa`; the agent (below) is the engine that executes and verifies cases.
- `baseline accept <run>` promotes the spec, visual and perf baselines through `qa::accept_baselines` (wired in `main.rs`, one `baseline:` line each).
- The default policy's `hard_fail` list names both `api.server_error` and the QA rules `qa.api.server_error` / `qa.api.crash_on_input`.
- Triage folds defects of one root cause (same rule + component, or the same 5xx body signature on 3+ endpoints) into one; the merged defect is New when ANY member is new and Suppressed only when ALL are (each member keeps its own Finding fingerprint).
- Resilience has run only against the compose fixture, not a real application stack; the Windows host probe has never run on a real host.

Runner image: `READYHAI_PLAYWRIGHT_IMAGE`, else local `readyhai/playwright-runner:local`, else `ghcr.io/deziss/readyhai-playwright-runner:latest`. Targets on `host.docker.internal` get the Docker host-gateway mapping. The PDF is rendered as the output dir owner (a fixed uid 65534 could not write it).

## How `qa` relates to `readyhai agent`

`readyhai qa` is the deterministic, spec-driven engine described above: it plans from the OpenAPI spec and roles, runs read and write cases, and produces the QA test summary and the Go / Conditional Go / No-Go / Inconclusive recommendation. `readyhai agent` is the autonomous pipeline (discovery, planner, lead agent with area workers, verifier, cleanup, triage, Evidence Ledger) described in [architecture.md](architecture.md#agent-architecture-srcagent) and [usage.md](usage.md#autonomous-agentic-ai-readyhai-agent). The agent reuses the context-free parts of this engine (`src/qa/api`: case generator, response validator, error-leak catalog, latency limit; `qa::suite` route extractors; `qa::plan` operations), so the two judge the same bug the same way; on the `qa-api` fixture both find all 7 seeded bugs (see [eval.md](eval.md)). Use `qa` for the release report, the agent for adversarial testing, PR-aware runs and regression memory.

## License

ReadyHai is distributed under the GNU Affero General Public License v3.0 (AGPL-3.0). See [`LICENSE`](../LICENSE) for complete terms.
