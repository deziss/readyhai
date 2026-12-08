# UI Exploratory QA Module (`src/qa/ui`)

## Responsibility
Executes headless browser exploration (responsive layout, axe-core accessibility, web vitals, form boundaries, multi-persona user journeys, visual regression baselines, and a lab Lighthouse audit of key routes) using Playwright.

## Submodules
- `image.rs`: Resolves Playwright runner image tags (`READYHAI_PLAYWRIGHT_IMAGE`, local build, or published ghcr.io image) and rewrites target URLs for Docker networking.
- `baseline.rs`: Manages approved visual baseline screenshots and promotional workflow (`accept_visual_baseline_in`).
- `model.rs`: Type-safe AST structures deserializing `qa-ui.json` emitted by the runner script.
- `builder/`: Pure transformations compiling raw runner metrics into `TestCase`, `TestResult`, `Defect`, and `CoverageMatrix` data models:
  - `pages.rs`: Evaluates responsive horizontal overflows, axe-core a11y violations, Core Web Vitals (LCP/CLS), and screenshot pixel diffs.
  - `cross_browser.rs`: Compares each selected engine's render, console-error count and status against Chromium, and keeps an engine that never ran as an `untested` row.
  - `devtools.rs`: The metrics a DevTools session adds on top of Playwright's own listeners — console messages with the browser's own source position, subresources the browser blocked, requests that died in the network stack, and the extra timings (FCP/DCL/load/TBT/heap/slowest resource) folded into the vitals case. Chromium answers a session whether the runner launched it or it is the operator's; Firefox and WebKit do not. `cdp_watch` says a session was open, so a watched page with nothing recorded is a `Pass` and a page nobody watched is `Untested` — never clean by absence.
  - `journeys.rs`: Detects client/server form validation gaps, evaluates multi-persona journeys with resilient self-healing locators, and detects Markov state graph navigation dead ends.
  - `mod.rs`: Combines section builders into `build()`.
- `browsers/`: Resolves the engine matrix (`READYHAI_UI_BROWSERS`) and decides whether Chromium is the runner's own or **the operator's already-running browser**.
  - `browsers/mod.rs`: engine list, `READYHAI_CDP_URL` validation (http/https only), the container host-gateway rewrite, and the report note that names which browser answered.
  - `browsers/reuse/mod.rs`: the detection rules — parse `DevToolsActivePort` and `/json/version`, order the candidates, identify the browser that answered, and refuse endpoints that were not asked for. Every rule is a pure function over injected values, so the tests need no filesystem, network or browser.
  - `browsers/reuse/live.rs`: the only impure part — the stock profile directories for this OS and the localhost `GET /json/version` probes (300 ms each, no cookie, no header, no credential; the profile database is never opened).
- `lighthouse.rs`: Turns a Lighthouse report into category-score and Core-Web-Vitals findings under `Thresholds` (`READYHAI_LH_MIN_*`); a page it could not audit is Untested, never a pass.
- `lh_run.rs`: The Lighthouse container invocation itself — route selection, `READYHAI_LH_*` knobs, deadline vs container timeout, and merging the result into the crawl's `Built`.
- `vl_eval.rs`: Vision-language UI/UX rater — one screenshot through the configured VL endpoint into an advisory `UiUxRatingReport` (scores clamped 0..=100, never fabricated; unconfigured endpoint answers "skipped"). `rate_ui_ux_dir` rates a shots directory end to end.
- `vl_defects.rs`: Maps VL findings graded Low or worse onto advisory P3/P4 `Defect`s under `qa.ui.vl_visual_defect` / `qa.ui.vl_ux_friction`; model prose is untrusted and labelled `qwen3-vl-8b`, never a verdict.
- `vl_shots.rs`: Selects up to 6 representative screenshots (one desktop + one mobile per engine, ≤2 MiB each) from a run's shots directory.
- `vl_score.rs`: Serde score deserializer that clamps into 0..=100 and keeps missing numbers `None`, plus the letter-grade scale.
- `wire.rs`: The UI/UX numbers the report and the API expose, built once: Lighthouse category means, one cross-browser row per selected engine (worst pixel diff against Chromium, as a percent), and the knobs that gate each engine (`--browsers`, `--lighthouse`, `READYHAI_LIGHTHOUSE`). A value that was never measured stays `None`, which serde omits, so a renderer can only print "not measured", never 0.
- `exec.rs`: Orchestrates container lifecycle, temporary `SecretsGuard` storageState cleanup, and artifact publishing.
- `mod.rs`: Public check registration (`checks()`) and backward-compatible re-exports.
- `browsers/tests.rs`, `browsers/reuse/tests.rs`: engine list, endpoint validation and note wording; endpoint parsing (`DevToolsActivePort`, `/json/version`), precedence (explicit beats detected, opt-in off ⇒ nothing) and the localhost/no-credential limits.
- `tests.rs`: Test suite verifying report deserialization, visual baselines, and fault tolerance.
- `tests_lighthouse.rs`: Tests for the Lighthouse finding engine and its exec-side wiring, split out of `tests.rs` to keep both files inside the line limit.
- `tests_devtools.rs`: Tests for the DevTools-session metrics — a page no engine watched is `Untested` while a watched page with nothing recorded is a `Pass`, one network failure stays noise while three are a defect, a warm browser's extra timings show up without a headless run inventing them.
- `tests_wire.rs`: Tests for the rollup math and the wire contract — means over audited pages only, untested engines carrying no numbers, the 0–1 fraction becoming a percentage, knob precedence, and the exact JSON field names.
- `tests_vl.rs`: Tests for the VL rater driven through the in-crate HTTP mock (`crate::llm::mock`) — JSON parsing, clamping, defect mapping, and the "unparseable output is an error, never a rating" rule.

## Architectural Rules
1. **Secrets Hygiene**: Role authentication cookies are stored in ephemeral directories guarded by `SecretsGuard`, ensuring deletion on drop even on execution failure.
2. **Profile Gating**: Form submission fuzzing, visual baselines, and multi-step journeys require `--profile standard` on verified non-production targets.
3. **Resilient Locators**: Journey step failures report self-healing locator telemetry to prioritize stable DOM attributes.
4. **Advisory stays advisory**: the VL rating and the defects derived from it carry `VL_PROVENANCE` (`qwen3-vl-8b`), can add P3/P4 findings, and never change a verdict, pass a case or gate a run.
5. **Never a 0 for a measurement that did not happen**: `wire.rs` emits `None`, serde omits it, and the renderers print "not measured" or an `untested` cell. Runner-side the same rule holds: every DevTools-derived metric in `runners/playwright/devtools.mjs` returns `undefined` rather than 0, and `UiVitals` keeps those fields `Option`.
6. **Two addresses, one target**: the report, page identity and artifact names always use the address derived from the URL the operator typed (`base_url`, rewritten for the container), while an *attached* browser navigates the operator's original URL (`attach_base_url`) — a browser on their machine cannot resolve container-only names. The translation lives in `runners/playwright/qa.mjs` (`toNav`/`toRep`) and is a no-op for any browser the image launches.
7. **Reuse is opt-in and always disclosed**: a browser found by detection is reported by name and version, with a warning when it belongs to a stock (logged-in) profile, and the note states its timings are warm and un-throttled. Lighthouse deliberately keeps its own Chrome, so it is never attached.

## Verification
```bash
cargo test --bin readyhai -- qa::ui::
cargo clippy --bin readyhai -- -D warnings
```
