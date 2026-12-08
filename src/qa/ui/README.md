# UI Exploratory QA Module (`src/qa/ui`)

## Responsibility
Executes headless browser exploration (responsive layout, axe-core accessibility, web vitals, form boundaries, multi-persona user journeys, visual regression baselines, and a lab Lighthouse audit of key routes) using Playwright.

## Submodules
- `image.rs`: Resolves Playwright runner image tags (`READYHAI_PLAYWRIGHT_IMAGE`, local build, or published ghcr.io image) and rewrites target URLs for Docker networking.
- `baseline.rs`: Manages approved visual baseline screenshots and promotional workflow (`accept_visual_baseline_in`).
- `model.rs`: Type-safe AST structures deserializing `qa-ui.json` emitted by the runner script.
- `builder/`: Pure transformations compiling raw runner metrics into `TestCase`, `TestResult`, `Defect`, and `CoverageMatrix` data models:
  - `pages.rs`: Evaluates responsive horizontal overflows, axe-core a11y violations, Core Web Vitals (LCP/CLS), and screenshot pixel diffs.
  - `journeys.rs`: Detects client/server form validation gaps, evaluates multi-persona journeys with resilient self-healing locators, and detects Markov state graph navigation dead ends.
  - `mod.rs`: Combines section builders into `build()`.
- `browsers.rs`: Resolves the engine matrix (`READYHAI_UI_BROWSERS`) and the optional CDP attach to the operator's own browser (`READYHAI_CDP_URL`).
- `lighthouse.rs`: Turns a Lighthouse report into category-score and Core-Web-Vitals findings under `Thresholds` (`READYHAI_LH_MIN_*`); a page it could not audit is Untested, never a pass.
- `lh_run.rs`: The Lighthouse container invocation itself — route selection, `READYHAI_LH_*` knobs, deadline vs container timeout, and merging the result into the crawl's `Built`.
- `exec.rs`: Orchestrates container lifecycle, temporary `SecretsGuard` storageState cleanup, and artifact publishing.
- `mod.rs`: Public check registration (`checks()`) and backward-compatible re-exports.
- `tests.rs`: Test suite verifying report deserialization, visual baselines, and fault tolerance.
- `tests_lighthouse.rs`: Tests for the Lighthouse finding engine and its exec-side wiring, split out of `tests.rs` to keep both files inside the line limit.

## Architectural Rules
1. **Secrets Hygiene**: Role authentication cookies are stored in ephemeral directories guarded by `SecretsGuard`, ensuring deletion on drop even on execution failure.
2. **Profile Gating**: Form submission fuzzing, visual baselines, and multi-step journeys require `--profile standard` on verified non-production targets.
3. **Resilient Locators**: Journey step failures report self-healing locator telemetry to prioritize stable DOM attributes.

## Verification
```bash
cargo test --bin readyhai -- qa::ui::
cargo clippy --bin readyhai -- -D warnings
```
