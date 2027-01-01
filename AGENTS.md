# ReadyHai Development Rules & Governance for AI Agents

## Push Policy (MANDATORY & ABSOLUTE)
- **DO NOT PUSH TO REMOTE**: Never execute `git push` on any service or repository unless the user explicitly asks to push. Changes should only be made and committed locally.

---

## Shared-Machine Resource Discipline (MANDATORY)
This tree is built and tested on a shared, CPU-constrained box, and one unbounded build or fuzz loop
degrades every other job on it. This is a standing rule for all agents and all future sessions:

- **Throttle every heavy command.** Anything CPU- or RAM-heavy (`cargo test`, `cargo build --release`,
  `cargo clippy --all-targets`, corpus/eval runs, dependency installs, graph/index rebuilds such as
  `graphify`) runs backgrounded with `nice -n 19` and a pinned core subset, e.g.
  `nice -n 19 taskset -c 0-5 cargo test --locked` (add `CARGO_BUILD_JOBS=2` for builds), and never
  alongside another heavy job. Run heavy jobs sequentially; if a wrapper script for this exists in the
  active session's tooling folder, prefer it, but the `nice`/`taskset` form above is always valid and
  needs no extra files.
- **Keep runs short and bounded.** Prefer small, targeted test filters and low load/duration settings
  over one long whole-suite or soak run. **Break any long test into several small ones** and run them
  in sequence rather than launching a single multi-minute job; run the full bundle only when a
  targeted result requires it.
- **Never run two heavy jobs at once**, and prefer background + check over blocking the machine.
- **Web search is pre-authorized.** Search the web whenever an answer depends on current external
  facts (CVEs, upstream behaviour, published tooling, RFC text) — no separate permission is needed.
  Cite what was verified locally versus what was merely read online.

## Mutation-Evidence Discipline (MANDATORY)
Every guard added here is expected to be *mutation-proved*: apply the defect the guard prevents, and
show the suite goes red. Three installments have now been burned by the same two failure modes, so:

- **A surviving mutant is evidence against my model, not exoneration of the code.** Before calling
  one *equivalent*, reproduce it from live source and re-run it. Equivalent-sounding claims have
  twice turned out to be a fixture that could not express the case (an ASCII-only body hiding a
  multibyte truncation bug) or a rule that never applied to that input at all. A mutant that fails
  to **compile** is not killed and not equivalent — it tested nothing, and is excluded from every
  count rather than quietly tallied as a win.
- **Keep mutation tooling and its logs in the persistent session directory, never `/tmp`.** This
  machine clears `/tmp` mid-session; it has already destroyed a batch's evidence and left two of its
  results resting on an unreadable log. Same rule for any script whose output is quoted in the
  CHANGELOG or the parity ledger.
- **A unit test on a pure function does not pin its callsite.** Three separate mutants have survived
  because the function was tested with the argument already chosen. Where the decision is *which
  value to pass*, drive the real entry point against a fixture (an in-process socket, as
  `qa/graphql.rs` and `qa/pentest/apilogic.rs` do) and keep the argument's provenance in a type that
  makes the wrong choice unnatural — but never claim a type makes it *impossible* unless a mutant
  has confirmed that.

---

## Architectural Guidelines & Modularity Standards
This codebase adheres to the **Codebase Modularizer & Agent Readiness Skill**:
See the full specification and protocol in [`codebase_modularizer_skill.md`](file://[/home/user]/Desktop/learn/readyhai/codebase_modularizer_skill.md).

### 1. Architectural Targets
- **Lines per file**: 100–300 ideal (Warning: 300–500, Critical: 500+)
- **Lines per function**: 5–30 ideal (Warning: 30–50, Critical: 50+)
- **Parameters per function**: 1–4 ideal (Use typed structs / DTOs for 5+)
- **Cyclomatic complexity**: $\le 10$, Nesting depth: $\le 3$
- **Dependencies per module**: 1–5, Dependency depth: 1–3
- **Responsibilities per file**: Exactly 1 primary responsibility
- **Feature Isolation**: Organize code into cohesive, vertical-slice modules so any future feature or bug fix requires inspecting 1–5 files and modifying only 1–3 files.

### 2. Mandatory 4-Phase Refactoring Protocol
When refactoring or splitting large/coupled files, agents MUST follow the 4-Phase Gate Process and obtain user approval between phases:
1. **Phase 1: Analyze (Read-Only)** — Inventory functions, line counts, distinct responsibilities, coupling risks, and calculate baseline Agent Modularity Score (AMS / 100).
2. **Phase 2: Modularization Plan (No Code Changes)** — Blueprint target directory structure, single responsibilities, symbols to move, dependencies, and backward-compatible facades/re-exports.
3. **Phase 3: Incremental Extraction (One Module at a Time)** — Extract single modules, update callers, add isolated unit tests, and confirm zero regressions.
4. **Phase 4: Verify & Document** — Check circular dependencies, create module `<module>/README.md` (<100 lines), run full test suite, and generate updated AI Agent Readiness Report.

---

## Workflow Before Modifying Code
1. Consult relevant module documentation (`README.md`) and architectural targets.
2. Inspect existing public interfaces, function signatures, and dependencies.
3. Run existing tests to verify baseline state.

## Workflow After Modifying Code
1. **Backend Tests**: `cargo test --all-targets`
2. **Backend Linter**: `cargo clippy -- -D warnings`
3. **Frontend Tests**: `PATH="$HOME/.nvm/versions/node/v24.19.0/bin:$PATH" npm --prefix frontend test`
4. **Docker Validation**: `docker compose ps` & verify healthy endpoints.
5. Verify zero unrelated files or modules were altered.

## Restrictions
- Do not rewrite or modify unrelated modules during a localized task.
- Do not alter public interfaces without updating all callers and providing backwards-compatible re-exports.
- Never introduce circular dependencies.
