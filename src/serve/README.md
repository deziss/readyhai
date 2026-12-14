# Serve Module (`src/serve/`)

## Responsibility
The `serve` module provides the HTTP REST API, SSE event streams, agent studio controllers, background scan worker queues, and security gate endpoints for ReadyHai.

## Files
- `mod.rs`: Public facade and backward-compatible re-exports.
- `types.rs`: Request/response DTOs, payload structs, constants, and shared `App` state.
- `auth.rs`: Bearer token authentication, principal validation, and route access control.
- `guards.rs`: Target scope validation, async DNS preflight checks, and blocking pool executors.
- `worker.rs`: Background task queue, worker loop, startup run recovery, and state tracking.
- `scans.rs`: Vulnerability scan CRUD, artifact retrieval, and check listing endpoints.
- `agent_api.rs`: Agent Studio runs, SSE streaming, human-in-the-loop approvals, and discovery.
- `network_api.rs`: Network Lab routes (regressions, curl tests, deep audit, HAR export).
- `eval_api.rs`: AI evaluation, code mutation, automated patch generation, and PR comments.
- `toolbox_api.rs`: Toolbox routes (`/api/toolbox/*`, `/api/agents/extensions`) — catalog listings, install/uninstall/update-check enqueues over `crate::toolbox::TaskQueue`, custom-source management.
- `badges.rs`: Dynamic SVG badge generation for CI/CD status embedding; text comes only from a verdict allowlist, a clamped score, or a stored run — never from caller prose.
- `queue.rs` / `queue_tests.rs`: The 5 section queues (user/agent actor classes, ordering, per-section history) behind `/api/sections/*`; `section_api.rs` exposes them (incl. the agent section orchestrator).
- `rbac.rs`: Role keyring (viewer/worker/operator/admin), constant-time key lookup, the route→action classifier (`action_for`) that fails unclosed writes as Admin, and `WORKER_PATHS` (the hub's pull contract, `worker` role only).
- `hub.rs` / `hub_tests.rs`: Distributed job store for pull-mode workers (`readyhai worker`): submit/claim/renew/complete/fail with leases, attempt caps, label matching, 30 s lease reaper, atomic persistence to `<data>/hub/jobs.json`. Contract: [docs/distributed.md](../../docs/distributed.md).
- `hub_api.rs`: HTTP handlers for the hub — operator routes (`/api/jobs*`) and the worker contract (`/api/worker/*`); authorization lives entirely in `rbac.rs`.
- `scans.rs`: also hosts batch scans — `POST /api/scans/batch` (per-row scope precheck, persisted registry under `<data>/batches/`) and `GET /api/scans/batch/{id}` (aggregate refreshed from per-run status/report).
- `router.rs`: Axum router assembly, static asset delivery, graceful shutdown, `GET /api/runtime/stats` (governor + hub counters).
- `tests.rs`: Isolated unit and integration test suite (incl. the ROUTES 401/403 drift table and the hub↔worker end-to-end contract test).

## Public Interfaces
- `serve(bind: &str) -> anyhow::Result<()>`: Launches the API server and worker pool.
- `build_router(app: Arc<App>) -> axum::Router`: Constructs the authenticated Axum routing tree.
- `max_custom_instructions_bytes() -> usize`: Returns the configured custom instructions size cap.
- `worker_count() -> usize`: Returns the number of background worker threads.

## Dependencies
- Internal: `crate::engine`, `crate::model`, `crate::network`, `crate::scope`, `crate::tools`, `crate::agent`, `crate::eval_ai`, `crate::fix`, `crate::mutate`.
- External: `axum`, `tokio`, `serde`, `serde_json`, `sha2`, `hyper`.

## Rules & Constraints
- All outbound HTTP actions must go through `guard()` to enforce scope and non-production checks.
- All routes except `/health` and the three public `/api/badges/{gate,ledger,network}` paths sit behind `require_auth` bearer token middleware; the `/api/badges/*/{id}` run badges are authenticated.
- Blocking I/O (filesystem, DNS lookups) must run via `offload()` or `blocking()`, never on the async worker threads.

## Tests
Run module unit tests:
```bash
cargo test --bin readyhai -- serve::tests
```
Run full test suite:
```bash
cargo test --all-targets
```
Run linter:
```bash
cargo clippy -- -D warnings
```
