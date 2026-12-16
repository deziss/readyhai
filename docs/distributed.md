# Distributed scanning: hub and pull-mode workers

ReadyHai splits into two roles without any new service, database or message broker:

- **Hub** — a normal `readyhai serve` process. It additionally exposes a job store (`src/serve/hub.rs`) and the routes in this doc. Jobs are persisted exactly like the section queues: the whole store is rewritten atomically to `<data>/hub/jobs.json` on every state change.
- **Worker** — `readyhai worker --hub <URL>` (`src/worker_cli.rs`), a plain CLI process on any machine. It **pulls** jobs; the hub never opens a connection to a worker, which is what lets workers live inside private networks, CI runners or an air-gapped segment with a one-way outbound proxy.

If you only need several *targets* scanned at once from one machine, you do not need this: use [`readyhai scan --batch`](usage.md#scan-flags), which is bounded by the same [governor](#the-concurrency-governor-runtime) and documented there.

```mermaid
sequenceDiagram
    participant O as Operator (curl / UI)
    participant H as Hub (readyhai serve)
    participant W as Worker (readyhai worker)
    O->>H: POST /api/jobs {target, profile, requires}
    H-->>O: 202 {job : pending}
    W->>H: GET /api/worker/claim?worker=w1&labels=env=staging&wait=20
    H-->>W: 200 job + lease_expires_at + renew_after_secs
    loop while scanning
        W->>H: POST /api/worker/jobs/renew
    end
    W->>H: POST /api/worker/jobs/complete {verdict, summary, run_id}
    H-->>O: GET /api/jobs / /api/jobs/{id} : done, verdict
```

## The contract

| Route | Role (RBAC on) | Purpose |
|---|---|---|
| `POST /api/jobs` | operate | Submit one scan job. `202 {"job":{...},"state":"pending"}` |
| `POST /api/jobs/batch` | operate | Submit up to 200 jobs at once. `202 {"accepted","rejected","jobs":[…]}`; **partial by design** — a bad row is reported per row and never loses the others |
| `GET /api/jobs[?status=pending\|claimed\|done\|failed\|cancelled]` | read | Newest-first job list plus counters (`latest first`, all kept jobs) |
| `GET /api/jobs/{id}` | read | One job, including result and error |
| `POST /api/jobs/cancel` | admin | Stop handing a job out and refuse its late result (`409` when already terminal) |
| `GET /api/worker/claim?worker=&labels=&wait=` | **worker** | `200` job + lease, or `204` when there is nothing for this worker |
| `POST /api/worker/jobs/claim` | **worker** | Same contract with the identity in the body (keeps the worker id out of access logs) |
| `POST /api/worker/jobs/renew` | **worker** | Extend this worker's lease (`403` for a job you do not hold) |
| `POST /api/worker/jobs/complete` | **worker** | Report `verdict`/`summary`/`run_id`/`findings` |
| `POST /api/worker/jobs/fail` | **worker** | Report failure; `retry: true` (default) requeues while attempts remain |
| `GET /api/worker/status` | read | Job counters + governor state ("why is my worker idle?") |
| `GET /api/runtime/stats` | read | Full governor + hub stats in one read |

`/api/worker/*` is `Action::Work` in the RBAC matrix and **only** the scoped `worker` role satisfies it (`rbac::WORKER_PATHS`) — not `viewer`, not `operator`. A leaked worker key can neither read results nor trigger arbitrary work. With RBAC off, the single `READYHAI_TOKEN` works everywhere as before. Worker keys go in `rbac.toml` as `role = "worker"` (see [`../rbac.example.toml`](../rbac.example.toml)).

### Submit body

Everything the *scan* needs is the same field set as `POST /api/scans`, plus scheduling fields:

```jsonc
{
  "target": "https://staging.example.com",   // required, <= 2048 chars, no control chars
  "profile": "standard",                     // quick | standard | deep (default quick)
  "qa_mode": false, "browsers": ["chromium"], "lighthouse": null,
  "vl_ui": null, "interact": null, "llm_browser": null, "browser_mode": null,
  "requires": [{ "key": "env", "values": ["staging"] }],  // label matching; empty values = any value
  "lease_secs": 600,                         // clamped to 30..=14400, default 300
  "max_attempts": 3                          // default 2
}
```

Validation is shape-only (`hub::JobRequest::validate`): empty/oversize/control-character target, unknown profile, more than 8 browsers. Free-text fields are trimmed and capped (`browsers`/`browser_mode` to 64 chars, results to 500).

### Claim, lease, retry

- Workers advertise labels as `k=v,k=v`. A job is handed to a worker only when the worker offers every `requires` key with one of its listed values. Malformed or oversize label pairs are dropped rather than rejected — one typo must not make a worker useless.
- A claim is a **lease**: `lease_secs` (default 300 s, 30 s–4 h). The response carries `renew_after_secs` (`lease_secs / 2`, floor 15) so a worker can tell a 5-minute lease from a 4-hour one instead of guessing. The built-in worker renews on that cadence in a background thread.
- A worker that dies stops renewing. Every 30 s (and at hub startup) `reap_expired_leases` puts its job back to `pending` while attempts remain, and otherwise fails it loudly (`"worker lease expired with N attempt(s) used; no attempts left"`). Expiry is the *only* failure detection: there is no health check, because there is no inbound connection to check over.
- `attempts` counts claims and never exceeds `max_attempts`. When they run out, `fail(retry: true)` fails the job instead of requeueing it — a poison target cannot loop forever.
- Lease ownership is enforced by the store: `renew`/`complete`/`fail` from any other worker id is `403`, and a transition on a terminal job is `409`. A cancelled job's late result is therefore refused, not silently accepted.
- `complete` is not trusted: a verdict that is not `PASS`/`WARN`/`FAIL` (case-insensitive) becomes `WARN`, a missing verdict becomes `WARN`, an invalid `run_id` is dropped, and `summary`/`error` are capped at 500 characters. `findings` is used to synthesize `"N finding(s)"` when no summary is given.
- `GET /api/worker/claim?wait=N` long-polls up to `N` s (capped at 60) and is woken by a `Notify` when a job is submitted. `wait` absent or `0` answers immediately (`204`), so a naive poller cannot pin a handler.

### Operator result vs worker view

Two JSON shapes exist on purpose:

- `hub::job_json` — the **claim/worker view**: id, kind, request fields, `requires`, status, attempts, lease expiry, created_at. No `submitted_by`, `claimed_by`, `error`, `summary`, `run_id`, `verdict`.
- `hub::job_json_detail` — the **operator view** (submit, list, get, cancel): the worker view plus who submitted it, who holds the lease, and the reported verdict/summary/run/error/finished_at.

Neither view ever contains credentials, key material or hub file paths.

## The trust boundary (read this before exposing a hub)

**The hub ships a scan *request*; the worker decides what that means locally.** Concretely (`worker_cli::job_to_opts`):

- The job carries target, profile and the QA knobs — nothing else. There is no field for a scope file, settings file, plugin directory, allowed root, token or key, so a hostile hub cannot point a worker at attacker-controlled files or leak the hub's filesystem layout.
- The worker resolves its **own** `--scope`, `--settings`, `--plugins` and `READYHAI_ALLOWED_ROOTS`, exactly as an operator running `readyhai scan` would, and scans with `server = true` semantics. Any unknown fields in a job body are ignored.
- **Consequence:** hub *submission* deliberately does not run `mcp::precheck`. The hub cannot know which worker will take a job, so a scope check at the hub would be enforcing the wrong machine's rules of engagement. Every worker enforces its own scope file and refuses what is not in scope; the refusal comes back as a `fail` row. If you need a single global rules-of-engagement decision, run the scan through the hub's own in-process queue (`POST /api/scans`, `POST /runs`) instead of a hub job — that path does precheck against the hub's scope file.
- Operational upshot: a hub with a `worker` keyring is only as strict as its strictest worker's scope file. Give workers the narrowest scope that does the work, and submit jobs only from keys you trust (operate role).

### What does *not* travel over the wire

- The hub's `READYHAI_TOKEN`, worker keys, scope file contents, LLM API keys, SSH keys — all stay where they are. A worker authenticates with its *own* key from `READYHAI_WORKER_TOKEN` (fallback `READYHAI_TOKEN`), never from the job and never in argv.
- **Reports stay on the worker.** `complete` posts the verdict, a short summary and the worker's own `run_id` — not the run JSON, which can be megabytes. Reports land in the worker's `--out/<run_id>/` (html/json/sarif/junit). Artifact shipping to the hub is not implemented; fetch reports from the worker (or from shared storage you mount yourself). The hub's `run_id` is a pointer for a human, not a resolvable id on the hub.

## Running it

Hub side (nothing new to start — `serve` gains the routes and starts the lease reaper):

```bash
export READYHAI_TOKEN='…'                     # hub's own admin/break-glass token
export READYHAI_RBAC_FILE=rbac.toml           # with a [[key]] role = "worker" entry
readyhai serve --bind 0.0.0.0:8080
```

Worker side (any machine that can reach the hub; `--concurrency 1` per process is the default, i.e. one job at a time):

```bash
export READYHAI_WORKER_TOKEN='…worker key…'   # never in argv
readyhai worker \
  --hub https://hub.internal:8787 \
  --name worker-1 --labels env=staging,os=linux \
  --scope scope.staging.toml --settings settings.toml \
  --out worker-reports
# env: READYHAI_HUB, READYHAI_WORKER; flags: --wait 20, --max-jobs N (0 = forever), --concurrency K (1..=16 jobs at once, default 1)
```

`--max-jobs 1` is the one-shot shape for CI: claim (or exit), scan, report, quit. Ctrl-C stops claiming and lets in-flight jobs finish — renewal keeps running and their reports still arrive (SIGKILL is how you really abandon a scan). With `--concurrency K` a job lives on its own thread, so K jobs scan on one box; `[runtime] max_concurrent_scans` below still decides how many of them scan at a time.

Submitting jobs:

```bash
# one job
curl -s -H "$H" -H 'content-type: application/json' -X POST $B/api/jobs \
  -d '{"target":"https://staging.example.com","profile":"standard",
       "requires":[{"key":"env","values":["staging"]}]}'

# many jobs at once
curl -s -H "$H" -H 'content-type: application/json' -X POST $B/api/jobs/batch \
  -d '{"jobs":[{"target":"https://a.test"},{"target":"https://b.test","profile":"deep"}]}'

curl -s -H "$H" "$B/api/jobs?status=done" | jq '.jobs[] | {id, target, verdict, summary}'
curl -s -H "$H" -X POST $B/api/jobs/cancel -d '{"id":"job-…"}'
curl -s -H "$H" $B/api/runtime/stats | jq '{governor: .governor.scans, jobs: .jobs}'
```

Job ids are `job-<run id>`. The store keeps at most `MAX_JOBS = 500` terminal jobs in memory and on disk (`prune` drops the oldest terminal rows first); non-terminal jobs are never dropped. Status is `pending → claimed → done | failed | cancelled`.

## Scaling out (what is parallel today, what is not)

| Dimension | Behaviour |
|---|---|
| N targets from one machine | `readyhai scan --batch FILE` / `POST /api/scans/batch` — concurrency bounded by `[runtime] max_concurrent_scans`, in one process. A hub worker does the same with `readyhai worker --concurrency K` (K = 1 default), still bounded by the same governor |
| N targets across machines | Hub jobs + N worker processes. Hub submission is a queue insert, so it does not saturate with target count |
| N workers per hub | Any number; each holds at most `--concurrency` jobs (1 by default) and claims FIFO among the jobs its labels match |
| Checks inside one scan | `[runtime] max_concurrent_checks` (default 1 = serial, the historic behaviour) |
| Hub job store | One mutex + one file, rewritten per state change. Fine for the job volumes a hub schedules; it is not a general-purpose broker and there is no pagination (`GET /api/jobs` returns what the store retains) |

Not implemented, by design or by omission (honest list):

- Section queues (`/api/sections/*`) and the hub job store are **separate systems**; a section task is not a hub job and cannot be claimed by a worker.
- Hub jobs cannot be listed with per-job report downloads, and hub `run_id`s do not resolve to hub reports (reports live on the worker).
- The hub does not shard a *single* target across workers; one job = one whole scan on one worker.
- A worker never picks up a job that was submitted while it was offline *and* whose labels don't match it; label mismatch is not an error, it just never claims (`204`).
- No priority, no per-tenant fairness, no job-level rate limit. `requires` labels are the only routing.
- Worker→hub artifact/telemetry shipping (`run.json`, findings) is not implemented; see above.
- The lease reaper runs on the serve runtime (`JobStore::spawn_reaper`, 30 s) — a hub job store used outside `serve` must call `reap_expired_leases` itself.

## The concurrency governor (`[runtime]`)

`readyhai scan --batch` and `readyhai worker` admit **scans** through `src/engine/governor.rs`, and every scan's check loop admits **checks** through it, so raising concurrency cannot OOM the box (`readyhai worker --concurrency K` claims up to K jobs, but each in-flight job holds one scan permit, so `max_concurrent_scans` remains the real bound):

```toml
[runtime]
enabled = true                  # false, or READYHAI_GOVERNOR=off: behaves as if absent
max_concurrent_checks = 1       # 1..=64, checks in flight inside one process
max_concurrent_scans = 1        # 1..=64, scan sections admitted concurrently
pressure_threshold = 2.0        # 1-min load avg / CPUs above which NEW work waits (0 = off)
min_available_mem_fraction = 0.05  # refuse new admission below this free fraction (0 = off)
pressure_poll_ms = 1000         # 100..=60000, how often /proc is re-read while waiting
```

Nothing is ever rejected or dropped: work that cannot be admitted *waits in the queue*, and counters (`delayed_total`, `pressured_total`) plus `GET /api/runtime/stats` answer "why is my scan waiting?". Pressure gating applies to scan admission; the check gate is the plain cap (a check waiting on pressure would hold its scan's slot anyway). Permits are RAII, so a panic cannot permanently shrink capacity. The API's own queues (`POST /runs`, the section queues) keep their historic serialisation and are **not** bounded by `max_concurrent_scans` — `READYHAI_WORKERS` (1..=16) is what runs `/runs` scans concurrently there. Full option list: [configuration.md](configuration.md#settings-tool-plugin-toggles).

## How it is tested

- `src/serve/hub_tests.rs` — 28 tests (store plus the `hub_api` label parser): submit/persist/validation/sanitisation, label matching matrix, FIFO claims, lease renewal authorisation and clamping, expiry requeue and attempt exhaustion, late-result refusal, result sanitisation (junk verdict → `WARN`, capped summaries), restart recovery, corrupt-file tolerance, pruning, both JSON views.
- `serve::tests::hub_worker_contract_end_to_end` — real HTTP through the router: submit, label-gated claims, 403 for a non-holder, renew, complete, fail-with-retry, `worker_cli::claim`/`report_done` against the live hub, cancel-after-done `409`, listing and worker status.
- `serve::rbac::tests::worker_role_is_confined_to_the_hub_contract` — the `worker` role allows `Work` and nothing else.
- `src/engine/governor.rs` tests — caps, fairness under pressure, wake-on-limit-change, kill switch.
- `src/engine/batch_tests.rs` + `serve::tests::scan_batch_rest_*` — batch parsing, inheritance, aggregation, partial failure, REST accept/reject and aggregate refresh.
