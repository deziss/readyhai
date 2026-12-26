# Configuration

## Where things are read from

| File | Selected by | Default |
|---|---|---|
| `readyhai.toml` (per target) | `--config FILE` | `<repo>/readyhai.toml` in the scanned directory |
| `policy.toml` | `--policy FILE` | embedded copy of `policies/default.toml` |
| `scope.toml` | `--scope FILE` or `READYHAI_SCOPE` | none (public hosts get full testing, internal hosts are refused) |
| baseline JSON | `--baseline FILE` | `<data>/baselines/<hash>.json` |
| `settings.toml` | `--settings FILE` or `READYHAI_SETTINGS` | none (every integration `auto`) |
| `rbac.toml` | `READYHAI_RBAC_FILE` (serve) | none = RBAC off |
| `tools.lock.toml` | `READYHAI_TOOLS_LOCK` | copy embedded in the binary at build time |
| plugins | `--plugins DIR` or `READYHAI_PLUGINS` | none |
| vuln database | `[vulndb] path` in `settings.toml` | `<data>/vulns/vulns.jsonl` (written on the first recorded finding) |

Unknown keys in `readyhai.toml` are ignored (serde defaults), but a TOML syntax error aborts the scan with exit 3. In server mode (REST/MCP) `--policy` and `--config` cannot be passed: the default policy is used, and the target's own `readyhai.toml` is read.

## readyhai.toml

Per-target settings, normally committed in the repo root.

```toml
[[suppress]]
rule = "readiness.compose.privileged"   # rule id, prefix, or glob (e.g. "CVE-2024-*")
path = "services/coding-platform/**"    # optional glob against the finding's path
reason = "judge0 isolate needs privileged"
expires = "2027-03-31"                  # YYYY-MM-DD, required

[snapshot]
deny = ["**/judge0*.conf"]              # extra secret-bearing globs (withheld as empty placeholders)
skip_dirs = ["vendor", "third_party"]   # extra directory names to skip entirely

[test]
image = "myapp:dev"                     # image to run tests in (the built app image)
command = "pytest -q --junitxml=/out/junit.xml -p no:cacheprovider"
network = false                         # default false
timeout_secs = 900                      # default 900
```

| Section | Behavior |
|---|---|
| `[[suppress]]` | `reason` and `expires` are mandatory (parse error otherwise). A rule matches if the glob matches the finding's rule or the rule starts with the string. Expired entries are ignored and a note is printed: `suppression for 'X' expired on D - ignored`. Matched findings get `status = suppressed` and `suppressed_reason = "<reason> (until <expires>)"`. Suppressed findings stay in reports and never gate. |
| `[snapshot] deny` | Added to the built-in denylist. Matched case-insensitively against the relative path. |
| `[snapshot] skip_dirs` | Matched against directory base names. Built-in skips: `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `target`, `.tox`, `.mypy_cache`, `.pytest_cache`, `dist`, `.next`, `.cache`, `.gradle`, `.idea`, `.readyhai`. |
| `[test]` | Required for `tests.own`. `/src` is read-only inside the container: write caches to `/tmp`. The command must write `/out/junit.xml`. |

Built-in denylist (never opened, replaced by empty placeholders): `.env`, `.env.*`, `*.env`, `*secret*.yaml|yml`, `*secrets*.json`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.csr`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `creds*.{md,txt,json,yaml,yml,csv,ini,conf,cfg,toml,xml}`, `creds`, `*credential*.{...}`, `.npmrc`, `.pypirc`, `.netrc`, `.htpasswd`, `.dockercfg`, `.docker/config.json`, `*password*.{txt,json,yaml,yml,csv,ini,conf,cfg,toml}`, `*token*.json`, `robot$*.json`, `*.tfstate*`, `*.kdbx`, `backups/env_backup*`. Allowed even if matched: `*.example`, `*.sample`, `*.template`, `*.dist`, `*_example`, `*.example.*`, `.env.example*`, `.env.sample*`, `.env.template*`. Files over 20 MB are skipped. `reset_password.html` and `credentials_service.py` are intentionally **not** denied (earlier false positive, fixed).

## policy.toml

Embedded default (`policies/default.toml`):

```toml
fail_severity = "critical"    # FAIL at or above this
warn_severity = "medium"      # WARN at or above this
only_new = true               # gate only on findings new versus the baseline
kev_fails = true              # any KEV-listed vuln fails
hard_fail = [                 # rule-id prefixes that fail regardless of severity
  "secrets.",
  "readiness.repo.tracked_secret_file",
  "readiness.compose.privileged",
  "readiness.k8s.privileged",
  "tests.failed",
  "web.5xx",
  "api.server_error",
  "qa.api.server_error",
  "qa.api.crash_on_input",
]
errored_fails = true          # a required check that ends errored fails the gate (false: WARN)
```

The first five keys are required in a custom file (no per-key defaults); `errored_fails` is optional and defaults to `true`. Severities: `info`, `low`, `medium`, `high`, `critical`. Hard-fail matching is `rule.starts_with(prefix)`. A check is *required* when it is native or its tool image is present; an error caused by a missing image ("no such image", "pull access denied", ...) is only a WARN. Checks that were skipped because docker is not available add a WARN reason; `partial` checks raise the verdict to at least WARN.

## scope.toml

The operator's local copy lives next to `docker-compose.yml` and is git-ignored (it holds real hosts). Start from the template: `cp scope.example.toml scope.toml`. The template lists `host.docker.internal`, `localhost` and `127.0.0.1` as `nonprod`, ends with the global `*` / `nonprod` entry (so every host is testable unless you list it `prod` above it; order does not matter) and `[git] hosts = ["*"]`. Delete the `*` entry to test only the hosts you list plus public ones.

```toml
[[hosts]]
host = "app.nonprod.example"   # exact host, "*.suffix", or "*" for every host
env = "nonprod"                # "prod" | "nonprod"

[[hosts]]
host = "app.example.com"
env = "prod"

[[hosts]]
host = "*"                     # the shipped default: all other hosts are fully testable
env = "nonprod"

[git]
hosts = ["*"]                  # allowed git clone hosts; public code hosts are built in
```

Matching is case-insensitive on the URL host (userinfo and port stripped; `*.x` matches `a.x` but not `x`; `*` matches everything, internal hosts included). When several entries match, an exact entry beats a wildcard and `prod` beats `nonprod`; an `env` that is not literally `nonprod` counts as prod. The file order never matters. Behavior for web targets:

| Situation | Result |
|---|---|
| Public host, not listed | **Allowed, full testing**: it counts as `nonprod`, so non-intrusive scans, probes, discover, crawl, git clone and intrusive actions (writes, attack payloads, load, fault injection, agent swarm) all run. List it with `env = "prod"` to make it read-only |
| Internal host, not listed and no matching `*` entry | **Rejected**: `host 'h' is internal and not listed in scope.toml`. Internal = loopback, RFC1918, 169.254 metadata, CGNAT (100.64/10), unique-local/link-local v6, reserved/multicast, plus the names `localhost`, `*.localhost`, `host.docker.internal`, `gateway.docker.internal`, `metadata.google.internal`, whatever DNS returns for them. A name with any internal address counts as internal |
| Internal host, listed (or matched by `*`) | Allowed with its `env` (you vouch it is yours) |
| Host listed `prod` | Allowed; intrusive actions (writes, attacks, load) refused. Stays read-only even when a `*` `nonprod` entry also exists |
| Host listed `nonprod` | Allowed; intrusive checks may run with `--profile deep` |
| Unlisted name that does not resolve | Allowed for read-only actions; **intrusive actions are refused** (it cannot be classified) |
| Remote git clone, public code host | Allowed (github/gitlab/bitbucket/codeberg/sr.ht by default) |
| Remote git clone, internal host | Rejected unless listed under `[git] hosts = [...]` (or `*`) |
| Non-http(s) scheme, or git `ext::`/option-injection | Always rejected |

**A scope file that is configured but unusable is an error, never "no scope".** If `--scope` or `READYHAI_SCOPE` points at a path that is missing, is a directory, is unreadable or is not valid TOML, scans, the agent commands and the MCP tools fail with that reason, and `readyhai serve` refuses to start. A blank `READYHAI_SCOPE` counts as not set. With no scope file at all, public hosts are fully testable and internal hosts are refused. Under Docker, a missing `scope.toml` makes `docker compose up` create an empty *directory* of that name: remove it, run `cp scope.example.toml scope.toml` and recreate the container (`serve` says exactly this).

Scope applies to the target URL, an absolute `--openapi` URL, the `ssh://` host and the clone host. It does not cover redirects the target issues to other hosts (the HTTP client stays on the same host) or plugin network traffic (see [security-model.md](security-model.md)).

## Baseline JSON

```json
{
  "version": 1,
  "run_id": "20261025-101500-a1b2",
  "target": "./my-service",
  "accepted": "2026-10-25T10:20:00Z",
  "fingerprints": ["0123456789abcdef01234567", "..."]
}
```

Written by `baseline accept`, sorted set, safe to commit and diff. Only `fingerprints` is used when comparing.

## tools.lock.toml

```toml
[tools.grype]
image = "anchore/grype:latest"
digest = ""            # sha256:... once pinned
version = "latest"
```

Keys under `[tools]` (19): `syft`, `grype`, `gitleaks`, `semgrep`, `opengrep`, `hadolint`, `checkov`, `dockle`, `zap`, `nuclei`, `schemathesis`, `git`, `mobsf`, `k6`, `osv-scanner`, `scorecard`, `spectral`, `oasdiff`, `playwright`. 18 carry a `sha256` digest; `playwright` is built locally as `readyhai/playwright-runner:local` (or pulled from `ghcr.io/deziss/readyhai-playwright-runner`), so no registry digest exists. `git` is listed but not used by the code (git clones run on the host).

Resolution (`tools::image_for`): if `digest` starts with `sha256:` the image runs as `repo@sha256:...` (tag dropped), else as the tag. Unpinned images run, and the run adds a note per image: `tool image X unpinned (...) - run readyhai tools pull --lock`.

`readyhai tools pull --lock tools.lock.toml` runs `docker pull <image>` for every entry (pull failures, e.g. the `:local` playwright image, are printed and skipped), reads `RepoDigests[0]`, and rewrites the file with digests. This is trust-on-first-use: it pins whatever the registry served at that moment, so verify signatures yourself where the vendor publishes them, and review the diff. Commit the resulting file and set `READYHAI_TOOLS_LOCK` to it; otherwise the binary uses the lock embedded at its build time.

`readyhai tools update` is the only step that uses the network: `grype db update` into `<data>/cache/grype`; OSV-Scanner offline ecosystem databases into `<data>/cache/osv-scanner`; Nuclei templates into `<data>/cache/nuclei`; rules from `https://semgrep.dev/c/p/default` into `<data>/cache/semgrep/default.yml` and `<data>/cache/opengrep/default.yml`; and the Lynis 3.1.6 tarball from `downloads.cisofy.com` into `<data>/cache/lynis/` (checked against a published `.sha256` if one exists, else the hash is recorded as unverified).

## Plugins

A plugin is a directory `<plugin-dir>/<name>/plugin.toml`. Directories are loaded in name order; an unreadable or invalid `plugin.toml`, or one with no valid `kinds`, is silently skipped (check `readyhai checks` to confirm it loaded).

```toml
id = "bandit"                      # check id becomes plugin.bandit
title = "Bandit Python SAST"       # default: id
kinds = ["repo"]                   # any of repo, image, web (host/android are not supported)
profile = "quick"                  # quick | standard (default) | deep
image = "ghcr.io/pycqa/bandit@sha256:..."
args = ["-r", "{src}", "-f", "sarif", "-o", "/out/bandit.sarif"]
output = "/out/bandit.sarif"       # file inside /out the plugin writes
format = "sarif"                   # sarif | junit | readyhai-json | lines
network = false                    # default false
entrypoint = "bandit"              # optional, single string (--entrypoint override)
# Optional runner-v2 fields:
cache_rw = false                   # writable /cache mount (scanner DBs, templates, wordlists)
env = ["BANDIT_TOKEN"]             # env NAME passthrough (values come from ReadyHai's env, never argv)
stdout = false                     # capture stdout as the report (then `output` is not needed)
host_gateway = false               # --add-host host.docker.internal (auto-on for loopback targets)
user = "10001"                     # numeric uid[:gid] override for the container
intrusive = false                  # respect the scope prod guard (deep scans too)
# For format = "lines" only:
rule = "recon.httpx.probe"         # rule id on every finding
severity = "info"                  # info | low | medium | high | critical
title_prefix = "HTTP surface"      # finding title becomes "<prefix>: <value>"
```

| Field | Notes |
|---|---|
| Placeholders in `args` | `{src}` -> `/src`, `{out}` -> `/out`, `{url}` -> target URL (loopback hosts rewritten to `host.docker.internal`, empty for non-web), `{domain}` -> bare hostname of the target, `{image_tar}` -> `/src/image.tar` |
| Sandbox | Same hardening as built-in tools (net none unless `network = true`, caps dropped, read-only rootfs, non-root, `/src` ro, `/out` rw, `/tmp` tmpfs; `/cache` ro unless `cache_rw`). Container-create policy applies. Loopback targets auto-enable the host gateway so `network = true` plugins can reach a localhost dev server. |
| `sarif` | `runs[].results[]` mapped: `ruleId`, `level` (error high, warning medium, note low, none info), first physical location, message first line. Category `security`. fp = `uri|rule|hash(message)` |
| `junit` | Failed cases become `tests.failed` findings (same rules as `tests.own`); errors-only is `errored`. The container exit code is only trusted when `stdout = true`. |
| `readyhai-json` | A JSON array of `Finding` objects (see [architecture.md](architecture.md#data-model)); `check` is overwritten with `plugin.<id>` |
| `lines` | JSONL (one object per line), for recon CLIs (`httpx -json`, `katana -json -silent`, `subfinder -json`...). URL/host taken from common keys (`url`, `host`, `input`, ...); one deduped finding per value with `rule`/`severity`/`title_prefix`. Empty output with exit 0 = zero findings. |
| Unpinned image | Status `partial("plugin image unpinned")` and a pin warning. Use `@sha256:` |
| `env` names not set | Status `partial("env not set, ...")` — the plugin ran, coverage may be lower |
| Failure | Missing/empty output (except exit-0 `lines`) -> `errored` with the container exit code and stderr tail. Invalid `plugin.toml` (unknown format, `user` not numeric, `env` entry not an identifier, missing `output` without `stdout`) -> skipped at load with a warning. |

Plugins marked `intrusive = true` (or `profile = "deep"`) run only on targets the scope file does not mark `prod`, like built-in intrusive checks. ReadyHai's own verified plugin pack lives in [`../plugins/official/`](../plugins/README.md).

**On-the-go setup** (v3.6.0): `readyhai tools pull --plugins DIR` is optional. At scan start the engine provisions the packs it is about to run — digest-pinned images that aren't in the local Docker store are pulled, pack cache dirs are created — and every action is reported as a `setup:` note in the run notes. Offline bundle mode skips provisioning. A failed pre-pull is never fatal: the plugin run still pulls on demand, and a missing image degrades to the usual `tool_failed`/partial status instead of failing the run.

## Settings (tool/plugin toggles)

`--settings <file>` (or `READYHAI_SETTINGS`) points at an operator-owned TOML file that switches integrations on or off per check, per glob, or per category. Start from [`../settings.example.toml`](../settings.example.toml). A file that fails to parse or validate is a hard error — a silently-ignored settings file must never flip an integration the operator meant to keep off. A scanned repo's own files are **never** consulted for settings.

```toml
[integrations]
tools = "auto"      # pinned-container tool checks (tri-state: auto | on | off)
plugins = "auto"    # plugin.* checks
intrusive = "auto"  # kill switch: auto | off only ("on" is rejected at load)

[[toggle]]
id = "plugin.crowdstrike.*"   # check id or glob; last matching glob wins
enabled = "off"
```

Resolution per check: exact `[[toggle]]` id > last matching glob > category switch > `auto`. `off` produces a normal `Skipped` status with a visible reason in the report — a toggle never hides coverage. `on` only protects a check from *settings*; the profile, scope-nonprod, `--no-tools` and Docker gates keep their authority. The precedence mirrors how tools like Trivy and Nuclei layer config (flag > env > file > defaults), same as the rest of ReadyHai: `--settings` > `READYHAI_SETTINGS` > none. Design choices follow verified OSS precedents: tri-state mirrors Wazuh's `<disabled>` wodle switch (auto answers "why didn't it run"); the kill-switch-that-can-only-narrow mirrors github-mcp-server's `--read-only` beating explicit `--tools`; per-file-not-per-flag selectors with hard-fail on an unparseable file follow Trivy's `trivy.yaml`; opaque plugin option pass-through follows DefectDojo's `Tool_Configuration.extras`.

The same file carries the vulnerability-database section:

```toml
[vulndb]
enabled = true    # scans record warn/fail findings into the DB (default true)
# path = "/var/lib/readyhai/vulns/vulns.jsonl"   # default <data>/vulns/vulns.jsonl
```

`enabled = false` stops recording; existing rows and `readyhai vulns` keep working. An empty/whitespace `path` is rejected at load like any other bad setting. `GET`/`PUT /api/settings` expose the same two fields (`effective.vulndb`); an absent `vulndb` in a `PUT` body carries the stored values over, `path: null` clears the override.

The same file carries the AI-agent testing section (mirrors `[exploits]`; `GET`/`PUT /api/settings` expose it as `effective.ai_agent`, an absent section in a `PUT` body carries the stored values over):

```toml
[ai_agent]
enabled = false    # `readyhai ai-audit <url>` refuses until true; repo analysis is never gated
max_probes = 10    # canary GET requests per run (1..100)
```

The same file carries the toolbox and agent-extension sections (`GET`/`PUT /api/settings`
expose them as `effective.toolbox` / `effective.agents`, an absent section in a `PUT`
body carries the stored values over, `data_dir: null` clears the override):

```toml
[toolbox]
enabled = true                # off: `readyhai toolbox` refuses, /api/toolbox/* answers 409
max_size_mb = 2048            # per-install checkout cap (16..32768); oversized clones are deleted
allow_custom_sources = true   # off: sources/add and `toolbox add-source` refuse
# data_dir = "/srv/readyhai/toolbox"   # default <data>/toolbox

[agents]
extra_dirs = []               # dirs scanned for *.agent.md (listed only, never executed)
```

The toolbox is inert metadata until an explicit per-tool install: installs are
depth-1 pinned `git clone`s under `<data>/toolbox/repos/<id>` with submodules/hooks/
symlinks disabled; ReadyHai never builds, chmods, or executes an installed tool.
Details: [src/toolbox/README.md](../src/toolbox/README.md).

The same file carries the adaptive concurrency governor (`readyhai scan --batch`,
`readyhai worker`, and every scan's check loop — code: [`../src/engine/governor.rs`](../src/engine/governor.rs)
for details). A zero cap is refused at load (a cap of 0 admits nothing, which is a
deadlock, not a limit), as is any non-finite or over-limit value:
a silently-ignored `[runtime]` section would silently restore the unlimited behaviour it
exists to prevent.

```toml
[runtime]
enabled = true                    # false (or READYHAI_GOVERNOR=off) = behaves as if absent
max_concurrent_checks = 1         # 1..=64; 1 = serial (historic default)
max_concurrent_scans = 1          # 1..=64; bounds `scan --batch` / `worker`, not the API queues
pressure_threshold = 2.0          # load avg per CPU above which NEW scans wait (0 = off)
min_available_mem_fraction = 0.05 # wait below this free-RAM fraction (0 = off)
pressure_poll_ms = 1000           # 100..=60000
```

Work that cannot be admitted waits in the queue; the counters and pressure samples are readable live at `GET /api/runtime/stats`. Editing `[runtime]` in the settings file takes effect on the next scan start (the engine re-reads settings and calls `governor::configure` as a run begins), so a running `serve` picks a raised cap up without a restart. `[runtime]` is **not** exposed through `GET`/`PUT /api/settings` — the governor is host-capacity policy, not a per-check toggle, so it stays file- and env-only. `READYHAI_WORKERS` (1..=16, default 1) is the separate knob for concurrent `/runs` scans inside `serve`.

## Vulnerability database (vulndb)

One local JSONL file — `<data>/vulns/vulns.jsonl`, or `[vulndb] path` — holds every warn/fail finding ReadyHai has recorded across all targets, so triage isn't redone scan after scan. After a scan (any target kind) finishes, findings with status warn/fail are appended: one row per `target + kind + rule + resource`, keyed by a 24-hex-char **fingerprint** (SHA-256 prefix). Re-observing a finding bumps `occurrences` and `last_seen` instead of duplicating the row. The run notes say what happened: `vulndb: N finding(s) recorded in <path> (X new, Y seen again)`. Recording is on by default and never changes a verdict or exit code; the file lives in the data dir, is capped at 10 MB (a rewrite beyond the cap is refused with a note), and needs no database server.

Each row carries `fingerprint, target, target_key, kind, rule, title, severity, resource, first_seen, last_seen, occurrences, status, message`. Statuses are `open`, `accepted`, `forgotten`:

- `accepted` and `forgotten` survive re-observation — the counters move, the decision stands. An `accepted` finding re-recorded at a *different severity* falls back to `open` (a High that became Critical is a new decision).
- Setting `open` again is allowed (re-open) from CLI, API or UI.

```bash
readyhai vulns                                  # open findings (table)
readyhai vulns --json                           # machine-readable
readyhai vulns --status accepted --target https://staging.example.com
readyhai vulns --all                            # no status filter
readyhai vulns accept 4f2a91c7d3                # 6+ chars, unique prefix is enough
readyhai vulns forget 4f2a91c7d3
```

`readyhai vulns` reads only the file — no scan, no Docker, no network. The columns are `FINGERPRINT SEVERITY CHECK TARGET SEEN STATUS RULE/RESOURCE`. The same rows are served by `GET /api/vulns` and triaged by `POST /api/vulns/{fingerprint}` ([api.md](api.md)), and the web **Vulns** view renders them.

## WireGuard config audit (`wireguard`)

A built-in repo check (v3.6.0) that reads `*.conf` / `*.wgconfig` files in the repo — no container. A file is only parsed as WireGuard when it has an `[Interface]` or `[Peer]` section *and* a WireGuard directive (`PrivateKey`, `AllowedIPs`, `Endpoint`, …), so an unrelated `nginx.conf` is left alone. Findings never echo key material: values are redacted to length/shape, and keys are compared by value, not printed.

| Rule | Severity | Detection |
|---|---|---|
| `wireguard.private-key-committed` | high | `PrivateKey=` / `PresharedKey=` value committed to the repo (redacted in the finding) |
| `wireguard.key-reuse` | medium | the same key value used by more than one peer or file (identity collision / blast radius) |
| `wireguard.allowed-ips-overreach` | medium | `AllowedIPs = 0.0.0.0/0` or `::/0` — full-tunnel default route on a peer |
| `wireguard.weak-key-material` | medium | key material that isn't 32 bytes of base64, or all-zero |
| `wireguard.listen-port-conflict` | medium | the same `ListenPort` on more than one `[Interface]` in the tree |
| `wireguard.missing-address` | medium | `[Interface]` without `Address=` (tunnel comes up unroutable) |
| `wireguard.no-keepalive` | low | a peer with `Endpoint=` and no `PersistentKeepalive` (NAT drops the mapping) |

It runs as a quick-profile repo check, so it's part of a plain `readyhai scan .`; it appears as the `wireguard` check and is togglable like any other check.

## RBAC (rbac.toml)

`readyhai serve` runs with role-based access control when a key file exists. Start from [`../rbac.example.toml`](../rbac.example.toml) and point `READYHAI_RBAC_FILE` at it. The toggle is tri-state: `READYHAI_RBAC=on|off|auto` (env wins), then `[rbac] enabled` in the file, then `auto` = ON when the file exists, OFF otherwise. With RBAC **off** the server behaves exactly as it always has: one `READYHAI_TOKEN` bearer, full access. With RBAC **on**, every bearer token is resolved against `[[key]]` entries (plaintext `key` or `key_sha256 = "sha256:<64 hex>"`; keys are hashed in memory and compared in constant time) and authorized per route:

| Role | May |
|---|---|
| `viewer` | `GET`/`HEAD` anywhere (dashboards, read-only integrations) |
| `operator` | + trigger scans and agent runs, cancel, network lab, evals |
| `admin` | + approve/reject, `fix`, memory-accept, delete runs — governance |
| `worker` | Distributed `readyhai worker` processes ONLY: the hub's claim/renew/complete/fail routes, nothing else — not even a read ([distributed.md](distributed.md)) |

Any write route not explicitly classified is treated Admin-only (fail closed). The legacy `READYHAI_TOKEN` remains a break-glass `admin` unless `READYHAI_RBAC_BOOT_ADMIN=0` — set that in real deployments once your first named key works. `READYHAI_RBAC=on` without a key file, or with a key file that has no entries, is a boot error: the server refuses to start a lockbox nobody can open. `GET /api/whoami` reports the caller's name, role and resolved permissions. The role model is deliberately minimal (DefectDojo/Opsgenie-style tiered roles rather than per-permission strings) because every ReadyHai action already falls into read / operate / govern.


## Environment variables

**Server and data**

| Variable | Used by | Meaning |
|---|---|---|
| `READYHAI_DATA` | all | Data directory (runs, baselines, cache, agent runs, memory). Default `$XDG_DATA_HOME/readyhai`, else `~/.local/share/readyhai`. The image sets `/data`. |
| `READYHAI_DATA_VOLUME` | container mode | Name of the Docker volume mounted at the data dir. When set, tool containers mount `/src`, `/out`, `/cache` by **volume subpath** instead of bind mounts. Compose sets `readyhai_data`. |
| `READYHAI_TOKEN` | `serve`, frontend container | Bearer token for the REST API; at least 16 printable ASCII characters or `serve` refuses to start (exit 3). The frontend container attaches it server-side when the browser sent no `Authorization` header. |
| `READYHAI_PRINCIPAL` | `serve` | Name recorded on sign-offs (`[A-Za-z0-9._@:-]`, at most 64, default `api-token`). |
| `READYHAI_ALLOWED_ROOTS` | `serve`, `mcp` | Colon-separated directories that repo paths, APKs and the agent's `repo` must be under. MCP defaults to the current directory if unset; REST with none configured refuses paths. Compose sets `/targets`. |
| `READYHAI_RUN_TIMEOUT_SECS` | `serve` | Wall-clock deadline of one scan run (default 3600, clamped to 60 to 86400). Late checks are skipped and the run ends as `error`. |
| `READYHAI_PLUGINS` | `scan`, `qa`, `checks`, `serve`, `mcp` | Plugin directory. |
| `READYHAI_SETTINGS` | `scan`, `qa` | Operator settings file (tool/plugin toggles); `--settings` wins. See "Settings" above. |
| `READYHAI_RBAC` | `serve` | RBAC toggle `on\|off\|auto`; auto = on when a key file exists. See "RBAC" above. |
| `READYHAI_RBAC_FILE` | `serve` | Path to `rbac.toml` (per-key roles). Existence under `auto` decides the default toggle. |
| `READYHAI_RBAC_BOOT_ADMIN` | `serve` | `0` removes the legacy token's break-glass admin while RBAC is on. |
| `READYHAI_TOOLS_LOCK` | all tool runs | Path to a lock file overriding the embedded one. |
| `READYHAI_GIT_TIMEOUT_SECS` | git clones, `agent --diff-base` | Wall-clock limit of a `git clone` (default 300, 10 to 3600, never longer than the run deadline) and of the agent's `git diff` (default 60, 5 to 3600). |
| `READYHAI_CONNECT_TIMEOUT_MS` | scan-side HTTP (web fetch, discovery, QA API, agent, LLM) | How long a request waits for a connection (TCP connect **and** TLS handshake) before it is called unreachable (default 5000, 100 to 30000). It never shortens how long an already-connected server may take to answer, so timing-based checks (`qa.api.slow_response`, time-delay blind SQLi) are unaffected. A target that accepts the socket and then goes silent is given up on in this window instead of holding the run open to its deadline. |
| `READYHAI_PUBLIC_IP`, `READYHAI_EGRESS_IP` | network lab, agent | Egress IP to report instead of asking public IP-echo services (api.ipify.org, checkip.amazonaws.com, icanhazip.com, ifconfig.me). |

**Governor and distributed worker**

| Variable | Used by | Meaning |
|---|---|---|
| `READYHAI_GOVERNOR` | every scan, `scan --batch`, `worker` | `off`/`0`/`false`: the `[runtime]` governor admits everything immediately — the "the governor is making my scans wait" escape hatch, independent of the settings file. |
| `READYHAI_WORKERS` | `serve` | Concurrent `/runs` scans inside the server (1..=16, default 1). Separate from `[runtime] max_concurrent_scans`, which bounds `scan --batch`/`worker`. |
| `READYHAI_HUB` | `worker` | Hub base URL, the `--hub` fallback (e.g. `https://hub.internal:8787`). |
| `READYHAI_WORKER` | `worker` | This worker's id on the hub, the `--name` fallback (default `worker-1`). |
| `READYHAI_WORKER_TOKEN` | `worker` | Hub bearer token (`worker` role under RBAC); falls back to `READYHAI_TOKEN`. Env-only — it never appears in argv or job payloads. |

Details: [distributed.md](distributed.md).

**Scope and MCP**

| Variable | Used by | Meaning |
|---|---|---|
| `READYHAI_SCOPE` | `scan`, `qa`, `agent`, `serve`, `mcp` | Path to `scope.toml` (also the `--scope` fallback). Set but missing, a directory, unreadable or invalid is an error (`serve` will not start); blank counts as unset. Compose sets `/config/scope.toml` and mounts your `./scope.toml` there. |
| `READYHAI_MCP_ALLOW_DEEP` | `mcp` | `1` allows `profile: deep` for `readyhai_scan` over MCP. |
| `READYHAI_MCP_ALLOW_WRITES` | `mcp` | `1` allows `readyhai_agent_swarm` to run with `dry_run: false` (state-changing requests). Without it MCP swarms are dry runs; with it the target must still not be listed `prod`. |

**Agent**

| Variable | Used by | Meaning |
|---|---|---|
| `READYHAI_VERIFY_K` | `agent`, REST, MCP, `eval` | Replays of every failed case before it becomes a defect. Default 2, at most 5, `0` turns the verifier off (failures then count as found; the ledger says so). |
| `READYHAI_OAST_BIND` | `agent` (`oast.rs`) | Loopback address:port for the in-process OAST callback collector (default `127.0.0.1:0`). |
| `READYHAI_OAST_URL` | `agent` (`oast.rs`, `pipeline/stages.rs`) | Optional externally reachable callback base URL advertised in `__OAST_URL__` probes when the target runs in another network namespace (for example `http://host.docker.internal:<port>`). It is also what makes the loop's `requires_oob` skills eligible for a non-loopback target: without it, a remote target's out-of-band angles are reported as never attempted rather than tested-and-clear. Set together with `READYHAI_OAST_SECRET`, it selects a *poll* channel instead: the scan attaches to that collector and reads hits back. |
| `READYHAI_OAST_SECRET` | `agent` (`oast.rs`) | Credential the standalone collector (`readyhai oast serve`) requires to report callbacks. With `READYHAI_OAST_URL` set, blind probes correlate through that collector and the scan polls it, so a target on another host can be tested for blind SSRF/XXE/RCE. Under 16 characters, or set with no URL, it is reported as unusable rather than ignored, because a channel anyone can read would let any observer of a payload invent a confirmed SSRF. Protocol and threat model: [docs/oast.md](oast.md). |
| `READYHAI_SKILLS_DIR` | `agent` (`exploit/skills.rs`) | Directory of `<id>/SKILL.md` playbooks merged with the build-time pack; a same-id file replaces the shipped skill. Default `agent-skills` under the working directory; a missing directory is not an error. |
| `READYHAI_EXPLOIT_LOOP` | `agent` (`pipeline`) | `off`/`0`/`false`/`no` disables the skill-driven exploitation loop stage (default on). |
| `READYHAI_ENVIRONMENT` | `agent` (`exploit/policy.rs`) | Operator's statement about the target for the exploitation gates: `staging`/`stage`/`qa`/`test`/`testing`/`dev`/`develop`/`development`/`sandbox`/`lab`/`nonprod`/`non-prod`/`nonproduction` allow writes (subject to the flags below); `production`/`prod`/`live` veto them. Anything else, including unset (`unknown`), is classified from `scope.toml` and the host name. |
| `READYHAI_ALLOW_MUTATING_SKILLS` | `agent` (`exploit/policy.rs`) | `1`/`true`/`yes`/`on` enables `risk: mutating` exploitation skills (the skill selector applies the resulting permission). Still off on a production-classified target and in `--dry-run`; a mutating skill declaring `cleanup_required: false` is always refused. |
| `READYHAI_ALLOW_RISKY_SKILLS` | `agent` (`exploit/policy.rs`) | `1`/`true`/`yes`/`on` enables `risk: risky` skills (availability impact) on a non-production target. Independent of the mutating flag. |
| `READYHAI_AGENT_BROWSER` | `agent` (`browser_sec.rs`) | Set to `off` (also `0`, `false`, `no`, `none`) to disable Playwright `BrowserSecurity` DOM/client-side checks in `standard`/`deep` runs. |
| `READYHAI_AGENT_XHR` | `agent` (`discover/xhr.rs`) | Set to `off` to disable headless Playwright XHR discovery on SPAs. |
| `READYHAI_AGENT_WORKERS` | `agent`, REST, MCP | Area worker threads of the lead (`auth`, `contract`, `state`, `ui`). Default 4, at most 8, `1` runs the areas one after another with the same results. The per-host rate is shared by all workers. See [architecture.md](architecture.md#lead-and-area-workers-srcagentleadrs). |
| `READYHAI_AGENT_MEMORY` | `agent`, REST, MCP | `off` (also `0`, `false`, `no`, `none`) turns the per-target memory off for the process: runs plan from the profile alone, read no memory and write none, and the report has no "Since last run". Anything else: on. `readyhai agent-memory ...` and `/api/agent/memory` work either way. See [architecture.md](architecture.md#per-target-memory-srcagentmemoryrs). |
| `READYHAI_AGENT_MAX_STEPS`, `_MAX_REQUESTS`, `_MAX_SECONDS`, `_RATE_PER_HOST`, `_MAX_LLM_CALLS` | `agent`, REST, MCP | Run budget defaults, see "Agent run budget" below. `--max-steps` and the request's `max_steps` override the first. |
| `RH_<ROLE>_TOKEN` | `agent`, `qa` | Test credentials: the token of role `<ROLE>` (the role name upper-cased, non-alphanumerics become `_`). The agent acts as `RH_USER_TOKEN`, else `RH_ALICE_TOKEN`, else the first role whose name does not look privileged; stateful chains use alice and bob; an admin token is never picked to probe with. Read only from the environment, attached only to requests for the run's own target (scheme, host and port equal), never written to reports, curls or memory. Without a credential, secured operations are probed without one and a note says so. |
| `READYHAI_CONTEXT_INDEX` | `agent --diff-base` | Directory of a context-retriever index (`manifest.json` + `chunks.jsonl`). Default `<repo>/.readyhai/context-index`. |
| `READYHAI_CONTEXT_RETRIEVER` | `agent --diff-base` | Command to run instead of `python3 -m runners.context_retriever.main`. |
| `READYHAI_CONTEXT_TIMEOUT_SECS` | `agent --diff-base` | Retriever timeout (default 60, 5 to 300). |
| `READYHAI_HOME` | `agent --diff-base` | Checkout that holds `runners/context_retriever` when readyhai is not run from it. |

**LLM** (optional; used by `qa` enrichment and the agent; without a reachable endpoint everything runs deterministically)

| Variable | Used by | Meaning |
|---|---|---|
| `READYHAI_LLM_URL` | `qa`, `agent` | Base URL of the endpoint, for **any** provider: an OpenAI-compatible server (vLLM, Ollama, LiteLLM, llama.cpp, a gateway; `.../v1`) or, with `READYHAI_LLM_PROVIDER=anthropic`, an Anthropic-compatible one. It replaces the provider's built-in base. Plain `scheme://host[:port]/path`: credentials in the URL, a query string or a fragment are refused (use the key variable). With no provider set, the URL alone selects the generic OpenAI-compatible provider (`vllm`). No built-in address. |
| `READYHAI_VLLM_URL` | `qa`, `agent` | **Deprecated** alias of `READYHAI_LLM_URL`, read only when that is unset and only for the generic provider. |
| `READYHAI_MAX_OPS` | `qa`, `agent` | Most OpenAPI operations planned per run (default `2000`, ceiling `10000`). Operations past it are reported as untested in coverage, never passed. |
| `READYHAI_INJECTION_PROBES` | `agent` | Most injection probes sent per run (`attack-data` payload pack and built-in probes together; default `12` at `standard`, `28` at `deep`, ceiling `120`). This is what limits how much of a payload pack reaches a target, so raising it trades requests for injection depth; it does not widen *which* parameters are probed. A value that is not a positive integer keeps the default and the run says so; probes past the cap are reported as not covered. |
| `READYHAI_MAX_CUSTOM_INSTRUCTIONS_BYTES` | `serve`, `agent` | Maximum bytes for custom operator instructions/directives (default `32768` [32 KB], clamped between `4096` and `131072`). |
| `READYHAI_LLM_PROVIDER` | `qa`, `agent` | `vllm` (default; also spelled `openai-compatible` or `custom`), `ollama`, or cloud `openai`, `anthropic`, `openrouter`. |
| `READYHAI_LLM_API_KEY` | `qa`, `agent` | Key for any provider; wins over the provider's own variable below, and is optional for local servers. Sent as `Authorization: Bearer` (OpenAI-compatible) or `x-api-key` (Anthropic). Never logged, printed, put in a report or an error. |
| `READYHAI_LLM_MODEL` | `qa`, `agent` | Model, or a comma-separated list (`READYHAI_LLM_MODELS` is an alias, read when this is unset). The first is primary; when a call to it fails (an error after its retries, a non-success status, an empty answer) the next one is tried, in order, within the same call. If every model fails the error names them all. Defaults per provider: `qwen3.8-flash-next` (vllm), `qwen2.5-coder` (ollama), `gpt-4.1`, `claude-sonnet-5-5`, `anthropic/claude-sonnet-5-5`. |
| `READYHAI_LLM_ALLOW_CLOUD` | `qa`, `agent` | `1` / `true` required to send findings off-box: for cloud providers, **and** when `READYHAI_LLM_URL` points a local provider at a public host. Otherwise the config is refused with a message saying so. Not public: loopback, private (RFC 1918), link-local, unique-local and `100.64.0.0/10` addresses; `.local`, `.lan`, `.internal` (so `host.docker.internal`), `.localhost` and `.home.arpa` names; single-label names (`localhost`, `gpu-box`). Names are judged by spelling, never resolved. |
| `READYHAI_LLM_TIMEOUT_SECS` | `qa`, `agent` | One fixed per-call timeout in whole seconds (1 to 3600). Unset or empty: each call gets `clamp(20 + max_tokens / 40, 30, 300)` seconds, so a 2k-token summary gets about 70 s and a 35k-token reasoning call 300 s. A call that times out is **not** repeated as it was: it is sent again with half the `max_tokens` (floor 1024) and no `reasoning_effort`, at most twice, and then the next model in `READYHAI_LLM_MODEL` is tried; a 5xx is retried once, then the next model; 429 honours `Retry-After`. The agent also sends one 1-token completion at the start of a run: its latency is shown in the run's LLM status, and an answer slower than 10 s (or none in time) caps the planner's thinking at the High tier (8192 tokens) with a run note. Gate and triage calls never reason (2048 tokens). |
| `READYHAI_VL_URL` | `qa --vl-ui` | Base URL of the **vision-language** endpoint that rates UI screenshots (same URL rules and the same cloud guard as `READYHAI_LLM_URL`). Falls back to `READYHAI_LLM_URL`; with neither, `--vl-ui` records that the rating was skipped and no score is reported. |
| `READYHAI_VL_MODEL` | `qa --vl-ui` | Vision model to rate with (default `qwen3-vl-8b`). A comma list works as it does for `READYHAI_LLM_MODEL`. |
| `READYHAI_VL_API_KEY` | `qa --vl-ui` | Key for the vision endpoint; falls back to `READYHAI_LLM_API_KEY`. Never logged nor reported. |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY` | `qa`, `agent` | Provider keys, read only when that provider is selected and `READYHAI_LLM_API_KEY` is unset. |

Empty values count as unset, so an `.env` file can list every name. `GET /api/agent/status` shows the primary `model`, the full `configured_models` list and whether a key is set (`api_key_configured`), never the key.

See [offline.md](offline.md#lan-llm-mode).

**QA, scanners and offline**

| Variable | Used by | Meaning |
|---|---|---|
| `READYHAI_ROLES` | `qa` | roles.toml path (fallback for `--roles`). |
| `READYHAI_LICENSE_DENY` | `qa.release.licenses` | Extra denied licences, comma separated (added to `[license] deny`). |
| `READYHAI_PLAYWRIGHT_IMAGE` | `qa.ui`, `tool.playwright`, PDF | Runner image. Else the local `readyhai/playwright-runner:local`, else `ghcr.io/deziss/readyhai-playwright-runner:latest`. |
| `READYHAI_UI_BROWSERS` | `qa.ui` | Comma-separated engines for the UI cross-browser matrix: `chromium`, `firefox`, `webkit` (aliases `chrome`). Overrides the profile default (`Deep` = all three, otherwise Chromium only). `--browsers` wins over this variable, which is read only when the flag is absent. Every engine re-visits every page, so it multiplies the load on the target. Unknown names are reported and ignored. |
| `READYHAI_CDP_URL` | `qa.ui` | `http://host:port` DevTools endpoint of an already-running Chromium-family browser to drive instead of launching one (`--remote-debugging-port=9222`). A localhost port is rewritten to the Docker host gateway. Playwright traces are unavailable while attached; the browser is left open. Lighthouse never uses this browser (see `READYHAI_LIGHTHOUSE`). |
| `READYHAI_USE_USER_BROWSER` | `qa.ui` | `1`/`true`/`yes`/`on`: find a browser you already started instead of only using an explicit `READYHAI_CDP_URL`. With it set, ReadyHai reads each candidate profile's `DevToolsActivePort` file and then probes `GET /json/version` on localhost only (the conventional debug ports plus `READYHAI_CDP_PORTS`, 300 ms timeout each). Off by default, so scanning a third-party site never silently runs inside your logged-in browser. The report names which browser answered. See [Reusing your own browser](#reusing-your-own-browser-qaui). |
| `READYHAI_CDP_PORTS` | `qa.ui` | Extra localhost ports to probe for a DevTools endpoint, comma/space separated (the conventional `9222,9223,9229,9333` are always probed first). Numbers outside 1024–29999, and `80`/`443`/`8080`/`8443`, are dropped: a typo can never point the probe at a real service. |
| `READYHAI_CDP_USER_DIRS` | `qa` (`qa.ui`) | Extra Chromium `--user-data-dir` directories to look for a `DevToolsActivePort` file in (`:`-separated on Unix, `;` on Windows). Only that one file is read — never the profile database, cookies or history. |
| `READYHAI_LIGHTHOUSE` | `qa.ui` | Lighthouse lab audit of key routes. On by default from the Standard profile up, off below it: `0` turns it off, `1` forces it on for Quick. **A value pinned here wins over `--lighthouse` either way** — the flag can only decide when this variable is unset or unparseable, because this is the kill-switch. When the audit is skipped either way, the note says which knob skipped it. It runs as a second container invocation on a Chrome Lighthouse launches itself — CPU throttling needs a browser it started, and an attached profile would measure that profile's extensions instead of the product — and it reloads each page several times, so it costs extra minutes. When off, the note says performance, best practices and SEO are untested, not passing. See [qa.md](qa.md#ui-testing-srcqairs--runnersplaywrightqamjs). |
| `READYHAI_LH_MIN_PERF`, `READYHAI_LH_MIN_A11Y`, `READYHAI_LH_MIN_BP`, `READYHAI_LH_MIN_SEO` | `qa.ui` | Lighthouse category score bars, in that order (default `0.80`, `0.90`, `0.80`, `0.80`). `0.8`, `80` and `80%` all mean 80%. Unparseable or out-of-range input keeps the default on purpose, so a typo in the environment cannot silently switch an audit off. |
| `READYHAI_LH_MAX_PAGES` | `qa.ui` | Routes Lighthouse audits per run: the site root plus discovered pages (default 3, hard cap 10). Pages past the cap are noted as untested, not audited. |
| `READYHAI_LH_DESKTOP` | `qa.ui` | `1` audits with desktop emulation instead of Lighthouse's throttled mobile profile. Those scores are then not comparable to Lighthouse mobile numbers, and the report says so. |
| `READYHAI_LH_THROTTLED` | `qa.ui` | `0` measures without Lighthouse's network/CPU emulation, i.e. on the connection of the machine running the container. The report states which mode produced the numbers. |
| `READYHAI_LH_A11Y_ONLY` | `qa.ui` | `1` audits the accessibility category only (much cheaper). Performance, best-practices, SEO and Core Web Vitals are then not measured at all: those findings are absent rather than passing, their metric fields absent rather than zero, and the report says they were not measured. |
| `READYHAI_GITHUB_TOKEN` | `tool.scorecard` | GitHub token for OpenSSF Scorecard (passed to the container by name as `GITHUB_AUTH_TOKEN`). Without it the check is skipped. |
| `READYHAI_OFFLINE` | all | `1`/`true`: no pulls, no DB updates, no `bundle export`; the LAN LLM still works (mode `offline+lan-llm`). |
| `READYHAI_BUNDLE_TOOLS` | `bundle export` | Comma-separated tool names to restrict the bundle. |

**Eval**

| Variable | Used by | Meaning |
|---|---|---|
| `READYHAI_EVAL_PYTHON` | `eval` | Python used for the fixture servers (default `python3`). |
| `READYHAI_EVAL_KEEP` | `eval` | Set to keep the per-run data directories (their parent is printed). |
| `EVAL_SUITES`, `EVAL_K`, `EVAL_OUT` | the ignored `live_eval` test | Suites, k and output directory of `cargo test eval::tests::live_eval -- --ignored`. |

`eval` sets `READYHAI_DATA`, `READYHAI_SCOPE`, `READYHAI_OFFLINE=1` for each run and unsets the LLM, plugin, roles and agent-budget variables (`READYHAI_AGENT_WORKERS` and `READYHAI_AGENT_MEMORY` included) so the host's setup cannot change a score.

**Compose, frontend and system**

| Variable | Used by | Meaning |
|---|---|---|
| `READYHAI_IMAGE`, `READYHAI_FRONTEND_IMAGE` | compose | Image overrides (`ghcr.io/deziss/readyhai:latest`, `ghcr.io/deziss/readyhai-frontend:latest`). |
| `READYHAI_PORT`, `FRONTEND_PORT` | compose | Loopback ports (default 8080 and 3000). |
| `TARGETS_DIR`, `SCOPE_FILE` | compose | Host directory mounted at `/targets` (default `./targets`) and the scope file mounted at `/config/scope.toml` (default `./scope.toml`). |
| `READYHAI_BACKEND_URL`, `PORT` | frontend | Backend URL (default `http://127.0.0.1:8080`, compose sets `http://readyhai:8080`) and the UI port (3000). |
| `DOCKER_HOST` | docker CLI | Standard docker CLI variable; compose points it at the socket proxy. |
| `SSH_AUTH_SOCK` | host scans | ssh-agent socket. Server mode requires either it or `--key` for `ssh://` targets. |
| `XDG_DATA_HOME`, `HOME` | data dir | Default data location. |

Tool containers receive **no** environment from the host. The runner passes only `HOME=/tmp` plus tool-specific variables it sets itself (for example `GRYPE_DB_AUTO_UPDATE=false`, `GRYPE_DB_CACHE_DIR=/cache/grype`, `SYFT_CHECK_FOR_APP_UPDATE=false`, `CKV_IGNORE_HIDDEN_DIRECTORIES=true`, `PLAYWRIGHT_BROWSERS_PATH`); a secret such as the GitHub token is passed by name so its value never appears in `ps`.

The context-retriever runner (`runners/context_retriever`, Python) has its own variables: `READYHAI_EMBEDDING_BACKEND` (`ollama` default, `vllm`, `huggingface`), `READYHAI_EMBEDDING_MODEL`, `READYHAI_EMBEDDING_API_KEY`, `READYHAI_DEVICE` (`cpu` default), plus `READYHAI_LLM_URL` (the deprecated `READYHAI_VLLM_URL` still works), `READYHAI_LLM_API_KEY` and `READYHAI_LLM_MODEL` (a comma list: the first is used, the rest are fallbacks) for synthesis and the `vllm` embedding backend. See its README.

### Agent run budget

A run is bounded by a `RunBudget`: steps (executed cases), requests (every HTTP request including discovery, replays and cleanup), wall clock, per-host rate and LLM calls. Defaults come from code and the variables above:

| Limit | Default | Variable |
|---|---|---|
| steps | 60 (the CLI passes `--max-steps`, default 5; MCP 15; REST and the Studio as requested, clamped to 1..=50) | `READYHAI_AGENT_MAX_STEPS` |
| requests | 600 | `READYHAI_AGENT_MAX_REQUESTS` |
| wall clock | 900 s | `READYHAI_AGENT_MAX_SECONDS` |
| requests per second per host | 10 | `READYHAI_AGENT_RATE_PER_HOST` (`0` disables pacing) |
| LLM calls | 20 | `READYHAI_AGENT_MAX_LLM_CALLS` |

The lead divides these into per-area slices; the rate limit stays global. A limit that binds ends the run early, records why (`stopped`) and marks the unrun cases SKIPPED, which lowers coverage.

## QA configuration

### Reusing your own browser (`qa.ui`)
The UI pass normally launches throwaway headless browsers inside the runner container. Attaching to
a Chromium-family browser **you** started instead costs the target fewer connections (one warm
browser instead of up to three headless ones), costs the machine no second browser, and is the only
way a run sees a real profile's console output, blocked requests and timings.

Set `READYHAI_USE_USER_BROWSER=1`, or name the endpoint outright with `READYHAI_CDP_URL` (which
always wins and never needs the scan). Then start the browser with a **dedicated profile**:

```bash
# Linux
google-chrome --remote-debugging-port=9222 --user-data-dir="$HOME/.readyhai-cdp"
# macOS
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --remote-debugging-port=9222 --user-data-dir="$HOME/.readyhai-cdp"
# Windows (PowerShell)
& "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir="$env:LOCALAPPDATA\readyhai-cdp"
```

Why the dedicated profile matters: a DevTools endpoint grants full control of that browser, so a
scan of somebody else's site must not run inside your logged-in session. ReadyHai therefore:

* never reads the profile database, cookies or history (only the one-line `DevToolsActivePort` file);
* sends no cookie, header or credential to the endpoint — a probe is one bare `GET /json/version`;
* never contacts a remote host on its own: detection is localhost-only, and a non-local endpoint is
  possible solely by typing `READYHAI_CDP_URL` yourself;
* will not reuse a browser from an ordinary daily-use profile without saying so — if the endpoint it
  found belongs to a stock profile directory, the report note states that the pass may have run
  inside your logged-in session.

Because it is a warm, un-throttled, extension-carrying browser, its LCP/FCP/TBT numbers are **not**
comparable with the Lighthouse lab audit, which deliberately runs in a Chrome of its own under CPU
throttling. The report states which browser answered and that it was yours. Metrics that browser
cannot produce are reported as not measured, never as 0. Firefox and WebKit still come from the
runner image: they expose no CDP endpoint to attach to.

While attached, the browser opens the URL exactly as you typed it on the command line — an attached
browser sits next to you, where container-only hostnames do not resolve — and every page it crawls
is reported under that same address. On Linux there is one more hop to get right: a modern Chrome
answers its DevTools endpoint on `127.0.0.1` whatever you pass to `--remote-debugging-address`, and
it refuses requests that name it through a host which is not an IP or `localhost`, so the container's
`host.docker.internal` route never reaches it. Forward the port on the docker bridge *IP* and name
that instead (`ip -4 addr show docker0` for the address):

```bash
socat TCP-LISTEN:9223,fork,bind=172.23.0.1,reuseaddr TCP:127.0.0.1:9222 &
READYHAI_CDP_URL=http://172.23.0.1:9223 readyhai qa http://localhost:3000
```

If the endpoint cannot be reached, the UI section says so and names the two causes; nothing is
reported as crawled. Windows and macOS normally need neither step. Details: [qa.md](qa.md#ui-testing-srcqairs--runnersplaywrightqamjs).

### roles.toml
Test accounts for `readyhai qa --roles` (or `READYHAI_ROLES`). Keep it outside the target repo, `chmod 600`. Per `[[role]]`: `name` (`[A-Za-z0-9_-]`, unique), `auth` (`bearer|basic|header|cookie|none`), `token_env`, `header_name` (default `X-API-Key`), `username_env`/`password_env`, `storage_state` (path relative to roles.toml), `allow`/`deny` glob lists. Values are env-var **names**; secrets are read at request time. Schema and example: [qa.md](qa.md#rolestoml).

### `[license]` in readyhai.toml
```toml
[license]
deny = ["AGPL-3.0*", "GPL-3.0*"]
```
`READYHAI_LICENSE_DENY` (comma separated) is added to the list. Used by `qa.release.licenses`.

### scope.toml perf and resilience
```toml
[[hosts]]
host = "app.nonprod.example"
env  = "nonprod"
[hosts.perf]                 # k6 limits; hard caps 10 VUs / 120 s unless allow_heavy
vus = 8
duration_secs = 90
max_error_rate = 0.05
allow_heavy = false
[hosts.resilience]           # deep profile; only these compose services are paused
compose_project = "shop"
services = ["postgres", "redis"]
```
Defaults without `[hosts.perf]`: 5 VUs, 60 s, abort above 5% errors. Writes, load and fault injection run only on a nonprod host (a public host that is not listed `prod`, or an entry with `env = "nonprod"`); fault injection additionally needs the `[hosts.resilience]` allow-list.

Lock precedence: `READYHAI_TOOLS_LOCK` > `<data>/tools.lock.toml` > embedded. Lock entries may carry an image `id`, which is run by ID.

Data dir additions: `<data>/baselines/<key>.perf.json`, `<key>.perf.last.json`, `<data>/baselines/<key>/visual/*.png`, `<data>/index.jsonl`, `<data>/llm-cache/`, `<data>/bundles/`, `<data>/cache/endoflife.json`, `<data>/agent-runs/<run_id>/{report.json,evidence/,cleanup.json,report/}` (plus `<data>/agent-runs/.locks/`), `<data>/memory/<target_key>.json` (the agent's memory of a target; `<key>.json.corrupt-<run id>` is a file that failed its checks and was set aside).

### Agent memory

Nothing needs configuring: `readyhai agent`, `POST /api/agent/run` and `readyhai_agent_swarm` keep a memory per target under `<data>/memory/` unless `READYHAI_AGENT_MEMORY=off`. The target is the URL as given, reduced to scheme, host, port and path (`http://h:8080` and `http://h:8080/` are one target; a different path or port is another). Fixed limits (no setting): the last 50 runs, 90 days for a defect that is not seen again, 20 flaky outcomes per case class, 30 days of re-testing a fixed defect first, 8 MiB per file. Delete one target with `readyhai agent-memory forget <target>` or `DELETE /api/agent/memory?target=`; delete them all by removing `<data>/memory/`. Back up or move the directory like the rest of `<data>`; it holds endpoint templates and defect fingerprints, no response bodies, no credentials, no LLM text.
