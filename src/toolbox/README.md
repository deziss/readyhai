# Toolbox (`readyhai::toolbox`)

Registry + safe installer for curated third-party open-source pentest/exploitation
repositories. The registry is inert metadata; an install is a shallow pinned `git clone`
and nothing else. ReadyHai never builds, chmods, or executes an installed tool.

## Module Map

| File | Responsibility | Key Interfaces |
|---|---|---|
| [`registry.rs`](registry.rs) | Source model + input grammar | `ToolSource`, `SourceKind`, `valid_tool_id/valid_ref_name/valid_source_url` |
| [`catalog.rs`](catalog.rs) | Built-in curated catalog (verified URLs/pins/licenses) | `builtin_catalog()`, `find_builtin(id)` |
| [`state.rs`](state.rs) | `state.json`, toolbox root resolution, audit log | `ToolboxState`, `InstalledRecord`, `root()`, `all_sources()`, `audit()` |
| [`installer.rs`](installer.rs) | Hardened git clone / remove / ls-remote | `Installer::install/uninstall/check_update/ls_remote` |
| [`queue.rs`](queue.rs) | Background task queue (REST) + inline runner (CLI) | `TaskQueue`, `Task`, `enqueue_install`, `run_inline` |
| [`error.rs`](error.rs) | One taxonomy for CLI codes, HTTP statuses, audit | `ToolboxError` (`code()`, `exit_code()`) |
| [`mod.rs`](mod.rs) | Facade + source add/remove policy | `validate_custom_source`, `add_custom_source`, `remove_custom_source` |
| [`tests.rs`](tests.rs) | Integration tests on a local git fixture (`file://`) | no network, no production hooks |

## On-disk layout (`<data>/toolbox`, or `[toolbox] data_dir`)

- `state.json` — installed records + operator's custom sources (atomic writes)
- `repos/<id>/` — the only directory installs may create; the only one uninstalls may remove
- `tasks.json` — queue task log (survives restart; interrupted tasks report as failed)
- `audit.log` — one line per mutating operation; URLs credential-redacted, tokens never logged

## Safety rules (enforced in `installer.rs`, not by convention)

1. **Clone hardening**: `--depth 1 --no-recurse-submodules --branch <pin>`,
   `core.hooksPath=/dev/null`, `core.symlinks=false`, `credential.helper=`,
   `protocol.file.allow=never`, no terminal/ssh prompts (same flags as `engine::git`).
2. **Only two URL shapes reach git**: `https://github.com/<o>/<r>` and
   `https://gitlab.com/<o>/<r>` (a `#[cfg(test)]` constructor alone relaxes for `file://`).
3. **Size cap**: `[toolbox] max_size_mb` (default 2048); an oversized checkout is
   deleted and reported as `too_large`, never kept. Clones land in a staging dir first.
4. **Path containment**: ids are `[a-z0-9._-]` directory names; uninstalls re-verify
   canonical containment inside `repos/` before one `remove_dir_all` (a symlinked
   checkout cannot steer a deletion out).
5. **Never executes**: no build step, no `chmod +x`, no subprocess of repo content —
   the `cmd` field is a display hint only.
6. **Idempotence**: installing an existing checkout answers "already installed"
   (API: `409`), it never clobbers or re- clones.

## Surfaces

- CLI: `readyhai toolbox list|install <id>|uninstall <id>|update-check [id]|add-source|remove-source`,
  `readyhai agents list-extensions`. Bad input → exit 3 (plain `Err`), disabled → exit 1,
  git/disk failures → exit 1.
- REST: `src/serve/toolbox_api.rs` (contract documented in [`docs/api.md`](../../docs/api.md)).
  Enqueue + poll; the worker spawns only in `serve()`, so CLI runs the same task body inline.
- Exit/error mapping: `ToolboxError::exit_code()`; HTTP status mapping in `toolbox_api::bad`.

## Testing

```bash
cargo test --bin readyhai -- toolbox::          # unit + fixture integration
cargo test --bin readyhai -- serve::tests::toolbox_api   # REST contract
```

Catalog pin/license facts were verified against the remotes when added
(`git ls-remote` + each LICENSE file); "unknown" license means "the file does not say",
never "guessed".
