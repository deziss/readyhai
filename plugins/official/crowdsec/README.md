# CrowdSec — active decisions inventory

Reads the **live block/allow list** from your own running CrowdSec install
(`cscli decisions list -o raw`) and turns each active decision into a ReadyHai
finding. It is strictly read-only: it never starts the crowdsec agent, never
installs hubs/scenarios, never adds or removes decisions.

## What you get

One finding per active decision on the LAPI: who is blocked (`ban`,
`captcha`, `cs_redirect`) or allowed (`accept`), by which scenario, from which
source (CAPI / lists / agent), and when it expires. `ban`-like actions are
`medium` (a false-positive block is a real outage; worth reviewing),
`accept` entries are `info`. An empty list is a healthy empty result, not an
error.

## Requirements

A reachable **LAPI** (CrowdSec Local API), typically `http://host.docker.internal:8080`
if CrowdSec runs on the scan host (`host_gateway = true` is set, so that URL
works from inside the container).

## Environment (ReadyHai process env, e.g. ~/.config/readyhai/.env)

| Var | Meaning |
| --- | --- |
| `CROWDSEC_LAPI_URL` | LAPI base URL, e.g. `http://host.docker.internal:8080`. Unset ⇒ plugin reports nothing (exit 0, runner adds the missing-env note). |
| `CROWDSEC_LAPI_LOGIN` | Machine-user login (see below). |
| `CROWDSEC_LAPI_PASSWORD` | Machine-user password / bouncer key. |

Create a low-privilege machine user on the LAPI server (verified on this
v1.8.2 cscli — `lapi` has only register/context/status, users live in `machines`):

```bash
cscli machines add readyhai-read --password '<random>'   # run on the LAPI server
```

The pack only needs read access to `/v1/alerts` (decisions); grant it scoped to
the alerts/decisions routes. Credentials are written into the container's
tmpfs-only `/tmp` with mode 600 and disappear with the run.

## Failure semantics

- Env missing → `[]`, exit 0 + automatic "missing env" note.
- LAPI unreachable / bad credentials → cscli retries (~3 min max, hard-capped by
  `timeout 240`), then the plugin exits 1 with stderr tail — an honest failure,
  a `[]` file so the run is flagged, not silently green.
- LAPI OK, zero decisions → `[]`, exit 0.

## License note

CrowdSec is AGPL-3.0; it runs unmodified in its own pinned container and ReadyHai
only shells out to it, so no derivative-work coupling with the ReadyHai core.
