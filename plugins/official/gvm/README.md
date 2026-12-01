# GVM endpoint + scan-task inventory

**This pack does not scan anything.** A real Greenbone deployment is a
multi-service stack (gvmd + gsad + redis + ospd-openvas/openvas + SCAP/CVE and NVT
feeds that take 24 h+ to sync the first time) and cannot run inside ReadyHai's
one-shot 600 s sandbox. The pack instead logs in to a Greenbone manager **you**
already run and reports its scan tasks as findings, so ReadyHai can show whether
GVM actually covers the fleet — and raise a Medium when it covers nothing.

## Does your manager speak the protocol this pack uses? (read first)

The pack uses python-gvm's `TLSConnection`: **raw GMP XML over a TLS socket**
(no HTTP framing; python-gvm's HTTP client is a separate openvasd protocol). The
port comes from `GVM_PORT`, default **9390** — python-gvm's own `DEFAULT_GVM_PORT`.

That listener is *not* everywhere:

- The official Community Edition containers
  (<https://greenbone.github.io/docs/latest/22.4/container/index.html>) front
  everything with **nginx**: only `127.0.0.1:443` (GSA UI) and `127.0.0.1:9392`
  (JSON-API) are published, and gsad runs behind it with
  `GSAD_HTTP_ONLY=true GSAD_API_ONLY=true`. **Those are HTTP services — pointing
  this pack at them fails the TLS handshake; it will not quietly work.** Current
  gsad source (`src/gsad_args.c`, main) has no raw GMP-TLS listener option at all,
  so with containers you must expose one yourself.
- Managers that historically serve GMP over TLS on 9390 are Greenbone appliances
  (GSM/GOS) and some source/packaged installs. The appliance manual was not
  reachable from my build sandbox, so **verify before enabling**, using this very
  image (`gvm-cli` refuses root; uid 65534 works):

  ```bash
  docker run --rm -i --entrypoint /bin/sh \
    ghcr.io/greenbone/gvm-tools:26.1.1@sha256:a3ec2b8d2281e1a0bea147f1a6fbe00d22eab26db1c114bebf7bb2beed0a5619 \
    -c 'gvm-cli --gmp-username USER --gmp-password PASS --timeout 60 tls \
         --hostname HOST --port 9390 -X "<get_version/>"'
  ```

  (`--port` defaults to 9390, matching the pack.) A `<get_version_response>` means
  this pack works against that host/port/credentials.

Create a machine user in GSA (Administration → Users, type "Machine User"). The
pack only calls `get_version` and `get_tasks` — read-only; nothing is created,
changed, started or deleted.

## Enabling it in ReadyHai

```bash
export GVM_ENDPOINT=gvm.internal.example   # a name its cert is valid for
export GVM_PORT=9390
export GVM_USERNAME=readyhai-machine
export GVM_PASSWORD='…'
```

`GVM_ENDPOINT` unset → the pack exits 0 with no findings and ReadyHai adds its
automatic "running without: GVM_ENDPOINT, …" partial note. Set but unreachable →
exit 1 with one stderr line (`tool_failed`); nothing is fabricated.
`host_gateway = true` is set, so `host.docker.internal` resolves to your host.

## Certificates — verification is forced ON

python-gvm's `TLSConnection` **silently disables verification**
(`check_hostname=False`, `verify_mode=CERT_NONE`) unless a client cert, key *and*
CA file are all supplied — unacceptable on a channel carrying your GMP password.
This pack replaces that socket with `ssl.create_default_context(SERVER_AUTH)`,
TLS 1.2+, trusting the image store (`/etc/ssl/certs/ca-certificates.crt`) plus
`/cache/gvm/ca-certs.pem` when you place your CA PEM there
(`<data-dir>/cache/gvm/ca-certs.pem`; the pack sets `cache_rw = true`).
**There is deliberately no verify-off switch**: if verification fails, fix the CA
bundle or use a name matching the certificate's SAN. Self-signed default certs
(e.g. the compose's generated nginx pair) will be rejected — by design.

## What ReadyHai reports

| rule | severity | meaning |
| --- | --- | --- |
| `gvm.endpoint.version` | info | manager answered GMP; version in the detail |
| `gvm.task` | info | one per task: name, status, report count, last report id |
| `gvm.tasks.never_run` | medium | no tasks at all, or none ever completed a scan |
| `gvm.tasks.truncated` | low | gvmd paginated; the inventory is page 1 only |

Locations are `host:port`; `ids` carry GVM task/report UUIDs so findings link back
into GSA. Treat them as coverage evidence, never as vulnerability results — for
those, run (and schedule) authenticated scans inside GVM itself.
