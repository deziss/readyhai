# Out-of-band (OAST) callbacks

Out-of-band proof — a server-side request, an XML entity fetch, a command that phones home — is the
only evidence that exists for blind SSRF, blind XXE and blind RCE. Everything else about those
classes is inference from a response that was deliberately made to look normal. So the callback
channel is not a convenience feature: when it cannot receive anything, the class is untestable, and
a tool that reports "no callback received" as though it had listened is manufacturing false
negatives.

This document is the protocol and the threat model. The code is
[`src/agent/oast.rs`](../src/agent/oast.rs); the honesty rules that consume it are in
[`src/agent/exec/probe.rs`](../src/agent/exec/probe.rs) and
[`src/agent/exploit/verify.rs`](../src/agent/exploit/verify.rs).

## The failure this exists to fix

The in-process collector binds `127.0.0.1:0`. A target on another host **cannot dial that address**
— ever, under any circumstances. Before this was detected, the probe was still sent with a real
token, the wait expired, and the oracle recorded `no out-of-band callback received` as a *pass*.
Every remote blind SSRF was being cleared by a measurement that could not have detected it.

That is why the rule here is not "make the channel work" but "never report an unmeasurable result as
a negative one". A channel that cannot carry a callback is a *configuration* state, and configuration
states are reported, not scored.

## Three modes

| Mode | Selected by | Callback arrives | Scan reads it | Use when |
|---|---|---|---|---|
| In-process loopback | default | this process | `hits_for` / `wait_for_hit` on a condvar | target runs on this machine |
| URL alias | `READYHAI_OAST_URL` alone | the listener this process owns, reached by another name | same as above | target is in a container / another namespace |
| **Poll channel** | `READYHAI_OAST_URL` **and** `READYHAI_OAST_SECRET` | a separate `readyhai oast serve` the target can dial | `GET /oast?token=&secret=`, polled until the window closes | target is on another host or network |

### The poll channel

```bash
# on a host between the scanner and the target
readyhai oast serve --bind 10.0.0.5:9999
#   callback URL base : http://10.0.0.5:9999
#   poll secret       : 6f1c…

READYHAI_OAST_URL=http://10.0.0.5:9999 \
READYHAI_OAST_SECRET=6f1c… \
  readyhai agent https://app.example.com --scope scope.toml
```

Nothing about the probe path changes: the **scanner** still mints the correlation token
(`issue_token`), substitutes it into the request, and only believes a hit that carries the token it
issued for *that* request. The collector is a mailbox, not a decision maker.

`--bind` has no default and bare `readyhai oast serve` refuses to guess one: this process takes
requests from the system under test. `--url` advertises a different public URL when the collector
sits behind a proxy or NAT. The CLI prints the exact `READYHAI_…` invocation and counts tokens with
callbacks while it runs, so an idle terminal never reads as "the target never called back".

## HTTP contract

`GET /oast/<token>[/<anything>]` — target-facing. Records the callback (method, path, query, remote
IP, user agent) and **always answers `200 ok`**. It never 404s an unknown token: a distinguishing
error would turn the listener into a confirm/deny oracle for guessed payloads and leak which probes
were armed.

`GET /oast?token=<token>&secret=<secret>` — scanner-facing. `200` with a JSON array of hits for that
token, or `401`. Wrong secret and unknown token return the *same* `401` and body, so the endpoint
gives the scanner nothing to probe against.

| Field | Notes |
|---|---|
| `token` | correlation id minted by the scanner, 24 hex chars |
| `method`, `path`, `query` | as received; query keys/values and UA are redacted then length-capped |
| `remote` | IP that dialed the callback |
| `ts_ms` | unix ms |

Standalone mode records a hit for any *plausibly shaped* token (`8..=64` of
`[A-Za-z0-9_-]`, at most 2048 tokens) because it hands URLs to a process it has never spoken to; the
in-process collector keeps ignoring tokens it did not issue, so unrelated traffic to a bound port
cannot create findings.

## Threat model

**Why a secret.** The token travels inside a payload the *target* controls. If reading callbacks back
needed only the token, anything able to observe or guess a payload could fabricate a confirmed
out-of-band finding. The token correlates; it does not authorize. `READYHAI_OAST_SECRET` does, and
`start_remote` refuses to run with fewer than 16 characters rather than accepting a weak one.

**Why poll failures are errors.** "Collector down", "wrong secret" and "collector returned junk" all
mean the same thing operationally: no callback *could* have been read even if the target reached out.
`poll_collector` returns `Err` for all three, and never an empty list. `channel_healthy()` probes
with an impossible token once per use; when it fails, `exec/probe.rs` sets `oast_unavailable`, no
token is armed, and the angle is judged `not_evaluated`.

**Why returned hits are filtered by token.** Correlation is the only thing that makes a callback mean
anything. A hit whose `token` differs from the armed one is dropped, so a misconfigured — or
deliberately misleading — collector cannot confirm a probe it was not asked about.

**What is *not* protected.** The collector is not anonymous and not hardened beyond bounded,
shape-checked logging: it logs the caller's IP and user agent by design (that is the evidence),
binds whatever address the operator chooses, and speaks plain HTTP unless the operator terminates TLS
in front of it (which is why `--url` exists). Put it where the target can reach it, and treat the
secret as a credential.

## Known limits, stated plainly

- **A callback is one observation, and it cannot say which class it proves.** An `OastHit` is the
  inbound *request* — path and token — never the response the target read. So "the target fetched my
  URL" (blind SSRF, blind RCE: `oast_callback`, Critical) and "the parser resolved my external entity"
  (blind XXE: `oast_xxe_oob`, High) are distinguished by **which recipe provoked the callback**, not by
  the callback: the exploit loop stamps the producing skill id into `ProbeOracle::OastCallback::skill`
  (`exploit/probe.rs`) and the judge reads it (`oracle/probes.rs`). Anything that does not come from a
  recipe — first-shot SSRF/RCE injections, whitebox, ReAct — has no producer to consult and keeps the
  shared Critical id. That is also why there is no Critical XXE rule: exfiltration *with content* would
  deserve one, and no evidence class here can observe the content.
- **URL without a secret is weaker, and nothing detects the gap.** It exists for the "same listener,
  another name" case. Pointed at a *separate* collector, callbacks land somewhere this process will
  never read and the resulting silence means nothing. It cannot be auto-detected — an advertised port
  differing from the bound one is normal behind NAT — so the report instead states the mode verbatim
  (`stages.rs`, `oob_channel_description`): `not read back by this run … not evidence of absence`.
  The pinned test `the_configured_channel_is_the_channel_a_scan_uses` asserts the hazard rather than
  pretending to have removed it.
- **One poller.** Polling drains nothing (hits accumulate) but is not a fan-out channel; run one
  scanner per collector.
- **No interactsh compatibility.** ReadyHai speaks its own protocol only. See below.

## Interactsh: specified, deliberately not implemented

The [projectdiscovery/interactsh](https://github.com/projectdiscovery/interactsh) wire protocol was
worked out end to end and is recorded here so implementing it later is a coding task rather than a
week of guessing. It is **not** implemented, and the reason is a judgement about trust, not effort:
Go is not available in this environment, so `interactsh-server` cannot be run here, which means the
crypto below would ship tested only against a mock written by the same author as the code under
test. For a channel whose entire job is deciding whether a vulnerability is real, "our decryption
agrees with our own expectations" is not evidence, and a false *positive* "blind SSRF confirmed" is
worse than `not_evaluated`. The poll channel above is fully testable offline, so it shipped and this
did not.

What a correct client must do:

1. **Register.** `POST /register` with body `{"public-key": "<base64>"}`.
   The value is **base64 of a PEM** of a PKIX/SPKI RSA-2048 public key — double-encoded. Raw PEM or
   base64-of-DER both fail. Success is the exact body `registration successful`, which **is** the
   session id. The returned server public key comes back as base64(PEM) and is used for the poll key
   below.
2. **Payload.** `<33-char-id>.<registered-domain>`. Registered domains are usually
   `oast.site`, `oast.live`, `oast.pro`, … The id is not the correlation token you use internally:
   map it to your own token, and treat everything the target sends as attacker-controlled.
3. **Poll.** `GET /poll?id=<payload>&secret=<registration-response>` — both values **unencoded** in
   the query string, and the base URL must have **no trailing slash**. Polling is destructive and
   supports a single poller.
4. **Decrypt a poll entry.** `data[]` holds `base64std(IV ‖ ciphertext)`:
   - IV = first 16 bytes, in the clear.
   - Cipher = **AES-256-CTR** with a **128-bit big-endian full-block counter increment**. In Rust
     that is `ctr::Ctr128BE<Aes256>`; `Ctr32BE`/`Ctr64BE` silently diverge after the first 16 bytes,
     which looks like corrupt JSON rather than a wrong mode.
   - Key = the `aes_key` field: base64 of `RSA-OAEP(aes_key_bytes)` with **SHA-256 hash *and*
     SHA-256 MGF1** and an **empty (zero-length) label**, not an absent label — the distinction is
     observable and getting it wrong yields a decryption error on every message.
   - No padding (CTR), and `base64.StdEncoding`: URL-safe alphabet decoding *fails* on real OAEP
     output.
   - `extra` and `tlddata` are **plaintext JSON**, not encrypted. `data` and `extra` may be `null`.
   - `aes_key` is stable for the session, so decrypt once and reuse.
5. **Keep-alive.** Re-registration arrives as **HTTP 400** whose body contains a marker substring
   (`poll id is invalid` in practice); `401` has an empty body. Both mean "register again", not
   "error".
6. **Deregister.** `POST /deregister`, same shape as register.

Self-hosting is Go 1.26+ and `-domain` is **mandatory** (it may be `localhost` for testing); the
server also needs its DNS zone pointed at it, which is the part that makes hosted `oast.*` domains
convenient and self-hosting fiddly.

If ReadyHai ever implements this, the acceptance bar should be a run against a real
`interactsh-server` (not a mock) showing a callback sent by an external process being *decrypted*
into a hit and correlated to the armed token — and, on the failure side, a wrong
`-domain`/wrong-secret run that must produce `not_evaluated` and never "no callback received".

## Mako-style post-freeze flags (planned)

The eval harness intends to adopt the protocol used by the Mako CVE-Bench work: after the scan, the
harness plants a **fresh random 128-bit value** on the target, and a finding that claims blind RCE
must echo that exact value back through the out-of-band channel. A 128-bit post-freeze secret makes
the probability of a fabricated confirmation roughly $2^{-128}$, which is a meaningfully stronger
anti-fabrication guarantee than "the report says it worked". Related background:
[docs/eval.md](eval.md).
