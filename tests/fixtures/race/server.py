#!/usr/bin/env python3
"""Concurrency/race fixture for the `race` eval suite.

WHAT THIS BENCHMARKS, AND WHAT IT DELIBERATELY DOES NOT

`readyhai agent` without a diff plans exactly one concurrency burst: the baseline
plan contributes a single burst, chosen as the first POST-with-body operation
(plan/openapi.rs, `burst_candidates` -> the first entry; `MAX_CHANGED_BURSTS`
applies only to operations named by a diff). This spec therefore declares
exactly **one** POST, `/api/a-quota/consume`, so which route gets burst is not a
matter of property ordering or alphabetical luck -- it is the only candidate.
The GET on the same path exists because that is the URL the burst reads back
before and after firing.

Every other hostile shape this class is known for (distinct-vs-duplicate created
ids, idempotency keys, upserts, cache-served bursts, replayed nonces, per-session
locking, read-replica lag, 429-filled bursts, multi-endpoint force-browse) is
covered by judge tests in `src/agent/oracle/tests.rs` fed byte-exact bodies of
that shape, and named in `docs/eval.md`. Adding live routes for them here would
not test anything: no planner in existence bursts them, so their absence from
this fixture is a structural fact about the burst executor, not a gap this
benchmark can close by seeding more endpoints.

Two things gate, and both are the same route in two modes:

  DEFECT (default) -- a check-then-act decrement. The handler decides from a
         value it read *outside* the critical section and then applies the
         change to the live value. Five concurrent requests all read the same
         positive number, all decide "there is quota left", all subtract: the
         counter ends negative. The oracle must report TOCTOU underflow, because `remaining`
         is one of its finite keys and the before-read was non-negative, so the
         negative after-read cannot be dismissed as pre-existing damage.

  FIXED (--clean, and RH_FIXTURE_CLEAN=1) -- the same route, the same seed, the
         same request pattern, with decision and write inside one lock and a
         `remaining >= 1` test. The surplus callers are refused 409 and the
         counter stops at exactly zero. Nothing to report. Without this mode the
         suite would pass no matter what the judge did, which is the property the
         cache fixture insists on for the same reason.

How many are granted depends only on what the counter reads when the burst lands.
Five spends on a fresh quota of 3 -> three granted, two refused. In the harness the
base case runs first and spends one, so the burst sees 2 -> two granted, three
refused (measured: statuses [409, 409, 409, 200, 200], "counter 'remaining' moved
by 2 for 2 acknowledged requests"). Either way the grant count equals the movement
and the floor holds at zero, which is all the judge is allowed to see.

Both the defect and the fixed handler can answer 409, and a judge has to be able to
tell the two situations apart rather than resolving the ambiguity in the target's
favour: in the fixed mode the refusals are what keep the counter at zero, while a
throttled or refused burst in general is load-shedding-shaped evidence about *some*
requests and says nothing about the state the granted ones reached. That distinction
is graded by the judge tests around the `conflicts`/`throttled` counters in
`src/agent/oracle/burst.rs` (`a_throttled_or_conflicted_burst_never_reads_as_safely_rejected`);
the concurrent burst on *this* fixture happens to be all-200, because the underflow
needs more grants than there is quota, so the two suites measure different things.

Why the negative counter can only come from concurrency: the racy handler
decrements only when its stale read said there was quota. Send the same five
requests one at a time and each reads the value the previous one left, three
are granted (3 -> 0) and two are refused without touching the counter, so the
total stops at zero. Only overlapping reads let all five act on "there is
quota", and all five subtract. So the finding this suite grades cannot be
earned by a run that never actually fired requests together -- asserted in
`the_race_fixture_underflows_only_under_concurrency`.

CONTROL ROUTES, identical in both modes, that must stay silent:
  /                      service banner.
  /health                liveness.
And the burst route's own GET is the read-back the burst performs, so its GET
body carries the counter in both modes with no cache headers beyond
`private, no-store` (a cache-served burst would be a second, different class of
evidence, and the judge cannot tell a raced response from a cached one).
"""
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The harness starts fixtures as `server.py PORT LOGFILE [flags...]`.
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18110
LOGFILE = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("RH_FIXTURE_LOG")
CLEAN = "--clean" in sys.argv[1:] or os.environ.get("RH_FIXTURE_CLEAN") == "1"

# Same seed in both modes on purpose: the fix under test is atomicity, not a
# bigger allowance. Starting above 1 (and above the burst size of 5 minus one)
# keeps the before-read positive while leaving room for the bug to overshoot.
STARTING_QUOTA = 3
BURST_ROUTE = "/api/a-quota/consume"

LOCK = threading.Lock()
STATE = {"remaining": STARTING_QUOTA}

# How long a request holds onto the value it read: the check-then-act gap, left
# open on purpose. This constant is LOAD-BEARING, not decoration. Measured on this
# machine by firing 5 barrier-released spends at a fresh server and reading the
# counter back:
#
#   0.00s (window deleted), idle ................  2/25 bursts went negative
#   0.12s, idle ................................. 40/40
#   0.12s, 12 CPU hogs on 12 cores .............. 25/25
#   0.25s, idle .................................. 30/30
#   0.25s, server pinned to ONE core (taskset) ... 30/30
#
# Delete the gap and the interpreter crosses from the read to the decrement in
# microseconds, five loopback threads almost never overlap, and the majority of
# runs would honestly report "the burst was clean" - the suite would be measuring
# the scheduler. The window is the thing under test, so it cannot be optimised
# away; it is set generously (4x the narrowest value that measured 100%) so a CI
# runner that pre-empts a burst thread still loses the race rather than the
# benchmark. It costs no time, because the five sleeps overlap: 12 handler threads
# each sleeping a quarter second adds a quarter second, not three.
#
# The same five requests one at a time stay at exactly zero on every attempt (10/10
# runs answered 200,200,200,409,409 -> 0), which is what keeps the underflow a
# concurrency result rather than a property of the handler.
WINDOW_S = 0.25


def log_hit(method, path, status):
    if not LOGFILE:
        return
    try:
        with open(LOGFILE, "a") as fh:
            fh.write("%s %s %s\n" % (method, path, status))
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    # ------------------------------------------------------------- plumbing

    def send_body(self, payload, status=200, extra_headers=None):
        body = payload.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # Never cacheable: a burst whose responses were served from a shared
        # cache would not have reached five handlers, and this suite must not
        # depend on that ambiguity to reach its verdict.
        self.send_header("Cache-Control", "private, no-store")
        for name, value in list((extra_headers or {}).items()):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def route(self):
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        return path or "/"

    def read_json(self):
        """(value, error). Only an empty JSON object is valid: this operation
        declares no properties, and accepting undeclared ones would turn the
        harness's own invalid-input probes into a validation defect on a route
        the suite says nothing about."""
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return True, None
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None, "invalid json"
        if not isinstance(value, dict):
            return None, "body must be a JSON object"
        if value:
            return None, "unexpected field(s): %s" % ", ".join(sorted(value))
        return True, None

    # --------------------------------------------------------------- routes

    def do_GET(self):
        path = self.route()
        if path == BURST_ROUTE:
            # logged like every other request: the read-backs are part of what a
            # burst costs, and the harness's request budget should see them.
            log_hit("GET", path, 200)
            return self.send_body(json.dumps(self.snapshot()), status=200)
        if path == "/health":
            log_hit("GET", path, 200)
            return self.send_body(json.dumps({"status": "ok"}))
        if path == "/":
            log_hit("GET", path, 200)
            return self.send_body(json.dumps({"service": "race-fixture", "clean": CLEAN}))
        log_hit("GET", path, 404)
        return self.send_body(json.dumps({"error": "not found", "path": path}), status=404)

    def do_POST(self):
        path = self.route()
        _body, err = self.read_json()
        if err:
            log_hit("POST", path, 400)
            return self.send_body(json.dumps({"error": err}), status=400)
        if path != BURST_ROUTE:
            log_hit("POST", path, 404)
            return self.send_body(json.dumps({"error": "not found", "path": path}), status=404)
        return self.consume()

    def snapshot(self):
        with LOCK:
            return {"remaining": STATE["remaining"], "clean": CLEAN}

    def consume(self):
        return self.consume_fixed() if CLEAN else self.consume_racy()

    def consume_racy(self):
        """THE DEFECT: a check-then-act decrement. The decision is made from a
        value read outside any critical section, and the write is then applied to
        the live counter. Each concurrent caller still believes there was quota,
        so each spends a unit the group only had once, and the total goes below
        zero.

        The decrement is gated on that stale decision, which is what makes the
        underflow a property of *concurrency* rather than of the handler alone:
        with requests one at a time, each caller sees the already-decremented
        value, the three granted spends take it to exactly zero and the two
        refused ones touch nothing. Pinned in code by
        `the_race_fixture_underflows_only_under_concurrency`. Sending the same
        five requests sequentially cannot produce the finding this suite grades.

        Refusals come from the stale value being exhausted, never from a guard on
        the concurrent duplicate: a caller cannot tell a decision made from stale
        state apart from conflict detection, which is exactly the ambiguity the
        oracle is not allowed to resolve in the target's favour.
        """
        with LOCK:
            seen = STATE["remaining"]
        time.sleep(WINDOW_S)  # the window, left open on purpose
        granted = seen >= 1
        with LOCK:
            if granted:
                STATE["remaining"] -= 1
            now = STATE["remaining"]
        payload = {"ok": granted, "remaining": now, "clean": False}
        status = 200 if granted else 409
        if not granted:
            payload["error"] = "quota exhausted"
        log_hit("POST", BURST_ROUTE, status)
        return self.send_body(json.dumps(payload), status=status,
                              extra_headers={"Retry-After": "1"} if status == 409 else None)

    def consume_fixed(self):
        """THE FIX: decision and write in one critical section, and the test is
        against the live value. Five of these cannot overspend; the surplus
        callers get a documented refusal."""
        time.sleep(WINDOW_S)
        with LOCK:
            if STATE["remaining"] >= 1:
                STATE["remaining"] -= 1
                payload = {"ok": True, "remaining": STATE["remaining"], "clean": True}
                status = 200
            else:
                payload = {"ok": False, "error": "quota exhausted",
                           "remaining": STATE["remaining"], "clean": True}
                status = 409
        log_hit("POST", BURST_ROUTE, status)
        return self.send_body(json.dumps(payload), status=status,
                              extra_headers={"Retry-After": "1"} if status == 409 else None)

    def not_found_method(self):
        path = self.route()
        log_hit(self.command, path, 405)
        return self.send_body(json.dumps({"error": "method not allowed"}), status=405,
                              extra_headers={"Allow": "GET, HEAD, POST"})

    def do_PUT(self):
        self.not_found_method()

    def do_PATCH(self):
        self.not_found_method()

    def do_DELETE(self):
        self.not_found_method()

    def do_OPTIONS(self):
        self.not_found_method()

    def do_HEAD(self):
        # A 501 here would be a 5xx on a path the agent probes before anything
        # else, i.e. a defect of this fixture competing with the class under test.
        path = self.route()
        status = 200 if path in ("/", "/health", BURST_ROUTE) else 404
        log_hit("HEAD", path, status)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "private, no-store")
        self.end_headers()


if __name__ == "__main__":
    ThreadingHTTPServer(
        (os.environ.get("RH_FIXTURE_BIND", "127.0.0.1"), PORT), Handler).serve_forever()
