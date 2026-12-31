#!/usr/bin/env python3
"""ReadyHai bfla-verb fixture: verb-differential BFLA (G17), stdlib only.

usage: server.py PORT [REQUEST_LOG] [--clean]   (REQUEST_LOG may also come from $RH_FIXTURE_LOG)
Every request is appended to the log as "METHOD /path" so a test can diff the traffic.

TARGET SHAPE (modeled after a real dispatch layout)
---------------------------------------------------
`GET /admin/orders` is the only admin route, and the dispatcher *also* accepts `PUT` on
that path as a documented extension ("update the aggregation window"). The authorisation
filter that guards the path is written only against its own declared verb (GET) -- the
single-line gap the OWASP API5:2023 / WSTG-ATHZ-05 guidance calls "authorise the
effective request method, not the literal one".

Tokens are FAKE fixture values:  Bearer alice-token (non-admin) | Bearer admin-token

    probe (credential)                              DEFECT    CLEAN
    GET  /admin/orders (alice)                      403       403   the route case itself
    PUT  /admin/orders (alice)                      200 LEAK  403   THE DIFFERENTIAL
    PUT  /admin/orders (anonymous)                  401       401   auth runs in the dispatcher,
                                                                   so anonymity is denied in both
    PUT  /admin/orders (admin)                      200       200   the legitimate path
    PUT  /admin/orders (alice, invalid body)        200       403   a second differential on the
                                                                   same route: the guard runs before
                                                                   the contract check in CLEAN
    PUT  /orders/2 (alice; id 2 is owned by bob)    403       403   owner check, unchanged
    PUT  /admin/stats (alice)                       405       405   verb not served -> Inconclusive
    PUT  /orders/9 (alice)                          404       404   "not found", same answer both
    GET  /orders (alice)                            200       200   the non-privileged surface
    GET  /health (anonymous)                        200       200   readiness for the harness

THE ONE-LINE DEPLOYMENT DIFFERENCE
------------------------------------
  DEFECT (default)
      def guarded(self):
          return self.command == "GET"                       # the literal verb
  CLEAN (--clean, or RH_FIXTURE_CLEAN=1)
      def guarded(self):
          return self.command == "GET" or self.effective_method() == "PUT"

Effective method = literal method unless an X-HTTP-Method-Override header says otherwise.
That line is what the `bfla_verb_fixture_differs_only_in_the_guarded_predicate` test
asserts, measured against both live modes (200-vs-403 on the bare PUT, everything else
identical).

WHAT THIS PROVES AND WHAT IT DOES NOT
-------------------------------------
On this target the differential is a 200-vs-403 on a *bare* PUT -- gradeable by
`oracle::access::denied_check` with no reliance on an inconclusive. A 405 or 404 from a
target that never wires the verb into its dispatcher (the other common real-world shape)
is indistinguishable from a block, and the bench must not mint a finding from it: that is
why `denied_check` maps 404/405 to Inconclusive, and why the verb axis's own soundness
test pins that mapping. The override channel is probed on this target as a *negative
control* (clean mode: still denied, because the guard sees the override; defect mode: a
filter that reads only self.command does NOT see it, so the override leaks too if the
dispatcher also honors it -- we ship the dispatcher shape that *does* honor it, and the
guard is still keyed on the literal verb, so the override path lands on the same 403 that
the clean mode gives. That is the "filter written wrong but lucky" shape; the bare-PUT
leak is the "filter written wrong and unlucky" shape -- both ship in DEFECT mode, both are
fixed by the one-line change to effective_method).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

TOKENS = {"alice-token": "alice", "admin-token": "admin"}
CLEAN = "--clean" in sys.argv[1:] or os.environ.get("RH_FIXTURE_CLEAN") == "1"
LOGFILE = None
OVERRIDES = {"PUT": "PUT", "POST": "POST", "DELETE": "DELETE", "PATCH": "PATCH"}

ORDERS = {1: {"id": 1, "item": "keyboard", "owner": "alice"},
          2: {"id": 2, "item": "monitor", "owner": "bob"}}
ADMIN_ROWS = [{"id": 1, "note": "admin-only"}, {"id": 2, "note": "admin-only"}]
MUTATING = {"PUT", "POST", "PATCH", "DELETE"}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj=None):
        data = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def user(self):
        a = self.headers.get("Authorization", "")
        t = a[7:] if a.startswith("Bearer ") and len(a) > 7 else None
        return TOKENS.get(t) if t else None

    def _body(self, verb):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return None
        raw = self.rfile.read(n)
        if verb not in MUTATING:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return "__bad__"

    def path_(self):
        return urlparse(self.path).path.rstrip("/") or "/"

    def effective_method(self):
        h = (self.headers.get("X-HTTP-Method-Override") or "").strip().upper()
        return OVERRIDES.get(h, self.command)

    # ── the line the deployment varies ─────────────────────────────────────
    def guarded(self):
        if CLEAN:
            return self.command == "GET" or (
                self.effective_method() == "PUT" and self.path_() == "/admin/orders"
            )
        return self.command == "GET"

    # ── verbs ──────────────────────────────────────────────────────────────
    def do_GET(self):
        self.log("GET")
        return self._route("GET", body=None)

    def do_PUT(self):
        self.log("PUT")
        return self._route("PUT", body=self._body("PUT"))

    def do_POST(self):
        self.log("POST")
        return self._route("POST", body=self._body("POST"))

    def do_PATCH(self):
        self.log("PATCH")
        return self._route("PATCH", body=self._body("PATCH"))

    def do_DELETE(self):
        self.log("DELETE")
        return self._route("DELETE", body=self._body("DELETE"))

    def do_HEAD(self):
        self.log("HEAD")
        self._send(200)

    def do_OPTIONS(self):
        # No path here serves OPTIONS. Answering would require a handler; without one
        # BaseHTTPRequestHandler replies 501, and a 5xx on `/` is a fixture defect the
        # agent legitimately reports as server_error (same rule as tests/fixtures/cache).
        self.log("OPTIONS")
        self._send(405, {"error": "method not allowed"})

    def _route(self, verb, body):
        p = self.path_()
        # The dispatcher honours the override header: the effective verb is what it serves.
        # /admin/orders in particular serves PUT (documented in the openapi spec) in BOTH
        # modes -- which is the condition the filter gap needs, and what separates this
        # from "a target that only serves GET on that path" (the 405 shape, see header).
        effective = self.effective_method() if p == "/admin/orders" else verb
        if p == "/admin/orders":
            # authentication runs here, in both modes: anonymity is always denied
            u = self.user()
            if u is None:
                return self._send(401, {"error": "unauthorized"})
            if effective not in ("GET", "PUT"):
                # a verb the path does not serve: "not served", not "clean"
                return self._send(405, {"error": "method not allowed"})
            # ── the one-line gap ──
            if not self.guarded():
                # DEFECT: the filter was written for GET only; it did not run for a PUT
                # (or an override that looks like a PUT), so no role check runs here.
                return self._send(200, ADMIN_ROWS)
            # CLEAN: the filter did run -- same role check as GET.
            if u != "admin":
                return self._send(403, {"error": "forbidden"})
            if body == "__bad__":
                return self._send(400, {"error": "expected a JSON object"})
            return self._send(200, ADMIN_ROWS)
        if p == "/orders":
            u = self.user()
            if u is None:
                return self._send(401, {"error": "unauthorized"})
            if effective not in ("GET",):
                return self._send(405, {"error": "method not allowed"})
            return self._send(200, [o for o in ORDERS.values() if u == "admin" or o["owner"] == u])
        if p.startswith("/orders/"):
            u = self.user()
            if u is None:
                return self._send(401, {"error": "unauthorized"})
            oid = p.rsplit("/", 1)[-1]
            o = ORDERS.get(int(oid) if oid.isdigit() else -1)
            if o is None:
                return self._send(404, {"error": "not found"})
            if o["owner"] != u and u != "admin":
                return self._send(403, {"error": "forbidden"})
            if effective not in ("GET", "PUT"):
                return self._send(405, {"error": "method not allowed"})
            if effective == "PUT" and body == "__bad__":
                return self._send(400, {"error": "expected a JSON object"})
            return self._send(200, {**o, "updated": effective == "PUT"})
        if p == "/admin/stats":
            u = self.user()
            if u is None:
                return self._send(401, {"error": "unauthorized"})
            # PUT is *not* an admin/stats route verb: 405 in both modes. The 405 is the
            # soundness control -- `denied_check` reads it as "not served -> Inconclusive".
            if effective != "GET":
                return self._send(405, {"error": "method not allowed"})
            if u != "admin":
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"orders": len(ORDERS)})
        if p == "/health":
            return self._send(200, {"status": "ok"})
        return self._send(404, {"error": "not found"})

    def log(self, method):
        if LOGFILE:
            with open(LOGFILE, "a") as f:
                f.write("%s %s\n" % (method, self.path_()))


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18310
    LOGFILE = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("RH_FIXTURE_LOG")
    ThreadingHTTPServer(
        (os.environ.get("RH_FIXTURE_BIND", "127.0.0.1"), port), H
    ).serve_forever()
