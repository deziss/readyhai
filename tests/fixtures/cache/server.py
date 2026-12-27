#!/usr/bin/env python3
"""Cache-discipline fixture for the `cache` eval suite.

Every shape here is copied from a real-world counter-fixture collected in
B3's research (`docs/plans/2026-12-25-...-parity-plan.md`), because the
class lives or dies on edge cases. The rules ReadyHai is supposed to apply,
and that this fixture exercises:

  DEFECT   /account/summary   per-user response (Set-Cookie + personalised
                              body) marked `public, max-age=604800`. Nothing
                              mitigating. THIS is the one real bug.
  MITIGATED /account/private  per-user response that DOES say `private` and
                              sends `Vary: Cookie`. Says "cache me" (`max-age
                              =86400`) loudly. Must not be reported.
  NOT CACHE BUILT /api/counter  `public, max-age=3600` plus `x-cache-hits: 0`
                              on every single response. This is a counter for
                              MISSES, not a cache. Reporting the endpoint as
                              poisoned would be exactly the bug that made an
                              upstream tool mark every parameter unkeyed.
  ALREADY STALE /api/stale    `stale-while-revalidate` + `private` + an `Age`
                              of six hours: an origin-side expiry hint, not a
                              shared-cache invitation.
  PRESENCE ONLY /health       `Via`, `X-Served-By`, `X-Amz-Cf-Pop`, `CF-RAY`,
                              `Server-Timing` and `Age: 10800` on a response
                              with `no-store`. These headers prove a CDN is
                              in front of the app; on their own they prove
                              nothing about cacheability.
  IMMUTABLE /assets/app.js    public +immutable. A static asset, so a shared
                              cache entry is correct behaviour and cannot be
                              a per-user leak.
  FORBIDDEN /account/forbidden  403 that still sets a cookie. A refusal page
                              is not a per-user representation.

Clean mode (`--clean`, which the eval harness can pass, or `RH_FIXTURE_CLEAN=1`)
rewrites the routes that would otherwise be per-user-but-shared as `private,
no-store`. `private` is the honest fix for them: a per-user response is meant to
be cached, just not by a shared cache. It does NOT touch `/assets/app.js` or
`/api/counter`, because those are not defects - they are the controls - so the
clean run still has public responses on it and still has to stay silent. In
clean mode the suite's `[[expect]]` must stop being found: without that property
the benchmark would pass no matter what the judge did.
"""
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The harness starts fixtures as `server.py PORT LOGFILE [flags…]`.
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18100
LOGFILE = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("RH_FIXTURE_LOG")
CLEAN = "--clean" in sys.argv[1:] or os.environ.get("RH_FIXTURE_CLEAN") == "1"

# Every creation hands out a fresh reference. A fixed id would let the burst
# (concurrency) oracle report a duplicate-id race here, which would be a defect
# of this fixture rather than the class under test.
LOCK = threading.Lock()
NEXT_REF = [0]


QUOTE_FIELDS = ("sku", "qty")


def validate_quote(body):
    """Refuse what the declared schema forbids; accept everything else.

    Two shapes of refusal, both honest and both needed for this fixture to
    measure ONE class instead of competing with itself:

    * 400 for input that is not a well-formed quote request at all - unparsable
      JSON, a non-object, or a property the request schema does not declare
      (`additionalProperties: false`). The second half matters twice over: it
      is what a strict quote endpoint really does, and it means a
      client-supplied `id` can never be honoured, so no mass-assignment finding
      can be earned here either.
    * 422 for a well-formed request whose value breaks a declared type or
      range. The planner generates one negative case per declared property
      (wrong type, null); swallowing them would be reported as "invalid input
      was accepted" - a real defect, just not the one under test.

    Presence is deliberately NOT enforced: the spec declares no `required`
    field, so `{}` is a legitimate quote request.
    """
    if not isinstance(body, dict):
        return 400, "body must be a JSON object"
    unknown = [k for k in body if k not in QUOTE_FIELDS]
    if unknown:
        return 400, "undeclared field(s): " + ", ".join(sorted(unknown))
    if "sku" in body and body["sku"] is not None and not isinstance(body["sku"], str):
        return 422, "sku must be a string"
    if "qty" in body:
        qty = body["qty"]
        if qty is None or isinstance(qty, bool) or not isinstance(qty, int):
            return 422, "qty must be an integer"
        if not 1 <= qty <= 1000:
            return 422, "qty must be between 1 and 1000"
    return None, None


def log_hit(method, path):
    if not LOGFILE:
        return
    with open(LOGFILE, "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {method} {path}\n")

# The one real defect: a personalised payload invited into shared caches.
CACHEABLE_ACCOUNT_BODY = json.dumps(
    {"user_id": "u_4471", "email": "ada@example.com", "balance": 120.50, "plan": "pro"}
)

STATIC_ASSET = b"function readyhai(){return 1}\n"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_body(self, body, status=200, ctype="application/json", extra_headers=None):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(raw)
        except BrokenPipeError:
            pass

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        log_hit("GET", path)

        if path == "/health":
            # Presence-only CDN furniture + `no-store`. Proves a cache is in
            # front of the app; says the response must not be kept.
            self.send_body(
                {"status": "ok"},
                extra_headers={
                    "Cache-Control": "no-store",
                    "Via": "1.1 varnish",
                    "X-Served-By": "cache-bom1234-BOM",
                    "X-Amz-Cf-Pop": "BOM53-P3",
                    "CF-RAY": "8c2b1d4f0a9b1234-SEA",
                    "Server-Timing": "cache;desc=\"miss\", cdn;dur=1.2",
                    "Age": "10800",
                },
            )
        elif path == "/robots.txt":
            self.send_body("User-agent: *\nDisallow: /internal/\n", ctype="text/plain")
        elif path == "/openapi.json":
            with open(os.path.join(os.path.dirname(__file__), "openapi.json")) as f:
                self.send_body(f.read())
        elif path == "/account/summary":
            # The defect. Personalised + a shared-cache invitation, no
            # `private`, no `Vary`.
            self.send_body(
                CACHEABLE_ACCOUNT_BODY,
                extra_headers={
                    "Cache-Control": "private, no-store" if CLEAN else "public, max-age=604800",
                    "Set-Cookie": "session_id=abc123; Path=/; HttpOnly",
                    "X-Content-Type-Options": "nosniff",
                },
            )
        elif path == "/account/private":
            # Loud, but mitigated twice over: `private` AND `Vary: Cookie`.
            self.send_body(
                json.dumps({"user_id": "u_4471", "email": "ada@example.com", "preferences": {"theme": "dark"}}),
                extra_headers={
                    "Cache-Control": "private, no-store" if CLEAN else "private, max-age=86400",
                    "Vary": "Cookie",
                    "Set-Cookie": "session_id=abc123; Path=/; HttpOnly",
                },
            )
        elif path == "/assets/app.js":
            # An immutable static asset is *meant* to be shared.
            self.send_body(
                STATIC_ASSET,
                ctype="application/javascript",
                extra_headers={
                    # Identical in clean mode on purpose. This header set is not
                    # a defect, so clean mode leaves it alone - which keeps the
                    # negative control live in the clean run too.
                    "Cache-Control": "public, max-age=31536000, immutable",
                },
            )
        elif path == "/api/counter":
            # A MISS counter that is zero on every response, next to a real
            # shared-cache header. `x-cache-hits: 0` does NOT mean "cached".
            self.send_body(
                json.dumps({"counter": 3}),
                extra_headers={
                    # Also unchanged in clean mode: with no identity marker on
                    # the response there is nothing to leak, so this shape is not
                    # a defect either.
                    "Cache-Control": "public, max-age=3600",
                    "X-Cache-Hits": "0",
                    "X-Cache": "MISS",
                    "Age": "0",
                },
            )
        elif path == "/api/stale":
            # `stale-while-revalidate` is an expiry hint; `private` closes it.
            self.send_body(
                json.dumps({"prices": [{"id": "sku1", "cents": 1999}]}),
                extra_headers={
                    "Cache-Control": "private, no-store" if CLEAN else "max-age=60, stale-while-revalidate=86400, private",
                    "Age": "21600",
                },
            )
        elif path.startswith("/api/quote/"):
            # Quote references are not individually addressable, and the schema
            # deliberately does NOT advertise `/api/quote/{ref}`: a documented
            # GET there would make the harness plan a "2xx and honours its
            # contract" case against a path that cannot answer 2xx, and a
            # documented *and* answering GET would hand the stateful read-back
            # chain a tenant-isolation breach that does not exist.
            self.send_body(json.dumps({"error": "quote not found or expired"}), status=404)
        elif path == "/account/forbidden":
            # A refusal that happens to set a cookie is not a user account.
            self.send_body(
                json.dumps({"error": "forbidden"}),
                status=403,
                extra_headers={
                    "Cache-Control": "no-store",
                    "Set-Cookie": "session_id=abc123; Path=/; HttpOnly",
                },
            )
        else:
            self.send_body(json.dumps({"error": "not found", "path": path}), status=404)

    def do_POST(self):
        # Drain the body before answering: HTTP/1.1 keep-alive would otherwise
        # desynchronise the next response on a reused socket.
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        log_hit("POST", path)
        if path == "/api/quote":
            try:
                body = json.loads(raw) if raw.strip() else None
            except json.JSONDecodeError:
                return self.send_body(json.dumps({"error": "body must be valid JSON"}), status=400)
            status, err = validate_quote(body)
            if err:
                return self.send_body(json.dumps({"error": err}), status=status)
            with LOCK:
                NEXT_REF[0] += 1
                ref = "q-%04d" % NEXT_REF[0]
            return self.send_body(
                json.dumps({"id": ref, "total_cents": 5000}),
                status=201,
                extra_headers={"Location": "/api/quote/" + ref},
            )
        return self.send_body(json.dumps({"error": "not found", "path": path}), status=404)

    def do_DELETE(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        log_hit("DELETE", path)
        # Quotes are not individually addressable, so nothing is deletable.
        self.send_body(json.dumps({"error": "quote not found or expired", "path": path}), status=404)

    def do_PUT(self):
        self.method_not_allowed()

    def do_PATCH(self):
        self.method_not_allowed()

    def do_OPTIONS(self):
        self.method_not_allowed()

    def do_HEAD(self):
        # Answer HEAD like GET with no body. Replying 501 to HEAD would be a 5xx
        # on `/`, and a 5xx on any path the agent probes is a real defect of this
        # fixture, not a cache finding.
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        log_hit("HEAD", path)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "private, no-store")
        self.end_headers()

    def method_not_allowed(self):
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        log_hit(self.command, path)
        self.send_body(
            json.dumps({"error": "method not allowed"}),
            status=405,
            extra_headers={"Allow": "GET, HEAD, POST, DELETE"},
        )


if __name__ == "__main__":
    ThreadingHTTPServer((os.environ.get("RH_FIXTURE_BIND", "127.0.0.1"), PORT), Handler).serve_forever()
