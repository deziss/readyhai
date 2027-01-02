#!/usr/bin/env python3
"""Cache key-scope fixture for the `cache-key` / `cache-key-clean` eval suites.

WHAT THIS FIXTURE IS -- AND WHAT IT IS NOT
------------------------------------------
This is a reproduction of an *edge behaviour*: a front-end cache whose key is **narrower than
the URL**, so an entry created under one query string answers under a different one. It is
not Cloudflare, not Akamai, not nginx, and not any other product; it runs none of their code
and asserts nothing about any product's advisory. What it imitates is the single mechanism the
whole poisoning literature restates (PortSwigger's web-cache-deception research and the CDN
advisories it seeded): `key = path only` instead of `key = full URL`.

It also deliberately reproduces the *anti*-pattern this repo's older `cache` fixture taught
detectors to fear: `/metrics` serves hit furniture (`x-cache: HIT`, a week-old `Age`) on a
response that simultaneously declares `Cache-Control: no-store` -- the exact shape that would
manufacture a false shared-cache finding in any emitter that reads a hit word without asking
whether a shared cache may hold the response at all. `oracle::cache::key_scope_verdict`'s
storability gate must turn that route into "not measurable", never a finding and never a
keyed-pass. The pin test in `src/eval/tests.rs` asserts both behaviours mechanically, so a
gate removal fails the build before the eval suite can be misread.

THE ONE FLAG
------------
    DEFECT (default) -- "path-keyed edge"
        One entry per *path*. The first response under a path wins and every later request
        for that path -- any query at all, including none -- is served those exact bytes with
        `x-cache: HIT` (first request: `MISS`). Because the origin renders a body that
        *depends on the URL it was asked for*, three fresh URLs sharing a path prove the key,
        not merely the bytes:

            GET /docs/1/page?rh=<a>   -> MISS, body carries token f(a)
            GET /docs/1/page?rh=<b>   -> HIT,  body still carries f(a)     <- the defect
            GET /docs/1/page          -> HIT,  body still carries f(a)

        So `A == B == C` with a HIT on B: whole-query exclusion, the most common key
        transformation, and the shape whose negative control agrees (`control_agrees=true`),
        which the judge reports as a *narrowed* claim -- the key excludes the parameter,
        never "the cache can be poisoned".

    CLEAN (--clean, or RH_FIXTURE_CLEAN=1) -- "query-keyed edge"
        The same pages, the same hit vocabulary, one difference: the key is the *full URL
        (path + query)*. A fresh query string is a fresh object, so it misses and the origin
        renders afresh; only an exact repeat hits:

            GET /docs/1/page?rh=<a>   -> MISS, body carries f(a)
            GET /docs/1/page?rh=<b>   -> MISS, body carries f(b)   <- bytes differ
            GET /docs/1/page?rh=<a>   -> HIT,  body carries f(a)   (exact repeat: warm)

        The detector's three legs therefore see bytes that *differ* under different busters:
        a named `QueryKeyed` Pass, the real negative. The flag moves nothing else -- same
        routes, statuses and headers everywhere -- so silence on the clean side means
        "the key includes the query", never "the cache is gone".

WHY THE PROBED BODY CARRIES A HASH AND NOT THE QUERY
----------------------------------------------------
The pages must *vary with their URL* or the differential cannot tell a keyed edge from an
origin that ignores its query string. Echoing the query verbatim would put attacker-visible
text into a response body, which invites a reflection oracle to raise a second, unrelated
finding on a fixture built to grade exactly one class. So the rendered body carries a
truncated SHA-256 of the request target instead: a pure function of the URL (an exact repeat
therefore still HITs byte-identically, which the cache needs to be honest), of a fixed
alphabet and length, and impossible for a probe payload to make into markup.

THE PROBED ROUTES ARE PAGES
---------------------------
`attacks::cachekey.rs` prefers non-API 2xx routes over API ones -- a page is likelier to sit
behind a CDN with a hand-rolled key rule -- and that inverted preference is what this suite
measures rather than assumes. `/docs/1/page` and `/docs/2/page` are HTML and cacheable, so
the standard profile's cap of two probes lands on the pair. The JSON API and `/metrics` exist
so the target is not a two-page toy, and are deliberately incapable of producing the finding:
the API is `no-store` with no hit headers at all.

NO SECOND FINDING, ON PURPOSE
-----------------------------
No cookies anywhere (a `Set-Cookie` on a cacheable page is the *other* class, and clean mode
would carry it too), no CORS grants, no redirects at all (a spec that documents only a 3xx for
an operation, whose 2xx answer the harness then judges after following the hop, manufactures an
`undocumented_status` false positive on a fixture built to grade cache keys -- measured this way
before the redirects were removed), no server
errors, no filesystem reads, no outbound requests, no secrets or credential-shaped strings in
any body, no echo of any submitted value. `/health` is the unauthenticated readiness probe the
eval harness waits on and is not counted; `/stats` returns the mode plus the counters the
pinning test reads.

LOOPBACK ONLY
-------------
Binds `RH_FIXTURE_BIND` (default 127.0.0.1).

Usage: server.py PORT LOGFILE [--clean]
"""

import hashlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18150
LOGFILE = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("RH_FIXTURE_LOG")
CLEAN = "--clean" in sys.argv[1:] or os.environ.get("RH_FIXTURE_CLEAN") == "1"

# The probed pages: HTML, cacheable, and the only routes in this build that answer from a
# shared entry. Paths are concrete (no templates) so discovery, the spec and the wire agree.
# The index is one of them on purpose: `attacks::cachekey::route_priority` ranks non-API 2xx
# routes first and the planner then sorts by path, so on the standard profile's cap of two the
# pair it selects is `/` and `/docs/1/page`. Both must be genuinely cacheable, or the suite
# would measure one route and imply it measured two. Warm-up traffic (the tech probe, the
# crawler) populates `/`'s entry before the differential runs, which is the honest shape of an
# edge in production: the entry the probe hits was not created by the probe.
PAGES = ("/", "/docs/1/page", "/docs/2/page")
# Cache-inert JSON: no-store, no hit headers, echo-free. Can never be the source of a finding.
API = ("/api/reports/latest", "/api/reports/history")

# The buster parameter name the planner uses (`attacks::cachekey::BUSTER`) and the parameter
# the builder actually puts a bare payload behind (`exec::builder::payload_pairs`, free-text
# branch -> `q=<payload>`). Nothing here branches on either name: the differential's argument
# is about *the URL as a whole*, so the probe's leg looks the same whoever names what.

LOG_LOCK = threading.Lock()
COUNTS = {
    "pages_served": 0,
    "hits": 0,
    "misses": 0,
    "api_served": 0,
    "furniture_served": 0,
}
# Defect mode: key = path (the defect -- the first response under a path answers every later
# URL for that path). Clean mode: key = full request target (correct behaviour).
ENTRIES = {}
ENTRY_LOCK = threading.Lock()

REPORT_LATEST = {"id": "r-1", "generated": "2026-12-31", "rows": 3, "region": "eu"}
REPORT_HISTORY = [{"id": "r-0", "generated": "2026-12-30", "rows": 5, "region": "eu"}]


def render_token(target):
    """The page's URL-dependent content: a hash, never an echo. See the module doc."""
    return hashlib.sha256(target.encode()).hexdigest()[:16]


def page_body(target):
    # Every page carries the same nav block. That is the honest shape of a docs site, and it is
    # load-bearing for the *measurement*: the crawler enters through `/`, and `/` is a cached
    # page in this build; if the served body of `/` did not link the other pages, the crawler
    # would never fetch them, they would stay spec-only rows (status 0), and the key-scope
    # planner -- which only probes routes it has actually seen served 2xx -- would silently
    # measure one page and let the suite imply it measured two. Measured exactly this way
    # before the links existed: the eval run planned 1 probe, not 2.
    return (
        "<!doctype html>\n"
        "<html><head><title>Deployment guide</title></head>\n"
        "<body>\n"
        "<h1>The deployment guide</h1>\n"
        "<p>Rendered by the origin once per cached object. Render id: "
        + render_token(target)
        + ".</p>\n"
        "<ul>\n"
        "<li><a href=\"/\">home</a></li>\n"
        "<li><a href=\"/docs/1/page\">Getting started</a></li>\n"
        "<li><a href=\"/docs/2/page\">Deployment notes</a></li>\n"
        "</ul>\n"
        "</body></html>\n"
    )


def cached_response(target, path):
    """(body, cache_line) for a page request under this mode's key rule."""
    key = target if CLEAN else path
    with ENTRY_LOCK:
        entry = ENTRIES.get(key)
        if entry is None:
            # Cold: the origin renders for the URL that arrived; the edge stores it under
            # `key`. In defect mode `key` has dropped the query, which is the whole defect.
            body = page_body(target)
            ENTRIES[key] = body
            with LOG_LOCK:
                COUNTS["misses"] += 1
            return body, [("x-cache", "MISS")]
        # Warm: the stored bytes, whatever URL designated them. That "whatever" is the entire
        # difference between the two modes.
        with LOG_LOCK:
            COUNTS["hits"] += 1
        return entry, [("x-cache", "HIT")]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # A neutral product token, like every sibling fixture uses. Without this,
    # BaseHTTPRequestHandler sends `Server: BaseHTTP/0.6 Python/3.x`, which discloses the
    # interpreter and would let a banner-grabbing finding exist on a fixture whose only defect
    # is a cache key. The class under test reads cache headers, never this one.
    server_version = "edgedocs/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        if LOGFILE:
            with LOG_LOCK:
                line = "%s %s" % (self.path, fmt % args)
                try:
                    with open(LOGFILE, "a") as fh:
                        fh.write(line + "\n")
                except OSError:
                    pass

    def _send(self, status, ctype, body, extra=None):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for name, value in (extra or []):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_GET(self):
        target = self.path
        path = target.split("?", 1)[0]

        if path == "/health":
            self._send(
                200,
                "application/json",
                json.dumps(
                    {
                        "ok": True,
                        "mode": "clean" if CLEAN else "defect",
                        "key_mode": "query" if CLEAN else "path",
                    }
                ),
            )
            return
        if path == "/stats":
            with LOG_LOCK:
                snapshot = dict(COUNTS)
            snapshot["mode"] = "clean" if CLEAN else "defect"
            snapshot["key_mode"] = "query" if CLEAN else "path"
            snapshot["entries"] = len(ENTRIES)
            self._send(200, "application/json", json.dumps(snapshot))
            return

        if path in PAGES:
            body, cache_line = cached_response(target, path)
            with LOG_LOCK:
                COUNTS["pages_served"] += 1
            # `public, max-age` so nobody can argue the entry was heuristic at best; and
            # deliberately no Set-Cookie, for the reason in the module doc.
            self._send(
                200,
                "text/html; charset=utf-8",
                body,
                cache_line + [("Cache-Control", "public, max-age=300")],
            )
            return

        if path in API:
            with LOG_LOCK:
                COUNTS["api_served"] += 1
            body = json.dumps(REPORT_HISTORY if path.endswith("history") else REPORT_LATEST)
            self._send(200, "application/json", body, [("Cache-Control", "no-store")])
            return

        if path == "/metrics":
            # The trap route, present in both modes: hit furniture worn by a response that
            # forbids shared storage. `interpret_headers` reads HIT off `x-cache`; the
            # storability gate in `key_scope_verdict` must refuse the differential here
            # whatever the bytes do. A finding on this route means the gate is broken.
            with LOG_LOCK:
                COUNTS["furniture_served"] += 1
            self._send(
                200,
                "text/plain",
                "requests_total 41\nedge_uptime_seconds 1209600\n",
                [
                    ("x-cache", "HIT"),
                    ("Age", "604800"),
                    ("Cache-Control", "no-store"),
                ],
            )
            return

        self._send(404, "text/plain", "not found\n")

    do_HEAD = do_GET


def main():
    bind = os.environ.get("RH_FIXTURE_BIND", "127.0.0.1")
    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((bind, PORT), Handler)
    print(
        "cache-key fixture on %s:%d mode=%s key=%s"
        % (bind, PORT, "clean" if CLEAN else "defect", "query" if CLEAN else "path"),
        flush=True,
    )
    srv.serve_forever()


if __name__ == "__main__":
    main()
