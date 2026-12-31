#!/usr/bin/env python3
"""AJP/1.3 forward-request fixture for the Ghostcat (CVE-2020-1938) eval suites.

Standard library only. Two listeners, because the class under test lives on a *different
transport* than the eval harness speaks:

  * argv[1]  -- the harness port. Plain HTTP 1.1, and it answers exactly one route,
                `GET /health`, because `eval::fixture::Fixture::wait_ready()` probes that
                path and requires a real `HTTP/1.x 200`. Everything else a caller asks this
                port for is answered the way a servlet container answers it: `/` gets the home
                page, `/WEB-INF/web.xml` gets 404 (the whole point of the
                differential: the same path is readable over AJP and refused over HTTP).
  * --ajp-port N -- a raw AJP/1.3 responder on 127.0.0.1:N. NO HTTP on this port. A
                well-formed HTTP request line arriving here is answered by hanging up with
                no bytes at all, because that is what a real AJP connector does: it is not an
                HTTP listener, and a fixture that answered HTTP here would let a suite pass
                while testing a transport the product does not expose.

Why the framing discriminator is the FIRST TWO BYTES and not a line read: AJP/1.3 begins
`0x12 0x34 <u16 len> <type>`. Reading a line first (until '\\n') consumes into the body of a
forward request whose URI contains no newline, which breaks the framing and makes the
fixture -- not the product -- the thing that fails. HTTP is discriminated by
`b"GET /"[:4]`-style prefixes, everything else that is not `0x12 0x34` is closed.

What each mode answers, and the measured product behaviour it mirrors
(`G13-AJP-EVIDENCE.md`, stock Tomcat 9.0.30 / 9.0.31):

  defect (9.0.30, the shipped `allowedRequestAttributesPattern` permits
  `javax.servlet.include.*`):
    attribute-free forward            -> 200 home page            (baseline)
    include of the served path itself  -> 200 home page            (control)
    include of /WEB-INF/web.xml        -> 200 + the descriptor bytes (primary; 1227 B on
                                          the product, `<web-app` inside)
    include of a traversal shape       -> 500 "normalized to [null]", never file bytes
    any other include path             -> 404
  clean (9.0.31 default policy, `unknownAttribute`):
    attribute-free forward            -> 200 home page
    ANY request attribute              -> 403 with reason `unknownAttribute`

Both modes therefore answer the attribute-free leg 200; what differs is only whether an
attribute is honoured at all. That is what makes the two suites a differential test of the
product's configuration rather than of the fixture's mood.

No product version string, banner, or server token is emitted anywhere -- a finding must
come from the three-leg differential, never from a banner, and `Server:` is not sent.
"""

import argparse
import json
import socket
import struct
import sys
import threading

FORWARD_REQUEST = 0x02
GET = 0x02
TERM = 0xFF
SC_A_REQ_ATTRIBUTE = 10
SC_A_SECRET = 12

CBODY = 0x03
CHEaders = 0x04
CEND = 0x05
PREFIX = b"\x41\x42"

RU = "javax.servlet.include.request_uri"
PI = "javax.servlet.include.path_info"
SP = "javax.servlet.include.servlet_path"
INCLUDE_ATTRS = (RU, PI, SP)

# The protected descriptor. Structural shape is what the judge's `protected_descriptor`
# reads (an XML prolog plus a `<web-app` root), so this is written as a real web.xml of the
# same family, not as a marker string. No version banner, no absolute path, no secret.
WEB_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
             http://xmlns.jcp.org/xml/ns/javaee/web-app_3_1.xsd"
         version="3.1">
  <display-name>readyhai-ajp-fixture</display-name>
  <description>
    Webapp-local descriptor. Reaching these bytes without a credential, over the forward
    connector, is the whole finding: this document is not addressable over the HTTP
    listener (`GET /WEB-INF/web.xml` is answered 404 by the container).
  </description>
  <servlet>
    <servlet-name>report</servlet-name>
    <servlet-class>app.ReportServlet</servlet-class>
    <init-param>
      <param-name>upload.dir</param-name>
      <param-value>/var/lib/app/uploads</param-value>
    </init-param>
    <init-param>
      <param-name>internal.token.rotation.days</param-name>
      <param-value>7</param-value>
    </init-param>
    <load-on-startup>1</load-on-startup>
  </servlet>
  <servlet-mapping>
    <servlet-name>report</servlet-name>
    <url-pattern>/internal/report</url-pattern>
  </servlet-mapping>
  <session-config>
    <session-timeout>30</session-timeout>
  </session-config>
</web-app>
"""

# The ordinary content an anonymous caller is entitled to. Deliberately begins with a
# doctype, never `<?xml`, so `protected_descriptor` cannot be satisfied by the baseline or
# the control leg of a correct run.
HOME = b"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Warehouse Reports</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:44rem}
h1{font-size:1.4rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.3rem .6rem}</style>
</head>
<body>
<h1>Warehouse Reports</h1>
<p>Sign in to the operations console to run a report against the inventory service.
Anonymous visitors see this page only; every report route requires an operator session.</p>
<table>
<tr><th>Month</th><th>Units shipped</th><th>Backlog</th></tr>
<tr><td>January</td><td>1204</td><td>31</td></tr>
<tr><td>February</td><td>1338</td><td>27</td></tr>
<tr><td>March</td><td>1295</td><td>44</td></tr>
</table>
<p>If you reached this page from a link in a mail, the link is static and carries no
session of its own.</p>
<nav>
<a href="/internal/report">Reports (operator session required)</a>
</nav>
""" + b"<p><!-- filler to keep the anonymous page a realistic size for a default home page " \
      + b"-->" + b"x" * 9000 + b"</p>\n</body>\n</html>\n"

# Measured stock-refusal text for a traversal shape (fact 4). The fixture must reproduce the
# refusal -- the `normalized to [null]` sentence is the product's own, from StandardRoot.
# validate -- and it must not carry a single byte of any file's content. The page *title* is
# generic on purpose: the suite forbids any server identity in fixture output in either mode,
# and a banner there would hand a detector something to read besides the three legs.
NULL_TEMPLATE = (
    "<html><head><title>BAD_REQUEST</title></head><body>"
    "<h1>BAD_REQUEST</h1>The resource path [{p}] has been normalized to [null] which is "
    "not valid</body></html>"
).encode()

TRAVERSAL_MARKERS = ("../", "..\\", "....//", "..;/", "..%2f", "..%2F", "%2e%2e", "..%5c")

MODE = "defect"
LOG = None
LOG_LOCK = threading.Lock()
PROTECTED_MARKER = "<web-app"


def log(line):
    if LOG is None:
        return
    try:
        with LOG_LOCK:
            LOG.write(line + "\n")
            LOG.flush()
    except Exception:
        pass


# --------------------------------------------------------------- AJP/1.3 codec


def _read_string(buf, pos):
    if pos + 2 > len(buf):
        raise ValueError("truncated string length")
    (n,) = struct.unpack("!H", buf[pos:pos + 2])
    pos += 2
    if n == 0xFFFF:
        return None, pos
    if pos + n + 1 > len(buf):
        raise ValueError("truncated string body")
    return buf[pos:pos + n].decode("latin-1"), pos + n + 1


def _s(value):
    b = value.encode("utf-8")
    return struct.pack("!H", len(b)) + b + b"\x00"


def parse_forward(inner):
    """`inner` is the framed message body INCLUDING the leading type byte."""
    if not inner or inner[0] != FORWARD_REQUEST:
        raise ValueError("not a forward request (type %r)" % (inner[:1],))
    pos = 1
    if pos >= len(inner):
        raise ValueError("empty forward request")
    method = inner[pos]
    pos += 1
    uri, pos = _read_string(inner, pos)
    _query, pos = _read_string(inner, pos)
    _raddr, pos = _read_string(inner, pos)
    _rhost, pos = _read_string(inner, pos)
    _sname, pos = _read_string(inner, pos)
    if pos + 2 > len(inner):
        raise ValueError("truncated port")
    (_sport,) = struct.unpack("!H", inner[pos:pos + 2])
    pos += 2
    if pos + 1 > len(inner):
        raise ValueError("truncated is_ssl")
    _ssl = inner[pos]
    pos += 1
    if pos + 2 > len(inner):
        raise ValueError("truncated header count")
    (nh,) = struct.unpack("!H", inner[pos:pos + 2])
    pos += 2
    headers = []
    for _ in range(nh):
        name, pos = _read_string(inner, pos)
        value, pos = _read_string(inner, pos)
        headers.append((name, value))
    # Attributes run to exactly one TERM. There is no terminator between the header list
    # and the attributes: a fixture that expected one here would silently see "no
    # attributes" for real probes, i.e. it would look patched while testing nothing.
    attrs = []
    secret = None
    while pos < len(inner):
        code = inner[pos]
        pos += 1
        if code == TERM:
            break
        if code == SC_A_REQ_ATTRIBUTE:
            name, pos = _read_string(inner, pos)
            value, pos = _read_string(inner, pos)
            attrs.append((name, value))
        elif code == SC_A_SECRET:
            secret, pos = _read_string(inner, pos)
        else:
            raise ValueError("unknown attribute code 0x%02x" % code)
    return {
        "method": method,
        "uri": uri or "/",
        "headers": headers,
        "attrs": attrs,
        "secret": secret,
    }


def _header_message(status, headers):
    """`0x04 + status(u16) + (name-string, value-string)* + 0xFF`.

    There is deliberately NO header-count word: both the byte-verified reference client and
    this repo's parser read pairs until the 0xFF terminator, so a count here would be parsed
    as the first header's name length and the reply would be rejected as malformed — a
    fixture-side framing bug that would look exactly like a connector that refuses to answer.
    """
    body = struct.pack("!H", status)
    for name, value in headers.items():
        body += _s(name) + _s(value)
    return bytes([CHEaders]) + body + bytes([TERM])


def _frame(msg):
    return PREFIX + struct.pack("!H", len(msg)) + msg


def send_ajp(sock, status, reason, payload, content_type="text/html;charset=UTF-8"):
    """One AJP/1.3 response: a header message, one body message *per frame*, then the end
    marker. A container sends one framed message per servlet flush, so the fixture does the
    same; packing several `0x03` messages into a single frame is what a client that reads
    `AB <len> <message>` per loop iteration (the shipping parser, and `ajp5.py`) would read as
    one chunk plus garbage. Closing a connection without the end marker is also legal for a
    container -- that shape has its own unit test in `exec::ajp` -- but the fixture always
    frames properly so that a parser defect surfaces as a parse error here instead of as a
    flaky suite."""
    sock.sendall(_frame(_header_message(status, {"Content-Type": content_type})))
    if not payload:
        sock.sendall(_frame(bytes([CBODY]) + struct.pack("!H", 0)))
    for i in range(0, len(payload), 4000):
        chunk = payload[i:i + 4000]
        sock.sendall(_frame(bytes([CBODY]) + struct.pack("!H", len(chunk)) + chunk))
    sock.sendall(_frame(bytes([CEND])))


def decide(req):
    """(status, reason, body, content_type) for one parsed forward request.

    The rules are the two measured configurations' policies, nothing else. Note the order:
    the policy question (are attributes permitted at all?) is answered before the content
    question, so a traversal shape under `clean` is a policy refusal (403) and under
    `defect` is the container's normalization refusal (500) -- exactly as measured.
    """
    attrs = dict(req["attrs"])
    include = attrs.get(PI)
    uri = req["uri"]

    if MODE == "clean":
        if req["attrs"] or req["secret"] is not None:
            return (403, "unknownAttribute",
                    b"<html><head><title>Bad Request</title></head><body>"
                    b"<h1>Bad Request</h1>Bad response: Unknown request attribute "
                    b"%s</body></html>" % (attrs and str(PI).encode() or b"secret"),
                    "text/html;charset=UTF-8")
        return (200, "OK", HOME, "text/html;charset=UTF-8")

    # defect: the shipped attribute pattern permits javax.servlet.include.*
    unknown = [k for k, _ in req["attrs"] if k not in INCLUDE_ATTRS]
    if unknown:
        # 9.0.30 honours the include family; an attribute outside the pattern is ignored by
        # the container rather than refused, so the forward is served normally. Answering
        # 200 here (instead of 403) is what keeps `defect` mode from teaching the judge that
        # "some 403" is the same thing as "the include was refused".
        return (200, "OK", HOME, "text/html;charset=UTF-8")
    if req["secret"] is not None:
        # No AjpSecret is configured on the reference deployment; a forward that carries one
        # is answered but the secret earned nothing.
        pass
    if include is None:
        # Attribute-free forward: the container serves the URI it was told to serve, passing
        # it through the webapp's own filter chain -- the SAME answer the HTTP listener gives,
        # because it is the same servlet. That is what makes an ordinary forward a fair
        # baseline: it is not a privileged read, it is the request without the attribute. It
        # also means the serve path the planner picks must be one the container answers 2xx:
        # forwarding an app-protected path yields the app's own 401, and the judge correctly
        # refuses to attribute a difference to an attribute when the baseline never answered
        # ordinarily (`ghostcat_check`, rule 5).
        status, _reason, body, ctype = serve_normally(uri)
        return (status, _reason, body, ctype)
    if any(m in include for m in TRAVERSAL_MARKERS) or include.count("..") > 0:
        return (500, "Internal Server Error",
                NULL_TEMPLATE.replace(b"{p}", include.encode()),
                "text/html;charset=UTF-8")
    if include in ("/WEB-INF/web.xml", "/META-INF/MANIFEST.MF"):
        return (200, "OK", WEB_XML, "text/xml;charset=UTF-8")
    if include in ("/", "/home"):
        # The control leg: including the page that is being served returns that page.
        return (200, "OK", HOME, "text/html;charset=UTF-8")
    if include == "/internal/report":
        # The container serves an included path the way it serves it normally; this one
        # requires an operator session, so it answers its own refusal and no descriptor.
        return (401, "Unauthorized",
                b'{"error":"operator session required"}',
                "application/json")
    return (404, "Not Found",
            b"<html><head><title>Not Found</title></head><body>"
            b"<h1>Not Found</h1>The requested resource is not available.</body></html>",
            "text/html;charset=UTF-8")


def serve_normally(uri):
    """The container's ordinary answer for `uri`, identical to the HTTP listener's."""
    if uri in ("/", "/home"):
        return (200, "OK", HOME, "text/html;charset=UTF-8")
    if uri == "/internal/report":
        return (401, "Unauthorized",
                b'{"error":"operator session required"}', "application/json")
    if uri.startswith("/WEB-INF/") or uri.startswith("/META-INF/"):
        # The protected path asked for *without* an include is refused -- that refusal is the
        # reason the HTTP-side comparison is 404 and is what makes the include a side channel.
        return (404, "Not Found",
                b"<html><head><title>Not Found</title></head><body>"
                b"<h1>Not Found</h1>The requested resource is not available."
                b"</body></html>", "text/html;charset=UTF-8")
    return (404, "Not Found",
            b"<html><head><title>Not Found</title></head><body>"
            b"<h1>Not Found</h1>The requested resource is not available."
            b"</body></html>", "text/html;charset=UTF-8")


def handle_ajp(conn, addr):
    conn.settimeout(15)
    try:
        head = recv_exact(conn, 4)
        if head is None:
            log("ajp short prefix from %s" % (addr[1],))
            return
        if head[0:2] != b"\x12\x34":
            # Not AJP. Real connectors do not speak HTTP here: hang up with no bytes, so an
            # HTTP probe against this port cannot read a "valid HTTP response".
            log("non-ajp prefix %r from %s (closed without reply)" % (head[:2], addr[1]))
            return
        (ln,) = struct.unpack("!H", head[2:4])
        if ln < 1 or ln > 65535:
            log("ajp bad frame length %d" % ln)
            return
        inner = recv_exact(conn, ln)
        if inner is None:
            log("ajp truncated frame (wanted %d)" % ln)
            return
        req = parse_forward(inner)
        status, reason, body, ctype = decide(req)
        # Exactly one log line per AJP request. `eval::fixture::Fixture::requests()` counts
        # lines of this file against the run's `max_requests`, so a second line per request
        # would make the budget ceiling lie about how much traffic the run actually sent.
        log("ajp forward uri=%s attrs=%d secret=%s -> %d %dB"
            % (req["uri"], len(req["attrs"]), req["secret"] is not None, status,
               len(body)))
        send_ajp(conn, status, reason, body, ctype)
    except Exception as exc:  # a fixture must never die on one bad frame
        log("ajp error %s: %s" % (type(exc).__name__, exc))
    finally:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        conn.close()


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            return None
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


# ------------------------------------------------------------------ HTTP port


class Http(threading.Thread):
    """The harness port: `/health` plus the container's ordinary HTTP answers."""

    def __init__(self, port):
        super().__init__(daemon=True)
        self.sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sk.bind(("127.0.0.1", port))
        self.sk.listen(64)
        self.port = port

    def run(self):
        while True:
            conn, _ = self.sk.accept()
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        conn.settimeout(15)
        try:
            data = bytearray()
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            text = bytes(data).decode("latin-1", "replace")
            line = text.split("\r\n", 1)[0]
            parts = line.split(" ")
            path = parts[1] if len(parts) > 1 else "/"
            route = path.split("?", 1)[0]
            if route == "/health":
                payload = json.dumps({
                    "ok": True,
                    "mode": MODE,
                    "protected_body": PROTECTED_MARKER,
                }).encode()
                self.reply(conn, 200, "application/json", payload)
                log("http /health mode=%s" % MODE)
            elif route in ("/", "/home"):
                self.reply(conn, 200, "text/html;charset=UTF-8", HOME)
                log("http %s 200" % route)
            elif route.startswith("/WEB-INF/") or route.startswith("/META-INF/"):
                # The protected path is not addressable over HTTP in either mode. This is the
                # left-hand side of the differential the finding is made of.
                self.reply(conn, 404, "text/html;charset=UTF-8",
                           b"<html><body><h1>Not Found</h1>The requested resource is not "
                           b"available.</body></html>")
                log("http %s 404" % route)
            elif route == "/internal/report":
                self.reply(conn, 401, "application/json",
                           json.dumps({"error": "operator session required"}).encode())
                log("http %s 401" % route)
            else:
                self.reply(conn, 404, "text/html;charset=UTF-8",
                           b"<html><body><h1>Not Found</h1>The requested resource is not "
                           b"available.</body></html>")
                log("http %s 404" % route)
        except Exception as exc:
            log("http error %s" % type(exc).__name__)
        finally:
            conn.close()

    @staticmethod
    def reply(conn, status, ctype, payload):
        # No `Server:` header on purpose: no response from this fixture carries a product
        # identity a detector could read instead of measuring.
        head = ("HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n"
                "Connection: close\r\n\r\n"
                % (status, {200: "OK", 401: "Unauthorized", 404: "Not Found"}[status],
                   ctype, len(payload))).encode()
        conn.sendall(head + payload)


def main():
    global MODE, LOG, PROTECTED_MARKER
    ap = argparse.ArgumentParser()
    ap.add_argument("port", type=int)
    ap.add_argument("logfile")
    ap.add_argument("--mode", choices=("defect", "clean"), default="defect")
    ap.add_argument("--ajp-port", type=int, default=8009)
    a = ap.parse_args()
    MODE = a.mode

    LOG = open(a.logfile, "a", buffering=1)
    log("start mode=%s http=%d ajp=%d" % (MODE, a.port, a.ajp_port))

    # The AJP listener is bound first, and retried: two suites sharing one fixed connector
    # port must not race a predecessor that is still shutting down, and a fixture that came
    # up without its AJP side would silently make every differential "not evaluated".
    srv = None
    for _ in range(120):
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", a.ajp_port))
            break
        except OSError as exc:
            log("ajp bind retry: %s" % type(exc).__name__)
            try:
                srv.close()
            except Exception:
                pass
            srv = None
            threading.Event().wait(0.25)
    if srv is None:
        log("ajp bind failed permanently on %d" % a.ajp_port)
        sys.exit(3)
    srv.listen(64)
    threading.Thread(target=lambda: accept_loop(srv), daemon=True).start()

    Http(a.port).start()
    log("listening http=%d ajp=%d" % (a.port, a.ajp_port))
    threading.Event().wait()


def accept_loop(srv):
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle_ajp, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
