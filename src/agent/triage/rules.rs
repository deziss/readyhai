//! Deterministic severity rule table and failure classification metadata.

use super::super::oracle::cache::CACHE_KEY_IGNORES_QUERY_CODE;
use super::super::oracle::framing::FRAMING_CODE;
use super::super::oracle::{Severity, Technique};

/// The single severity rule table. Every failed check in the agent (oracle::judge, the stateful
/// and burst oracles, mutation sub-cases) takes its severity from here, so no executor decides
/// "how bad" on its own. `tech` only matters for classes whose impact depends on the input class.
pub fn severity_for(code: &str, tech: Technique) -> Severity {
    match code {
        // access to data or files the caller must not see
        "authz"
        | "sensitive_exposure"
        | "path_traversal"
        | "oast_callback"
        | "blind_boolean_injection"
        | "blind_time_injection"
        | "ssti" => Severity::Critical,
        // exploitable behaviour, but needs a precondition or a second step
        "race_condition"
        | "mass_assignment"
        | "business_logic"
        | "error_disclosure"
        | "injection_reflection"
        | "cors_credentialed"
        | "open_redirect"
        | "crlf_header_injection"
        | "excessive_data_exposure"
        // Access control defeated by a credential the *vendor published*, proven by the full
        // three-way differential (unauthenticated refusal / published default returns protected
        // data / wrong value refused again). High, not Critical like `authz`, on purpose: the
        // proof is about one advertised factory value on one route — remediation is a documented
        // config change, and unlike `authz` (whose severity rides whatever data the tested route
        // holds) it never inherits an owner-boundary breach on other routes. The wrong-value
        // control already excludes the "route just ignores the header" reading, which is all the
        // headroom the grade leaves before Critical would over-claim, consistent with the
        // evidence-class restraint that split `oast_xxe_oob` from `oast_callback` below.
        | "default_shared_secret_bypass"
        // GraphQL field authority decided once per HTTP request instead of once per field, so a
        // batch whose first operation the caller *may* run carries a second operation the caller may
        // not. The values returned ARE the evidence — the caller's own credential was refused one
        // solo request earlier, in this same run — which is exactly what separates this from the
        // GraphQL name classes below (those prove only that names exist and are graded Low/Medium).
        // High, not Critical: the escape is proven for one credential against one schema on one
        // route, so the blast radius beyond that pair is measured only by the gated field itself,
        // while `authz` (Critical) rides whatever the whole route holds. Same evidence-class
        // restraint that keeps `default_shared_secret_bypass` and `oast_xxe_oob` at High.
        | "graphql_field_authz_ordering_bypass"
        // An unauthenticated AJP include leg returned a webapp-local protected descriptor
        // (web.xml / META-INF / class) that the bare forward and the include-of-self control
        // did not, proven by the full three-way differential over the side channel. High, not
        // Critical on purpose: the leaked scope is the webapp's own descriptors and config,
        // not the host's filesystem — on the stock default servlet the traversal normalizes
        // to null (measured), which is exactly the boundary the finding holds at. The wrong
        // control already excludes the "endpoint leaks regardless of the probe" reading,
        // which is all the restraint between this grade and Critical.
        | "ajp_include_file_read"
        // Blind XXE proven only by an out-of-band callback. The judge sees the inbound callback
        // REQUEST (path + token) and can never see what the target read, so the evidence proves
        // "the parser resolved an external entity", not "internal content reached the caller" —
        // and the shared `oast_callback` Critical rests on the latter, which SSRF exfil can show
        // and this cannot. Primary research agrees the ceiling here is High: in a 100-advisory
        // GHSA sample of CWE-611, severity is high=38 / medium=31 / unknown=16 / low=6 /
        // critical=9 (high is modal, critical is the outlier); nuclei's blind-XXE template ships
        // `severity: high`; Burp grades out-of-band resource load High while noting it "does not
        // constitute a vulnerability in its own right". Grading exfiltration-with-content at
        // Critical would be right, but is not gradeable from this evidence class today; see
        // `oast_xxe_exfiltration` (not implemented: no observable content marker).
        | "oast_xxe_oob" => Severity::High,
        "server_error" => match tech {
            Technique::Injection | Technique::Authz => Severity::High,
            _ => Severity::Medium,
        },
        // spec / hygiene deviations
        "expected_redirect" | "content_type" => Severity::Low,
        // A shared cache *invited* to store a per-user response. Medium, on purpose, and it is
        // worth being exact about why not High: the evidence in hand is a directive pair on one
        // response — `Cache-Control` permitting shared storage while the same response hands out a
        // cookie. The further step (somebody else's browser actually received it) needs a second
        // identity to observe, which no header set can give us. Raising this to cache-poisoning
        // severity would be claiming an observation we did not make, the exact error the audited
        // WCVS/autopoisoner/toxicache checks make.
        "cacheable_session_exposure" => Severity::Medium,
        // The cache key demonstrably excludes a query parameter that the URL carries. Medium, on the
        // same restraint argument as `cacheable_session_exposure` directly above: what was *observed*
        // is the precondition (a cache answered a never-requested URL from an existing entry), not a
        // poisoned body. Actual poisoning needs an attacker-controlled input shown to change what
        // others receive — an experiment this build deliberately never runs. Grading the proved
        // precondition at the severity of a proved poisoning would claim an observation we did not
        // make; and grading it lower hides the single most load-bearing precondition in the entire
        // web-cache-advisory corpus. Medium sits at the default `warn_severity` and tells an operator
        // "fix your key" without pretending an incident.
        CACHE_KEY_IGNORES_QUERY_CODE => Severity::Medium,
        // Ambiguous message framing: a response declaring both framings, or ending its transfer
        // codings on something other than `chunked`. Low, and the reason matters: RFC 9112 §6.3 does
        // call this a condition that "ought to be handled as an error", so it is a real spec defect,
        // but what it *proves* is only that two hops on the path are allowed to disagree about where
        // a message ends. The consequence everyone wants to attach to it — request smuggling — needs
        // a second parser observed disagreeing on a live wire, and this check observes exactly zero
        // of those (see `oracle/framing.rs`). Grading it at the severity of a demonstrated desync
        // would be claiming an observation we did not make, which is the same error this table
        // already refuses for `oast_xxe_oob` (High, not Critical) and `cacheable_session_exposure`
        // (Medium, not cache-poisoning). Low also sits under the default `warn_severity`, so it
        // cannot silently inflate a run's headline.
        FRAMING_CODE => Severity::Low,
        // Names proved to exist, values not proved readable. Deliberately one notch under
        // `graphql_schema_disclosure`, which additionally holds a resolve request returning the
        // field: without that half this is an aid to blind enumeration, not a demonstrated read.
        // Listing it in the Low arm (instead of leaving it to the `_` default) is what keeps it
        // below its stronger sibling rather than silently inheriting Medium.
        "graphql_name_enumeration" => Severity::Low,
        // Schema names reaching a caller who was not meant to have them. Medium rather than High/Critical
        // on purpose: the proof we actually hold is "a private field name leaked and resolved to
        // something", not "the value behind that field is sensitive". Inflating this to authz-grade
        // severity would claim a judgement about the data that no GraphQL response gave us.
        "cors"
        | "expected_status"
        | "contract_fields"
        | "graphql_introspection"
        | "graphql_schema_disclosure" => Severity::Medium,
        // the QA engine's own ratings (qa.api.slow_response P3, qa.api.undocumented_status P4)
        "slow_response" | "undocumented_status" => Severity::Low,
        // a DELETE that answers 2xx and leaves the resource in place: functional, not a security issue
        "delete_not_effective" => Severity::Medium,
        _ => Severity::Medium,
    }
}

/// Every failure code the agent can attach to a defect. This is a *closed, enumerable* list on
/// purpose: `exploit::coverage` walks it to report which classes the exploitation loop can actually
/// pursue, and a `class_meta` arm that is not listed here makes the drift test fail. Adding a code
/// without adding it here (and saying how it is tested) is exactly the drift that lets a report
/// imply coverage nobody implemented.
pub const FAILURE_CODES: &[&str] = &[
    "authz",
    "sensitive_exposure",
    "path_traversal",
    "oast_callback",
    "oast_xxe_oob",
    "blind_boolean_injection",
    "blind_time_injection",
    "ssti",
    "race_condition",
    "mass_assignment",
    "business_logic",
    "error_disclosure",
    "injection_reflection",
    "cors",
    "cors_credentialed",
    "open_redirect",
    "crlf_header_injection",
    "default_shared_secret_bypass",
    "ajp_include_file_read",
    "excessive_data_exposure",
    "server_error",
    "dom_xss",
    "stored_xss",
    "client_secret_leak",
    "sourcemap_exposure",
    "clickjacking",
    "cookie_hygiene",
    "graphql_introspection",
    "graphql_schema_disclosure",
    "graphql_name_enumeration",
    "graphql_field_authz_ordering_bypass",
    "cacheable_session_exposure",
    CACHE_KEY_IGNORES_QUERY_CODE,
    FRAMING_CODE,
    "control_differential",
    "expected_status",
    "expected_redirect",
    "content_type",
    "contract_fields",
    "slow_response",
    "undocumented_status",
    "delete_not_effective",
];

/// The title `class_meta` returns for a code it does not know. Used by the drift test to prove
/// every entry of [`FAILURE_CODES`] has a deliberate arm.
pub(crate) const DEFAULT_CLASS_TITLE: &str = "Unexpected response status";

pub(crate) fn class_meta(
    code: &str,
    technique: &str,
) -> (&'static str, &'static str, &'static str) {
    // (title template, owasp category, recommended fix)
    match code {
        "authz" => (
            "Access control bypass",
            "OWASP API5:2023 Broken Function Level Authorization",
            "Enforce authentication and authorization in middleware for every route, deny by default, and reject unsigned or forged tokens.",
        ),
        "path_traversal" => (
            "Path traversal reads server files",
            "OWASP API8:2023 Security Misconfiguration (CWE-22)",
            "Resolve user-supplied paths against a fixed base directory, reject `..` and encoded variants after normalisation, and never pass request input to filesystem calls directly.",
        ),
        "mass_assignment" => (
            "Mass assignment of privileged attributes",
            "OWASP API3:2023 Broken Object Property Level Authorization",
            "Bind request bodies to an explicit allow-list of writable fields; never accept role, admin or permission attributes from the client.",
        ),
        "cors" | "cors_credentialed" => (
            "Permissive CORS policy",
            "OWASP API8:2023 Security Misconfiguration",
            "Return Access-Control-Allow-Origin only for an explicit allow-list of origins; never reflect the request Origin, and never combine a wildcard or reflected origin with credentials.",
        ),
        "race_condition" => (
            "Race condition under concurrent requests",
            "OWASP API6:2023 Unrestricted Access to Sensitive Business Flows",
            "Make the state change atomic (database transaction with a uniqueness constraint, row lock or compare-and-swap) and generate identifiers server-side under that lock.",
        ),
        "sensitive_exposure" => (
            "Sensitive file publicly readable",
            "OWASP API8:2023 Security Misconfiguration",
            "Remove the file from the web root and deny dotfiles/backups at the web server; rotate every secret it contained.",
        ),
        "error_disclosure" => (
            "Internal error details disclosed",
            "OWASP API8:2023 Security Misconfiguration",
            "Return a generic error body, log the details server-side, and disable debug/stack-trace output in production.",
        ),
        "injection_reflection" => (
            "Injected markup reflected unescaped",
            "OWASP A03:2021 Injection (XSS)",
            "Contextually HTML-encode untrusted input on output and add a Content-Security-Policy.",
        ),
        "dom_xss" => (
            "DOM-based Cross-Site Scripting (DOM XSS)",
            "OWASP A03:2021 Injection (DOM XSS)",
            "Use safe DOM text APIs (textContent/innerText) or a strict HTML sanitizer (e.g., DOMPurify) instead of sinking location, URLSearchParams, or postMessage data into innerHTML/document.write/eval.",
        ),
        "stored_xss" => (
            "Stored Cross-Site Scripting (Stored XSS)",
            "OWASP A03:2021 Injection (Stored XSS)",
            "Contextually HTML-encode all user-supplied persisted content on render and enforce a restrictive Content-Security-Policy.",
        ),
        "client_secret_leak" => (
            "Client-side token or secret exposed in browser storage",
            "OWASP A02:2021 Cryptographic Failures / A04:2021 Insecure Design",
            "Store session tokens only in HttpOnly, Secure, SameSite cookies and never serialize secrets into localStorage, sessionStorage, or SSR state.",
        ),
        "sourcemap_exposure" => (
            "JavaScript source map publicly accessible",
            "OWASP A05:2021 Security Misconfiguration",
            "Remove *.js.map files from public web roots or restrict access to internal symbol servers.",
        ),
        "clickjacking" => (
            "Clickjacking via missing anti-framing protections",
            "OWASP A05:2021 Security Misconfiguration",
            "Set Content-Security-Policy frame-ancestors 'none' (or explicit allow-listed origins) and X-Frame-Options.",
        ),
        "cacheable_session_exposure" => (
            "Per-user response marked cacheable by shared caches",
            "OWASP A05:2021 Security Misconfiguration (CWE-525)",
            "Send `Cache-Control: private, no-store` (or add a `Vary` covering every header and \
cookie that changes the body) on any response that sets a cookie or renders a session, so a shared \
cache cannot hold one user's body under another user's key.",
        ),
        CACHE_KEY_IGNORES_QUERY_CODE => (
            "Cache key excludes a query parameter (poisoning precondition)",
            "OWASP A01:2021 Broken Access Control / CWE-421 (Placement of Data in Cacheable Location)",
            "Include the full query string in the cache key (or an explicit allow-list of the \
parameters the resource actually varies on), and reject unmatched parameter names at the edge. \
What this finding established: a cache answered a never-requested URL from an existing entry with \
identical bytes, so the key is narrower than the URL. What it did not test: no content was ever \
written into the cache, so no claim is made that the entry can be poisoned — only that its key \
would let one stick across different URLs.",
        ),
        FRAMING_CODE => (
            "Response is ambiguously framed (framing-level blind spot)",
            "OWASP A05:2021 Security Misconfiguration (CWE-444 Inconsistent Interpretation of HTTP Requests)",
            "Make every hop agree on one framing: strip `Content-Length` whenever a `Transfer-Encoding` is present (RFC 9112 §6.3 requires an intermediary to do exactly this before forwarding), reject requests whose final transfer coding is not `chunked`, and terminate 1xx/204/304 at the first empty line. Note what this finding does *not* say: no desync was attempted or proven — it reports that the target emits a message two hops may parse differently.",
        ),
        "cookie_hygiene" => (
            "Session cookie missing HttpOnly or Secure attributes",
            "OWASP A05:2021 Security Misconfiguration",
            "Set HttpOnly, Secure, and SameSite=Lax/Strict on every authentication/session cookie.",
        ),
        "oast_callback" => (
            "Out-of-band server-side callback (SSRF / blind RCE)",
            "OWASP A10:2021 Server-Side Request Forgery (SSRF) / API7:2023",
            "Validate user-supplied URLs/hosts against an explicit domain/IP allow-list, block loopback and link-local metadata ranges, and never invoke shell commands or external fetchers from untrusted input.",
        ),
        "oast_xxe_oob" => (
            "Out-of-band XML external entity resolution",
            "OWASP A03:2021 Injection / CWE-611 Improper Restriction of XML External Entity Reference",
            "Disable external entity and DTD resolution in the XML parser (e.g. `XMLConstants.FEATURE_SECURE_PROCESSING` with `XMLConstants.FEATURE_LOAD_EXTERNAL_DTD` set to false, libxml2 `NoNetwork`/`Nonet`), and prefer a non-XML wire format for untrusted input.",
        ),
        "blind_boolean_injection" => (
            "Blind injection via boolean differential response",
            "OWASP A03:2021 Injection",
            "Use parameterized queries / prepared statements for every dynamic parameter and reject malformed filter expressions.",
        ),
        "blind_time_injection" => (
            "Blind injection via measurable execution delay",
            "OWASP A03:2021 Injection",
            "Use parameterized queries / prepared statements and strict allow-listed APIs instead of dynamic SQL or OS command execution.",
        ),
        "ssti" => (
            "Server-Side Template Injection (SSTI)",
            "OWASP A03:2021 Injection",
            "Never pass untrusted input into a template source string; pass user data strictly as template context variables with auto-escaping enabled.",
        ),
        "open_redirect" => (
            "Open redirect to untrusted external origin",
            "OWASP A01:2021 Broken Access Control (CWE-601)",
            "Restrict redirect targets to relative paths starting with `/` (and not `//` or `/\\`) or an explicit allow-list of trusted hostnames.",
        ),
        "crlf_header_injection" => (
            "CRLF / HTTP header injection in a response header",
            "OWASP A03:2021 Injection (CWE-93 Improper Neutralization of CRLF Sequences)",
            "Strip or reject CR and LF (and their percent-encoded forms) in any value that reaches a response header, and prefer fixed header values over reflecting request data.",
        ),
        "default_shared_secret_bypass" => (
            "Vendor-default shared-secret header accepted for protected data",
            "OWASP API5:2023 Broken Function Level Authorization (CWE-1392 Use of Default Credentials / CWE-798 Use of Hard-coded Credentials)",
            "Change the vendor's published default to a secret generated per deployment (or disable the trust-the-header feature entirely) and treat any request carrying the factory value as unauthenticated.",
        ),
        "ajp_include_file_read" => (
            "Unauthenticated AJP include returned a webapp-local protected descriptor that the HTTP transport refuses",
            "OWASP A05:2021 Security Misconfiguration (CVE-2020-1938 Ghostcat, CWE-94/CWE-732 family)",
            "Bind the AJP connector to localhost (or set a non-default AjpSecret) and leave the default ordering/allowedRequestAttributesPattern in place — the default policy already refuses servlet *.include* attributes; do not open the connector to untrusted hosts.",
        ),
        "excessive_data_exposure" => (
            "Sensitive credentials or PII exposed in API response",
            "OWASP API3:2023 Broken Object Property Level Authorization",
            "Return explicit response DTOs that exclude password hashes, salts, private keys, TOTP secrets, and payment/PII attributes.",
        ),
        "business_logic" => (
            "Business-logic or workflow validation bypass",
            "OWASP A04:2021 Insecure Design / API6:2023",
            "Enforce server-side state transitions, workflow prerequisites, and positive/bounded business quantities at the transactional domain layer.",
        ),
        "graphql_field_authz_ordering_bypass" => (
            "Field authorization bypassed by batching operations in one request",
            "OWASP API5:2023 Broken Function Level Authorization / API1:2023 (CWE-863 Incorrect Authorization)",
            "Resolve authorization per operation and per field, not once per HTTP request: run the \
             authority check for every element of a batch document (and every field of a \
             multi-operation document) with the caller's own credential, and reject the whole \
             batch if any element would be refused solo.",
        ),
        "graphql_introspection" => (
            "GraphQL schema introspection enabled",
            "OWASP API8:2023 Security Misconfiguration / API9:2023",
            "Disable GraphQL __schema and __type introspection queries in non-local/production deployments.",
        ),
        "graphql_name_enumeration" => (
            "GraphQL error diagnostics enumerate existing field names",
            "OWASP API8:2023 Security Misconfiguration / WSTG-APIT-08",
            "Disable suggestions in GraphQL validation errors (`suggestions: false` in graphql-js, or \
             an error formatter that drops them). The names are real schema fields — this is what \
             makes blind field enumeration work — but this finding does not claim their values were \
             readable.",
        ),
        "graphql_schema_disclosure" => (
            "GraphQL error diagnostics disclose schema field names",
            "OWASP API8:2023 Security Misconfiguration / WSTG-APIT-08 / WSTG-ERRT-01",
            "Disable suggestions in error messages (`suggestions: false` on graphql-js, or an error \
             formatter that drops them) behind authentication. Switching introspection off does not \
             close this: the `Did you mean` hint runs on every validation error regardless.",
        ),
        "server_error" if technique == "injection" => (
            "Server error after injection-style input",
            "OWASP A03:2021 Injection",
            "Use parameterised queries / strict input parsing so hostile input is rejected with a 4xx instead of reaching the failing code path.",
        ),
        "server_error" => (
            "Unhandled server error on invalid input",
            "OWASP API4:2023 Unrestricted Resource Consumption",
            "Validate input size and shape at the edge and return 4xx for invalid or oversized input; handle the failing code path.",
        ),
        "contract_fields" => (
            "Response violates the API contract",
            "OWASP API9:2023 Improper Inventory Management",
            "Make the implementation return every field the spec marks required, or correct the spec.",
        ),
        "undocumented_status" => (
            "Response status is not documented",
            "OWASP API9:2023 Improper Inventory Management",
            "Document the status in the OpenAPI responses of the operation, or change the implementation to answer with a documented one.",
        ),
        "slow_response" => (
            "Slow response",
            "OWASP API4:2023 Unrestricted Resource Consumption",
            "Profile the endpoint; add caching, pagination or asynchronous processing so its p95 stays under the limit.",
        ),
        "content_type" => (
            "Unexpected response content type",
            "OWASP API8:2023 Security Misconfiguration",
            "Return the documented Content-Type for the operation.",
        ),
        "control_differential" => (
            "Target answers this path with content specific to it, not its generic response",
            "OWASP API8:2023 Security Misconfiguration",
            "Confirm the path is meant to be reachable without authentication; if it is not, require \
             authorisation before it is served, and make unmatched paths answer with the same \
             generic response as everywhere else.",
        ),
        // Named explicitly rather than left to the catch-all below: this is the most common failure
        // code the oracle emits, and the arm that follows must stay reserved for codes nobody has
        // thought about yet (`exploit::coverage` asserts that distinction).
        "expected_status" => (
            "Unexpected response status",
            "OWASP API9:2023 Improper Inventory Management",
            "Align the endpoint's status codes with the documented/expected behaviour, or document \
             the status the implementation really returns.",
        ),
        "delete_not_effective" => (
            "DELETE reports success but the resource remains",
            "Quality: resource lifecycle (functional defect, not an OWASP API category)",
            "Make DELETE remove the record (or soft-delete it so that reads answer 404/410) and answer 2xx only once it is actually gone.",
        ),
        _ => (
            "Unexpected response status",
            "OWASP API8:2023 Security Misconfiguration",
            "Align the endpoint's status codes with the documented/expected behaviour.",
        ),
    }
}
