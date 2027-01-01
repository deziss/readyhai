use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use tokio::net::TcpListener;

use super::models::BrowserSecReport;
use super::report_parser::results_from_browser_report;
use crate::agent::budget::RunBudget;
use crate::agent::exec::Credentials;
use crate::agent::pipeline::{LlmMode, RunOptions, run_with};
use crate::agent::types::AgentRunRequest;

#[test]
fn parses_playwright_browser_sec_report_with_dom_xss_storage_secrets_sourcemaps_cookies_and_clickjacking()
 {
    let raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInNlY3JldCI6Imh1bnRlcjIifQ.sig1234567890";
    let rep: BrowserSecReport = serde_json::from_value(json!({
        "base_url": "https://app.example.test",
        "xss_hits": [
            {
                "kind": "dom_hash",
                "id": "dom-hash-0",
                "url": "https://app.example.test/dom",
                "probe_url": "https://app.example.test/dom#<img src=x onerror=\"window.__rh_xss_hit('dom-hash-0','hash')\">",
                "detail": "hash"
            },
            {
                "kind": "stored_xss",
                "id": "stored-form-1-0",
                "url": "https://app.example.test/comments",
                "probe_url": "https://app.example.test/comments",
                "detail": "Stored XSS canary executed for role 'bob'"
            }
        ],
        "storage_leaks": [
            {
                "url": "https://app.example.test/dashboard",
                "store": "localStorage",
                "key": "auth_token",
                "kind": "jwt",
                "preview": raw_jwt
            }
        ],
        "cookie_issues": [
            {
                "url": "https://app.example.test/",
                "name": "session_id",
                "missing": ["HttpOnly", "Secure"]
            }
        ],
        "sourcemaps": [
            {
                "url": "https://app.example.test/assets/app.js.map",
                "size_bytes": 4096
            }
        ],
        "clickjacking": [
            {
                "url": "https://app.example.test/transfer",
                "reason": "Page loaded inside <iframe> without X-Frame-Options or CSP frame-ancestors"
            }
        ]
    }))
    .unwrap();

    let (cases, results) = results_from_browser_report(&rep, "https://app.example.test");
    assert!(
        results.len() >= 6,
        "expected all 6 browser security findings, got {}",
        results.len()
    );
    assert_eq!(cases.len(), results.len());

    let codes: Vec<&str> = results
        .iter()
        .filter_map(|r| r.oracle.as_ref())
        .flat_map(|o| o.checks.iter().map(|c| c.code.as_str()))
        .collect();
    for expected in [
        "dom_xss",
        "stored_xss",
        "client_secret_leak",
        "cookie_hygiene",
        "sourcemap_exposure",
        "clickjacking",
    ] {
        assert!(
            codes.contains(&expected),
            "missing check code {expected} in {codes:?}"
        );
    }

    let serialized = serde_json::to_string(&results).unwrap();
    assert!(
        !serialized.contains(raw_jwt),
        "raw JWT leaked into BrowserSec result JSON!"
    );
    assert!(
        !serialized.contains("eyJhbGciOiJIUzI1NiIs"),
        "JWT header/payload leaked without redaction!"
    );
}

#[test]
fn agent_detects_dom_xss_and_stored_xss_with_clean_control_and_verifies_k() {
    let comments: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (tx, rx) = mpsc::channel();
    let comments_bg = Arc::clone(&comments);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new()
                .route(
                    "/",
                    get(|| async {
                        Html(
                            r#"<!doctype html><html><body>
                            <a href="/dom">DOM Viewer</a>
                            <a href="/comments">Comments</a>
                            <a href="/safe">Safe Viewer</a>
                            </body></html>"#,
                        )
                    }),
                )
                .route(
                    "/dom",
                    get(|| async {
                        Html(
                            r#"<!doctype html><html><body>
                            <div id="out"></div>
                            <script>document.getElementById('out').innerHTML = location.hash;</script>
                            </body></html>"#,
                        )
                    }),
                )
                .route(
                    "/safe",
                    get(|| async {
                        Html(
                            r#"<!doctype html><html><body>
                            <div id="safe"></div>
                            <script>document.getElementById('safe').textContent = location.hash;</script>
                            </body></html>"#,
                        )
                    }),
                )
                .route(
                    "/comments",
                    get(|State(store): State<Arc<Mutex<Vec<String>>>>| async move {
                        let list = store.lock().unwrap().join("</li><li>");
                        Html(format!(
                            r#"<!doctype html><html><body>
                            <form method="POST" action="/comments">
                              <input type="text" name="comment" />
                              <button type="submit">Post</button>
                            </form>
                            <ul><li>{list}</li></ul>
                            </body></html>"#
                        ))
                    })
                    .post(
                        |State(store): State<Arc<Mutex<Vec<String>>>>,
                         headers: HeaderMap,
                         body: axum::body::Bytes| async move {
                            let auth = headers
                                .get(axum::http::header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if auth != "Bearer alice-token" && auth != "Bearer bob-token" {
                                return (
                                    StatusCode::UNAUTHORIZED,
                                    Html("Unauthorized".to_string()),
                                )
                                    .into_response();
                            }
                            let raw = String::from_utf8_lossy(&body);
                            let text = if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                                v.get("comment")
                                    .or_else(|| v.get("message"))
                                    .or_else(|| v.get("body"))
                                    .or_else(|| v.get("text"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string()
                            } else {
                                reqwest::Url::parse(&format!("http://localhost/?{raw}"))
                                    .ok()
                                    .and_then(|u| {
                                        u.query_pairs()
                                            .find(|(k, _)| {
                                                k == "comment" || k == "message" || k == "body"
                                            })
                                            .map(|(_, v)| v.into_owned())
                                    })
                                    .unwrap_or_default()
                            };
                            store.lock().unwrap().push(text);
                            (StatusCode::CREATED, Html("Stored".to_string())).into_response()
                        },
                    )
                )
                .with_state(comments_bg);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tx.send(format!("http://127.0.0.1:{}", addr.port())).unwrap();
            axum::serve(listener, app).await.unwrap();
        });
    });
    let base_url = rx.recv().unwrap();

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let run_base = std::env::temp_dir().join(format!("rh-browsersec-{nonce}"));
    std::fs::create_dir_all(&run_base).unwrap();

    let req = AgentRunRequest {
        target: base_url,
        profile: "standard".into(),
        spec_url: None,
        custom_instructions: None,
        max_steps: None,
        dry_run: false,
        thinking: false,
        model_tier: "balanced".into(),
        thinking_budget_tokens: 1024,
        repo: None,
        diff_base: None,
    };
    let budget = RunBudget::new(90, 240, Duration::from_secs(60), 0.0);
    let opts = RunOptions {
        // Loop off: these tests count requests against the plan, and the loop deliberately
        // adds probes of its own. The loop has its own tests in `exploit::tests`.
        exploit_loop: false,
        budget,
        credentials: Credentials::none()
            .with("alice", "alice-token")
            .with("bob", "bob-token"),
        llm: LlmMode::Off,
        reruns: 0,
        verify_k: 2,
        request_timeout: Duration::from_secs(5),
        lookup_requester_ip: false,
        workers: 2,
        memory_dir: None,
        data_dir: Some(std::env::temp_dir().join(format!("rh-bsec-data-{}", std::process::id()))),
    };

    let rep = run_with(&run_base, &req, "browser-sec-test", opts, Some(true)).unwrap();
    let _ = std::fs::remove_dir_all(&run_base);

    assert!(
        rep.stage_sources.contains_key("browser_security"),
        "expected browser_security in stage_sources: {:?}",
        rep.stage_sources
    );
    assert!(
        rep.triaged_defects
            .iter()
            .any(|d| d.rule == "dom_xss" && d.component.contains("/dom") && d.verified),
        "expected verified dom_xss defect on /dom, got: {:?}",
        rep.triaged_defects
    );
    assert!(
        rep.triaged_defects
            .iter()
            .any(|d| d.rule == "stored_xss" && d.component.contains("/comments") && d.verified),
        "expected verified stored_xss defect on /comments, got: {:?}",
        rep.triaged_defects
    );
    assert!(
        rep.triaged_defects
            .iter()
            .all(|d| !d.component.contains("/safe")),
        "clean control /safe produced a false positive defect: {:?}",
        rep.triaged_defects
    );
}

#[test]
fn storage_observations_are_a_note_and_never_a_finding() {
    // The whole point of `storage_observations` is that the runner PROVED these values are not
    // credentials. So the report must mention them (a reviewer wants to see the naming) while
    // emitting zero defects for them, and while keeping the one real leak in `storage_leaks` at
    // High. A future change that promotes an observation to a finding fails here, which is the
    // direction we care about: a false "credential exposed" is the error that ruins a report.
    let rep: BrowserSecReport = serde_json::from_value(json!({
        "base_url": "https://app.example.test",
        "storage_leaks": [{
            "url": "https://app.example.test/dashboard",
            "store": "localStorage",
            "key": "access_token",
            "kind": "jwt",
            "preview": "<redacted len=148>"
        }],
        "storage_observations": [
            { "url": "https://app.example.test/", "store": "localStorage", "key": "authMode", "preview": "<redacted len=4>" },
            { "url": "https://app.example.test/", "store": "sessionStorage", "key": "sessionTimeout", "preview": "<redacted len=4>" }
        ]
    }))
    .unwrap();

    let (cases, results) = results_from_browser_report(&rep, "https://app.example.test");
    assert_eq!(cases.len(), results.len());
    let codes: Vec<&str> = results
        .iter()
        .filter_map(|r| r.oracle.as_ref())
        .flat_map(|o| o.checks.iter().map(|c| c.code.as_str()))
        .collect();
    assert_eq!(
        codes.iter().filter(|c| **c == "client_secret_leak").count(),
        1,
        "exactly one storage finding (the proved JWT), got {codes:?}"
    );
    let serialized = serde_json::to_string(&results).unwrap();
    for key in ["authMode", "sessionTimeout"] {
        assert!(
            !serialized.contains(key),
            "non-secret key `{key}` leaked into the findings as if it were a credential"
        );
    }

    let notes = super::report_parser::storage_notes(&rep);
    assert_eq!(notes.len(), 1, "one note, got {notes:?}");
    assert!(notes[0].contains("authMode") && notes[0].contains("sessionTimeout"));
    assert!(
        notes[0].contains("NOT reported as findings"),
        "the note must say it is not a finding: {}",
        notes[0]
    );
}

#[test]
fn unreadable_storage_is_reported_as_untested_rather_than_clean() {
    // A page that denies both storage areas yields no storage findings at all. Reporting nothing
    // would read as "storage is fine", which is the silent-coverage-gap class this project keeps
    // having to fix, so the run says it did not look.
    let rep: BrowserSecReport = serde_json::from_value(json!({
        "base_url": "https://app.example.test",
        "storage_unreadable": true
    }))
    .unwrap();
    let notes = super::report_parser::storage_notes(&rep);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("NOT TESTED"), "{}", notes[0]);

    // and the absence of both signals stays silent -- no note is invented
    let clean: BrowserSecReport =
        serde_json::from_value(json!({ "base_url": "https://app.example.test" })).unwrap();
    assert!(super::report_parser::storage_notes(&clean).is_empty());
}

#[test]
fn missing_storage_fields_deserialise_to_nothing_rather_than_failing() {
    // Older runner images (and the bundled Dockerfile tag) emit reports without either field.
    // A required field would break every browser-sec run against a stale image, so both default.
    let rep: BrowserSecReport =
        serde_json::from_value(json!({ "base_url": "https://app.example.test" })).unwrap();
    assert!(rep.storage_observations.is_empty());
    assert!(!rep.storage_unreadable);
    assert!(super::report_parser::storage_notes(&rep).is_empty());
}

#[test]
fn a_report_produced_by_the_actual_runner_functions_parses_into_the_expected_shapes() {
    // This is the literal JSON printed by `runners/playwright/storage.mjs` (via the same
    // `collectStorageLeaks` + `mergeObservations` calls `agent_browser.mjs` makes) over two pages
    // where `authMode` appears on BOTH. Hand-written fixtures can drift from the producer; this
    // one pins the wire contract between the JS and the Rust, which is the seam where a rename is
    // invisible to both test suites.
    let raw = r#"{
  "base_url": "https://app.example.test",
  "storage_leaks": [
    {"url":"https://app.example.test/","store":"localStorage","key":"access_token","kind":"jwt","preview":"<redacted len=98>"},
    {"url":"https://app.example.test/x","store":"localStorage","key":"apiKey","kind":"api_key","preview":"<redacted len=15>"}
  ],
  "storage_observations": [
    {"url":"https://app.example.test/","store":"localStorage","key":"authMode","preview":"<redacted len=4>"},
    {"url":"https://app.example.test/","store":"localStorage","key":"sessionTimeout","preview":"<redacted len=4>"}
  ]
}"#;
    let rep: BrowserSecReport = serde_json::from_str(raw).expect("runner payload must parse");
    assert_eq!(rep.storage_leaks.len(), 2);
    // one entry per (store, key) even though authMode was stored on both pages
    assert_eq!(rep.storage_observations.len(), 2);
    assert_eq!(rep.storage_observations[1].key, "sessionTimeout");
    // the redaction contract: the runner sends a length, never a value
    let serialized = serde_json::to_string(&rep).unwrap();
    assert!(
        !serialized.contains("eyJhbGciOi"),
        "a token value reached the Rust side: {serialized}"
    );
    assert!(serialized.contains("<redacted len=98>"));

    let notes = super::report_parser::storage_notes(&rep);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("2 key(s)"), "{}", notes[0]);
}

#[test]
fn an_untainted_dom_sink_sample_is_not_promoted_to_dom_xss() {
    // The runner records every dangerous sink the page *calls*, and healthy frameworks call
    // `new Function` and `eval` all day (Angular's scanner logs exactly this). Promotion to a
    // High finding requires the recorded sample to carry the canary or a markup shape --
    // guard in `results_from_browser_report`. Nothing pinned either side of it before.
    let rep: BrowserSecReport = serde_json::from_value(json!({
        "base_url": "https://app.example.test",
        "dom_sinks": [
            { "sink": "Function", "url": "https://app.example.test/app.js", "sample": "return this" },
            { "sink": "eval", "url": "https://app.example.test/vendor.js", "sample": "JSON.parse(localStorage.getItem(\"cfg\"))" }
        ]
    }))
    .unwrap();
    let (_cases, results) = results_from_browser_report(&rep, "https://app.example.test");
    let codes: Vec<&str> = results
        .iter()
        .filter_map(|r| r.oracle.as_ref())
        .flat_map(|o| o.checks.iter().map(|c| c.code.as_str()))
        .collect();
    assert!(
        !codes.contains(&"dom_xss"),
        "a sink call with untainted input is a library working, not XSS: {codes:?}"
    );
}

#[test]
fn a_canary_bearing_dom_sink_sample_is_promoted() {
    // The positive side of the same guard: once the recorded sample carries the harness
    // canary or one of the markup shapes, the sink call is proof untrusted input reached
    // the sink, and it must be reported High -- dropping it here would be a silent false
    // negative. Each marker is pinned ON ITS OWN (distinct pages, the parser dedups per
    // component): a first version of this test put canary and markup in one sample, and a
    // mutation deleting every markup term survived it (matrix m_guard_loses_markup_terms).
    let cases: &[(&str, &str)] = &[
        ("canary", "__rh_xss_hit reached the sink"),
        ("img tag", r#"<IMG SRC=x> in a template string"#),
        ("script tag", "<SCRIPT>fetch('//evil')</SCRIPT>"),
        ("onerror attr", "handler string: onerror=alert(1)"),
        ("javascript url", "href built from javascript:void(0)"),
    ];
    let sinks: Vec<Value> = cases
        .iter()
        .enumerate()
        .map(|(i, (_, sample))| {
            json!({ "sink": "innerHTML", "url": format!("https://app.example.test/p{i}"), "sample": sample })
        })
        .collect();
    let rep: BrowserSecReport = serde_json::from_value(json!({
        "base_url": "https://app.example.test",
        "dom_sinks": sinks
    }))
    .unwrap();
    let (_cases, results) = results_from_browser_report(&rep, "https://app.example.test");
    let promoted: Vec<(String, Option<crate::agent::oracle::Severity>)> = results
        .iter()
        .filter_map(|r| {
            r.oracle.as_ref().and_then(|o| {
                o.checks
                    .iter()
                    .find(|c| c.code == "dom_xss")
                    .map(|c| (r.component.clone(), c.severity))
            })
        })
        .collect();
    let expected: Vec<String> = (0..cases.len()).map(|i| format!("/p{i}")).collect();
    assert_eq!(
        promoted.len(),
        cases.len(),
        "each marker shape promotes ON ITS OWN: expected one dom_xss per page {expected:?}, got {promoted:?}"
    );
    for page in &expected {
        let hit = promoted
            .iter()
            .find(|(c, _)| c == page)
            .unwrap_or_else(|| panic!("page {page} was not promoted: {promoted:?}"));
        assert_eq!(
            hit.1,
            Some(crate::agent::oracle::Severity::High),
            "a promoted sink finding is High, never padding: {hit:?}"
        );
    }
}
