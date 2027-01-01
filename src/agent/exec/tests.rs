use super::*;
use crate::agent::budget::RunBudget;
use crate::agent::oracle::*;
use crate::agent::types::*;
use std::time::Duration;

fn case(method: &str, component: &str, payload: Option<&str>) -> PlannedCase {
    PlannedCase {
        id: "TC-001".into(),
        title: "t".into(),
        component: component.into(),
        method: method.into(),
        technique: "boundary".into(),
        input_hint: String::new(),
        payload: payload.map(String::from),
        headers: vec![],
        content_type: None,
        probe_oracle: None,
        expected_behavior: String::new(),
        expected_status: None,
        risk_level: "low".into(),
        role: None,
        secured: None,
        route_status: None,
        expect_fields: vec![],
        expected_content_type: None,
        source: None,
        stateful_steps: None,
        concurrency_burst: None,
        contract: None,
        changed_ops: vec![],
        area: String::new(),
        regression_of: vec![],
        history_priority: false,
        intel_note: String::new(),
    }
}

#[test]
fn only_the_seven_http_methods_are_allowed() {
    for m in ["GET", "head", "Options", "POST", "put", "PATCH", "delete"] {
        assert!(
            build_request(&case(m, "/x", None), "http://h").is_ok(),
            "{m}"
        );
    }
    for m in [
        "TRACE",
        "CONNECT",
        "PROPFIND",
        "",
        "GET /x HTTP/1.1\r\nX:",
        "G ET",
    ] {
        assert!(
            build_request(&case(m, "/x", None), "http://h").is_err(),
            "{m:?} must be rejected"
        );
    }
}

#[test]
fn components_cannot_leave_the_target_or_inject() {
    for bad in [
        "http://evil.test/x",
        "//evil.test/x",
        "/a b",
        "/a\r\nHost: evil",
        "",
        "/orders/{id}",
    ] {
        assert!(
            build_request(&case("GET", bad, None), "http://h").is_err(),
            "{bad:?}"
        );
    }
    let ok = build_request(&case("GET", "orders", None), "http://h:8080/").unwrap();
    assert_eq!(ok.url, "http://h:8080/orders");
}

#[test]
fn get_payload_goes_to_the_query_string_not_the_body() {
    let s = build_request(
        &case("GET", "/search", Some("q=\"><script>alert(1)</script>")),
        "http://h",
    )
    .unwrap();
    assert!(s.body.is_none());
    assert!(s.url.starts_with("http://h/search?q="), "{}", s.url);
    assert!(
        s.sent_values
            .iter()
            .any(|v| v == "\"><script>alert(1)</script>")
    );
    let j = build_request(
        &case("HEAD", "/search", Some("{\"a\": 1, \"b\": \"x y\"}")),
        "http://h",
    )
    .unwrap();
    assert!(
        j.body.is_none()
            && j.url.contains("a=1")
            && (j.url.contains("b=x+y") || j.url.contains("b=x%20y")),
        "{}",
        j.url
    );
    let free = build_request(&case("GET", "/s?z=1", Some("' OR '1'='1")), "http://h").unwrap();
    assert!(
        free.url.contains("z=1") && free.url.contains("q="),
        "{}",
        free.url
    );
    let post = build_request(
        &case("POST", "/orders", Some("{\"item\": \"a\"}")),
        "http://h",
    )
    .unwrap();
    assert_eq!(post.body.as_ref().unwrap().0, "application/json");
    let bad_json = build_request(&case("POST", "/orders", Some("{\"")), "http://h").unwrap();
    assert_eq!(
        bad_json.body.unwrap().0,
        "application/json",
        "malformed JSON is still sent as JSON: that is the test"
    );
    let form = build_request(&case("POST", "/f", Some("data=AAA&x=1")), "http://h").unwrap();
    assert_eq!(form.body.unwrap().0, "application/x-www-form-urlencoded");
}

#[test]
fn curl_uses_the_same_method_url_body_and_single_quotes() {
    let mut c = case("PATCH", "/o/1", Some("{\"note\": \"it's\"}"));
    c.role = Some("user".into());
    let s = build_request(&c, "http://h").unwrap();
    let curl = curl_for(&s);
    assert!(curl.contains("-X PATCH"), "{curl}");
    assert!(curl.contains("'http://h/o/1'"), "{curl}");
    assert!(
        curl.contains("--data-raw '{\"note\": \"it'\\''s\"}'"),
        "{curl}"
    );
    assert!(
        curl.contains("Authorization: Bearer ${RH_USER_TOKEN}"),
        "{curl}"
    );
    // a hostile path cannot break out of the quotes
    let h = build_request(&case("GET", "/x'$(id)'", None), "http://h").unwrap();
    let hc = curl_for(&h);
    assert!(hc.ends_with("'http://h/x'\\''$(id)'\\'''"), "{hc}");
    assert!(
        !hc.contains("\"http"),
        "URL must not be double-quoted: {hc}"
    );
    let head = curl_for(&build_request(&case("HEAD", "/x", None), "http://h").unwrap());
    assert!(head.contains("-I -X HEAD"), "{head}");
    let g = curl_for(&build_request(&case("GET", "/s", Some("q=1")), "http://h").unwrap());
    assert!(g.contains("-X GET") && !g.contains("--data"), "{g}");
}

#[test]
fn auth_roles_and_env_names() {
    let mut c = case("GET", "/x", None);
    assert_eq!(auth_for(&c), Auth::Role("user".into()));
    c.technique = "authz".into();
    assert_eq!(auth_for(&c), Auth::None);
    c.title = "Forged JWT".into();
    assert_eq!(auth_for(&c), Auth::Forged);
    c.role = Some("Admin".into());
    assert_eq!(auth_for(&c), Auth::Role("Admin".into()));
    assert_eq!(Credentials::env_var("shop-admin"), "RH_SHOP_ADMIN_TOKEN");
    let creds = Credentials::none().with("admin", "tok");
    assert_eq!(creds.token("ADMIN"), Some("tok"));
    assert!(
        !format!("{creds:?}").contains("tok\""),
        "Debug must not print tokens"
    );
}

#[test]
fn the_acting_role_is_user_then_alice_then_any_unprivileged_role_never_an_admin() {
    let with = |roles: &[&str]| {
        roles
            .iter()
            .fold(Credentials::none(), |c, r| c.with(r, "tok"))
    };
    assert_eq!(Credentials::none().actor(), None);
    assert_eq!(
        with(&["alice", "bob", "admin"]).actor().as_deref(),
        Some("alice")
    );
    assert_eq!(with(&["alice", "user"]).actor().as_deref(), Some("user"));
    assert_eq!(
        with(&["viewer", "admin"]).actor().as_deref(),
        Some("viewer")
    );
    assert_eq!(
        with(&["shop-admin"]).actor(),
        None,
        "an administrator is never the actor"
    );
    assert_eq!(with(&["Root", "admin"]).actor(), None);
    // the role name round-trips through the token lookup
    let c = with(&["read-only"]);
    let a = c.actor().unwrap();
    assert!(c.has_role(&a), "{a}");
}

// ---- confirm_deleted

fn clients_for(base: &str) -> Clients {
    Clients::new(Duration::from_secs(5), &reqwest::Url::parse(base).unwrap()).unwrap()
}

fn bearer(token: &str) -> Bearer {
    Bearer {
        header: format!("Bearer {token}"),
        real: true,
    }
}

fn delete(api: &fixture::Api, path: &str, token: &str) -> u16 {
    let c = clients_for(&api.base);
    let b = bearer(token);
    c.send(&OutReq {
        method: "DELETE",
        url: &format!("{}{path}", api.base),
        body: None,
        headers: &[],
        bearer: Some(&b),
    })
    .unwrap()
    .status
}

#[test]
fn a_deleted_resource_reads_back_as_gone() {
    let api = fixture::start(false);
    let c = clients_for(&api.base);
    let admin = bearer("admin-token");
    assert_eq!(
        confirm_deleted_as(&c, &api.base, "/orders/3", Some(&admin)),
        DeleteCheck::StillPresent(200),
        "before the DELETE the order is there"
    );
    assert_eq!(delete(&api, "/orders/3", "admin-token"), 204);
    assert_eq!(
        confirm_deleted_as(&c, &api.base, "/orders/3", Some(&admin)),
        DeleteCheck::Gone
    );
    assert_eq!(api.order_ids(), vec![1, 2]);
}

#[test]
fn a_delete_that_kept_the_resource_reads_back_as_still_present() {
    let api = fixture::start(true); // the fixture's seeded "DELETE answers 204 but deletes nothing"
    let c = clients_for(&api.base);
    let alice = bearer("alice-token");
    assert_eq!(delete(&api, "/orders/1", "alice-token"), 204);
    assert_eq!(
        confirm_deleted_as(&c, &api.base, "/orders/1", Some(&alice)),
        DeleteCheck::StillPresent(200)
    );
    assert_eq!(api.order_ids(), vec![1, 2, 3]);
}

#[test]
fn a_read_back_that_proves_nothing_is_unknown() {
    let api = fixture::start(false);
    let c = clients_for(&api.base);
    let alice = bearer("alice-token");
    // no credential on an authenticated API: 401 is not "gone" and not "present"
    assert_eq!(
        confirm_deleted(&c, &api.base, "/orders/1"),
        DeleteCheck::Unknown
    );
    // server error, redirect (never followed), transport error
    assert_eq!(
        confirm_deleted_as(&c, &api.base, "/boom", Some(&alice)),
        DeleteCheck::Unknown
    );
    assert_eq!(
        confirm_deleted_as(&c, &api.base, "/redir", Some(&alice)),
        DeleteCheck::Unknown
    );
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    assert_eq!(
        confirm_deleted(&clients_for(&dead), &dead, "/orders/1"),
        DeleteCheck::Unknown
    );
    // not a path on the target: nothing is sent
    let before = api.requests().len();
    for bad in [
        "",
        "//evil.test/x",
        "http://evil.test/x",
        "/a b",
        "/a\r\nHost: evil",
        "/orders/{id}",
    ] {
        assert_eq!(
            confirm_deleted_as(&c, &api.base, bad, Some(&alice)),
            DeleteCheck::Unknown,
            "{bad:?}"
        );
    }
    assert_eq!(
        confirm_deleted(&c, "not a url", "/orders/1"),
        DeleteCheck::Unknown
    );
    assert_eq!(
        confirm_deleted(&c, "ftp://127.0.0.1/", "/orders/1"),
        DeleteCheck::Unknown
    );
    assert_eq!(
        api.requests().len(),
        before,
        "refused read-backs sent nothing"
    );
}

#[test]
fn the_read_back_never_leaves_the_runs_target_and_never_carries_a_credential_elsewhere() {
    let target = fixture::start(false);
    let other = fixture::start(false);
    let c = clients_for(&target.base);
    let alice = bearer("alice-token");
    // a credential is withheld from any other host, and nothing is sent to it at all
    assert_eq!(
        confirm_deleted_as(&c, &other.base, "/orders/1", Some(&alice)),
        DeleteCheck::Unknown
    );
    assert_eq!(
        confirm_deleted(&c, &other.base, "/orders/1"),
        DeleteCheck::Unknown
    );
    assert!(other.requests().is_empty(), "{:?}", other.requests());
    // on the target the credential is attached: the same GET that was 401 is now a 200
    assert_eq!(
        confirm_deleted(&c, &target.base, "/orders/1"),
        DeleteCheck::Unknown
    );
    assert_eq!(
        confirm_deleted_as(&c, &target.base, "/orders/1", Some(&alice)),
        DeleteCheck::StillPresent(200)
    );
    // a base with a path or query is reduced to its origin, as teardown does
    assert_eq!(
        confirm_deleted_as(
            &c,
            &format!("{}/app/?x=1", target.base),
            "/orders/1",
            Some(&alice)
        ),
        DeleteCheck::StillPresent(200)
    );
}
#[cfg(test)]
mod custom_header_tests {
    use super::*;

    fn base_case(method: &str, component: &str) -> PlannedCase {
        crate::agent::types::fixtures::planned("TC-H1", "injection", method, component)
    }

    #[test]
    fn custom_headers_and_content_type_propagate_to_request_and_curl() {
        let mut c = base_case("POST", "/xml");
        c.payload = Some("<root>hi</root>".into());
        c.content_type = Some("application/xml".into());
        c.headers = vec![
            ("X-Forwarded-For".into(), "127.0.0.1".into()),
            ("X-Original-URL".into(), "/admin".into()),
        ];
        c.role = Some("user".into());
        let spec = build_request(&c, "http://127.0.0.1:8080").unwrap();
        assert_eq!(spec.body.as_ref().unwrap().0, "application/xml");
        assert!(
            spec.extra_headers
                .iter()
                .any(|(k, v)| k == "X-Forwarded-For" && v == "127.0.0.1")
        );
        assert!(
            spec.extra_headers
                .iter()
                .any(|(k, v)| k == "X-Original-URL" && v == "/admin")
        );
        let curl = curl_for(&spec);
        assert!(curl.contains("Content-Type: application/xml"), "{curl}");
        assert!(curl.contains("X-Forwarded-For: 127.0.0.1"), "{curl}");
        assert!(curl.contains("X-Original-URL: /admin"), "{curl}");
    }

    #[test]
    fn custom_headers_reject_crlf_and_credential_overrides() {
        let mut crlf = base_case("GET", "/admin");
        crlf.headers = vec![("X-Test".into(), "1\r\nEvil: true".into())];
        assert!(build_request(&crlf, "http://127.0.0.1:8080").is_err());

        let mut auth_override = base_case("GET", "/admin");
        auth_override.role = Some("user".into());
        auth_override.headers = vec![("Authorization".into(), "Bearer hijack".into())];
        assert!(build_request(&auth_override, "http://127.0.0.1:8080").is_err());

        let mut cookie_override = base_case("GET", "/admin");
        cookie_override.role = Some("user".into());
        cookie_override.headers = vec![("Cookie".into(), "sid=evil".into())];
        assert!(build_request(&cookie_override, "http://127.0.0.1:8080").is_err());

        let mut bad_ct = base_case("POST", "/xml");
        bad_ct.payload = Some("x".into());
        bad_ct.content_type = Some("text/plain\r\nX-Injected: 1".into());
        assert!(build_request(&bad_ct, "http://127.0.0.1:8080").is_err());
    }
}

#[cfg(test)]
mod multimodal_auth_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn credentials_support_cookie_header_and_env_parsing_without_leaking_secrets() {
        let creds = Credentials::from_env_pairs([
            (
                "RH_USER_COOKIE".to_string(),
                "session=sec-cookie; csrf=xyz".to_string(),
            ),
            (
                "RH_SVC_HEADER".to_string(),
                "X-API-Key: sec-apikey".to_string(),
            ),
            ("RH_CAROL_HEADER".to_string(), "carol-raw".to_string()),
            (
                "RH_CAROL_HEADER_NAME".to_string(),
                "X-Carol-Auth".to_string(),
            ),
            (
                "RH_ADMIN_COOKIE".to_string(),
                "session=root-cookie".to_string(),
            ),
        ]);

        assert!(creds.has_role("user"));
        assert!(creds.has_role("svc"));
        assert!(creds.has_role("carol"));
        assert!(creds.has_role("admin"));
        assert_eq!(creds.actor().as_deref(), Some("user"));

        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("sec-cookie"), "{dbg}");
        assert!(!dbg.contains("sec-apikey"), "{dbg}");
        assert!(!dbg.contains("carol-raw"), "{dbg}");

        let auth_u = resolve_auth(&Auth::Role("user".into()), &creds);
        assert!(auth_u.authenticated);
        assert!(auth_u.real);
        assert!(
            auth_u
                .extra_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("Cookie")
                    && v == "session=sec-cookie; csrf=xyz")
        );

        let auth_s = resolve_auth(&Auth::Role("svc".into()), &creds);
        assert!(auth_s.authenticated);
        assert!(auth_s.real);
        assert!(
            auth_s
                .extra_headers
                .iter()
                .any(|(k, v)| k == "X-API-Key" && v == "sec-apikey")
        );

        let auth_c = resolve_auth(&Auth::Role("carol".into()), &creds);
        assert!(auth_c.authenticated);
        assert!(
            auth_c
                .extra_headers
                .iter()
                .any(|(k, v)| k == "X-Carol-Auth" && v == "carol-raw")
        );

        let mut case = crate::agent::types::fixtures::planned("TC-MA1", "authz", "GET", "/me");
        case.role = Some("user".into());
        let spec = build_request(&case, "http://127.0.0.1:8080").unwrap();
        let curl = curl_for_auth(&spec, &creds);
        assert!(curl.contains("${RH_USER_COOKIE}"), "{curl}");
        assert!(!curl.contains("sec-cookie"), "{curl}");

        let mut svc_case = crate::agent::types::fixtures::planned("TC-MA2", "authz", "GET", "/svc");
        svc_case.role = Some("svc".into());
        let svc_spec = build_request(&svc_case, "http://127.0.0.1:8080").unwrap();
        let svc_curl = curl_for_auth(&svc_spec, &creds);
        assert!(svc_curl.contains("${RH_SVC_HEADER}"), "{svc_curl}");
        assert!(!svc_curl.contains("sec-apikey"), "{svc_curl}");
    }

    #[test]
    fn cookie_and_header_credentials_are_withheld_off_origin() {
        let target = fixture::start(false);
        let other = fixture::start(false);
        let target_u = reqwest::Url::parse(&target.base).unwrap();
        let clients = Clients::new(Duration::from_secs(2), &target_u).unwrap();
        let creds = Credentials::none().with_cookie("user", "sid=secret");
        let auth = resolve_auth(&Auth::Role("user".into()), &creds);

        let err = clients
            .send_resolved(
                &OutReq {
                    method: "GET",
                    url: &format!("{}/orders", other.base),
                    body: None,
                    headers: &[],
                    bearer: auth.bearer.as_ref(),
                },
                &auth,
            )
            .err()
            .expect("must refuse sending cookies to off-origin host");
        assert!(err.contains("credentials withheld"), "{err}");
    }

    #[test]
    fn login_bootstrap_handles_csrf_cookies_and_json_token() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let base = format!("http://127.0.0.1:{}", addr.port());
        let h = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = req.lines().next().unwrap_or("");
                let resp = if first.starts_with("GET /login ") {
                    "HTTP/1.1 200 OK\r\nSet-Cookie: pre=p1; Path=/\r\nContent-Type: text/html\r\nContent-Length: 55\r\nConnection: close\r\n\r\n<form><input type=\"hidden\" name=\"_csrf\" value=\"tok99\"/></form>"
                } else if first.starts_with("POST /login ") {
                    let has_pre = req.to_ascii_lowercase().contains("cookie: pre=p1");
                    let has_csrf = req.contains("_csrf=tok99");
                    if has_pre
                        && has_csrf
                        && req.contains("username=alice")
                        && req.contains("password=pw")
                    {
                        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=sess42; HttpOnly\r\nContent-Type: application/json\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"access_token\":\"jwt42\"}"
                    } else {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad"
                    }
                } else if first.starts_with("GET /me ") {
                    if req.to_ascii_lowercase().contains("sid=sess42")
                        && req
                            .to_ascii_lowercase()
                            .contains("authorization: bearer jwt42")
                    {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno"
                    }
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let base_u = reqwest::Url::parse(&base).unwrap();
        let clients = Clients::new(Duration::from_secs(2), &base_u).unwrap();
        let mut creds = Credentials::none();
        creds
            .bootstrap_login(
                &clients,
                "user",
                &LoginBootstrap {
                    login_url: format!("{base}/login"),
                    csrf_page_url: Some(format!("{base}/login")),
                    mode: LoginMode::Form,
                    username: "alice".into(),
                    password: "pw".into(),
                    ..LoginBootstrap::default()
                },
            )
            .unwrap();
        assert_eq!(creds.token("user"), Some("jwt42"));
        assert!(creds.cookie("user").unwrap().contains("sid=sess42"));

        let auth = resolve_auth(&Auth::Role("user".into()), &creds);
        let seen = clients
            .send_resolved(
                &OutReq {
                    method: "GET",
                    url: &format!("{base}/me"),
                    body: None,
                    headers: &[],
                    bearer: auth.bearer.as_ref(),
                },
                &auth,
            )
            .unwrap();
        assert_eq!(seen.status, 200);
        let _ = h.join();
    }

    #[test]
    fn roles_toml_cookie_and_header_integration() {
        let dir = std::env::temp_dir().join(format!(
            "readyhai_roles_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let storage_path = dir.join("user_state.json");
        std::fs::write(
            &storage_path,
            r#"{"cookies":[{"name":"sid","value":"cookie-from-state"},{"name":"pref","value":"1"}]}"#,
        )
        .unwrap();
        let roles_path = dir.join("roles.toml");
        std::fs::write(
            &roles_path,
            r#"
[[role]]
name = "viewer"
auth = "cookie"
storage_state = "user_state.json"

[[role]]
name = "svc_ext"
auth = "header"
header_name = "X-Service-Key"
token_env = "PATH"
"#,
        )
        .unwrap();
        let roles = crate::qa::roles::Roles::load(&roles_path).unwrap();
        let creds = Credentials::none().with_roles(&roles);
        assert!(creds.has_role("viewer"));
        assert_eq!(
            creds.cookie("viewer"),
            Some("sid=cookie-from-state; pref=1")
        );
        assert!(creds.has_role("svc_ext"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn spec(url: &str, body: Option<&str>, headers: Vec<(String, String)>) -> RequestSpec {
    RequestSpec {
        method: "GET",
        url: url.into(),
        path: "/x".into(),
        body: body.map(|b| ("text/plain".into(), b.to_string())),
        auth: Auth::None,
        sent_values: vec![],
        extra_headers: headers,
    }
}

#[test]
fn oast_substitution_reaches_the_wire_in_every_form_it_was_sent_in() {
    let ph = "{{readyhai:oob-token}}";
    let cb = "http://127.0.0.1:9999/oast/abc123";

    // Query surface: the marker was percent-encoded by the case builder, so the executor has to
    // find it under that encoding too. Missing it is what once produced a fake "no callback".
    let enc = crate::agent::exploit::probe::urlencode(ph);
    let url = format!("https://t.test/search?q={enc}&page=1");
    assert!(enc.contains('%'), "expected an encoded marker");
    let (s, residual) = probe::substitute_oast_spec(&spec(&url, None, vec![]), ph, cb);
    assert!(!residual);
    assert!(s.url.contains("q=http"));
    assert!(!s.url.contains(&enc) && !s.url.contains(ph));
    let parsed = reqwest::Url::parse(&s.url).unwrap();
    let q: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert!(
        q.iter().any(|(k, v)| k == "q" && v == cb),
        "callback must survive URL decoding, got {q:?}"
    );
    assert!(
        q.iter().any(|(k, _)| k == "page"),
        "the observed parameter must still be present"
    );

    // Body and header carry the marker raw.
    let (s, residual) = probe::substitute_oast_spec(
        &spec(
            "https://t/test",
            Some(&format!("<x xmlns:u=\"{ph}\">1</x>")),
            vec![("X-Callback".into(), ph.into())],
        ),
        ph,
        cb,
    );
    assert!(!residual);
    assert_eq!(
        s.body.expect("body kept").1,
        format!("<x xmlns:u=\"{cb}\">1</x>")
    );
    assert_eq!(s.extra_headers[0].1, cb);

    // Nothing to replace means the token never left: that is reported, not answered.
    let (s, residual) =
        probe::substitute_oast_spec(&spec("https://t.test/search?q=safe", None, vec![]), ph, cb);
    assert!(residual, "an unmatched placeholder must be visible: {s:?}");
    assert!(!s.url.contains(cb));
}

/// The exploit loop's query probes name the parameter they found, so the payload
/// key usually collides with one the crawler already saw. Appending a second
/// occurrence leaves the application free to read the *original* value while the
/// probe reports a negative for the payload, so the payload must win.
#[test]
fn a_query_payload_replaces_the_observed_value_for_the_same_parameter() {
    let s = build_request(
        &case("GET", "/search?q=term", Some("{\"q\": \"1 AND 1=1\"}")),
        "http://h",
    )
    .unwrap();
    let parsed = reqwest::Url::parse(&s.url).unwrap();
    let q: Vec<String> = parsed
        .query_pairs()
        .filter(|(k, _)| k == "q")
        .map(|(_, v)| v.to_string())
        .collect();
    assert_eq!(
        q,
        vec!["1 AND 1=1".to_string()],
        "the parameter must appear exactly once with the payload's value: {}",
        s.url
    );
    // The value the probe claims to have tested is the value recorded as sent.
    assert!(
        s.sent_values.iter().any(|v| v == "1 AND 1=1"),
        "{:?}",
        s.sent_values
    );

    // A parameter the route never carried is still added, and untouched params survive.
    let other = build_request(
        &case("GET", "/search?q=term&page=2", Some("{\"q\": \"x\"}")),
        "http://h",
    )
    .unwrap();
    let parsed = reqwest::Url::parse(&other.url).unwrap();
    let got: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("q".to_string(), "x".to_string()),
            ("page".to_string(), "2".to_string())
        ],
        "order preserved, collisions resolved, others kept: {}",
        other.url
    );

    // Free text has no key of its own, so it lands in `q` as before and cannot
    // displace an observed parameter.
    let free = build_request(&case("GET", "/s?z=1", Some("' OR '1'='1")), "http://h").unwrap();
    let parsed = reqwest::Url::parse(&free.url).unwrap();
    let got: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(got[0].0, "z");
    assert_eq!(got[0].1, "1");
    assert_eq!(got.len(), 2, "{}", free.url);
}

#[test]
fn an_operator_key_reaches_a_parameter_instead_of_becoming_q() {
    // Measured wire behaviour, which the planner has to match. A NoSQL operator key is only a
    // parameter if the form detector accepts `key[$op]`; before the fix in `form_key_re` the
    // whole payload was treated as free text and sent as `?q=filter%5B%24ne%5D%3Dreadyhai-x`, so
    // the operator was the *value of an unrelated parameter*. The probe then measured nothing
    // while still reporting the endpoint as tested and clean.
    let get = build_request(
        &case("GET", "/api/search", Some("filter[$ne]=readyhai-x")),
        "http://h",
    )
    .unwrap();
    assert!(
        get.url.contains("filter%5B%24ne%5D=readyhai-x"),
        "bracket key must arrive percent-encoded: {}",
        get.url
    );
    assert!(
        !get.url.contains("q=filter"),
        "the payload was demoted to a free-text `q=` value: {}",
        get.url
    );

    // The falsifying sibling differs only in the operator, on the same key.
    let fals = build_request(
        &case("GET", "/api/search", Some("filter[$eq]=readyhai-x")),
        "http://h",
    )
    .unwrap();
    assert!(
        fals.url.contains("filter%5B%24eq%5D=readyhai-x"),
        "{}",
        fals.url
    );

    // A leading `$` is still not a parameter name, so free text keeps its own branch.
    let free = build_request(&case("GET", "/s?z=1", Some("$where=1")), "http://h").unwrap();
    println!("FREEURL {}", free.url);

    // JSON bodies carry the operator as a *document*, not as a quoted string.
    let post = build_request(
        &case(
            "POST",
            "/api/search",
            Some(r#"{"filter":{"$ne":"readyhai-x"}}"#),
        ),
        "http://h",
    )
    .unwrap();
    let (ctype, body) = post.body.expect("POST must carry a body");
    assert_eq!(ctype, "application/json");
    let doc: serde_json::Value = serde_json::from_str(&body).expect("valid JSON body");
    assert_eq!(
        doc["filter"],
        serde_json::json!({ "$ne": "readyhai-x" }),
        "the operator must be a nested document; a quoted string is a literal-string compare: {body}"
    );
}

// ---------------------------------------------------------------- GraphQL companions on the wire

/// A tiny GraphQL-shaped server that replies according to the *body* it receives and records every
/// query it was sent. Needed because the GraphQL soundness rules depend entirely on companion
/// requests existing: a control that is never sent makes every row inconclusive, and a resolve
/// request that is never sent makes every disclosure unprovable. Neither failure is visible in the
/// oracle's unit tests, which only ever see an `evidence` struct someone handed it.
fn graphql_server(
    reply: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    graphql_server_logging(
        |raw| {
            serde_json::from_str::<serde_json::Value>(raw)
                .ok()
                .and_then(|v| v.get("query")?.as_str().map(str::to_string))
                .unwrap_or_default()
        },
        reply,
    )
}

/// The same server, but the recorded value per request is whatever `extract` says.
///
/// The default above records the parsed `query` field, which is the *right* thing for classes that
/// send one document per request — and the wrong thing for a class that sends a JSON **array**: an
/// array body has no `query` key, so it is logged as the empty string and a test cannot tell the
/// batch from a request that carried nothing. Recording the raw body is what lets a test prove a
/// composed body actually left this process.
fn graphql_server_logging(
    extract: impl Fn(&str) -> String + Send + Sync + 'static,
    reply: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let reply = std::sync::Arc::new(reply);
    let extract = std::sync::Arc::new(extract);
    {
        let (lg, reply, extract) = (log.clone(), reply.clone(), extract.clone());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (lg, reply, extract) = (lg.clone(), reply.clone(), extract.clone());
                std::thread::spawn(move || {
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        let n = s.read(&mut tmp).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let len: usize = head
                        .lines()
                        .find_map(|x| {
                            x.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        let n = s.read(&mut tmp).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = String::from_utf8_lossy(&buf[head_end..head_end + len]).to_string();
                    let key = extract(&body);
                    lg.lock().unwrap().push(key.clone());
                    let (status, payload) = reply(&key);
                    let _ = write!(
                        s,
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = s.flush();
                });
            }
        });
    }
    (base, log)
}

fn gql_case(oracle: ProbeOracle, payload: &str) -> PlannedCase {
    let mut c = case("POST", "/graphql", Some(payload));
    c.technique = "authz".into();
    c.content_type = Some("application/json".into());
    c.probe_oracle = Some(oracle);
    c
}

fn gql_spec(base: &str, payload: &str) -> RequestSpec {
    spec(
        &format!("{base}/graphql"),
        Some(payload),
        vec![("Content-Type".into(), "application/json".into())],
    )
}

/// Judge an executed probe end to end and return the GraphQL class's own check.
///
/// The *aggregate* verdict is deliberately not asserted: a GraphQL case carries technique `authz`,
/// so the generic authz check also speaks on the same row and (pre-existing, unrelated to this
/// class) reports INCONCLUSIVE when nothing in discovery says the route is protected. Asserting the
/// aggregate here would be asserting that other module's behaviour, and hiding a real GraphQL
/// verdict behind it is exactly the kind of confusion these tests exist to prevent.
fn gql_verdict(c: &PlannedCase, out: &ProbeOutcome) -> (crate::agent::oracle::Verdict, String) {
    let judged = crate::agent::oracle::judge(
        c,
        &crate::agent::oracle::Observation {
            truncated: false,
            status: out.seen.status,
            content_type: "application/json",
            headers: &[],
            body: &out.seen.body,
            sent_values: &[],
            is_spa_shell: false,
            authenticated: false,
            https: false,
            request_body: None,
            origin: None,
            latency_ms: 1,
            probe: Some(&out.evidence),
        },
    );
    judged
        .checks
        .iter()
        .find(|k| k.code.starts_with("graphql_"))
        .map(|k| (k.verdict, k.detail.clone()))
        .unwrap_or_else(|| panic!("no graphql_ check in the judgement: {:?}", judged.checks))
}

const CONTROL_OK: &str = r#"{"data":{"__typename":"Query"}}"#;
const NO_SCHEMA: &str = r#"{"data":{"__schema":null}}"#;

/// The executability control must actually leave this process. Everything the GraphQL class claims
/// about a *refusal* rests on it, so a planner that attaches the oracle while the executor stays
/// silent would make every hardened endpoint read as inconclusive — a regression that would look
/// like improved caution and never be noticed.
#[test]
fn the_graphql_introspection_probe_actually_sends_its_executability_control() {
    let (base, log) = graphql_server(|q| {
        if q.contains("__typename") && !q.contains("__schema") {
            (200, CONTROL_OK.into())
        } else {
            (200, NO_SCHEMA.into())
        }
    });
    let c = gql_case(
        ProbeOracle::GraphqlIntrospection,
        r#"{"query":"{__schema{types{name}}}"}"#,
    );
    let cl = clients_for(&base);
    let auth = resolve_auth(&Auth::None, &Credentials::none());
    let mut b = RunBudget::new(100, 50, Duration::from_secs(60), 0.0);
    let out = send_with_probe_oracle(
        &cl,
        &base,
        "127.0.0.1:0",
        &mut b,
        &c,
        &gql_spec(&base, r#"{"query":"{__schema{types{name}}}"}"#),
        &auth,
        false,
        None,
    )
    .unwrap();
    let sent = log.lock().unwrap().clone();
    assert_eq!(
        sent.len(),
        2,
        "expected the introspection query and the {{__typename}} control, got {sent:?}"
    );
    let control = out
        .evidence
        .control
        .as_ref()
        .expect("control evidence recorded");
    assert_eq!(control.status, 200);
    assert!(control.body.contains("__typename"), "{}", control.body);
    // And the control goes out *before* the verdict is computed from it, on the same case body:
    // a different path or payload would make it a control for something else.
    let (verdict, detail) = gql_verdict(&c, &out);
    assert_eq!(
        verdict,
        crate::agent::oracle::Verdict::Pass,
        "a gated refusal should PASS: {detail}"
    );
    assert!(
        detail.contains("resolves"),
        "must cite the control: {detail}"
    );
}

// ---- field-authority ordering bypass: what the executor actually puts on the wire ----
//
// These are the only tests that can catch the bug this lane exists to fix. The oracle's unit tests
// are handed an evidence struct someone assembled, so a composed batch that never leaves the
// process looks exactly like a batch that was sent and refused. Only a listening socket knows.

mod field_authority {
    use super::*;

    const SCHEMA: &str = r#"{"data":{"__schema":{"queryType":{"name":"Query","fields":[{"name":"alphaLeaf"},{"name":"secretLedger"}]}}}}"#;
    /// Schema order reversed relative to the one above: the gated field is listed *first*.
    const SCHEMA_GATE_FIRST: &str = r#"{"data":{"__schema":{"queryType":{"fields":[{"name":"secretLedger"},{"name":"alphaLeaf"}]}}}}"#;
    const LEAK: &str =
        r#"[{"data":{"alphaLeaf":{"id":"ln-1"}}},{"data":{"secretLedger":{"total":42}}}]"#;
    const HONOURED: &str = r#"[{"data":{"alphaLeaf":{"id":"ln-1"}}},{"data":{"secretLedger":null},"errors":[{"message":"Forbidden: missing scope ledger:read"}]}]"#;
    const BATCH: &str = r#"[{"query":"{ alphaLeaf }"},{"query":"{ secretLedger }"}]"#;

    /// One server, shaped like the class: it keys its answers off the **raw** body, because the
    /// default harness parses `query` and therefore cannot see an array body at all.
    fn server(
        schema: &'static str,
        batch_reply: &'static str,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        graphql_server_logging(
            |raw| raw.to_string(),
            move |raw| {
                if raw.starts_with('[') {
                    (200, batch_reply.to_string())
                } else if raw.contains("__schema") {
                    (200, schema.to_string())
                } else if raw.contains("secretLedger") {
                    (200, r#"{"data":{"secretLedger":null},"errors":[{"message":"Forbidden: missing scope ledger:read for field 'secretLedger' on type 'Query'."}]}"#.to_string())
                } else if raw.contains("alphaLeaf") {
                    (200, r#"{"data":{"alphaLeaf":{"id":"ln-1"}}}"#.to_string())
                } else {
                    (200, CONTROL_OK.to_string())
                }
            },
        )
    }

    fn run(base: &str, placeholder: &str) -> super::ProbeOutcome {
        let c = gql_case(ProbeOracle::GraphqlFieldAuthority, placeholder);
        let cl = clients_for(base);
        let auth = resolve_auth(&Auth::None, &Credentials::none());
        let mut b = RunBudget::new(100, 50, Duration::from_secs(60), 0.0);
        // POST, like the planner builds for a GraphQL endpoint: the class rewrites a body, and a
        // bodyless method must not be able to reach the arm at all.
        let mut spec = gql_spec(base, placeholder);
        spec.method = "POST";
        send_with_probe_oracle(
            &cl,
            base,
            "127.0.0.1:0",
            &mut b,
            &c,
            &spec,
            &auth,
            false,
            None,
        )
        .unwrap()
    }

    const PLACEHOLDER: &str = r#"{"query":"{__typename}"}"#;

    /// B3, the fatal one: the composed batch must be the request whose response is judged. An arm
    /// placed after the primary send composes a body nobody ever transmits, the judge grades the
    /// `{__typename}` placeholder, and every endpoint in the world reads as "not batchable" — a
    /// class that reports nothing while its tests stay green.
    #[test]
    fn the_composed_batch_is_the_request_that_reaches_the_wire() {
        let (base, log) = server(SCHEMA, LEAK);
        let out = run(&base, PLACEHOLDER);
        let sent = log.lock().unwrap().clone();

        // Discovery first, batch last: the batch is the PRIMARY, so it is the final request, and it
        // is byte-identical to what the oracle's own builder produces.
        assert_eq!(
            sent.last().map(String::as_str),
            Some(BATCH),
            "the batch body must be what left this process, got {sent:?}"
        );
        assert_eq!(
            sent.len(),
            5,
            "control + schema + 2 solos + batch, got {sent:?}"
        );
        assert_eq!(
            sent.first().map(String::as_str),
            Some(r#"{"query":"{ __typename }"}"#),
            "leg 0 must be the executability control, got {:?}",
            sent.first()
        );
        // And the response the judge graded IS the batch reply.
        assert!(
            out.seen.body.contains("total"),
            "the judged response must be the batch answer, got {}",
            out.seen.body
        );

        let (verdict, detail) = super::gql_verdict(
            &gql_case(ProbeOracle::GraphqlFieldAuthority, PLACEHOLDER),
            &out,
        );
        assert_eq!(
            verdict,
            crate::agent::oracle::Verdict::Fail,
            "a served gated field in element 2 is the finding: {detail}"
        );
        assert!(detail.contains("secretLedger"), "{detail}");
    }

    /// B1: the arm must record its OWN `{ __typename }` control. If it inherited the introspection
    /// arm's behaviour, `gate()` reads the wrong snapshot (or none) and every defect becomes
    /// inconclusive — a regression that reads as caution.
    #[test]
    fn the_control_and_schema_legs_are_recorded_separately() {
        let (base, _log) = server(SCHEMA, LEAK);
        let out = run(&base, PLACEHOLDER);
        let control = out
            .evidence
            .control
            .as_ref()
            .expect("executability control recorded");
        assert!(
            control.body.contains("\"__typename\":\"Query\""),
            "control must be the resolved `__typename` reply, got {}",
            control.body
        );
        let baseline = out
            .evidence
            .baseline
            .as_ref()
            .expect("schema baseline recorded");
        assert!(
            baseline.body.contains("secretLedger"),
            "baseline must be the schema answer the names came from, got {}",
            baseline.body
        );
        assert_eq!(
            out.evidence.graphql_resolve.len(),
            2,
            "one solo probe per discovered name"
        );
    }

    /// B5: schema order must not veto the test. Here the gated field is listed FIRST, so any
    /// discovery loop that requires the opener before the gated field finds "no pair" and silently
    /// stops testing this class on exactly the schemas where the bug is most likely.
    #[test]
    fn a_gated_field_listed_first_still_produces_a_batch_in_the_right_order() {
        let (base, log) = server(SCHEMA_GATE_FIRST, LEAK);
        let out = run(&base, PLACEHOLDER);
        let sent = log.lock().unwrap().clone();
        assert_eq!(
            sent.last().map(String::as_str),
            Some(BATCH),
            "readable field first, gated field second, whatever the schema order: {sent:?}"
        );
        let (verdict, detail) = super::gql_verdict(
            &gql_case(ProbeOracle::GraphqlFieldAuthority, PLACEHOLDER),
            &out,
        );
        assert_eq!(verdict, crate::agent::oracle::Verdict::Fail, "{detail}");
    }

    /// The clean side, same wire sequence: the second element comes back null, and that is a
    /// non-finding. Pinned here (not just in the oracle's unit tests) because it is the *pair* of
    /// requests that decides it — if the solos were never sent there is no refusal to contradict.
    #[test]
    fn a_server_that_refuses_the_second_element_leaves_inconclusive() {
        let (base, log) = server(SCHEMA, HONOURED);
        let out = run(&base, PLACEHOLDER);
        assert_eq!(log.lock().unwrap().len(), 5);
        let (verdict, detail) = super::gql_verdict(
            &gql_case(ProbeOracle::GraphqlFieldAuthority, PLACEHOLDER),
            &out,
        );
        assert_eq!(
            verdict,
            crate::agent::oracle::Verdict::Inconclusive,
            "a refused second element is the safe answer, not a finding: {detail}"
        );
        assert!(detail.contains("ordering honoured"), "{detail}");
    }

    /// An endpoint that does not accept arrays at all (HTTP 400 + one error object) must be reported
    /// as "batching refused", and the primary body must still be the batch: without the rewrite the
    /// 400 would be describing the placeholder, which would be a lie about the target.
    #[test]
    fn an_endpoint_that_rejects_batches_is_described_as_rejecting_batches() {
        let (base, log) = graphql_server_logging(
            |raw| raw.to_string(),
            |raw| {
                if raw.starts_with('[') {
                    (
                        400,
                        r#"{"errors":[{"message":"Batch operations are disabled"}]}"#.to_string(),
                    )
                } else if raw.contains("__schema") {
                    (200, SCHEMA.to_string())
                } else if raw.contains("secretLedger") {
                    (200, r#"{"data":{"secretLedger":null},"errors":[{"message":"Forbidden: missing scope ledger:read"}]}"#.to_string())
                } else if raw.contains("alphaLeaf") {
                    (200, r#"{"data":{"alphaLeaf":{"id":"ln-1"}}}"#.to_string())
                } else {
                    (200, CONTROL_OK.to_string())
                }
            },
        );
        let out = run(&base, PLACEHOLDER);
        let sent = log.lock().unwrap().clone();
        assert_eq!(sent.last().map(String::as_str), Some(BATCH), "{sent:?}");
        let (verdict, detail) = super::gql_verdict(
            &gql_case(ProbeOracle::GraphqlFieldAuthority, PLACEHOLDER),
            &out,
        );
        assert_eq!(
            verdict,
            crate::agent::oracle::Verdict::Inconclusive,
            "{detail}"
        );
        assert!(detail.contains("batching refused"), "{detail}");
    }

    /// Nothing to pair (a one-field schema) must leave the planned placeholder untouched on the
    /// wire — a batch composed from names the schema never listed would be a finding about a
    /// request that never tested anything.
    #[test]
    fn a_schema_with_one_field_sends_no_batch() {
        let (base, log) = graphql_server_logging(
            |raw| raw.to_string(),
            |raw| {
                if raw.contains("__schema") {
                    (
                        200,
                        r#"{"data":{"__schema":{"queryType":{"fields":[{"name":"alphaLeaf"}]}}}}"#
                            .to_string(),
                    )
                } else {
                    (200, CONTROL_OK.to_string())
                }
            },
        );
        let out = run(&base, PLACEHOLDER);
        let sent = log.lock().unwrap().clone();
        assert!(
            !sent.iter().any(|b| b.starts_with('[')),
            "no batch may be composed from one name: {sent:?}"
        );
        assert_eq!(
            sent.last().map(String::as_str),
            Some(PLACEHOLDER),
            "the primary must stay as planned: {sent:?}"
        );
        let (verdict, detail) = super::gql_verdict(
            &gql_case(ProbeOracle::GraphqlFieldAuthority, PLACEHOLDER),
            &out,
        );
        assert_eq!(
            verdict,
            crate::agent::oracle::Verdict::Inconclusive,
            "{detail}"
        );
        assert!(detail.contains("<2 names"), "{detail}");
    }
}

/// The disclosure class needs a request that can only be built *after* the response arrives, which
/// is the one shape in this executor that reads the body mid-flight. If it silently never fires,
/// every suggestion stays inconclusive forever and the class reports nothing while looking correct.
#[test]
fn the_suggestion_probe_sends_one_resolve_request_per_leaked_name() {
    let (base, log) = graphql_server(|q| {
        if q.contains("__typename") && !q.contains("rh0") {
            return (200, CONTROL_OK.into());
        }
        if q.contains("rh0") {
            // Only `user` resolves; `users` is an object field needing a sub-selection, which is the
            // real reason names are resolved one at a time.
            return if q.contains("rh0: user}") {
                (200, r#"{"data":{"rh0":{"id":"7"}}}"#.into())
            } else {
                (
                    200,
                    r#"{"errors":[{"message":"Field 'users' of type '[User]' must have a selection"}]}"#
                        .into(),
                )
            };
        }
        (
            200,
            r#"{"errors":[{"message":"Cannot query field 'usr' on type 'Query'. Did you mean 'user' or 'users'?"}]}"#
                .into(),
        )
    });
    let payload = r#"{"query":"{ usr secrts profil }"}"#;
    let c = gql_case(
        ProbeOracle::GraphqlSchemaDisclosure {
            probe_names: vec!["usr".into(), "secrts".into(), "profil".into()],
            resolve_template: r#"{"query":"{__READYHAI_FIELDS__}"}"#.into(),
        },
        payload,
    );
    let cl = clients_for(&base);
    let auth = resolve_auth(&Auth::None, &Credentials::none());
    let mut b = RunBudget::new(100, 50, Duration::from_secs(60), 0.0);
    let out = send_with_probe_oracle(
        &cl,
        &base,
        "127.0.0.1:0",
        &mut b,
        &c,
        &gql_spec(&base, payload),
        &auth,
        false,
        None,
    )
    .unwrap();
    let sent = log.lock().unwrap().clone();
    let resolves: Vec<&String> = sent.iter().filter(|q| q.contains("rh0")).collect();
    assert_eq!(
        resolves.len(),
        2,
        "one request per suggested name, not one combined query: {sent:?}"
    );
    assert_eq!(
        out.evidence.graphql_resolve.len(),
        2,
        "both attempts recorded, including the one that failed validation"
    );
    // End to end: the pair-proof completes, which the oracle alone cannot demonstrate.
    let (verdict, detail) = gql_verdict(&c, &out);
    assert_eq!(
        verdict,
        crate::agent::oracle::Verdict::Fail,
        "leaked name + resolving field = finding: {detail}"
    );
    assert!(
        detail.contains("`user`"),
        "names the resolved field: {detail}"
    );
}

/// A budget that runs out mid-pair must not fabricate evidence and must not crash: the row has to
/// report that nothing was resolved rather than imply a resolve attempt that never happened.
#[test]
fn a_budget_out_graphql_probe_reports_that_nothing_was_resolved() {
    let (base, log) = graphql_server(|q| {
        if q.contains("rh0") {
            return (200, r#"{"data":{"rh0":"secret"}}"#.into());
        }
        (
            200,
            r#"{"errors":[{"message":"Did you mean 'secrets'?"}]}"#.into(),
        )
    });
    let payload = r#"{"query":"{ secrts }"}"#;
    let c = gql_case(
        ProbeOracle::GraphqlSchemaDisclosure {
            probe_names: vec!["secrts".into()],
            resolve_template: r#"{"query":"{__READYHAI_FIELDS__}"}"#.into(),
        },
        payload,
    );
    let cl = clients_for(&base);
    let auth = resolve_auth(&Auth::None, &Credentials::none());
    // One request for the primary, none left for anything else.
    let mut b = RunBudget::new(100, 1, Duration::from_secs(60), 0.0);
    let out = send_with_probe_oracle(
        &cl,
        &base,
        "127.0.0.1:0",
        &mut b,
        &c,
        &gql_spec(&base, payload),
        &auth,
        false,
        None,
    )
    .unwrap();
    assert!(
        out.evidence.graphql_resolve.is_empty(),
        "no budget, no resolve evidence"
    );
    let (verdict, detail) = gql_verdict(&c, &out);
    // The names still came from the target's schema, so exhausting the budget does not erase the
    // enumeration claim — but the row must say the read was never attempted, rather than letting a
    // reader assume a resolve request ran and failed.
    assert_eq!(verdict, crate::agent::oracle::Verdict::Fail, "{detail}");
    assert!(
        detail.contains("no resolve request was built or recorded"),
        "must not imply an attempt: {detail}"
    );
    assert!(
        detail.contains("not proven readable"),
        "an un-attempted resolve must not read as a disclosed value: {detail}"
    );
    assert!(
        !log.lock().unwrap().iter().any(|q| q.contains("rh0")),
        "an exhausted budget must not send the request anyway"
    );
}
