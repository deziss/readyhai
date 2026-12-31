use std::future::IntoFuture;

use serde_json::{Value, json};

use super::http::{MAX_BODY_BYTES, router, validate_mcp_token};

const TOKEN: &str = "mcp-test-token-0123456789";

/// Serve the real router on an ephemeral loopback port and return its base URL.
async fn start() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(axum::serve(listener, router(TOKEN)).into_future());
    format!("http://{addr}/mcp")
}

async fn post(url: &str, auth: Option<&str>, body: Value) -> reqwest::Response {
    let mut req = reqwest::Client::new()
        .post(url)
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-06-18")
        .json(&body);
    if let Some(a) = auth {
        req = req.header("Authorization", a);
    }
    req.send().await.unwrap()
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

#[test]
fn token_policy_matches_the_rest_api() {
    assert!(validate_mcp_token(None).is_err());
    assert!(validate_mcp_token(Some("short")).is_err());
    assert!(validate_mcp_token(Some("has space in it 0123456789")).is_err());
    assert!(validate_mcp_token(Some("rh-dev-token-9f8e7d6c5b4a3210")).is_err());
    assert_eq!(validate_mcp_token(Some(TOKEN)).unwrap(), TOKEN);
}

#[tokio::test]
async fn refuses_missing_and_wrong_tokens() {
    let url = start().await;
    let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    for auth in [
        None,
        Some("Bearer nope-nope-nope-nope"),
        Some("Basic Zm9vOmJhcg=="),
        Some(TOKEN),
    ] {
        let r = post(&url, auth, msg.clone()).await;
        assert_eq!(r.status(), 401, "auth {auth:?}");
        assert_eq!(r.headers()["www-authenticate"], "Bearer");
    }
}

#[tokio::test]
async fn initialize_list_and_call_with_the_right_token() {
    let url = start().await;
    let r = post(
        &url,
        Some(&bearer()),
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25"}}),
    )
    .await;
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(v["result"]["serverInfo"]["name"], "readyhai");

    let r = post(
        &url,
        Some(&bearer()),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    assert_eq!(r.status(), 202);
    assert!(r.text().await.unwrap().is_empty());

    let r = post(
        &url,
        Some(&bearer()),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let v: Value = r.json().await.unwrap();
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 8, "{names:?}");
    assert!(names.contains(&"readyhai_scan") && names.contains(&"readyhai_agent_swarm"));
    let reads: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| {
            t["annotations"]["readOnlyHint"]
                .as_bool()
                .expect("every tool says whether it only reads")
        })
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        reads,
        [
            "readyhai_checks",
            "readyhai_run",
            "readyhai_findings",
            "readyhai_agent_status"
        ]
    );

    let r = post(
        &url,
        Some(&bearer()),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "readyhai_checks", "arguments": {}}}),
    )
    .await;
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["result"]["isError"], false);
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"id\"")
    );

    // A tool error is a result with isError, not an HTTP error.
    let r = post(
        &url,
        Some(&bearer()),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "readyhai_run", "arguments": {"id": "no-such-run"}}}),
    )
    .await;
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["result"]["isError"], true);
}

#[tokio::test]
async fn root_confinement_applies_over_http() {
    let url = start().await;
    let r = post(
        &url,
        Some(&bearer()),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {"name": "readyhai_scan", "arguments": {"target": "/etc"}}}),
    )
    .await;
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["result"]["isError"], true);
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("READYHAI_ALLOWED_ROOTS")
    );
}

#[tokio::test]
async fn write_switch_applies_over_http() {
    // The swarm refuses dry_run=false unless READYHAI_MCP_ALLOW_WRITES=1 on the server; tests do not set it.
    let url = start().await;
    let r = post(&url, Some(&bearer()), json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {"name": "readyhai_agent_swarm", "arguments": {"target": "https://app.example.com", "dry_run": false}}})).await;
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["result"]["isError"], true);
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("READYHAI_MCP_ALLOW_WRITES")
    );
}

#[tokio::test]
async fn origin_method_body_and_json_rules() {
    let url = start().await;
    let r = reqwest::Client::new()
        .post(&url)
        .header("Authorization", bearer())
        .header("Origin", "https://evil.example")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let r = reqwest::Client::new()
        .get(&url)
        .header("Authorization", bearer())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 405);
    assert_eq!(r.headers()["allow"], "POST");

    let r = reqwest::Client::new()
        .post(&url)
        .header("Authorization", bearer())
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(r.json::<Value>().await.unwrap()["error"]["code"], -32700);

    let r = post(
        &url,
        Some(&bearer()),
        json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]),
    )
    .await;
    assert_eq!(r.status(), 400);

    let big = "a".repeat(MAX_BODY_BYTES + 16);
    let r = reqwest::Client::new()
        .post(&url)
        .header("Authorization", bearer())
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"x": big}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
}
