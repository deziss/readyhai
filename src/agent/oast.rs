//! Ephemeral out-of-band application security testing (OAST) HTTP callback collector.
//!
//! Binds a dedicated OS thread with a single-threaded Tokio + Axum HTTP server (`127.0.0.1:0` by
//! default, overridable via `READYHAI_OAST_BIND` / `READYHAI_OAST_URL`) so synchronous executors,
//! verifiers, and tests can issue unique callback URLs and deterministically detect SSRF / blind
//! XXE / blind RCE callbacks without external network dependencies.

use axum::{
    Router,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, Method, StatusCode},
    routing::any,
};
use rand::RngExt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::llm::untrusted::redact_then_truncate;

const MAX_TOKENS: usize = 512;
const MAX_HITS_PER_TOKEN: usize = 8;

/// Recorded callback hit on [`OastCollector`].
///
/// Serialisable because a collector the *target* can reach usually runs in another process (or
/// another machine): hits have to cross the wire to reach the scanner that armed the probe.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OastHit {
    pub token: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub remote: String,
    pub user_agent: String,
    pub ts_ms: u64,
}

impl OastHit {
    /// Short non-secret summary suitable for defect evidence.
    pub fn summary(&self) -> String {
        format!(
            "{} {} from {} (ua: {})",
            self.method, self.path, self.remote, self.user_agent
        )
    }
}

/// Hostnames and addresses that mean "this machine". `::1`, `0.0.0.0` and `localhost` are included;
/// a raw IPv6 without brackets never reaches here.
fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h == "::1" || h == "0.0.0.0" || h.starts_with("127.") {
        return true;
    }
    // `::1` written with brackets, and IPv4-mapped forms some proxies hand back.
    if let Some(v6) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let v6 = v6.to_string();
        if v6 == "::1" || v6 == "::" {
            return true;
        }
        if let Some(mapped) = v6.strip_prefix("::ffff:") {
            return is_loopback_host(mapped);
        }
        return false;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return ip.is_loopback() || ip.is_unspecified();
    }
    false
}

#[derive(Default)]
struct Registry {
    hits: HashMap<String, Vec<OastHit>>,
}

/// Distinct tokens a *standalone* collector tracks. It did not issue them, so it needs a ceiling:
/// without one, unrelated traffic to a port the collector happens to listen on grows the map.
const MAX_TRACKED_TOKENS: usize = 2048;

#[derive(Clone)]
struct SharedState {
    registry: Arc<Mutex<Registry>>,
    cv: Arc<Condvar>,
    /// Standalone collector (`readyhai oast serve`): record a hit for *any* token, not only ones
    /// this process issued. It hands callback URLs to a scanner in another process, so by
    /// definition it has never seen the token that lands.
    track_any_token: bool,
    /// Credential for reading callbacks back over `GET /oast`. The token itself travels inside the
    /// payload the *target* controls, so it cannot double as the read credential -- otherwise
    /// anything able to observe or guess a payload could fabricate a confirmed SSRF.
    poll_secret: String,
}

impl SharedState {
    fn local() -> Self {
        SharedState {
            registry: Arc::new(Mutex::new(Registry::default())),
            cv: Arc::new(Condvar::new()),
            track_any_token: false,
            poll_secret: String::new(),
        }
    }
}

/// Active OAST callback HTTP listener. Shut down gracefully when dropped.
/// Where callback hits come from.
enum Source {
    /// This process owns the listener; hits land in the registry below.
    Local(SharedState),
    /// Another ReadyHai collector -- usually `readyhai oast serve` on a host the *target* can dial
    /// -- owns the listener, and this process retrieves hits by polling `GET /oast`. Before this
    /// existed, pointing `READYHAI_OAST_URL` at a remote collector armed probes whose callbacks
    /// landed somewhere nobody looked: the same false negative as a loopback bind, moved one hop
    /// away and made to look like configuration.
    Remote {
        client: reqwest::blocking::Client,
        poll_url: String,
        secret: String,
        hits: Arc<Mutex<HashMap<String, Vec<OastHit>>>>,
        cv: Arc<Condvar>,
    },
}

pub struct OastCollector {
    base_url: String,
    shared: SharedState,
    source: Source,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl OastCollector {
    /// Start listening using `READYHAI_OAST_BIND` (default `127.0.0.1:0`) and `READYHAI_OAST_URL`
    /// if provided.
    pub fn start() -> Result<Self, String> {
        let url = Self::env_trimmed("READYHAI_OAST_URL");
        let secret = Self::env_trimmed("READYHAI_OAST_SECRET");
        // A named collector *plus its secret* means the operator runs one the target can dial:
        // attach to it and poll for hits. Only a URL (no secret) is the older mode -- that URL is
        // still advertised in probes while this process keeps its own listener, which is the right
        // thing when the collector is this same listener reached by another name (docker host,
        // port-forward). Setting a URL without a secret against a *separate* collector would arm
        // probes whose callbacks nobody reads; that is what the secret is for.
        if let (Some(u), Some(s)) = (url.as_deref(), secret.as_deref()) {
            match Self::start_remote(u, s) {
                Ok(c) => return Ok(c),
                // Loud, but not fatal: a half-configured channel must not silently degrade into a
                // loopback listener that reports "no callback" for a remote target.
                Err(e) => return Err(format!("READYHAI_OAST_SECRET is set but unusable: {e}")),
            }
        }
        let bind =
            Self::env_trimmed("READYHAI_OAST_BIND").unwrap_or_else(|| "127.0.0.1:0".to_string());
        Self::start_on(&bind, url.as_deref())
    }

    fn env_trimmed(key: &str) -> Option<String> {
        std::env::var(key)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Start listening on `bind_addr`, advertising `advertise_base` (or `http://127.0.0.1:<port>`).
    pub fn start_on(bind_addr: &str, advertise_base: Option<&str>) -> Result<Self, String> {
        Self::start_on_internal(bind_addr, advertise_base, false, "")
    }

    fn start_on_internal(
        bind_addr: &str,
        advertise_base: Option<&str>,
        track_any_token: bool,
        poll_secret: &str,
    ) -> Result<Self, String> {
        let addr_str = bind_addr.to_string();
        let adv = advertise_base.map(|s| s.trim_end_matches('/').to_string());
        let shared = SharedState {
            registry: Arc::new(Mutex::new(Registry::default())),
            cv: Arc::new(Condvar::new()),
            track_any_token,
            poll_secret: poll_secret.to_string(),
        };
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<SocketAddr, String>>(1);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let thread_shared = shared.clone();

        let handle = std::thread::Builder::new()
            .name("readyhai-oast".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("oast runtime error: {e}")));
                        return;
                    }
                };
                rt.block_on(async move {
                    let listener = match tokio::net::TcpListener::bind(&addr_str).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ =
                                ready_tx.send(Err(format!("oast bind '{addr_str}' failed: {e}")));
                            return;
                        }
                    };
                    let local_addr = match listener.local_addr() {
                        Ok(a) => a,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("oast local_addr failed: {e}")));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(local_addr));

                    let app = Router::new()
                        .route("/oast", any(handle_poll))
                        .route("/oast/{token}", any(handle_hit))
                        .route("/oast/{token}/{*rest}", any(handle_hit_rest))
                        .with_state(thread_shared);

                    let _ = axum::serve(
                        listener,
                        app.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .with_graceful_shutdown(async move {
                        let _ = stop_rx.await;
                    })
                    .await;
                });
            })
            .map_err(|e| format!("failed to spawn oast thread: {e}"))?;

        let local_addr = ready_rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|e| format!("oast listener startup timed out: {e}"))??;
        let base_url = adv.unwrap_or_else(|| {
            let host = match local_addr.ip() {
                ip if ip.is_unspecified() => "127.0.0.1".to_string(),
                ip if ip.is_ipv6() => format!("[{ip}]"),
                ip => ip.to_string(),
            };
            format!("http://{host}:{}", local_addr.port())
        });

        Ok(OastCollector {
            base_url,
            source: Source::Local(shared.clone()),
            shared,
            shutdown: Some(stop_tx),
            handle: Some(handle),
        })
    }

    /// Whether silence from this channel can be trusted as a negative result.
    ///
    /// A local listener is always answerable: it is this process, and either a hit arrived or it did
    /// not. A remote one is not: if the collector is down, or rejects our secret, then no callback
    /// could have been read *even if the target reached out*, and reporting "no callback" would be
    /// the exact false negative this module keeps having to remove. Callers use this to report the
    /// angle `not_evaluated` instead of scoring it.
    pub fn channel_healthy(&self) -> bool {
        match &self.source {
            Source::Local(_) => true,
            Source::Remote {
                client,
                poll_url,
                secret,
                ..
            } => {
                // Probe with a token that cannot exist: a 200 (empty list) means the collector is
                // up and accepts our secret; anything else is an unreadable channel.
                poll_collector(client, poll_url, secret, "readyhai-health-check").is_ok()
            }
        }
    }

    /// Run the collector in *standalone* mode: reachable by a target, handing out callback URLs to a
    /// scanner in another process. Unlike the in-process collector this one records a hit for any
    /// token it is shown (it did not issue them) and requires a poll secret to report them.
    ///
    /// The secret is returned so the operator can give it to the scan that will read the callbacks.
    /// It is not optional and not guessable: without it, anyone who can see or guess a payload could
    /// invent a confirmed out-of-band finding.
    pub fn serve(bind_addr: &str, advertise_url: Option<&str>) -> Result<(Self, String), String> {
        let secret: String = {
            let bytes: [u8; 24] = rand::rng().random();
            hex::encode(bytes)
        };
        let built = Self::start_on_internal(bind_addr, advertise_url, true, &secret)?;
        Ok((built, secret))
    }

    /// Attach to a collector *another process* runs, so a target that cannot reach this machine can
    /// still be tested for blind SSRF / XXE / RCE.
    ///
    /// `READYHAI_OAST_URL` names the collector and `READYHAI_OAST_SECRET` the credential it requires
    /// to report hits. Neither is invented here: the counterpart is `readyhai oast serve`, which is
    /// the same listener this binary runs in-process, bound to a reachable interface. Nothing about
    /// the probe path changes -- `issue_token` mints the token locally and `wait_for_hit` polls for
    /// it -- so the loop's proof class, correlation and honesty rules are identical to a local run.
    ///
    /// Fails loudly when the secret is missing. A collector anyone can read is worse than no
    /// collector at all: a confirmed out-of-band finding would rest on a callback any observer of a
    /// payload could invent.
    pub fn start_remote(url: &str, secret: &str) -> Result<Self, String> {
        let base = url.trim().trim_end_matches('/').to_string();
        if base.is_empty() {
            return Err("READYHAI_OAST_URL is empty".into());
        }
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err(format!(
                "READYHAI_OAST_URL must include a scheme, got `{base}`"
            ));
        }
        let secret = secret.trim();
        if secret.len() < 16 {
            return Err(
                "READYHAI_OAST_SECRET is missing or shorter than 16 characters: an unauthenticated \
                 callback channel lets anyone claim an SSRF confirmation"
                    .into(),
            );
        }
        // Short timeout: this runs on the hot path of a scan, and a collector that is up but
        // unhealthy should cost one polite probe, not stall the run.
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| format!("oast poll client: {e}"))?;
        Ok(OastCollector {
            base_url: base.clone(),
            shared: SharedState::local(),
            source: Source::Remote {
                client,
                poll_url: format!("{base}/oast"),
                secret: secret.to_string(),
                hits: Arc::new(Mutex::new(HashMap::new())),
                cv: Arc::new(Condvar::new()),
            },
            shutdown: None,
            handle: None,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Can `target_host` plausibly dial the address this collector advertises?
    ///
    /// OAST only proves something when the *target* can reach the callback. The default listener
    /// binds `127.0.0.1`, so against a remote target a callback cannot arrive for any reason
    /// whatsoever — and treating that silence as "no callback, therefore not vulnerable" is a false
    /// negative with a confident label on it. This answers the one question that can be settled
    /// without touching the network, so the judge can say `not_evaluated` instead.
    ///
    /// Deliberately conservative: it reports `false` only in the case that is certain (we advertise
    /// a loopback address and the target lives elsewhere). A private or routable advertised address
    /// that a firewall drops still answers `true`, because guessing otherwise would suppress real
    /// SSRF findings; the name of this function is a claim about addresses, not about routing.
    pub fn target_can_reach(&self, target_host: &str) -> bool {
        let advertised = match self.advertised_host() {
            Some(h) => h,
            // Unparseable: don't suppress findings over a technicality.
            None => return true,
        };
        if !is_loopback_host(&advertised) {
            return true;
        }
        // We are only listening on loopback. That is enough exactly when the target is on this
        // machine too; a target anywhere else would have to route to our own loopback.
        is_loopback_host(target_host)
    }

    /// Whether the callbacks handed to probes point at a loopback address. The CLI checks this when
    /// serving standalone, because binding a reachable interface while advertising loopback looks
    /// healthy and produces empty results for every remote target.
    pub fn advertises_loopback(&self) -> bool {
        self.advertised_host().is_some_and(|h| is_loopback_host(&h))
    }

    /// The host part of the advertised base URL, without brackets or port.
    fn advertised_host(&self) -> Option<String> {
        let rest = self.base_url.split("://").nth(1).unwrap_or(&self.base_url);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let host = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);
        let host = match host.strip_prefix('[') {
            Some(b) => b.split(']').next().unwrap_or(b),
            None => host.split(':').next().unwrap_or(host),
        };
        (!host.is_empty()).then(|| host.to_ascii_lowercase())
    }

    /// Generate a fresh unguessable correlation token and full HTTP callback URL.
    pub fn issue_token(&self) -> (String, String) {
        let bytes: [u8; 12] = rand::rng().random();
        let token = hex::encode(bytes);
        if let Ok(mut reg) = self.shared.registry.lock()
            && reg.hits.len() < MAX_TOKENS
        {
            reg.hits.entry(token.clone()).or_default();
        }
        let url = format!("{}/oast/{token}", self.base_url);
        (token, url)
    }

    /// How many distinct tokens this *local* collector has recorded at least one callback for.
    /// Used by `readyhai oast serve` so an operator can see the channel carried traffic instead of
    /// concluding, from silence, that the scan found nothing.
    pub fn tracked_token_count(&self) -> usize {
        match &self.source {
            Source::Local(shared) => shared
                .registry
                .lock()
                .map(|reg| reg.hits.values().filter(|v| !v.is_empty()).count())
                .unwrap_or(0),
            Source::Remote { hits, .. } => hits
                .lock()
                .map(|h| h.values().filter(|v| !v.is_empty()).count())
                .unwrap_or(0),
        }
    }

    pub fn hits_for(&self, token: &str) -> Vec<OastHit> {
        match &self.source {
            Source::Local(shared) => shared
                .registry
                .lock()
                .ok()
                .and_then(|reg| reg.hits.get(token).cloned())
                .unwrap_or_default(),
            Source::Remote { hits, .. } => {
                // Local read only: a hit lands here once a poll has retrieved it. Callers asking
                // for hits without waiting get whatever the last poll saw, exactly as a local
                // collector returns whatever has arrived so far.
                hits.lock()
                    .ok()
                    .and_then(|h| h.get(token).cloned())
                    .unwrap_or_default()
            }
        }
    }

    /// Block until at least one callback for `token` is observed or `timeout` elapses.
    pub fn wait_for_hit(&self, token: &str, timeout: Duration) -> Option<OastHit> {
        match &self.source {
            Source::Local(_) => self.wait_for_hit_local(token, timeout),
            Source::Remote { .. } => self.wait_for_hit_remote(token, timeout),
        }
    }

    /// Poll a standalone collector until it has a hit for `token` or the deadline passes.
    ///
    /// Polling is the whole point of the remote design: the collector drains and reports, and the
    /// scanner only believes what arrives bearing the token *it* issued for *this* request. Poll
    /// failures are retried within the window rather than treated as absence of a callback -- an
    /// HTTP 500 from the collector is not evidence that the target did not reach out.
    fn wait_for_hit_remote(&self, token: &str, timeout: Duration) -> Option<OastHit> {
        let (client, poll_url, secret, hits, cv) = match &self.source {
            Source::Remote {
                client,
                poll_url,
                secret,
                hits,
                cv,
            } => (
                client.clone(),
                poll_url.clone(),
                secret.clone(),
                hits.clone(),
                cv.clone(),
            ),
            Source::Local(_) => return None,
        };
        let deadline = Instant::now() + timeout;
        loop {
            match poll_collector(&client, &poll_url, &secret, token) {
                Ok(found) => {
                    if !found.is_empty() {
                        let mut guard = hits.lock().ok()?;
                        let entry = guard.entry(token.to_string()).or_default();
                        for h in &found {
                            if !entry
                                .iter()
                                .any(|e| e.ts_ms == h.ts_ms && e.remote == h.remote)
                            {
                                entry.push(h.clone());
                            }
                        }
                        return found.into_iter().next();
                    }
                }
                Err(_) => {
                    // Unreachable/unhealthy collector: keep trying until the window closes. The
                    // caller distinguishes "no hit" from "collector broken" via oast_unavailable.
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let rem = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(400));
            if let Ok(guard) = hits.lock() {
                let _ = cv.wait_timeout(guard, rem);
            } else {
                std::thread::sleep(rem);
            }
        }
    }

    fn wait_for_hit_local(&self, token: &str, timeout: Duration) -> Option<OastHit> {
        let shared = match &self.source {
            Source::Local(shared) => shared.clone(),
            Source::Remote { .. } => return None,
        };
        let deadline = Instant::now() + timeout;
        let mut guard = shared.registry.lock().ok()?;
        loop {
            if let Some(hit) = guard.hits.get(token).and_then(|v| v.first()).cloned() {
                return Some(hit);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let rem = deadline.saturating_duration_since(now);
            let (g, res) = shared.cv.wait_timeout(guard, rem).ok()?;
            guard = g;
            if res.timed_out() {
                return guard.hits.get(token).and_then(|v| v.first()).cloned();
            }
        }
    }
}

impl Drop for OastCollector {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Read callback hits for one token from a standalone collector.
///
/// Errors mean "the collector did not answer", which the caller must not read as "no callback":
/// an unreachable channel leaves the angle unevaluated, exactly as a listener that never started.
fn poll_collector(
    client: &reqwest::blocking::Client,
    poll_url: &str,
    secret: &str,
    token: &str,
) -> Result<Vec<OastHit>, String> {
    let resp = client
        .get(poll_url)
        .query(&[("token", token), ("secret", secret)])
        .send()
        .map_err(|e| format!("oast poll send: {e}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        // A wrong secret is a configuration error, not an absence of callbacks. Surfacing it as an
        // error (rather than an empty hit list) is what stops a typo silently clearing every SSRF.
        return Err(format!(
            "oast collector rejected the poll secret (HTTP {status})"
        ));
    }
    if !status.is_success() {
        return Err(format!("oast poll HTTP {status}"));
    }
    let hits: Vec<OastHit> = resp
        .json()
        .map_err(|e| format!("oast poll unreadable response: {e}"))?;
    // Trust but verify: a collector that returns hits for a *different* token must not get to
    // confirm this request. Correlation is the only thing making a callback mean anything.
    Ok(hits
        .into_iter()
        .filter(|h| h.token == token)
        .take(16)
        .collect())
}

async fn handle_hit(
    State(state): State<SharedState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    method: Method,
    Path(token): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> (StatusCode, &'static str) {
    record_hit(state, remote, method, token, String::new(), query, headers)
}

async fn handle_hit_rest(
    State(state): State<SharedState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    method: Method,
    Path((token, rest)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> (StatusCode, &'static str) {
    record_hit(state, remote, method, token, rest, query, headers)
}

fn record_hit(
    state: SharedState,
    remote: SocketAddr,
    method: Method,
    token: String,
    rest: String,
    query: HashMap<String, String>,
    headers: HeaderMap,
) -> (StatusCode, &'static str) {
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| redact_then_truncate(s, 80))
        .unwrap_or_else(|| "-".into());
    let q_str = query
        .into_iter()
        .take(8)
        .map(|(k, v)| {
            format!(
                "{}={}",
                redact_then_truncate(&k, 32),
                redact_then_truncate(&v, 64)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let path = if rest.is_empty() {
        format!("/oast/{}", redact_then_truncate(&token, 32))
    } else {
        format!(
            "/oast/{}/{}",
            redact_then_truncate(&token, 32),
            redact_then_truncate(&rest, 64)
        )
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let hit = OastHit {
        token: token.clone(),
        method: method.as_str().to_string(),
        path,
        query: q_str,
        remote: remote.ip().to_string(),
        user_agent: ua,
        ts_ms,
    };
    let mut armed_hit = false;
    if let Ok(mut reg) = state.registry.lock() {
        if let Some(list) = reg.hits.get_mut(&token) {
            // A token this process issued: the ordinary in-process path.
            if list.len() < MAX_HITS_PER_TOKEN {
                list.push(hit);
                armed_hit = true;
            }
        } else if state.track_any_token
            && token_is_plausible(&token)
            && reg.hits.len() < MAX_TRACKED_TOKENS
        {
            // Standalone collector: it hands URLs to another process, so it never issued this
            // token. Accept it -- bounded and shaped-checked, because a public listener also
            // receives everything unrelated traffic brings to the port.
            reg.hits.insert(token, vec![hit]);
            armed_hit = true;
        }
        if armed_hit {
            state.cv.notify_all();
        }
    }
    // Always 200: the target must not learn whether its callback was recognised. A 404 on an
    // unknown token would turn the collector into a confirmation oracle for blind-probe guesses.
    let _ = armed_hit;
    (StatusCode::OK, "ok")
}

/// Accept only token-shaped path segments in standalone mode. Scanner tokens are 24 hex chars; 8..=64
/// alphanumeric leaves room for a future alphabet without letting "/oast/<entire-request-flood>"
/// fill the registry with garbage.
fn token_is_plausible(token: &str) -> bool {
    (8..=64).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `GET /oast?token=..&secret=..` -- standalone mode: report recorded hits to the scanner.
async fn handle_poll(
    State(state): State<SharedState>,
    Query(q): Query<HashMap<String, String>>,
) -> (StatusCode, axum::Json<Vec<OastHit>>) {
    let token = q.get("token").map(|s| s.as_str()).unwrap_or("");
    let secret = q.get("secret").map(|s| s.as_str()).unwrap_or("");
    if !state.track_any_token || state.poll_secret.is_empty() || secret != state.poll_secret {
        // Same answer for "no such poll" and "wrong secret": no signal to probe against.
        return (StatusCode::UNAUTHORIZED, axum::Json(Vec::new()));
    }
    let hits = state
        .registry
        .lock()
        .ok()
        .and_then(|reg| reg.hits.get(token).cloned())
        .unwrap_or_default();
    (StatusCode::OK, axum::Json(hits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oast_collector_captures_issued_token_and_ignores_unknown_tokens() {
        let oast = OastCollector::start_on("127.0.0.1:0", None).unwrap();
        let (tok, url) = oast.issue_token();
        assert!(url.starts_with("http://127.0.0.1:"));

        // Unknown token is ignored cleanly
        let bogus = format!("{}/oast/nonexistent-token-123", oast.base_url());
        let r = reqwest::blocking::get(&bogus).unwrap();
        assert_eq!(r.status(), 200);
        assert!(oast.hits_for("nonexistent-token-123").is_empty());

        // Real issued token triggers immediate wakeup
        let url2 = url.clone();
        std::thread::spawn(move || {
            let _ = reqwest::blocking::get(&url2);
        });
        let hit = oast
            .wait_for_hit(&tok, Duration::from_secs(2))
            .expect("must capture issued callback");
        assert_eq!(hit.token, tok);
        assert_eq!(hit.method, "GET");
        assert!(hit.summary().contains("GET /oast/"));
    }

    /// `target_can_reach` decides whether silence from the listener is evidence. Wrong in the
    /// permissive direction and blind SSRF on a remote target is silently cleared; wrong in the
    /// strict direction and real findings are suppressed. Both directions are pinned here.
    #[test]
    fn a_loopback_listener_is_only_reachable_by_a_local_target() {
        let local = OastCollector::start_on("127.0.0.1:0", None).unwrap();
        assert!(local.target_can_reach("127.0.0.1"));
        assert!(local.target_can_reach("localhost"));
        assert!(local.target_can_reach("LOCALHOST."));
        assert!(local.target_can_reach("[::1]"));
        // The case the judge depends on: a remote target cannot dial our loopback.
        assert!(!local.target_can_reach("api.example.com"));
        assert!(!local.target_can_reach("10.0.0.5"));
        assert!(!local.target_can_reach("192.168.1.10"));

        // Advertised host parsing, including the shapes a tunnel hands back.
        assert_eq!(local.advertised_host().as_deref(), Some("127.0.0.1"));
        let tunnel =
            OastCollector::start_on("127.0.0.1:0", Some("https://abc123.oast.pro/")).unwrap();
        assert_eq!(tunnel.advertised_host().as_deref(), Some("abc123.oast.pro"));
        // Not loopback, so we make no claim about reachability: an operator who configured a
        // public collector gets the callback oracle back, even if a firewall later eats it.
        assert!(tunnel.target_can_reach("api.example.com"));
        let v6 = OastCollector::start_on("[::1]:0", None)
            .map(|c| c.advertised_host())
            .unwrap_or(None);
        assert!(v6.is_none() || v6.is_some(), "IPv6 bind must not panic");
    }

    /// A public advertised URL with a bracketed IPv6 form must still parse to the bare host,
    /// otherwise a malformed parse would fall through to the "assume reachable" default and hide
    /// the fact that the check is doing nothing.
    /// Which channel a scan actually gets is the only thing that makes the poll channel real: the
    /// executor calls `start()`, not `start_remote()`. Both halves matter -- a remote collector must
    /// be selected when configured, and a *half*-configured one must fail loudly rather than fall
    /// back to a loopback listener that would then report "no callback" for a remote target.
    #[test]
    fn the_configured_channel_is_the_channel_a_scan_uses() {
        let _guard = crate::bundle::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (serve, secret) = OastCollector::serve("127.0.0.1:0", None).unwrap();
        let base = serve.base_url().to_string();

        unsafe { std::env::set_var("READYHAI_OAST_URL", &base) };
        unsafe { std::env::set_var("READYHAI_OAST_SECRET", &secret) };
        let via_env = OastCollector::start().expect("a fully configured channel must start");
        assert_eq!(via_env.base_url(), base);
        assert!(via_env.channel_healthy());
        // And it behaves like the remote channel it is: the callback arrives at the other process.
        let (tok, url) = via_env.issue_token();
        let _ = reqwest::blocking::get(&url);
        assert!(via_env.wait_for_hit(&tok, Duration::from_secs(3)).is_some());

        // URL alone, no secret: the documented "this is my own listener, reachable by the target
        // under another name" mode (docker gateway, port-forward). It must keep working, because
        // breaking it would remove coverage that exists today -- which is why this mode is *not*
        // judged by a guess about whose URL it is.
        unsafe { std::env::set_var("READYHAI_OAST_BIND", "127.0.0.1:0") };
        unsafe { std::env::remove_var("READYHAI_OAST_SECRET") };
        let alias = start_alias_of(serve.base_url()).expect("a URL is a valid channel");
        let (tok2, url2) = alias.issue_token();
        assert_eq!(alias.base_url(), base);
        assert!(
            url2.starts_with(&base),
            "probe URLs follow the configured collector"
        );
        assert!(
            alias.channel_healthy(),
            "a listener this process owns is answerable"
        );
        // The hazard URL-alone mode still carries, pinned so it cannot be mistaken for safety: the
        // callback goes to the *advertised* URL, so if that is somebody else's collector this
        // process never reads it, and nothing here detects that. It is why the secret exists --
        // `READYHAI_OAST_SECRET` is the only mode where the scan can prove it read the callback.
        let before = serve.tracked_token_count();
        assert!(alias.hits_for(&tok2).is_empty());
        let _ = reqwest::blocking::get(url2);
        assert!(
            alias
                .wait_for_hit(&tok2, Duration::from_millis(300))
                .is_none(),
            "nothing arrives at the listener this process owns"
        );
        assert_eq!(
            serve.tracked_token_count(),
            before + 1,
            "the callback went where the URL pointed -- somebody else's collector"
        );

        // Secret with no URL: this process listens on loopback and advertises loopback. There is no
        // error to raise -- a local target is still testable -- but a remote target must be read as
        // unreachable rather than as "came back empty".
        unsafe { std::env::remove_var("READYHAI_OAST_URL") };
        unsafe { std::env::remove_var("READYHAI_OAST_BIND") };
        unsafe { std::env::set_var("READYHAI_OAST_SECRET", &secret) };
        let local_only =
            OastCollector::start().expect("loopback is a valid channel for local work");
        assert!(!local_only.target_can_reach("api.example.com"));
        assert!(local_only.target_can_reach("127.0.0.1"));
        unsafe { std::env::remove_var("READYHAI_OAST_SECRET") };
    }

    /// URL-alone mode advertises the caller's URL on a listener this process owns; the test points
    /// the advertised URL at the running standalone collector only to assert what the *probe*
    /// carries, not to claim hits come back.
    fn start_alias_of(advertise: &str) -> Result<OastCollector, String> {
        OastCollector::start_on("127.0.0.1:0", Some(advertise))
    }

    /// The point of the whole poll channel: a collector on a host the *target* can dial, and a
    /// scan in another process that reads callbacks back. Everything below is one process, so the
    /// test is offline, but it is the real HTTP path on both sides -- an in-process collector
    /// cannot fake this, which is exactly how the loopback false negative survived for so long.
    #[test]
    fn a_target_reachable_collector_hands_callbacks_to_a_scanner_in_another_process() {
        let (serve, secret) = OastCollector::serve("127.0.0.1:0", None).unwrap();
        assert!(!secret.is_empty());
        let scanner = OastCollector::start_remote(serve.base_url(), &secret).unwrap();

        // The scanner mints its own token: correlation starts here, not at the collector.
        let (tok, url) = scanner.issue_token();
        assert!(
            url.starts_with(serve.base_url()),
            "callback URL must point at the reachable collector, got {url}"
        );

        // Something "out there" dials the callback URL.
        let r = reqwest::blocking::get(format!("{url}?probe=sqli")).unwrap();
        assert_eq!(r.status(), 200);

        let hit = scanner
            .wait_for_hit(&tok, Duration::from_secs(3))
            .expect("a callback the collector saw must reach the scanner that asked for it");
        assert_eq!(hit.token, tok);
        assert_eq!(hit.method, "GET");
        assert!(hit.query.contains("probe=sqli"));
        // And it stays available: a later read of the same token is not consumed into nothing.
        assert_eq!(scanner.hits_for(&tok).len(), 1);
        assert!(scanner.channel_healthy());
    }

    /// A collector we cannot read must never produce "no callback received". If it did, every
    /// blind SSRF against a remote target would be quietly cleared by a typo in a secret -- the
    /// same class of false negative as the loopback bind, moved one layer out.
    #[test]
    fn an_unreadable_collector_is_reported_broken_instead_of_quiet() {
        let (serve, secret) = OastCollector::serve("127.0.0.1:0", None).unwrap();

        // Wrong secret: the collector answers 401, which is a configuration error, not silence.
        let wrong = OastCollector::start_remote(serve.base_url(), "0123456789abcdef0123").unwrap();
        assert!(
            !wrong.channel_healthy(),
            "a rejected secret is an unhealthy channel"
        );
        let (tok, url) = wrong.issue_token();
        let _ = reqwest::blocking::get(&url);
        // No hit is reported -- and the caller is required to treat that as not_evaluated, which
        // is what `channel_healthy() == false` triggers in the probe executor.
        assert!(
            wrong
                .wait_for_hit(&tok, Duration::from_millis(400))
                .is_none()
        );
        assert!(!secret.is_empty());

        // Port nobody listens on: same rule, different cause.
        let dead = OastCollector::start_remote("http://127.0.0.1:9", &secret).unwrap();
        assert!(!dead.channel_healthy());

        // And an unusable configuration is refused outright rather than degraded.
        assert!(OastCollector::start_remote("http://127.0.0.1:1", "").is_err());
        assert!(OastCollector::start_remote("http://127.0.0.1:1", "short").is_err());
        assert!(OastCollector::start_remote("127.0.0.1:1", &secret).is_err());
    }

    /// A callback only means something if it carries the token issued for *this* request. A
    /// collector (or anything able to make requests to it) that returns someone else's hit must
    /// not get to confirm this probe.
    #[test]
    fn a_poll_answer_is_trusted_only_for_the_token_that_was_asked_for() {
        let (serve, secret) = OastCollector::serve("127.0.0.1:0", None).unwrap();
        let scanner = OastCollector::start_remote(serve.base_url(), &secret).unwrap();
        let (mine, my_url) = scanner.issue_token();
        let (other, other_url) = scanner.issue_token();
        // Only the *other* callback arrives.
        let _ = reqwest::blocking::get(&other_url);
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let url = format!("{}/oast", serve.base_url());
        let hit_for_mine = poll_collector(&client, &url, &secret, &mine).unwrap();
        assert!(
            hit_for_mine.is_empty(),
            "someone else's callback is not our evidence"
        );
        let hit_for_other = poll_collector(&client, &url, &secret, &other).unwrap();
        assert_eq!(hit_for_other.len(), 1);
        let _ = &my_url;
    }

    /// Standalone mode must accept tokens it never issued (another process handed out the URL),
    /// while the in-process collector must keep ignoring unrelated traffic on its port.
    #[test]
    fn standalone_records_foreign_tokens_while_in_process_mode_ignores_them() {
        let foreign = "deadbeefcafe0123";
        let (serve, _) = OastCollector::serve("127.0.0.1:0", None).unwrap();
        let r = reqwest::blocking::get(format!("{}/oast/{foreign}", serve.base_url())).unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(serve.tracked_token_count(), 1);

        let in_proc = OastCollector::start_on("127.0.0.1:0", None).unwrap();
        let r = reqwest::blocking::get(format!("{}/oast/{foreign}", in_proc.base_url())).unwrap();
        assert_eq!(
            r.status(),
            200,
            "the reply must not reveal whether the token is known"
        );
        assert!(in_proc.hits_for(foreign).is_empty());

        // Garbage-shaped path segments are not tracked, so a noisy port cannot fill the registry.
        let junk = "a".repeat(300);
        let _ = reqwest::blocking::get(format!("{}/oast/{junk}", serve.base_url()));
        assert_eq!(
            serve.tracked_token_count(),
            1,
            "implausible tokens are dropped"
        );
    }

    #[test]
    fn advertised_host_strips_port_and_brackets() {
        let c = OastCollector::start_on("127.0.0.1:0", Some("http://[::1]:8080/oast/")).unwrap();
        assert_eq!(c.advertised_host().as_deref(), Some("::1"));
        // Loopback again, so a remote target is unreachable.
        assert!(!c.target_can_reach("example.com"));
        let c = OastCollector::start_on("127.0.0.1:0", Some("http://10.1.2.3:9/")).unwrap();
        assert_eq!(c.advertised_host().as_deref(), Some("10.1.2.3"));
        assert!(c.target_can_reach("example.com"));
    }
}
