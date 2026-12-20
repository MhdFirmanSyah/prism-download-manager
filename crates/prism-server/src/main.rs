//! Prism headless server.
//!
//! A small web UI + JSON API over `prism-core`, meant to run in Docker on a
//! home server: paste a link, the download runs on the server and lands in a
//! bind-mounted folder. No GUI, no browser IPC, no clipboard monitor.
//!
//! Configuration is by environment:
//! * `PRISM_SERVER_BIND`      listen address (default `0.0.0.0:8081`)
//! * `PRISM_DATA_DIR`         core data/database dir (default `/data`)
//! * `PRISM_DOWNLOAD_DIR`     where finished files go (default `/downloads`)
//! * `PRISM_SERVER_TOKEN`     optional bearer token for API clients
//! * `PRISM_ALLOW_PRIVATE_URLS=1`  allow downloading from LAN/private hosts
//! * `PRISM_MAX_SIMULTANEOUS` downloads at once (default 2)
//! * `PRISM_MAX_CONNECTIONS`  connections per download (default 8)
//!
//! First run: open the web UI and create the admin password. It is stored
//! salted+hashed in `<data dir>/server-auth.json`; sessions are random
//! tokens kept server-side. Keep this service on a private network
//! (LAN / Tailscale) — it can fetch arbitrary URLs by design.

use anyhow::{Context, Result, anyhow};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Router, middleware};
use prism_core::manager::{Core, CoreOptions, NewItem, StartMode};
use prism_core::model::DownloadItem;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SESSION_COOKIE: &str = "prism_session";
const SESSION_TTL_SECS: i64 = 30 * 24 * 3600;

#[derive(Clone)]
struct AppState {
    core: Core,
    download_dir: PathBuf,
    data_dir: PathBuf,
    api_token: Option<String>,
    allow_private: bool,
    auth: Arc<Mutex<AuthStore>>,
}

#[derive(Default, Serialize, Deserialize)]
struct AuthStore {
    /// `salt_hex:hash_hex`, empty until first-run setup.
    password: String,
    /// session token hash -> expiry (unix secs)
    sessions: HashMap<String, i64>,
    #[serde(skip)]
    login_failures: Vec<Instant>,
}

impl AuthStore {
    fn load(data_dir: &std::path::Path) -> Self {
        std::fs::read_to_string(data_dir.join("server-auth.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
    fn save(&self, data_dir: &std::path::Path) {
        let tmp = data_dir.join("server-auth.json.tmp");
        if let Ok(json) = serde_json::to_string(self) {
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, data_dir.join("server-auth.json"));
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut buf);
    }
    hex(&buf)
}

fn hash_password(salt: &str, password: &str) -> String {
    // Iterated SHA-256; the service is private-network only and rate-limited,
    // but a stolen auth file should still not be trivially crackable.
    let mut digest = Sha256::digest(format!("{salt}:{password}").as_bytes()).to_vec();
    for _ in 0..100_000 {
        digest = Sha256::digest(&digest).to_vec();
    }
    hex(&digest)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "prism_server=info,prism_core=info".into()),
        )
        .init();

    let bind: SocketAddr = env_or("PRISM_SERVER_BIND", "0.0.0.0:8081")
        .parse()
        .context("PRISM_SERVER_BIND must be host:port")?;
    let data_dir = PathBuf::from(env_or("PRISM_DATA_DIR", "/data"));
    let download_dir = PathBuf::from(env_or("PRISM_DOWNLOAD_DIR", "/downloads"));
    std::fs::create_dir_all(&data_dir).context("create data dir")?;
    std::fs::create_dir_all(&download_dir).context("create download dir")?;

    let core = Core::start(CoreOptions {
        data_dir: data_dir.clone(),
        ipc: false,
        clipboard: false,
    })
    .await
    .context("start prism core")?;

    // Server-tuned defaults, enforced on every start so the container env is
    // the source of truth (small CPU / worn HDD friendly).
    let max_simultaneous: u32 = env_or("PRISM_MAX_SIMULTANEOUS", "2").parse().unwrap_or(2);
    let max_connections: u32 = env_or("PRISM_MAX_CONNECTIONS", "8").parse().unwrap_or(8);
    core.update_settings(&serde_json::json!({
        "downloads": {
            "defaultDir": download_dir,
            "useCategoryFolders": true,
            "defaultConnections": max_connections,
            "maxConnections": max_connections,
            "maxSimultaneous": max_simultaneous,
            "continueOnStart": true,
            "conflict": "rename",
            "openWhenFinished": false
        },
        "general": { "checkUpdates": false, "notifications": false },
        "clipboard": { "monitor": false },
        "capture": { "enabled": false }
    }))
    .context("apply server settings")?;

    let state = AppState {
        core,
        download_dir,
        data_dir: data_dir.clone(),
        api_token: std::env::var("PRISM_SERVER_TOKEN").ok().filter(|t| !t.is_empty()),
        allow_private: std::env::var("PRISM_ALLOW_PRIVATE_URLS").is_ok_and(|v| v == "1"),
        auth: Arc::new(Mutex::new(AuthStore::load(&data_dir))),
    };

    let app = Router::new()
        .route("/", get(index))
        .route("/api/health", get(health))
        .route("/api/auth/status", get(auth_status))
        .route("/api/auth/setup", post(auth_setup))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/bootstrap", get(bootstrap))
        .route("/api/downloads", post(add_download))
        .route("/api/downloads/{id}/start", post(start_one))
        .route("/api/downloads/{id}/pause", post(pause_one))
        .route("/api/downloads/{id}/delete", post(delete_one))
        .route("/api/pause-all", post(pause_all))
        .route("/api/resume-all", post(resume_all))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!("prism-server listening on {bind}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn index() -> Html<&'static str> {
    Html(include_str!("index.html"))
}

async fn health(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "service": "prism-server",
        "version": prism_core::APP_VERSION,
        "active": state.core.active_count(),
    }))
}

// ----- auth -------------------------------------------------------------------

fn session_token(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    cookie.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        (name == SESSION_COOKIE).then(|| value.to_string())
    })
}

fn is_authed(state: &AppState, headers: &HeaderMap) -> bool {
    if let Some(token) = &state.api_token {
        if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
            if let Some(bearer) = auth.strip_prefix("Bearer ") {
                if constant_time_eq(bearer, token) {
                    return true;
                }
            }
        }
    }
    let Some(token) = session_token(headers) else {
        return false;
    };
    let hash = hex(&Sha256::digest(token.as_bytes()));
    let auth = state.auth.lock().unwrap();
    auth.sessions
        .get(&hash)
        .is_some_and(|expiry| *expiry > now_secs())
}

async fn require_auth(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    let path = req.uri().path();
    let public = matches!(
        path,
        "/" | "/api/health" | "/api/auth/status" | "/api/auth/setup" | "/api/auth/login"
    );
    if public || is_authed(&state, req.headers()) {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "login required"})))
            .into_response()
    }
}

async fn auth_status(State(state): State<AppState>, headers: HeaderMap) -> Json<serde_json::Value> {
    let setup_required = state.auth.lock().unwrap().password.is_empty();
    Json(serde_json::json!({
        "setupRequired": setup_required,
        "authed": is_authed(&state, &headers),
    }))
}

#[derive(Deserialize)]
struct PasswordBody {
    password: String,
}

fn session_cookie(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}")
}

fn create_session(state: &AppState) -> String {
    let token = random_hex(32);
    let hash = hex(&Sha256::digest(token.as_bytes()));
    let mut auth = state.auth.lock().unwrap();
    auth.sessions.retain(|_, expiry| *expiry > now_secs());
    auth.sessions.insert(hash, now_secs() + SESSION_TTL_SECS);
    auth.save(&state.data_dir);
    token
}

async fn auth_setup(
    State(state): State<AppState>,
    Json(body): Json<PasswordBody>,
) -> Response {
    if body.password.is_empty() {
        return err(StatusCode::BAD_REQUEST, "password must not be empty");
    }
    {
        let mut auth = state.auth.lock().unwrap();
        if !auth.password.is_empty() {
            return err(StatusCode::CONFLICT, "already set up; log in instead");
        }
        let salt = random_hex(16);
        auth.password = format!("{salt}:{}", hash_password(&salt, &body.password));
        auth.save(&state.data_dir);
    }
    let token = create_session(&state);
    (
        [(header::SET_COOKIE, session_cookie(&token))],
        Json(serde_json::json!({"ok": true})),
    )
        .into_response()
}

async fn auth_login(
    State(state): State<AppState>,
    Json(body): Json<PasswordBody>,
) -> Response {
    let stored = {
        let mut auth = state.auth.lock().unwrap();
        auth.login_failures
            .retain(|t| t.elapsed() < Duration::from_secs(300));
        if auth.login_failures.len() >= 10 {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed logins; wait a few minutes",
            );
        }
        auth.password.clone()
    };
    let Some((salt, expected)) = stored.split_once(':') else {
        return err(StatusCode::CONFLICT, "not set up yet");
    };
    if !constant_time_eq(&hash_password(salt, &body.password), expected) {
        state.auth.lock().unwrap().login_failures.push(Instant::now());
        return err(StatusCode::UNAUTHORIZED, "wrong password");
    }
    let token = create_session(&state);
    (
        [(header::SET_COOKIE, session_cookie(&token))],
        Json(serde_json::json!({"ok": true})),
    )
        .into_response()
}

async fn auth_logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = session_token(&headers) {
        let hash = hex(&Sha256::digest(token.as_bytes()));
        let mut auth = state.auth.lock().unwrap();
        auth.sessions.remove(&hash);
        auth.save(&state.data_dir);
    }
    (
        [(
            header::SET_COOKIE,
            format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
        )],
        Json(serde_json::json!({"ok": true})),
    )
        .into_response()
}

fn err(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error": message}))).into_response()
}

// ----- downloads --------------------------------------------------------------

fn item_json(item: &DownloadItem, download_dir: &std::path::Path) -> serde_json::Value {
    // Deliberately a DTO: the full item carries the serialized request
    // (headers/cookies/credentials) which must never reach the browser.
    let rel_dir = item
        .save_dir
        .strip_prefix(download_dir)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| item.save_dir.to_string_lossy().into_owned());
    serde_json::json!({
        "id": item.id,
        "kind": item.kind.as_str(),
        "url": strip_url_credentials(&item.url),
        "fileName": item.file_name,
        "saveDir": rel_dir,
        "size": item.size,
        "downloaded": item.downloaded,
        "status": item.status.as_str(),
        "error": item.error,
        "category": item.category,
        "addedAt": item.added_at,
        "finishedAt": item.finished_at,
        "connections": item.connections,
        "trashed": item.trashed,
    })
}

fn strip_url_credentials(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        _ => raw.to_string(),
    }
}

async fn bootstrap(State(state): State<AppState>) -> Json<serde_json::Value> {
    let boot = state.core.bootstrap();
    let items: Vec<_> = boot
        .items
        .iter()
        .filter(|i| !i.trashed)
        .map(|i| item_json(i, &state.download_dir))
        .collect();
    Json(serde_json::json!({
        "version": boot.version,
        "active": state.core.active_count(),
        "downloadDir": state.download_dir,
        "items": items,
        "categories": boot.categories.iter().map(|c| serde_json::json!({
            "id": c.id, "name": c.name
        })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddBody {
    /// One URL, or several lines of URLs.
    url: String,
    /// Optional sub-folder under the download dir.
    sub_dir: Option<String>,
    /// Start immediately (default true); false = add paused.
    #[serde(default = "default_true")]
    start_now: bool,
}

fn default_true() -> bool {
    true
}

fn resolve_sub_dir(download_dir: &std::path::Path, sub: &str) -> Result<PathBuf> {
    let mut out = download_dir.to_path_buf();
    for part in std::path::Path::new(sub).components() {
        match part {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => return Err(anyhow!("sub-folder must stay inside the download folder")),
        }
    }
    Ok(out)
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link local
        }
    }
}

async fn validate_url(raw: &str, allow_private: bool) -> Result<()> {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("magnet:") {
        return Ok(());
    }
    let parsed = url::Url::parse(raw).map_err(|_| anyhow!("not a valid URL"))?;
    match parsed.scheme() {
        "http" | "https" | "ftp" | "ftps" => {}
        other => return Err(anyhow!("unsupported scheme: {other}")),
    }
    if allow_private {
        return Ok(());
    }
    let host = parsed.host_str().ok_or_else(|| anyhow!("URL has no host"))?;
    if host.eq_ignore_ascii_case("localhost") {
        return Err(anyhow!(
            "private/local addresses are blocked (set PRISM_ALLOW_PRIVATE_URLS=1 to allow)"
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return Err(anyhow!(
                "private/local addresses are blocked (set PRISM_ALLOW_PRIVATE_URLS=1 to allow)"
            ));
        }
        return Ok(());
    }
    // Resolve and check every answer; redirects inside the engine are not
    // re-checked, which is why this service stays on a private network.
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| anyhow!("cannot resolve host: {e}"))?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|a| is_private_ip(a.ip())) {
        return Err(anyhow!(
            "host resolves to a private/local address (blocked; set PRISM_ALLOW_PRIVATE_URLS=1 to allow)"
        ));
    }
    Ok(())
}

async fn add_download(
    State(state): State<AppState>,
    Json(body): Json<AddBody>,
) -> Response {
    let urls: Vec<String> = body
        .url
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if urls.is_empty() {
        return err(StatusCode::BAD_REQUEST, "no URL given");
    }
    let save_dir = match &body.sub_dir {
        Some(sub) if !sub.trim().is_empty() => {
            match resolve_sub_dir(&state.download_dir, sub.trim()) {
                Ok(dir) => Some(dir),
                Err(e) => return err(StatusCode::BAD_REQUEST, &e.to_string()),
            }
        }
        _ => None,
    };
    let mode = if body.start_now {
        StartMode::Now
    } else {
        StartMode::Later
    };

    let mut added = Vec::new();
    let mut errors = Vec::new();
    for url in urls {
        if let Err(e) = validate_url(&url, state.allow_private).await {
            errors.push(serde_json::json!({"url": strip_url_credentials(&url), "error": e.to_string()}));
            continue;
        }
        let result = if url.to_ascii_lowercase().starts_with("magnet:") {
            state
                .core
                .add_torrent(
                    prism_torrent::TorrentSource::Url(url.clone()),
                    "magnet".into(),
                    None,
                    None,
                    save_dir.clone(),
                    None,
                    mode.clone(),
                )
                .map(|item| vec![item])
        } else {
            state.core.add_items(
                vec![NewItem {
                    url: url.clone(),
                    save_dir: save_dir.clone(),
                    ..Default::default()
                }],
                mode.clone(),
            )
        };
        match result {
            Ok(items) => added.extend(
                items
                    .iter()
                    .map(|i| item_json(i, &state.download_dir)),
            ),
            Err(e) => errors.push(
                serde_json::json!({"url": strip_url_credentials(&url), "error": format!("{e:#}")}),
            ),
        }
    }
    let status = if added.is_empty() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(serde_json::json!({"added": added, "errors": errors})),
    )
        .into_response()
}

async fn start_one(State(state): State<AppState>, Path(id): Path<String>) -> Json<serde_json::Value> {
    state.core.start_items(&[id]);
    Json(serde_json::json!({"ok": true}))
}

async fn pause_one(State(state): State<AppState>, Path(id): Path<String>) -> Json<serde_json::Value> {
    state.core.pause_items(&[id]);
    Json(serde_json::json!({"ok": true}))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DeleteBody {
    #[serde(default)]
    delete_files: bool,
}

async fn delete_one(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<DeleteBody>>,
) -> Response {
    let delete_files = body.map(|Json(b)| b.delete_files).unwrap_or(false);
    match state.core.delete_items(&[id], delete_files, true).await {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

async fn pause_all(State(state): State<AppState>) -> Json<serde_json::Value> {
    state.core.pause_all();
    Json(serde_json::json!({"ok": true}))
}

async fn resume_all(State(state): State<AppState>) -> Json<serde_json::Value> {
    state.core.resume_all();
    Json(serde_json::json!({"ok": true}))
}
