//! Prism headless server.
//!
//! The original Prism desktop UI (built frontend served from
//! `PRISM_WEB_DIR`) plus a JSON API over `prism-core`, meant to run in
//! Docker on a home server: paste a link, the download runs on the server
//! and lands in a bind-mounted folder. No GUI, no browser IPC, no
//! clipboard monitor. The simple embedded UI remains as a fallback when no
//! built frontend is present.
//!
//! Configuration is by environment:
//! * `PRISM_SERVER_BIND`      listen address (default `0.0.0.0:8081`)
//! * `PRISM_DATA_DIR`         core data/database dir (default `/data`)
//! * `PRISM_DOWNLOAD_DIR`     where finished files go (default `/downloads`)
//! * `PRISM_DISPLAY_DOWNLOAD_DIR` host path shown in the UI for the download
//!   dir (default: `/home/firman/downloads` when the download dir is
//!   `/downloads`, else the download dir itself).
//! * `PRISM_HOME_DIR`         the user's home, mounted at the same path in
//!   the container; save folders may be anywhere under it (default: parent
//!   of the display download dir). Absolute paths under home are used
//!   as-is, relative paths resolve under the download dir.
//! * `PRISM_WEB_DIR`          built frontend dir
//!   (default `/usr/share/prism-server/web`)
//! * `PRISM_SERVER_TOKEN`     optional bearer token for API clients
//! * `PRISM_ALLOW_PRIVATE_URLS=1`  allow downloading from LAN/private hosts
//! * `PRISM_MAX_SIMULTANEOUS` downloads at once (default 2)
//! * `PRISM_MAX_CONNECTIONS`  connections per download (default 8)
//!
//! First run: open the web UI and create the admin password. It is stored
//! salted+hashed in `<data dir>/server-auth.json`; sessions are random
//! tokens kept server-side. Keep this service on a private network
//! (LAN / Tailscale) — it can fetch arbitrary URLs by design.

mod invoke;
mod sanitize;

use anyhow::{Context, Result, anyhow};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Router, middleware};
use prism_core::manager::{Core, CoreOptions, NewItem, StartMode};
use prism_core::model::DownloadItem;
use sanitize::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SESSION_COOKIE: &str = "prism_session";
const SESSION_TTL_SECS: i64 = 30 * 24 * 3600;
const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) core: Core,
    pub(crate) download_dir: PathBuf,
    pub(crate) display_dir: PathBuf,
    pub(crate) home_dir: PathBuf,
    pub(crate) data_dir: PathBuf,
    pub(crate) web_dir: PathBuf,
    pub(crate) api_token: Option<String>,
    pub(crate) allow_private: bool,
    pub(crate) max_simultaneous: u32,
    pub(crate) max_connections: u32,
    pub(crate) run_id: u64,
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

/// Host path shown for the download dir (see module docs).
fn display_dir_for(download_dir: &std::path::Path) -> PathBuf {
    if let Ok(display) = std::env::var("PRISM_DISPLAY_DOWNLOAD_DIR") {
        let display = display.trim().trim_end_matches('/');
        if !display.is_empty() {
            return PathBuf::from(display);
        }
    }
    if download_dir == std::path::Path::new("/downloads") {
        PathBuf::from("/home/firman/downloads")
    } else {
        download_dir.to_path_buf()
    }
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
    let display_dir = display_dir_for(&download_dir);
    let home_dir = PathBuf::from(env_or(
        "PRISM_HOME_DIR",
        &display_dir
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/home/firman".to_string()),
    ));
    let web_dir = PathBuf::from(env_or("PRISM_WEB_DIR", "/usr/share/prism-server/web"));
    std::fs::create_dir_all(&data_dir).context("create data dir")?;
    std::fs::create_dir_all(&download_dir).context("create download dir")?;
    std::fs::create_dir_all(data_dir.join("imports")).ok();
    std::fs::create_dir_all(data_dir.join("exports")).ok();

    let core = Core::start(CoreOptions {
        data_dir: data_dir.clone(),
        ipc: false,
        clipboard: false,
    })
    .await
    .context("start prism core")?;

    let max_simultaneous: u32 = env_or("PRISM_MAX_SIMULTANEOUS", "2").parse().unwrap_or(2);
    let max_connections: u32 = env_or("PRISM_MAX_CONNECTIONS", "8").parse().unwrap_or(8);

    let state = AppState {
        core,
        download_dir,
        display_dir,
        home_dir,
        data_dir: data_dir.clone(),
        web_dir,
        api_token: std::env::var("PRISM_SERVER_TOKEN").ok().filter(|t| !t.is_empty()),
        allow_private: std::env::var("PRISM_ALLOW_PRIVATE_URLS").is_ok_and(|v| v == "1"),
        max_simultaneous,
        max_connections,
        run_id: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1),
        auth: Arc::new(Mutex::new(AuthStore::load(&data_dir))),
    };

    enforce_server_settings(&state).context("apply server settings")?;
    preset_categories_and_queues(&state);

    let app = Router::new()
        .route("/", get(static_handler))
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
        .route("/api/invoke", post(invoke_handler))
        .route("/api/events", get(events_handler))
        .route("/api/folders", get(folders_list).post(folders_create))
        .route("/api/upload", post(upload_handler))
        .route("/api/file", get(file_handler))
        .fallback(get(static_handler))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(
        "prism-server listening on {bind} (downloads: {} shown as {})",
        state.download_dir.display(),
        state.display_dir.display()
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

/// Server-tuned defaults, enforced on every start so the container env is
/// the source of truth (small CPU / worn HDD friendly). Only the server
/// invariants are forced; other user settings are left alone.
///
/// Note on `capture.enabled = false`: in prism-core that flag only feeds
/// the browser-extension capture rules sent over IPC (disabled here).
/// Manual captures from the web UI (`add_url`) do not consult it, so the
/// Download File dialog works while extension capture stays off.
fn enforce_server_settings(state: &AppState) -> Result<()> {
    state.core.update_settings(&serde_json::json!({
        "downloads": {
            "useCategoryFolders": true,
            "defaultConnections": state.max_connections,
            "maxConnections": state.max_connections,
            "maxSimultaneous": state.max_simultaneous,
            "continueOnStart": true,
            "conflict": "rename",
            "openWhenFinished": false
        },
        "general": { "checkUpdates": false, "notifications": false, "launchAtStartup": false },
        "clipboard": { "monitor": false },
        "capture": { "enabled": false },
        "automation": { "enabled": false },
        "video": { "cookiesFromBrowser": "" }
    }))?;

    // Folders stored from another machine must stay under the user's home:
    // a default folder outside home (or the old doubled
    // `<downloads>/home/...` tree) resets to the download dir, Hugging Face
    // models and Prism Send fall back to their defaults, recent dirs are
    // filtered (doubled entries dropped).
    let settings = state.core.settings();
    let mut patch = serde_json::json!({});
    {
        let stored = settings.downloads.default_dir.to_string_lossy().into_owned();
        match enforce_download_dir(state, &stored) {
            Ok(dir) if !is_doubled_path(state, &dir) => {
                if dir != settings.downloads.default_dir {
                    patch["downloads"] = serde_json::json!({
                        "defaultDir": dir.to_string_lossy().into_owned()
                    });
                }
            }
            _ => {
                patch["downloads"] = serde_json::json!({
                    "defaultDir": state.download_dir.to_string_lossy().into_owned()
                });
            }
        }
    }
    if !settings.hugging_face.folder.trim().is_empty() {
        // Normalize relative/display folders to the container path; an
        // outside folder falls back to Models under downloads.
        let folder = enforce_download_dir(state, &settings.hugging_face.folder)
            .unwrap_or_else(|_| state.download_dir.join("Models"));
        if folder.to_string_lossy() != settings.hugging_face.folder {
            patch["huggingFace"] = serde_json::json!({
                "folder": folder.to_string_lossy().into_owned()
            });
        }
    }
    if !settings.send.folder.trim().is_empty() {
        let folder = enforce_download_dir(state, &settings.send.folder)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        if folder != settings.send.folder {
            patch["send"] = serde_json::json!({ "folder": folder });
        }
    }
    let recent: Vec<String> = settings
        .downloads
        .recent_dirs
        .iter()
        .filter_map(|d| {
            enforce_download_dir(state, d)
                .ok()
                .filter(|p| !is_doubled_path(state, p))
                .map(|p| display_path(state, &p))
        })
        .collect();
    if recent != settings.downloads.recent_dirs {
        patch["downloads"]["recentDirs"] = serde_json::json!(recent);
    }
    if patch.as_object().is_some_and(|o| !o.is_empty()) {
        state.core.update_settings(&patch)?;
    }
    Ok(())
}

/// Merge the server invariants into an incoming settings patch (the same
/// invariants enforced at startup), clamping connection counts to the env
/// caps instead of resetting lower user choices.
pub(crate) fn merge_server_invariants(state: &AppState, patch: &mut serde_json::Value) {
    fn clamp(patch: &mut serde_json::Value, key: &str, cap: u32) {
        if let Some(value) = patch.pointer_mut(&format!("/downloads/{key}")) {
            if let Some(n) = value.as_u64() {
                if n == 0 || n > u64::from(cap) {
                    *value = serde_json::json!(cap);
                }
            }
        }
    }
    clamp(patch, "maxConnections", state.max_connections);
    clamp(patch, "defaultConnections", state.max_connections);
    clamp(patch, "maxSimultaneous", state.max_simultaneous);

    let invariants = serde_json::json!({
        "downloads": {
            "continueOnStart": true,
            "conflict": "rename",
            "openWhenFinished": false
        },
        "general": { "checkUpdates": false, "notifications": false, "launchAtStartup": false },
        "clipboard": { "monitor": false },
        "capture": { "enabled": false },
        "automation": { "enabled": false },
        "video": { "cookiesFromBrowser": "" }
    });
    fn merge(target: &mut serde_json::Value, over: &serde_json::Value) {
        match (target, over) {
            (serde_json::Value::Object(t), serde_json::Value::Object(o)) => {
                for (k, v) in o {
                    merge(t.entry(k.clone()).or_insert(serde_json::Value::Null), v);
                }
            }
            (t, o) => *t = o.clone(),
        }
    }
    merge(patch, &invariants);
}

/// Category folders are preset under the download dir (explicitly, so the
/// UI shows the full host path), and queue post actions that need a
/// desktop (power/shell) are coerced off.
fn preset_categories_and_queues(state: &AppState) {
    let boot = state.core.bootstrap();
    for mut category in boot.categories {
        let inside = category.save_dir.as_ref().is_some_and(|dir| {
            (dir.starts_with(&state.home_dir) || dir.starts_with(&state.download_dir))
                && !is_doubled_path(state, dir)
        });
        if !inside {
            category.save_dir = Some(if category.id == "other" {
                state.download_dir.clone()
            } else {
                state
                    .download_dir
                    .join(sanitize_file_name(&category.name))
            });
            if let Err(e) = state.core.upsert_category(category) {
                tracing::warn!("preset category folder: {e}");
            }
        }
    }
    // Items added before the home mount stored the container path
    // (/downloads/...); point them at the same folder by its host path.
    for item in &boot.items {
        if let Ok(rel) = item.save_dir.strip_prefix("/downloads") {
            let patch: prism_core::manager::ItemPatch =
                match serde_json::from_value(serde_json::json!({
                    "saveDir": state.download_dir.join(rel)
                })) {
                    Ok(patch) => patch,
                    Err(_) => continue,
                };
            if let Err(e) = state.core.update_item(&item.id, patch) {
                tracing::warn!("migrate item save dir: {e}");
            }
        }
    }
    for mut queue in boot.queues {
        let desktop_action = !matches!(
            queue.schedule.on_complete,
            prism_core::model::PostAction::None | prism_core::model::PostAction::Sound
        );
        if desktop_action || queue.schedule.wake {
            if desktop_action {
                queue.schedule.on_complete = prism_core::model::PostAction::None;
            }
            queue.schedule.wake = false;
            if let Err(e) = state.core.upsert_queue(queue) {
                tracing::warn!("coerce queue post action: {e}");
            }
        }
    }
}

// ----- static frontend --------------------------------------------------------

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn inject_server_meta(html: &str) -> String {
    if html.contains("name=\"prism-server\"") {
        return html.to_string();
    }
    let meta = "<meta name=\"prism-server\" content=\"1\">";
    let lower = html.to_ascii_lowercase();
    if let Some(pos) = lower.find("<head>") {
        let at = pos + "<head>".len();
        format!("{}{meta}{}", &html[..at], &html[at..])
    } else if let Some(pos) = lower.find("<head") {
        match html[pos..].find('>') {
            Some(end) => {
                let at = pos + end + 1;
                format!("{}{meta}{}", &html[..at], &html[at..])
            }
            None => format!("{meta}{html}"),
        }
    } else {
        format!("{meta}{html}")
    }
}

/// Hashed build assets (`assets/index-a1b2c3d4.js`) cache forever; the
/// entry document never does.
fn is_hashed_asset(path: &str) -> bool {
    if path.contains("/assets/") {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.split('.').next().unwrap_or(name);
    match stem.rsplit_once('-') {
        Some((_, hash)) => {
            hash.len() >= 8 && hash.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

async fn serve_web_file(path: &std::path::Path, request_path: &str) -> Option<Response> {
    let bytes = tokio::fs::read(path).await.ok()?;
    let is_index = path.file_name().is_some_and(|n| n == "index.html");
    let (body, content_type) = if is_index {
        let html = inject_server_meta(&String::from_utf8_lossy(&bytes));
        (html.into_bytes(), "text/html; charset=utf-8".to_string())
    } else {
        let mime = mime_guess::from_path(path)
            .first_or_octet_stream()
            .to_string();
        (bytes, mime)
    };
    let cache = if is_hashed_asset(request_path) && !is_index {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Some(
        (
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, cache.to_string()),
            ],
            body,
        )
            .into_response(),
    )
}

/// Static assets are public (the SPA shows the login gate); `/api/*` stays
/// behind auth except the public auth/health routes.
async fn static_handler(State(state): State<AppState>, uri: Uri) -> Response {
    let raw_path = percent_decode(uri.path());
    if raw_path.starts_with("/api/") {
        return err(StatusCode::NOT_FOUND, "not found");
    }
    // Traversal-safe join under the web dir.
    let mut candidate = state.web_dir.clone();
    let mut safe = true;
    for part in std::path::Path::new(raw_path.trim_start_matches('/')).components() {
        match part {
            Component::Normal(p) => candidate.push(p),
            Component::CurDir => {}
            _ => safe = false,
        }
    }
    if safe && candidate.is_file() {
        if let Some(response) = serve_web_file(&candidate, &raw_path).await {
            return response;
        }
    }
    let last_segment = raw_path.rsplit('/').next().unwrap_or("");
    let spa_route = raw_path == "/" || !last_segment.contains('.');
    if spa_route {
        let index = state.web_dir.join("index.html");
        if index.is_file() {
            if let Some(response) = serve_web_file(&index, "/index.html").await {
                return response;
            }
        }
        // No built frontend: the simple embedded UI.
        return Html(include_str!("index.html")).into_response();
    }
    err(StatusCode::NOT_FOUND, "not found")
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
    let public = !path.starts_with("/api/")
        || matches!(
            path,
            "/api/health" | "/api/auth/status" | "/api/auth/setup" | "/api/auth/login"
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

// ----- invoke + events --------------------------------------------------------

async fn invoke_handler(
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let Some(cmd) = body.get("cmd").and_then(serde_json::Value::as_str) else {
        return err(StatusCode::BAD_REQUEST, "missing cmd");
    };
    let args = body
        .get("args")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if !args.is_object() {
        return err(StatusCode::BAD_REQUEST, "args must be an object");
    }
    match invoke::dispatch(&state, cmd, &args).await {
        Ok(mut value) => {
            display_map_value(&state, &mut value);
            Json(value).into_response()
        }
        Err(message) => err(StatusCode::BAD_REQUEST, &message),
    }
}

async fn events_handler(State(state): State<AppState>) -> Response {
    let receiver = state.core.subscribe();
    let stream = futures_util::stream::unfold(
        (receiver, state.clone()),
        |(mut receiver, state)| async move {
            loop {
                match receiver.recv().await {
                    Ok(event) => {
                        let mut value = match serde_json::to_value(&event) {
                            Ok(value) => value,
                            Err(_) => continue,
                        };
                        sanitize_event_value(&state, &mut value);
                        display_map_value(&state, &mut value);
                        let data = value.to_string();
                        return Some((
                            Ok::<Event, std::convert::Infallible>(
                                Event::default().event("core").data(data),
                            ),
                            (receiver, state),
                        ));
                    }
                    // Lagged: progress events are expendable; keep going.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    let mut response = Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("heartbeat"),
        )
        .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    response.headers_mut().insert(
        "x-accel-buffering",
        header::HeaderValue::from_static("no"),
    );
    response
}

// ----- folders / upload / file --------------------------------------------------

fn list_folders(state: &AppState) -> Vec<String> {
    let mut folders = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(state.home_dir.clone(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth >= 3 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() && !file_type.is_symlink() {
                let path = entry.path();
                if let Ok(rel) = path.strip_prefix(&state.home_dir) {
                    folders.push(rel.to_string_lossy().replace('\\', "/"));
                }
                stack.push((path, depth + 1));
            }
        }
    }
    folders.sort();
    folders
}

async fn folders_list(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "root": state.home_dir.to_string_lossy().into_owned(),
        "default": display_path(&state, &state.download_dir),
        "folders": list_folders(&state),
    }))
}

#[derive(Deserialize)]
struct FolderBody {
    path: String,
}

async fn folders_create(
    State(state): State<AppState>,
    Json(body): Json<FolderBody>,
) -> Response {
    let dir = match enforce_download_dir(&state, &body.path) {
        Ok(dir) => dir,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    Json(serde_json::json!({ "path": display_path(&state, &dir) })).into_response()
}

#[derive(Deserialize)]
struct UploadQuery {
    name: String,
}

async fn upload_handler(
    State(state): State<AppState>,
    Query(query): Query<UploadQuery>,
    body: Body,
) -> Response {
    let name = sanitize_file_name(&query.name);
    if name.is_empty() {
        return err(StatusCode::BAD_REQUEST, "invalid file name");
    }
    let bytes = match axum::body::to_bytes(body, MAX_UPLOAD_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return err(StatusCode::PAYLOAD_TOO_LARGE, "upload is too large (64 MB max)"),
    };
    let dir = imports_dir(&state);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    // Never overwrite an earlier import.
    let mut target = dir.join(&name);
    if target.exists() {
        let (stem, ext) = match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
            _ => (name.clone(), String::new()),
        };
        for n in 1.. {
            target = dir.join(format!("{stem} ({n}){ext}"));
            if !target.exists() {
                break;
            }
        }
    }
    if let Err(e) = tokio::fs::write(&target, &bytes).await {
        return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    Json(serde_json::json!({
        "path": target.to_string_lossy().into_owned(),
        "name": target.file_name().map(|n| n.to_string_lossy().into_owned()),
        "size": bytes.len(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct FileQuery {
    path: String,
}

fn content_disposition(file_name: &str) -> String {
    let mut encoded = String::new();
    for byte in file_name.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    format!("attachment; filename*=UTF-8''{encoded}")
}

async fn file_handler(
    State(state): State<AppState>,
    Query(query): Query<FileQuery>,
    headers: HeaderMap,
) -> Response {
    // The UI names exports as `exports/<file>` (relative to the data dir).
    let requested = data_relative(&state, &query.path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| query.path.clone());
    let path = match enforce_under(
        &state,
        &requested,
        &[
            state.home_dir.clone(),
            state.download_dir.clone(),
            imports_dir(&state),
            exports_dir(&state),
        ],
    ) {
        Ok(path) if path.is_file() => path,
        _ => return err(StatusCode::FORBIDDEN, "file is outside the allowed folders"),
    };
    let metadata = match tokio::fs::metadata(&path).await {
        Ok(metadata) => metadata,
        Err(e) => return err(StatusCode::NOT_FOUND, &e.to_string()),
    };
    let total = metadata.len();
    let mut file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    // Single-range support so browsers can preview/seek media.
    let mut start = 0u64;
    let mut end = total.saturating_sub(1);
    let mut partial = false;
    if let Some(range) = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("bytes="))
    {
        let mut parts = range.splitn(2, '-');
        let first = parts.next().unwrap_or("").trim();
        let last = parts.next().unwrap_or("").trim();
        let parsed = if first.is_empty() {
            last.parse::<u64>()
                .ok()
                .map(|suffix| (total.saturating_sub(suffix), end))
        } else {
            first.parse::<u64>().ok().map(|s| {
                (
                    s,
                    last.parse::<u64>().unwrap_or(end).min(end),
                )
            })
        };
        match parsed {
            Some((s, e)) if s <= e && s < total => {
                start = s;
                end = e;
                partial = true;
            }
            _ => {
                return (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    [(header::CONTENT_RANGE, format!("bytes */{total}"))],
                )
                    .into_response();
            }
        }
    }
    if start > 0 {
        use tokio::io::AsyncSeekExt;
        if file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
            return err(StatusCode::INTERNAL_SERVER_ERROR, "cannot read file");
        }
    }
    let length = if total == 0 { 0 } else { end - start + 1 };
    use tokio::io::AsyncReadExt;
    let stream = tokio_util::io::ReaderStream::new(file.take(length));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".into());
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = if partial {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        mime_guess::from_path(&path)
            .first_or_octet_stream()
            .to_string()
            .parse()
            .unwrap(),
    );
    headers.insert(header::CONTENT_LENGTH, length.into());
    headers.insert(
        header::ACCEPT_RANGES,
        header::HeaderValue::from_static("bytes"),
    );
    if partial {
        headers.insert(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total}").parse().unwrap(),
        );
    }
    if let Ok(value) = content_disposition(&file_name).parse() {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

// ----- downloads (simple REST, kept working) ------------------------------------

fn item_json(state: &AppState, item: &DownloadItem) -> serde_json::Value {
    // Deliberately a DTO: the full item carries the serialized request
    // (headers/cookies/credentials) which must never reach the browser.
    serde_json::json!({
        "id": item.id,
        "kind": item.kind.as_str(),
        "url": strip_url_credentials(&item.url),
        "fileName": item.file_name,
        "saveDir": display_path(state, &item.save_dir),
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

async fn bootstrap(State(state): State<AppState>) -> Json<serde_json::Value> {
    let boot = state.core.bootstrap();
    let items: Vec<_> = boot
        .items
        .iter()
        .filter(|i| !i.trashed)
        .map(|i| item_json(&state, i))
        .collect();
    Json(serde_json::json!({
        "version": boot.version,
        "active": state.core.active_count(),
        "downloadDir": display_path(&state, &state.download_dir),
        "items": items,
        "categories": boot.categories.iter().map(|c| serde_json::json!({
            "id": c.id,
            "name": c.name,
            "saveDir": c.save_dir.as_ref().map(|dir| display_path(&state, dir)),
        })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddBody {
    /// One URL, or several lines of URLs.
    url: String,
    /// Optional sub-folder under the download dir (relative, display or
    /// container path).
    sub_dir: Option<String>,
    /// Start immediately (default true); false = add paused.
    #[serde(default = "default_true")]
    start_now: bool,
}

fn default_true() -> bool {
    true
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

pub(crate) async fn validate_url(raw: &str, allow_private: bool) -> Result<()> {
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

/// Validate many URLs, resolving each distinct host only once.
pub(crate) async fn validate_urls(state: &AppState, urls: &[String]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for url in urls {
        let key = match url::Url::parse(url) {
            Ok(parsed) => format!(
                "{}://{}:{}",
                parsed.scheme(),
                parsed.host_str().unwrap_or(""),
                parsed.port_or_known_default().unwrap_or(0)
            ),
            Err(_) => url.clone(),
        };
        if seen.insert(key) {
            validate_url(url, state.allow_private).await?;
        }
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
            match enforce_download_dir(&state, sub.trim()) {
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
            Ok(items) => added.extend(items.iter().map(|i| item_json(&state, i))),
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

async fn start_one(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let inside = state
        .core
        .item(&id)
        .is_some_and(|item| item.save_dir.starts_with(&state.download_dir));
    if !inside {
        return err(
            StatusCode::BAD_REQUEST,
            "download folder is outside the server download folder",
        );
    }
    state.core.start_items(&[id]);
    Json(serde_json::json!({"ok": true})).into_response()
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
    let ids: Vec<String> = state
        .core
        .bootstrap()
        .items
        .iter()
        .filter(|i| {
            !i.trashed
                && matches!(
                    i.status,
                    prism_core::model::Status::Paused
                        | prism_core::model::Status::Failed
                        | prism_core::model::Status::Idle
                )
                && i.save_dir.starts_with(&state.download_dir)
        })
        .map(|i| i.id.clone())
        .collect();
    state.core.start_items(&ids);
    Json(serde_json::json!({"ok": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_state() -> (AppState, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "prism-server-test-{}-{}",
            std::process::id(),
            random_hex(4)
        ));
        let data_dir = root.join("data");
        let download_dir = root.join("downloads");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&download_dir).unwrap();
        let core = Core::start(CoreOptions {
            data_dir: data_dir.clone(),
            ipc: false,
            clipboard: false,
        })
        .await
        .unwrap();
        let state = AppState {
            core,
            download_dir,
            // The production display mapping, even though the test
            // container dir is a temp folder.
            display_dir: PathBuf::from("/home/firman/downloads"),
            home_dir: PathBuf::from("/home/firman"),
            data_dir,
            web_dir: root.join("web"),
            api_token: None,
            allow_private: true,
            max_simultaneous: 2,
            max_connections: 8,
            run_id: 42,
            auth: Arc::new(Mutex::new(AuthStore::default())),
        };
        enforce_server_settings(&state).unwrap();
        preset_categories_and_queues(&state);
        (state, root)
    }

    async fn invoke(state: &AppState, cmd: &str, args: serde_json::Value) -> serde_json::Value {
        let mut value = invoke::dispatch(state, cmd, &args).await.unwrap();
        display_map_value(state, &mut value);
        value
    }

    #[tokio::test]
    async fn bootstrap_and_capture_show_host_display_paths() {
        let (state, root) = test_state().await;
        let boot = invoke(&state, "bootstrap", serde_json::json!({})).await;
        assert_eq!(
            boot.pointer("/settings/downloads/defaultDir").unwrap(),
            "/home/firman/downloads"
        );
        let video = boot["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "video")
            .unwrap();
        assert_eq!(video["saveDir"], "/home/firman/downloads/Video");

        let capture = invoke(
            &state,
            "add_url",
            serde_json::json!({"args": {"url": "https://127.0.0.1:9/movie.mp4"}}),
        )
        .await;
        assert_eq!(capture["saveDir"], "/home/firman/downloads/Video");
        let capture_id = capture["id"].as_str().unwrap().to_string();
        invoke(
            &state,
            "cancel_capture",
            serde_json::json!({"id": capture_id}),
        )
        .await;

        state.core.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn masked_secrets_survive_settings_save_and_display_dir_maps_back() {
        let (state, root) = test_state().await;
        state
            .core
            .update_settings(&serde_json::json!({
                "proxy": {"password": "s3cret"},
                "huggingFace": {"token": "hf_token"},
                "archives": {"passwords": ["zip-pass"]}
            }))
            .unwrap();
        let boot = invoke(&state, "bootstrap", serde_json::json!({})).await;
        assert_eq!(boot.pointer("/settings/proxy/password").unwrap(), MASK);
        assert_eq!(boot.pointer("/settings/huggingFace/token").unwrap(), MASK);
        assert_eq!(
            boot.pointer("/settings/archives/passwords/0").unwrap(),
            MASK
        );

        // Saving the masked values (and the display defaultDir) back must
        // keep the stored secrets and the container defaultDir.
        let saved = invoke(
            &state,
            "update_settings",
            serde_json::json!({"patch": {
                "proxy": {"password": MASK},
                "huggingFace": {"token": ""},
                "archives": {"passwords": [MASK]},
                "downloads": {"defaultDir": "/home/firman/downloads"}
            }}),
        )
        .await;
        assert_eq!(
            saved.pointer("/downloads/defaultDir").unwrap(),
            "/home/firman/downloads"
        );
        let stored = state.core.settings();
        assert_eq!(stored.proxy.password, "s3cret");
        assert_eq!(stored.hugging_face.token, "hf_token");
        assert_eq!(stored.archives.passwords, vec!["zip-pass".to_string()]);
        assert_eq!(stored.downloads.default_dir, state.download_dir);

        state.core.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn path_enforcement_accepts_display_relative_and_rejects_outside() {
        let (state, root) = test_state().await;
        assert_eq!(
            enforce_download_dir(&state, "/home/firman/downloads/Video").unwrap(),
            state.download_dir.join("Video")
        );
        assert_eq!(
            enforce_download_dir(&state, "Music").unwrap(),
            state.download_dir.join("Music")
        );
        assert_eq!(
            enforce_download_dir(
                &state,
                &state.download_dir.join("Docs").to_string_lossy()
            )
            .unwrap(),
            state.download_dir.join("Docs")
        );
        assert!(enforce_download_dir(&state, "/etc").is_err());
        assert!(enforce_download_dir(&state, "../escape").is_err());
        assert!(enforce_download_dir(&state, "/home/firman/../../etc").is_err());
        // Absolute home path is used as-is, never prefixed with downloads
        // (the old doubled-path bug).
        assert_eq!(
            enforce_download_dir(&state, "/home/firman/DATAS").unwrap(),
            PathBuf::from("/home/firman/DATAS")
        );
        assert_eq!(
            enforce_download_dir(&state, "~/DATAS").unwrap(),
            PathBuf::from("/home/firman/DATAS")
        );
        assert!(is_doubled_path(
            &state,
            &state.download_dir.join("home/firman/DATAS")
        ));

        // Folders endpoint data: root is the user's home.
        std::fs::create_dir_all(state.download_dir.join("Video/2026")).unwrap();
        std::fs::create_dir_all(state.download_dir.join(".hidden")).unwrap();
        let folders = list_folders(&state);
        assert!(!folders.iter().any(|f| f.contains(".hidden")));

        state.core.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn display_dir_default_mapping() {
        // Env var may be set in the test environment; only check the
        // non-/downloads branch when it is unset.
        if std::env::var_os("PRISM_DISPLAY_DOWNLOAD_DIR").is_none() {
            assert_eq!(
                display_dir_for(std::path::Path::new("/downloads")),
                PathBuf::from("/home/firman/downloads")
            );
            assert_eq!(
                display_dir_for(std::path::Path::new("/mnt/files")),
                PathBuf::from("/mnt/files")
            );
        }
    }

    #[test]
    fn server_meta_is_injected_once() {
        let html = "<html><head><title>x</title></head></html>";
        let once = inject_server_meta(html);
        assert!(once.contains("<head><meta name=\"prism-server\" content=\"1\">"));
        assert_eq!(inject_server_meta(&once), once);
    }
}
