//! Sanitization, secret masking, display-path mapping and path enforcement
//! for everything that crosses the HTTP boundary.
//!
//! Rules:
//! * `item.request` (headers/cookies/credentials, torrent source, video
//!   context) never reaches the browser — only the two UI-facing keys
//!   (`archive`, `openWhenFinished`) survive.
//! * Settings secrets (proxy password, Hugging Face token, archive
//!   passwords, Prism Send PIN, custom antivirus command/args) are replaced
//!   by [`MASK`]; saving the sentinel (or an empty string) back keeps the
//!   stored secret, so a secret cannot be cleared from the web UI — that is
//!   deliberate, the alternative leaks or silently wipes credentials.
//! * URL userinfo is stripped from items/captures/batches/grabber results.
//! * Outgoing paths under the container download dir are shown as the host
//!   display dir (`PRISM_DISPLAY_DOWNLOAD_DIR`); incoming save folders may
//!   be anywhere under the user's home (`PRISM_HOME_DIR`, mounted at the
//!   same path), the display/container download dir, `~/...`, or relative
//!   to the download dir. Absolute home paths are used as-is — never
//!   prefixed with the download dir.

use crate::AppState;
use anyhow::{Result, anyhow};
use serde_json::{Value, json};
use std::path::{Component, Path, PathBuf};

pub const MASK: &str = "__prism_masked__";

// ----- URL credentials --------------------------------------------------------

pub fn strip_url_credentials(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        _ => raw.to_string(),
    }
}

/// Like [`strip_url_credentials`] but keeps the user name and masks the
/// password with the sentinel (proxy address field, restored on save).
fn mask_url_password(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) if u.password().is_some() => {
            let _ = u.set_password(Some(MASK));
            u.to_string()
        }
        _ => raw.to_string(),
    }
}

fn strip_field(obj: &mut serde_json::Map<String, Value>, key: &str) {
    if let Some(Value::String(s)) = obj.get_mut(key) {
        *s = strip_url_credentials(s);
    }
}

// ----- display path mapping ---------------------------------------------------

/// Container path -> display string (only for paths under the download dir;
/// anything else is returned as-is).
pub fn display_path(state: &AppState, path: &Path) -> String {
    match path.strip_prefix(&state.download_dir) {
        Ok(rel) if rel.as_os_str().is_empty() => state.display_dir.to_string_lossy().into_owned(),
        Ok(rel) => state
            .display_dir
            .join(rel)
            .to_string_lossy()
            .into_owned(),
        Err(_) => path.to_string_lossy().into_owned(),
    }
}

/// Recursively rewrite string values that are the download dir or under it
/// to the display dir. Whole-string path values only, so URLs and prose are
/// untouched.
pub fn display_map_value(state: &AppState, value: &mut Value) {
    // Legacy container paths (/downloads/...) always map to the display dir.
    fn walk_legacy(value: &mut Value, display: &str) {
        match value {
            Value::String(s) => {
                if s == "/downloads" {
                    *s = display.to_string();
                } else if let Some(rest) = s.strip_prefix("/downloads/") {
                    *s = format!("{display}/{rest}");
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| walk_legacy(v, display)),
            Value::Object(map) => map.values_mut().for_each(|v| walk_legacy(v, display)),
            _ => {}
        }
    }
    walk_legacy(value, &state.display_dir.to_string_lossy());
    if state.display_dir == state.download_dir {
        return;
    }
    let root = state.download_dir.to_string_lossy().into_owned();
    let root_slash = format!("{root}/");
    fn walk(value: &mut Value, root: &str, root_slash: &str, display: &str) {
        match value {
            Value::String(s) => {
                if s == root {
                    *s = display.to_string();
                } else if let Some(rest) = s.strip_prefix(root_slash) {
                    *s = format!("{display}/{rest}");
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| walk(v, root, root_slash, display)),
            Value::Object(map) => map
                .values_mut()
                .for_each(|v| walk(v, root, root_slash, display)),
            _ => {}
        }
    }
    let display = state.display_dir.to_string_lossy().into_owned();
    walk(value, &root, &root_slash, &display);
}

/// Display/container/relative input -> lexical container path (no
/// enforcement yet).
fn to_container_lexical(state: &AppState, input: &str) -> PathBuf {
    let input = input.trim();
    if let Some(rest) = input.strip_prefix("~/") {
        return state.home_dir.join(rest);
    }
    if input == "~" {
        return state.home_dir.clone();
    }
    let path = Path::new(input);
    if path.is_absolute() {
        if let Ok(rel) = path.strip_prefix(&state.display_dir) {
            return state.download_dir.join(rel);
        }
        // Legacy container path from before the home mount.
        if let Ok(rel) = path.strip_prefix("/downloads") {
            return state.download_dir.join(rel);
        }
        path.to_path_buf()
    } else {
        state.download_dir.join(path)
    }
}

/// Resolve `.`/`..` lexically; `None` if `..` climbs above the root.
fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(p) => out.push(p),
            Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// A path under `root` must not escape through a symlinked ancestor.
fn symlink_check(root: &Path, path: &Path) -> Result<()> {
    let Ok(canon_root) = root.canonicalize() else {
        return Ok(()); // root does not exist yet; lexical check already ran
    };
    let mut ancestor = path.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    while !ancestor.exists() {
        match ancestor.file_name() {
            Some(name) => {
                rest.push(name.to_os_string());
                ancestor.pop();
            }
            None => break,
        }
    }
    if let Ok(canon) = ancestor.canonicalize() {
        if !canon.starts_with(&canon_root) {
            return Err(anyhow!("path escapes your home folder through a link"));
        }
    }
    Ok(())
}

/// The old bug's shape: `<download dir>/home/<user>/...`, created when an
/// absolute home path was treated as a relative folder name. Such stored
/// paths are dropped/reset instead of being honoured.
pub fn is_doubled_path(state: &AppState, path: &Path) -> bool {
    // Container form: /downloads/home/firman/...
    if let Ok(rel) = path.strip_prefix(&state.download_dir) {
        let mut parts = rel.components();
        if matches!(parts.next(), Some(Component::Normal(p)) if p == "home") {
            return true;
        }
    }
    // Display form: /home/firman/downloads/home/firman/...
    if let Ok(rel) = path.strip_prefix(&state.display_dir) {
        let mut parts = rel.components();
        if matches!(parts.next(), Some(Component::Normal(p)) if p == "home") {
            return true;
        }
    }
    false
}

/// Enforce a user-supplied save directory: anywhere under the user's home
/// (absolute, used as-is), the display/container download dir, `~/...`, or
/// relative to the download dir. Outside home is a clear error, never a
/// silent remap or a doubled prefix.
pub fn enforce_download_dir(state: &AppState, input: &str) -> Result<PathBuf> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(state.download_dir.clone());
    }
    let joined = to_container_lexical(state, input);
    let normalized = normalize_lexical(&joined).ok_or_else(|| {
        anyhow!(
            "folder must be inside {} (got {input})",
            state.home_dir.display()
        )
    })?;
    if normalized.starts_with(&state.download_dir) {
        symlink_check(&state.download_dir, &normalized)?;
        return Ok(normalized);
    }
    if normalized.starts_with(&state.home_dir) {
        symlink_check(&state.home_dir, &normalized)?;
        return Ok(normalized);
    }
    Err(anyhow!(
        "folder must be inside {} (got {input})",
        state.home_dir.display()
    ))
}

pub fn enforce_optional_dir(state: &AppState, input: Option<&str>) -> Result<Option<PathBuf>> {
    match input {
        Some(s) if !s.trim().is_empty() => Ok(Some(enforce_download_dir(state, s)?)),
        _ => Ok(None),
    }
}

/// Settings `defaultDir`: like [`enforce_download_dir`] (anywhere under
/// home) but an outside/doubled path falls back to the download dir
/// instead of failing the whole settings save.
pub fn remap_download_dir(state: &AppState, input: &str) -> PathBuf {
    enforce_download_dir(state, input)
        .ok()
        .filter(|p| !is_doubled_path(state, p))
        .unwrap_or_else(|| state.download_dir.clone())
}

/// Enforce an existing file/dir under one of `roots` (download dir and/or
/// data dir). Display paths and paths relative to the download dir are
/// accepted. The canonical path is returned.
pub fn enforce_under(state: &AppState, input: &str, roots: &[PathBuf]) -> Result<PathBuf> {
    let joined = to_container_lexical(state, input.trim());
    let normalized = normalize_lexical(&joined).ok_or_else(|| anyhow!("invalid path: {input}"))?;
    let canon = normalized
        .canonicalize()
        .map_err(|_| anyhow!("path does not exist: {input}"))?;
    for root in roots {
        if let Ok(canon_root) = root.canonicalize() {
            if canon.starts_with(&canon_root) {
                return Ok(canon);
            }
        }
    }
    Err(anyhow!("path is outside the allowed folders: {input}"))
}

pub fn imports_dir(state: &AppState) -> PathBuf {
    state.data_dir.join("imports")
}
pub fn exports_dir(state: &AppState) -> PathBuf {
    state.data_dir.join("exports")
}

/// `exports/<file>` / `imports/<file>` as the web UI names them: relative
/// to the data dir, not the download dir.
pub fn data_relative(state: &AppState, input: &str) -> Option<PathBuf> {
    let path = Path::new(input.trim());
    if path.is_absolute() {
        return None;
    }
    let first = path.components().next()?;
    match first {
        Component::Normal(name) if name == "exports" || name == "imports" => {
            normalize_lexical(&state.data_dir.join(path))
        }
        _ => None,
    }
}

/// Where an export command may write: a bare filename goes to
/// `<data>/exports/`; `exports/<file>` likewise; an explicit path must
/// already be under exports or imports.
pub fn export_path(state: &AppState, input: &str) -> Result<PathBuf> {
    let input = input.trim();
    if input.is_empty() {
        return Err(anyhow!("no file name given"));
    }
    let path = Path::new(input);
    let bare = path.components().count() == 1 && !path.is_absolute();
    if bare {
        let name = sanitize_file_name(input);
        if name.is_empty() {
            return Err(anyhow!("invalid file name"));
        }
        return Ok(exports_dir(state).join(name));
    }
    if let Some(joined) = data_relative(state, input) {
        for root in [exports_dir(state), imports_dir(state)] {
            if joined.starts_with(&root) {
                return Ok(joined);
            }
        }
        return Err(anyhow!("invalid export path"));
    }
    let joined = to_container_lexical(state, input);
    let normalized = normalize_lexical(&joined).ok_or_else(|| anyhow!("invalid path: {input}"))?;
    for root in [exports_dir(state), imports_dir(state)] {
        if normalized.starts_with(&root) {
            if let Some(parent) = normalized.parent() {
                symlink_check(&root, parent)?;
            }
            return Ok(normalized);
        }
    }
    Err(anyhow!(
        "exports go to the server exports folder; give a plain file name"
    ))
}

/// Where an import command may read: a bare filename is looked up in
/// `<data>/imports/` (then exports); explicit paths must be under imports,
/// exports or the download dir.
pub fn import_path(state: &AppState, input: &str) -> Result<PathBuf> {
    let input = input.trim();
    if input.is_empty() {
        return Err(anyhow!("no file name given"));
    }
    let path = Path::new(input);
    if path.components().count() == 1 && !path.is_absolute() {
        let name = sanitize_file_name(input);
        for root in [imports_dir(state), exports_dir(state)] {
            let candidate = root.join(&name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        return Ok(imports_dir(state).join(name));
    }
    if let Some(joined) = data_relative(state, input) {
        return enforce_under(
            state,
            &joined.to_string_lossy(),
            &[imports_dir(state), exports_dir(state)],
        );
    }
    enforce_under(
        state,
        input,
        &[imports_dir(state), exports_dir(state), state.home_dir.clone(), state.download_dir.clone()],
    )
}

/// A safe single file name from user input (upload names, export names).
pub fn sanitize_file_name(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches('.');
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | '\0'))
        .collect();
    let cleaned = cleaned.trim().trim_end_matches(['.', ' ']).to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        String::new()
    } else {
        cleaned.chars().take(200).collect()
    }
}

// ----- item / capture / batch / video / grabber sanitization ------------------

/// Sanitize one serialized `DownloadItem` in place.
pub fn sanitize_item_value(item: &mut Value) {
    let Some(obj) = item.as_object_mut() else { return };
    for key in ["url", "finalUrl", "referer"] {
        strip_field(obj, key);
    }
    if let Some(Value::Array(mirrors)) = obj.get_mut("mirrors") {
        for m in mirrors.iter_mut() {
            if let Value::String(s) = m {
                *s = strip_url_credentials(s);
            }
        }
    }
    if let Some(media) = obj.get_mut("media").and_then(Value::as_object_mut) {
        strip_field(media, "pageUrl");
        strip_field(media, "thumbnail");
    }
    // Keep only the UI-facing request keys; the rest is the serialized
    // download request (headers, cookies, credentials, torrent source...).
    match obj.get("request").cloned() {
        Some(Value::Object(req)) => {
            let mut kept = serde_json::Map::new();
            for key in ["archive", "openWhenFinished"] {
                if let Some(v) = req.get(key) {
                    kept.insert(key.to_string(), v.clone());
                }
            }
            if kept.is_empty() {
                obj.remove("request");
            } else {
                obj.insert("request".into(), Value::Object(kept));
            }
        }
        _ => {
            obj.remove("request");
        }
    }
}

pub fn sanitize_capture_value(capture: &mut Value) {
    let Some(obj) = capture.as_object_mut() else { return };
    for key in ["url", "finalUrl", "referer", "pageUrl"] {
        strip_field(obj, key);
    }
}

pub fn sanitize_batch_value(batch: &mut Value) {
    let Some(obj) = batch.as_object_mut() else { return };
    strip_field(obj, "pageUrl");
    if let Some(Value::Array(entries)) = obj.get_mut("entries") {
        for entry in entries.iter_mut() {
            if let Some(e) = entry.as_object_mut() {
                strip_field(e, "url");
                strip_field(e, "referer");
            }
        }
    }
}

pub fn sanitize_video_value(video: &mut Value) {
    let Some(obj) = video.as_object_mut() else { return };
    strip_field(obj, "pageUrl");
    if let Some(Value::Array(streams)) = obj.get_mut("streams") {
        for stream in streams.iter_mut() {
            if let Some(s) = stream.as_object_mut() {
                strip_field(s, "url");
            }
        }
    }
}

/// Grabber config carries the site login password and cookies; mask both.
/// Saving the sentinel back restores the stored values (see invoke).
pub fn sanitize_grabber_config_value(config: &mut Value) {
    let Some(obj) = config.as_object_mut() else { return };
    strip_field(obj, "startUrl");
    if let Some(login) = obj.get_mut("login").and_then(Value::as_object_mut) {
        if login
            .get("password")
            .and_then(Value::as_str)
            .is_some_and(|p| !p.is_empty())
        {
            login.insert("password".into(), json!(MASK));
        }
        strip_field(login, "formUrl");
        // Form fields can carry the password placeholder values.
        if let Some(Value::Array(fields)) = login.get_mut("formFields") {
            for field in fields.iter_mut() {
                if let Value::Array(pair) = field {
                    if pair.len() == 2 {
                        let key = pair[0].as_str().unwrap_or("").to_ascii_lowercase();
                        if key.contains("pass") || key.contains("token") || key.contains("secret") {
                            pair[1] = json!(MASK);
                        }
                    }
                }
            }
        }
    }
    if obj
        .get("cookies")
        .and_then(Value::as_str)
        .is_some_and(|c| !c.is_empty())
    {
        obj.insert("cookies".into(), json!(MASK));
    }
}

pub fn sanitize_grabber_project_value(project: &mut Value) {
    let Some(obj) = project.as_object_mut() else { return };
    if let Some(config) = obj.get_mut("config") {
        sanitize_grabber_config_value(config);
    }
    if let Some(files) = obj
        .get_mut("results")
        .and_then(|r| r.get_mut("files"))
        .and_then(Value::as_array_mut)
    {
        for file in files.iter_mut() {
            if let Some(f) = file.as_object_mut() {
                strip_field(f, "url");
                strip_field(f, "referer");
            }
        }
    }
}

/// Queues: post-queue power/shell actions do not exist on a headless
/// server; show them as "none" (and `upsert_queue` coerces them the same
/// way, so a command string never round-trips).
pub fn sanitize_queue_value(queue: &mut Value) {
    let Some(schedule) = queue
        .as_object_mut()
        .and_then(|q| q.get_mut("schedule"))
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let keep = matches!(
        schedule
            .get("onComplete")
            .and_then(|a| a.get("type"))
            .and_then(Value::as_str),
        Some("none" | "sound")
    );
    if !keep {
        schedule.insert("onComplete".into(), json!({"type": "none"}));
    }
    schedule.insert("wake".into(), json!(false));
}

/// Categories whose folder is outside the download dir are shown with the
/// preset folder under it (startup also fixes the stored value).
pub fn sanitize_category_value(state: &AppState, category: &mut Value) {
    let Some(obj) = category.as_object_mut() else { return };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Other")
        .to_string();
    let id = obj.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    let current = obj.get("saveDir").and_then(Value::as_str).map(String::from);
    let preset = if id == "other" {
        state.download_dir.clone()
    } else {
        state.download_dir.join(sanitize_file_name(&name))
    };
    let dir = match current {
        Some(dir) => enforce_download_dir(state, &dir).unwrap_or(preset),
        None => preset,
    };
    obj.insert(
        "saveDir".into(),
        json!(dir.to_string_lossy().into_owned()),
    );
}

// ----- settings masking -------------------------------------------------------

fn mask_secret(obj: &mut serde_json::Map<String, Value>, key: &str) {
    if obj
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        obj.insert(key.into(), json!(MASK));
    }
}

/// Mask a serialized `Settings` for the browser. Paths are still container
/// paths here; [`display_map_value`] rewrites them afterwards.
pub fn mask_settings_value(state: &AppState, settings: &mut Value) {
    let Some(root) = settings.as_object_mut() else { return };
    if let Some(proxy) = root.get_mut("proxy").and_then(Value::as_object_mut) {
        mask_secret(proxy, "password");
        if let Some(Value::String(address)) = proxy.get_mut("address") {
            *address = mask_url_password(address);
        }
    }
    if let Some(hf) = root.get_mut("huggingFace").and_then(Value::as_object_mut) {
        mask_secret(hf, "token");
        if let Some(Value::String(endpoint)) = hf.get_mut("endpoint") {
            *endpoint = strip_url_credentials(endpoint);
        }
        // An outside models folder is shown as the default under downloads.
        if let Some(folder) = hf.get("folder").and_then(Value::as_str).map(String::from) {
            if !folder.trim().is_empty() && enforce_download_dir(state, &folder).is_err() {
                hf.insert(
                    "folder".into(),
                    json!(state.download_dir.join("Models").to_string_lossy().into_owned()),
                );
            }
        }
    }
    if let Some(archives) = root.get_mut("archives").and_then(Value::as_object_mut) {
        if let Some(Value::Array(passwords)) = archives.get_mut("passwords") {
            for p in passwords.iter_mut() {
                if p.as_str().is_some_and(|s| !s.is_empty()) {
                    *p = json!(MASK);
                }
            }
        }
    }
    if let Some(send) = root.get_mut("send").and_then(Value::as_object_mut) {
        mask_secret(send, "pin");
        if let Some(Value::Array(favourites)) = send.get_mut("favourites") {
            for fav in favourites.iter_mut() {
                if let Some(f) = fav.as_object_mut() {
                    mask_secret(f, "fingerprint");
                }
            }
        }
        if let Some(folder) = send.get("folder").and_then(Value::as_str).map(String::from) {
            if !folder.trim().is_empty() && enforce_download_dir(state, &folder).is_err() {
                send.insert("folder".into(), json!(""));
            }
        }
    }
    if let Some(av) = root.get_mut("antivirus").and_then(Value::as_object_mut) {
        mask_secret(av, "command");
        mask_secret(av, "args");
    }
    if let Some(connection) = root.get_mut("connection").and_then(Value::as_object_mut) {
        if let Some(Value::Array(trackers)) = connection.get_mut("torrentTrackers") {
            for t in trackers.iter_mut() {
                if let Value::String(s) = t {
                    *s = strip_url_credentials(s);
                }
            }
        }
    }
    if let Some(downloads) = root.get_mut("downloads").and_then(Value::as_object_mut) {
        // defaultDir is always the download root on the server.
        downloads.insert(
            "defaultDir".into(),
            json!(state.download_dir.to_string_lossy().into_owned()),
        );
        if let Some(Value::Array(recent)) = downloads.get_mut("recentDirs") {
            recent.retain(|d| {
                d.as_str()
                    .is_some_and(|d| enforce_download_dir(state, d).is_ok())
            });
        }
    }
    if let Some(sounds) = root.get_mut("sounds").and_then(Value::as_object_mut) {
        for key in ["customComplete", "customFailed", "customQueue"] {
            if let Some(path) = sounds.get(key).and_then(Value::as_str).map(String::from) {
                if !path.trim().is_empty()
                    && enforce_under(
                        state,
                        &path,
                        &[state.home_dir.clone(), state.download_dir.clone(), state.data_dir.clone()],
                    )
                    .is_err()
                {
                    sounds.insert(key.into(), json!(""));
                }
            }
        }
    }
}

/// Prepare an incoming settings patch: restore masked/empty secrets from
/// the stored settings, map display paths back to container paths, and
/// drop fields the server owns. Server invariants are applied separately
/// (see `server_settings_patch` in main).
pub fn unmask_settings_patch(state: &AppState, patch: &mut Value, current: &Value) {
    let Some(root) = patch.as_object_mut() else { return };

    // Scalar secrets: sentinel or empty means "keep the stored one".
    for (section, key) in [
        ("proxy", "password"),
        ("huggingFace", "token"),
        ("send", "pin"),
        ("antivirus", "command"),
        ("antivirus", "args"),
    ] {
        if let Some(obj) = root.get_mut(section).and_then(Value::as_object_mut) {
            let keep = matches!(obj.get(key).and_then(Value::as_str), Some("" | MASK));
            if keep {
                obj.remove(key);
            }
        }
    }
    // Proxy address with a masked password: keep the stored address whole.
    if let Some(proxy) = root.get_mut("proxy").and_then(Value::as_object_mut) {
        if proxy
            .get("address")
            .and_then(Value::as_str)
            .is_some_and(|a| a.contains(MASK))
        {
            proxy.remove("address");
        }
    }
    // Archive passwords: restore masked entries by position. An empty
    // array is an explicit clear (the UI only patches this when edited).
    if let Some(archives) = root.get_mut("archives").and_then(Value::as_object_mut) {
        if let Some(Value::Array(passwords)) = archives.get_mut("passwords") {
            let stored: Vec<Value> = current
                .pointer("/archives/passwords")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut restored = Vec::new();
            for (i, p) in passwords.iter().enumerate() {
                match p.as_str() {
                    Some("" | MASK) => {
                        if let Some(old) = stored.get(i) {
                            restored.push(old.clone());
                        }
                    }
                    _ => restored.push(p.clone()),
                }
            }
            *passwords = restored;
        }
    }
    // Send favourites: restore masked fingerprints by position.
    if let Some(send) = root.get_mut("send").and_then(Value::as_object_mut) {
        if let Some(Value::Array(favourites)) = send.get_mut("favourites") {
            let stored: Vec<Value> = current
                .pointer("/send/favourites")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for (i, fav) in favourites.iter_mut().enumerate() {
                if let Some(f) = fav.as_object_mut() {
                    if matches!(f.get("fingerprint").and_then(Value::as_str), Some("" | MASK)) {
                        if let Some(old) = stored.get(i).and_then(|o| o.get("fingerprint")) {
                            f.insert("fingerprint".into(), old.clone());
                        } else {
                            f.remove("fingerprint");
                        }
                    }
                }
            }
        }
        if let Some(folder) = send.get("folder").and_then(Value::as_str).map(String::from) {
            if !folder.trim().is_empty() {
                let mapped = enforce_download_dir(state, &folder)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                send.insert("folder".into(), json!(mapped));
            }
        }
    }
    // Antivirus: the custom scanner command is server-owned.
    if let Some(av) = root.get_mut("antivirus").and_then(Value::as_object_mut) {
        if av.get("kind").and_then(Value::as_str) == Some("custom") {
            match current.pointer("/antivirus/kind").cloned() {
                Some(kind) => {
                    av.insert("kind".into(), kind);
                }
                None => {
                    av.remove("kind");
                }
            }
        }
    }
    // Video tool paths / browser cookies are server-owned (no browser here,
    // and a settings save must not choose which programs run).
    if let Some(video) = root.get_mut("video").and_then(Value::as_object_mut) {
        video.remove("ytdlpPath");
        video.remove("ffmpegPath");
        video.insert("cookiesFromBrowser".into(), json!(""));
    }
    // Hugging Face folder: anywhere under home, else the Models folder.
    if let Some(hf) = root.get_mut("huggingFace").and_then(Value::as_object_mut) {
        if let Some(folder) = hf.get("folder").and_then(Value::as_str).map(String::from) {
            if !folder.trim().is_empty() {
                let mapped = enforce_download_dir(state, &folder)
                    .unwrap_or_else(|_| state.download_dir.join("Models"));
                hf.insert("folder".into(), json!(mapped.to_string_lossy().into_owned()));
            }
        }
        if let Some(Value::String(endpoint)) = hf.get_mut("endpoint") {
            *endpoint = strip_url_credentials(endpoint.trim());
        }
    }
    // Downloads: defaultDir may be anywhere under home; recent dirs are
    // filtered to home (doubled entries dropped).
    if let Some(downloads) = root.get_mut("downloads").and_then(Value::as_object_mut) {
        if let Some(dir) = downloads.get("defaultDir").and_then(Value::as_str).map(String::from) {
            let mapped = remap_download_dir(state, &dir);
            downloads.insert("defaultDir".into(), json!(mapped.to_string_lossy().into_owned()));
        }
        if let Some(Value::Array(recent)) = downloads.get_mut("recentDirs") {
            let mut kept: Vec<Value> = Vec::new();
            for d in recent.iter() {
                if let Some(d) = d.as_str() {
                    if let Ok(p) = enforce_download_dir(state, d) {
                        if !is_doubled_path(state, &p) {
                            kept.push(json!(display_path(state, &p)));
                        }
                    }
                }
            }
            kept.truncate(8);
            *recent = kept;
        }
    }
    // Custom sound paths must live under downloads or the data dir.
    if let Some(sounds) = root.get_mut("sounds").and_then(Value::as_object_mut) {
        for key in ["customComplete", "customFailed", "customQueue"] {
            if let Some(path) = sounds.get(key).and_then(Value::as_str).map(String::from) {
                if !path.trim().is_empty() {
                    match enforce_under(
                        state,
                        &path,
                        &[state.home_dir.clone(), state.download_dir.clone(), state.data_dir.clone()],
                    ) {
                        Ok(p) => {
                            sounds.insert(key.into(), json!(p.to_string_lossy().into_owned()));
                        }
                        Err(_) => {
                            sounds.insert(key.into(), json!(""));
                        }
                    }
                }
            }
        }
    }
}

/// Sanitize a serialized `Bootstrap`.
pub fn sanitize_bootstrap_value(state: &AppState, boot: &mut Value) {
    let Some(obj) = boot.as_object_mut() else { return };
    if let Some(Value::Array(items)) = obj.get_mut("items") {
        items.iter_mut().for_each(sanitize_item_value);
    }
    if let Some(Value::Array(categories)) = obj.get_mut("categories") {
        for c in categories.iter_mut() {
            sanitize_category_value(state, c);
        }
    }
    if let Some(Value::Array(queues)) = obj.get_mut("queues") {
        queues.iter_mut().for_each(sanitize_queue_value);
    }
    if let Some(settings) = obj.get_mut("settings") {
        mask_settings_value(state, settings);
    }
    if let Some(Value::Array(projects)) = obj.get_mut("grabberProjects") {
        projects.iter_mut().for_each(sanitize_grabber_project_value);
    }
    if let Some(Value::Array(captures)) = obj.get_mut("captures") {
        captures.iter_mut().for_each(sanitize_capture_value);
    }
}

/// Sanitize one serialized `CoreEvent` (`{type, payload}`) in place.
pub fn sanitize_event_value(state: &AppState, event: &mut Value) {
    let kind = event
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let Some(payload) = event.get_mut("payload") else {
        return;
    };
    match kind.as_str() {
        "itemsAdded" => {
            if let Value::Array(items) = payload {
                items.iter_mut().for_each(sanitize_item_value);
            }
        }
        "itemUpdated" | "completed" | "failed" => sanitize_item_value(payload),
        "settingsChanged" => mask_settings_value(state, payload),
        "captureRequested" | "captureUpdated" => sanitize_capture_value(payload),
        "batchRequested" => sanitize_batch_value(payload),
        "videoRequested" => sanitize_video_value(payload),
        "queuesChanged" => {
            if let Value::Array(queues) = payload {
                queues.iter_mut().for_each(sanitize_queue_value);
            }
        }
        "categoriesChanged" => {
            if let Value::Array(categories) = payload {
                for c in categories.iter_mut() {
                    sanitize_category_value(state, c);
                }
            }
        }
        "clipboardUrls" => {
            if let Value::Array(urls) = payload {
                for u in urls.iter_mut() {
                    if let Value::String(s) = u {
                        *s = strip_url_credentials(s);
                    }
                }
            }
        }
        "grabber" => {
            if let Some(file) = payload
                .pointer_mut("/event/file")
                .and_then(Value::as_object_mut)
            {
                strip_field(file, "url");
                strip_field(file, "referer");
            }
            if let Some(url) = payload.pointer_mut("/event/url") {
                if let Value::String(s) = url {
                    *s = strip_url_credentials(s);
                }
            }
        }
        "openTorrent" | "openModel" => {
            if let Some(source) = payload.get_mut("source") {
                if let Value::String(s) = source {
                    *s = strip_url_credentials(s);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_url_credentials() {
        assert_eq!(
            strip_url_credentials("https://user:secret@example.com/f.zip"),
            "https://example.com/f.zip"
        );
        assert_eq!(
            strip_url_credentials("https://example.com/f.zip"),
            "https://example.com/f.zip"
        );
        assert_eq!(strip_url_credentials("magnet:?xt=urn:btih:abc"), "magnet:?xt=urn:btih:abc");
    }

    #[test]
    fn item_request_is_reduced_to_ui_keys() {
        let mut item = json!({
            "url": "https://u:p@example.com/f.zip",
            "finalUrl": "https://u:p@cdn.example.com/f.zip",
            "mirrors": ["ftp://u:p@mirror.example.com/f.zip"],
            "request": {
                "headers": [["Cookie", "session=abc"]],
                "archive": {"state": "extracted", "folder": "/downloads/f"},
                "openWhenFinished": true
            }
        });
        sanitize_item_value(&mut item);
        assert_eq!(item["url"], "https://example.com/f.zip");
        assert_eq!(item["mirrors"][0], "ftp://mirror.example.com/f.zip");
        assert_eq!(item["request"]["archive"]["state"], "extracted");
        assert!(item["request"].get("headers").is_none());
    }

    #[test]
    fn sanitize_file_name_blocks_traversal() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name("..\\..\\evil.torrent"), "evil.torrent");
        assert_eq!(sanitize_file_name("..."), "");
        assert_eq!(sanitize_file_name("a b.zip"), "a b.zip");
    }
}
