//! `POST /api/invoke` dispatch: the desktop UI's Tauri commands
//! (`app/src/lib/api.ts`) served headlessly over `prism-core`, mirroring
//! `app/src-tauri/src/commands.rs`.
//!
//! Every result is sanitized (see `sanitize.rs`) and display-mapped by the
//! HTTP handler. Desktop-only commands return `null`/`false` instead of
//! failing, except `install_update`, which errors so it never pretends an
//! update happened.

use crate::sanitize::*;
use crate::{AppState, validate_url, validate_urls};
use base64::Engine as _;
use prism_core::events::{BatchEntry, CaptureSource, SniffedStream};
use prism_core::grabber::GrabberConfig;
use prism_core::manager::{
    BatchDecision, CaptureDecision, ItemPatch, NewItem, StartMode, VideoDecision,
};
use prism_core::media::MediaRequest;
use prism_core::model::{Category, Queue};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::path::PathBuf;

type CmdResult = Result<Value, String>;

fn val<T: serde::Serialize>(value: T) -> CmdResult {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

fn arg<'a>(args: &'a Value, key: &str) -> Result<&'a Value, String> {
    args.get(key)
        .ok_or_else(|| format!("missing argument: {key}"))
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    arg(args, key)?
        .as_str()
        .ok_or_else(|| format!("argument {key} must be a string"))
}

fn arg_opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(String::from)
        .filter(|s| !s.is_empty())
}

fn arg_ids(args: &Value) -> Result<Vec<String>, String> {
    de(arg(args, "ids")?.clone())
}

fn de<T: DeserializeOwned>(value: Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|e| e.to_string())
}

/// Items the server may start: their folder must be inside the download
/// dir (legacy items pointing elsewhere stay listed but never write).
fn startable_ids(state: &AppState, ids: &[String]) -> Vec<String> {
    ids.iter()
        .filter(|id| {
            state
                .core
                .item(id)
                .is_some_and(|item| item.save_dir.starts_with(&state.download_dir))
        })
        .cloned()
        .collect()
}

fn integration_status(state: &AppState) -> Value {
    json!({
        "hostPath": null,
        "hostExists": false,
        "browsers": [],
        "extensionConnected": false,
        "lastSeen": null,
        "extensionVersion": null,
        "extensionInstallType": null,
        "extensionOutdated": false,
        "appVersion": prism_core::APP_VERSION,
        "server": true,
        "downloadDir": display_path(state, &state.download_dir),
    })
}

/// Validate the configured Hugging Face endpoint before core talks to it
/// (it receives the access token). The public defaults are trusted.
async fn validate_hf_endpoint(state: &AppState) -> Result<(), String> {
    let endpoint = prism_core::huggingface::endpoint(&state.core.settings().hugging_face);
    if endpoint == prism_core::huggingface::DEFAULT_ENDPOINT
        || endpoint == prism_core::huggingface::MIRROR_ENDPOINT
    {
        return Ok(());
    }
    validate_url(&endpoint, state.allow_private)
        .await
        .map_err(|e| e.to_string())
}

pub async fn dispatch(state: &AppState, cmd: &str, args: &Value) -> CmdResult {
    let core = &state.core;
    match cmd {
        // ----- bootstrap & settings -------------------------------------
        "bootstrap" => {
            let mut boot = val(core.bootstrap())?;
            sanitize_bootstrap_value(state, &mut boot);
            Ok(boot)
        }
        "update_settings" => {
            let mut patch = arg(args, "patch")?.clone();
            if !patch.is_object() {
                return Err("settings patch must be an object".into());
            }
            let current = val(core.settings())?;
            unmask_settings_patch(state, &mut patch, &current);
            if let Some(endpoint) = patch
                .pointer("/huggingFace/endpoint")
                .and_then(Value::as_str)
                .filter(|e| !e.is_empty())
            {
                validate_url(endpoint, state.allow_private)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            crate::merge_server_invariants(state, &mut patch);
            let settings = core.update_settings(&patch).map_err(|e| e.to_string())?;
            let mut out = val(settings)?;
            mask_settings_value(state, &mut out);
            Ok(out)
        }
        "toggle_speed_limiter" => val(core.toggle_speed_limiter().map_err(|e| e.to_string())?),

        // ----- capture flow ---------------------------------------------
        "add_url" => {
            let a = arg(args, "args")?;
            let url = arg_str(a, "url")?.trim().to_string();
            if url.is_empty() {
                return Err("Enter an address".into());
            }
            if !(url.contains("://") || url.starts_with("magnet:")) {
                return Err("The address must start with http://, https://, ftp:// or magnet:".into());
            }
            validate_url(&url, state.allow_private)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(referer) = arg_opt_str(a, "referer") {
                if referer.contains("://") {
                    validate_url(&referer, state.allow_private)
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
            let n = NewItem {
                url,
                referer: arg_opt_str(a, "referer"),
                username: arg_opt_str(a, "username"),
                password: arg_opt_str(a, "password"),
                file_name: arg_opt_str(a, "fileName"),
                ..Default::default()
            };
            let mut capture = val(core.capture(n, CaptureSource::Manual))?;
            sanitize_capture_value(&mut capture);
            Ok(capture)
        }
        "get_capture" => {
            let mut capture = val(core.pending_capture(arg_str(args, "id")?))?;
            if !capture.is_null() {
                sanitize_capture_value(&mut capture);
            }
            Ok(capture)
        }
        "confirm_capture" => {
            let mut decision: CaptureDecision = de(arg(args, "decision")?.clone())?;
            decision.save_dir = enforce_optional_dir(
                state,
                decision.save_dir.as_deref().and_then(|p| p.to_str()),
            )
            .map_err(|e| e.to_string())?;
            let item = core.confirm_capture(decision).map_err(|e| e.to_string())?;
            let mut out = val(item)?;
            sanitize_item_value(&mut out);
            Ok(out)
        }
        "cancel_capture" => {
            core.cancel_capture(arg_str(args, "id")?);
            Ok(Value::Null)
        }
        "reprobe_capture" => {
            core.reprobe_capture(
                arg_str(args, "id")?,
                arg_opt_str(args, "username"),
                arg_opt_str(args, "password"),
            );
            Ok(Value::Null)
        }
        "zip_contents" => {
            let files = core
                .zip_contents(arg_str(args, "id")?)
                .await
                .map_err(|e| e.to_string())?;
            val(files)
        }
        "extract_zip_file" => {
            let dir = enforce_download_dir(state, arg_str(args, "dir")?)
                .map_err(|e| e.to_string())?;
            let index: u32 = de(arg(args, "index")?.clone())?;
            let path = core
                .extract_zip_file(arg_str(args, "id")?, index, &dir)
                .await
                .map_err(|e| e.to_string())?;
            val(path)
        }
        "cancel_zip_file" => {
            let index: u32 = de(arg(args, "index")?.clone())?;
            core.cancel_zip_file(arg_str(args, "id")?, index);
            Ok(Value::Null)
        }

        // ----- batch ------------------------------------------------------
        "batch_from_pattern" => {
            let batch = core
                .batch_from_pattern(arg_str(args, "pattern")?)
                .map_err(|e| e.to_string())?;
            let urls: Vec<String> = batch.entries.iter().map(|e| e.url.clone()).collect();
            if let Err(e) = validate_urls(state, &urls).await {
                core.cancel_batch(&batch.id);
                return Err(e.to_string());
            }
            let mut out = val(batch)?;
            sanitize_batch_value(&mut out);
            Ok(out)
        }
        "batch_from_text" => {
            let entries: Vec<BatchEntry> = arg_str(args, "text")?
                .split_whitespace()
                .filter(|t| t.contains("://") || t.starts_with("magnet:"))
                .map(|u| BatchEntry {
                    url: u.to_string(),
                    ..Default::default()
                })
                .collect();
            if entries.is_empty() {
                return Err("No addresses found".into());
            }
            let urls: Vec<String> = entries.iter().map(|e| e.url.clone()).collect();
            validate_urls(state, &urls).await.map_err(|e| e.to_string())?;
            let mut out = val(core.open_batch("Links from text".into(), None, entries))?;
            sanitize_batch_value(&mut out);
            Ok(out)
        }
        "get_batch" => {
            let mut batch = val(core.pending_batch(arg_str(args, "id")?))?;
            if !batch.is_null() {
                sanitize_batch_value(&mut batch);
            }
            Ok(batch)
        }
        "confirm_batch" => {
            let mut decision: BatchDecision = de(arg(args, "decision")?.clone())?;
            decision.save_dir = enforce_optional_dir(
                state,
                decision.save_dir.as_deref().and_then(|p| p.to_str()),
            )
            .map_err(|e| e.to_string())?;
            // The UI saw credential-stripped URLs; map them back to the
            // stored entries core matches on.
            if let Some(batch) = core.pending_batch(&decision.id) {
                let original = |url: &str| {
                    batch
                        .entries
                        .iter()
                        .find(|e| e.url == url || strip_url_credentials(&e.url) == url)
                        .map(|e| e.url.clone())
                        .unwrap_or_else(|| url.to_string())
                };
                decision.urls = decision.urls.iter().map(|u| original(u)).collect();
                decision.names = decision
                    .names
                    .into_iter()
                    .map(|(k, v)| (original(&k), v))
                    .collect();
            }
            validate_urls(state, &decision.urls)
                .await
                .map_err(|e| e.to_string())?;
            let items = core.confirm_batch(decision).map_err(|e| e.to_string())?;
            val(items.len())
        }
        "cancel_batch" => {
            core.cancel_batch(arg_str(args, "id")?);
            Ok(Value::Null)
        }

        // ----- video ------------------------------------------------------
        "get_video" => {
            let mut video = val(core.pending_video(arg_str(args, "id")?))?;
            if !video.is_null() {
                sanitize_video_value(&mut video);
            }
            Ok(video)
        }
        "open_video_url" => {
            let url = arg_str(args, "url")?.trim().to_string();
            validate_url(&url, state.allow_private)
                .await
                .map_err(|e| e.to_string())?;
            let mut video = val(core.open_video(url, None, Vec::new(), None))?;
            sanitize_video_value(&mut video);
            Ok(video)
        }
        "probe_video" => {
            let url = arg_str(args, "url")?.trim();
            validate_url(url, state.allow_private)
                .await
                .map_err(|e| e.to_string())?;
            let mut probe = core
                .probe_video_for_window(url)
                .await
                .map_err(|e| format!("{e:#}"))?;
            // Strip credentials from any URL-ish fields yt-dlp echoed back.
            fn strip_urls(value: &mut Value) {
                match value {
                    Value::Object(map) => {
                        for (k, v) in map.iter_mut() {
                            if matches!(
                                k.as_str(),
                                "webpageUrl" | "originalUrl" | "url" | "thumbnail"
                            ) {
                                if let Value::String(s) = v {
                                    *s = strip_url_credentials(s);
                                }
                            } else {
                                strip_urls(v);
                            }
                        }
                    }
                    Value::Array(items) => items.iter_mut().for_each(strip_urls),
                    _ => {}
                }
            }
            strip_urls(&mut probe);
            Ok(probe)
        }
        "confirm_video" => {
            let mut decision: VideoDecision = de(arg(args, "decision")?.clone())?;
            decision.save_dir = enforce_optional_dir(
                state,
                decision.save_dir.as_deref().and_then(|p| p.to_str()),
            )
            .map_err(|e| e.to_string())?;
            // Browser-session context (cookies) never comes from the web UI.
            decision.context = None;
            let mut urls = vec![decision.page_url.clone()];
            urls.extend(decision.entries.iter().map(|e| e.url.clone()));
            validate_urls(state, &urls).await.map_err(|e| e.to_string())?;
            let items = core.confirm_video(decision).map_err(|e| e.to_string())?;
            val(items.len())
        }
        "video_file_exists" => {
            let save_dir = enforce_optional_dir(state, arg_opt_str(args, "saveDir").as_deref())
                .map_err(|e| e.to_string())?;
            let audio = args.get("audio").and_then(Value::as_bool).unwrap_or(false);
            val(core.video_file_exists(save_dir, arg_str(args, "fileName")?, audio))
        }
        "cancel_video" => {
            core.cancel_video(arg_str(args, "id")?);
            Ok(Value::Null)
        }
        "add_stream" => {
            let a = arg(args, "args")?;
            let stream: SniffedStream = de(arg(a, "stream")?.clone())?;
            validate_url(&stream.url, state.allow_private)
                .await
                .map_err(|e| e.to_string())?;
            let page_url = arg_opt_str(a, "pageUrl").map(|u| strip_url_credentials(&u));
            let item = core
                .add_stream(stream, page_url, arg_opt_str(a, "title"), StartMode::Now)
                .map_err(|e| e.to_string())?;
            let mut out = val(item)?;
            sanitize_item_value(&mut out);
            Ok(out)
        }

        // ----- torrent ----------------------------------------------------
        "inspect_torrent" => {
            let source: prism_torrent::TorrentSource = de(arg(args, "source")?.clone())?;
            validate_torrent_source(state, &source).await?;
            let meta = core
                .inspect_torrent(source)
                .await
                .map_err(|e| format!("{e:#}"))?;
            val(meta)
        }
        "read_torrent_file" => {
            let path = enforce_under(
                state,
                arg_str(args, "path")?,
                &[state.home_dir.clone(), state.download_dir.clone(), state.data_dir.clone()],
            )
            .map_err(|e| e.to_string())?;
            let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
            if meta.len() > 32 * 1024 * 1024 {
                return Err("torrent file is too large".into());
            }
            let bytes = tokio::fs::read(&path).await.map_err(|e| e.to_string())?;
            val(prism_torrent::TorrentSource::File(bytes))
        }
        "torrent_files" => {
            let (meta, selected) = core
                .torrent_files(arg_str(args, "id")?)
                .await
                .map_err(|e| format!("{e:#}"))?;
            Ok(json!({"meta": val(meta)?, "selected": selected}))
        }
        "set_torrent_files" => {
            let files: Vec<usize> = de(arg(args, "files")?.clone())?;
            core.set_torrent_files(arg_str(args, "id")?, files)
                .await
                .map_err(|e| format!("{e:#}"))?;
            Ok(Value::Null)
        }
        "add_torrent" => {
            let a = arg(args, "args")?;
            let source: prism_torrent::TorrentSource = de(arg(a, "source")?.clone())?;
            validate_torrent_source(state, &source).await?;
            let save_dir = enforce_optional_dir(state, arg_opt_str(a, "saveDir").as_deref())
                .map_err(|e| e.to_string())?;
            let mode: StartMode = match a.get("mode") {
                Some(m) if !m.is_null() => de(m.clone())?,
                _ => StartMode::default(),
            };
            let item = core
                .add_torrent(
                    source,
                    arg_str(a, "name")?.to_string(),
                    a.get("size").and_then(Value::as_u64),
                    match a.get("onlyFiles") {
                        Some(v) if !v.is_null() => Some(de(v.clone())?),
                        _ => None,
                    },
                    save_dir,
                    arg_opt_str(a, "category"),
                    mode,
                )
                .map_err(|e| e.to_string())?;
            let mut out = val(item)?;
            sanitize_item_value(&mut out);
            Ok(out)
        }

        // ----- Hugging Face -----------------------------------------------
        "hf_context" => {
            let mut context = val(core.hf_context())?;
            if let Some(obj) = context.as_object_mut() {
                // LM Studio's folder is a host path the server cannot use.
                obj.insert("lmStudio".into(), Value::Null);
                if let Some(Value::String(endpoint)) = obj.get_mut("endpoint") {
                    *endpoint = strip_url_credentials(endpoint);
                }
            }
            Ok(context)
        }
        "hf_repo" => {
            let input = arg_str(args, "input")?.trim();
            if input.contains("://") {
                validate_url(input, state.allow_private)
                    .await
                    .map_err(|_| "hf:notFound".to_string())?;
            }
            validate_hf_endpoint(state).await?;
            let mut repo = val(core.hf_repo(input).await.map_err(|e| e.to_string())?)?;
            if let Some(obj) = repo.as_object_mut() {
                if let Some(Value::String(page)) = obj.get_mut("pageUrl") {
                    *page = strip_url_credentials(page);
                }
            }
            Ok(repo)
        }
        "hf_search" => {
            validate_hf_endpoint(state).await?;
            val(core
                .hf_search(arg_str(args, "query")?)
                .await
                .map_err(|e| e.to_string())?)
        }
        "hf_present" => {
            let a = arg(args, "args")?;
            let folder = enforce_download_dir(state, arg_str(a, "folder")?)
                .map_err(|e| e.to_string())?;
            let kind: prism_core::huggingface::RepoKind = de(arg(a, "kind")?.clone())?;
            let files: Vec<prism_core::huggingface::RepoFile> = de(arg(a, "files")?.clone())?;
            let core2 = core.clone();
            let (id, sha) = (arg_str(a, "id")?.to_string(), arg_str(a, "sha")?.to_string());
            let present = tokio::task::spawn_blocking(move || {
                core2.hf_present(kind, &id, &sha, &folder, &files)
            })
            .await
            .map_err(|e| e.to_string())?;
            val(present)
        }
        "hf_add" => {
            validate_hf_endpoint(state).await?;
            let mut add: prism_core::huggingface::AddModel = de(arg(args, "args")?.clone())?;
            add.folder = enforce_download_dir(
                state,
                add.folder.to_str().ok_or("invalid folder")?,
            )
            .map_err(|e| e.to_string())?;
            val(core.hf_add(add).map_err(|e| e.to_string())?)
        }

        // ----- media tools --------------------------------------------------
        "media_inspect" => {
            let paths: Vec<String> = de(arg(args, "paths")?.clone())?;
            let mut checked = Vec::new();
            for path in &paths {
                checked.push(
                    enforce_under(
                        state,
                        path,
                        &[state.home_dir.clone(), state.download_dir.clone(), state.data_dir.clone()],
                    )
                    .map_err(|e| e.to_string())?,
                );
            }
            val(core.media_inspect(checked).await)
        }
        "media_plan" => {
            let files: Vec<prism_core::media::MediaInfo> = de(arg(args, "files")?.clone())?;
            let target: u64 = de(arg(args, "targetBytes")?.clone())?;
            val(core.media_plan(&files, target))
        }
        "media_start" => {
            let mut request = arg(args, "request")?.clone();
            if let Some(Value::Array(paths)) = request.get_mut("paths") {
                for path in paths.iter_mut() {
                    let Some(p) = path.as_str().map(String::from) else {
                        return Err("media paths must be strings".into());
                    };
                    let checked = enforce_under(
                        state,
                        &p,
                        &[state.home_dir.clone(), state.download_dir.clone(), state.data_dir.clone()],
                    )
                    .map_err(|e| e.to_string())?;
                    *path = json!(checked.to_string_lossy().into_owned());
                }
            }
            let request: MediaRequest = de(request)?;
            val(core.media_start(request).map_err(|e| e.to_string())?)
        }
        "media_cancel" => {
            core.media_cancel(arg_str(args, "id")?);
            Ok(Value::Null)
        }
        "media_jobs" => val(core.media_jobs()),
        "media_clear" => val(core.media_clear()),

        // ----- announcements ------------------------------------------------
        "announcements_feed" => {
            if !core.settings().announcements.enabled {
                return Ok(Value::Null);
            }
            Ok(prism_core::announcements::load_cache(core.data_dir())
                .feed
                .unwrap_or(Value::Null))
        }
        "announcements_check" => {
            if !core.settings().announcements.enabled {
                return Ok(Value::Null);
            }
            Ok(
                prism_core::announcements::check(core, std::time::Duration::ZERO)
                    .await
                    .unwrap_or(Value::Null),
            )
        }

        // ----- item control -------------------------------------------------
        "start_items" => {
            let ids = startable_ids(state, &arg_ids(args)?);
            core.start_items(&ids);
            Ok(Value::Null)
        }
        "pause_items" => {
            core.pause_items(&arg_ids(args)?);
            Ok(Value::Null)
        }
        "pause_all" => {
            core.pause_all();
            Ok(Value::Null)
        }
        "resume_all" => {
            let ids: Vec<String> = core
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
            core.start_items(&ids);
            Ok(Value::Null)
        }
        "delete_items" => {
            let delete_files = args
                .get("deleteFiles")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let permanent = args
                .get("permanent")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            core.delete_items(&arg_ids(args)?, delete_files, permanent)
                .await
                .map_err(|e| e.to_string())?;
            Ok(Value::Null)
        }
        "restore_items" => {
            core.restore_items(&arg_ids(args)?);
            Ok(Value::Null)
        }
        "empty_trash" => {
            core.empty_trash().await.map_err(|e| e.to_string())?;
            Ok(Value::Null)
        }
        "remove_completed" => {
            core.remove_completed().await.map_err(|e| e.to_string())?;
            Ok(Value::Null)
        }
        "set_pinned" => {
            let pinned = args.get("pinned").and_then(Value::as_bool).unwrap_or(false);
            core.set_pinned(&arg_ids(args)?, pinned);
            Ok(Value::Null)
        }
        "missing_files" => {
            let core2 = core.clone();
            let missing = tokio::task::spawn_blocking(move || core2.missing_files())
                .await
                .map_err(|e| e.to_string())?;
            val(missing)
        }
        "statistics" => val(core.statistics().map_err(|e| e.to_string())?),
        "clear_statistics" => {
            core.clear_statistics().map_err(|e| e.to_string())?;
            Ok(Value::Null)
        }
        "redownload" => {
            let id = arg_str(args, "id")?;
            if startable_ids(state, &[id.to_string()]).is_empty() {
                return Err("download folder is outside the server download folder".into());
            }
            core.redownload(id).map_err(|e| e.to_string())?;
            Ok(Value::Null)
        }
        "update_item" => {
            let mut patch: ItemPatch = de(arg(args, "patch")?.clone())?;
            patch.save_dir = enforce_optional_dir(
                state,
                patch.save_dir.as_deref().and_then(|p| p.to_str()),
            )
            .map_err(|e| e.to_string())?;
            if let Some(url) = &patch.url {
                validate_url(url, state.allow_private)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let item = core
                .update_item(arg_str(args, "id")?, patch)
                .map_err(|e| e.to_string())?;
            let mut out = val(item)?;
            sanitize_item_value(&mut out);
            Ok(out)
        }
        "item_details" => {
            let mut details = val(core.item_details(arg_str(args, "id")?))?;
            if let Some(item) = details.get_mut("item") {
                sanitize_item_value(item);
            }
            Ok(details)
        }
        "extract_item" => {
            // `open` is ignored headlessly; the outcome folder is returned.
            let outcome = core
                .extract_item(
                    arg_str(args, "id")?,
                    arg_opt_str(args, "password"),
                    args.get("remember")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
                .await
                .map_err(|e| format!("{e:#}"))?;
            val(outcome)
        }

        // ----- queues & categories ------------------------------------------
        "assign_to_queue" => {
            core.assign_to_queue(&arg_ids(args)?, arg_opt_str(args, "queueId"));
            Ok(Value::Null)
        }
        "move_to_folder" => {
            let dir = enforce_download_dir(state, arg_str(args, "dir")?)
                .map_err(|e| e.to_string())?;
            let ids = arg_ids(args)?;
            let core2 = core.clone();
            let (moved, kept) =
                tokio::task::spawn_blocking(move || core2.move_to_folder(&ids, &dir))
                    .await
                    .map_err(|e| e.to_string())?;
            Ok(json!([moved, kept]))
        }
        "move_in_queue" => {
            let delta: i64 = de(arg(args, "delta")?.clone())?;
            core.move_in_queue(&arg_ids(args)?, delta);
            Ok(Value::Null)
        }
        "upsert_queue" => {
            let mut queue: Queue = de(arg(args, "queue")?.clone())?;
            // Power/shell post actions and OS wake timers do not exist here.
            if !matches!(
                queue.schedule.on_complete,
                prism_core::model::PostAction::None | prism_core::model::PostAction::Sound
            ) {
                queue.schedule.on_complete = prism_core::model::PostAction::None;
            }
            queue.schedule.wake = false;
            let mut queues = val(core.upsert_queue(queue).map_err(|e| e.to_string())?)?;
            if let Value::Array(list) = &mut queues {
                list.iter_mut().for_each(sanitize_queue_value);
            }
            Ok(queues)
        }
        "delete_queue" => {
            let mut queues = val(core
                .delete_queue(arg_str(args, "id")?)
                .map_err(|e| e.to_string())?)?;
            if let Value::Array(list) = &mut queues {
                list.iter_mut().for_each(sanitize_queue_value);
            }
            Ok(queues)
        }
        "start_queue" => {
            core.start_queue(arg_str(args, "id")?);
            Ok(Value::Null)
        }
        "stop_queue" => {
            core.stop_queue(arg_str(args, "id")?);
            Ok(Value::Null)
        }
        "next_schedule_runs" => val(core.next_schedule_runs()),
        "cancel_post_action" => {
            core.cancel_post_action();
            Ok(Value::Null)
        }
        "upsert_category" => {
            let mut category: Category = de(arg(args, "category")?.clone())?;
            category.save_dir = match enforce_optional_dir(
                state,
                category.save_dir.as_deref().and_then(|p| p.to_str()),
            )
            .map_err(|e| e.to_string())?
            {
                Some(dir) => Some(dir),
                None => Some(if category.id == "other" {
                    state.download_dir.clone()
                } else {
                    state
                        .download_dir
                        .join(sanitize_file_name(&category.name))
                }),
            };
            let mut categories = val(core
                .upsert_category(category)
                .map_err(|e| e.to_string())?)?;
            if let Value::Array(list) = &mut categories {
                for c in list.iter_mut() {
                    sanitize_category_value(state, c);
                }
            }
            Ok(categories)
        }
        "delete_category" => {
            let mut categories = val(core
                .delete_category(arg_str(args, "id")?)
                .map_err(|e| e.to_string())?)?;
            if let Value::Array(list) = &mut categories {
                for c in list.iter_mut() {
                    sanitize_category_value(state, c);
                }
            }
            Ok(categories)
        }

        // ----- grabber --------------------------------------------------------
        "grabber_projects" => {
            let mut projects = val(core.grabber_projects())?;
            if let Value::Array(list) = &mut projects {
                list.iter_mut().for_each(sanitize_grabber_project_value);
            }
            Ok(projects)
        }
        "start_grabber" => {
            let project_id = arg_opt_str(args, "projectId");
            let mut config: GrabberConfig = de(arg(args, "config")?.clone())?;
            validate_url(config.start_url.trim(), state.allow_private)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(form_url) = config
                .login
                .as_ref()
                .and_then(|l| l.form_url.clone())
                .filter(|u| !u.trim().is_empty())
            {
                validate_url(form_url.trim(), state.allow_private)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            restore_grabber_secrets(state, project_id.as_deref(), &mut config);
            let project = core
                .start_grabber(
                    project_id,
                    arg_str(args, "name")?.to_string(),
                    config,
                )
                .map_err(|e| e.to_string())?;
            let mut out = val(project)?;
            sanitize_grabber_project_value(&mut out);
            Ok(out)
        }
        "stop_grabber" => {
            core.stop_grabber(arg_str(args, "projectId")?);
            Ok(Value::Null)
        }
        "delete_grabber_project" => {
            core.delete_grabber_project(arg_str(args, "projectId")?)
                .map_err(|e| e.to_string())?;
            Ok(Value::Null)
        }
        "download_grabbed" => {
            let project_id = arg_str(args, "projectId")?;
            let mut urls: Vec<String> = de(arg(args, "urls")?.clone())?;
            // Map credential-stripped URLs back to the stored results.
            if let Some(project) = core
                .grabber_projects()
                .into_iter()
                .find(|p| p.id == project_id)
            {
                let files: Vec<Value> = project
                    .results
                    .get("files")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                urls = urls
                    .iter()
                    .map(|url| {
                        files
                            .iter()
                            .filter_map(|f| f.get("url").and_then(Value::as_str))
                            .find(|stored| *stored == url || strip_url_credentials(stored) == *url)
                            .map(String::from)
                            .unwrap_or_else(|| url.clone())
                    })
                    .collect();
            }
            validate_urls(state, &urls).await.map_err(|e| e.to_string())?;
            let save_dir = enforce_optional_dir(state, arg_opt_str(args, "saveDir").as_deref())
                .map_err(|e| e.to_string())?;
            let keep_structure = args
                .get("keepStructure")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mode: StartMode = match args.get("mode") {
                Some(m) if !m.is_null() => de(m.clone())?,
                _ => StartMode::Now,
            };
            let items = core
                .download_grabbed(project_id, &urls, save_dir, keep_structure, mode)
                .map_err(|e| e.to_string())?;
            val(items.len())
        }

        // ----- import / export ------------------------------------------------
        "export_list" => {
            let path = export_path(state, arg_str(args, "path")?).map_err(|e| e.to_string())?;
            let text = core.export_list().map_err(|e| e.to_string())?;
            let mut doc: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            if let Some(Value::Array(items)) = doc.get_mut("items") {
                for item in items.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        for key in ["url", "referer"] {
                            if let Some(Value::String(s)) = obj.get_mut(key) {
                                *s = strip_url_credentials(s);
                            }
                        }
                    }
                }
            }
            display_map_value(state, &mut doc);
            write_export(&path, &serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?)?;
            Ok(Value::Null)
        }
        "import_list" => {
            let path = import_path(state, arg_str(args, "path")?).map_err(|e| e.to_string())?;
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let prepared = prepare_import_list(state, &text).await?;
            val(core.import_list(&prepared).map_err(|e| e.to_string())?)
        }
        "export_settings" => {
            let path = export_path(state, arg_str(args, "path")?).map_err(|e| e.to_string())?;
            let mut settings = val(core.settings())?;
            mask_settings_value(state, &mut settings);
            display_map_value(state, &mut settings);
            write_export(
                &path,
                &serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?,
            )?;
            Ok(Value::Null)
        }
        "import_settings" => {
            let path = import_path(state, arg_str(args, "path")?).map_err(|e| e.to_string())?;
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let mut doc: Value =
                serde_json::from_str(&text).map_err(|_| "not a Prism settings file".to_string())?;
            if !doc.is_object() {
                return Err("not a Prism settings file".into());
            }
            let current = val(core.settings())?;
            unmask_settings_patch(state, &mut doc, &current);
            // A full settings document: masked secrets that unmasking could
            // not restore (no stored value) must not become the literal
            // sentinel.
            scrub_mask_sentinels(&mut doc);
            crate::merge_server_invariants(state, &mut doc);
            let settings = core
                .import_settings(&doc.to_string())
                .map_err(|e| e.to_string())?;
            let mut out = val(settings)?;
            mask_settings_value(state, &mut out);
            Ok(out)
        }
        "export_diagnostics" => {
            let path = export_path(state, arg_str(args, "path")?).map_err(|e| e.to_string())?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            core.export_diagnostics(&path).map_err(|e| e.to_string())?;
            // Core redacts most secrets; rewrite settings.json fully masked
            // (Send PIN, favourites, antivirus command) or fail closed.
            if let Err(e) = rewrite_diagnostics(state, &path) {
                let _ = std::fs::remove_file(&path);
                return Err(e);
            }
            Ok(Value::Null)
        }

        // ----- tools & integration --------------------------------------------
        "tool_status" => Ok(core.tool_status().await),
        "ensure_tools" => core
            .ensure_tools()
            .await
            .map_err(|e| format!("{e:#}")),
        "update_ytdlp" => core
            .update_ytdlp()
            .await
            .map_err(|e| format!("{e:#}")),
        "integration_status" | "repair_integration" => Ok(integration_status(state)),
        "extension_dir" | "extension_folder" => Ok(Value::Null),
        "check_update" => Ok(Value::Null),
        "install_update" => Err(
            "Prism Server updates by redeploying the container, not from the web UI".into(),
        ),

        // ----- shell / desktop-only stubs --------------------------------------
        "open_tools"
        | "open_send"
        | "open_file"
        | "reveal_path"
        | "open_item"
        | "reveal_item"
        | "open_path"
        | "start_file_drag"
        | "start_files_drag"
        | "open_browser"
        | "open_extension_store"
        | "play_sound"
        | "open_details"
        | "open_window"
        | "dispose_window"
        | "show_main"
        | "quit_app" => Ok(Value::Null),
        // Not in api.ts (the web UI uses the browser clipboard), but the
        // Tauri shell has them; answer gracefully if called directly.
        "clipboard_read" => Ok(json!("")),
        "clipboard_write" => Ok(Value::Null),
        "toggle_mini" | "toggle_dropzone" => Ok(json!(false)),
        "set_autostart" => Ok(json!(false)),
        "main_window_starts_visible" => Ok(json!(true)),
        "native_material" => Ok(json!(false)),
        "app_run_id" => Ok(json!(state.run_id)),
        "set_ui_language" => {
            let _ = arg_str(args, "language")?;
            Ok(Value::Null)
        }
        "read_sound_file" => read_sound_file(state, arg_str(args, "path")?).await,
        "remove_deleted_files" => val(core.remove_deleted_files().await),
        "remove_old_finished" => val(core.remove_old_finished().await),
        "free_space" => {
            let raw = arg_str(args, "path")?;
            let dir = if raw.trim().is_empty() {
                state.download_dir.clone()
            } else {
                match enforce_download_dir(state, raw) {
                    Ok(dir) => dir,
                    Err(_) => {
                        // Data-dir paths are fine too; anything else: unknown.
                        match enforce_under(state, raw, &[state.data_dir.clone()]) {
                            Ok(p) => p,
                            Err(_) => return Ok(Value::Null),
                        }
                    }
                }
            };
            val(prism_core::platform::available_space(&dir))
        }

        other => Err(format!("unknown command: {other}")),
    }
}

async fn validate_torrent_source(
    state: &AppState,
    source: &prism_torrent::TorrentSource,
) -> Result<(), String> {
    match source {
        prism_torrent::TorrentSource::Url(url) => validate_url(url, state.allow_private)
            .await
            .map_err(|e| e.to_string()),
        prism_torrent::TorrentSource::File(bytes) => {
            if bytes.len() > 32 * 1024 * 1024 {
                Err("torrent file is too large".into())
            } else {
                Ok(())
            }
        }
    }
}

/// Restore masked grabber secrets from the stored project; a sentinel with
/// no stored value becomes empty rather than a literal credential.
fn restore_grabber_secrets(state: &AppState, project_id: Option<&str>, config: &mut GrabberConfig) {
    let stored: Option<GrabberConfig> = project_id.and_then(|id| {
        state
            .core
            .grabber_projects()
            .into_iter()
            .find(|p| p.id == id)
            .and_then(|p| serde_json::from_value(p.config).ok())
    });
    if config.cookies == MASK {
        config.cookies = stored
            .as_ref()
            .map(|c| c.cookies.clone())
            .unwrap_or_default();
    }
    if let Some(login) = config.login.as_mut() {
        if login.password == MASK {
            login.password = stored
                .as_ref()
                .and_then(|c| c.login.as_ref())
                .map(|l| l.password.clone())
                .unwrap_or_default();
        }
        if let Some(stored_login) = stored.as_ref().and_then(|c| c.login.as_ref()) {
            for (i, field) in login.form_fields.iter_mut().enumerate() {
                if field.1 == MASK {
                    field.1 = stored_login
                        .form_fields
                        .get(i)
                        .map(|f| f.1.clone())
                        .unwrap_or_default();
                }
            }
        } else {
            for field in login.form_fields.iter_mut() {
                if field.1 == MASK {
                    field.1 = String::new();
                }
            }
        }
    }
}

fn write_export(path: &PathBuf, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, text).map_err(|e| e.to_string())
}

/// Validate imported URLs (SSRF) and rewrite save dirs under the download
/// dir before core sees the list. Display paths map back to container paths.
async fn prepare_import_list(state: &AppState, text: &str) -> Result<String, String> {
    if let Ok(mut doc) = serde_json::from_str::<Value>(text) {
        if let Some(Value::Array(items)) = doc.get_mut("items") {
            let mut urls = Vec::new();
            for item in items.iter_mut() {
                if let Some(obj) = item.as_object_mut() {
                    if let Some(url) = obj.get("url").and_then(Value::as_str) {
                        urls.push(url.to_string());
                    }
                    if let Some(dir) = obj.get("saveDir").and_then(Value::as_str).map(String::from) {
                        let mapped = enforce_download_dir(state, &dir)
                            .unwrap_or_else(|_| state.download_dir.clone());
                        obj.insert("saveDir".into(), json!(mapped.to_string_lossy().into_owned()));
                    }
                }
            }
            validate_urls(state, &urls).await.map_err(|e| e.to_string())?;
            return Ok(doc.to_string());
        }
        return Ok(text.to_string());
    }
    let urls: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.contains("://") || l.starts_with("magnet:"))
        .map(String::from)
        .collect();
    validate_urls(state, &urls).await.map_err(|e| e.to_string())?;
    Ok(text.to_string())
}

/// Remove any remaining mask sentinel (imported settings with no stored
/// secret to restore).
fn scrub_mask_sentinels(value: &mut Value) {
    match value {
        Value::String(s) if s == MASK => *s = String::new(),
        Value::Array(items) => {
            items.retain(|v| v.as_str() != Some(MASK));
            items.iter_mut().for_each(scrub_mask_sentinels);
        }
        Value::Object(map) => map.values_mut().for_each(scrub_mask_sentinels),
        _ => {}
    }
}

fn rewrite_diagnostics(state: &AppState, path: &PathBuf) -> Result<(), String> {
    use std::io::{Read, Write};
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("zip.tmp");
    let out = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    let mut writer = zip::ZipWriter::new(out);
    let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = entry.name().map_err(|e| e.to_string())?.into_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if name == "settings.json" {
            if let Ok(mut settings) = serde_json::from_slice::<Value>(&bytes) {
                mask_settings_value(state, &mut settings);
                display_map_value(state, &mut settings);
                bytes = serde_json::to_vec_pretty(&settings).map_err(|e| e.to_string())?;
            }
        }
        writer.start_file(name, opts).map_err(|e| e.to_string())?;
        writer.write_all(&bytes).map_err(|e| e.to_string())?;
    }
    writer.finish().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

/// Custom sound file bytes as base64 (the web UI decodes it; Tauri returns
/// a raw ArrayBuffer). Only files chosen in Settings › Sounds, under the
/// download or data dir, audio extensions, at most 8 MiB.
async fn read_sound_file(state: &AppState, raw_path: &str) -> CmdResult {
    const MAX: u64 = 8 * 1024 * 1024;
    let path = enforce_under(
        state,
        raw_path,
        &[state.home_dir.clone(), state.download_dir.clone(), state.data_dir.clone()],
    )
    .map_err(|_| "not a chosen sound file".to_string())?;
    let sounds = state.core.settings().sounds;
    let chosen = [&sounds.custom_complete, &sounds.custom_failed, &sounds.custom_queue]
        .iter()
        .any(|f| {
            !f.trim().is_empty()
                && enforce_under(
                    state,
                    f,
                    &[state.home_dir.clone(), state.download_dir.clone(), state.data_dir.clone()],
                )
                .is_ok_and(|p| p == path)
        });
    if !chosen {
        return Err("not a chosen sound file".into());
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if !prism_core::settings::SOUND_FILE_EXTENSIONS.contains(&ext.as_str()) {
        return Err("not an audio file".into());
    }
    let len = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
    if len > MAX {
        return Err("the sound file is too large".into());
    }
    let bytes = tokio::fs::read(&path).await.map_err(|e| e.to_string())?;
    Ok(json!(base64::engine::general_purpose::STANDARD.encode(bytes)))
}
