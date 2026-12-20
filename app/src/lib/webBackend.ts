// prism-server backend: the original desktop UI served by the headless server.
// The server marks its SPA with <meta name="prism-server" content="1">; commands go to
// POST /api/invoke and core events arrive over SSE (GET /api/events). Desktop-only
// commands (windows, tray, file manager…) are handled here in the browser: windows are
// hash routes, "open file" is a browser download through /api/file, and the rest are
// graceful no-ops. Everything else passes through to the server unchanged.

import { hexEncode } from "./route";
import { soundFile } from "./sounds";
import type { CoreEvent } from "./types";

let cached: boolean | null = null;

/** True when this page was served by prism-server (not Tauri, not the demo). */
export function isPrismServer(): boolean {
  if (cached === null) {
    cached =
      typeof document !== "undefined" &&
      document.querySelector('meta[name="prism-server"]')?.getAttribute("content") === "1";
  }
  return cached;
}

/** Alias kept short for view code. */
export const isServer = isPrismServer;

// ---- auth ---------------------------------------------------------------------------------

export interface AuthStatus {
  setupRequired: boolean;
  authed: boolean;
}

async function readError(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { error?: unknown };
    if (typeof body?.error === "string" && body.error) return body.error;
  } catch {
    /* not JSON */
  }
  return `Request failed (${res.status})`;
}

export async function authStatus(): Promise<AuthStatus> {
  const res = await fetch("/api/auth/status", { credentials: "same-origin" });
  if (!res.ok) throw new Error(await readError(res));
  return (await res.json()) as AuthStatus;
}

export async function authSubmit(kind: "setup" | "login", password: string): Promise<void> {
  const res = await fetch(`/api/auth/${kind}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ password }),
  });
  if (!res.ok) throw new Error(await readError(res));
}

export async function authLogout(): Promise<void> {
  await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" }).catch(() => undefined);
}

/** Session gone (expired / server restarted): reload so the login gate shows again. */
let reloading = false;
function backToGate() {
  if (reloading) return;
  reloading = true;
  location.reload();
}

// ---- files & folders ------------------------------------------------------------------------

export interface FolderList {
  /** Absolute host path of the user's home, e.g. /home/firman. */
  root: string;
  /** Absolute host path of the default download folder. */
  default: string;
  /** Existing folders under home, relative to the root. */
  folders: string[];
}

export async function listFolders(): Promise<FolderList> {
  const res = await fetch("/api/folders", { credentials: "same-origin" });
  if (res.status === 401) backToGate();
  if (!res.ok) throw new Error(await readError(res));
  const body = (await res.json()) as Partial<FolderList>;
  return { root: typeof body.root === "string" && body.root ? body.root : "/home/firman", default: typeof body.default === "string" && body.default ? body.default : "/home/firman/downloads", folders: Array.isArray(body.folders) ? body.folders.filter((f): f is string => typeof f === "string") : [] };
}

/** Creates (or reuses) a folder under the user's home (absolute path, or relative to downloads); returns its absolute path. */
export async function createFolder(path: string): Promise<string> {
  const res = await fetch("/api/folders", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ path }),
  });
  if (res.status === 401) backToGate();
  if (!res.ok) throw new Error(await readError(res));
  const body = (await res.json()) as { path?: unknown };
  if (typeof body.path !== "string" || !body.path) throw new Error("The server did not return the new folder");
  return body.path;
}

/** Uploads a browser-picked file to the server; returns its absolute server path. */
export async function uploadFile(file: File): Promise<string> {
  const res = await fetch(`/api/upload?name=${encodeURIComponent(file.name)}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/octet-stream" },
    body: file,
  });
  if (res.status === 401) backToGate();
  if (!res.ok) throw new Error(await readError(res));
  const body = (await res.json()) as { path?: unknown };
  if (typeof body.path !== "string" || !body.path) throw new Error("The server did not return the uploaded file");
  return body.path;
}

/** Downloads a server file (downloads/imports/exports) through the browser. */
export function downloadServerFile(path: string) {
  const a = document.createElement("a");
  a.href = `/api/file?path=${encodeURIComponent(path)}`;
  a.download = path.split(/[\\/]/).pop() ?? "";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

// ---- routing --------------------------------------------------------------------------------

const go = (hash: string) => {
  if (location.hash !== hash) location.hash = hash;
};
const goMain = () => go("#/");
const currentRoute = () => location.hash.replace(/^#\/?/, "").split("/")[0] ?? "";

const VIDEO_SITE = /^https?:\/\/([\w-]+\.)*(youtube\.com|youtu\.be|vimeo\.com|twitch\.tv|tiktok\.com|dailymotion\.com)\//i;

// ---- raw invoke -------------------------------------------------------------------------------

async function serverInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const res = await fetch("/api/invoke", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ cmd, args: args ?? {} }),
  });
  if (res.status === 401) {
    backToGate();
    throw new Error("Not signed in");
  }
  if (!res.ok) throw new Error(await readError(res));
  const text = await res.text();
  return (text ? JSON.parse(text) : null) as T;
}

/** A path that names a file (has an extension), not a folder. */
const looksLikeFile = (path: string) => /\.[^./\\]{1,12}$/.test(path.split(/[\\/]/).pop() ?? "");

/** "Open" on the server = hand the file to the browser as a download. Folders can't be
 *  opened in a browser, so they are a quiet no-op (the path is shown in the UI). */
function openPathInBrowser(path: string) {
  if (path && looksLikeFile(path)) downloadServerFile(path);
}

async function openItemInBrowser(id: string) {
  const details = await serverInvoke<{ item?: { saveDir?: string; fileName?: string } } | null>("item_details", { id }).catch(() => null);
  const item = details?.item;
  if (item?.saveDir && item.fileName) {
    downloadServerFile(`${item.saveDir.replace(/[\\/]+$/, "")}/${item.fileName}`);
    return;
  }
  throw new Error("The file's folder is not known yet");
}

// ---- invoke with desktop commands handled client-side -----------------------------------------

export async function invoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  switch (cmd) {
    // Windows are hash routes in the single-page UI.
    case "open_window": {
      const kind = String(args.kind ?? "");
      const id = args.id != null ? String(args.id) : "";
      if (kind) go(id ? `#/${kind}/${encodeURIComponent(id)}` : `#/${kind}`);
      return undefined as T;
    }
    case "open_details":
      go(`#/details/${encodeURIComponent(String(args.id ?? ""))}`);
      return undefined as T;
    case "open_tools": {
      const r = (args.request ?? {}) as { tab?: string };
      const tab = r.tab === "shrink" ? "shrink" : "convert";
      go(`#/tools/${tab}/${hexEncode(JSON.stringify(r))}`);
      return undefined as T;
    }
    case "open_send": {
      const paths = Array.isArray(args.paths) ? args.paths.filter((p): p is string => typeof p === "string") : [];
      go(paths.length ? `#/send/${hexEncode(JSON.stringify({ paths }))}` : "#/send");
      return undefined as T;
    }
    case "show_main":
    case "dispose_window":
      goMain();
      return undefined as T;
    case "toggle_mini": {
      const on = currentRoute() !== "mini";
      go(on ? "#/mini" : "#/");
      return on as T;
    }
    case "toggle_dropzone": {
      const on = currentRoute() !== "dropzone";
      go(on ? "#/dropzone" : "#/");
      return on as T;
    }

    // Adding downloads: the server creates the capture/batch/video, then the matching
    // dialog route opens (as the desktop window would).
    case "add_url": {
      const url = String((args.args as { url?: string } | undefined)?.url ?? "");
      if (VIDEO_SITE.test(url)) {
        const v = await serverInvoke<{ id: string }>("open_video_url", { url });
        go(`#/video/${encodeURIComponent(v.id)}`);
        return v as T;
      }
      const c = await serverInvoke<{ id: string }>("add_url", args);
      go(`#/capture/${encodeURIComponent(c.id)}`);
      return c as T;
    }
    case "open_video_url": {
      const v = await serverInvoke<{ id: string }>("open_video_url", args);
      go(`#/video/${encodeURIComponent(v.id)}`);
      return v as T;
    }
    case "batch_from_text":
    case "batch_from_pattern": {
      const b = await serverInvoke<{ id: string }>(cmd, args);
      go(`#/batch/${encodeURIComponent(b.id)}`);
      return b as T;
    }

    // Files: open = browser download; reveal / drag-out have no browser equivalent.
    case "open_item":
      await openItemInBrowser(String(args.id ?? ""));
      return undefined as T;
    case "open_file":
    case "open_path":
      openPathInBrowser(String(args.path ?? ""));
      return undefined as T;
    case "reveal_item":
    case "reveal_path":
    case "start_file_drag":
    case "start_files_drag":
      return undefined as T;

    // Exports land in the server's exports folder; hand the result to the browser.
    case "export_list":
    case "export_settings":
    case "export_diagnostics": {
      const out = await serverInvoke<T>(cmd, args);
      const path = String(args.path ?? "");
      if (path) downloadServerFile(path);
      return out;
    }

    // Sounds play in the browser (built-in files ship with the SPA).
    case "play_sound": {
      const kind = String(args.kind ?? "complete");
      const complete = typeof args.completeSound === "string" ? args.completeSound : undefined;
      const audio = new Audio(`/sounds/${soundFile(kind, complete)}.wav`);
      audio.volume = 0.6;
      void audio.play().catch(() => undefined);
      return undefined as T;
    }
    case "read_sound_file": {
      const path = String(args.path ?? "");
      const res = await fetch(`/api/file?path=${encodeURIComponent(path)}`, { credentials: "same-origin" });
      if (res.status === 401) backToGate();
      if (!res.ok) throw new Error(await readError(res));
      return (await res.arrayBuffer()) as T;
    }

    // Desktop-only, with no server equivalent: answer the way the UI expects.
    case "check_update":
    case "extension_folder":
    case "extension_dir":
      return null as T;
    case "native_material":
      return false as T;
    case "main_window_starts_visible":
      return true as T;
    case "app_run_id":
      return 1 as T;
    case "set_autostart":
      return false as T;
    case "quit_app":
    case "install_update":
    case "open_browser":
    case "open_extension_store":
    case "repair_integration":
    case "set_ui_language":
      // repair_integration is expected to return a status; ask the server for it instead.
      if (cmd === "repair_integration") return serverInvoke<T>("integration_status", {});
      return undefined as T;
    case "clipboard_write":
      await navigator.clipboard.writeText(String(args.text ?? "")).catch(() => undefined);
      return undefined as T;
    case "clipboard_read":
      return (await navigator.clipboard.readText().catch(() => "")) as T;

    default:
      return serverInvoke<T>(cmd, args);
  }
}

// ---- events -----------------------------------------------------------------------------------

/** Core events over SSE, reconnecting with backoff. One shared connection for every
 *  subscriber (store, notifications, dialog windows…). Returns an unsubscribe function. */
const coreHandlers = new Set<(e: CoreEvent) => void>();
let coreSource: EventSource | null = null;
let coreTimer: number | undefined;
let coreDelay = 1000;

function connectCore() {
  if (coreSource || !coreHandlers.size) return;
  coreSource = new EventSource("/api/events");
  coreSource.addEventListener("core", (ev) => {
    coreDelay = 1000;
    try {
      const event = JSON.parse((ev as MessageEvent).data) as CoreEvent;
      for (const handler of [...coreHandlers]) handler(event);
    } catch {
      /* a malformed event must not kill the stream */
    }
  });
  coreSource.onerror = () => {
    coreSource?.close();
    coreSource = null;
    if (!coreHandlers.size) return;
    // A 401 looks like any other error here; check, and fall back to the login gate.
    void authStatus()
      .then((s) => {
        if (!s.authed) backToGate();
      })
      .catch(() => undefined);
    coreTimer = window.setTimeout(connectCore, coreDelay);
    coreDelay = Math.min(coreDelay * 2, 30_000);
  };
}

export function subscribe(handler: (e: CoreEvent) => void): () => void {
  coreHandlers.add(handler);
  connectCore();
  return () => {
    coreHandlers.delete(handler);
    if (!coreHandlers.size) {
      window.clearTimeout(coreTimer);
      coreSource?.close();
      coreSource = null;
      coreDelay = 1000;
    }
  };
}

/** The server has no app (shell) events; core events cover what the UI needs. */
export function subscribeApp(_name: string, _handler: (p: unknown) => void): () => void {
  return () => undefined;
}
