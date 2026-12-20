// Current-window controls. No-ops outside Tauri (browser preview); on prism-server the
// "windows" are hash routes, so closing one goes back to the main route, and the file /
// folder pickers talk to the server (folder list + new folder, uploads, exports).

import { api, inTauri } from "./api";
import { demoHost } from "./demoHost";
import { createFolder, isPrismServer, listFolders, uploadFile } from "./webBackend";

async function current() {
  if (!inTauri) return null;
  const { getCurrentWindow } = await import("@tauri-apps/api/window");
  return getCurrentWindow();
}

export const win = {
  show: async () => {
    const w = await current();
    if (w) {
      await w.show();
      await w.setFocus();
    }
  },
  /** Closes this window for good (dialogs are destroyed, not kept hidden); the main window
   * goes through the normal close request (to the tray, if enabled). On prism-server a
   * dialog is a hash route, so closing returns to the main window route. */
  close: async () => {
    if (isPrismServer()) {
      if (location.hash !== "#/") location.hash = "#/";
      return;
    }
    demoHost()?.close(window);
    const w = await current();
    if (!w) return;
    if (w.label === "main") await w.close();
    else await api.disposeWindow().catch(() => w.destroy());
  },
  minimize: async () => (await current())?.minimize(),
  toggleMaximize: async () => (await current())?.toggleMaximize(),
  isMaximized: async () => (await (await current())?.isMaximized()) ?? false,
  onResized: async (cb: () => void) => (await current())?.onResized(cb),
  setAlwaysOnTop: async (on: boolean) => (await current())?.setAlwaysOnTop(on),
};

// ---- prism-server pickers (DOM modal, works from any route) ----------------------------------

const stripSlash = (p: string) => p.replace(/[\\/]+$/, "");
const withSlash = (p: string) => (p.endsWith("/") || p.endsWith("\\") ? p : `${p}/`);

function el<K extends keyof HTMLElementTagNameMap>(tag: K, css: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  node.style.cssText = css;
  if (text !== undefined) node.textContent = text;
  return node;
}

const INPUT_CSS =
  "flex:1;min-width:0;height:32px;padding:0 10px;border-radius:8px;border:1px solid var(--input-border);" +
  "background:var(--input-bg);color:var(--text-primary);font:400 13px var(--font-sans);outline:none";

/** A small centred modal in Prism's tokens; resolves via the callbacks `build` receives. */
function modal<T>(build: (done: (v: T) => void, card: HTMLElement) => void): Promise<T> {
  return new Promise<T>((resolve) => {
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const overlay = el(
      "div",
      "position:fixed;inset:0;z-index:1000;display:grid;place-items:center;padding:16px;background:var(--scrim);" +
        "backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px)",
    );
    const card = el(
      "div",
      "width:min(480px,100%);max-height:min(640px,92dvh);display:flex;flex-direction:column;gap:12px;padding:18px;" +
        "border-radius:16px;background:var(--glass-tint-strong);border:1px solid var(--border-default);" +
        "box-shadow:var(--shadow-4);color:var(--text-primary);font-family:var(--font-sans)",
    );
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-modal", "true");
    overlay.appendChild(card);
    let settled = false;
    const done = (v: T) => {
      if (settled) return;
      settled = true;
      document.removeEventListener("keydown", onKey, true);
      overlay.remove();
      prevFocus?.focus?.();
      resolve(v);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        done(null as T);
      }
    };
    document.addEventListener("keydown", onKey, true);
    overlay.addEventListener("mousedown", (e) => {
      if (e.target === overlay) done(null as T);
    });
    document.body.appendChild(overlay);
    build(done, card);
  });
}

function modalTitle(card: HTMLElement, title: string, hint?: string) {
  card.appendChild(el("div", "font-size:15px;font-weight:600;letter-spacing:-0.01em", title));
  if (hint) card.appendChild(el("div", "font-size:12.5px;color:var(--text-secondary);margin-top:-6px", hint));
}

function modalFooter(card: HTMLElement, cancelLabel: string, onCancel: () => void): HTMLButtonElement {
  const foot = el("div", "display:flex;justify-content:flex-end;gap:8px;margin-top:2px");
  const cancel = el("button", "", cancelLabel);
  cancel.type = "button";
  cancel.className = "btn btn--ghost";
  cancel.onclick = onCancel;
  const ok = el("button", "", "Choose");
  ok.type = "button";
  ok.className = "btn btn--primary";
  foot.append(cancel, ok);
  card.appendChild(foot);
  return ok;
}

/** Folder picker on prism-server: the user's home, its folders (a few levels
 *  deep), and a new folder (name under the selected folder, or a full path
 *  typed as-is). Typing the path directly in the Save-to field also works;
 *  this is just the visual complement. Returns the absolute host path. */
function pickFolderOnServer(defaultPath?: string): Promise<string | null> {
  return modal<string | null>((done, card) => {
    modalTitle(card, "Choose a folder", "Files are saved on the server, anywhere inside your home folder.");

    // The resolved destination, always visible and updated live.
    const destBox = el(
      "div",
      "padding:10px 12px;border-radius:10px;background:var(--accent-softer);border:1px solid var(--accent-border)",
    );
    destBox.appendChild(el("div", "font-size:11px;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:var(--text-tertiary)", "Files will go to"));
    const dest = el("div", "font:500 13px var(--font-mono);color:var(--text-primary);overflow-wrap:anywhere;margin-top:2px", "…");
    destBox.appendChild(dest);
    card.appendChild(destBox);

    const error = el("div", "font-size:12.5px;color:var(--danger);display:none");
    card.appendChild(error);
    const showError = (msg: string) => {
      error.textContent = msg;
      error.style.display = msg ? "block" : "none";
    };

    const filter = el("input", INPUT_CSS);
    filter.placeholder = "Filter folders…";
    filter.setAttribute("aria-label", "Filter folders");
    filter.style.display = "none";
    card.appendChild(filter);

    const list = el(
      "div",
      "overflow-y:auto;min-height:120px;max-height:300px;border-radius:10px;border:1px solid var(--border-subtle);" +
        "background:var(--surface-base);padding:4px",
    );
    list.setAttribute("role", "listbox");
    list.setAttribute("aria-label", "Folders");
    list.appendChild(el("div", "padding:10px;font-size:12.5px;color:var(--text-tertiary)", "Loading folders…"));
    card.appendChild(list);

    // New folder: a name (created under the selected folder) or a full path.
    const newRow = el("div", "display:flex;gap:8px;align-items:center");
    const newName = el("input", INPUT_CSS);
    newName.placeholder = "New folder name or full path";
    newName.setAttribute("aria-label", "New folder name");
    const create = el("button", "", "Create & choose");
    create.type = "button";
    create.className = "btn";
    newRow.append(newName, create);
    card.appendChild(newRow);

    const ok = modalFooter(card, "Cancel", () => done(null));

    let root = "";
    let defaultDir = "";
    let folders: string[] = [];
    let selected = "";
    const current = defaultPath ? stripSlash(defaultPath) : "";

    const setSelected = (path: string) => {
      selected = path;
      dest.textContent = withSlash(path);
      dest.title = withSlash(path);
      for (const row of Array.from(list.children) as HTMLElement[]) {
        const on = row.dataset.path === path;
        row.style.background = on ? "var(--state-selected)" : "transparent";
        row.setAttribute("aria-selected", String(on));
      }
    };

    const rowFor = (label: string, path: string, depth: number, sub?: string) => {
      const row = el(
        "button",
        `display:flex;width:100%;align-items:baseline;gap:8px;text-align:left;padding:7px 10px 7px ${10 + depth * 16}px;` +
          "border:0;border-radius:7px;background:transparent;color:var(--text-primary);cursor:pointer;font-family:var(--font-sans)",
      );
      row.type = "button";
      row.dataset.path = path;
      row.setAttribute("role", "option");
      row.title = withSlash(path);
      const name = el("span", "font-size:13px;font-weight:500;white-space:nowrap", label);
      const where = el("span", "font:400 11.5px var(--font-mono);color:var(--text-tertiary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap", sub ?? withSlash(path));
      row.append(name, where);
      row.onclick = () => setSelected(path);
      row.ondblclick = () => done(path);
      return row;
    };

    const render = () => {
      const q = filter.value.trim().toLowerCase();
      list.replaceChildren();
      const rows: HTMLElement[] = [];
      if (!q || "home".includes(q) || root.toLowerCase().includes(q)) {
        rows.push(rowFor("Home", root, 0));
      }
      if (defaultDir && defaultDir !== root && (!q || "downloads (default)".includes(q) || defaultDir.toLowerCase().includes(q))) {
        rows.push(rowFor("Downloads (default)", defaultDir, 0));
      }
      // A current destination that isn't an existing folder yet (e.g. a model folder).
      if (current && current !== root && current !== defaultDir && current.startsWith(`${root}/`) && !folders.includes(current.slice(root.length + 1))) {
        if (!q || current.toLowerCase().includes(q)) rows.push(rowFor("Current folder", current, 0));
      }
      for (const rel of folders) {
        if (q && !rel.toLowerCase().includes(q)) continue;
        const depth = rel.split("/").length - 1;
        if (`${root}/${rel}` !== defaultDir) rows.push(rowFor(rel.split("/").pop() ?? rel, `${root}/${rel}`, depth, withSlash(`${root}/${rel}`)));
      }
      if (!rows.length) rows.push(el("div", "padding:10px;font-size:12.5px;color:var(--text-tertiary)", "No folder matches."));
      list.append(...rows);
      setSelected(selected || defaultDir || root);
    };

    filter.oninput = render;
    ok.onclick = () => done(selected || defaultDir || root || null);

    const typedPath = () => {
      const raw = newName.value.trim().replace(/\/+$/, "");
      if (!raw) return "";
      if (raw.startsWith("/")) return raw; // full path, used exactly as typed
      if (raw === "~") return root;
      if (raw.startsWith("~/")) return `${root}/${raw.slice(2)}`;
      return `${selected || defaultDir || root}/${raw}`; // name under the selected folder
    };
    newName.oninput = () => {
      const path = typedPath();
      if (path) {
        dest.textContent = withSlash(path);
        dest.title = dest.textContent;
      } else if (selected) {
        dest.textContent = withSlash(selected);
        dest.title = dest.textContent;
      }
    };
    const doCreate = async () => {
      const path = typedPath();
      if (!path) return showError("Type a name for the new folder, or a full path.");
      if (path.split("/").some((seg) => seg === "..") || path.includes("\\")) {
        return showError("Use a plain folder path (no “..” or backslashes).");
      }
      if (root && path !== root && !path.startsWith(`${root}/`)) {
        return showError(`Folder must be inside ${root}/`);
      }
      create.disabled = true;
      showError("");
      try {
        done(await createFolder(path));
      } catch (e) {
        showError(e instanceof Error ? e.message : String(e));
        create.disabled = false;
      }
    };
    create.onclick = () => void doCreate();
    newName.onkeydown = (e) => {
      if (e.key === "Enter") void doCreate();
    };

    void listFolders()
      .then(({ root: r, default: d, folders: f }) => {
        root = stripSlash(r);
        defaultDir = stripSlash(d);
        folders = [...f].map((x) => x.replace(/^\/+|\/+$/g, "")).filter(Boolean).sort((a, b) => a.localeCompare(b));
        filter.style.display = folders.length > 8 ? "block" : "none";
        selected = current && (current === root || current.startsWith(`${root}/`)) ? current : defaultDir || root;
        render();
        (folders.length > 8 ? filter : ok).focus();
      })
      .catch((e: unknown) => {
        root = "/home/firman";
        defaultDir = "/home/firman/downloads";
        selected = defaultDir;
        showError(`Could not list folders (${e instanceof Error ? e.message : String(e)}). The default folder is still available.`);
        render();
        ok.focus();
      });
  });
}

/** Save-name picker on prism-server: only a file name. The export is written to the
 *  server's exports folder (relative "exports/<name>") and then downloaded here. */
function pickSavePathOnServer(defaultPath: string, filters: { name: string; extensions: string[] }[]): Promise<string | null> {
  return modal<string | null>((done, card) => {
    modalTitle(card, "Export file", "The file is created on the server, then downloaded to this device.");
    const name = el("input", INPUT_CSS);
    name.value = defaultPath.split(/[\\/]/).pop() ?? defaultPath;
    name.setAttribute("aria-label", "File name");
    card.appendChild(name);
    const error = el("div", "font-size:12.5px;color:var(--danger);display:none");
    card.appendChild(error);
    const ok = modalFooter(card, "Cancel", () => done(null));
    ok.textContent = "Export";
    const submit = () => {
      let file = name.value.trim();
      if (!file || /[\\/]/.test(file)) {
        error.textContent = "Use a plain file name, without folders.";
        error.style.display = "block";
        return;
      }
      const ext = filters[0]?.extensions.find((x) => x && x !== "*");
      if (ext && !file.toLowerCase().endsWith(`.${ext.toLowerCase()}`)) file = `${file}.${ext}`;
      done(`exports/${file}`);
    };
    ok.onclick = submit;
    name.onkeydown = (e) => {
      if (e.key === "Enter") submit();
    };
    name.focus();
    name.select();
  });
}

/** Browser file picker -> upload to the server -> absolute server paths. */
function pickBrowserFiles(filters: { name: string; extensions: string[] }[], multiple: boolean): Promise<File[]> {
  return new Promise((resolve) => {
    const input = document.createElement("input");
    input.type = "file";
    input.multiple = multiple;
    const exts = filters.flatMap((f) => f.extensions).filter((x) => x && x !== "*");
    if (exts.length) input.accept = exts.map((x) => `.${x.replace(/^\./, "")}`).join(",");
    let settled = false;
    const finish = (files: File[]) => {
      if (settled) return;
      settled = true;
      input.remove();
      resolve(files);
    };
    input.onchange = () => finish(Array.from(input.files ?? []));
    input.addEventListener("cancel", () => finish([]));
    input.style.display = "none";
    document.body.appendChild(input);
    input.click();
  });
}

/** Uploads dropped/picked files to the server, returning their server paths. */
export async function uploadFiles(files: File[]): Promise<string[]> {
  const paths: string[] = [];
  for (const file of files) paths.push(await uploadFile(file));
  return paths;
}

// ---- pickers ----------------------------------------------------------------------------------

/** Folder picker (plugin-dialog). Returns null when cancelled or outside Tauri.
 *  On prism-server it is the server folder picker above. */
export async function pickFolder(defaultPath?: string): Promise<string | null> {
  if (isPrismServer()) return pickFolderOnServer(defaultPath);
  if (!inTauri) return null;
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({ directory: true, multiple: false, defaultPath });
  return typeof r === "string" ? r : null;
}

export async function pickFile(filters: { name: string; extensions: string[] }[]): Promise<string | null> {
  if (isPrismServer()) {
    const [file] = await pickBrowserFiles(filters, false);
    if (!file) return null;
    try {
      return await uploadFile(file);
    } catch (e) {
      console.error("upload failed", e);
      return null;
    }
  }
  if (!inTauri) return null;
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({ directory: false, multiple: false, filters });
  return typeof r === "string" ? r : null;
}

/** Several files at once (Tools / Prism Send). On prism-server each is uploaded. */
export async function pickFiles(filters: { name: string; extensions: string[] }[]): Promise<string[]> {
  if (isPrismServer()) {
    const files = await pickBrowserFiles(filters, true);
    try {
      return await uploadFiles(files);
    } catch (e) {
      console.error("upload failed", e);
      return [];
    }
  }
  if (!inTauri) return [];
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({ directory: false, multiple: true, filters });
  return Array.isArray(r) ? r : typeof r === "string" ? [r] : [];
}

export async function pickSavePath(defaultPath: string, filters: { name: string; extensions: string[] }[]): Promise<string | null> {
  if (isPrismServer()) return pickSavePathOnServer(defaultPath, filters);
  if (!inTauri) return null;
  const { save } = await import("@tauri-apps/plugin-dialog");
  return save({ defaultPath, filters });
}

// The clipboard goes through Rust in the app: WebView2 would show a permission prompt
// for navigator.clipboard.readText(). On prism-server the browser clipboard is used.
export async function copyText(text: string) {
  try {
    if (inTauri) {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke("clipboard_write", { text });
    } else {
      await navigator.clipboard.writeText(text);
    }
    return true;
  } catch {
    return false;
  }
}

export async function readClipboardText(): Promise<string> {
  try {
    if (inTauri) {
      const { invoke } = await import("@tauri-apps/api/core");
      return await invoke<string>("clipboard_read");
    }
    // The website's demo never asks to read the visitor's clipboard.
    if (demoHost() && !isPrismServer()) return "";
    return await navigator.clipboard.readText();
  } catch {
    return "";
  }
}
