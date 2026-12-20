// Path helpers shared by windows and panes.

import { useApp } from "./store";
import { isPrismServer } from "./webBackend";

export function fullPath(dir: string, name: string): string {
  const sep = dir.includes("\\") ? "\\" : "/";
  return dir.endsWith(sep) ? `${dir}${name}` : `${dir}${sep}${name}`;
}

/** The folder "Put it in its own folder" makes for a file (#223): its name without the extension
 *  (`Example.zip` → `Example`), without the dots and spaces Windows can't end a folder name with. */
export function ownFolderName(fileName: string): string {
  const stem = fileName.replace(/\.[^./\\]{1,12}$/, "").replace(/[. ]+$/, "");
  return stem || fileName;
}

/** Where a category's files go when the user hasn't picked a folder explicitly. */
export function folderFor(categoryId: string, fallback: string): string {
  const st = useApp.getState();
  const cat = st.categories.find((c) => c.id === categoryId);
  const s = st.settings?.downloads;
  if (cat?.saveDir) return cat.saveDir;
  if (!s) return fallback;
  if (!s.useCategoryFolders || !cat) return s.defaultDir;
  const sep = s.defaultDir.includes("\\") ? "\\" : "/";
  return `${s.defaultDir.replace(/[\/]+$/, "")}${sep}${cat.name}`;
}

/** A folder path as shown to the user: on prism-server always the full host path with a
 *  trailing slash (e.g. /home/firman/downloads/Video/), never blank when a fallback is
 *  known. Elsewhere the path as-is. */
export function destPath(dir: string | null | undefined, fallback = ""): string {
  const p = (dir ?? "").trim() || fallback.trim();
  if (!p) return "";
  if (!isPrismServer()) return p;
  return p.endsWith("/") || p.endsWith("\\") ? p : `${p}/`;
}

/** The resolved default destination for a category (settings defaultDir + category folder). */
export function defaultDest(categoryId?: string): string {
  const st = useApp.getState();
  const root = st.settings?.downloads.defaultDir ?? "";
  return destPath(categoryId ? folderFor(categoryId, root) : root);
}

/** The user's home on prism-server, derived from the default folder
 *  (/home/firman/downloads -> /home/firman). */
export function homeRoot(): string {
  const root = (useApp.getState().settings?.downloads.defaultDir ?? "").replace(/[\/]+$/, "");
  const cut = root.lastIndexOf("/");
  return cut > 0 ? root.slice(0, cut) : root;
}

/** Resolve what the user typed in a save-folder field to the full destination
 *  shown under it: empty -> the fallback default, "~/x" -> under home,
 *  absolute -> as-is, relative -> under the default download folder. */
export function resolveDest(dir: string | null | undefined, fallback = ""): string {
  const p = (dir ?? "").trim();
  if (!p) return destPath(fallback);
  if (!isPrismServer()) return p;
  if (p === "~") return destPath(homeRoot());
  if (p.startsWith("~/")) return destPath(fullPath(homeRoot(), p.slice(2)));
  if (p.startsWith("/")) return destPath(p);
  const root = useApp.getState().settings?.downloads.defaultDir ?? "";
  return destPath(root ? fullPath(root, p) : p);
}
