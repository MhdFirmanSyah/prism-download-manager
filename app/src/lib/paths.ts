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
