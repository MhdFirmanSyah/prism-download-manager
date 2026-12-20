import { t } from "../lib/i18n";
import { useApp } from "../lib/store";
import { isPrismServer } from "../lib/webBackend";
import { IconButton } from "./IconButton";
import { openMenuAt } from "./MenuHost";

const NONE: string[] = [];

/** The folders downloads went to lately (#212), next to a save folder's Browse… button. */
export function RecentDirs({ current, onPick }: { current: string; onPick: (dir: string) => void }) {
  // A constant when there are none: a new array on every read makes the store render forever.
  const recent = useApp((s) => s.settings?.downloads.recentDirs ?? NONE);
  // On prism-server any folder under the user's home can be chosen; the old
  // doubled `<downloads>/home/...` entries are dropped.
  const dirs = isPrismServer()
    ? recent.filter((d) => /^\/home\/[^/]+(\/|$)/.test(d) && !d.includes("/downloads/home/"))
    : recent;
  if (!dirs.length) return null;
  return (
    <IconButton
      icon="history"
      variant="button"
      label={t("Recent folders")}
      onClick={(e) =>
        openMenuAt(e.currentTarget, [
          { heading: t("Recent folders") },
          ...dirs.map((d) => ({ label: d, checked: d === current.trim(), onSelect: () => onPick(d) })),
        ])
      }
    />
  );
}
