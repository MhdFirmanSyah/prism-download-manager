import { isPrismServer } from "../lib/webBackend";

/** prism-server only: the exact destination (full host path) under a save-folder field,
 *  so it is always clear where the file will land before confirming. */
export function DestHint({ path, note }: { path: string; note?: string }) {
  if (!isPrismServer() || !path) return null;
  return (
    <div
      className="ellipsis"
      title={note ? `${path} ${note}` : path}
      style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, color: "var(--text-tertiary)", marginTop: 4 }}
    >
      {"→ "}
      {path}
      {note ? <span style={{ fontFamily: "var(--font-sans)" }}> {note}</span> : null}
    </div>
  );
}
