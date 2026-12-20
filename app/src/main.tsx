import { useEffect, useState, type CSSProperties, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./design/fonts.css";
import "./design/tokens.css";
import "./design/base.css";
import "./design/components.css";
import "./styles/shell.css";
import "./styles/main.css";
import "./styles/windows.css";
import "./styles/sheets.css";
import "./styles/guide.css";
import { App } from "./App";
import { BrandTile } from "./components/LogoMark";
import { IS_MAC, IS_WINDOWS } from "./lib/platform";
import { authStatus, authSubmit, isPrismServer } from "./lib/webBackend";

// Which corners windows have (see shell.css).
document.documentElement.dataset.os = IS_MAC ? "mac" : IS_WINDOWS ? "windows" : "linux";
if (isPrismServer()) document.documentElement.dataset.server = "1";

const NOT_TEXT = new Set(["button", "checkbox", "color", "file", "hidden", "image", "radio", "range", "reset", "submit"]);

/** A text field (Cut, Copy, Paste) or selected text under the pointer (Copy). */
function wantsWebMenu(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  const field = target.closest("input, textarea, [contenteditable]");
  if (field instanceof HTMLInputElement) return !NOT_TEXT.has(field.type);
  if (field instanceof HTMLTextAreaElement || (field instanceof HTMLElement && field.isContentEditable)) return true;
  const sel = window.getSelection();
  return !!sel && !sel.isCollapsed && sel.toString().trim() !== "" && sel.containsNode(target, true);
}

// The webview's own menu (Back, Refresh, Save as, Print…) is not Prism's: every window keeps it
// only where it helps (#62). Prism's own menus (list rows, sidebar) open from their elements.
// Dev builds: Shift + right-click still opens it, for Inspect.
window.addEventListener("contextmenu", (e) => {
  if (import.meta.env.DEV && e.shiftKey) return;
  if (!wantsWebMenu(e.target)) e.preventDefault();
});

/** prism-server: the app only starts once the session is signed in (first run sets the
 *  password). A 401 later reloads the page back to this gate (see lib/webBackend.ts). */
function AuthGate() {
  const [phase, setPhase] = useState<"checking" | "setup" | "login" | "ready" | "unreachable">("checking");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    authStatus().then(
      (s) => live && setPhase(s.authed ? "ready" : s.setupRequired ? "setup" : "login"),
      () => live && setPhase("unreachable"),
    );
    return () => {
      live = false;
    };
  }, []);

  if (phase === "ready") return <App />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (phase === "setup" && password !== confirm) {
      setError("The passwords do not match.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await authSubmit(phase === "setup" ? "setup" : "login", password);
      setPhase("ready");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const input: CSSProperties = {
    width: "100%",
    height: 38,
    padding: "0 12px",
    borderRadius: 9,
    border: "1px solid var(--input-border)",
    background: "var(--input-bg)",
    color: "var(--text-primary)",
    font: "400 14px var(--font-sans)",
    outline: "none",
    boxSizing: "border-box",
  };

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        display: "grid",
        placeItems: "center",
        padding: 16,
        background: "var(--bg-canvas)",
        backgroundImage: "var(--bg-ambient)",
        color: "var(--text-primary)",
        fontFamily: "var(--font-sans)",
      }}
    >
      <form
        onSubmit={submit}
        style={{
          width: "min(360px,100%)",
          display: "grid",
          gap: 12,
          padding: 28,
          borderRadius: 18,
          background: "var(--glass-tint-strong)",
          border: "1px solid var(--border-default)",
          boxShadow: "var(--glass-shadow)",
          backdropFilter: "blur(var(--blur-lg)) saturate(var(--glass-saturate))",
          WebkitBackdropFilter: "blur(var(--blur-lg)) saturate(var(--glass-saturate))",
          boxSizing: "border-box",
        }}
      >
        <div style={{ display: "grid", justifyItems: "center", gap: 10, textAlign: "center", marginBottom: 4 }}>
          <BrandTile size={56} />
          <div style={{ fontSize: 19, fontWeight: 650, letterSpacing: "-0.02em" }}>Prism</div>
          <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            {phase === "setup"
              ? "Set a password for this Prism server."
              : phase === "login"
                ? "Enter the server password to continue."
                : phase === "unreachable"
                  ? "Could not reach the Prism server."
                  : "Checking the server…"}
          </div>
        </div>
        {(phase === "setup" || phase === "login") && (
          <>
            <input
              style={input}
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Password"
              aria-label="Password"
              autoComplete={phase === "setup" ? "new-password" : "current-password"}
              autoFocus
              required
            />
            {phase === "setup" && (
              <input
                style={input}
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Confirm password"
                aria-label="Confirm password"
                autoComplete="new-password"
                required
              />
            )}
            {error && (
              <div role="alert" style={{ fontSize: 12.5, color: "var(--danger)" }}>
                {error}
              </div>
            )}
            <button type="submit" className="btn btn--primary" disabled={busy || !password} style={{ height: 38, justifyContent: "center" }}>
              {busy ? "Please wait…" : phase === "setup" ? "Set password & open Prism" : "Sign in"}
            </button>
          </>
        )}
        {phase === "unreachable" && (
          <button type="button" className="btn btn--primary" style={{ height: 38, justifyContent: "center" }} onClick={() => location.reload()}>
            Try again
          </button>
        )}
      </form>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(isPrismServer() ? <AuthGate /> : <App />);
