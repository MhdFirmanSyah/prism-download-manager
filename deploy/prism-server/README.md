# Prism Server (headless, Docker, original Prism UI)

Fork addition: a headless mode for Prism so it can run on a home server,
serving the **original Prism desktop UI** in the browser. Paste a link and
the download runs on the server, landing in a bind-mounted folder —
multi-connection, resumable, queued (max 2 at once by default, 8 connections
each), with categories as sub-folders.

The web UI talks to `prism-core` through `POST /api/invoke` (the same
commands the Tauri shell exposes) plus a Server-Sent Events stream for live
progress. Everything that can work headless does: capture dialog, batch,
video (yt-dlp), torrents/magnets, HLS/DASH, queues/schedules, categories,
site grabber, Hugging Face models, media tools, archive extraction,
statistics. Desktop-only bits (tray, autostart, native drag-out, reveal in
OS file manager, browser extension integration) are graceful no-ops;
opening a finished file downloads it to your device instead.

Save destinations are never a blank field: the UI always shows the full
host path (e.g. `/home/firman/downloads/Video/`), preset to the download
folder with category sub-folders, and folder choice is a picker of existing
sub-folders plus an optional new-folder name — no raw path typing. The
server enforces that every save dir stays inside the download folder.

## Run

```bash
docker build -f deploy/prism-server/Dockerfile -t prism-server:local .
docker compose -f deploy/prism-server/compose.yaml up -d
```

Then open `http://<server>:8081`, create the admin password on first run,
and paste a link.

## Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `PRISM_SERVER_BIND` | `0.0.0.0:8081` | listen address inside the container |
| `PRISM_DATA_DIR` | `/data` | database, settings, auth |
| `PRISM_DOWNLOAD_DIR` | `/downloads` | default folder for finished files (category sub-folders) |
| `PRISM_HOME_DIR` | parent of display dir | user home mounted at the same path; save folders may be anywhere under it, typed paths used as-is |
| `PRISM_DISPLAY_DOWNLOAD_DIR` | `/home/firman/downloads` when download dir is `/downloads` | host path shown in the UI for destinations |
| `PRISM_WEB_DIR` | `/usr/share/prism-server/web` | built frontend (Vite dist) |
| `PRISM_MAX_SIMULTANEOUS` | `2` | downloads running at once |
| `PRISM_MAX_CONNECTIONS` | `8` | connections per download |
| `PRISM_ALLOW_PRIVATE_URLS` | unset | `1` allows downloading from LAN/private hosts |
| `PRISM_SERVER_TOKEN` | unset | optional bearer token for API clients |

## Security notes

- Keep it on a private network (LAN/Tailscale). It fetches arbitrary URLs
  by design; private/local target addresses are blocked unless explicitly
  allowed, and every API route except health/login/static assets requires
  the admin session or the bearer token.
- Settings secrets (proxy password, Hugging Face token, archive passwords)
  are masked before reaching the browser and preserved when settings are
  saved back; download request headers/cookies never leave the server.
- The container runs non-root, drops all capabilities, and mounts only the
  data and download folders. No Docker socket, no host access.
- First-run setup is first-come: create the password immediately after
  starting it, before anyone else on the network can.
