# Prism Server (headless, Docker)

Fork addition: a headless mode for Prism so it can run on a home server.
Paste a link in the web UI and the download runs on the server, landing in a
bind-mounted folder — multi-connection, resumable, queued (max 2 at once by
default, 8 connections each), with categories as sub-folders.

Supports HTTP(S), FTP(S), HLS/DASH streams and magnet links through the
existing `prism-core` engine. Video-page downloads (yt-dlp) are not exposed
in the server UI yet.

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
| `PRISM_DOWNLOAD_DIR` | `/downloads` | finished files (category sub-folders) |
| `PRISM_MAX_SIMULTANEOUS` | `2` | downloads running at once |
| `PRISM_MAX_CONNECTIONS` | `8` | connections per download |
| `PRISM_ALLOW_PRIVATE_URLS` | unset | `1` allows downloading from LAN/private hosts |
| `PRISM_SERVER_TOKEN` | unset | optional bearer token for API clients |

## Security notes

- Keep it on a private network (LAN/Tailscale). It fetches arbitrary URLs
  by design; private/local target addresses are blocked unless explicitly
  allowed, and every API route except health/login requires the admin
  session or the bearer token.
- The container runs non-root, drops all capabilities, and mounts only the
  data and download folders. No Docker socket, no host access.
- First-run setup is first-come: create the password immediately after
  starting it, before anyone else on the network can.
