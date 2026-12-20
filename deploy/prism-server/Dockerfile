# Prism Server (headless, original Prism web UI) — build from repository root:
#   docker build -f deploy/prism-server/Dockerfile -t prism-server .
FROM node:22-bookworm-slim AS web
WORKDIR /src/app
COPY app/package.json app/package-lock.json ./
RUN npm ci
COPY app/ ./
RUN npm run build

FROM rust:1.88-bookworm AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends \
      cmake pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY . .
# Baseline x86-64 (no AVX2/v3): old home-server CPUs must run this.
ENV RUSTFLAGS="-C target-cpu=x86-64"
RUN cargo build --release --locked -p prism-server

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ffmpeg tzdata curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /usr/sbin/nologin prism \
    && mkdir -p /data /downloads /home/firman/downloads /usr/share/prism-server/web \
    && chown prism:prism /data /downloads /home/firman /home/firman/downloads
COPY --from=build /src/target/release/prism-server /usr/local/bin/prism-server
COPY --from=web --chown=prism:prism /src/app/dist/ /usr/share/prism-server/web/
USER prism
ENV PRISM_SERVER_BIND=0.0.0.0:8081 \
    PRISM_DATA_DIR=/data \
    PRISM_DOWNLOAD_DIR=/downloads \
    PRISM_WEB_DIR=/usr/share/prism-server/web
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8081/api/health || exit 1
ENTRYPOINT ["/usr/local/bin/prism-server"]
