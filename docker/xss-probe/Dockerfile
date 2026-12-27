# naqb/xss-probe:0.2.0 — headless-browser DOM/reflected-XSS probe, now CONTAINERISED.
#
# History: this tool used to run as a plain host process because Chrome's crashpad crash-handler
# cannot start under a `--read-only` container root, which hung the Dockerised version. The fix is
# NOT to drop isolation to the host — it is to run the browser in a throwaway container with a
# WRITABLE root (so crashpad is happy) while KEEPING every other control: all Linux capabilities
# dropped, no-new-privileges, memory/CPU/pids caps, --rm, and the lab-only network. That restores
# network + filesystem + process isolation; the only relaxation vs. the other tools is the writable
# root, which a browser requires and which is safe here because the container is ephemeral and
# capability-dropped. The worker sets this per-tool via `writableRoot: true` in tools.ts.
#
# Build (on a network with registry access, like the other naqb/* images):
#   docker build -t naqb/xss-probe:0.2.0 native-tools/xss-probe -f docker/xss-probe/Dockerfile
FROM node:22-bookworm-slim

# Distro Chromium at a fixed path, plus the fonts it needs to render pages.
RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium ca-certificates fonts-liberation \
 && rm -rf /var/lib/apt/lists/*

ENV NAQB_CHROME_PATH=/usr/bin/chromium \
    NAQB_CHROME_NOSANDBOX=1 \
    PUPPETEER_SKIP_DOWNLOAD=1 \
    HOME=/tmp

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY detect.mjs ./

# Unprivileged user; the writable root + /tmp home give crashpad somewhere to write.
RUN useradd -u 10001 -m scan && chown -R scan /app
USER scan

ENTRYPOINT ["node", "/app/detect.mjs"]
