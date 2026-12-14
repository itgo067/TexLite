# syntax=docker/dockerfile:1

# ---- Build stage: compile the web client and the server, then prune to production deps ----
FROM node:24-bookworm AS build
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json tsconfig.server.json vite.config.ts ./
COPY src ./src
# The build runs scripts/generate-bibtex-parser.mjs, so the scripts folder must be present.
COPY scripts ./scripts
RUN npm run build && npm prune --omit=dev

# ---- Runtime stage: Node.js 24 + TeX Live toolchain required by TexLite ----
FROM node:24-bookworm-slim

# latexmk plus pdflatex/xelatex/lualatex (default allowedEngines) and common
# LaTeX packages; git powers the Git/GitHub backup feature; curl is used by
# the container healthcheck.
RUN apt-get update && apt-get install -y --no-install-recommends \
      latexmk \
      texlive-latex-base \
      texlive-latex-recommended \
      texlive-latex-extra \
      texlive-xetex \
      texlive-luatex \
      texlive-lang-chinese \
      texlive-fonts-recommended \
      texlive-bibtex-extra \
      texlive-extra-utils \
      biber \
      git \
      curl \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Optional Harper CLI (spell/grammar checking) — upstream prebuilt binary.
ARG HARPER_VERSION=2.9.1
RUN curl -fsSL "https://github.com/Automattic/harper/releases/download/v${HARPER_VERSION}/harper-cli-x86_64-unknown-linux-gnu.tar.gz" \
      | tar -xz -C /usr/local/bin harper-cli \
    && harper-cli --version

WORKDIR /app
ENV NODE_ENV=production \
    TEXLITE_CONFIG=/data/texlite.config.json \
    TEXLITE_DATA_DIR=/data \
    TEXLITE_HOST=0.0.0.0 \
    TEXLITE_PORT=3000

COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY docker-entrypoint.sh /usr/local/bin/texlite-entrypoint
RUN chmod +x /usr/local/bin/texlite-entrypoint && mkdir -p /data

EXPOSE 3000
VOLUME ["/data"]
ENTRYPOINT ["texlite-entrypoint"]
