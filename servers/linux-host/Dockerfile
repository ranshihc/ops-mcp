# ops-mcp-linux-host image. Build from the repository root (the build context is limited by .dockerignore):
#   docker build -f servers/linux-host/Dockerfile --build-arg VERSION=<version> -t ops-mcp-linux-host .
# Node runs the TypeScript sources directly (type stripping); nothing is compiled. Only the paths below are copied.
# The base image is the current Node LTS pinned by digest; Dependabot proposes updates (.github/dependabot.yml).
# The SSH key of the account and its pass phrase (if any) are mounted as files (ssh.keyFile, ssh.passphraseFile); host keys are
# checked against the fingerprints in the config. The script that runs on the hosts (servers/linux-host/remote) is not part of the image.
FROM node:26-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force

FROM node:26-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389
ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="ops-mcp-linux-host" \
      org.opencontainers.image.description="ops-mcp linux-host: read-only MCP server" \
      org.opencontainers.image.source="https://github.com/ranshihc/ops-mcp" \
      org.opencontainers.image.version="${VERSION}"
ENV NODE_ENV=production \
    OPS_MCP_VERSION=${VERSION} \
    OPS_MCP_CONFIG=/config/config.json \
    NODE_OPTIONS=--disable-warning=ExperimentalWarning
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json ./
COPY shared/src ./shared/src
COPY servers/linux-host/src ./servers/linux-host/src
# the files stay owned by root; the service user can read them, not change them
USER node
EXPOSE 8080
ENTRYPOINT ["node", "servers/linux-host/src/main.ts"]
