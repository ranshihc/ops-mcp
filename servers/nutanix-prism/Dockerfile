# ops-mcp-nutanix-prism image. Build from the repository root (the build context is limited by .dockerignore):
#   docker build -f servers/nutanix-prism/Dockerfile --build-arg VERSION=<version> -t ops-mcp-nutanix-prism .
# Node runs the TypeScript sources directly (type stripping); nothing is compiled. Only the paths below are copied.
# The base image is the current Node LTS pinned by digest; Dependabot proposes updates (.github/dependabot.yml).
# A private CA for Prism Element is added with NODE_EXTRA_CA_CERTS (mount the PEM file); certificate checks stay on,
# except for the Prism hosts named in prism.unverifiedTlsHosts (opt-in, see the README).
FROM node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force

FROM node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818
ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="ops-mcp-nutanix-prism" \
      org.opencontainers.image.description="ops-mcp nutanix-prism: read-only MCP server" \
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
COPY servers/nutanix-prism/src ./servers/nutanix-prism/src
# the files stay owned by root; the service user can read them, not change them
USER node
EXPOSE 8080
ENTRYPOINT ["node", "servers/nutanix-prism/src/main.ts"]
