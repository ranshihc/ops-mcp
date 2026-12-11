# ops-mcp-vmware-vcenter image. Build from the repository root (the build context is limited by .dockerignore):
#   docker build -f servers/vmware-vcenter/Dockerfile --build-arg VERSION=<version> -t ops-mcp-vmware-vcenter .
# uv installs the locked dependencies (uv.lock) and the two packages into a virtual environment; only that environment
# goes into the final image. Base images are pinned by digest; Dependabot proposes updates (.github/dependabot.yml).
# A private CA for vCenter is given as vcenter.caFile (mount the PEM file); certificate checks stay on.
FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /src
# every workspace member's pyproject.toml is needed for the lock file to match
COPY pyproject.toml uv.lock .python-version ./
COPY shared-py/pyproject.toml shared-py/
COPY servers/vmware-vcenter/pyproject.toml servers/vmware-vcenter/
COPY servers/windows-host/pyproject.toml servers/windows-host/
RUN uv sync --frozen --no-dev --package ops-mcp-vmware-vcenter --no-install-workspace
COPY shared-py/src shared-py/src
COPY servers/vmware-vcenter/src servers/vmware-vcenter/src
RUN uv sync --frozen --no-dev --package ops-mcp-vmware-vcenter --no-editable

FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="ops-mcp-vmware-vcenter" \
      org.opencontainers.image.description="ops-mcp vmware-vcenter: read-only MCP server" \
      org.opencontainers.image.source="https://github.com/ranshihc/ops-mcp" \
      org.opencontainers.image.version="${VERSION}"
ENV OPS_MCP_VERSION=${VERSION} \
    OPS_MCP_CONFIG=/config/config.json \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN useradd --uid 1000 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin app
# the files stay owned by root; the service user can read them, not change them
COPY --from=build /app/.venv /app/.venv
USER 1000
EXPOSE 8080
ENTRYPOINT ["/app/.venv/bin/ops-mcp-vmware-vcenter"]
