# ops-mcp-windows-host image. Build from the repository root (the build context is limited by .dockerignore):
#   docker build -f servers/windows-host/Dockerfile --build-arg VERSION=<version> -t ops-mcp-windows-host .
# uv installs the locked dependencies (uv.lock) and the two packages into a virtual environment; only that environment
# goes into the final image. Base images are pinned by digest; Dependabot proposes updates (.github/dependabot.yml).
# Kerberos (auth "kerberos") needs the system Kerberos libraries: the build stage has the headers and a compiler (the Python
# bindings gssapi and krb5 are built from source), the final image only the two runtime libraries. These Debian packages are
# not pinned by version (the base image is pinned, its package index moves with the build date).
# Not in the image: /etc/krb5.conf and the keytab (the operator mounts them, see the deployment guide), and the CA of the
# Windows hosts' certificates (winrm.caFile, mount the PEM file; certificate checks stay on).
FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /usr/local/bin/uv
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libkrb5-dev \
 && rm -rf /var/lib/apt/lists/*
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
RUN uv sync --frozen --no-dev --package ops-mcp-windows-host --no-install-workspace
COPY shared-py/src shared-py/src
COPY servers/windows-host/src servers/windows-host/src
RUN uv sync --frozen --no-dev --package ops-mcp-windows-host --no-editable

FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="ops-mcp-windows-host" \
      org.opencontainers.image.description="ops-mcp windows-host: read-only MCP server" \
      org.opencontainers.image.source="https://github.com/ranshihc/ops-mcp" \
      org.opencontainers.image.version="${VERSION}"
ENV OPS_MCP_VERSION=${VERSION} \
    OPS_MCP_CONFIG=/config/config.json \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends libkrb5-3 libgssapi-krb5-2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1000 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin app
# the files stay owned by root; the service user can read them, not change them
COPY --from=build /app/.venv /app/.venv
USER 1000
EXPOSE 8080
ENTRYPOINT ["/app/.venv/bin/ops-mcp-windows-host"]
