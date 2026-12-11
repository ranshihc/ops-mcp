"""windows-host entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP."""

from __future__ import annotations

import os
import sys

from ops_mcp_shared import ServerOptions, load_config, serve

from .client import HostApi, PsrpHostApi
from .config import WindowsHostConfig
from .tools import Tools

NAME = 'ops-mcp-windows-host'


def build(cfg: WindowsHostConfig, api: HostApi) -> ServerOptions:
    return ServerOptions(name=NAME, version=os.environ.get('OPS_MCP_VERSION', '0.0.0-dev'), common=cfg.common,
                         tools=Tools(cfg, api).defs(), health=lambda: {'lastSourceSuccessAt': api.last_success_at()})


def main() -> None:
    try:
        cfg = load_config(WindowsHostConfig)
    except RuntimeError as e:
        sys.stderr.write(f'{e}\n')
        sys.exit(2)
    serve(build(cfg, PsrpHostApi(cfg)))


if __name__ == '__main__':
    main()
