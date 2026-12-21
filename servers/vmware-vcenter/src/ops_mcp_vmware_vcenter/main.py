"""vmware-vcenter entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP."""

from __future__ import annotations

import os
import sys

from ops_mcp_shared import ServerOptions, load_config, serve

from .config import VCenterConfig
from .source import Source
from .tools import Tools
from .vim import VimSource

NAME = 'ops-mcp-vmware-vcenter'


def build(cfg: VCenterConfig, source: Source) -> ServerOptions:
    return ServerOptions(name=NAME, version=os.environ.get('OPS_MCP_VERSION', '0.0.0-dev'), common=cfg.common,
                         tools=Tools(cfg, source).defs(), health=lambda: {'lastSourceSuccessAt': source.last_success_at(),
                                                                         'sourceCredentialsRefusedAt': source.refused_at()})


def main() -> None:
    try:
        cfg = load_config(VCenterConfig)
    except RuntimeError as e:
        sys.stderr.write(f'{e}\n')
        sys.exit(2)
    source = VimSource(cfg.vcenter, cfg.events.pageSize)
    try:
        serve(build(cfg, source))
    finally:
        # log out of vCenter on shutdown
        source.close()


if __name__ == '__main__':
    main()
