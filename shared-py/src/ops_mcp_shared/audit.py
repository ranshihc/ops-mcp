"""One audit line per tool call: who, which tool, a short argument summary, outcome, row count, duration.

Never the response content, never a token, never free-text arguments.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from typing import Any

from .result import now_iso


def summarize_args(args: dict[str, Any] | None) -> dict[str, Any]:
    """Keep only short scalar arguments (targets, windows, enums); drop long or nested free text."""
    out: dict[str, Any] = {}
    for k, v in (args or {}).items():
        if k == 'cursor':
            out[k] = 'present' if v else None
        elif isinstance(v, str):
            out[k] = v if len(v) <= 128 else f'[{len(v)} chars]'
        elif v is None or isinstance(v, (bool, int, float)):
            out[k] = v
        elif isinstance(v, list):
            out[k] = f'[{len(v)} items]'
        elif isinstance(v, dict):
            # time windows are worth keeping
            if 'last' in v or 'start' in v or 'end' in v:
                out[k] = {kk: v[kk] for kk in ('last', 'start', 'end') if kk in v}
            else:
                out[k] = '[object]'
    return out


class Audit:
    def __init__(self, file: str) -> None:
        self._file = file
        self._lock = threading.Lock()

    def write(self, *, request_id: str, caller: str, tool: str, args: dict[str, Any], status: str,
              reason_code: str | None, count: int | None, duration_ms: int, source: str) -> None:
        entry: dict[str, Any] = {'time': now_iso(), 'requestId': request_id, 'caller': caller, 'tool': tool,
                                 'args': summarize_args(args), 'status': status}
        if reason_code:
            entry['reasonCode'] = reason_code
        entry.update({'count': count, 'durationMs': duration_ms, 'source': source})
        line = json.dumps(entry, ensure_ascii=False, separators=(',', ':')) + '\n'
        try:
            with self._lock:
                if self._file == '-':
                    sys.stderr.write(line)
                    sys.stderr.flush()
                else:
                    fd = os.open(self._file, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                    try:
                        os.write(fd, line.encode('utf-8'))
                    finally:
                        os.close(fd)
        except OSError:
            # an audit failure must be visible but must not leak the entry into another channel
            sys.stderr.write(json.dumps({'time': now_iso(), 'level': 'error', 'msg': 'audit write failed',
                                         'requestId': request_id}) + '\n')
