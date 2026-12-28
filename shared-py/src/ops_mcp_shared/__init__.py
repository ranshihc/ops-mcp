"""Shared library of the ops-mcp Python servers (same contract and behaviour as the TypeScript library in shared/)."""

from .audit import Audit, summarize_args
from .authz import Caller, authenticate, glob_match, sha256_hex, to_caller
from .config import CallerConfig, CommonConfig, Strict, is_loopback_host, load_config, read_secret_file
from .cursor import CURSOR_HELP, CursorCodec, query_hash, stable_json
from .errors import ToolError
from .params import ParsedWindow, int_in_range, is_ipv4, name_or_ip, one_of, plain_text, time_window
from .redact import Redacted, redact_text
from .result import (
    ToolResult,
    base_result,
    byte_size,
    error_result,
    exact_count,
    fit_built,
    fit_page,
    fit_to_bytes,
    iso_ms,
    lower_bound_count,
    no_truncation,
    not_applicable_count,
    now_iso,
    now_ms,
    settle_status,
    strip_control,
    to_json,
    unknown_count,
)
from .server import App, Runtime, ServerOptions, ToolContext, ToolDef, make_runtime, run_tool, serve, serve_in_thread

__all__ = [
    'CURSOR_HELP', 'App', 'Audit', 'Caller', 'CallerConfig', 'CommonConfig', 'CursorCodec', 'ParsedWindow', 'Redacted', 'Runtime',
    'ServerOptions', 'Strict', 'ToolContext', 'ToolDef', 'ToolError', 'ToolResult', 'authenticate', 'base_result',
    'byte_size', 'error_result', 'exact_count', 'fit_built', 'fit_page', 'fit_to_bytes', 'glob_match', 'int_in_range', 'is_ipv4',
    'is_loopback_host', 'iso_ms', 'load_config', 'lower_bound_count', 'make_runtime', 'name_or_ip', 'no_truncation',
    'not_applicable_count', 'now_iso', 'now_ms', 'one_of', 'plain_text', 'query_hash', 'read_secret_file',
    'redact_text', 'run_tool', 'serve', 'serve_in_thread', 'settle_status', 'sha256_hex', 'stable_json',
    'strip_control', 'summarize_args', 'time_window', 'to_caller', 'to_json', 'unknown_count',
]
