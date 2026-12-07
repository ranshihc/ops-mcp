"""Strict parameter checks shared by every server. The model only ever supplies values; queries are built by the program."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .errors import ToolError
from .result import iso_ms

IPV4 = re.compile(r'(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)', re.ASCII)
# RFC 1123 host name or FQDN, labels 1..63, total <= 253; underscores are allowed because real inventories carry them
_HOSTNAME = re.compile(
    r'(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*',
    re.ASCII)
_CONTROL = re.compile('[\x00-\x1f\x7f]')


def is_ipv4(v: str) -> bool:
    return IPV4.fullmatch(v) is not None


def name_or_ip(value: Any, field: str = 'name_or_ip') -> tuple[str, str]:
    """A host name, FQDN or IPv4 address; returns the trimmed value and its kind ('ip' or 'name')."""
    v = plain_text(value, field, 253)
    if IPV4.fullmatch(v):
        return v, 'ip'
    if not _HOSTNAME.fullmatch(v):
        raise ToolError('invalid_param', 'invalid_name', f'{field} must be a host name, FQDN or IPv4 address')
    return v, 'name'


def plain_text(value: Any, field: str, max_length: int = 256) -> str:
    """A free-standing name that may contain spaces (asset names in an inventory), no control characters."""
    if not isinstance(value, str):
        raise ToolError('invalid_param', 'invalid_type', f'{field} must be a string')
    v = value.strip()
    # length in UTF-16 code units, as the TypeScript servers count it
    if not v or len(v.encode('utf-16-le')) // 2 > max_length or _CONTROL.search(v):
        raise ToolError('invalid_param', 'invalid_text', f'{field} must be 1..{max_length} characters without control characters')
    return v


def one_of(value: Any, allowed: tuple[str, ...] | list[str], field: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ToolError('invalid_param', 'invalid_enum', f'{field} must be one of: {", ".join(allowed)}')
    return value


def int_in_range(value: Any, lo: int, hi: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < lo or value > hi:
        raise ToolError('invalid_param', 'out_of_range', f'{field} must be an integer from {lo} to {hi}')
    return value


_ISO_WITH_ZONE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})', re.ASCII)
_LAST = re.compile(r'(\d{1,4})([mhd])', re.ASCII)
_UNIT_MS = {'m': 60_000, 'h': 3_600_000, 'd': 86_400_000}


@dataclass(frozen=True)
class ParsedWindow:
    requested: dict[str, str]
    effective: dict[str, str]
    start_ms: int
    end_ms: int
    clipped: bool


def _parse_iso_ms(s: str) -> int:
    try:
        return round(datetime.fromisoformat(s).timestamp() * 1000)
    except ValueError:
        raise ToolError('invalid_param', 'invalid_window', 'start or end is not a real time') from None


def time_window(value: Any, max_days: int, now: int) -> ParsedWindow:
    """A time window: either {"last": "24h" | "7d" | "30m"} (ending now) or {"start", "end"} as ISO 8601 with a zone.

    The window is half-open [start, end). A window longer than max_days is refused, not silently shortened: the caller
    should know the question was not answered as asked. A window ending in the future is clipped to now (and says so).
    `now` is the current time in milliseconds.
    """
    if not isinstance(value, dict):
        raise ToolError('invalid_param', 'invalid_window', 'window must be an object')
    last, start, end = value.get('last'), value.get('start'), value.get('end')
    if last is not None:
        if start is not None or end is not None:
            raise ToolError('invalid_param', 'invalid_window', 'give either last or start/end')
        m = _LAST.fullmatch(last) if isinstance(last, str) else None
        if not m:
            raise ToolError('invalid_param', 'invalid_window', 'last must look like 30m, 24h or 7d')
        end_ms = now
        start_ms = now - int(m.group(1)) * _UNIT_MS[m.group(2)]
    else:
        if not isinstance(start, str) or not isinstance(end, str) or not _ISO_WITH_ZONE.fullmatch(start) or not _ISO_WITH_ZONE.fullmatch(end):
            raise ToolError('invalid_param', 'invalid_window', 'start and end must be ISO 8601 date-times with a zone (Z or +hh:mm)')
        start_ms = _parse_iso_ms(start)
        end_ms = _parse_iso_ms(end)
    if end_ms <= start_ms:
        raise ToolError('invalid_param', 'invalid_window', 'end must be after start')
    if end_ms - start_ms > max_days * 86_400_000:
        raise ToolError('invalid_param', 'window_too_long', f'the window may be at most {max_days} days')
    if start_ms >= now:
        raise ToolError('invalid_param', 'invalid_window', 'the window starts in the future')
    requested = {'start': iso_ms(start_ms), 'end': iso_ms(end_ms)}
    clipped = end_ms > now
    eff_end = now if clipped else end_ms
    return ParsedWindow(requested, {'start': requested['start'], 'end': iso_ms(eff_end)}, start_ms, eff_end, clipped)
