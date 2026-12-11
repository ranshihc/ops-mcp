"""The one result shape every ops-mcp tool returns (schema/result.schema.json is the contract for all runtimes).

The point of the shape: an answer must never sound more certain than the source allows. "0 rows from a complete
query", "not finished" and "the source holds no data for that time" are three different results.

Results are plain dicts in the key order of the TypeScript library, so both runtimes produce the same JSON.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

ToolResult = dict[str, Any]

STATUSES = ('ok', 'partial', 'failed', 'not_found', 'ambiguous', 'denied', 'unsupported', 'invalid_param')
ERROR_STATUSES = frozenset({'failed', 'denied', 'unsupported', 'invalid_param', 'not_found', 'ambiguous'})


def iso_ms(ms: int | float) -> str:
    """An instant as ISO 8601 UTC with milliseconds, like JavaScript's toISOString()."""
    d = datetime.fromtimestamp(int(ms) / 1000, tz=UTC)
    return d.strftime('%Y-%m-%dT%H:%M:%S.') + f'{d.microsecond // 1000:03d}Z'


def now_ms() -> int:
    return int(datetime.now(tz=UTC).timestamp() * 1000)


def now_iso() -> str:
    return iso_ms(now_ms())


def no_truncation() -> dict[str, bool]:
    return {'byRows': False, 'byBytes': False, 'byTime': False, 'byPages': False}


def base_result(request_id: str, system: str, api: str | None = None, queried_at: str | None = None) -> ToolResult:
    """A result with nothing known yet: callers fill facts, count and coverage."""
    source: dict[str, Any] = {'system': system}
    if api:
        source['api'] = api
    source['queriedAt'] = queried_at or now_iso()
    return {
        'requestId': request_id,
        'status': 'ok',
        'facts': [],
        'count': {'value': None, 'precision': 'unknown'},
        'coverage': {'source': 'unknown', 'truncated': no_truncation()},
        'time': {'kind': 'none'},
        'limitations': [],
        'source': source,
        'nextCursor': None,
    }


def error_result(request_id: str, system: str, status: str, code: str, message: str, api: str | None = None,
                 extra: dict[str, Any] | None = None) -> ToolResult:
    """A result that carries no facts: refused, unsupported, invalid, failed, not found or ambiguous."""
    if status not in ERROR_STATUSES:
        raise ValueError('error_result needs an error status')
    r = base_result(request_id, system, api)
    # same key order as the TypeScript library: reason right after status
    out: ToolResult = {'requestId': r['requestId'], 'status': status, 'reason': {'code': code, 'message': message}}
    for k, v in r.items():
        if k not in out:
            out[k] = v
    if status == 'not_found':
        # not_found is a complete answer about the asked object; it says nothing about the world outside the source
        out['count'] = {'value': 0, 'precision': 'exact'}
    if extra:
        out.update(extra)
    return out


def _check_count(v: Any) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 2**53 - 1:
        raise ValueError('count must be a non-negative integer')
    return v


def _count(value: int | None, precision: str, unit: str | None, population: str | None) -> dict[str, Any]:
    c: dict[str, Any] = {'value': value, 'precision': precision}
    if unit:
        c['unit'] = unit
    if population:
        c['population'] = population
    return c


def exact_count(value: int, unit: str | None = None, population: str | None = None) -> dict[str, Any]:
    return _count(_check_count(value), 'exact', unit, population)


def lower_bound_count(value: int, unit: str | None = None, population: str | None = None) -> dict[str, Any]:
    return _count(_check_count(value), 'lower_bound', unit, population)


def unknown_count(unit: str | None = None) -> dict[str, Any]:
    return _count(None, 'unknown', unit, None)


def not_applicable_count() -> dict[str, Any]:
    return {'value': None, 'precision': 'not_applicable'}


_CONTROL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f]')


def strip_control(value: Any) -> Any:
    """Remove NUL and other control characters a JSON consumer or a database may choke on (keeps \\t \\n \\r)."""
    if isinstance(value, str):
        return _CONTROL.sub('', value)
    if isinstance(value, list):
        return [strip_control(v) for v in value]
    if isinstance(value, dict):
        return {k: strip_control(v) for k, v in value.items()}
    return value


def to_json(r: Any) -> str:
    """Compact JSON as JavaScript's JSON.stringify writes it (non-ASCII kept as is)."""
    return json.dumps(r, ensure_ascii=False, separators=(',', ':'))


def byte_size(r: Any) -> int:
    return len(to_json(r).encode('utf-8'))


def _largest_fitting(n: int, fits: Callable[[int], bool]) -> int:
    """Largest k in [0, n] for which fits(k) holds, assuming fits is monotone (true up to some k, false after)."""
    lo, hi = 0, n
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if fits(mid):
            lo = mid
        else:
            hi = mid - 1
    return lo


def fit_to_bytes(result: ToolResult, max_bytes: int) -> ToolResult:
    """Enforce the byte budget of one response.

    Facts are dropped from the end (the caller orders them by importance); a cut result is never "ok" and never an
    exact count of what is shown. Paged tools fit their page themselves (fit_page) so the cursor continues from the
    last row delivered; if such a result still has to be cut here, its cursor would skip the dropped rows, so the
    cursor is withdrawn and the result says so.
    """
    clean = strip_control(result)
    if byte_size(clean) <= max_bytes:
        return clean
    total = len(clean['facts'])
    extra = [f'response cut to %k of {total} facts by the {max_bytes}-byte response limit']
    if clean.get('nextCursor') is not None:
        extra.append('the page cursor was withdrawn because rows of this page were cut; ask again with fewer fields or a smaller limit')

    def make(k: int) -> ToolResult:
        r = dict(clean)
        r['facts'] = clean['facts'][:k]
        r['nextCursor'] = None
        cov = dict(clean['coverage'])
        cov['truncated'] = {**clean['coverage']['truncated'], 'byBytes': True}
        r['coverage'] = cov
        r['limitations'] = [*clean['limitations'], *(s.replace('%k', str(k)) for s in extra)]
        r['status'] = 'partial' if clean['status'] == 'ok' else clean['status']
        return r

    return make(_largest_fitting(total, lambda k: byte_size(make(k)) <= max_bytes))


def fit_page(page: ToolResult, max_bytes: int, cursor_for: Callable[[int], str | None]) -> ToolResult:
    """Fit one page of rows into the byte budget before the cursor is made.

    `page` holds the rows of this page as facts, in order, without a cursor; `cursor_for(k)` returns the cursor that
    continues after the first k rows (None when nothing follows). Rows that do not fit are left for the next page, so
    paging never skips a row. A single row larger than the whole budget cannot be delivered: that is a failed result
    asking for fewer fields.
    """
    total = len(page['facts'])

    def make(k: int) -> ToolResult:
        r = dict(page)
        r['facts'] = page['facts'][:k]
        r['nextCursor'] = cursor_for(k)
        r['limitations'] = list(page['limitations'])
        if k < total:
            cov = dict(page['coverage'])
            cov['truncated'] = {**page['coverage']['truncated'], 'byBytes': True}
            r['coverage'] = cov
            r['limitations'].append(
                f'this page holds {k} of the {total} rows asked for because of the {max_bytes}-byte response limit; '
                'nextCursor continues with the next row')
        return strip_control(settle_status(r))

    full = make(total)
    if byte_size(full) <= max_bytes:
        return full
    k = _largest_fitting(total, lambda n: byte_size(make(n)) <= max_bytes)
    if k == 0 and total > 0:
        return error_result(page['requestId'], page['source']['system'], 'failed', 'row_too_large',
                            f'one record is larger than the {max_bytes}-byte response limit; ask for fewer fields',
                            api=page['source'].get('api'))
    return make(k)


def fit_built(total: int, max_bytes: int, build: Callable[[int], ToolResult]) -> ToolResult:
    """Like fit_page, for results the caller builds itself: `build(k)` returns the whole answer for the first k rows,
    with the cursor that continues after exactly those rows. The largest k that fits the byte budget is delivered, so a
    later part never skips a row that was cut. A single row larger than the whole budget cannot be delivered: that is a
    failed result asking for fewer fields. Same behaviour as fitBuilt of the TypeScript library.
    """

    def make(k: int) -> ToolResult:
        return strip_control(build(k))

    full = make(total)
    if byte_size(full) <= max_bytes:
        return full
    k = _largest_fitting(total, lambda n: byte_size(make(n)) <= max_bytes)
    if k == 0 and total > 0:
        return error_result(full['requestId'], full['source']['system'], 'failed', 'row_too_large',
                            f'one record is larger than the {max_bytes}-byte response limit; ask for fewer fields',
                            api=full['source'].get('api'))
    r = make(k)
    # a result whose cursor is longer than the budget itself still cannot be sent whole
    return r if byte_size(r) <= max_bytes else fit_to_bytes(r, max_bytes)


def settle_status(r: ToolResult) -> ToolResult:
    """Status after the coverage is known: anything truncated or not fully covered is partial."""
    if r['status'] != 'ok':
        return r
    t = r['coverage']['truncated']
    if t['byRows'] or t['byBytes'] or t['byTime'] or t['byPages'] or r['coverage']['source'] == 'partial':
        r['status'] = 'partial'
    tg = r['coverage'].get('targets')
    if tg and (tg['failed'] > 0 or tg['notAttempted'] > 0):
        r['status'] = 'partial'
    return r


def clone(r: ToolResult) -> ToolResult:
    return copy.deepcopy(r)
