"""HTTP service (MCP Streamable HTTP, stateless) shared by every Python server.

Token check, per-caller tool list, argument check against the tool's input schema, deadline, byte budget, audit, and
the mapping from a result (or a ToolError) to the MCP response. Behaves like the TypeScript library's server.ts.
"""

from __future__ import annotations

import contextlib
import json
import sys
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import anyio
import jsonschema
import uvicorn
from mcp import types
from mcp.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

from .audit import Audit
from .authz import Caller, authenticate
from .config import CommonConfig, read_secret_file
from .cursor import CursorCodec
from .errors import ToolError
from .result import ToolResult, error_result, fit_to_bytes, now_iso, settle_status, to_json

MAX_BODY = 1_000_000


@dataclass
class ToolContext:
    request_id: str
    caller: Caller
    cursors: CursorCodec
    # byte budget of one response (paged tools fit their page with fit_page)
    max_response_bytes: int
    deadline: float

    def remaining_ms(self) -> int:
        """Milliseconds left before this call's deadline."""
        return max(0, int((self.deadline - time.monotonic()) * 1000))


Handler = Callable[[dict[str, Any], ToolContext], Awaitable[ToolResult]]


@dataclass
class ToolDef:
    name: str
    title: str
    description: str
    # JSON Schema (draft 2020-12) of the arguments; checked before the handler runs
    input_schema: dict[str, Any]
    # source system label for results and audit, e.g. "vcenter"
    system: str
    timeout_ms: int
    handler: Handler
    _validator: Any = field(default=None, repr=False)

    def validator(self) -> Any:
        if self._validator is None:
            jsonschema.Draft202012Validator.check_schema(self.input_schema)
            self._validator = jsonschema.Draft202012Validator(self.input_schema)
        return self._validator


@dataclass
class ServerOptions:
    name: str
    version: str
    common: CommonConfig
    tools: list[ToolDef]
    # extra fields for /healthz; must never include secrets or internal names
    health: Callable[[], dict[str, Any]] | None = None


@dataclass
class Runtime:
    cursors: CursorCodec
    audit: Audit


def make_runtime(common: CommonConfig) -> Runtime:
    return Runtime(CursorCodec(read_secret_file(common.cursorKeyFile, 'cursor key'), common.cursorTtlSeconds),
                   Audit(common.auditFile))


# input-schema keywords and the reason code a violation of each gives
_SCHEMA_CODES = {
    'enum': 'invalid_enum', 'const': 'invalid_enum',
    'minimum': 'out_of_range', 'maximum': 'out_of_range', 'exclusiveMinimum': 'out_of_range',
    'exclusiveMaximum': 'out_of_range', 'minItems': 'out_of_range', 'maxItems': 'out_of_range',
    'minLength': 'invalid_text', 'maxLength': 'invalid_text', 'pattern': 'invalid_text', 'format': 'invalid_text',
}


def check_arguments(tool: ToolDef, args: Any) -> None:
    """Refuse arguments that do not match the tool's input schema. The message names the place, never the value."""
    if not isinstance(args, dict):
        raise ToolError('invalid_param', 'invalid_type', 'arguments must be an object')
    err = jsonschema.exceptions.best_match(tool.validator().iter_errors(args))
    if err is None:
        return
    place = '.'.join(str(p) for p in err.absolute_path) or 'arguments'
    if err.validator == 'additionalProperties':
        raise ToolError('invalid_param', 'invalid_type', f'{place} has an argument this tool does not take')
    if err.validator == 'required':
        raise ToolError('invalid_param', 'invalid_type', f'{place} is missing a required argument')
    code = _SCHEMA_CODES.get(str(err.validator), 'invalid_type')
    raise ToolError('invalid_param', code, f'{place} does not match the input schema ({err.validator})')


async def run_tool(tool: ToolDef, args: dict[str, Any], caller: Caller, common: CommonConfig, rt: Runtime) -> ToolResult:
    """Run one tool call end to end; usable by tests without HTTP."""
    request_id = str(uuid.uuid4())
    started = time.monotonic()
    result: ToolResult | None = None
    try:
        if not caller.allows_tool(tool.name) or tool.name in common.disabledTools:
            raise ToolError('denied', 'tool_not_granted', 'this caller may not use this tool')
        check_arguments(tool, args)
        ctx = ToolContext(request_id, caller, rt.cursors, common.maxResponseBytes, started + tool.timeout_ms / 1000)
        with anyio.move_on_after(tool.timeout_ms / 1000) as scope:
            result = await tool.handler(args, ctx)
        if scope.cancelled_caught or result is None:
            raise ToolError('failed', 'timeout', f'no answer within {tool.timeout_ms} ms')
        result['requestId'] = request_id
    except ToolError as e:
        result = error_result(request_id, tool.system, e.status, e.code, e.message)
    except Exception as e:  # noqa: BLE001 - every unexpected error becomes internal_error
        # unexpected errors are reported without details (they could carry source text); stderr has a short line
        result = error_result(request_id, tool.system, 'failed', 'internal_error', 'the tool failed unexpectedly')
        sys.stderr.write(json.dumps({'time': now_iso(), 'level': 'error', 'requestId': request_id, 'tool': tool.name,
                                     'msg': f'{type(e).__name__}: {e}'[:300]}) + '\n')
    result = fit_to_bytes(settle_status(result), common.maxResponseBytes)
    rt.audit.write(request_id=request_id, caller=caller.name, tool=tool.name, args=args if isinstance(args, dict) else {},
                   status=result['status'], reason_code=(result.get('reason') or {}).get('code'),
                   count=result['count']['value'], duration_ms=int((time.monotonic() - started) * 1000), source=tool.system)
    return result


_ANNOTATIONS = types.ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)


def _visible(opts: ServerOptions, caller: Caller) -> dict[str, ToolDef]:
    return {t.name: t for t in opts.tools if caller.allows_tool(t.name) and t.name not in opts.common.disabledTools}


def build_mcp(opts: ServerOptions, rt: Runtime) -> Server:
    """One MCP server for the process; the caller of each request comes from the HTTP layer (scope['ops_caller'])."""

    def caller_of(ctx: Any) -> Caller:
        req = getattr(ctx, 'request', None)
        c = req.scope.get('ops_caller') if req is not None else None
        if not isinstance(c, Caller):
            raise RuntimeError('request without an authenticated caller')
        return c

    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        tools = [types.Tool(name=t.name, title=t.title, description=t.description, inputSchema=t.input_schema,
                            annotations=_ANNOTATIONS) for t in _visible(opts, caller_of(ctx)).values()]
        return types.ListToolsResult(tools=tools)

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        caller = caller_of(ctx)
        tool = _visible(opts, caller).get(params.name)
        if tool is None:
            # like the TypeScript servers: a tool the caller cannot see is unknown to it
            return types.CallToolResult(content=[types.TextContent(type='text', text=f'unknown tool: {params.name[:64]}')],
                                        isError=True)
        r = await run_tool(tool, params.arguments or {}, caller, opts.common, rt)
        return types.CallToolResult(content=[types.TextContent(type='text', text=to_json(r))], structuredContent=r,
                                    isError=r['status'] == 'failed')

    server = Server(opts.name, version=opts.version, on_list_tools=list_tools, on_call_tool=call_tool)
    # no tracing spans: nothing about calls leaves the service except the audit line
    server.middleware = []
    return server


async def _send_json(send: Any, code: int, body: Any, extra: dict[str, str] | None = None) -> None:
    data = to_json(body).encode('utf-8')
    headers = [(b'content-type', b'application/json'), (b'cache-control', b'no-store'),
               (b'content-length', str(len(data)).encode())]
    headers += [(k.encode(), v.encode()) for k, v in (extra or {}).items()]
    await send({'type': 'http.response.start', 'status': code, 'headers': headers})
    await send({'type': 'http.response.body', 'body': data})


async def _read_body(receive: Any) -> bytes | None:
    """The whole request body, or None when it is larger than MAX_BODY or the client went away."""
    chunks: list[bytes] = []
    size = 0
    while True:
        m = await receive()
        if m['type'] == 'http.disconnect':
            return None
        b = m.get('body', b'')
        size += len(b)
        if size > MAX_BODY:
            return None
        chunks.append(b)
        if not m.get('more_body', False):
            return b''.join(chunks)


class App:
    """The ASGI application: /healthz (GET), /mcp (POST only, bearer token), nothing else."""

    def __init__(self, opts: ServerOptions, rt: Runtime | None = None) -> None:
        self.opts = opts
        self.rt = rt or make_runtime(opts.common)
        self.manager = StreamableHTTPSessionManager(app=build_mcp(opts, self.rt), json_response=True, stateless=True,
                                                    max_request_body_size=MAX_BODY)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope['type'] == 'lifespan':
            await self._lifespan(receive, send)
            return
        if scope['type'] != 'http':
            return
        path, method = scope.get('path', ''), scope.get('method', '')
        if path == '/healthz' and method == 'GET':
            extra = self.opts.health() if self.opts.health else {}
            await _send_json(send, 200, {'status': 'ok', 'server': self.opts.name, 'version': self.opts.version, **extra})
            return
        if path != '/mcp':
            await _send_json(send, 404, {'error': 'not found'})
            return
        if method != 'POST':
            await _send_json(send, 405, {'error': 'this server is stateless; use POST'}, {'allow': 'POST'})
            return
        auth = next((v.decode('latin-1') for k, v in scope.get('headers', []) if k == b'authorization'), None)
        caller = authenticate(auth, self.opts.common.callers)
        if caller is None:
            await _send_json(send, 401, {'error': 'missing or unknown bearer token'}, {'www-authenticate': 'Bearer'})
            return
        body = await _read_body(receive)
        try:
            if body is None:
                raise ValueError('body too large')
            json.loads(body)
        except ValueError:
            await _send_json(send, 400, {'error': 'invalid or too large JSON body'})
            return
        sent = False

        async def replay() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {'type': 'http.request', 'body': body, 'more_body': False}
            return await receive()

        inner = dict(scope)
        inner['ops_caller'] = caller
        started = False

        async def track(m: dict[str, Any]) -> None:
            nonlocal started
            if m['type'] == 'http.response.start':
                started = True
            await send(m)

        try:
            await self.manager.handle_request(inner, replay, track)
        except Exception:  # noqa: BLE001
            if not started:
                await _send_json(send, 500, {'error': 'internal error'})

    async def _lifespan(self, receive: Any, send: Any) -> None:
        m = await receive()
        if m['type'] != 'lifespan.startup':
            return
        try:
            async with self.manager.run():
                await send({'type': 'lifespan.startup.complete'})
                while True:
                    m = await receive()
                    if m['type'] == 'lifespan.shutdown':
                        break
        except Exception as e:  # noqa: BLE001
            await send({'type': 'lifespan.startup.failed', 'message': type(e).__name__})
            return
        await send({'type': 'lifespan.shutdown.complete'})


def serve(opts: ServerOptions, rt: Runtime | None = None) -> None:
    """Run the service until it is stopped (SIGTERM / SIGINT)."""
    app = App(opts, rt)
    cfg = uvicorn.Config(app, host=opts.common.listen.host, port=opts.common.listen.port, lifespan='on',
                         access_log=False, server_header=False, date_header=False, proxy_headers=False,
                         log_level='warning')
    uvicorn.Server(cfg).run()


@contextlib.contextmanager
def serve_in_thread(opts: ServerOptions, rt: Runtime | None = None, host: str = '127.0.0.1') -> Any:
    """Test helper: start the service on a free port in a thread; yields the base URL."""
    import socket
    import threading

    s = socket.socket()
    s.bind((host, 0))
    port = s.getsockname()[1]
    s.close()
    app = App(opts, rt)
    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, lifespan='on', access_log=False,
                                           log_level='warning'))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.02)
    try:
        yield f'http://{host}:{port}'
    finally:
        server.should_exit = True
        t.join(10)
