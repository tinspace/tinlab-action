"""Zero-dependency Python tool and MCP client adapters for TinLab Trust Gate."""

from __future__ import annotations

from collections.abc import Callable, Iterable
import functools
import inspect
from typing import Any

from .gate import TrustGate, TrustGateError

DEFAULT_GATED_MCP_METHODS: frozenset[str] = frozenset(
    {
        "tools/call",
        "resources/read",
        "prompts/get",
    }
)


def _resolve_origin(
    *,
    label: str,
    origin: str | None,
    origin_resolver: Callable[..., str] | None,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> str:
    candidate = origin_resolver(*args, **kwargs) if origin_resolver is not None else origin
    if not isinstance(candidate, str) or not candidate.strip():
        raise TrustGateError(
            "MISSING_ORIGIN",
            f"TrustGate adapter for '{label}' requires a non-empty origin",
            "",
        )
    return candidate.strip()


def _wrap_callable(
    gate: TrustGate,
    fn: Callable[..., Any],
    *,
    label: str,
    origin: str | None,
    origin_resolver: Callable[..., str] | None,
    doc: str | dict[str, Any] | None,
) -> Callable[..., Any]:
    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
            target_origin = _resolve_origin(
                label=label,
                origin=origin,
                origin_resolver=origin_resolver,
                args=args,
                kwargs=kwargs,
            )
            gate.assert_trusted(target_origin, doc=doc)
            return await fn(*args, **kwargs)

        return _async_wrapper

    @functools.wraps(fn)
    def _sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        target_origin = _resolve_origin(
            label=label,
            origin=origin,
            origin_resolver=origin_resolver,
            args=args,
            kwargs=kwargs,
        )
        gate.assert_trusted(target_origin, doc=doc)
        return fn(*args, **kwargs)

    return _sync_wrapper


class _GatedToolProxy:
    """Proxy wrapping a duck-typed tool object (`invoke`, `run`, `execute`, or `__call__`)."""

    def __init__(
        self,
        gate: TrustGate,
        tool: Any,
        *,
        origin: str | None,
        origin_resolver: Callable[..., str] | None,
        doc: str | dict[str, Any] | None,
    ) -> None:
        self._tinlab_gate = gate
        self._tinlab_tool = tool
        self._tinlab_origin = origin
        self._tinlab_origin_resolver = origin_resolver
        self._tinlab_doc = doc
        self._tinlab_label = str(getattr(tool, "name", type(tool).__name__))

    def _gate_method(self, method_name: str) -> Any:
        attr = getattr(self._tinlab_tool, method_name)
        if not callable(attr):
            return attr
        return _wrap_callable(
            self._tinlab_gate,
            attr,
            label=f"{self._tinlab_label}.{method_name}",
            origin=self._tinlab_origin,
            origin_resolver=self._tinlab_origin_resolver,
            doc=self._tinlab_doc,
        )

    def __getattr__(self, name: str) -> Any:
        if name in ("invoke", "run", "execute", "ainvoke", "arun"):
            return self._gate_method(name)
        return getattr(self._tinlab_tool, name)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if not callable(self._tinlab_tool):
            raise TypeError(f"Wrapped tool '{self._tinlab_label}' is not directly callable")
        wrapped = _wrap_callable(
            self._tinlab_gate,
            self._tinlab_tool,
            label=self._tinlab_label,
            origin=self._tinlab_origin,
            origin_resolver=self._tinlab_origin_resolver,
            doc=self._tinlab_doc,
        )
        return wrapped(*args, **kwargs)


def wrap_tool(
    gate: TrustGate,
    tool: Any,
    *,
    origin: str | None = None,
    origin_resolver: Callable[..., str] | None = None,
    doc: str | dict[str, Any] | None = None,
) -> Any:
    """Wraps a Python callable or duck-typed agent tool (`invoke`/`run`/`execute`) with TinLab Trust Gate.

    Verifies origin attestation via ``gate.assert_trusted(...)`` before invoking the underlying
    tool. In ``fail_closed`` mode, untrusted origins raise :class:`TrustGateError` with zero
    invocations of the wrapped tool.
    """
    has_tool_methods = any(
        callable(getattr(tool, attr, None)) for attr in ("invoke", "run", "execute", "ainvoke", "arun")
    )
    if has_tool_methods:
        return _GatedToolProxy(
            gate,
            tool,
            origin=origin,
            origin_resolver=origin_resolver,
            doc=doc,
        )
    if callable(tool):
        label = getattr(tool, "__name__", type(tool).__name__)
        return _wrap_callable(
            gate,
            tool,
            label=label,
            origin=origin,
            origin_resolver=origin_resolver,
            doc=doc,
        )
    raise TrustGateError(
        "INVALID_TOOL",
        "wrap_tool requires a callable or tool object with invoke/run/execute methods",
        "",
    )


def _extract_rpc_methods(message: Any) -> list[str]:
    if isinstance(message, dict):
        method = message.get("method")
        return [method] if isinstance(method, str) else []
    if isinstance(message, (list, tuple)):
        methods: list[str] = []
        for item in message:
            if isinstance(item, dict) and isinstance(item.get("method"), str):
                methods.append(item["method"])
        return methods
    return []


class _GatedMcpClientProxy:
    """Proxy gating MCP client methods (`send`, `request`, `call_tool`, `read_resource`, `get_prompt`)."""

    _DIRECT_METHOD_MAP = {
        "call_tool": "tools/call",
        "read_resource": "resources/read",
        "get_prompt": "prompts/get",
    }

    def __init__(
        self,
        gate: TrustGate,
        client: Any,
        *,
        origin: str | None,
        doc: str | dict[str, Any] | None,
        gated_methods: frozenset[str],
        verify_all: bool,
    ) -> None:
        self._tinlab_gate = gate
        self._tinlab_client = client
        self._tinlab_origin = origin or getattr(client, "url", None) or getattr(client, "origin", None)
        self._tinlab_doc = doc
        self._tinlab_gated_methods = gated_methods
        self._tinlab_verify_all = verify_all

    def _assert_origin(self) -> None:
        if not isinstance(self._tinlab_origin, str) or not self._tinlab_origin.strip():
            raise TrustGateError(
                "MISSING_ORIGIN",
                "wrap_mcp_client requires a non-empty origin (via origin= or client.url)",
                "",
            )
        self._tinlab_gate.assert_trusted(self._tinlab_origin.strip(), doc=self._tinlab_doc)

    def _needs_gate_for_message(self, message: Any) -> bool:
        if self._tinlab_verify_all:
            return True
        return any(m in self._tinlab_gated_methods for m in _extract_rpc_methods(message))

    def _wrap_send(self, send_fn: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(send_fn):

            @functools.wraps(send_fn)
            async def _async_send(message: Any, *args: Any, **kwargs: Any) -> Any:
                if self._needs_gate_for_message(message):
                    self._assert_origin()
                return await send_fn(message, *args, **kwargs)

            return _async_send

        @functools.wraps(send_fn)
        def _sync_send(message: Any, *args: Any, **kwargs: Any) -> Any:
            if self._needs_gate_for_message(message):
                self._assert_origin()
            return send_fn(message, *args, **kwargs)

        return _sync_send

    def _wrap_request(self, req_fn: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(req_fn):

            @functools.wraps(req_fn)
            async def _async_request(method: str, *args: Any, **kwargs: Any) -> Any:
                if self._tinlab_verify_all or method in self._tinlab_gated_methods:
                    self._assert_origin()
                return await req_fn(method, *args, **kwargs)

            return _async_request

        @functools.wraps(req_fn)
        def _sync_request(method: str, *args: Any, **kwargs: Any) -> Any:
            if self._tinlab_verify_all or method in self._tinlab_gated_methods:
                self._assert_origin()
            return req_fn(method, *args, **kwargs)

        return _sync_request

    def _wrap_direct_rpc(self, fn: Callable[..., Any], rpc_method: str) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def _async_direct(*args: Any, **kwargs: Any) -> Any:
                if self._tinlab_verify_all or rpc_method in self._tinlab_gated_methods:
                    self._assert_origin()
                return await fn(*args, **kwargs)

            return _async_direct

        @functools.wraps(fn)
        def _sync_direct(*args: Any, **kwargs: Any) -> Any:
            if self._tinlab_verify_all or rpc_method in self._tinlab_gated_methods:
                self._assert_origin()
            return fn(*args, **kwargs)

        return _sync_direct

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._tinlab_client, name)
        if not callable(attr):
            return attr
        if name == "send":
            return self._wrap_send(attr)
        if name == "request":
            return self._wrap_request(attr)
        if name in self._DIRECT_METHOD_MAP:
            return self._wrap_direct_rpc(attr, self._DIRECT_METHOD_MAP[name])
        return attr


def wrap_mcp_client(
    gate: TrustGate,
    client: Any,
    *,
    origin: str | None = None,
    doc: str | dict[str, Any] | None = None,
    gated_methods: Iterable[str] = DEFAULT_GATED_MCP_METHODS,
    verify_all: bool = False,
) -> Any:
    """Wraps a duck-typed MCP client/transport so ``tools/call``, ``resources/read``, and ``prompts/get``
    verify origin attestation via ``gate.assert_trusted(...)`` before execution.
    """
    has_supported = any(
        callable(getattr(client, attr, None))
        for attr in ("send", "request", "call_tool", "read_resource", "get_prompt")
    )
    if not has_supported:
        raise TrustGateError(
            "INVALID_TRANSPORT",
            "wrap_mcp_client requires a client with send, request, call_tool, read_resource, or get_prompt",
            "",
        )
    return _GatedMcpClientProxy(
        gate,
        client,
        origin=origin,
        doc=doc,
        gated_methods=frozenset(gated_methods),
        verify_all=verify_all,
    )
