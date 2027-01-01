"""Anthropic Messages API provider (plain HTTP; the ``anthropic`` SDK is not needed)."""

from __future__ import annotations

import copy
from typing import Any

from driftwarden.llm.base import (
    BaseProvider,
    LLMRequest,
    LLMResponse,
    RefusalError,
    Transport,
    TransportError,
    Usage,
    token_count,
)
from driftwarden.llm.transport import check_url, redact_url, urllib_transport

DEFAULT_MODEL = "claude-opus-5-5"
DEFAULT_BASE_URL = "https://api.anthropic.com"
DEFAULT_KEY_ENV = "ANTHROPIC_API_KEY"
API_VERSION = "2026-10-21"


# Keywords the API's structured output does not accept (it takes a subset of JSON
# Schema). They are left out of the schema that is *sent*; the reply is still checked
# against the full schema on this side.
_DROPPED_KEYWORDS = frozenset(
    {
        "minLength", "maxLength", "pattern", "format",
        "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
        "minItems", "maxItems", "uniqueItems", "minContains", "maxContains",
        "minProperties", "maxProperties",
        "title", "default", "examples", "$schema", "$id", "$comment",
    }
)  # fmt: skip
# Keywords that change what is valid and that the API cannot hold a reply to. A schema
# that uses one is not sent at all (the prompt-only path is used, as before).
_UNSENDABLE_KEYWORDS = frozenset(
    {
        "oneOf", "not", "if", "then", "else", "patternProperties", "propertyNames",
        "prefixItems", "contains", "additionalItems", "dependentSchemas",
        "dependentRequired", "unevaluatedItems", "unevaluatedProperties",
        "$dynamicRef", "$recursiveRef", "$anchor",
    }
)  # fmt: skip
_MAP_KEYWORDS = ("properties", "$defs", "definitions")
_LIST_KEYWORDS = ("allOf", "anyOf")
_MAX_SCHEMA_DEPTH = 64


class _Unsendable(Exception):
    pass


def _api_node(node: Any, depth: int) -> Any:
    if isinstance(node, bool) or not isinstance(node, dict) or depth > _MAX_SCHEMA_DEPTH:
        raise _Unsendable
    out: dict[str, Any] = {}
    for key, value in node.items():
        if key in _UNSENDABLE_KEYWORDS:
            raise _Unsendable
        if key in _DROPPED_KEYWORDS:
            continue
        if key in _MAP_KEYWORDS:
            if not isinstance(value, dict):
                raise _Unsendable
            out[key] = {name: _api_node(sub, depth + 1) for name, sub in value.items()}
        elif key in _LIST_KEYWORDS:
            if not isinstance(value, list):
                raise _Unsendable
            out[key] = [_api_node(sub, depth + 1) for sub in value]
        elif key == "items":
            out[key] = _api_node(value, depth + 1)  # a list (tuple form) is unsendable
        elif key == "additionalProperties":
            if value is not False:
                raise _Unsendable
            out[key] = False
        else:  # type, enum, const, required, description, $ref: data, copied as is
            out[key] = copy.deepcopy(value)
    types = out.get("type")
    is_object = types == "object" or (isinstance(types, list) and "object" in types)
    if is_object or "properties" in out:
        out["additionalProperties"] = False
    return out


def _has_ref_cycle(schema: dict[str, Any]) -> bool:
    """True when a ``$ref`` chain comes back to itself (a recursive schema)."""
    defs: dict[str, Any] = {}
    for key in ("$defs", "definitions"):
        if isinstance(schema.get(key), dict):
            for name, sub in schema[key].items():
                defs[f"#/{key}/{name}"] = sub

    def refs(node: Any, acc: set[str]) -> set[str]:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "$ref" and isinstance(value, str):
                    acc.add(value)
                else:
                    refs(value, acc)
        elif isinstance(node, list):
            for value in node:
                refs(value, acc)
        return acc

    edges = {name: refs(sub, set()) for name, sub in defs.items()}
    if any(ref not in defs for ref in refs(schema, set())):
        return True  # a reference this function cannot follow: do not send
    state: dict[str, int] = {}

    def visit(name: str) -> bool:
        if state.get(name) == 1:
            return True
        if state.get(name) == 2:
            return False
        state[name] = 1
        if any(visit(nxt) for nxt in edges.get(name, ())):
            return True
        state[name] = 2
        return False

    return any(visit(name) for name in defs)


def api_schema(schema: dict[str, Any]) -> dict[str, Any] | None:
    """The form of ``schema`` that can be sent as ``output_config.format``, or None.

    Size and pattern limits are left out (the API does not accept them) and every object
    is closed with ``additionalProperties: false`` (the API requires it). None means the
    schema uses something the API cannot hold a reply to, so it is not sent. ``schema``
    itself is not changed: replies are always validated against it in full.
    """
    try:
        sent = _api_node(schema, 0)
    except (_Unsendable, RecursionError):
        return None
    if _has_ref_cycle(sent):
        return None
    return sent


class AnthropicProvider(BaseProvider):
    """Calls ``POST {base_url}/v1/messages``.

    With ``structured_output`` (the default) the schema is also sent as
    ``output_config.format``, so the API holds the reply to it: every key spelled as
    declared, one JSON value, strings escaped. Asking in the prompt alone gave replies
    that stayed invalid on every retry (L-048). The API accepts only a subset of JSON
    Schema, so :func:`api_schema` is what is sent, and the reply is validated against
    the full schema on this side either way.

    If the API answers 400 to a request that carries a schema, the same request is sent
    once without it. If that succeeds, the schema was the cause: ``structured_output``
    is switched off for the rest of the run and ``structured_output_refused`` holds the
    (redacted) reason.
    """

    name = "anthropic"

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        *,
        api_key: str,
        base_url: str | None = None,
        transport: Transport | None = None,
        timeout: float = 600.0,
        structured_output: bool = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(model, **kwargs)
        if not api_key:
            raise ValueError("api_key is required")
        self._api_key = api_key
        self.base_url = check_url(base_url or DEFAULT_BASE_URL)
        self.transport = transport or urllib_transport
        self.timeout = timeout
        self.structured_output = structured_output
        self.structured_output_refused: str | None = None

    def __repr__(self) -> str:  # never show the key
        return f"AnthropicProvider(model={self.model!r}, base_url={redact_url(self.base_url)!r})"

    def build_body(self, request: LLMRequest) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_tokens,
            "messages": [{"role": "user", "content": request.prompt}],
        }
        if request.system:
            body["system"] = request.system
        if self.structured_output and request.json_schema is not None:
            sent = api_schema(request.json_schema)
            if sent is not None:
                body["output_config"] = {"format": {"type": "json_schema", "schema": sent}}
        return body

    def _send(self, request: LLMRequest) -> LLMResponse:
        headers = {"x-api-key": self._api_key, "anthropic-version": API_VERSION}
        url = f"{self.base_url}/v1/messages"
        body = self.build_body(request)
        try:
            data = self.transport(url, headers, body, self.timeout)
        except TransportError as exc:
            if exc.status != 400 or "output_config" not in body:
                raise
            plain = {k: v for k, v in body.items() if k != "output_config"}
            try:
                data = self.transport(url, headers, plain, self.timeout)
            except TransportError as second:
                if second.retryable:
                    # A passing failure (rate limit, server error, timeout) says nothing
                    # about the schema: let the caller's retries run.
                    raise
                raise exc from None  # not about the schema: report the first error
            self.structured_output = False
            self.structured_output_refused = self._redact(str(exc))[:300]
        return parse_response(data, self.model)


def parse_response(data: dict[str, Any], model: str) -> LLMResponse:
    if data.get("type") == "error":
        err = data.get("error") or {}
        raise TransportError(f"anthropic error: {err.get('type')}: {err.get('message')}")
    content = data.get("content")
    if not isinstance(content, list):
        raise TransportError("anthropic response has no content list", retryable=True)
    stop = data.get("stop_reason")
    raw_usage = data.get("usage")
    raw_usage = raw_usage if isinstance(raw_usage, dict) else {}
    usage = Usage(
        input_tokens=token_count(raw_usage.get("input_tokens"))
        + token_count(raw_usage.get("cache_creation_input_tokens"))
        + token_count(raw_usage.get("cache_read_input_tokens")),
        output_tokens=token_count(raw_usage.get("output_tokens")),
    )
    served_by = str(data.get("model") or model)
    if stop == "refusal":
        details = data.get("stop_details")
        category = details.get("category") if isinstance(details, dict) else None
        category = category if isinstance(category, str) and category.isidentifier() else None
        raise RefusalError(
            f"model declined the request (category={category})",
            category=category,
            usage=usage,
            model=served_by,
        )
    text = "".join(
        b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"
    )
    return LLMResponse(
        text=text,
        model=served_by,
        provider="anthropic",
        usage=usage,
        stop_reason=stop,
        response_id=data.get("id"),
    )
