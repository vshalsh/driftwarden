"""L-048: judge replies that were not valid JSON on every retry.

Found by the two held-out runs in llm mode (2026-12-31, claude-opus-5-5): for three
decisions the judge reply was rejected on all nine tries, so the run was not valid. The
recorded reasons were:

* ``$: missing required property 'rationale'; $: unexpected property ' rationale'``
  (the model wrote the key with a space in front, every time);
* ``reply is not valid JSON: Extra data: line 3 column 1`` (something followed the
  first JSON value);
* ``reply is not valid JSON: Expecting ',' delimiter: line 1 column 173`` (most likely
  a double quote inside a string that was not escaped).

The Anthropic provider asked for JSON in the prompt only. The replies themselves were
never stored (reply values are not logged), so the models here are test doubles that
answer with the three shapes the recorded reasons describe. No network, no key.
"""

from __future__ import annotations

import copy
import json

import pytest

from driftwarden.config import Config
from driftwarden.judge.judge import JUDGE_SCHEMA
from driftwarden.llm import get_provider
from driftwarden.llm.anthropic import AnthropicProvider, api_schema
from driftwarden.llm.base import RetryPolicy, SchemaValidationError, TransportError
from driftwarden.llm.costlog import CostLog
from driftwarden.llm.schema import JsonSchemaError, parse_json_reply, trim_keys, validate_json

FAKE_KEY = "sk-ant-" + "t" * 40


class FakeTransport:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls: list[dict] = []

    def __call__(self, url, headers, body, timeout):
        self.calls.append({"url": url, "headers": headers, "body": copy.deepcopy(body)})
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def reply(text: str, *, stop: str = "end_turn") -> dict:
    return {
        "id": "msg_test",
        "type": "message",
        "model": "claude-opus-5-5",
        "content": [{"type": "text", "text": text}],
        "stop_reason": stop,
        "usage": {"input_tokens": 100, "output_tokens": 50},
    }


def provider(transport, **kw) -> AnthropicProvider:
    retry = RetryPolicy(max_attempts=3, sleep=lambda _s: None)
    return AnthropicProvider(
        api_key=FAKE_KEY, transport=transport, retry=retry, cost_log=CostLog(None), **kw
    )


GOOD = {"status": "UNKNOWN", "citations": [], "rationale": "not enough evidence"}
SPACE_KEY = '{"status": "UNKNOWN", "citations": [], " rationale": "not enough evidence"}'
TWICE = json.dumps(GOOD) + "\n\n" + json.dumps(GOOD)
UNESCAPED = '{"status": "UNKNOWN", "citations": [], "rationale": "the line says "requests" only"}'


# ------------------------------------------------------ the three recorded faults


def test_a_key_with_a_space_in_front_is_read():
    """Fault 1. Before the fix: SchemaValidationError after three tries."""
    t = FakeTransport(reply(SPACE_KEY), reply(SPACE_KEY), reply(SPACE_KEY))
    res = provider(t).complete_json("judge", JUDGE_SCHEMA)
    assert res.value == GOOD and res.attempts == 1 and len(t.calls) == 1


def test_the_same_answer_given_twice_is_read():
    """Fault 2, in the one form that is safe to accept: the same value repeated."""
    t = FakeTransport(reply(TWICE), reply(TWICE), reply(TWICE))
    res = provider(t).complete_json("judge", JUDGE_SCHEMA)
    assert res.value == GOOD and res.attempts == 1


def test_two_different_answers_are_still_refused():
    """Choosing one of two different verdicts would be a guess."""
    other = json.dumps({**GOOD, "status": "HOLDING"})
    text = json.dumps(GOOD) + "\n" + other
    with pytest.raises(JsonSchemaError):
        parse_json_reply(text)
    t = FakeTransport(reply(text), reply(text), reply(text))
    with pytest.raises(SchemaValidationError):
        provider(t).complete_json("judge", JUDGE_SCHEMA)


def test_prose_after_the_answer_is_still_refused():
    with pytest.raises(JsonSchemaError):
        parse_json_reply(json.dumps(GOOD) + "\n\nHope this helps.")


def test_an_unescaped_quote_cannot_be_repaired_by_the_reader():
    """Fault 3 is not repairable after the fact: where the string ends is a guess.

    It is prevented at the source instead: the request now asks the API to hold the
    reply to the schema (next tests).
    """
    t = FakeTransport(reply(UNESCAPED), reply(UNESCAPED), reply(UNESCAPED))
    with pytest.raises(SchemaValidationError) as exc:
        provider(t).complete_json("judge", JUDGE_SCHEMA)
    assert "Expecting ',' delimiter" in str(exc.value)


# ------------------------------------------- the request now constrains the reply


def test_the_anthropic_request_carries_the_schema_by_default():
    t = FakeTransport(reply(json.dumps(GOOD)))
    provider(t).complete_json("judge", JUDGE_SCHEMA)
    fmt = t.calls[0]["body"]["output_config"]["format"]
    assert fmt["type"] == "json_schema"
    assert fmt["schema"]["required"] == ["status", "citations", "rationale"]
    # The prompt still carries the schema too, so a provider that ignores
    # output_config behaves as before.
    assert '"rationale"' in t.calls[0]["body"]["system"]


def test_the_schema_sent_keeps_only_what_the_api_accepts():
    sent = api_schema(JUDGE_SCHEMA)
    text = json.dumps(sent)
    for word in ("maxLength", "minLength", "maxItems"):
        assert word not in text
    assert sent["additionalProperties"] is False
    assert sent["properties"]["citations"]["items"]["additionalProperties"] is False
    assert sent["properties"]["status"]["enum"] == JUDGE_SCHEMA["properties"]["status"]["enum"]
    # The original is not changed: the reply is still checked against all of it.
    assert JUDGE_SCHEMA["properties"]["rationale"]["maxLength"] == 2000


def test_a_property_named_like_a_keyword_is_kept():
    schema = {
        "type": "object",
        "properties": {
            "pattern": {"type": "string", "pattern": "^a"},
            "maxLength": {"type": "integer", "minimum": 0},
        },
        "required": ["pattern"],
    }
    sent = api_schema(schema)
    assert sent == {
        "type": "object",
        "properties": {"pattern": {"type": "string"}, "maxLength": {"type": "integer"}},
        "required": ["pattern"],
        "additionalProperties": False,
    }


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", "properties": {"rule": {}}},
        {"type": "object", "properties": {"rule": {"description": "anything"}}},
        {"type": "array", "items": {}},
        {},
        {"type": "object", "additionalProperties": True},
        {"type": "object", "additionalProperties": {"type": "string"}},
        {"type": "object", "patternProperties": {"^x": {"type": "string"}}},
        {"oneOf": [{"type": "string"}, {"type": "integer"}]},
        {"type": "array", "prefixItems": [{"type": "string"}]},
        {"type": "object", "properties": {"a": {"not": {"type": "string"}}}},
        {
            "$defs": {"n": {"type": "object", "properties": {"next": {"$ref": "#/$defs/n"}}}},
            "$ref": "#/$defs/n",
        },
    ],
)
def test_a_schema_the_api_cannot_hold_is_not_sent(schema):
    assert api_schema(schema) is None
    t = FakeTransport(reply("{}"))
    p = provider(t)
    body = p.build_body(p_request(schema))
    assert "output_config" not in body


def p_request(schema):
    from driftwarden.llm.base import LLMRequest

    return LLMRequest(prompt="p", max_tokens=100, json_schema=schema)


def test_a_reply_longer_than_the_schema_allows_is_still_refused():
    """The API does not enforce maxLength, so the client check must stay."""
    long = json.dumps({**GOOD, "rationale": "x" * 2001})
    t = FakeTransport(reply(long), reply(json.dumps(GOOD)))
    res = provider(t).complete_json("judge", JUDGE_SCHEMA)
    assert res.attempts == 2 and res.value == GOOD


def test_if_the_api_rejects_the_schema_the_request_is_sent_again_without_it():
    bad = TransportError("anthropic HTTP 400: invalid_request_error", status=400)
    t = FakeTransport(bad, reply(json.dumps(GOOD)), reply(json.dumps(GOOD)))
    p = provider(t)
    res = p.complete_json("judge", JUDGE_SCHEMA)
    assert res.value == GOOD
    assert "output_config" in t.calls[0]["body"] and "output_config" not in t.calls[1]["body"]
    assert p.structured_output_refused and p.structured_output_stats()["schemas_refused"] == 1
    # Later requests of the same run do not ask again.
    p.complete_json("judge", JUDGE_SCHEMA)
    assert "output_config" not in t.calls[2]["body"]


def test_a_400_that_is_not_about_the_schema_is_raised_and_changes_nothing():
    bad = TransportError("anthropic HTTP 400: prompt is too long", status=400)
    t = FakeTransport(bad, TransportError("anthropic HTTP 400: prompt is too long", status=400))
    p = provider(t)
    with pytest.raises(TransportError):
        p.complete_json("judge", JUDGE_SCHEMA)
    assert not p.structured_output_refused
    assert p.structured_output_stats()["schemas_refused"] == 0


def test_a_passing_failure_of_the_resend_is_retried_not_reported_as_the_400():
    """Codex P2 on PR #54: a 429 on the resend must keep its retryability."""
    bad = TransportError("anthropic HTTP 400: invalid_request_error", status=400)
    busy = TransportError("anthropic HTTP 429", status=429, retryable=True)
    t = FakeTransport(bad, busy, bad, reply(json.dumps(GOOD)))
    p = provider(t)
    res = p.complete_json("judge", JUDGE_SCHEMA)
    assert res.value == GOOD and len(t.calls) == 4
    assert p.structured_output_refused


def test_other_errors_are_not_sent_again_without_the_schema():
    t = FakeTransport(TransportError("anthropic HTTP 401", status=401))
    p = provider(t)
    with pytest.raises(TransportError):
        p.complete_json("judge", JUDGE_SCHEMA)
    assert len(t.calls) == 1


def test_schema_enforcement_failed_is_tried_again():
    t = FakeTransport(reply("", stop="schema_enforcement_failed"), reply(json.dumps(GOOD)))
    res = provider(t).complete_json("judge", JUDGE_SCHEMA)
    assert res.attempts == 2 and res.value == GOOD


def test_a_cut_off_reply_is_never_used_even_if_it_parses():
    """stop_reason max_tokens: the text can be valid JSON by accident."""
    t = FakeTransport(reply(json.dumps(GOOD), stop="max_tokens"), reply(json.dumps(GOOD)))
    res = provider(t).complete_json("judge", JUDGE_SCHEMA)
    assert res.attempts == 2


def test_it_can_be_turned_off_in_the_config():
    t = FakeTransport(reply(json.dumps(GOOD)))
    cfg = Config(mode="llm", structured_output=False)
    p = get_provider(cfg, env={"ANTHROPIC_API_KEY": FAKE_KEY}, transport=t)
    p.complete_json("judge", JUDGE_SCHEMA)
    assert "output_config" not in t.calls[0]["body"]
    t2 = FakeTransport(reply(json.dumps(GOOD)))
    p2 = get_provider(Config(mode="llm"), env={"ANTHROPIC_API_KEY": FAKE_KEY}, transport=t2)
    p2.complete_json("judge", JUDGE_SCHEMA)
    assert "output_config" in t2.calls[0]["body"]


# ------------------------------------------------------------- key trimming rules


def test_trim_keys_only_renames_to_a_declared_and_absent_property():
    schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
    }
    assert trim_keys({" a": "1", "b\n": "2"}, schema) == {"a": "1", "b": "2"}
    # Both spellings present: nothing is chosen for the model.
    both = {"a": "1", " a": "2"}
    assert trim_keys(both, schema) == both
    # Not a declared property: left alone, and the validator still refuses it.
    other = {" c": "1"}
    assert trim_keys(other, schema) == other
    assert validate_json(trim_keys(other, schema), schema)
    # Two keys that trim to the same name: left alone.
    two = {" a": "1", "a ": "2"}
    assert trim_keys(two, schema) == two


def test_trim_keys_reaches_nested_objects_and_leaves_values_alone():
    data = {"status": "UNKNOWN", "rationale": " keep my spaces ", "citations": [
        {" evidence_id": "e1", "line_start": 1, "line_end": 1, "quote": "  import x"}
    ]}  # fmt: skip
    out = trim_keys(data, JUDGE_SCHEMA)
    assert out["citations"][0] == {
        "evidence_id": "e1", "line_start": 1, "line_end": 1, "quote": "  import x"
    }  # fmt: skip
    assert out["rationale"] == " keep my spaces "


def test_trim_keys_does_nothing_where_extra_properties_are_allowed():
    schema = {"type": "object", "properties": {"a": {"type": "string"}}}
    data = {" a": "1"}
    assert trim_keys(data, schema) == data


# ---------------------------------- the paid run of 2027-01-01 (run 53123775477)
#
# The fix above was merged and one paid run was made. The API refused the *claims*
# schema ("Empty schema ({}) that accepts any JSON value is not supported", from
# ``"rule": {}``). The first version of the fallback then switched the feature off for
# every schema, so the judge replies were never held to their schema and the run was
# not valid again. The double below refuses a schema the way the API did.


class RefusesOpenSchemas:
    def __init__(self):
        self.calls: list[dict] = []

    def __call__(self, url, headers, body, timeout):
        self.calls.append(copy.deepcopy(body))
        fmt = body.get("output_config")
        if fmt is not None and _has_open_schema(fmt["format"]["schema"]):
            raise TransportError(
                'HTTP 400 from https://api.anthropic.com: {"type":"error","error":{"type":'
                '"invalid_request_error","message":"output_config.format.schema: Empty '
                "schema ({}) that accepts any JSON value is not supported. Please specify "
                'a concrete type."}}',
                status=400,
            )
        text = '{"claims": []}' if '"claims"' in body.get("system", "") else json.dumps(GOOD)
        return reply(text)


def _has_open_schema(node) -> bool:
    if node == {}:
        return True
    if isinstance(node, dict):
        return any(_has_open_schema(v) for k, v in node.items() if k != "enum")
    if isinstance(node, list):
        return any(_has_open_schema(v) for v in node)
    return False


def test_the_claims_schema_is_not_sent_because_the_api_refuses_it():
    from driftwarden.claims.structure import CLAIMS_SCHEMA

    assert api_schema(CLAIMS_SCHEMA) is None
    t = RefusesOpenSchemas()
    p = provider(t)
    p.complete_json("structure", CLAIMS_SCHEMA)
    assert len(t.calls) == 1 and "output_config" not in t.calls[0]


def test_the_judge_reply_is_held_to_its_schema_after_a_structuring_call():
    """The order of a real scan: claims first, then the judge. Before the correction the
    judge request carried no schema."""
    from driftwarden.claims.structure import CLAIMS_SCHEMA

    t = RefusesOpenSchemas()
    p = provider(t)
    p.complete_json("structure", CLAIMS_SCHEMA)
    p.complete_json("judge", JUDGE_SCHEMA)
    assert "output_config" in t.calls[-1]
    stats = p.structured_output_stats()
    assert stats["replies_held_to_schema"] == 1 and stats["replies_not_held_to_schema"] == 1
    assert stats["schemas_refused"] == 0


def test_a_refused_schema_does_not_switch_the_others_off():
    open_schema = {
        "type": "object",
        "properties": {"a": {"type": "array", "items": {"type": "string"}}},
    }
    refused = TransportError("anthropic HTTP 400: schema not supported", status=400)
    t = FakeTransport(
        refused, reply('{"a": []}'),  # first schema: refused, resent without
        reply(json.dumps(GOOD)),  # judge schema: sent and accepted
        reply('{"a": []}'),  # first schema again: not sent a second time
    )  # fmt: skip
    p = provider(t)
    p.complete_json("x", open_schema)
    p.complete_json("judge", JUDGE_SCHEMA)
    p.complete_json("x", open_schema)
    sent = ["output_config" in c["body"] for c in t.calls]
    assert sent == [True, False, True, False]
    stats = p.structured_output_stats()
    assert stats["schemas_refused"] == 1 and len(stats["refusal_reasons"]) == 1
    assert stats["replies_held_to_schema"] == 1 and stats["replies_not_held_to_schema"] == 2
    assert stats["enabled"] is True


def test_the_sent_judge_schema_names_the_type_of_its_enum():
    sent = api_schema(JUDGE_SCHEMA)
    assert sent["properties"]["status"]["type"] == "string"
    assert sent["properties"]["status"]["enum"] == JUDGE_SCHEMA["properties"]["status"]["enum"]
    assert not _has_open_schema(sent)


def test_the_probe_reports_each_schema(capsys, monkeypatch):
    import bench.probe_schemas as probe_mod
    import bench.run as bench_run

    t = RefusesOpenSchemas()
    p = provider(t)
    result = probe_mod.probe(p)
    assert result["judge"]["result"] == "accepted"
    assert result["claims"]["result"] == "not sent"
    assert result["polish"]["result"] in {"accepted", "not sent"}
    assert len(t.calls) == 3  # one call per schema, no retries

    monkeypatch.setattr(bench_run, "llm_provider", lambda *a, **k: provider(RefusesOpenSchemas()))
    assert probe_mod.main([]) == 0
    assert "judge: accepted" in capsys.readouterr().out


def test_the_probe_says_refused_and_exits_1_when_the_judge_schema_is_refused(capsys, monkeypatch):
    import bench.probe_schemas as probe_mod
    import bench.run as bench_run

    class RefusesAll:
        def __call__(self, url, headers, body, timeout):
            if "output_config" in body:
                raise TransportError("anthropic HTTP 400: no", status=400)
            return reply(json.dumps(GOOD))

    monkeypatch.setattr(bench_run, "llm_provider", lambda *a, **k: provider(RefusesAll()))
    assert probe_mod.main([]) == 1
    assert "judge: refused" in capsys.readouterr().out


def test_the_probe_exits_2_without_a_key(capsys, monkeypatch):
    import bench.probe_schemas as probe_mod

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert probe_mod.main([]) == 2
