"""Ask the provider, with one small call per reply schema, whether it accepts the schema.

    python -m bench.probe_schemas [--provider anthropic] [--model M] [--out probe.json]

DriftWarden asks a model for three kinds of JSON reply: structured claims, a judge
verdict and a polished ADR draft. With the Anthropic provider each request also carries
the reply's JSON Schema, so the API holds the reply to it (L-048). The API accepts only a
subset of JSON Schema, and a full llm-mode run costs real money, so this sends three
small requests first and reports, per schema, one of:

* ``accepted``  the API took the schema and answered;
* ``refused``   the API answered HTTP 400 to the schema and the request went through
                without it (the reason is printed);
* ``not sent``  DriftWarden does not send this schema (the API cannot hold a reply to it);
* ``error``     the call failed for another reason.

Exit code 0 when the judge schema is accepted (the one the held-out runs failed on),
1 otherwise, 2 when there is no provider key. It spends provider credit: three calls,
a few cents.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from driftwarden.claims.structure import CLAIMS_SCHEMA
from driftwarden.judge.judge import JUDGE_SCHEMA
from driftwarden.llm.base import LLMError, LLMRequest
from driftwarden.undocumented.draft import POLISH_SCHEMA

SCHEMAS: dict[str, dict[str, Any]] = {
    "judge": JUDGE_SCHEMA,
    "claims": CLAIMS_SCHEMA,
    "polish": POLISH_SCHEMA,
}
PROMPT = "This is a connection test. Reply with the smallest value the format allows."
MAX_TOKENS = 2000


def probe(provider: Any) -> dict[str, dict[str, Any]]:
    """One ``_send`` per schema. Never raises for a provider error."""
    out: dict[str, dict[str, Any]] = {}
    for name, schema in SCHEMAS.items():
        request = LLMRequest(
            prompt=PROMPT, max_tokens=MAX_TOKENS, json_schema=schema, purpose=f"probe:{name}"
        )
        before = provider.structured_output_stats()
        try:
            response = provider._send(request)
        except LLMError as exc:
            out[name] = {"result": "error", "reason": provider._redact(str(exc))[:300]}
            continue
        after = provider.structured_output_stats()
        if after["replies_held_to_schema"] > before["replies_held_to_schema"]:
            out[name] = {"result": "accepted", "stop_reason": response.stop_reason}
        elif after["schemas_refused"] > before["schemas_refused"]:
            out[name] = {"result": "refused", "reason": after["refusal_reasons"][-1]}
        else:
            out[name] = {"result": "not sent"}
        out[name]["input_tokens"] = response.usage.input_tokens
        out[name]["output_tokens"] = response.usage.output_tokens
    return out


def main(argv: list[str] | None = None) -> int:
    from bench.run import llm_provider

    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--provider", default="anthropic")
    ap.add_argument("--model", default=None)
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    try:
        provider = llm_provider(a.provider, a.model, a.base_url)
    except SystemExit as exc:  # no key, bad settings: say so, exit 2
        print(f"probe: {exc}", file=sys.stderr)
        return 2
    if not callable(getattr(provider, "structured_output_stats", None)):
        print("probe: this provider does not send reply schemas; nothing to check.")
        return 1
    result = probe(provider)
    for name, row in result.items():
        extra = f" ({row['reason']})" if "reason" in row else ""
        print(f"{name}: {row['result']}{extra}")
    doc = {
        "model": provider.model,
        "schemas": result,
        "input_tokens": sum(r.get("input_tokens", 0) for r in result.values()),
        "output_tokens": sum(r.get("output_tokens", 0) for r in result.values()),
    }
    print(f"tokens: {doc['input_tokens']} in, {doc['output_tokens']} out")
    if a.out:
        Path(a.out).write_text(json.dumps(doc, indent=1, default=str) + "\n", encoding="utf-8")
    return 0 if result["judge"]["result"] == "accepted" else 1


if __name__ == "__main__":
    sys.exit(main())
