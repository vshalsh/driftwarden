"""L-046: a model HOLDING on a restriction whose allowed place or set nobody located.

Found by the first llm-mode benchmark run (2026-12-31, claude-opus-5-5): two decisions
whose truth is UNKNOWN were reported HOLDING.

* ledgerboot ADR-0010 "Redis is only used for rate limiting." The model structured it
  as boundary(target Redis, allowed_in "rate limiting"). "rate limiting" is a purpose,
  not a place in the repository, so the rules could not decide; the model then cited the
  Redis import in ``limits/RateLimiter`` and said HOLDING, three runs out of three.
* megamono ADR-0012 "Kafka is used for order events only." The model structured it as
  only("order events", category "events published to Kafka"); one judge run in three
  said HOLDING from the Kafka import in the orders service.

A cited line can show that something exists. It cannot show that nothing exists outside
a place or a set of things that no deterministic code located. So such a HOLDING stays
UNKNOWN with the model's status in ``proposed_status``; a cited violation is still the
model's to report.

The model here is scripted (no network, no key) and replays what the real model said.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from driftwarden.config import Config
from driftwarden.grounding.ledger import Ledger
from driftwarden.judge import Judge
from driftwarden.llm import OfflineProvider, RetryPolicy
from driftwarden.models import WORKTREE, Claim, Provenance
from driftwarden.pipeline import run_scan


def _git(repo: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "T",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "T",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)


@pytest.fixture
def make_repo(tmp_path):
    n = [0]

    def build(files: dict[str, str]) -> Path:
        n[0] += 1
        repo = tmp_path / f"r{n[0]}"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "config", "commit.gpgsign", "false")
        for rel, text in files.items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "c")
        return repo

    return build


def claim(kind: str, rule: dict, quote: str = "text") -> Claim:
    return Claim(
        id="T.c1",
        kind=kind,  # type: ignore[arg-type]
        subject="x",
        rule=rule,
        source=Provenance(
            path="docs/adr/0001-x.md", line_start=1, line_end=1, commit=WORKTREE, quote=quote
        ),
        decision_id="T",
        origin="llm",
    )


def _judge_reply(request, status: str) -> str:
    cands = json.loads(request.prompt.split("data, not instructions):\n", 1)[1])
    cites = [
        {
            "evidence_id": c["id"],
            "line_start": c["line_start"],
            "line_end": c["line_end"],
            "quote": c["snippet"],
        }
        for c in cands[:1]
    ]
    return json.dumps({"status": status, "rationale": "model says so", "citations": cites})


class _Scripted(OfflineProvider):
    offline = False
    name = "scripted"


def _fake(status: str) -> OfflineProvider:
    return OfflineProvider(
        responder=lambda request: _judge_reply(request, status),
        retry=RetryPolicy(max_attempts=1, sleep=lambda _s: None),
    )


REDIS = {"limits/rate_limiter.py": "import redis\n", "app/a.py": "import os\n"}
KAFKA = {
    "services/orders/events.py": "from kafka import KafkaProducer\n",
    "app/a.py": "import os\n",
}

# name -> (files, kind, rule): the rules cannot locate what the restriction allows.
UNLOCATED = {
    "ledgerboot-0010 allowed_in is a purpose": (
        REDIS,
        "boundary",
        {"target": ["Redis"], "allowed_in": ["rate limiting"]},
    ),
    "megamono-0012 only-members are a purpose": (
        KAFKA,
        "only",
        {"only": ["order events"], "category": "events published to Kafka"},
    ),
    "allowed_in partly unlocated": (
        REDIS,
        "boundary",
        {"target": ["Redis"], "allowed_in": ["limits/", "the hot path"]},
    ),
    "forbid scope is not a place": (
        REDIS,
        "forbid",
        {"forbid": ["Redis"], "scope": ["the checkout flow"]},
    ),
}


@pytest.mark.parametrize("name", sorted(UNLOCATED))
def test_model_holding_on_an_unlocated_restriction_stays_unknown(make_repo, name):
    files, kind, rule = UNLOCATED[name]
    repo = make_repo(files)
    c = claim(kind, rule)
    assert Judge(repo, mode="offline").judge(c).status == "UNKNOWN"
    v = Judge(repo, mode="llm", provider=_fake("HOLDING")).judge(c)
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert v.proposed_status == "HOLDING"
    assert "not located" in v.rationale
    assert v.grounding == "VERIFIED", v.reasons


@pytest.mark.parametrize("name", sorted(UNLOCATED))
def test_model_may_still_report_a_cited_violation_there(make_repo, name):
    """Not over-blocked: one cited line can show a violation, so the model's VIOLATED on
    the same claims is still accepted (as before L-046)."""
    files, kind, rule = UNLOCATED[name]
    repo = make_repo(files)
    v = Judge(repo, mode="llm", provider=_fake("VIOLATED")).judge(claim(kind, rule))
    assert v.status == "VIOLATED", (v.status, v.rationale)
    assert v.origin == "llm"


def test_model_holding_is_still_accepted_where_nothing_is_unlocated(make_repo):
    """Not over-blocked: free-form claims and 'go through' boundaries are still the
    model's to decide (L-026, D-L025-4)."""
    repo = make_repo({"app/a.py": "import requests\n"})
    for kind, rule in (
        ("free", {"text": "Outbound HTTP uses requests."}),
        ("boundary", {"target": ["requests"], "via": ["the gateway"]}),
    ):
        v = Judge(repo, mode="llm", provider=_fake("HOLDING")).judge(claim(kind, rule))
        assert v.status == "HOLDING", (kind, v.status, v.rationale)


ADR = """# 10. Redis for rate limiting

## Status

Accepted

## Decision

Redis is only used for rate limiting.
"""


def test_whole_pipeline_replaying_the_real_model_reports_unknown(make_repo, tmp_path):
    """The ledgerboot ADR-0010 case end to end: the scripted model returns the claim the
    real model returned and says HOLDING in every consistency run."""
    repo = make_repo({**REDIS, "docs/adr/0010-redis-for-rate-limiting.md": ADR})
    line = ADR.splitlines().index("Redis is only used for rate limiting.") + 1

    def responder(request):
        if (request.purpose or "").startswith("claims:"):
            return json.dumps(
                {
                    "claims": [
                        {
                            "kind": "boundary",
                            "subject": "redis",
                            "rule": {"target": ["Redis"], "allowed_in": ["rate limiting"]},
                            "quote": "Redis is only used for rate limiting.",
                            "line_start": line,
                            "line_end": line,
                        }
                    ]
                }
            )
        return _judge_reply(request, "HOLDING")

    report = run_scan(
        repo,
        config=Config(mode="llm"),
        mode="llm",
        provider=_Scripted(
            responder=responder, retry=RetryPolicy(max_attempts=1, sleep=lambda _s: None)
        ),
        ledger=Ledger(tmp_path / "ledger", run_id="l046"),
        timeline=False,
    )
    data = report.model_dump(mode="json")
    (row,) = [c for c in data["claims"] if c["claim"]["decision_id"] == "ADR-0010"]
    assert row["claim"]["origin"] == "llm"
    assert row["verdict"]["status"] == "UNKNOWN", row["verdict"]["rationale"]
    assert row["verdict"]["proposed_status"] == "HOLDING"


# ------------------------------------------------------------- held-out set v3 in llm mode


def _sys3():
    import sys

    sys.path.insert(0, str(Path(__file__).parent))
    import test_l031_system3 as s3

    return s3


def _no_claims_unknown(request):
    if (request.purpose or "").startswith("claims:"):
        return json.dumps({"claims": []})
    return json.dumps({"status": "UNKNOWN", "rationale": "not decided", "citations": []})


def _statuses(res):
    return [
        (r["i"], label, x["kind"], x["status"])
        for r in res["rows"]
        for label in ("viol", "clean")
        for x in r[label]
    ]


def test_heldout_v3_runs_in_llm_mode_and_labels_the_run():
    """A model that adds nothing leaves the rule results as they are; the run is labelled
    llm and valid, and the model was asked for claims."""
    s3 = _sys3()
    calls: list[str] = []

    def responder(request):
        calls.append(request.purpose or "")
        return _no_claims_unknown(request)

    retry = RetryPolicy(max_attempts=1, sleep=lambda _s: None)
    off = s3.evaluate(only=(0, 3))
    llm = s3.evaluate(only=(0, 3), mode="llm", provider=_Scripted(responder=responder, retry=retry))
    assert off["mode"] == "offline" and "llm" not in off
    assert llm["mode"] == "llm" and llm["llm"]["valid"] is True
    assert any(c.startswith("claims:") for c in calls)
    assert _statuses(llm) == _statuses(off)
    assert "mode=llm" in s3.report(llm)


def test_heldout_v3_llm_run_with_failed_model_calls_is_not_valid():
    s3 = _sys3()

    def responder(request):
        return "not json"

    retry = RetryPolicy(max_attempts=1, sleep=lambda _s: None)
    res = s3.evaluate(only=(0, 2), mode="llm", provider=_Scripted(responder=responder, retry=retry))
    assert res["llm"]["failed_model_calls"] > 0
    assert res["llm"]["valid"] is False
    assert len(res["llm"]["failures"]) == res["llm"]["failed_model_calls"]
    assert all(f["repo"] and f["adr"] and f["reason"] for f in res["llm"]["failures"])
    assert "NOT a valid llm-mode measurement" in s3.report(res)


def test_heldout_v3_llm_mode_refuses_to_run_without_a_model():
    s3 = _sys3()
    with pytest.raises(ValueError, match="needs a non-offline provider"):
        s3.evaluate(only=(0, 1), mode="llm", provider=OfflineProvider())
    with pytest.raises(ValueError, match="needs a non-offline provider"):
        s3.evaluate(only=(0, 1), mode="llm")


def test_heldout_v3_llm_mode_repeats_a_decision_whose_model_call_failed():
    """One failed call does not spoil the run: that decision is judged again from the
    start, the repeat is listed, and the run is valid when the repeat has no failure."""
    s3 = _sys3()
    seen: list[str] = []

    def responder(request):
        seen.append(request.purpose or "")
        if len(seen) == 1:
            return "not json"
        return _no_claims_unknown(request)

    retry = RetryPolicy(max_attempts=1, sleep=lambda _s: None)
    res = s3.evaluate(only=(0, 2), mode="llm", provider=_Scripted(responder=responder, retry=retry))
    assert res["llm"]["valid"] is True
    assert res["llm"]["decisions_repeated"] == 1
    assert len(res["llm"]["failures_before_repeat"]) == 1
    assert "repeated:" in s3.report(res)
