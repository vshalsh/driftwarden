"""L-043: the benchmark runner can run the pipeline in llm mode (S2 with a model, S4).

The model here is scripted (no network, no key): it proposes no claims and answers every
judge call with UNKNOWN and no citations, so the rule verdicts stand. The point is the
wiring: mode and provider reach ``run_scan``, the run is labelled llm, the run's own
ledgers feed the S4 row, and a missing key is an error, never a silent offline run.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bench import run as bench_run  # noqa: E402

from driftwarden.llm.offline import OfflineProvider  # noqa: E402

REPO = "datahub"


class _Scripted(OfflineProvider):
    offline = False
    name = "scripted"


def _responder(calls: list[str]):
    def responder(req):
        calls.append(req.purpose or "")
        if (req.purpose or "").startswith("claims:"):
            return json.dumps({"claims": []})
        return json.dumps({"status": "UNKNOWN", "rationale": "not decided", "citations": []})

    return responder


@pytest.fixture(scope="module")
def llm_run(tmp_path_factory):
    out = tmp_path_factory.mktemp("l043")
    calls: list[str] = []
    res = bench_run.run(
        out,
        repos=[REPO],
        mode="llm",
        provider=_Scripted(responder=_responder(calls)),
        compare_library=False,
    )
    return res, out, calls


def test_llm_run_is_labelled_and_reaches_the_model(llm_run):
    res, out, calls = llm_run
    assert res["meta"] == {"mode": "llm", "predictor": "pipeline"}
    assert res["pipeline"]["mode"] == "llm"
    assert res["pipeline"]["per_repo"][REPO]["mode"] == "llm"
    assert any(c.startswith("claims:") for c in calls)
    name = bench_run.default_name("pipeline", "llm")
    assert name.endswith("-pipeline-llm")
    md = (out / f"{name}.md").read_text(encoding="utf-8")
    assert "## Pipeline run (run_scan, llm)" in md


def test_llm_run_scores_s4_from_its_own_ledgers(llm_run):
    res, _, _ = llm_run
    s4 = res["thresholds"]["S4"]
    # The run's ledgers were read without --ledger-dir. The scripted model cites nothing,
    # so there are 0 model rows: below the 200-row minimum, which is a FAIL, not a pass.
    assert res["grounding"]["ledger"] is not None
    assert s4["ledger_rows"] == 0 and s4["pass"] is False


def test_rule_verdicts_stand_when_the_model_adds_nothing(llm_run):
    res, _, _ = llm_run
    ov = res["violated"]["overall"]
    assert ov["fp"] == 0 and ov["tp"] > 0


def test_llm_mode_needs_a_provider_and_the_pipeline():
    with pytest.raises(ValueError, match="needs a provider"):
        bench_run.run("unused", repos=[REPO], mode="llm")
    with pytest.raises(ValueError, match="pipeline predictor"):
        bench_run.run("unused", repos=[REPO], mode="llm", predictor="library", provider=object())
    with pytest.raises(ValueError, match="unknown mode"):
        bench_run.run("unused", repos=[REPO], mode="auto")


def test_cli_llm_without_a_key_is_an_error_not_an_offline_run(monkeypatch, tmp_path):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(SystemExit) as exc:
        bench_run.main(["--mode", "llm", "--repo", REPO, "--out", str(tmp_path)])
    assert "needs a usable provider" in str(exc.value) and "ANTHROPIC_API_KEY" in str(exc.value)
    assert not list(tmp_path.iterdir())
