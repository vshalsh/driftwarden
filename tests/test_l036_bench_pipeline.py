"""L-036: the benchmark runs the real product (``run_scan``), offline, on the corpus.

Runs ``python -m bench.run --predictor pipeline`` (through ``bench.run.main``) on the two
smallest corpus repos, with the network and every API key removed, and checks the result
files, determinism, S3 and that the pipeline agrees with the library predictor.
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bench import run as bench_run  # noqa: E402
from bench.build_corpus import build_corpus  # noqa: E402
from bench.score import score  # noqa: E402

from driftwarden.models import Verdict  # noqa: E402

SMALL = ["cloudbase", "datahub"]  # fewest commits in the corpus (16 each)


@pytest.fixture
def offline(monkeypatch):
    """No API key in the environment and no outbound connection possible."""
    for k in (
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "DRIFTWARDEN_API_KEY",
        "DRIFTWARDEN_PROVIDER",
    ):
        monkeypatch.delenv(k, raising=False)

    def refuse(*a, **kw):
        raise AssertionError("the benchmark must not use the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture(scope="module")
def two_runs(tmp_path_factory):
    out1 = tmp_path_factory.mktemp("res1")
    out2 = tmp_path_factory.mktemp("res2")
    mp = pytest.MonkeyPatch()
    try:
        for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
            mp.delenv(k, raising=False)

        def refuse(*a, **kw):
            raise AssertionError("the benchmark must not use the network")

        mp.setattr(socket.socket, "connect", refuse)
        mp.setattr(socket, "create_connection", refuse)
        argv = ["--predictor", "pipeline", "--name", "t-pipeline"]
        for r in SMALL:
            argv += ["--repo", r]
        rc1 = bench_run.main([*argv, "--out", str(out1)])
        rc2 = bench_run.main([*argv, "--out", str(out2)])
    finally:
        mp.undo()
    return rc1, rc2, out1, out2


def test_cli_entry_writes_results(two_runs):
    rc1, rc2, out1, _ = two_runs
    assert rc1 == 0 and rc2 == 0
    for suffix in (".json", ".md", ".timing.json"):
        assert (out1 / f"t-pipeline{suffix}").is_file()
    res = json.loads((out1 / "t-pipeline.json").read_text(encoding="utf-8"))
    assert res["meta"] == {"mode": "offline", "predictor": "pipeline"}
    assert sorted(res["pipeline"]["per_repo"]) == SMALL
    md = (out1 / "t-pipeline.md").read_text(encoding="utf-8")
    assert "## Pipeline run (run_scan, offline)" in md and "| **all** |" in md
    timing = json.loads((out1 / "t-pipeline.timing.json").read_text(encoding="utf-8"))
    assert sorted(timing["seconds_per_repo"]) == SMALL
    assert all(v > 0 for v in timing["seconds_per_repo"].values())


def test_result_is_deterministic(two_runs):
    _, _, out1, out2 = two_runs
    for f in ("t-pipeline.json", "t-pipeline.md"):
        assert (out1 / f).read_bytes() == (out2 / f).read_bytes(), f
    assert "seconds" not in (out1 / "t-pipeline.json").read_text(encoding="utf-8")


def test_scores_and_s3_on_small_repos(two_runs):
    res = json.loads((two_runs[2] / "t-pipeline.json").read_text(encoding="utf-8"))
    ov = res["violated"]["overall"]
    # cloudbase ADR-0012 is VIOLATED in a phrasing the offline rules do not decide: the
    # pipeline fails closed (UNKNOWN), a miss, never a false VIOLATED.
    assert (ov["tp"], ov["fp"], ov["fn"]) == (7, 0, 1)
    p = res["pipeline"]
    assert p["S3"]["pass"] is True
    assert p["S3"]["shown_findings"] == p["S3"]["verified"] > 0
    assert p["S3"]["silently_dropped"] == 0
    assert p["S4_inputs"]["model_citation_rows"] == 0 and p["S4_inputs"]["pass"] is None
    for s in p["per_repo"].values():
        assert s["mode"] == "offline"
        assert sum(s["claims_by_status"].values()) == s["claims_judged"]
        assert s["ledger"]["rows"] > 0
    assert p["vs_library"] == []  # same merged status for every decision


def test_could_not_verify_verdict_is_never_violated_and_never_dropped(tmp_path, offline):
    """A Could-not-verify verdict (citation failed the gate, status UNKNOWN) is scored as not
    VIOLATED, and the S3 check notices one that is missing from could_not_verify."""
    truths = build_corpus(tmp_path, ["datahub"])
    report = bench_run.scan_repo(tmp_path / "datahub", tmp_path / "ledgers")
    stats = bench_run.pipeline_stats(report, tmp_path / "datahub")
    assert stats["shown_findings"] == stats["shown_findings_verified"]

    # Turn every VIOLATED verdict into a Could-not-verify one, as the gate would.
    for cr in report.claims:
        v = cr.verdict
        if v is not None and v.status == "VIOLATED":
            cr.verdict = Verdict(
                claim_id=v.claim_id,
                status="UNKNOWN",
                grounding="MISMATCH",
                reasons=["G2: quote not found"],
                proposed_status="VIOLATED",
                evidence=list(v.evidence),
                commit=v.commit,
            )
    preds = bench_run.report_to_predictions(report.model_dump(mode="json"), "datahub")
    res = score(truths, preds)
    assert res["violated"]["overall"]["tp"] == 0 and res["violated"]["overall"]["fp"] == 0
    stats = bench_run.pipeline_stats(report, tmp_path / "datahub")
    assert stats["claims_by_status"]["COULD_NOT_VERIFY"] >= 1
    # the doctored verdicts were not added to could_not_verify: the check must notice
    assert stats["could_not_verify"]["silently_dropped"]


def test_shown_finding_with_a_stale_citation_fails_s3(tmp_path, offline):
    """S3 re-verifies every cited location itself: a VIOLATED verdict whose quote no longer
    matches the file is counted as a shown finding that is not VERIFIED."""
    build_corpus(tmp_path, ["datahub"])
    report = bench_run.scan_repo(tmp_path / "datahub", tmp_path / "ledgers")
    cr = next(c for c in report.claims if c.verdict and c.verdict.status == "VIOLATED")
    ev = cr.verdict.evidence[0]
    bad = ev.model_copy(update={"ref": ev.ref.model_copy(update={"quote": "not in the file"})})
    cr.verdict = cr.verdict.model_copy(update={"evidence": [bad, *cr.verdict.evidence[1:]]})
    stats = bench_run.pipeline_stats(report, tmp_path / "datahub")
    assert stats["shown_findings_verified"] == stats["shown_findings"] - 1
    assert any(f.startswith(cr.claim.id) for f in stats["shown_findings_failures"])
    s = bench_run.summarise_pipeline({"datahub": stats}, None)
    assert s["S3"]["pass"] is False


def test_scan_alias_and_unknown_predictor(tmp_path):
    with pytest.raises(ValueError, match="unknown predictor"):
        bench_run.run(tmp_path, predictor="nope", repos=["datahub"])
    assert bench_run.default_name("pipeline").endswith("-pipeline")
