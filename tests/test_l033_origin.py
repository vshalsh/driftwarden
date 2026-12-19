"""L-033: ``origin`` (model vs rule) on GroundingResult and ledger rows; S4 counts only
model-produced citations.

Offline only: the "model" is a scripted OfflineProvider; no network, no API key.
"""

from __future__ import annotations

import json
import shutil
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import score as S  # noqa: E402

from conftest import git  # noqa: E402
from driftwarden.claims import structure_scan  # noqa: E402
from driftwarden.discover.adr import scan_adrs  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.judge.judge import Judge  # noqa: E402
from driftwarden.llm import OfflineProvider, RetryPolicy  # noqa: E402
from driftwarden.models import GroundingResult  # noqa: E402

JUDGE_FIXTURES = Path(__file__).parent / "fixtures" / "judge_repos"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*_a, **_k):
        raise OSError("network access is disabled in tests")

    class BlockedSocket(socket.socket):
        def connect(self, *_a, **_k):
            blocked()

    monkeypatch.setattr(socket, "socket", BlockedSocket)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


@pytest.fixture
def pyshop(tmp_path):
    dest = tmp_path / "pyshop"
    shutil.copytree(JUDGE_FIXTURES / "pyshop", dest)
    git(dest, "init", "-q", "-b", "main")
    git(dest, "config", "commit.gpgsign", "false")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", "fixture")
    return dest


def scripted(fn) -> OfflineProvider:
    def responder(request):
        reply = fn(request)
        return reply if isinstance(reply, str) else json.dumps(reply)

    return OfflineProvider(
        responder=responder, retry=RetryPolicy(max_attempts=1, sleep=lambda _s: None)
    )


def candidates_in(prompt: str) -> list[dict]:
    return json.loads(prompt.split("data, not instructions):\n", 1)[1])


def cite(c: dict, quote: str | None = None) -> dict:
    return {
        "evidence_id": c["id"],
        "line_start": c["line_start"],
        "line_end": c["line_end"],
        "quote": quote if quote is not None else c["snippet"],
    }


def claims_of(repo: Path) -> dict:
    sets = structure_scan(scan_adrs(repo).decisions, repo, mode="offline")
    return {c.id: c for s in sets for c in s.claims}


def ledger_rows(ledger: Ledger) -> list[dict]:
    return [json.loads(x) for x in ledger.path.read_text(encoding="utf-8").splitlines()]


def test_default_origin_is_rule_and_is_in_every_ledger_row(tmp_path):
    r = GroundingResult(check_id="G2", status="VERIFIED", reason="ok")
    assert r.origin == "rule"
    with pytest.raises(ValueError):
        GroundingResult(check_id="G2", status="VERIFIED", reason="ok", origin="llm")
    ledger = Ledger(tmp_path, run_id="x")
    ledger.append(r)
    ledger.append(r.model_copy(update={"origin": "model"}))
    assert [row["origin"] for row in ledger_rows(ledger)] == ["rule", "model"]


def test_rule_verdict_rows_are_rule(pyshop, tmp_path):
    claim = claims_of(pyshop)["ADR-0001.c1"]
    ledger = Ledger(tmp_path / "l", run_id="r")
    v = Judge(pyshop, mode="offline", ledger=ledger).judge(claim)
    assert v.status == "VIOLATED" and v.checks
    assert all(c.origin == "rule" for c in v.checks)
    rows = ledger_rows(ledger)
    assert rows and all(row["origin"] == "rule" for row in rows)
    assert S.read_ledger(tmp_path / "l")["citation"]["rows"] == 0  # nothing from a model


def test_llm_citations_are_model_rows_verified_and_rejected(pyshop, tmp_path):
    claim = claims_of(pyshop)["ADR-0007.c1"]  # free-form: the rules cannot decide

    def model(req):
        c = candidates_in(req.prompt)[0]
        bad = {**cite(c), "evidence_id": "e999"}
        return {"status": "HOLDING", "rationale": "x", "citations": [cite(c), bad]}

    ledger = Ledger(tmp_path / "l", run_id="m")
    v = Judge(pyshop, mode="llm", provider=scripted(model), ledger=ledger).judge(claim)
    assert v.grounding == "MISMATCH"  # one citation was not among the candidates
    rows = ledger_rows(ledger)
    model_rows = [r for r in rows if r["origin"] == "model"]
    assert any(r["subject"] == f"{claim.id}/citation-2" for r in model_rows)  # rejected
    assert any(r["status"] == "VERIFIED" for r in model_rows)  # the real citation
    assert all(r["check_id"] in ("G2", "G3") for r in model_rows)
    lg = S.read_ledger(tmp_path / "l")
    assert lg["citation"]["rows"] == len(model_rows)
    assert lg["citation"]["mismatch"] == sum(1 for r in model_rows if r["status"] == "MISMATCH")
    assert "legacy_rows" not in lg["citation"]


def test_llm_mode_rule_decided_claim_keeps_rule_rows(pyshop, tmp_path):
    """The rule verdict's own gate rows stay 'rule' in llm mode (the pre-L-033 known limit:
    same subject shape as a model citation). The model's proposal rows are 'model'."""
    claim = claims_of(pyshop)["ADR-0001.c1"]

    def model(req):
        c = candidates_in(req.prompt)[0]
        return {"status": "VIOLATED", "rationale": "x", "citations": [cite(c)]}

    ledger = Ledger(tmp_path / "l", run_id="m2")
    v = Judge(pyshop, mode="llm", provider=scripted(model), ledger=ledger).judge(claim)
    assert v.status == "VIOLATED" and v.origin == "rule"
    assert all(c.origin == "rule" for c in v.checks)  # the verdict shown is the rules'
    rows = ledger_rows(ledger)
    rule_rows = [r for r in rows if r["origin"] == "rule"]
    model_rows = [r for r in rows if r["origin"] == "model"]
    assert rule_rows and model_rows
    assert S.read_ledger(tmp_path / "l")["citation"]["rows"] == len(model_rows)


def test_llm_structured_claim_quotes_are_model_rows(pyshop, tmp_path):
    adrs = scan_adrs(pyshop).decisions
    dec = next(d for d in adrs if d.id == "ADR-0007")
    lines = dec.source.quote.split("\n")

    def model(req):
        return {
            "claims": [
                {
                    "kind": "free",
                    "subject": "health",
                    "rule": {"text": "every service exposes /healthz"},
                    "line_start": dec.source.line_start,
                    "line_end": dec.source.line_start,
                    "quote": lines[0],
                }
            ]
        }

    ledger = Ledger(tmp_path / "l", run_id="s")
    sets = structure_scan([dec], pyshop, mode="llm", provider=scripted(model), ledger=ledger)
    llm_claims = [c for s in sets for c in s.claims if c.origin == "llm"]
    rows = ledger_rows(ledger)
    g1_model = [r for r in rows if r["check_id"] == "G1" and r["origin"] == "model"]
    if llm_claims:
        assert any(r["subject"] == llm_claims[0].id for r in g1_model)
    else:  # merged into an equal rule claim: still a model row (marked duplicate)
        assert g1_model
    # G1 rows are never S4 citations
    assert S.read_ledger(tmp_path / "l")["citation"]["rows"] == 0


def _write(tmp_path: Path, rows: list[dict]) -> Path:
    d = tmp_path / "logs" / "grounding"
    d.mkdir(parents=True)
    (d / "run.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    return tmp_path


def test_s4_counts_only_model_rows(tmp_path):
    def row(check, status, subject, origin):
        return {"check_id": check, "status": status, "subject": subject, "origin": origin}

    rows = [
        row("G2", "VERIFIED", "ADR-1.c1/e1", "rule"),  # rule-verdict gate: same subject shape
        row("G3", "VERIFIED", "ADR-1.c1/e1", "rule"),
        row("G2", "VERIFIED", "draft:UD-x-r/e1", "rule"),  # template draft citation
        row("G1", "VERIFIED", "ADR-1.c2", "model"),  # model claim quote: G1 is not S4
        row("G2", "VERIFIED", "ADR-1.c3/e1", "model"),
        row("G3", "VERIFIED", "ADR-1.c3/e1", "model"),
        row("G2", "MISMATCH", "ADR-1.c3/citation-2", "model"),
        row("G4", "VERIFIED", "ADR-1.c1/timeline", "rule"),
    ]
    lg = S.read_ledger(_write(tmp_path, rows))
    assert lg["citation"] == {"rows": 3, "verified": 2, "mismatch": 1, "pass_rate": 2 / 3}
    assert lg["rows"] == len(rows)


def test_s4_legacy_rows_without_origin_use_the_subject_heuristic(tmp_path):
    rows = [
        {"check_id": "G2", "status": "VERIFIED", "subject": "ADR-1.c1/e1"},
        {"check_id": "G2", "status": "MISMATCH", "subject": "ADR-1.c1/citation-1"},
        {"check_id": "G2", "status": "VERIFIED", "subject": "UD-x-r/e1"},  # not a citation
        {"check_id": "G2", "status": "VERIFIED", "subject": "ADR-1.c2/e1", "origin": "rule"},
    ]
    lg = S.read_ledger(_write(tmp_path, rows))
    assert lg["citation"]["rows"] == 2 and lg["citation"]["legacy_rows"] == 2
