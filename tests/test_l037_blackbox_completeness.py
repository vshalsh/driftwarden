"""L-037: fixes for the black-box RC findings S1-1, S2-1, S2-5 and S2-7.

* S1-1 (Sev-1): a file that could hold evidence but was not read (over the 2 MiB parse
  limit, an unparsed manifest) never leaves a claim HOLDING: the would-be HOLDING is
  UNKNOWN "evidence incomplete" naming the files, VIOLATED / DRIFTING found in the files
  that were read stand, and the files are listed in the terminal, Markdown, PR comment
  and HTML, not only in JSON notes.
* S2-1: a capped evidence list states the true number found, in every reporter.
* S2-5: the ADR quote a reporter displays for a claim must match the claim's own
  VERIFIED G1 record; an edited quote is *Could not verify* (check G1, exit 3).
* S2-7: front matter that is not valid YAML makes the status unknown (never guessed),
  with a note; the decision is not judged.

Offline only: no network, no key.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent))

from conftest import git  # noqa: E402
from driftwarden.cli import app  # noqa: E402
from driftwarden.config import Config  # noqa: E402
from driftwarden.discover.adr import parse_adr  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.index.files import MAX_PARSE_BYTES  # noqa: E402
from driftwarden.judge import Judge  # noqa: E402
from driftwarden.judge.consistency import ConsistencyRunner  # noqa: E402
from driftwarden.llm import OfflineProvider, RetryPolicy  # noqa: E402
from driftwarden.models import WORKTREE, Claim, Provenance  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402
from driftwarden.report import (  # noqa: E402
    render_html,
    render_json,
    render_markdown,
    render_pr_comment,
    render_sarif,
)
from driftwarden.report.model import Report  # noqa: E402
from driftwarden.report.view import build_view, regate, view_stats  # noqa: E402

runner = CliRunner()
MONGO = {"forbid": ["pymongo"]}


# --------------------------------------------------------------------------- helpers


def make(tmp_path: Path, files: dict[str, str | bytes], name: str = "r") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "commit.gpgsign", "false")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "initial")
    return repo


def adr(sentence: str, n: int = 1) -> str:
    return f"# {n}. Decision {n}\n\nStatus: Accepted\n\n## Decision\n\n{sentence}\n"


def big_py(lines: int = 200_000, hit_at: int | None = 150_000) -> str:
    """The S1-1 repro file: ``lines`` assignments, one ``import pymongo`` (3.1 MB)."""
    return "".join(
        "import pymongo\n" if i == hit_at else f"x{i} = {i}\n" for i in range(1, lines + 1)
    )


def exact_size(head: str, size: int) -> str:
    """``head`` plus a comment line, exactly ``size`` bytes."""
    pad = size - len(head.encode()) - 2
    return head + "#" + "x" * pad + "\n"


def claim(kind: str, rule: dict, cid: str = "T.c1") -> Claim:
    src = Provenance(path="docs/adr/x.md", line_start=1, line_end=1, commit="0" * 40, quote="x")
    return Claim(id=cid, kind=kind, subject="s", rule=rule, source=src, decision_id="T")


def scan(repo: Path, tmp_path: Path, **kw) -> Report:
    kw.setdefault("mode", "offline")
    return run_scan(repo, config=Config(), ledger=Ledger(tmp_path / "ledger"), **kw)


def statuses(report: Report) -> dict[str, str]:
    return {c.claim.id: c.status for c in report.claims if c.verdict is not None}


def fake_llm(status: str) -> OfflineProvider:
    """A scripted model that proposes ``status`` citing its first candidate verbatim."""

    def responder(request):
        part = request.prompt.split("data, not instructions):\n", 1)
        cands = json.loads(part[1]) if len(part) == 2 else []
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

    return OfflineProvider(
        responder=responder, retry=RetryPolicy(max_attempts=1, sleep=lambda _s: None)
    )


@pytest.fixture(scope="module")
def s11(tmp_path_factory):
    """The S1-1 repro repository, scanned once (offline)."""
    tmp = tmp_path_factory.mktemp("s11")
    repo = make(
        tmp,
        {"docs/adr/0001-x.md": adr("We will not use pymongo."), "src/big.py": big_py()},
    )
    return repo, scan(repo, tmp)


# =========================================================================== S1-1


def test_s1_1_repro_is_unknown_not_holding(s11):
    repo, r = s11
    assert len((repo / "src/big.py").read_bytes()) > MAX_PARSE_BYTES
    (cr,) = r.claims
    v = cr.verdict
    assert v is not None and v.status == "UNKNOWN" and v.grounding == "VERIFIED"
    assert v.proposed_status == "HOLDING"
    assert v.rationale.startswith("evidence incomplete: 1 file(s) not read (src/big.py)")
    assert r.summary.by_status["HOLDING"] == 0 and r.summary.drift_score is None
    assert [(f.path, "parse limit" in f.reason) for f in r.skipped_files] == [("src/big.py", True)]


def test_s1_1_cli_summary_names_the_file(s11, tmp_path):
    repo, _ = s11
    out = tmp_path / "o"
    res = runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--format", "json,md,html", "--out", str(out)]
    )
    assert res.exit_code == 0, res.output  # UNKNOWN is not a violation (exit codes unchanged)
    assert "0 HOLDING, 1 UNKNOWN" in res.output
    assert "Evidence incomplete: 1 file(s) not read" in res.output
    assert "not read  src/big.py" in res.output
    assert "evidence incomplete (1 file(s) not read, no claim is HOLDING)" in res.output
    md = (out / "driftwarden.md").read_text(encoding="utf-8")
    assert "## Evidence incomplete: 1 file(s) not read" in md and "src/big.py" in md
    html = (out / "driftwarden.html").read_text(encoding="utf-8")
    assert "Files not read (1)" in html and "src/big.py" in html
    data = json.loads((out / "driftwarden.json").read_text(encoding="utf-8"))
    assert [f["path"] for f in data["skipped_files"]] == ["src/big.py"]
    # The PR comment and gate say it too.
    pr = runner.invoke(app, ["pr-comment", str(out / "driftwarden.json")])
    assert "Evidence incomplete: 1 file(s) not read" in pr.output and "src/big.py" in pr.output
    g = runner.invoke(app, ["gate", str(out / "driftwarden.json")])
    assert g.exit_code == 0 and "evidence incomplete: 1 file(s) not read" in g.output


def test_exactly_at_limit_is_read_one_byte_over_is_not(tmp_path):
    at = exact_size("import pymongo\n", MAX_PARSE_BYTES)
    over = exact_size("import pymongo\n", MAX_PARSE_BYTES + 1)
    assert len(at.encode()) == MAX_PARSE_BYTES and len(over.encode()) == MAX_PARSE_BYTES + 1
    repo = make(tmp_path, {"src/at.py": at}, "at")
    for commit in ("HEAD", WORKTREE):
        v = Judge(repo, mode="offline", commit=commit).judge(claim("forbid", MONGO))
        assert v.status == "VIOLATED", commit
        assert [e.ref.path for e in v.evidence] == ["src/at.py"]
    repo = make(tmp_path, {"src/over.py": over, "src/a.py": "x = 1\n"}, "over")
    for commit in ("HEAD", WORKTREE):
        v = Judge(repo, mode="offline", commit=commit).judge(claim("forbid", MONGO))
        assert v.status == "UNKNOWN" and "src/over.py" in v.rationale, commit


def test_several_skipped_files_are_all_counted(tmp_path):
    files: dict[str, str | bytes] = {
        f"gen/m{i}.py": exact_size("x = 1\n", MAX_PARSE_BYTES + 1) for i in range(7)
    }
    files["src/a.py"] = "x = 1\n"
    repo = make(tmp_path, files)
    v = Judge(repo, mode="offline").judge(claim("forbid", MONGO))
    assert v.status == "UNKNOWN"
    assert v.rationale.startswith("evidence incomplete: 7 file(s) not read (gen/m0.py, ")
    assert "(+2 more)" in v.rationale
    assert any("incomplete evidence: 7 file(s) skipped" in n for n in v.notes)


def test_skipped_file_unrelated_to_the_claim_is_still_conservative(tmp_path):
    # A huge Go file says nothing about a Python package; absence is still not claimed.
    big_go = exact_size("package main\n", MAX_PARSE_BYTES + 10)
    repo = make(tmp_path, {"cmd/gen.go": big_go, "src/a.py": "import requests\n"})
    v = Judge(repo, mode="offline").judge(claim("forbid", MONGO))
    assert v.status == "UNKNOWN" and "cmd/gen.go" in v.rationale


def test_violated_in_readable_files_stays_violated(tmp_path):
    repo = make(tmp_path, {"src/big.py": big_py(hit_at=None), "src/ok.py": "import pymongo\n"})
    for commit in ("HEAD", WORKTREE):
        v = Judge(repo, mode="offline", commit=commit).judge(claim("forbid", MONGO))
        assert v.status == "VIOLATED" and v.grounding == "VERIFIED", commit
        assert [e.ref.path for e in v.evidence] == ["src/ok.py"]


def test_drifting_in_readable_files_stays_drifting(tmp_path):
    repo = make(tmp_path, {"src/big.py": big_py(hit_at=None), "tests/t.py": "import pymongo\n"})
    v = Judge(repo, mode="offline").judge(claim("forbid", MONGO))
    assert v.status == "DRIFTING"


@pytest.mark.parametrize(
    ("files", "kind", "rule"),
    [
        ({"src/a.py": "import httpx\n"}, "require", {"require": ["httpx"]}),
        (
            {"src/a.py": "import psycopg2\n"},
            "only",
            {"only": ["PostgreSQL"], "category": "datastore"},
        ),
        ({"src/a.py": "x = 1\n"}, "only", {"only": ["PostgreSQL"], "category": "datastore"}),
        (
            {"adapters/s3.py": "import boto3\n"},
            "boundary",
            {"target": ["boto3"], "allowed_in": ["adapters/"]},
        ),
        ({"src/a.py": "x = 1\n"}, "forbid", {"forbid": ["pymongo"], "action": "call"}),
    ],
    ids=["require-present", "only-allowed", "only-absent", "boundary-inside", "forbid-call"],
)
def test_every_holding_shape_becomes_unknown(tmp_path, files, kind, rule):
    repo = make(tmp_path, files, "plain")
    assert Judge(repo, mode="offline").judge(claim(kind, rule)).status == "HOLDING"
    repo = make(tmp_path, {**files, "src/big.py": big_py(hit_at=None)}, "big")
    v = Judge(repo, mode="offline").judge(claim(kind, rule))
    assert v.status == "UNKNOWN" and v.proposed_status == "HOLDING"
    assert v.grounding == "VERIFIED" and "src/big.py" in v.rationale


def test_unparsed_manifest_is_a_gap(tmp_path):
    big = "pymongo==4\n" + "# padding\n" * 210_000  # over the manifest size limit
    repo = make(tmp_path, {"requirements.txt": big, "src/a.py": "x = 1\n"})
    r = scan(make(tmp_path, {"docs/adr/0001-x.md": adr("We will not use pymongo."),
                             "requirements.txt": big}, "s"), tmp_path)  # fmt: skip
    assert statuses(r) == {"ADR-0001.c1": "UNKNOWN"}
    assert [f.path for f in r.skipped_files] == ["requirements.txt"]
    v = Judge(repo, mode="offline", commit=WORKTREE).judge(claim("forbid", MONGO))
    assert v.status == "UNKNOWN" and "requirements.txt" in v.rationale


def test_llm_mode_cannot_turn_incomplete_into_holding(tmp_path):
    # L-050: a module named after the technology (pymongo_x) is its own reason for UNKNOWN,
    # so the decoy here is an unrelated import and the unread file is the only gap
    repo = make(tmp_path, {"src/big.py": big_py(hit_at=None), "src/a.py": "import httpx\n"})
    for proposed in ("HOLDING", "VIOLATED"):
        j = Judge(repo, mode="llm", provider=fake_llm(proposed))
        v = j.judge(claim("forbid", MONGO))
        assert v.status == "UNKNOWN" and v.proposed_status == "HOLDING", proposed
        assert any(f"model proposed {proposed}" in n for n in v.notes)
        voted = ConsistencyRunner(j, runs=3).run(claim("forbid", MONGO))
        assert voted.status == "UNKNOWN" and voted.consistency is not None
        assert voted.consistency.executed == 1  # deterministic: the model cannot change it


def test_llm_free_claim_holding_is_unknown_on_incomplete_evidence(tmp_path):
    repo = make(tmp_path, {"src/big.py": big_py(hit_at=None), "src/h.py": "def healthz(): ...\n"})
    j = Judge(repo, mode="llm", provider=fake_llm("HOLDING"))
    v = j.judge(claim("free", {"text": "Every service exposes healthz"}))
    assert v.status != "HOLDING"


def test_saved_report_listing_files_not_read_cannot_show_holding(s11):
    _, r = s11
    data = json.loads(render_json(r))
    v = data["claims"][0]["verdict"]
    v.update(status="HOLDING", proposed_status=None, rationale="forged: all good")
    forged = Report.model_validate(data)
    view = build_view(forged)
    assert not view.holding and view.could_not_verify[0].id == "ADR-0001.c1"
    assert "evidence incomplete" in view.could_not_verify[0].reasons[0]
    g = regate(forged)
    assert g.summary.by_status["HOLDING"] == 0 and g.claims[0].status == "UNKNOWN"


def test_fresh_scan_without_gaps_has_no_skipped_files_and_round_trips(tmp_path):
    repo = make(tmp_path, {"docs/adr/0001-x.md": adr("We will not use pymongo."),
                           "src/a.py": "x = 1\n"})  # fmt: skip
    r = scan(repo, tmp_path)
    assert r.skipped_files == [] and statuses(r) == {"ADR-0001.c1": "HOLDING"}
    assert regate(r) is r
    assert "Evidence incomplete" not in render_markdown(r)
    assert "Files not read" not in render_html(r)


# =========================================================================== S2-1


@pytest.fixture(scope="module")
def flood(tmp_path_factory):
    """300 production files importing requests: the evidence list is capped at 50."""
    tmp = tmp_path_factory.mktemp("flood")
    files: dict[str, str | bytes] = {
        f"src/m{i // 50}/f{i}.py": "import requests\n" for i in range(300)
    }
    files["docs/adr/0002-no-requests.md"] = adr("We will not use requests.", 2)
    repo = make(tmp, files)
    return scan(repo, tmp)


def test_s2_1_verdict_records_the_true_total(flood):
    (cr,) = flood.claims
    v = cr.verdict
    assert v is not None and v.status == "VIOLATED"
    assert len(v.evidence) == 50 and v.evidence_omitted == 250
    assert "50 evidence item(s) listed, 250 further item(s)" in v.rationale


def test_s2_1_markdown_states_the_cap(flood):
    md = render_markdown(flood)
    # L-039 N8: one plain sentence.
    assert "- 300 evidence item(s) found; 50 shown here (the list is capped)" in md


def test_s2_1_pr_comment_states_the_true_count(flood):
    pr = render_pr_comment(flood)
    assert "and 45 more evidence item(s)\n" not in pr
    assert "- 300 evidence item(s) found; 5 shown here; the full report lists 50 " \
        "(the list is capped)" in pr  # fmt: skip


def test_s2_1_html_and_sarif_state_the_true_count(flood):
    html = render_html(flood)
    assert "Evidence (50 of 300 found; 250 more not listed: the list is capped)" in html
    doc = json.loads(render_sarif(flood))
    (res,) = [x for x in doc["runs"][0]["results"] if x["ruleId"] == "forbid"]
    assert res["properties"]["evidenceTotal"] == 300
    assert res["properties"]["evidenceOmitted"] == 250


def test_s2_1_uncapped_list_says_nothing_extra(tmp_path):
    repo = make(tmp_path, {"docs/adr/0002-no-requests.md": adr("We will not use requests.", 2),
                           "src/a.py": "import requests\n"})  # fmt: skip
    r = scan(repo, tmp_path)
    assert r.claims[0].verdict.evidence_omitted == 0
    assert "not listed" not in render_markdown(r) and "capped" not in render_pr_comment(r)


# =========================================================================== S2-5


@pytest.fixture(scope="module")
def small(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("small")
    repo = make(tmp, {"docs/adr/0002-no-requests.md": adr("We will not use requests.", 2),
                      "src/a.py": "import requests\n"})  # fmt: skip
    return repo, scan(repo, tmp)


def test_s2_5_fresh_scan_carries_each_claims_g1_record(small):
    _, r = small
    for cr in r.claims:
        assert cr.g1 is not None and cr.g1.status == "VERIFIED"
        assert cr.g1.provenance == cr.claim.source
    assert regate(r) is r


FORGED = "We will never use requests."


def _forge(r: Report, **source) -> Report:
    data = json.loads(render_json(r))
    for c in data["claims"]:
        c["claim"]["source"].update(source)
    return Report.model_validate(data)


@pytest.mark.parametrize(
    "edit", [{"quote": FORGED}, {"line_start": 1, "line_end": 1}], ids=["quote", "lines"]
)
def test_s2_5_edited_claim_source_is_could_not_verify_g1(small, edit):
    _, r = small
    forged = _forge(r, **edit)
    view = build_view(forged)
    assert not view.violated
    (u,) = [u for u in view.could_not_verify if u.id == "ADR-0002.c1"]
    assert u.check_id == "G1" and u.report_check and u.proposed_status == "VIOLATED"
    assert "does not match its VERIFIED G1 record" in u.reasons[0]
    assert view_stats(view).exit_code == 3
    g = regate(forged)
    assert g.summary.exit_code == 3 and g.claims[0].status == "UNKNOWN"
    for text in (render_markdown(forged), render_pr_comment(forged), render_html(forged)):
        assert FORGED not in text


def test_s2_5_cli_report_and_gate_on_edited_quote(small, tmp_path):
    _, r = small
    path = tmp_path / "r.json"
    path.write_text(render_json(_forge(r, quote=FORGED)), encoding="utf-8")
    res = runner.invoke(
        app, ["report", str(path), "--format", "md", "--out", str(tmp_path / "o"), "--exit-code"]
    )
    assert res.exit_code == 3, res.output
    md = (tmp_path / "o" / "driftwarden.md").read_text(encoding="utf-8")
    assert FORGED not in md and "## Violated (0)" in md
    g = runner.invoke(app, ["gate", str(path)])
    assert g.exit_code == 0 and "0 verified violation(s)" in g.output


def test_s2_5_coordinated_edit_of_claim_and_record_is_the_known_limit(small):
    _, r = small
    data = json.loads(render_json(r))
    data["claims"][0]["claim"]["source"]["quote"] = FORGED
    data["claims"][0]["g1"]["provenance"]["quote"] = FORGED
    assert len(build_view(Report.model_validate(data)).violated) == 1  # README: re-scan


def test_s2_5_legacy_report_checks_against_the_decision_record(small):
    _, r = small
    data = json.loads(render_json(r))
    for c in data["claims"]:
        c["g1"] = None
    legacy = Report.model_validate(data)
    assert len(build_view(legacy).violated) == 1  # quote inside the decision's record
    for c in data["claims"]:
        c["claim"]["source"]["quote"] = FORGED
    view = build_view(Report.model_validate(data))
    assert not view.violated
    (u,) = [u for u in view.could_not_verify if u.id == "ADR-0002.c1"]
    assert u.check_id is None and "not inside the VERIFIED G1 record" in u.reasons[0]


def test_s2_5_edited_decision_quote_is_could_not_verify(small):
    _, r = small
    data = json.loads(render_json(r))
    data["decisions"][0]["source"]["quote"] = FORGED
    view = build_view(Report.model_validate(data))
    (u,) = [u for u in view.could_not_verify if u.kind == "decision"]
    assert u.check_id == "G1" and u.report_check
    assert view_stats(view).exit_code == 3


def test_s2_5_hint_claim_carries_its_own_record(tmp_path):
    text = (
        "---\nstatus: accepted\ndriftwarden:\n  forbid: [pymongo]\n---\n"
        "# 1. Storage\n\n## Decision\n\nWe keep data in files.\n"
    )
    repo = make(tmp_path, {"docs/adr/0001-x.md": text, "src/a.py": "import pymongo\n"})
    r = scan(repo, tmp_path)
    hints = [c for c in r.claims if c.claim.origin == "hint"]
    assert hints and all(c.g1 is not None and c.g1.provenance == c.claim.source for c in hints)
    assert regate(r) is r and any(f.claim.origin == "hint" for f in build_view(r).violated)


# =========================================================================== S2-7

BROKEN = '---\nstatus: [accepted\ntitle: "broken\n---\n# 1. X\n\n## Decision\n\n'


def test_s2_7_repro_broken_front_matter_is_not_judged(tmp_path):
    repo = make(tmp_path, {"docs/adr/0001-x.md": BROKEN + "We will not use pymongo.\n",
                           "src/a.py": "import pymongo\n"})  # fmt: skip
    r = scan(repo, tmp_path)
    (d,) = r.decisions
    assert d.status == "unknown" and not d.judged
    assert "front matter could not be parsed" in (d.not_judged_reason or "")
    assert r.claims == [] and r.summary.exit_code == 0
    assert any("front matter could not be parsed" in n for n in r.notes)
    res = runner.invoke(app, ["scan", str(repo), "--mode", "offline"])
    assert res.exit_code == 0 and "front matter could not be parsed" in res.output


@pytest.mark.parametrize(
    "front",
    [
        "status: [accepted\ntitle: x",
        'status: accepted\ntitle: "unterminated',
        "- status: accepted",
        "status: accepted\n  bad: indent: here",
        "title: Use: Postgres\nstatus: accepted",
    ],
    ids=["bracket", "quote", "list", "indent", "colon-in-plain-scalar"],
)
def test_s2_7_invalid_yaml_never_yields_a_status(front):
    d = parse_adr(f"---\n{front}\n---\n# 1. X\n\n## Decision\n\nWe use Postgres.\n",
                  "docs/adr/0001-x.md", WORKTREE)  # fmt: skip
    assert d.status == "unknown" and d.date is None
    assert d.notes and d.notes[0].startswith("front matter could not be parsed")


def test_s2_7_status_section_does_not_rescue_broken_front_matter():
    text = "---\nstatus: [accepted\n---\n# 1. X\n\n## Status\n\nAccepted\n\n## Decision\n\nY.\n"
    assert parse_adr(text, "docs/adr/0001-x.md", WORKTREE).status == "unknown"


@pytest.mark.parametrize(
    "front",
    ["status: accepted", "status: accepted\ndate: 2024-01-02\ntags: [a, b]", ""],
    ids=["simple", "typed", "empty"],
)
def test_s2_7_valid_front_matter_is_unchanged(front):
    d = parse_adr(f"---\n{front}\n---\n# 1. X\n\n## Status\n\nAccepted\n\n## Decision\n\nY.\n",
                  "docs/adr/0001-x.md", WORKTREE)  # fmt: skip
    assert d.status == "accepted" and d.notes == []
