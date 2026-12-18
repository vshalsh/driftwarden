"""L-034: the L-011 drift timeline wired into ``run_scan``, the Report, every reporter
and the CLI.

Seeded histories are built with real git in tmp_path (fixed dates). Offline only: no
network, no API key, no LLM. Covered: a violation introduced at a known commit, claims
that never violate, re-introduced violations, violated since the root commit, shallow
clones and bounded windows (Could not verify, never a guessed commit), G4 tamper
mutations at scan time (every one caught) and report-time edits of a saved JSON.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import GIT_ENV
from driftwarden.cli import app
from driftwarden.config import Config
from driftwarden.grounding.ledger import Ledger
from driftwarden.models import Evidence
from driftwarden.pipeline import run_scan
from driftwarden.report import (
    Report,
    render_html,
    render_json,
    render_markdown,
    render_pr_comment,
    render_sarif,
)
from driftwarden.report.view import REGATE_REASON, build_view, regate
from driftwarden.timeline import bisect as tl

runner = CliRunner()

ADR_MONGO = """# 1. No MongoDB

## Status

Accepted

## Context

One datastore keeps operations simple.

## Decision

We must not use MongoDB.

## Consequences

Everything lives in PostgreSQL.
"""

ADR_REDIS = """# 2. No Redis

## Status

Accepted

## Context

No cache server to run.

## Decision

We must not use Redis.

## Consequences

Caching stays in process.
"""

CLEAN = "requests==2.31.0\n"
MONGO = "requests==2.31.0\npymongo==4.6.0\n"
FACT = "first violated at commit"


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
    for key in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "DRIFTWARDEN_API_KEY"):
        monkeypatch.delenv(key, raising=False)


# ------------------------------------------------------------------ seeded histories


def _git(repo: Path, *args: str, n: int = 0, cwd: Path | None = None) -> str:
    date = f"@{1767225600 + n * 3600} +0000"
    env = {**os.environ, **GIT_ENV, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
    proc = subprocess.run(["git", *args], cwd=cwd or repo, capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def history(base: Path, n: int, violated: set[int], *, redis_adr: bool = False) -> tuple:
    """n commits; commit i has pymongo in requirements.txt iff i in violated. ADR-0001
    (no MongoDB) is in commit 0; ADR-0002 (no Redis, never violated) too if asked."""
    repo = base / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "commit.gpgsign", "false")
    shas = []
    for i in range(n):
        files = {"requirements.txt": MONGO if i in violated else CLEAN, "app/n.py": f"N = {i}\n"}
        if i == 0:
            files["docs/adr/0001-no-mongodb.md"] = ADR_MONGO
            if redis_adr:
                files["docs/adr/0002-no-redis.md"] = ADR_REDIS
        for rel, text in files.items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(text, encoding="utf-8")
        _git(repo, "add", "-A", n=i)
        _git(repo, "commit", "-q", "-m", f"commit {i}", n=i)
        shas.append(_git(repo, "rev-parse", "HEAD").strip())
    return repo, shas


def scan(repo: Path, ledger_dir: Path, **kw) -> tuple[Report, Ledger]:
    ledger = Ledger(ledger_dir)
    return run_scan(repo, config=Config(), mode="offline", ledger=ledger, **kw), ledger


def rows(ledger: Ledger, check_id: str = "G4") -> list[dict]:
    if not ledger.path.exists():
        return []
    out = [json.loads(x) for x in ledger.path.read_text(encoding="utf-8").splitlines()]
    return [r for r in out if r["check_id"] == check_id]


def sarif_violated(report: Report) -> list[dict]:
    doc = json.loads(render_sarif(report))
    return [r for r in doc["runs"][0]["results"] if r["properties"].get("status") == "VIOLATED"]


def tl_items(report: Report) -> list:
    return [i for i in report.could_not_verify if i.id.endswith("/timeline")]


CID = "ADR-0001.c1"


# ------------------------------------------------------------------ violation found


@pytest.fixture(scope="module")
def found_case(tmp_path_factory):
    base = tmp_path_factory.mktemp("found")
    repo, shas = history(base, 10, set(range(6, 10)), redis_adr=True)
    report, ledger = scan(repo, base / "out")
    return repo, shas, report, ledger


def test_violation_at_known_commit_is_found_and_g4_verified(found_case):
    _, shas, report, ledger = found_case
    assert [e.claim_id for e in report.timeline] == [CID]  # ADR-0002 holds: no entry
    e = report.timeline[0]
    assert (e.status, e.grounding) == ("FOUND", "VERIFIED"), e.reasons
    assert e.first_violating_commit == shas[6] and e.parent == shas[5]
    assert e.head == shas[-1] and e.search == "exhaustive"
    assert e.checks and all(c.check_id == "G4" and c.status == "VERIFIED" for c in e.checks)
    g4 = rows(ledger)
    assert len(g4) == len(e.checks) and all(r["status"] == "VERIFIED" for r in g4)
    assert all(r["subject"] == f"{CID}/timeline" for r in g4)
    gs = report.grounding_summary.by_check["G4"]
    assert (gs.total, gs.mismatch) == (len(g4), 0)
    assert tl_items(report) == []
    assert report.summary.exit_code == 1


def test_found_entry_renders_as_fact_in_every_format(found_case):
    _, shas, report, _ = found_case
    c = shas[6]
    assert regate(report) is report  # a fresh scan passes the report-time check
    assert Report.model_validate_json(render_json(report)) == report
    row = build_view(report).since(CID)
    assert row is not None and row.known and row.commit == c and row.parent == shas[5]
    md = render_markdown(report)
    assert f"Since: {FACT} `{c[:7]}`" in md
    table = md.split("## Drift timeline")[1]
    assert f"| {CID} | `{c[:7]}` | `{shas[5][:7]}` |" in table and "VERIFIED (G4)" in table
    assert "ADR-0002" not in table
    assert f"{FACT} `{c[:7]}`" in render_pr_comment(report)
    html = render_html(report)
    assert f'{FACT} <code class="dw-mono" title="{c}">{c[:7]}</code>' in html
    assert '<section id="timeline"' in html
    (res,) = sarif_violated(report)
    fv = res["properties"]["firstViolation"]
    assert fv["known"] is True and fv["commit"] == c and fv["parent"] == shas[5]
    assert f"First violated at commit {c[:7]}" in res["message"]["text"]


def test_cli_scan_prints_timeline_not_placeholder(found_case, tmp_path):
    repo, shas, _, _ = found_case
    res = runner.invoke(app, ["scan", str(repo), "--out", str(tmp_path / "o"), "--mode", "offline"])
    assert res.exit_code == 1, res.output
    assert "Not yet implemented" not in res.output
    assert "not yet implemented" not in res.output.lower()
    assert "Drift timeline (1)" in res.output
    assert f"{CID}  first violated at {shas[6][:12]}" in res.output


# ------------------------------------------------------------------ never violated / other shapes


def test_claims_that_never_violate_get_no_timeline(tmp_path):
    repo, _ = history(tmp_path, 5, set(), redis_adr=True)
    report, ledger = scan(repo, tmp_path / "out")
    assert report.timeline == [] and rows(ledger) == []
    assert report.grounding_summary.by_check["G4"].total == 0
    assert "Drift timeline" not in render_markdown(report)
    assert '<section id="timeline"' not in render_html(report)
    res = runner.invoke(app, ["scan", str(repo), "--out", str(tmp_path / "o"), "--mode", "offline"])
    assert res.exit_code == 0, res.output
    assert "Drift timeline" not in res.output and "Not yet implemented" not in res.output


def test_reintroduced_violation_dates_the_latest_transition(tmp_path):
    repo, shas = history(tmp_path, 9, {2, 3, 6, 7, 8})
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.status == "FOUND" and e.grounding == "VERIFIED", e.reasons
    assert e.first_violating_commit == shas[6] and e.non_monotonic is True
    assert e.earlier_transitions == [shas[2]]
    assert f"{FACT} `{shas[6][:7]}`" in render_markdown(report)


def test_violated_since_the_root_commit(tmp_path):
    repo, shas = history(tmp_path, 4, {0, 1, 2, 3})
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.status == "FOUND" and e.grounding == "VERIFIED", e.reasons
    assert e.first_violating_commit == shas[0] and e.parent is None
    md = render_markdown(report)
    assert "violated since the first commit" in md and "| root commit |" in md
    assert "violated since the first commit" in render_html(report)


def test_shallow_clone_is_could_not_verify(tmp_path):
    _, shas = history(tmp_path, 12, set(range(3, 12)))
    clone = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "4", f"file://{tmp_path / 'repo'}", str(clone))
    report, ledger = scan(clone, tmp_path / "out")
    (e,) = report.timeline
    assert (e.status, e.truncated_by, e.grounding) == ("TRUNCATED", "shallow", "VERIFIED")
    assert e.first_violating_commit is None and e.oldest_available == shas[8]
    (item,) = tl_items(report)
    assert item.claim_id == CID and item.check_id is None
    assert "shallow clone" in item.reasons[0]
    row = build_view(report).since(CID)
    assert row is not None and not row.known
    md = render_markdown(report)
    assert FACT not in md and "Could not verify" in md.split("## Drift timeline")[1]
    assert shas[8][:7] not in md  # the window start is never shown as the first commit
    assert FACT not in render_html(report)
    (res,) = sarif_violated(report)
    assert res["properties"]["firstViolation"]["known"] is False
    assert any("shallow-clone boundary" in n for n in report.notes)
    assert report.summary.exit_code == 1  # the verdict itself is still a verified fact
    assert all(r["status"] == "VERIFIED" for r in rows(ledger))


def test_shallow_clone_transition_inside_window_is_found(tmp_path):
    _, shas = history(tmp_path, 12, set(range(9, 12)))
    clone = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "5", f"file://{tmp_path / 'repo'}", str(clone))
    report, _ = scan(clone, tmp_path / "out")
    (e,) = report.timeline
    assert e.status == "FOUND" and e.grounding == "VERIFIED", e.reasons
    assert e.first_violating_commit == shas[9] and e.truncated_by == "shallow"
    assert tl_items(report) == []


def test_bounded_window_is_noted_and_never_guessed(tmp_path):
    repo, shas = history(tmp_path, 10, set(range(2, 10)))
    report, _ = scan(repo, tmp_path / "out", timeline_max_commits=4)
    (e,) = report.timeline
    assert (e.status, e.truncated_by) == ("TRUNCATED", "max_commits")
    (item,) = tl_items(report)
    assert "only the newest 4 commits" in item.reasons[0]
    assert any("bounded to the newest 4" in n for n in report.notes)
    assert FACT not in render_markdown(report)
    # a transition inside the bounded window is still found, with the bound noted
    report, _ = scan(repo, tmp_path / "out2", timeline_max_commits=12)
    assert report.timeline[0].first_violating_commit == shas[2]


def test_long_history_is_sampled_and_noted(tmp_path, monkeypatch):
    """Fable's L-011 decision: exhaustive up to EXHAUSTIVE_MAX_COMMITS, sampled beyond
    (the constant is lowered here so the test history stays small)."""
    monkeypatch.setattr(tl, "EXHAUSTIVE_MAX_COMMITS", 5)
    repo, shas = history(tmp_path, 14, set(range(9, 14)))
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.search == "sampled" and e.grounding == "VERIFIED", e.reasons
    assert e.first_violating_commit == shas[9]
    assert any("drift timeline sampled" in n for n in report.notes)
    assert "sampled (bounded, see Notes)" in render_markdown(report)


def test_timeline_off_and_worktree(tmp_path):
    repo, _ = history(tmp_path, 3, {1, 2})
    report, ledger = scan(repo, tmp_path / "out", timeline=False)
    assert report.timeline == [] and rows(ledger) == []
    assert "drift timeline not computed (turned off)" in report.notes
    bare = tmp_path / "bare"
    bare.mkdir()
    _git(bare, "init", "-q", "-b", "main")
    (bare / "docs/adr").mkdir(parents=True)
    (bare / "docs/adr/0001-no-mongodb.md").write_text(ADR_MONGO, encoding="utf-8")
    (bare / "requirements.txt").write_text(MONGO, encoding="utf-8")
    report, ledger = scan(bare, tmp_path / "out2")
    assert report.timeline == [] and rows(ledger) == []
    if report.verdicts("VIOLATED"):
        assert "drift timeline skipped: it needs a commit" in report.notes


# ------------------------------------------------------------------ G4 tamper (scan time)


@pytest.fixture(scope="module")
def tamper_case(tmp_path_factory):
    base = tmp_path_factory.mktemp("tamper")
    repo, shas = history(base, 7, set(range(4, 7)))
    return base, repo, shas


def _ev(e, **upd):
    ev = e.evidence[0]
    return [ev.model_copy(update={"ref": ev.ref.model_copy(update=upd)})]


MUTATIONS = {
    "commit_is_parent": lambda e, s: {"first_violating_commit": s[3], "parent": s[2]},
    "commit_is_head": lambda e, s: {"first_violating_commit": s[6], "parent": s[5]},
    "commit_later_parent_kept": lambda e, s: {"first_violating_commit": s[5]},
    "parent_grandparent": lambda e, s: {"parent": s[2]},
    "parent_none": lambda e, s: {"parent": None},
    "author_date": lambda e, s: {"author_date": "2020-01-01T00:00:00+00:00"},
    "subject": lambda e, s: {"subject": "forged subject"},
    "evidence_line": lambda e, s: {"evidence": _ev(e, line_start=e.evidence[0].ref.line_start + 1)},
    "evidence_quote": lambda e, s: {"evidence": _ev(e, quote="pymongo==9.9.9")},
    "evidence_commit": lambda e, s: {"evidence": _ev(e, commit=s[6])},
    "evidence_dropped": lambda e, s: {"evidence": []},
    "evidence_duplicated": lambda e, s: {"evidence": [*e.evidence, *e.evidence]},
    "evidence_foreign": lambda e, s: {
        "evidence": [
            *e.evidence,
            Evidence(
                id="e9",
                kind="code",
                ref=e.evidence[0].ref.model_copy(
                    update={"line_start": 1, "line_end": 1, "quote": "requests==2.31.0"}
                ),
            ),
        ]
    },
    "non_monotonic": lambda e, s: {"non_monotonic": True},
    "non_monotonic_none": lambda e, s: {"non_monotonic": None},
    "earlier_transitions": lambda e, s: {"earlier_transitions": [s[1]]},
    "window_smaller": lambda e, s: {"commits_in_window": e.commits_in_window - 1},
    "oldest_available": lambda e, s: {"oldest_available": s[1]},
    "truncated_by": lambda e, s: {"truncated_by": "max_commits"},
    "search_sampled": lambda e, s: {"search": "sampled"},
    "notes_added": lambda e, s: {"notes": [*e.notes, "all good"]},
    "notes_dropped": lambda e, s: {"notes": []},
    "commits_judged": lambda e, s: {"commits_judged": e.commits_judged + 1},
    "head_moved": lambda e, s: {"head": s[5]},
    "status_not_violated": lambda e, s: {
        "status": "NOT_VIOLATED_AT_HEAD",
        "first_violating_commit": None,
        "parent": None,
    },
    "status_truncated": lambda e, s: {"status": "TRUNCATED"},
    "claim_id": lambda e, s: {"claim_id": "ADR-0009.c1"},
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_g4_tamper_mutation_is_caught_and_never_shown(tamper_case, monkeypatch, name):
    base, repo, shas = tamper_case
    real = tl._ground

    def tampered(repo_, entry, claim, config, ledger, head):
        if entry.status == "FOUND":
            entry = entry.model_copy(update=MUTATIONS[name](entry, shas))
        return real(repo_, entry, claim, config, ledger, head)

    monkeypatch.setattr(tl, "_ground", tampered)
    report, ledger = scan(repo, base / f"out-{name}")
    (e,) = report.timeline
    assert (e.status, e.grounding) == ("UNKNOWN", "MISMATCH"), name
    assert e.reasons and e.proposed_status is not None
    assert any(r["status"] == "MISMATCH" for r in rows(ledger)), name
    assert report.grounding_summary.by_check["G4"].mismatch >= 1
    (item,) = tl_items(report)
    assert item.check_id == "G4" and item.claim_id == e.claim_id
    row = build_view(report).timeline[0]
    assert not row.known and row.commit is None
    for text in (render_markdown(report), render_pr_comment(report), render_html(report)):
        assert FACT not in text, name
    for res in sarif_violated(report):
        assert res["properties"].get("firstViolation", {"known": False})["known"] is False
    assert report.summary.exit_code == 1  # the VIOLATED verdict itself stays a fact


def test_g4_tamper_catch_rate_is_100_percent():
    """Bookkeeping for the handover: the parametrised test above is the 100 % gate."""
    assert len(MUTATIONS) >= 25


# ------------------------------------------------------------------ report time (saved JSON)


def _edited(report: Report, edit) -> Report:
    data = json.loads(render_json(report))
    edit(data["timeline"][0], data)
    return Report.model_validate(data)


OTHER = "f" * 40
EDITS = {
    "commit": lambda t, d: t.update(first_violating_commit=OTHER),
    "parent": lambda t, d: t.update(parent=OTHER),
    "parent_none": lambda t, d: t.update(parent=None),
    "checks_removed": lambda t, d: t.update(checks=[]),
    "check_failed": lambda t, d: t["checks"][0].update(status="MISMATCH"),
    "check_foreign": lambda t, d: t["checks"][0].update(subject="ADR-0009.c1/timeline"),
    "head": lambda t, d: t.update(head=OTHER),
    "evidence_commit": lambda t, d: t["evidence"][0]["ref"].update(commit=OTHER),
    "evidence_path": lambda t, d: t["evidence"][0]["ref"].update(path="../x"),
    "not_a_sha": lambda t, d: t.update(first_violating_commit="HEAD; rm -rf"),
    "claim_not_violated": lambda t, d: d["claims"][0]["verdict"].update(
        status="HOLDING", evidence=[]
    ),
    "duplicate": lambda t, d: d["timeline"].append(dict(t)),
    "author_date": lambda t, d: t.update(author_date="2020-01-01T00:00:00+00:00"),
    "subject": lambda t, d: t.update(subject="a forged subject"),
}


@pytest.mark.parametrize("name", sorted(EDITS))
def test_edited_saved_report_timeline_is_not_shown(found_case, name):
    _, shas, report, _ = found_case
    raw = _edited(report, EDITS[name])
    view = build_view(raw)
    assert not any(t.known for t in view.timeline), name
    for text in (render_markdown(raw), render_html(raw)):
        assert FACT not in text, name
        assert "rm -rf" not in text  # an invalid SHA is never echoed
    md = render_markdown(raw).split("## Drift timeline")[1].split("\n\n")[1]
    assert OTHER[:7] not in md  # never in the timeline table (reasons may cite it)
    for res in sarif_violated(raw):
        assert res["properties"]["firstViolation"]["known"] is False
    fixed = regate(raw)
    assert fixed is not raw
    assert all(e.grounding == "MISMATCH" and e.status == "UNKNOWN" for e in fixed.timeline)
    items = tl_items(fixed)
    assert items and items[0].reasons[0] == REGATE_REASON
    assert regate(fixed) is fixed  # idempotent
    assert FACT not in render_markdown(fixed)


def test_not_violated_at_head_entry_is_could_not_verify(found_case):
    """An llm-mode VIOLATED verdict the offline rules do not reproduce gets a VERIFIED
    NOT_VIOLATED_AT_HEAD entry: it dates nothing, so it is Could not verify."""
    _, _, report, _ = found_case
    e = report.timeline[0]
    nv = tl.TimelineEntry(
        claim_id=e.claim_id,
        status="NOT_VIOLATED_AT_HEAD",
        head=e.head,
        commits_in_window=e.commits_in_window,
        commits_judged=1,
    )
    raw = report.model_copy(update={"timeline": [nv]})
    view = build_view(raw)
    (row,) = view.timeline
    assert not row.known and "offline rules do not reproduce" in row.text
    assert any(u.id == f"{CID}/timeline" for u in view.could_not_verify)
    assert FACT not in render_markdown(raw)


# ------------------------------------------------------------------ version-independent dates


def test_canonical_date_forms():
    from driftwarden.git import canonical_date

    want = "2026-01-01T00:00:00+00:00"
    assert canonical_date("2026-01-01T00:00:00Z") == want and canonical_date(want) == want
    # exact and minimal: every other spelling is kept byte for byte (a tamper stays visible)
    for raw in (
        "2026-01-01T00:00:00z",
        " 2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z\n",
        "2026-01-01t00:00:00Z",
        " " + want,
        want + "\n",
        "2026-01-01T01:30:00+01:30",
        "2026-01-01T00:00:00.000Z",
        "not a date",
        "2026-01-01T00:00:00",
    ):
        assert canonical_date(raw) == raw


def test_timeline_entry_serialises_the_same_for_z_and_offset(found_case):
    """git prints UTC as ``Z`` or ``+00:00`` depending on its version (CI on py3.13 runners
    saw ``Z``): both load to, and serialise as, one canonical entry and report."""
    _, _, report, _ = found_case
    e = report.timeline[0]
    assert e.author_date is not None and e.author_date.endswith("+00:00")
    z = e.author_date.replace("+00:00", "Z")
    data = e.model_dump(mode="json")
    data["author_date"] = z
    as_z = tl.TimelineEntry.model_validate(data)
    assert as_z == e and as_z.model_dump_json() == e.model_dump_json()
    raw = json.loads(render_json(report))
    raw["timeline"][0]["author_date"] = z
    assert render_json(Report.model_validate(raw)) == render_json(report)


def test_scan_is_identical_when_git_prints_z(found_case, tmp_path, monkeypatch):
    """The same scan with a git that prints ``Z`` for UTC gives byte-identical JSON (apart
    from scanned_at), and the G4 comparison accepts it."""
    from driftwarden import git as dgit

    repo, shas, report, _ = found_case
    real = dgit._run

    def z_run(args, *a, **k):
        out = real(args, *a, **k)
        if any("%aI" in str(x) for x in args):
            out = out.replace("+00:00", "Z")
        return out

    monkeypatch.setattr(dgit, "_run", z_run)
    assert dgit.log(repo, max_count=1)[0].date.endswith("+00:00")
    again, ledger = scan(repo, tmp_path / "out")
    (e,) = again.timeline
    assert e.grounding == "VERIFIED" and e.first_violating_commit == shas[6], e.reasons
    meta = again.metadata.model_copy(update={"scanned_at": report.metadata.scanned_at})
    assert render_json(again.model_copy(update={"metadata": meta})) == render_json(report)


# ------------------------------------------------------------------ D1 / D2 / ANSI (system test)


def test_demoted_entry_states_no_commit_facts(found_case):
    """D1: a non-VERIFIED entry keeps its unverified commit, parent, head, date and subject
    only in proposed_* fields; the fact fields are None in memory and in JSON."""
    _, shas, report, _ = found_case
    e = report.timeline[0]
    data = e.model_dump()
    data.update(status="UNKNOWN", grounding="MISMATCH", reasons=["x"], proposed_status="FOUND")
    bad = tl.TimelineEntry.model_validate(data)
    for name in tl.QUARANTINED:
        assert getattr(bad, name) is None
        assert getattr(bad, f"proposed_{name}") == getattr(e, name)
    dumped = json.loads(bad.model_dump_json())
    assert dumped["first_violating_commit"] is None and dumped["head"] is None
    assert tl.TimelineEntry.model_validate_json(bad.model_dump_json()) == bad
    with pytest.raises(ValueError):
        e.model_copy(update={"proposed_parent": shas[0]}).model_validate(
            {**e.model_dump(), "proposed_parent": shas[0]}
        )


def test_regated_json_has_no_forged_commit(found_case):
    _, _, report, _ = found_case
    raw = _edited(report, EDITS["commit"])
    fixed = json.loads(render_json(regate(raw)))["timeline"][0]
    assert fixed["first_violating_commit"] is None and fixed["parent"] is None
    assert fixed["proposed_first_violating_commit"] == OTHER


def test_g4_d_row_binds_date_and_subject(found_case):
    """D2: the VERIFIED G4 (d) row names the canonical date and the subject."""
    _, shas, report, _ = found_case
    e = report.timeline[0]
    (d,) = [c for c in e.checks if c.reason.startswith("(d) ")]
    assert e.author_date in d.reason and json.dumps(e.subject) in d.reason


def test_report_reverify_catches_a_coordinated_forgery(found_case, tmp_path):
    """Without git, a forgery of a field AND its G4 row text passes the report check (the
    recorded limit); ``report --repo PATH --reverify`` re-runs G4 and catches it."""
    repo, shas, report, _ = found_case
    data = json.loads(render_json(report))
    t = data["timeline"][0]
    old = t["subject"]
    t["subject"] = "forged"
    for c in t["checks"]:
        c["reason"] = c["reason"].replace(json.dumps(old), json.dumps("forged"))
    p = tmp_path / "r.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    assert build_view(Report.model_validate(data)).timeline[0].known  # passes without git
    res = runner.invoke(app, ["report", str(p), "--format", "json", "--out", str(tmp_path / "a")])
    assert res.exit_code == 0, res.output
    res = runner.invoke(
        app,
        ["report", str(p), "--format", "json,md", "--out", str(tmp_path / "b"),
         "--repo", str(repo), "--reverify"],
    )  # fmt: skip
    assert res.exit_code == 0, res.output
    gated = Report.model_validate_json((tmp_path / "b" / "driftwarden.json").read_text())
    (e,) = gated.timeline
    assert e.grounding == "MISMATCH" and e.subject is None
    assert FACT not in (tmp_path / "b" / "driftwarden.md").read_text(encoding="utf-8")
    # an honest report re-verifies clean
    p2 = tmp_path / "ok.json"
    p2.write_text(render_json(report), encoding="utf-8")
    res = runner.invoke(
        app,
        ["report", str(p2), "--format", "json", "--out", str(tmp_path / "c"),
         "--repo", str(repo), "--reverify"],
    )  # fmt: skip
    assert res.exit_code == 0, res.output
    again = Report.model_validate_json((tmp_path / "c" / "driftwarden.json").read_text())
    assert again.timeline[0].grounding == "VERIFIED"
    res = runner.invoke(app, ["report", str(p2), "--reverify"])
    assert res.exit_code == 2 and "--reverify needs --repo" in res.output


def test_ansi_sequences_are_removed_from_subjects():
    from driftwarden.undocumented.draft import sanitise_subject

    out = sanitise_subject("add \x1b[31mred\x1b[0m \x1b]8;;http://e\x07link\x1b]8;;\x07 \x9b1mX")
    assert "[31m" not in out and "[0m" not in out and "8;;" not in out and "\x1b" not in out
    assert "red" in out and "link" in out


def test_reverify_uses_the_scans_config(tmp_path):
    """Codex P2: --reverify must judge with the scan's config. A dir the scan excluded
    (legacy/, with an older forbidden dependency) must not demote an authentic entry when
    the scan's config is passed; without it the repository's own config (here: defaults)
    is used, which may demote it (fail closed: never confirms a false entry)."""
    from driftwarden.config import load_config

    repo, shas = history(tmp_path, 2, set())
    steps = [("legacy/requirements.txt", MONGO), ("app/n.py", "N = 9\n")]
    steps += [("requirements.txt", MONGO), ("app/n.py", "N = 10\n")]
    for n, (rel, text) in enumerate(steps, 2):  # legacy mongo at 2, real violation at 4
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
        _git(repo, "add", "-A", n=n)
        _git(repo, "commit", "-q", "-m", f"step {n}", n=n)
        shas.append(_git(repo, "rev-parse", "HEAD").strip())
    cfg_file = tmp_path / "scan.toml"
    cfg_file.write_text('exclude = ["legacy/**"]\n', encoding="utf-8")
    ledger = Ledger(tmp_path / "out")
    report = run_scan(repo, config=load_config(repo, cfg_file), mode="offline", ledger=ledger)
    (e,) = report.timeline
    assert e.grounding == "VERIFIED" and e.first_violating_commit == shas[4], e.reasons
    p = tmp_path / "r.json"
    p.write_text(render_json(report), encoding="utf-8")

    def reverify(*extra):
        out = tmp_path / f"o{len(extra)}"
        args = ["report", str(p), "--format", "json", "--out", str(out)]
        res = runner.invoke(app, [*args, "--repo", str(repo), "--reverify", *extra])
        assert res.exit_code == 0, res.output
        return Report.model_validate_json((out / "driftwarden.json").read_text()).timeline[0]

    assert reverify("--config", str(cfg_file)).grounding == "VERIFIED"
    # default config: legacy/ is judged too, so this entry no longer re-verifies (demoted)
    default = reverify()
    print("default-config reverify:", default.grounding)
    assert default.grounding == "MISMATCH" and default.first_violating_commit is None
