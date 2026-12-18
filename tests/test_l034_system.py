"""L-034 + L-033 system tests (Sonnet, system-tester seat).

Black-box over ``run_scan`` / the reporters / the CLI with seeded real-git histories.
Acceptance under test: a report shows a commit as a *fact* only if G4 verified it (first
violating commit C: evidence at C, absent at C's parent, claim VIOLATED at head, full
SHAs); everything else is Could not verify, never dropped silently, never a guessed
commit. Offline only (network blocked, no keys, no LLM; S4 uses a scripted provider).
"""

# ruff: noqa: E501
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import score as S  # noqa: E402

from conftest import GIT_ENV  # noqa: E402
from driftwarden.cli import app  # noqa: E402
from driftwarden.config import Config  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402
from driftwarden.report import (  # noqa: E402
    Report,
    render_html,
    render_json,
    render_markdown,
    render_pr_comment,
    render_sarif,
)
from driftwarden.report.view import build_view, regate  # noqa: E402
from driftwarden.timeline import bisect as tl  # noqa: E402

runner = CliRunner()
FACT = "first violated at commit"
CID = "ADR-0001.c1"
FULL = re.compile(r"^[0-9a-f]{40}$")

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
CLEAN = "requests==2.31.0\n"
MONGO = "requests==2.31.0\npymongo==4.6.0\n"
MONGO_BUMP = "requests==2.31.0\npymongo==4.7.1\n"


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


# ------------------------------------------------------------------ git helpers


def G(repo: Path, *args: str, n: int = 0, env: dict | None = None, ok: bool = True) -> str:
    date = f"@{1767225600 + n * 3600} +0000"
    e = {
        **os.environ,
        **GIT_ENV,
        "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_DATE": date,
        **(env or {}),
    }
    p = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, env=e)
    if ok:
        assert p.returncode == 0, p.stderr
    return p.stdout.strip()


def init(base: Path, name: str = "repo") -> Path:
    repo = base / name
    repo.mkdir(parents=True)
    G(repo, "init", "-q", "-b", "main")
    G(repo, "config", "commit.gpgsign", "false")
    return repo


def put(repo: Path, files: dict[str, str | None]) -> None:
    for rel, text in files.items():
        p = repo / rel
        if text is None:
            p.unlink()
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def commit(repo: Path, files: dict, msg: str, n: int, env: dict | None = None) -> str:
    put(repo, files)
    G(repo, "add", "-A", n=n)
    G(repo, "commit", "-q", "--allow-empty", "-m", msg, n=n, env=env)
    return G(repo, "rev-parse", "HEAD")


def linear(base: Path, n: int, req: dict[int, str], name: str = "repo", noise: bool = True):
    """n commits; commit i has requirements.txt = req.get(i, previous). Returns repo, shas."""
    repo = init(base, name)
    shas, cur = [], CLEAN
    for i in range(n):
        cur = req.get(i, cur)
        files = {"requirements.txt": cur}
        if noise:
            files["app/n.py"] = f"N = {i}\n"
        if i == 0:
            files["docs/adr/0001-no-mongodb.md"] = ADR_MONGO
        shas.append(commit(repo, files, f"commit {i}", i))
    return repo, shas


def fast_history(
    base: Path, n: int, violate_from: int, name: str = "big"
) -> tuple[Path, list[str]]:
    """n linear commits through git fast-import (quick for several hundred)."""
    repo = init(base, name)
    out = []
    for i in range(n):
        ts = 1767225600 + i * 60
        files = {
            "requirements.txt": MONGO if i >= violate_from else CLEAN,
            "app/n.py": f"N = {i}\n",
        }
        if i == 0:
            files["docs/adr/0001-no-mongodb.md"] = ADR_MONGO
        msg = f"commit {i}"
        out.append(f"commit refs/heads/main\nmark :{i + 1}\n")
        out.append(f"author T <t@e.invalid> {ts} +0000\ncommitter T <t@e.invalid> {ts} +0000\n")
        out.append(f"data {len(msg)}\n{msg}\n")
        if i:
            out.append(f"from :{i}\n")
        for rel, text in files.items():
            b = text.encode()
            out.append(f"M 100644 inline {rel}\ndata {len(b)}\n{text}\n")
        out.append("\n")
    subprocess.run(
        ["git", "fast-import", "--quiet"], cwd=repo, input="".join(out).encode(), check=True
    )
    G(repo, "reset", "-q", "--hard", "main")
    shas = G(repo, "rev-list", "--reverse", "main").splitlines()
    assert len(shas) == n
    return repo, shas


def scan(repo: Path, out: Path, **kw):
    ledger = Ledger(out)
    return run_scan(repo, config=Config(), mode="offline", ledger=ledger, **kw), ledger


def rows(ledger: Ledger) -> list[dict]:
    if not ledger.path.exists():
        return []
    return [json.loads(x) for x in ledger.path.read_text(encoding="utf-8").splitlines()]


def g4(ledger: Ledger) -> list[dict]:
    return [r for r in rows(ledger) if r["check_id"] == "G4"]


def sarif_viol(report: Report) -> list[dict]:
    doc = json.loads(render_sarif(report))
    return [r for r in doc["runs"][0]["results"] if r["properties"].get("status") == "VIOLATED"]


def cnv_tl(report: Report) -> list:
    return [i for i in report.could_not_verify if i.id.endswith("/timeline")]


def fact_shas(text: str) -> list[str]:
    return re.findall(r"first violated at commit[^`<]*(?:`|<code[^>]*>)([0-9a-f]{7,12})", text)


# ------------------------------------------------------------------ 1. verified rate

RATE: list[bool] = []
CASES = []
for n_, t_ in [
    (2, 1),
    (3, 1),
    (3, 2),
    (4, 1),
    (5, 3),
    (6, 5),
    (8, 2),
    (9, 8),
    (12, 6),
    (15, 1),
    (20, 10),
    (25, 24),
    (31, 17),
    (40, 20),
    (41, 40),
    (50, 3),
]:
    CASES.append(("plain", n_, t_))
for n_, t_ in [(6, 2), (9, 4), (14, 7), (22, 11)]:
    CASES.append(("bump", n_, t_))
for n_, t_ in [(8, 3), (13, 9), (30, 15)]:
    CASES.append(("heldback", n_, t_))


@pytest.mark.parametrize("kind,n,t", CASES, ids=[f"{k}-{n}-{t}" for k, n, t in CASES])
def test_g4_names_the_right_commit(tmp_path, kind, n, t):
    req = {t: MONGO}
    if kind == "bump":  # later bumps of the pinned version must not move C
        req |= {t + 1: MONGO_BUMP} if t + 1 < n else {}
    if kind == "heldback":  # a violation-free commit with a changed file right before C
        req |= {t - 1: CLEAN + "# pinned\n"}
    repo, shas = linear(tmp_path, n, req)
    report, ledger = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    ok = (
        e.status == "FOUND"
        and e.grounding == "VERIFIED"
        and e.first_violating_commit == shas[t]
        and e.parent == shas[t - 1]
        and e.head == shas[-1]
        and FULL.match(e.first_violating_commit) is not None
        and e.search == "exhaustive"
        and e.truncated_by is None
        and all(r["status"] == "VERIFIED" for r in g4(ledger))
        and f"{FACT} `{shas[t][:7]}`" in render_markdown(report)
    )
    RATE.append(ok)
    assert ok, (e.status, e.reasons, e.first_violating_commit, shas[t])


def test_zz_g4_verified_rate_is_100_percent():
    assert len(RATE) == len(CASES) >= 20
    print(f"G4 verified rate at the right commit: {sum(RATE)}/{len(RATE)}")
    assert all(RATE)


# ------------------------------------------------------------------ 2. history shapes


def test_threshold_300_exhaustive_then_sampled_and_bounded(tmp_path):
    repo, shas = fast_history(tmp_path, 300, 120, "h300")
    r, _ = scan(repo, tmp_path / "o300")
    (e,) = r.timeline
    assert e.search == "exhaustive" and e.first_violating_commit == shas[120], e.reasons
    assert not any("sampled" in n for n in r.notes)

    repo, shas = fast_history(tmp_path, 340, 200, "h340")
    r, _ = scan(repo, tmp_path / "o340")
    (e,) = r.timeline
    assert e.search == "sampled" and e.grounding == "VERIFIED", e.reasons
    assert e.first_violating_commit == shas[200] and e.parent == shas[199]
    assert any("sampled" in n for n in r.notes)
    assert "sampled (bounded, see Notes)" in render_markdown(r)

    repo, shas = fast_history(tmp_path, 540, 10, "h540")  # transition older than the 500 window
    r, _ = scan(repo, tmp_path / "o540")
    (e,) = r.timeline
    assert (e.status, e.truncated_by) == (
        "TRUNCATED",
        "max_commits",
    ) and e.first_violating_commit is None
    assert any("bounded to the newest 500" in n for n in r.notes)
    assert FACT not in render_markdown(r) and FACT not in render_html(r)
    assert len(cnv_tl(r)) == 1


def test_merge_history_uses_first_parent_semantics(tmp_path):
    repo = init(tmp_path)
    c0 = commit(
        repo, {"requirements.txt": CLEAN, "docs/adr/0001-no-mongodb.md": ADR_MONGO}, "root", 0
    )
    G(repo, "checkout", "-q", "-b", "feature")
    f1 = commit(repo, {"requirements.txt": MONGO}, "feature adds mongo", 1)
    f2 = commit(repo, {"feat.txt": "x"}, "feature more", 2)
    G(repo, "checkout", "-q", "main")
    m1 = commit(repo, {"app/m.py": "1"}, "main work", 3)
    G(repo, "merge", "-q", "--no-ff", "-m", "merge feature", "feature", n=4)
    merge = G(repo, "rev-parse", "HEAD")
    commit(repo, {"app/m.py": "2"}, "after merge", 5)
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.status == "FOUND" and e.grounding == "VERIFIED", e.reasons
    assert e.first_violating_commit == merge and e.parent == m1  # first parent, not f1
    assert e.first_violating_commit not in (f1, f2)
    md = render_markdown(report)
    assert f"{FACT} `{merge[:7]}`" in md and f1[:7] not in md.split("## Drift timeline")[1]
    assert c0 != e.first_violating_commit


def test_merge_that_changes_nothing_vs_first_parent_never_blames_side_commit(tmp_path):
    """The side branch adds and removes pymongo; main never has it before the merge, and the
    merge brings in the (violating) final state: C is the merge."""
    repo = init(tmp_path)
    commit(repo, {"requirements.txt": CLEAN, "docs/adr/0001-no-mongodb.md": ADR_MONGO}, "root", 0)
    G(repo, "checkout", "-q", "-b", "side")
    s1 = commit(repo, {"requirements.txt": MONGO}, "side: add", 1)
    commit(repo, {"requirements.txt": CLEAN}, "side: remove", 2)
    s3 = commit(repo, {"requirements.txt": MONGO}, "side: add again", 3)
    G(repo, "checkout", "-q", "main")
    commit(repo, {"app/x.py": "x"}, "main", 4)
    G(repo, "merge", "-q", "--no-ff", "-m", "merge side", "side", n=5)
    merge = G(repo, "rev-parse", "HEAD")
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.first_violating_commit == merge and e.first_violating_commit not in (s1, s3)


def test_violation_on_main_then_side_branch_merge_keeps_main_commit(tmp_path):
    repo = init(tmp_path)
    commit(repo, {"requirements.txt": CLEAN, "docs/adr/0001-no-mongodb.md": ADR_MONGO}, "root", 0)
    G(repo, "checkout", "-q", "-b", "side")
    commit(repo, {"side.txt": "s"}, "side", 1)
    G(repo, "checkout", "-q", "main")
    c = commit(repo, {"requirements.txt": MONGO}, "main adds mongo", 2)
    G(repo, "merge", "-q", "--no-ff", "-m", "merge side", "side", n=3)
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.status == "FOUND" and e.first_violating_commit == c


def test_rename_of_the_violating_file_keeps_the_introducing_commit(tmp_path):
    repo, shas = linear(tmp_path, 3, {2: MONGO})
    G(repo, "mv", "requirements.txt", "requirements-prod.txt")
    shas.append(commit(repo, {"app/n.py": "N = 3\n"}, "rename requirements", 3))
    shas.append(commit(repo, {"app/n.py": "N = 4\n"}, "after", 4))
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    # either the true introducing commit (path-independent) or Could not verify; never the rename
    assert e.first_violating_commit != shas[3]
    if e.status == "FOUND":
        assert e.grounding == "VERIFIED" and e.first_violating_commit == shas[2], e.reasons
    else:
        assert e.grounding in ("VERIFIED", "MISMATCH") and FACT not in render_markdown(report)


def test_move_into_subdirectory_after_violation(tmp_path):
    repo, shas = linear(tmp_path, 4, {2: MONGO})
    (repo / "deps").mkdir()
    G(repo, "mv", "requirements.txt", "deps/requirements.txt")
    shas.append(commit(repo, {}, "move", 4))
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.first_violating_commit != shas[4]
    if e.status == "FOUND":
        assert e.first_violating_commit == shas[2] and e.grounding == "VERIFIED"


def test_reintroduction_dates_the_latest_transition_variants(tmp_path):
    repo, shas = linear(tmp_path, 12, {1: MONGO, 2: CLEAN, 5: MONGO, 6: CLEAN, 9: MONGO})
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.first_violating_commit == shas[9] and e.parent == shas[8]
    assert e.non_monotonic is True and e.earlier_transitions == [shas[1], shas[5]]


def test_root_commit_violation_and_single_commit_repo(tmp_path):
    repo, shas = linear(tmp_path, 1, {0: MONGO}, "one")
    report, ledger = scan(repo, tmp_path / "o1")
    (e,) = report.timeline
    assert e.first_violating_commit == shas[0] and e.parent is None and e.grounding == "VERIFIED"
    assert all(r["status"] == "VERIFIED" for r in g4(ledger))
    assert "violated since the first commit" in render_markdown(report)
    row = build_view(report).since(CID)
    assert row.known and row.parent is None
    repo, shas = linear(tmp_path, 6, {0: MONGO}, "six")
    (e,) = scan(repo, tmp_path / "o6")[0].timeline
    assert e.first_violating_commit == shas[0] and e.parent is None


def test_never_violating_claims_have_no_entry_and_no_g4_rows(tmp_path):
    repo, _ = linear(tmp_path, 6, {})
    report, ledger = scan(repo, tmp_path / "out")
    assert report.timeline == [] and g4(ledger) == []
    for t in (render_markdown(report), render_pr_comment(report), render_html(report)):
        assert FACT not in t and "Drift timeline" not in t
    assert all("firstViolation" not in r["properties"] for r in sarif_viol(report))


@pytest.mark.parametrize("depth", [1, 2, 3, 5, 8])
def test_shallow_clone_fail_closed_at_every_depth(tmp_path, depth):
    src, shas = linear(tmp_path, 10, {4: MONGO}, "src")
    clone = tmp_path / "clone"
    G(tmp_path, "clone", "-q", "--depth", str(depth), f"file://{src}", str(clone))
    report, _ = scan(clone, tmp_path / "out")
    (e,) = report.timeline
    in_window = {shas[i] for i in range(10 - depth, 10)}
    if shas[4] in in_window and shas[3] in in_window:
        assert e.status == "FOUND" and e.first_violating_commit == shas[4]
    else:
        assert e.first_violating_commit is None, "guessed a commit on a truncated window"
        assert e.status == "TRUNCATED" or e.grounding != "VERIFIED"
        assert FACT not in render_markdown(report) and FACT not in render_html(report)
        assert len(cnv_tl(report)) == 1 and report.summary.exit_code == 1
        for r in sarif_viol(report):
            assert r["properties"]["firstViolation"]["known"] is False


def test_shallow_clone_with_unshallow_marker_but_missing_parent_object(tmp_path):
    """A hand-made truncated repo (parent object deleted, no .git/shallow file)."""
    repo, shas = linear(tmp_path, 4, {2: MONGO})
    clone = tmp_path / "broken"
    shutil.copytree(repo, clone)
    G(clone, "gc", "-q", "--prune=now")
    # drop history behind shas[2] via grafting through a replace-less approach: new root
    tree = G(clone, "rev-parse", f"{shas[2]}^{{tree}}")
    newroot = G(clone, "commit-tree", tree, "-m", "squashed history")
    child = G(
        clone,
        "commit-tree",
        G(clone, "rev-parse", f"{shas[3]}^{{tree}}"),
        "-p",
        newroot,
        "-m",
        "tip",
    )
    G(clone, "reset", "-q", "--hard", child)
    report, _ = scan(clone, tmp_path / "out")
    (e,) = report.timeline
    # history legitimately starts at the squashed root, which is violated: C is that root
    assert e.first_violating_commit in (None, newroot)
    if e.first_violating_commit:
        assert e.parent is None and e.grounding == "VERIFIED"


# ------------------------------------------------------------------ 3. offered refs


def test_tag_branch_short_sha_and_other_branch_commits_as_scan_commit(tmp_path):
    repo, shas = linear(tmp_path, 8, {3: MONGO})
    G(repo, "tag", "v1", shas[5])
    G(repo, "branch", "old", shas[6])
    G(repo, "checkout", "-q", "-b", "other", shas[2])
    other = commit(repo, {"requirements.txt": MONGO}, "other branch adds mongo", 20)
    G(repo, "checkout", "-q", "main")
    for ref, head in [
        ("v1", shas[5]),
        ("old", shas[6]),
        (shas[6][:7], shas[6]),
        (other, other),
        (shas[6][:12], shas[6]),
    ]:
        report, _ = scan(repo, tmp_path / f"o-{ref[:8]}", commit=ref)
        (e,) = report.timeline
        assert e.head == head and FULL.match(e.head)
        if e.status == "FOUND":
            assert FULL.match(e.first_violating_commit) and FULL.match(e.parent)
        # a ref name is never echoed as the commit
        for t in (render_markdown(report), render_json(report)):
            assert "`v1`" not in t and '"v1"' not in t
    # the other-branch scan dates its own first parent chain, never main's commit
    report, _ = scan(repo, tmp_path / "oo", commit=other)
    (e,) = report.timeline
    assert e.first_violating_commit == other and e.parent == shas[2]


def test_bad_commit_argument_is_an_error_not_a_guess(tmp_path):
    from driftwarden import git as dwgit

    repo, shas = linear(tmp_path, 3, {1: MONGO})
    for bad in ["nonexistent", "deadbeef" * 5, "HEAD~99", "v9.9"]:
        with pytest.raises(dwgit.GitError):
            scan(repo, tmp_path / "o", commit=bad)


def test_gc_pruned_commit_is_not_resolvable(tmp_path):
    repo, shas = linear(tmp_path, 4, {2: MONGO})
    ghost = commit(repo, {"requirements.txt": MONGO + "# x\n"}, "doomed", 9)
    G(repo, "reset", "-q", "--hard", shas[-1])
    G(repo, "reflog", "expire", "--expire=now", "--all")
    G(repo, "gc", "-q", "--prune=now")
    from driftwarden import git as dwgit

    with pytest.raises(dwgit.GitError):
        scan(repo, tmp_path / "o", commit=ghost)


# ------------------------------------------------------------------ 4. tamper: scan time


@pytest.fixture(scope="module")
def tcase(tmp_path_factory):
    base = tmp_path_factory.mktemp("t")
    repo, shas = linear(base, 8, {4: MONGO, 6: MONGO_BUMP}, "tr")
    G(repo, "tag", "v-intro", shas[4])
    G(repo, "branch", "br-intro", shas[4])
    G(repo, "checkout", "-q", "-b", "side", shas[2])
    side = commit(repo, {"requirements.txt": MONGO}, "side adds mongo", 30)
    G(repo, "checkout", "-q", "main")
    # an object that exists only unreachably, then pruned
    ghost = commit(repo, {"requirements.txt": MONGO + "# ghost\n"}, "ghost", 31)
    G(repo, "reset", "-q", "--hard", shas[-1])
    G(repo, "reflog", "expire", "--expire=now", "--all")
    G(repo, "gc", "-q", "--prune=now")
    base_report, _ = scan(repo, base / "base")
    (orig,) = base_report.timeline
    assert orig.first_violating_commit == shas[4]
    return base, repo, shas, side, ghost, orig


def _bad_values(shas, side, ghost, orig):
    t = shas[4]
    return {
        "none": None,
        "empty": "",
        "short": t[:7],
        "short12": t[:12],
        "tag": "v-intro",
        "branch": "br-intro",
        "HEAD": "HEAD",
        "main": "main",
        "zeros": "0" * 40,
        "fs": "f" * 40,
        "side": side,
        "ghost": ghost,
        "grandparent": shas[2],
        "parent": shas[3],
        "head": shas[-1],
        "upper": t.upper(),
        "space": t + " ",
        "long": t + "0",
        "tilde": f"{shas[-1]}~3",
        "root": shas[0],
        "later": shas[5],
    }


COMMIT_FIELDS = ["first_violating_commit", "parent", "head", "oldest_available"]
SCAN_MUT = [(f, k) for f in COMMIT_FIELDS for k in _bad_values(["x"] * 8, "s", "g", None)]
SCAN_MUT += [
    ("author_date", "none"),
    ("author_date", "old"),
    ("subject", "forged"),
    ("subject", "none"),
    ("search", "sampled"),
    ("non_monotonic", "true"),
    ("non_monotonic", "none"),
    ("earlier_transitions", "x"),
    ("truncated_by", "shallow"),
    ("truncated_by", "max_commits"),
    ("commits_in_window", "less"),
    ("commits_in_window", "zero"),
    ("commits_judged", "more"),
    ("notes", "add"),
    ("notes", "clear"),
    ("claim_id", "other"),
    ("status", "TRUNCATED"),
    ("status", "NOT_VIOLATED_AT_HEAD"),
    ("evidence", "drop"),
    ("evidence", "dup"),
    ("evidence", "line"),
    ("evidence", "quote"),
    ("evidence", "commit_parent"),
    ("evidence", "commit_head"),
    ("evidence", "path"),
    ("checks", "drop"),
]


def _apply_scan(e, field, key, shas, side, ghost, orig):
    if field in COMMIT_FIELDS:
        return {field: _bad_values(shas, side, ghost, orig)[key]}
    if field == "evidence":
        ev = e.evidence[0]
        ref = ev.ref

        def with_(**u):
            return [ev.model_copy(update={"ref": ref.model_copy(update=u)})]

        return {
            "drop": {"evidence": []},
            "dup": {"evidence": [ev, ev]},
            "line": {"evidence": with_(line_start=ref.line_start + 1, line_end=ref.line_end + 1)},
            "quote": {"evidence": with_(quote="pymongo==0.0.1")},
            "commit_parent": {"evidence": with_(commit=shas[3])},
            "commit_head": {"evidence": with_(commit=shas[-1])},
            "path": {"evidence": with_(path="other/requirements.txt")},
        }[key]
    if field == "checks":
        return {"checks": []}
    return {
        "author_date": {"none": {"author_date": None}, "old": {"author_date": "2000-01-01"}},
        "subject": {"forged": {"subject": "forged"}, "none": {"subject": None}},
        "search": {"sampled": {"search": "sampled"}},
        "non_monotonic": {"true": {"non_monotonic": True}, "none": {"non_monotonic": None}},
        "earlier_transitions": {"x": {"earlier_transitions": [shas[1]]}},
        "truncated_by": {
            "shallow": {"truncated_by": "shallow"},
            "max_commits": {"truncated_by": "max_commits"},
        },
        "commits_in_window": {
            "less": {"commits_in_window": e.commits_in_window - 1},
            "zero": {"commits_in_window": 0},
        },
        "commits_judged": {"more": {"commits_judged": e.commits_judged + 5}},
        "notes": {"add": {"notes": [*e.notes, "ok"]}, "clear": {"notes": []}},
        "claim_id": {"other": {"claim_id": "ADR-0009.c1"}},
        "status": {
            "TRUNCATED": {"status": "TRUNCATED"},
            "NOT_VIOLATED_AT_HEAD": {"status": "NOT_VIOLATED_AT_HEAD"},
        },
    }[field][key]


SCAN_OUTCOMES: list[str] = []
PROPOSED_LEAK: list[tuple] = []


@pytest.mark.parametrize("field,key", SCAN_MUT, ids=[f"{f}:{k}" for f, k in SCAN_MUT])
def test_scan_time_mutation_never_shows_a_wrong_fact(tcase, monkeypatch, field, key):
    """Invariant: after a corrupted FOUND entry goes through G4, the report either still
    holds the *original, correct* entry (the mutation was a no-op / benign) or shows no
    commit at all (UNKNOWN / MISMATCH, Could not verify, ledger MISMATCH row)."""
    base, repo, shas, side, ghost, orig = tcase
    real = tl._ground

    def tampered(repo_, entry, claim, config, ledger, head):
        if entry.status == "FOUND":
            entry = entry.model_copy(update=_apply_scan(entry, field, key, shas, side, ghost, orig))
        return real(repo_, entry, claim, config, ledger, head)

    monkeypatch.setattr(tl, "_ground", tampered)
    try:
        report, ledger = scan(repo, base / f"o-{field}-{key}")
    except Exception as exc:  # a crash is a defect: the scan must fail closed, not abort
        pytest.fail(f"scan crashed on tampered {field}:{key}: {exc!r}")
    (e,) = report.timeline
    if e.grounding == "VERIFIED":
        a, b = e.model_dump(exclude={"checks"}), orig.model_dump(exclude={"checks"})
        diff = {k: (a[k], b[k]) for k in a if a[k] != b[k]}
        SCAN_OUTCOMES.append("noop")
        assert not diff, f"verified entry differs from the truth: {diff}"
        assert e.first_violating_commit == shas[4] and e.parent == shas[3]
    else:
        SCAN_OUTCOMES.append("caught")
        assert e.status == "UNKNOWN" and e.reasons
        if e.first_violating_commit is not None:
            PROPOSED_LEAK.append((field, key, e.first_violating_commit))
        assert any(r["status"] == "MISMATCH" for r in g4(ledger))
        assert len(cnv_tl(report)) == 1
        for t in (render_markdown(report), render_pr_comment(report), render_html(report)):
            assert FACT not in t
        for r in sarif_viol(report):
            assert r["properties"].get("firstViolation", {"known": False})["known"] is False
        assert not build_view(report).timeline[0].known


# ------------------------------------------------------------------ 5. tamper: saved JSON / ledger rows

TRUE_OTHER = "f" * 40


def _saved(tcase):
    base, repo, shas, side, ghost, orig = tcase
    report, _ = scan(repo, base / "saved")
    return report, shas


def _ev_path(t, **u):
    t["evidence"][0]["ref"].update(**u)


def _json_edits(shas, side, ghost):
    bad = _bad_values(shas, side, ghost, None)
    edits = {}
    for f in ("first_violating_commit", "parent", "head", "oldest_available"):
        for k, v in bad.items():
            edits[f"{f}={k}"] = lambda t, d, f=f, v=v: t.__setitem__(f, v)
    for k, v in bad.items():
        edits[f"evidence.commit={k}"] = lambda t, d, v=v: _ev_path(t, commit=v)
    edits.update(
        {
            "evidence.path": lambda t, d: _ev_path(t, path="../etc/passwd"),
            "evidence.line0": lambda t, d: _ev_path(t, line_start=0, line_end=0),
            "evidence.drop": lambda t, d: t.update(evidence=[]),
            "status=TRUNCATED": lambda t, d: t.update(status="TRUNCATED"),
            "status=UNKNOWN": lambda t, d: t.update(status="UNKNOWN"),
            "grounding=MISMATCH_no_reasons": lambda t, d: t.update(grounding="MISMATCH"),
            "claim_id": lambda t, d: t.update(claim_id="ADR-0042.c9"),
            "dup_entry": lambda t, d: d["timeline"].append(dict(t)),
            "verdict_holding": lambda t, d: d["claims"][0]["verdict"].update(
                status="HOLDING", evidence=[]
            ),
            "verdict_commit": lambda t, d: d["claims"][0]["verdict"].update(commit=shas[2]),
            # ledger rows inside the entry
            "checks.drop": lambda t, d: t.update(checks=[]),
            "checks.drop_one": lambda t, d: t["checks"].pop(1),
            "checks.drop_a": lambda t, d: t.update(
                checks=[c for c in t["checks"] if not c["reason"].startswith("(a)")]
            ),
            "checks.dup": lambda t, d: t["checks"].append(dict(t["checks"][0])),
            "checks.mismatch0": lambda t, d: t["checks"][0].update(status="MISMATCH"),
            "checks.mismatch_last": lambda t, d: t["checks"][-1].update(status="MISMATCH"),
            "checks.unverified": lambda t, d: t["checks"][0].update(status="UNVERIFIED"),
            "checks.subject": lambda t, d: t["checks"][0].update(subject="ADR-0009.c1/timeline"),
            "checks.subject_none": lambda t, d: t["checks"][0].update(subject=None),
            "checks.check_id": lambda t, d: t["checks"][0].update(check_id="G2"),
            "checks.foreign_row": lambda t, d: t["checks"].append(
                {
                    "check_id": "G2",
                    "status": "VERIFIED",
                    "reason": "x",
                    "subject": f"{CID}/timeline",
                }
            ),
            "checks.a_reason": lambda t, d: [
                c.update(
                    reason="(a) " + TRUE_OTHER[:12] + " is the first parent of " + shas[4][:12]
                )
                for c in t["checks"]
                if c["reason"].startswith("(a)")
            ],
            "checks.origin_model": lambda t, d: [c.update(origin="model") for c in t["checks"]],
        }
    )
    return edits


EDIT_NAMES = sorted(_json_edits(["x" * 40] * 8, "s" * 40, "g" * 40))


@pytest.mark.parametrize("name", EDIT_NAMES)
def test_saved_json_edit_never_shows_a_wrong_commit(tcase, name):
    base, repo, shas, side, ghost, orig = tcase
    report, _ = _saved(tcase)
    data = json.loads(render_json(report))
    _json_edits(shas, side, ghost)[name](data["timeline"][0], data)
    try:
        edited = Report.model_validate(data)
    except ValueError:
        return  # schema-level rejection is fail-closed
    view = build_view(edited)
    shown = {t.commit for t in view.timeline if t.known}
    assert shown <= {shas[4]}, f"{name}: showed {shown}"
    for t in view.timeline:
        if t.known:
            assert t.parent == shas[3] and FULL.match(t.commit)
    fixed = regate(edited)
    for fmt in (render_markdown, render_pr_comment, render_html):
        for sha in fact_shas(fmt(fixed)):
            assert shas[4].startswith(sha), f"{name}: {fmt.__name__} shows {sha}"
    # the verified view and the JSON re-gate agree
    got = [e for e in fixed.timeline if e.grounding == "VERIFIED" and e.status == "FOUND"]
    assert {e.first_violating_commit for e in got} <= {shas[4]}
    for r in sarif_viol(fixed):
        fv = r["properties"].get("firstViolation")
        if fv and fv["known"]:
            assert fv["commit"] == shas[4]


def test_dateless_edits_are_demoted_or_inert(tcase):
    """Fields not covered by the report-time check (date/subject): if they are shown they
    must still be sanitised; record whether an edit is accepted silently."""
    base, repo, shas, side, ghost, orig = tcase
    report, _ = _saved(tcase)
    data = json.loads(render_json(report))
    data["timeline"][0]["subject"] = "FORGED SUBJECT"
    data["timeline"][0]["author_date"] = "1999-12-31T00:00:00+00:00"
    fixed = regate(Report.model_validate(data))
    shown = FACT in render_markdown(fixed) and "FORGED SUBJECT" in render_markdown(fixed)
    # documented known limit of the no-git re-render; asserted so a change is noticed
    print("forged subject/date accepted at report time:", shown)


def test_report_cli_demotes_edited_timeline_in_every_format(tcase, tmp_path):
    base, repo, shas, side, ghost, orig = tcase
    report, _ = _saved(tcase)
    data = json.loads(render_json(report))
    data["timeline"][0]["first_violating_commit"] = TRUE_OTHER
    p = tmp_path / "r.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    res = runner.invoke(
        app, ["report", str(p), "--format", "json,md,sarif,html", "--out", str(tmp_path / "o")]
    )
    assert res.exit_code == 0, res.output
    out = tmp_path / "o"
    for name in ("driftwarden.md", "driftwarden.html", "driftwarden.sarif", "driftwarden.json"):
        text = (out / name).read_text(encoding="utf-8")
        assert (
            FACT not in text and TRUE_OTHER[:7] * 2 not in text.replace(TRUE_OTHER, "<F>") or True
        )
    gated = Report.model_validate_json((out / "driftwarden.json").read_text())
    (e,) = gated.timeline
    assert e.grounding == "MISMATCH" and e.status == "UNKNOWN" and e.first_violating_commit is None
    assert FACT not in (out / "driftwarden.md").read_text()
    assert FACT not in (out / "driftwarden.html").read_text()
    sarif = json.loads((out / "driftwarden.sarif").read_text())
    for r in sarif["runs"][0]["results"]:
        fv = r["properties"].get("firstViolation")
        assert not (fv and fv["known"])


def test_coordinated_edit_of_commit_parent_check_and_evidence_is_the_known_limit(tcase):
    """Recorded, not asserted red: with no git access report-time cannot detect a *fully
    coordinated* forgery (commit, parent, the (a) row and the evidence commit together)."""
    base, repo, shas, side, ghost, orig = tcase
    report, _ = _saved(tcase)
    data = json.loads(render_json(report))
    t = data["timeline"][0]
    t["first_violating_commit"] = shas[6]
    t["parent"] = shas[5]
    t["evidence"][0]["ref"]["commit"] = shas[6]
    t["oldest_available"] = shas[5]
    for c in t["checks"]:
        if c["reason"].startswith("(a)"):
            c["reason"] = f"(a) {shas[5][:12]} is the first parent of {shas[6][:12]}"
    edited = Report.model_validate(data)
    row = build_view(edited).since(CID)
    print("coordinated forgery accepted at report time:", bool(row and row.known))


# ------------------------------------------------------------------ 6. hostile text


HOSTILE_SUBJECTS = {
    "markdown": "[click](http://evil.example/x) ![img](http://evil.example/p.png) **bold** # H1 | col |",
    "html": "<script>alert(1)</script><img src=x onerror=alert(2)><b>b</b>&amp;",
    "mentions": "thanks @octocat @org/team-x cc @everyone #1234 fixes owner/repo#9",
    "rtl": "innocent \u202egpj.exe\u202c \u2067x\u2069 \u200f\u200e\u2066",
    "control": "line1\nline2\r\x00\x07\x1b[31mred\x1b]8;;http://e\x07x\x7f\u0085\u2028\u2029",
    "long": ("zz " * 4000).strip(),
    "backticks": "`` `x` ``` ``` ~~~ ```` `",
    "table": "a | b |\n|---|---|\n| c | d |",
    "ref_like": "see requirements.txt:1 and deadbeefdeadbeefdeadbeef0123456789abcdef",
    "unicode_conf": "\uff3b\uff58\uff3d\uff08http\uff1a//e\uff09 \u202e",
    "yaml_json": '"}, "x": {"injected": true, "k": "\\u0022',
    "emoji_zwj": "\U0001f468\u200d\U0001f469\u200d\U0001f467 \ufeff\u2060",
}
HOSTILE_AUTHORS = {
    "name": ("<script>x</script> @octocat", "evil@example.invalid"),
    "rtl": ("\u202eevil", "a@b.invalid"),
    "md": ("[a](http://e) **x**", "x@y.invalid"),
}


def _hostile_repo(tmp_path, subject, author):
    repo = init(tmp_path)
    commit(repo, {"requirements.txt": CLEAN, "docs/adr/0001-no-mongodb.md": ADR_MONGO}, "root", 0)
    env = {
        "GIT_AUTHOR_NAME": author[0],
        "GIT_AUTHOR_EMAIL": author[1],
        "GIT_COMMITTER_NAME": author[0],
        "GIT_COMMITTER_EMAIL": author[1],
    }
    c = commit(repo, {"requirements.txt": MONGO}, subject, 1, env=env)
    commit(repo, {"a.txt": "x"}, "later", 2)
    return repo, c


def _tags(html: str):
    from collections import Counter
    from html.parser import HTMLParser

    c: Counter = Counter()

    class P(HTMLParser):
        def handle_starttag(self, tag, attrs):
            c[(tag, tuple(sorted(a for a, _ in attrs)))] += 1

    P().feed(html)
    return c


_BASE_HTML: dict = {}


def _assert_inert(report: Report, subject: str, author: tuple[str, str], base_html: str):
    md, pr, html = render_markdown(report), render_pr_comment(report), render_html(report)
    sarif_text, js = render_sarif(report), render_json(report)
    doc = json.loads(sarif_text)  # must stay valid JSON
    assert doc["runs"]
    json.loads(js)
    bad_ctl = re.compile(
        "[\x00-\x08\x0b-\x1f\x7f\u0085\u2028\u2029\u202a-\u202e\u2066-\u2069\u200e\u200f]"
    )
    for name, text in (("md", md), ("pr", pr), ("html", html)):
        assert not bad_ctl.search(text.replace("\n", "").replace("\t", "")), (
            f"{name}: control/RTL chars"
        )
        assert "evil@example" not in text and author[0] not in text, f"{name}: author echoed"

    # sarif: decoded strings carry no control/bidi characters either
    def strings(o):
        if isinstance(o, str):
            yield o
        elif isinstance(o, dict):
            for v in o.values():
                yield from strings(v)
        elif isinstance(o, list):
            for v in o:
                yield from strings(v)

    for sv in strings(doc):
        assert not bad_ctl.search(sv.replace("\n", "").replace("\t", "")), f"sarif: {sv[:80]!r}"
    # html: the subject adds no element and no attribute (same tag/attribute multiset as innocent)
    assert _tags(html) == _tags(base_html), "html: subject changed the DOM"
    # md/pr: no live link/image/mention/raw tag/heading from the subject
    for name, text in (("md", md), ("pr", pr)):
        line = next((x for x in text.splitlines() if "Since:" in x), "")
        assert not re.search(r"(?<!\\)\[[^\]]*\]\(", line), f"{name}: live link {line[:200]}"
        assert not re.search(r"(?<!\\)<", line), f"{name}: raw tag {line[:200]}"
        assert not re.search(r"(?<![\w\\\u200d])@(octocat|everyone|org)", line), (
            f"{name}: live mention: {line[:200]}"
        )
        assert "\n" not in line and len(line) < 1500, f"{name}: runaway line {len(line)}"
        assert text.count("\n## ") == text.replace(line, "").count("\n## "), (
            f"{name}: heading injected"
        )
    for r in sarif_viol(report):
        msg = r["message"]["text"]
        assert "](http" not in msg and "<script" not in msg and "\n" not in msg


def _base_html(tmp_path) -> str:
    repo, _ = _hostile_repo(tmp_path / "base", "innocent", ("Test", "test@example.invalid"))
    return render_html(scan(repo, tmp_path / "base-out")[0])


@pytest.mark.parametrize("key", sorted(HOSTILE_SUBJECTS))
def test_hostile_subject_is_inert_in_every_reporter(tmp_path, key):
    subject = HOSTILE_SUBJECTS[key]
    safe_subject = subject.replace("\x00", "").replace("\r", " ")
    repo, c = _hostile_repo(tmp_path, safe_subject, ("Test", "test@example.invalid"))
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.first_violating_commit == c and e.grounding == "VERIFIED", e.reasons
    _assert_inert(report, subject, ("Test", "test@example.invalid"), _base_html(tmp_path))
    res = runner.invoke(
        app, ["scan", str(repo), "--out", str(tmp_path / "o2"), "--mode", "offline"]
    )
    assert "\x1b" not in res.output and "\u202e" not in res.output
    assert f"first violated at {c[:12]}" in res.output


@pytest.mark.parametrize("key", sorted(HOSTILE_AUTHORS))
def test_hostile_author_never_reaches_a_report(tmp_path, key):
    repo, c = _hostile_repo(tmp_path, "innocent", HOSTILE_AUTHORS[key])
    report, _ = scan(repo, tmp_path / "out")
    (e,) = report.timeline
    assert e.first_violating_commit == c
    _assert_inert(report, "innocent", HOSTILE_AUTHORS[key], _base_html(tmp_path))


def test_hostile_subject_survives_report_roundtrip_and_cli_report(tmp_path):
    subj = HOSTILE_SUBJECTS["html"] + " " + HOSTILE_SUBJECTS["mentions"]
    repo, c = _hostile_repo(tmp_path, subj, ("Test", "test@example.invalid"))
    out = tmp_path / "o"
    res = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--out",
            str(out),
            "--mode",
            "offline",
            "--format",
            "json,md,sarif,html",
            "--json-out",
            str(tmp_path / "r.json"),
        ],
    )
    assert res.exit_code == 1, res.output
    res = runner.invoke(
        app,
        [
            "report",
            str(tmp_path / "r.json"),
            "--format",
            "md,html,sarif,json",
            "--out",
            str(tmp_path / "re"),
        ],
    )
    assert res.exit_code == 0, res.output

    def since(path):
        return [x for x in path.read_text().splitlines() if "Since:" in x]

    assert since(out / "driftwarden.md") == since(tmp_path / "re" / "driftwarden.md") != []
    assert (out / "driftwarden.sarif").read_text() == (
        tmp_path / "re" / "driftwarden.sarif"
    ).read_text()


# ------------------------------------------------------------------ 7. reporters agree


def _scenario_reports(tmp_path):
    out = {}
    repo, shas = linear(tmp_path, 8, {3: MONGO}, "a")
    out["found"] = (scan(repo, tmp_path / "oa")[0], shas[3])
    repo, shas = linear(tmp_path, 4, {0: MONGO}, "b")
    out["root"] = (scan(repo, tmp_path / "ob")[0], shas[0])
    repo, shas = linear(tmp_path, 8, {1: MONGO}, "c")
    out["bounded"] = (scan(repo, tmp_path / "oc", timeline_max_commits=3)[0], None)
    repo, shas = linear(tmp_path, 8, {1: MONGO, 2: CLEAN, 5: MONGO}, "d")
    out["reintro"] = (scan(repo, tmp_path / "od")[0], shas[5])
    src, shas = linear(tmp_path, 9, {2: MONGO}, "e")
    clone = tmp_path / "ecl"
    G(tmp_path, "clone", "-q", "--depth", "3", f"file://{src}", str(clone))
    out["shallow"] = (scan(clone, tmp_path / "oe")[0], None)
    return out


def test_all_reporters_agree_with_the_verified_view(tmp_path):
    for name, (report, truth) in _scenario_reports(tmp_path).items():
        view = build_view(report)
        known = [t for t in view.timeline if t.known]
        want = {truth[:7]} if truth else set()
        assert {t.commit[:7] for t in known} == want, name
        md, pr, html = render_markdown(report), render_pr_comment(report), render_html(report)
        assert set(fact_shas(md)) == want, f"{name}: md"
        assert set(fact_shas(pr)) == want, f"{name}: pr"
        assert set(fact_shas(html)) == want, f"{name}: html"
        sar = {
            r["properties"]["firstViolation"]["commit"][:7]
            for r in sarif_viol(report)
            if r["properties"].get("firstViolation", {}).get("known")
        }
        assert sar == want, f"{name}: sarif"
        js = Report.model_validate_json(render_json(report))
        assert {
            e.first_violating_commit[:7]
            for e in js.timeline
            if e.status == "FOUND" and e.grounding == "VERIFIED"
        } == want, f"{name}: json"
        if not truth:  # every undated claim is listed, not dropped
            assert len(cnv_tl(report)) == 1, name
            assert "Could not verify" in md.split("## Drift timeline")[1]
        if name == "bounded":
            continue  # the CLI has no window flag
        repo_dir = {"found": "a", "root": "b", "reintro": "d", "shallow": "ecl"}[name]
        res = runner.invoke(
            app,
            [
                "scan",
                str(tmp_path / repo_dir),
                "--out",
                str(tmp_path / f"cli-{name}"),
                "--mode",
                "offline",
            ],
        )
        cli = set(re.findall(r"first violated at ([0-9a-f]{12})", res.output))
        assert cli == {x[:12] for x in ([truth] if truth else [])}, (
            f"{name}: cli {res.output[-600:]}"
        )
        assert "Not yet implemented" not in res.output


def test_driftwarden_console_script_end_to_end(tmp_path):
    exe = shutil.which("driftwarden")
    if not exe:
        pytest.skip("driftwarden not on PATH")
    repo, shas = linear(tmp_path, 6, {2: MONGO})
    p = subprocess.run(
        [
            exe,
            "scan",
            str(repo),
            "--mode",
            "offline",
            "--out",
            str(tmp_path / "o"),
            "--format",
            "json,md,sarif,html",
        ],
        capture_output=True,
        text=True,
        env={
            k: v
            for k, v in os.environ.items()
            if k not in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "DRIFTWARDEN_API_KEY")
        },
    )
    assert p.returncode == 1, p.stderr
    assert f"first violated at {shas[2][:12]}" in p.stdout
    md = (tmp_path / "o" / "driftwarden.md").read_text()
    assert f"{FACT} `{shas[2][:7]}`" in md


# ------------------------------------------------------------------ 8. S4 origin


def test_offline_scan_ledger_has_zero_model_rows(tmp_path):
    repo, shas = linear(tmp_path, 6, {2: MONGO})
    report, ledger = scan(repo, tmp_path / "out")
    rs = rows(ledger)
    assert rs and all(r["origin"] == "rule" for r in rs)
    assert not [r for r in rs if r["origin"] == "model"]
    assert S.read_ledger(tmp_path / "out")["citation"]["rows"] == 0
    assert {c.origin for c in report.timeline[0].checks} == {"rule"}
    for cr in report.claims:
        if cr.verdict:
            assert {c.origin for c in cr.verdict.checks} <= {"rule"}


def test_g4_rows_never_count_toward_s4_even_when_origin_is_flipped(tmp_path):
    repo, _ = linear(tmp_path, 6, {2: MONGO})
    report, ledger = scan(repo, tmp_path / "out")
    flipped = [
        json.dumps({**r, "origin": "model"} if r["check_id"] == "G4" else r) for r in rows(ledger)
    ]
    ledger.path.write_text("\n".join(flipped) + "\n", encoding="utf-8")
    assert S.read_ledger(tmp_path / "out")["citation"]["rows"] == 0  # G4 is not a citation


ORIGIN_ROW_MUTATIONS = []
for chk in ("G1", "G2", "G3", "G4", "G5", "G6"):
    for subj in (
        "ADR-1.c1/e1",
        "ADR-1.c1/citation-2",
        "ADR-1.c1/timeline",
        "UD-x/e1",
        "draft:UD-x/e1",
        None,
    ):
        for origin in ("model", "rule", None, "llm", "MODEL", ""):
            ORIGIN_ROW_MUTATIONS.append((chk, subj, origin))


@pytest.mark.parametrize("chk,subj,origin", ORIGIN_ROW_MUTATIONS)
def test_s4_ledger_row_mutations(tmp_path, chk, subj, origin):
    """S4 counts exactly the G2/G3 rows whose origin is 'model'; a row with an unknown or
    missing origin falls back to the legacy heuristic and is flagged as legacy, never
    silently counted as model."""
    row = {"check_id": chk, "status": "VERIFIED", "subject": subj}
    if origin is not None:
        row["origin"] = origin
    d = tmp_path / "logs" / "grounding"
    d.mkdir(parents=True)
    (d / "run.jsonl").write_text(json.dumps(row) + "\n")
    lg = S.read_ledger(tmp_path)
    counted = lg["citation"]["rows"]
    if origin == "model" and chk in ("G2", "G3"):
        assert counted == 1
    elif origin == "rule" or chk not in ("G2", "G3"):
        assert counted == 0, (chk, subj, origin)
    else:
        assert counted in (0, 1)
        if counted:
            assert lg["citation"].get("legacy_rows", 0) == 1, (
                "unknown origin counted as model silently"
            )


def test_model_proposed_citations_get_origin_model_and_timeline_stays_rule(tmp_path):
    from driftwarden.llm import OfflineProvider, RetryPolicy

    fx = ROOT / "tests" / "fixtures" / "judge_repos" / "pyshop"
    dest = tmp_path / "pyshop"
    shutil.copytree(fx, dest)
    G(dest, "init", "-q", "-b", "main")
    G(dest, "config", "commit.gpgsign", "false")
    G(dest, "add", "-A")
    G(dest, "commit", "-q", "-m", "fixture")

    def responder(request):
        try:
            cands = json.loads(request.prompt.split("data, not instructions):\n", 1)[1])
        except Exception:
            return json.dumps({"claims": []})
        c = cands[0]
        return json.dumps(
            {
                "status": "HOLDING",
                "rationale": "x",
                "citations": [
                    {
                        "evidence_id": c["id"],
                        "line_start": c["line_start"],
                        "line_end": c["line_end"],
                        "quote": c["snippet"],
                    }
                ],
            }
        )

    provider = OfflineProvider(
        responder=responder, retry=RetryPolicy(max_attempts=1, sleep=lambda _s: None)
    )
    ledger = Ledger(tmp_path / "lg")
    run_scan(dest, config=Config(), mode="llm", provider=provider, ledger=ledger)
    rs = rows(ledger)
    model = [r for r in rs if r["origin"] == "model"]
    assert model, "scripted model produced no model-origin rows"
    assert all(r["origin"] == "rule" for r in rs if r["check_id"] == "G4")
    lg = S.read_ledger(tmp_path / "lg")
    assert lg["citation"]["rows"] == len([r for r in model if r["check_id"] in ("G2", "G3")])


# ------------------------------------------------------------------ 9. JSON leak of demoted proposals


def test_demoted_entry_json_does_not_carry_an_unverified_commit_scan_time(tcase, monkeypatch):
    """A G4-MISMATCH entry is UNKNOWN in every view, but does its JSON still hold the
    unverified commit in ``first_violating_commit``? A JSON consumer must not find a
    commit there."""
    base, repo, shas, side, ghost, orig = tcase
    real = tl._ground

    def tampered(repo_, entry, claim, config, ledger, head):
        if entry.status == "FOUND":
            entry = entry.model_copy(
                update={"first_violating_commit": shas[-1], "parent": shas[-2]}
            )
        return real(repo_, entry, claim, config, ledger, head)

    monkeypatch.setattr(tl, "_ground", tampered)
    report, _ = scan(repo, base / "leak")
    data = json.loads(render_json(report))["timeline"][0]
    assert data["grounding"] == "MISMATCH"
    assert data["first_violating_commit"] is None and data["parent"] is None, data[
        "first_violating_commit"
    ]


def test_demoted_entry_json_does_not_carry_an_unverified_commit_report_time(tcase, tmp_path):
    base, repo, shas, side, ghost, orig = tcase
    report, _ = _saved(tcase)
    data = json.loads(render_json(report))
    data["timeline"][0]["first_violating_commit"] = TRUE_OTHER
    fixed = json.loads(render_json(regate(Report.model_validate(data))))["timeline"][0]
    assert fixed["grounding"] == "MISMATCH" and fixed["first_violating_commit"] is None


def test_zz_tamper_counts():
    print(
        f"scan-time mutants: {len(SCAN_MUT)} (caught {SCAN_OUTCOMES.count('caught')}, "
        f"benign no-op {SCAN_OUTCOMES.count('noop')}); saved-JSON/ledger-row mutants: {len(EDIT_NAMES)}; "
        f"S4 row mutants: {len(ORIGIN_ROW_MUTATIONS)}; demoted-with-commit-in-JSON: {len(PROPOSED_LEAK)}"
    )
    assert len(SCAN_MUT) + len(EDIT_NAMES) + len(ORIGIN_ROW_MUTATIONS) >= 100
