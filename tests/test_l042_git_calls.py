"""L-042: a timeline judgement costs a fixed, small number of git processes.

Every git call is a process. Before L-042 one judged commit cost about twelve of them
(root and commit looked up twice, the tree listed three times, every manifest fetched
with its own ``git show``, the cited file read once for G2 and once for G3), and the
G4 check judges the window a second time. The timeline system tests judge hundreds of
thousands of commits, which is what made the CI coverage job run for 90 minutes.

These tests pin both halves of the change: the results are the ones the one-call-each
readers give (``scan_manifests``, ``blob_at``, ``load_snapshot``), and the number of git
processes stays inside a budget counted here, not measured on a clock.
"""

from __future__ import annotations

import dataclasses
import os
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from conftest import GIT_ENV
from driftwarden import git as dgit
from driftwarden.claims import structure_scan
from driftwarden.config import Config
from driftwarden.discover.adr import scan_adrs
from driftwarden.grounding.verify import GitReads, verify_dependency, verify_source_quote
from driftwarden.index.manifests import scan_manifests
from driftwarden.judge import Judge
from driftwarden.judge.evidence import load_snapshot, load_snapshot_at
from driftwarden.judge.judge import verify_evidence
from driftwarden.models import Claim
from driftwarden.timeline import SnapshotCache, first_violation

ADR = """# 1. No MongoDB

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


def run(repo: Path, *args: str, n: int = 0) -> str:
    date = f"@{1767225600 + n * 3600} +0000"
    env = {**os.environ, **GIT_ENV, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
    proc = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def write(repo: Path, files: dict[str, str | bytes]) -> None:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")


def new_repo(path: Path) -> Path:
    path.mkdir(parents=True)
    run(path, "init", "-q", "-b", "main")
    run(path, "config", "commit.gpgsign", "false")
    return path


def commit(repo: Path, msg: str, n: int) -> str:
    run(repo, "add", "-A", n=n)
    run(repo, "commit", "-q", "--allow-empty", "-m", msg, n=n)
    return run(repo, "rev-parse", "HEAD").strip()


def history(tmp_path: Path, n: int, k: int) -> tuple[Path, list[str]]:
    """n commits; pymongo is in requirements.txt from commit k on. The ADR is in commit 0."""
    repo = new_repo(tmp_path / "h")
    shas = []
    for i in range(n):
        files = {"requirements.txt": MONGO if i >= k else CLEAN, "app/counter.py": f"N = {i}\n"}
        if i == 0:
            files["docs/adr/0001-no-mongodb.md"] = ADR
        write(repo, files)
        shas.append(commit(repo, f"commit {i}", i))
    return repo, shas


def the_claim(repo: Path) -> Claim:
    sets = structure_scan(scan_adrs(repo).decisions, repo, mode="offline")
    claims = [c for s in sets for c in s.claims if c.kind == "forbid"]
    assert len(claims) == 1, claims
    return claims[0]


@pytest.fixture
def git_calls(monkeypatch):
    """Counts the git processes driftwarden starts, by git subcommand."""
    calls: Counter[str] = Counter()
    real = dgit._run_bytes

    def counted(args, cwd, stdin=None):
        calls[args[0]] += 1
        return real(args, cwd, stdin)

    monkeypatch.setattr(dgit, "_run_bytes", counted)
    return calls


def mixed_repo(tmp_path: Path) -> tuple[Path, str]:
    """Manifests of every awkward kind: nested, UTF-16, malformed, under node_modules,
    reached through a symlink, excluded by config, next to source and binary files."""
    repo = new_repo(tmp_path / "mixed")
    write(
        repo,
        {
            "requirements.txt": MONGO,
            "services/api/requirements.txt": "flask==3.0.0\n",
            "web/package.json": '{"dependencies": {"left-pad": "1.3.0"}}\n',
            "broken/package.json": '{"dependencies": ',
            "node_modules/dep/package.json": '{"dependencies": {"hidden": "1.0.0"}}\n',
            "legacy/requirements.txt": "django==1.11\n",
            "utf16/requirements.txt": "\ufeffredis==5.0.0\n".encode("utf-16-le"),
            "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n",
            "deploy/values.yaml": "replicas: 2\n",
            "app/main.py": "import requests\n",
            "bin/worker": "#!/usr/bin/env python3\nimport pymongo\n",
            "logo.png": b"\x89PNG\r\n\x1a\n\x00\x00",
            "README.md": "# mixed\n",
        },
    )
    os.symlink("../requirements.txt", repo / "app" / "requirements.txt")
    return repo, commit(repo, "mixed", 0)


def as_data(snap) -> dict:
    """A snapshot as plain data (private caches left out)."""
    return {
        "root": snap.root,
        "commit": snap.commit,
        "files": [dataclasses.asdict(f) for f in snap.files],
        "source": snap.files.source,
        "imports": [dataclasses.asdict(e) for e in snap.imports.edges],
        "manifests": [dataclasses.asdict(m) for m in snap.manifests],
        "texts": snap.texts,
        "skipped": snap.skipped,
    }


# ------------------------------------------------------------------ same results


@pytest.mark.parametrize("exclude", [[], ["legacy/**"], ["**/requirements.txt"]])
def test_snapshot_manifests_are_what_git_show_gives(tmp_path, exclude):
    """The snapshot's manifests, now parsed from the blobs of one ``cat-file`` call, are
    exactly ``scan_manifests`` (one ``git show`` per manifest) minus the excluded ones."""
    repo, sha = mixed_repo(tmp_path)
    cfg = Config(exclude=exclude)
    snap = load_snapshot(repo, sha, cfg)
    one_by_one = [m for m in scan_manifests(repo, sha)]
    paths = [m.path for m in one_by_one]
    assert "broken/package.json" in paths and "utf16/requirements.txt" in paths
    assert "app/requirements.txt" in paths  # the symlink: git show prints its target
    assert not any("node_modules" in p for p in paths)
    kept = [m for m in one_by_one if m.path in {x.path for x in snap.manifests}]
    assert [dataclasses.asdict(m) for m in snap.manifests] == [dataclasses.asdict(m) for m in kept]
    dropped = set(paths) - {m.path for m in snap.manifests}
    if not exclude:
        assert not dropped
    else:
        assert dropped and all("requirements.txt" in p for p in dropped)
    assert any(p == "broken/package.json" for p, _ in snap.skipped)  # still an evidence gap


def test_snapshot_from_a_listing_equals_load_snapshot(tmp_path, git_calls):
    repo, sha = mixed_repo(tmp_path)
    root = dgit.repo_root(repo)
    want = as_data(load_snapshot(repo, sha))
    records = dgit.tree_records(root, sha)
    git_calls.clear()
    got = load_snapshot_at(root, sha, None, records)
    assert git_calls == {"cat-file": 1}, git_calls  # files, manifests and the commit check
    assert as_data(got) == want
    assert want["commit"] == sha and want["source"] == f"git:{sha}"
    assert "bin/worker" in want["texts"] and "app/main.py" in want["texts"]


def test_snapshot_at_a_ref_or_tag_object_names_the_commit(tmp_path):
    """Only a commit's own full SHA skips ``rev-parse``; a ref, an abbreviation and an
    annotated tag's object id (40 hex, but not a commit) are resolved as before."""
    repo, sha = mixed_repo(tmp_path)
    run(repo, "tag", "-a", "v1", "-m", "release")
    tag_object = run(repo, "rev-parse", "v1").strip()
    assert tag_object != sha and len(tag_object) == len(sha)
    root = dgit.repo_root(repo)
    want = as_data(load_snapshot(repo, sha))
    for name in ("HEAD", "main", "v1", sha[:10], tag_object):
        got = load_snapshot_at(root, name, None, dgit.tree_records(root, name))
        assert as_data(got) == want, name
    assert as_data(load_snapshot(repo, tag_object)) == want
    cache = SnapshotCache(repo)
    assert cache.get(tag_object).commit == sha


def test_snapshot_of_an_unknown_commit_raises(tmp_path):
    repo, sha = mixed_repo(tmp_path)
    root = dgit.repo_root(repo)
    missing = "0" * len(sha)
    with pytest.raises(dgit.GitError):
        load_snapshot_at(root, missing, None, dgit.tree_records(root, sha))
    with pytest.raises(dgit.GitError):
        SnapshotCache(repo).get(missing)


def test_blob_in_a_listing_equals_blob_at(tmp_path):
    repo, sha = mixed_repo(tmp_path)
    records = dgit.tree_records(repo, sha)
    paths = [
        "requirements.txt",
        "services/api/requirements.txt",
        "app/requirements.txt",  # a symlink is not a file
        "app",  # a directory
        "services/api/",
        ".",
        "missing.txt",
        "docs/adr/0001-no-mongodb.md",
        "README.md",
    ]
    for path in paths:
        assert dgit.blob_in(records, path) == dgit.blob_at(repo, sha, path), path
    assert dgit.blob_in(records, "requirements.txt") is not None
    assert dgit.blob_in(records, "app/requirements.txt") is None
    assert dgit.tree_entries(repo, sha) == dgit.blobs_of(records)
    assert sorted(r.path for r in records) == sorted(dgit.ls_tree(repo, sha))


def test_submodule_is_listed_but_is_not_a_blob(tmp_path):
    repo, _ = mixed_repo(tmp_path)
    inner = new_repo(tmp_path / "inner")
    write(inner, {"requirements.txt": "pymongo==4.6.0\n"})
    inner_sha = commit(inner, "inner", 0)
    # A gitlink entry without cloning: the tree names a commit of another repository.
    run(repo, "update-index", "--add", "--cacheinfo", f"160000,{inner_sha},vendor_sub")
    run(repo, "update-index", "--add", "--cacheinfo", f"160000,{inner_sha},sub/requirements.txt")
    run(repo, "commit", "-q", "-m", "submodules", n=1)  # no ``add -A``: it would drop them
    sha = run(repo, "rev-parse", "HEAD").strip()
    records = dgit.tree_records(repo, sha)
    links = {r.path: r for r in records if r.kind == "commit"}
    assert set(links) == {"vendor_sub", "sub/requirements.txt"}
    assert all(r.size is None and r.sha == inner_sha for r in links.values())
    assert dgit.blob_in(records, "vendor_sub") is None
    assert not any(e.path in links for e in dgit.blobs_of(records))
    # A submodule named like a manifest cannot be read; it stays a reported gap.
    snap = load_snapshot(repo, sha)
    assert [dataclasses.asdict(m) for m in snap.manifests] == [
        dataclasses.asdict(m) for m in scan_manifests(repo, sha)
    ]
    assert any(p == "sub/requirements.txt" for p, _ in snap.skipped)


def test_shared_reads_give_the_same_g2_and_g3_results(tmp_path, git_calls):
    repo, shas = history(tmp_path, 4, 2)
    claim = the_claim(repo)
    verdict = Judge(repo, commit=shas[-1], mode="offline").judge(claim)
    assert verdict.status == "VIOLATED" and verdict.grounding == "VERIFIED"
    ev = next(e for e in verdict.evidence if e.dependency is not None)

    apart = [
        verify_source_quote(repo, ev.ref, check_id="G2", subject="s"),
        verify_dependency(repo, ev.dependency, check_id="G3", subject="s"),
    ]
    git_calls.clear()
    together = verify_evidence(repo, ev, commit=shas[-1], subject="s")
    assert together == apart
    assert all(r.status == "VERIFIED" for r in together)
    # root, the commit and the cited file: each asked of git once, not once per check
    assert git_calls == {"rev-parse": 2, "show": 1}, git_calls

    # A wrong citation is still a MISMATCH through shared reads, with the same reasons.
    for bad_ref, bad_dep in [
        (ev.ref.model_copy(update={"quote": "pymongo==9.9.9"}), ev.dependency),
        (ev.ref, ev.dependency.model_copy(update={"version_spec": "==9.9.9"})),
        (ev.ref.model_copy(update={"commit": "HEAD"}), ev.dependency),
        (ev.ref.model_copy(update={"path": "missing.txt"}), ev.dependency),
        (ev.ref, ev.dependency.model_copy(update={"commit": shas[0]})),  # held there
    ]:
        reads = GitReads(repo)
        shared = [
            verify_source_quote(repo, bad_ref, check_id="G2", reads=reads),
            verify_dependency(repo, bad_dep, check_id="G3", reads=reads),
        ]
        alone = [
            verify_source_quote(repo, bad_ref, check_id="G2"),
            verify_dependency(repo, bad_dep, check_id="G3"),
        ]
        assert shared == alone
        assert any(r.status == "MISMATCH" for r in shared)


def test_shared_reads_never_cache_the_working_tree(tmp_path):
    repo, shas = history(tmp_path, 2, 5)
    reads = GitReads(repo)
    line = "requests==2.31.0"
    from driftwarden.models import WORKTREE, Provenance

    prov = Provenance(
        path="requirements.txt", line_start=1, line_end=1, commit=WORKTREE, quote=line
    )
    assert verify_source_quote(repo, prov, reads=reads).status == "VERIFIED"
    (repo / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    assert verify_source_quote(repo, prov, reads=reads).status == "MISMATCH"


# ------------------------------------------------------------------ call budget


def test_git_calls_per_judged_commit(tmp_path, git_calls):
    """Two git processes for a commit where the claim holds (tree listing, files), four
    where it is violated (plus the commit and the cited file for the G2/G3 gate)."""
    n, k = 12, 7
    repo, shas = history(tmp_path, n, k)
    claim = the_claim(repo)
    cache = SnapshotCache(repo)
    from driftwarden.timeline.bisect import judge_at

    for i, sha in enumerate(shas):
        git_calls.clear()
        j = judge_at(cache.root, claim, sha, cache)
        assert j.violated == (i >= k)
        want = {"ls-tree": 1, "cat-file": 1}
        if i >= k:
            want.update({"rev-parse": 1, "show": 1})
        assert git_calls == want, (i, git_calls)
    assert cache.loads == n and cache.hits == 0

    git_calls.clear()  # a second claim on the same cache: snapshots and listings are reused
    for sha in shas[:k]:
        judge_at(cache.root, claim, sha, cache)
    assert not git_calls and cache.hits == k


def test_adr_absent_commit_costs_one_listing_and_no_snapshot(tmp_path, git_calls):
    repo = new_repo(tmp_path / "late")
    write(repo, {"requirements.txt": MONGO})
    before = commit(repo, "code first", 0)
    write(repo, {"docs/adr/0001-no-mongodb.md": ADR})
    commit(repo, "decision", 1)
    claim = the_claim(repo)
    cache = SnapshotCache(repo)
    from driftwarden.timeline.bisect import judge_at

    git_calls.clear()
    j = judge_at(cache.root, claim, before, cache)
    assert not j.violated and j.verdict is None and "not present" in (j.note or "")
    assert git_calls == {"ls-tree": 1} and cache.loads == 0


def test_first_violation_git_call_budget(tmp_path, git_calls):
    """A 30-commit window, exhaustive search plus the G4 re-check from scratch: the same
    entry as before, in under a third of the git processes (was 720, about 24 per commit)."""
    n, k = 30, 17
    repo, shas = history(tmp_path, n, k)
    claim = the_claim(repo)
    git_calls.clear()
    e = first_violation(repo, claim)
    total = sum(git_calls.values())
    assert e.status == "FOUND" and e.grounding == "VERIFIED"
    assert e.first_violating_commit == shas[k] and e.parent == shas[k - 1]
    assert e.search == "exhaustive" and e.commits_judged == n and e.non_monotonic is False
    assert all(c.check_id == "G4" and c.status == "VERIFIED" for c in e.checks)
    # search: n commits; G4: the n commits again with a fresh cache. Held = 2, violated = 4.
    judging = 2 * (2 * k + 4 * (n - k))
    assert judging <= total <= judging + 40, (total, dict(git_calls))
    assert total <= 8 * n
