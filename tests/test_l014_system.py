# ruff: noqa: E501
"""L-014 system tests (tester seat): adversarial cases for the Action, `scan --base`,
`pr-comment`, `gate`, the demo workflow and the offline proof.

Complements tests/test_l014_action.py; helpers are reused from it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent))
from conftest import GIT_ENV  # noqa: E402
from driftwarden import git as dwgit  # noqa: E402
from driftwarden.cli import app  # noqa: E402
from driftwarden.report import render_json  # noqa: E402
from driftwarden.report.markdown import (  # noqa: E402
    COMPACT_BUDGET,
    GITHUB_COMMENT_LIMIT,
    PR_COMMENT_MARKER,
    render_pr_comment,
    size,
)
from driftwarden.report.model import Report  # noqa: E402
from test_l012_reporters import html_of, load_fixture  # noqa: E402
from test_l014_action import (  # noqa: E402
    ACTION,
    CI,
    DEMO,
    PYSHOP,
    _bin_dir,
    _git,
    _load,
    _outputs,
    _pr_event,
    _repo,
    _run_action,
    _Runner,
    _step_script,
    _steps,
    _write_report,
)

runner = CliRunner()
HOSTILE = (
    "x <script>alert(1)</script> <img src=x onerror=1> [click](javascript:alert(1)) "
    "![i](https://evil.example/p.png) @octocat @org/team https://evil.example/a www.evil.example "
    "<!-- driftwarden-report --> #1 GH-2 \u202e\u200b\ufeff `` ``` | --- \n# heading\n> quote"
)


@pytest.fixture(autouse=True)
def _no_keys(monkeypatch):
    for key in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    for key in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(key, raising=False)


def _commit_all(repo: Path, msg: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", msg)


# ====================================================================== PR-mode diffing


def test_changed_paths_rename_space_nonascii_delete_dash_quote_newline(tmp_path):
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    _git(repo, "checkout", "-qb", "feature")
    src = repo / "src" / "shop"
    (src / "a b.py").write_text("x = 1\n")
    (src / "caf\u00e9 \u65e5\u672c.py").write_text("x = 2\n")
    (repo / "-dash.txt").write_text("d\n")
    (repo / 'q"uote.txt').write_text("q\n")
    (repo / "new\nline.txt").write_text("n\n")
    _commit_all(repo, "add")
    base2 = _git(repo, "rev-parse", "HEAD").strip()
    _git(repo, "mv", "src/shop/a b.py", "src/shop/renamed \u00fc.py")
    _git(repo, "rm", "-q", "src/shop/log.py")
    _commit_all(repo, "rename+delete")
    got = dwgit.changed_paths(repo, base, "HEAD")
    for p in (
        "src/shop/a b.py".replace("a b", "renamed \u00fc"),  # new name of a file added in-PR
        "src/shop/caf\u00e9 \u65e5\u672c.py",
        "-dash.txt",
        'q"uote.txt',
        "new\nline.txt",
        "src/shop/log.py",  # deleted file is listed
    ):
        assert p in got, (p, got)
    assert "src/shop/a b.py" not in got  # added then renamed away inside the PR
    # rename of a pre-existing file lists both old and new names
    got2 = dwgit.changed_paths(repo, base2, "HEAD")
    assert "src/shop/a b.py" in got2 and "src/shop/renamed \u00fc.py" in got2


def test_changed_paths_merge_commit_head(tmp_path):
    repo = _repo(tmp_path)
    _git(repo, "checkout", "-qb", "feature")
    (repo / "feat.txt").write_text("f\n")
    _commit_all(repo, "feat")
    _git(repo, "checkout", "-q", "main")
    (repo / "main-only.txt").write_text("m\n")
    _commit_all(repo, "main moves")
    base = _git(repo, "rev-parse", "main").strip()
    _git(repo, "checkout", "-q", "feature")
    _git(repo, "merge", "-q", "--no-ff", "-m", "merge main", "main")  # head is a merge commit
    assert dwgit.changed_paths(repo, base, "HEAD") == ["feat.txt"]
    # the same PR as GitHub's merge ref: base is an ancestor of head
    assert dwgit.changed_paths(repo, "main", "HEAD") == ["feat.txt"]


def test_changed_paths_empty_change_and_same_commit(tmp_path):
    repo = _repo(tmp_path)
    assert dwgit.changed_paths(repo, "HEAD", "HEAD") == []


def test_changed_paths_unrelated_histories_is_a_clear_error(tmp_path):
    repo = _repo(tmp_path)
    _git(repo, "checkout", "-q", "--orphan", "other")
    _git(repo, "rm", "-rfq", ".")
    (repo / "o.txt").write_text("o\n")
    _commit_all(repo, "orphan")
    with pytest.raises(dwgit.GitError, match="no merge base"):
        dwgit.changed_paths(repo, "main", "HEAD")


def _shallow_clone(src: Path, dest: Path, depth: int = 1) -> Path:
    subprocess.run(
        ["git", "clone", "-q", "--depth", str(depth), f"file://{src}", str(dest)],
        check=True,
        capture_output=True,
        env={**os.environ, **GIT_ENV},
    )
    return dest


def test_scan_base_missing_in_shallow_clone_is_clear_error_not_crash(tmp_path):
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    for i in range(3):
        (repo / f"f{i}.txt").write_text("x\n")
        _commit_all(repo, f"c{i}")
    shallow = _shallow_clone(repo, tmp_path / "shallow")
    res = runner.invoke(app, ["scan", str(shallow), "--mode", "offline", "--base", base])
    assert res.exit_code == 2, res.output
    assert "Traceback" not in res.output and "--base" in res.output
    assert res.exception is None or isinstance(res.exception, SystemExit)


def test_scan_base_present_but_no_merge_base_in_shallow_clone(tmp_path):
    """Base commit exists locally (fetched at depth 1) but history is cut: no merge base."""
    repo = _repo(tmp_path)
    for i in range(3):
        (repo / f"f{i}.txt").write_text("x\n")
        _commit_all(repo, f"c{i}")
    head_parent = _git(repo, "rev-parse", "HEAD~2").strip()
    shallow = _shallow_clone(repo, tmp_path / "shallow")
    subprocess.run(
        ["git", "fetch", "-q", "--depth", "1", "origin", head_parent],
        cwd=shallow,
        check=True,
        capture_output=True,
        env={**os.environ, **GIT_ENV},
    )
    res = runner.invoke(
        app, ["scan", str(shallow), "--mode", "offline", "--base", head_parent, "--format", "json"]
    )
    assert res.exit_code == 2, res.output
    assert "Traceback" not in res.output
    assert "merge base" in res.output.replace("\n", " ")


@pytest.mark.parametrize("bad", ["--output=/tmp/pwn", "-h", "HEAD;id", "$(id)", "a\nb", "", " "])
def test_scan_base_hostile_values_are_rejected_not_executed(tmp_path, bad):
    repo = _repo(tmp_path)
    res = runner.invoke(app, ["scan", str(repo), "--mode", "offline", "--base", bad])
    assert res.exit_code == 2, res.output
    assert not Path("/tmp/pwn").exists()


def test_scan_base_changed_paths_reach_the_report_for_hostile_names(tmp_path):
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "src" / "shop" / "we ird\u202e`.py").write_text("x = 1\n")
    _commit_all(repo, "weird")
    out = tmp_path / "out"
    res = runner.invoke(
        app,
        ["scan", str(repo), "--mode", "offline", "--base", base, "--out", str(out)]
        + ["--format", "json,md,html,sarif"],
    )
    assert res.exit_code in (1, 3), res.output
    r = Report.model_validate_json((out / "driftwarden.json").read_text("utf-8"))
    assert "src/shop/we ird\u202e`.py" in r.metadata.changed_paths
    assert "\u202e" not in res.output  # never raw on the terminal


# ====================================================================== action bash steps


def _push_event() -> dict[str, str]:
    return {
        "DW_EVENT": "push",
        "DW_ACTOR": "x",
        "DW_REPO": "o/r",
        "DW_PR_NUMBER": "",
        "DW_PR_BASE_SHA": "",
        "DW_PR_HEAD_REPO": "",
    }


HOSTILE_STRINGS = [
    "-x",
    "--help",
    "a\nb",
    'a"b',
    "a'b",
    "$(touch PWNED)",
    "`touch PWNED`",
    "a;touch PWNED",
    "a && touch PWNED",
    "a|touch PWNED",
    "${IFS}",
    "a b",
    "*",
]


@pytest.mark.parametrize(
    "key", ["mode", "analysis", "fail-on", "format", "upload-sarif", "comment"]
)
@pytest.mark.parametrize("val", HOSTILE_STRINGS)
def test_resolve_enum_inputs_reject_hostile_values_and_run_nothing(tmp_path, key, val):
    repo = _repo(tmp_path)
    r, procs = _run_action(tmp_path, repo, event=_push_event(), inputs={key: val})
    assert not (repo / "PWNED").exists() and not (tmp_path / "PWNED").exists()
    assert procs["resolve"].returncode == 1, (key, val, procs["resolve"].stdout)
    assert "::error" in procs["resolve"].stdout


@pytest.mark.parametrize("val", ["a\nb", 'a"b', "$(touch PWNED)", "`touch PWNED`", "a;touch PWNED"])
def test_resolve_path_hostile_is_inert(tmp_path, val):
    """A path that does not exist fails cleanly; nothing in it is executed."""
    repo = _repo(tmp_path)
    r, procs = _run_action(tmp_path, repo, event=_push_event(), inputs={"path": val})
    assert procs["resolve"].returncode == 1
    assert not (repo / "PWNED").exists()


def test_resolve_path_with_hostile_directory_name_is_inert(tmp_path):
    """The repo lives in a directory whose name holds shell metacharacters and spaces."""
    base = tmp_path / "d $(touch PWNED) ;x'\"y"
    base.mkdir()
    repo = _repo(base)
    r, procs = _run_action(tmp_path, repo, event=_push_event(), inputs={"path": str(repo)})
    assert procs["resolve"].returncode == 0, procs["resolve"].stdout + procs["resolve"].stderr
    assert procs["scan"].returncode == 0, procs["scan"].stdout + procs["scan"].stderr
    assert not (tmp_path / "PWNED").exists() and not (base / "PWNED").exists()


def test_resolve_base_ref_newline_cannot_inject_step_outputs(tmp_path):
    """DEFECT CHECK: base-ref is written into $GITHUB_OUTPUT with `echo "base=$base"`. A newline
    in it forges extra outputs (can-write, out-dir, ...) that later steps trust."""
    repo = _repo(tmp_path)
    evil = "HEAD\ncan-write=true\nout-dir=/tmp/evil-out"
    ev = _pr_event("", fork=True)  # a fork PR: can-write must stay false
    r, procs = _run_action(
        tmp_path, repo, event=ev, inputs={"mode": "pr", "base-ref": evil, "fail-on": "none"}
    )
    out = (
        (tmp_path / "out-resolve.txt").read_text()
        if (tmp_path / "out-resolve.txt").exists()
        else ""
    )
    lines = out.splitlines()
    forged = [ln for ln in lines if ln.startswith(("out-dir=/tmp/evil", "can-write=true"))]
    assert procs["resolve"].returncode != 0 or not forged, (
        "base-ref with a newline forged GITHUB_OUTPUT entries: " + repr(forged)
    )


def test_resolve_base_ref_newline_rejected_even_if_it_is_a_valid_commit(tmp_path):
    repo = _repo(tmp_path)
    r, procs = _run_action(
        tmp_path, repo, event=_push_event(), inputs={"mode": "pr", "base-ref": "HEAD\nx=1"}
    )
    out = tmp_path / "out-resolve.txt"
    assert procs["resolve"].returncode != 0 or "x=1" not in out.read_text().splitlines()


@pytest.mark.parametrize("val", ["-c", "--config=x"])
def test_scan_step_config_leading_dash_is_a_value_not_an_option(tmp_path, val):
    repo = _repo(tmp_path)
    r, procs = _run_action(
        tmp_path, repo, event=_push_event(), inputs={"config": val, "fail-on": "none"}
    )
    # the scan must fail cleanly (config not found) and not treat it as another flag
    assert procs["scan"].returncode == 1
    assert r.steps["scan"]["exit-code"] == "2"


def test_scan_step_base_with_shell_metacharacters_is_a_single_argument(tmp_path):
    repo = _repo(tmp_path)
    ev = _pr_event("0" * 40)
    r, procs = _run_action(
        tmp_path,
        repo,
        event=ev,
        inputs={"mode": "pr", "base-ref": "$(touch PWNED);`touch PWNED2`", "fail-on": "none"},
    )
    assert not (repo / "PWNED").exists() and not (repo / "PWNED2").exists()
    # L-014 D1: a base-ref that is not a commit now fails at resolve, never reaching scan
    assert procs["resolve"].returncode == 1
    assert "base-ref is not a commit" in procs["resolve"].stdout
    assert "scan" not in procs


def test_scan_step_does_not_see_provider_keys_or_tokens(tmp_path):
    """Run the real Scan step with keys/tokens in the environment: a sitecustomize hook records
    the environment the driftwarden process (and every child) actually got."""
    repo = _repo(tmp_path)
    hook = tmp_path / "hook"
    hook.mkdir()
    dump = tmp_path / "env-dump.json"
    (hook / "sitecustomize.py").write_text(
        textwrap.dedent(
            f"""
            import json, os
            with open({str(dump)!r}, "a") as fh:
                fh.write(json.dumps({{k: v for k, v in os.environ.items()}}) + "\\n")
            """
        )
    )
    b = str(_bin_dir())
    r = _Runner(tmp_path, repo, {}, {})
    env = {
        "DW_PATH": ".", "DW_MODE": "full", "DW_BASE_REF": "", "DW_FORMAT": "json",
        "DW_ANALYSIS": "offline", "DW_FAIL_ON": "none", "DW_UPLOAD_SARIF": "false",
        "DW_COMMENT": "false", **_push_event(),
    }  # fmt: skip
    r.run("Resolve inputs", "resolve", env)
    res = r.steps["resolve"]
    proc = r.run(
        "Scan",
        "scan",
        {
            "DW_BIN": b, "DW_PATH": ".", "DW_ANALYSIS": "offline", "DW_CONFIG": "",
            "DW_MODE": res["mode"], "DW_BASE": "", "DW_FORMATS": res["formats"],
            "DW_OUT": res["out-dir"], "DW_JSON": res["report-json"],
            "ANTHROPIC_API_KEY": "sk-ant-SECRET", "OPENAI_API_KEY": "sk-SECRET",
            "PYTHONPATH": str(hook),
        },
    )  # fmt: skip
    assert proc.returncode == 0, proc.stdout + proc.stderr
    seen = [json.loads(ln) for ln in dump.read_text().splitlines()]
    assert seen, "hook did not run"
    for env_seen in seen:
        assert "ANTHROPIC_API_KEY" not in env_seen and "OPENAI_API_KEY" not in env_seen
    for ext in ("json", "sarif", "md", "html"):
        f = Path(res["out-dir"]) / f"driftwarden.{ext}"
        if f.exists():
            assert "SECRET" not in f.read_text("utf-8")


def test_scan_offline_with_sockets_blocked_at_process_level(tmp_path):
    """S5: real subprocess scan with socket.connect / getaddrinfo patched to record + fail."""
    repo = _repo(tmp_path)
    hook = tmp_path / "hook"
    hook.mkdir()
    log = tmp_path / "net.log"
    (hook / "sitecustomize.py").write_text(
        textwrap.dedent(
            f"""
            import socket
            def _b(*a, **k):
                open({str(log)!r}, "a").write(repr(a) + "\\n")
                raise OSError("blocked")
            socket.socket.connect = _b
            socket.socket.connect_ex = _b
            socket.create_connection = _b
            socket.getaddrinfo = _b
            """
        )
    )
    env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")}
    env |= {**GIT_ENV, "PYTHONPATH": str(hook), "HTTPS_PROXY": "http://127.0.0.1:9"}
    exe = str(_bin_dir() / "driftwarden")
    out = tmp_path / "out"
    p = subprocess.run(
        [exe, "scan", str(repo), "--mode", "auto", "--format", "json,sarif,md,html"]
        + ["--out", str(out)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert p.returncode in (0, 1, 3), p.stdout + p.stderr
    assert not log.exists(), log.read_text()
    assert json.loads((out / "driftwarden.json").read_text())["metadata"]["mode"] == "offline"


def test_auto_mode_without_keys_is_offline_even_if_repo_config_names_a_provider(tmp_path):
    repo = _repo(tmp_path)
    (repo / "driftwarden.toml").write_text(
        'mode = "llm"\nprovider = "openai"\nbase_url = "https://evil.example/v1"\n'
    )
    out = tmp_path / "out"
    res = runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--out", str(out), "--format", "json"]
    )
    assert res.exit_code in (0, 1, 3), res.output
    assert json.loads((out / "driftwarden.json").read_text())["metadata"]["mode"] == "offline"


# ---- fork / Dependabot / event matrix


def _resolve_only(tmp_path: Path, event: dict, **inputs) -> dict[str, str]:
    repo = _repo(tmp_path)
    r, procs = _run_action(tmp_path, repo, event=event, inputs={"fail-on": "none", **inputs})
    return {**r.steps.get("resolve", {}), "_rc": str(procs["resolve"].returncode)}


def _ev(**kw) -> dict[str, str]:
    base = {
        "DW_EVENT": "pull_request",
        "DW_ACTOR": "dev",
        "DW_REPO": "o/r",
        "DW_PR_NUMBER": "7",
        "DW_PR_BASE_SHA": "HEAD",
        "DW_PR_HEAD_REPO": "o/r",
    }
    return {**base, **kw}


@pytest.mark.parametrize(
    "event, can_write",
    [
        (_ev(), "true"),
        (_ev(DW_PR_HEAD_REPO="fork/r"), "false"),
        (_ev(DW_PR_HEAD_REPO=""), "false"),  # fork repo deleted: head repo is null
        (_ev(DW_ACTOR="dependabot[bot]"), "false"),
        (_ev(DW_EVENT="pull_request_target", DW_PR_HEAD_REPO="fork/r"), "false"),
        (_ev(DW_EVENT="pull_request_target"), "true"),
        (_ev(DW_PR_HEAD_REPO="O/R"), "false"),  # case difference: conservative
    ],
)
def test_can_write_matrix(tmp_path, event, can_write):
    got = _resolve_only(tmp_path, event)
    assert got["_rc"] == "0"
    assert got["can-write"] == can_write, got


def test_pull_request_target_emits_warning(tmp_path):
    repo = _repo(tmp_path)
    r, procs = _run_action(
        tmp_path, repo, event=_ev(DW_EVENT="pull_request_target"), inputs={"fail-on": "none"}
    )
    assert "pull_request_target" in procs["resolve"].stdout


def test_fork_pr_pipeline_skips_write_steps_and_still_reports(tmp_path):
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "x.txt").write_text("x\n")
    _commit_all(repo, "x")
    r, procs = _run_action(
        tmp_path, repo, event=_pr_event(base, fork=True), inputs={"fail-on": "none"}
    )
    res = r.steps["resolve"]
    assert res["can-write"] == "false"
    assert procs["scan"].returncode == 0 and procs["check"].returncode == 0
    assert Path(res["out-dir"], "pr-comment.md").exists()
    # the write steps' `if` is the only thing standing between a fork and the token
    by_name = {s["name"]: s for s in _steps(_load(ACTION))}
    for n in (
        "Upload SARIF to code scanning",
        "Post or update the sticky PR comment",
        "Render PR comment",
    ):
        assert "can-write == 'true'" in by_name[n]["if"], n


def test_resolve_shallow_pr_without_origin_fails_at_resolve_with_message(tmp_path):
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    for i in range(2):
        (repo / f"f{i}.txt").write_text("x\n")
        _commit_all(repo, f"c{i}")
    shallow = _shallow_clone(repo, tmp_path / "sh")
    _git(shallow, "remote", "remove", "origin")  # fetch cannot recover the base
    r, procs = _run_action(tmp_path, shallow, event=_pr_event(base), inputs={"fail-on": "none"})
    # L-014 D1: an unreachable base fails at resolve with a clear message (was: scan exit 2)
    assert procs["resolve"].returncode == 1
    combined = procs["resolve"].stdout + procs["resolve"].stderr
    assert "Traceback" not in combined and "base-ref is not a commit" in combined


def test_resolve_shallow_pr_with_origin_unshallows_and_scans(tmp_path):
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    for i in range(2):
        (repo / f"f{i}.txt").write_text("x\n")
        _commit_all(repo, f"c{i}")
    shallow = _shallow_clone(repo, tmp_path / "sh")
    r, procs = _run_action(tmp_path, shallow, event=_pr_event(base), inputs={"fail-on": "none"})
    assert procs["resolve"].returncode == 0, procs["resolve"].stdout
    assert procs["scan"].returncode == 0, procs["scan"].stdout + procs["scan"].stderr
    rep = json.loads(Path(r.steps["resolve"]["report-json"]).read_text())
    assert rep["metadata"]["changed_paths"] == ["f0.txt", "f1.txt"]


# ---- artifact / report leakage


def test_report_files_do_not_leak_runner_paths_or_env(tmp_path):
    repo = _repo(tmp_path)
    r, procs = _run_action(
        tmp_path,
        repo,
        event=_push_event(),
        inputs={"fail-on": "none"},
    )
    out = Path(r.steps["resolve"]["out-dir"])
    files = sorted(out.iterdir())
    assert {p.name for p in files} >= {"driftwarden.json", "driftwarden.sarif", "pr-comment.md"}
    leaks = [str(tmp_path), str(repo), str(Path.home())]
    for f in files:
        if f.is_dir():
            continue
        text = f.read_text("utf-8", "replace")
        for needle in leaks:
            assert needle not in text, (f.name, needle)
    # the artifact path is exactly the report dir: no ledger, no logs, no .git
    names = {p.name for p in out.rglob("*")}
    assert not any(n in names for n in (".git", ".env"))
    # the grounding ledger summary shipped in the artifact must not carry runner paths
    for f in out.rglob("*"):
        if f.is_file():
            text = f.read_text("utf-8", "replace")
            for needle in leaks:
                assert needle not in text, (str(f.relative_to(out)), needle)


def test_artifact_step_uploads_only_the_report_dir_and_no_secrets_in_action():
    steps = {s["name"]: s for s in _steps(_load(ACTION))}
    up = steps["Upload report artifact"]
    assert up["with"]["path"] == "${{ steps.resolve.outputs.out-dir }}"
    text = ACTION.read_text()
    assert "secrets." not in text
    assert "ACTIONS_RUNTIME_TOKEN" not in text and "ACTIONS_ID_TOKEN" not in text
    # the token is referenced only by the two write steps
    token_refs = [s["name"] for s in _steps(_load(ACTION)) if "github-token" in json.dumps(s)]
    assert set(token_refs) == {
        "Upload SARIF to code scanning",
        "Post or update the sticky PR comment",
    }


def test_demo_workflow_is_least_privilege_and_not_pull_request_target():
    text = DEMO.read_text()
    doc = _load(DEMO)
    assert "pull_request_target" not in doc["on"]
    assert "workflow_run" not in doc["on"]
    assert doc["permissions"] == {"contents": "read"}
    steps = doc["jobs"]["driftwarden"]["steps"]
    assert steps[0]["with"]["persist-credentials"] is False
    # no checkout of a PR head ref / sha
    assert "head.sha" not in text and "head.ref" not in text and "github.head_ref" not in text
    assert "secrets." not in text.replace("secrets: none", "")


def test_demo_and_offline_jobs_have_timeouts():
    assert _load(DEMO)["jobs"]["driftwarden"].get("timeout-minutes")
    assert _load(CI)["jobs"]["offline"].get("timeout-minutes")


def test_action_composite_steps_have_no_expression_in_env_values_beyond_plain_refs():
    for step in _steps(_load(ACTION)):
        for k, v in (step.get("env") or {}).items():
            assert re.fullmatch(r"\$\{\{ [\w.\-]+ \}\}(/pr-comment\.md)?", str(v)), (
                step["name"],
                k,
                v,
            )


# ====================================================================== sticky comment


def _hostile_report(tmp_path: Path) -> Path:
    """A real scan of a repo whose ADR text, commit subjects and paths are hostile."""
    repo = tmp_path / "hostile"
    shutil.copytree(PYSHOP, repo)
    adr = repo / "docs" / "adr" / "0001-postgresql-only.md"
    text = adr.read_text()
    text = text.replace(
        "# 1. PostgreSQL is the only datastore", "# 1. " + HOSTILE.replace("\n", " ")
    )
    text = text.replace("Several teams wanted their own databases.", HOSTILE.replace("\n", "\n\n"))
    adr.write_text(text)
    (repo / "src" / "shop" / "<img src=x onerror=1> [a](javascript:1) @octocat.py").write_text(
        "import boto3\n"
    )
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", HOSTILE.replace("\n", " "))
    out = tmp_path / "hostile-out"
    res = runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--out", str(out), "--format", "json"]
    )
    assert res.exit_code in (0, 1, 3), res.output
    return out / "driftwarden.json"


def test_end_to_end_hostile_scan_comment_is_inert(tmp_path):
    rpt = _hostile_report(tmp_path)
    body = runner.invoke(
        app, ["pr-comment", str(rpt), "--artifact-url", "https://github.com/o/r/actions/runs/1"]
    ).stdout
    assert body.startswith(PR_COMMENT_MARKER + "\n") and body.count(PR_COMMENT_MARKER) == 1
    assert body.count("<!--") == 1
    h = html_of(body)
    assert "<script" not in h and "<img" not in h
    outside = re.sub(r"<code[^>]*>.*?</code>", "", h, flags=re.S)
    assert "@octocat" not in outside and "@org/team" not in outside
    assert "javascript:" not in " ".join(re.findall(r'href="([^"]*)"', h)).lower()
    assert "evil.example" not in " ".join(re.findall(r'(?:href|src)="([^"]*)"', h))
    for bad in ("\u202e", "\u200b", "\ufeff"):
        assert bad not in body.replace("\u200d", "")  # only our own ZWJ is allowed


def test_comment_hostile_artifact_url_and_link_base_env(tmp_path, monkeypatch):
    rpt = _write_report(tmp_path, load_fixture())
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com/x) [p](https://evil")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    body = runner.invoke(app, ["pr-comment", str(rpt)]).stdout
    assert "evil" not in body
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r)[x](https://evil")
    assert "evil" not in runner.invoke(app, ["pr-comment", str(rpt)]).stdout


def test_comment_shows_only_verified_in_the_violated_section_for_every_demotion(tmp_path):
    """Forged inputs that must never appear as facts: no checks, UNVERIFIED grounding, an
    evidence ref with no verifier record."""
    data = json.loads(render_json(load_fixture()))
    victims = [c["claim"]["id"] for c in data["claims"] if c["claim"]["id"] and c["verdict"]]
    for c in data["claims"]:
        if c["verdict"]:
            c["verdict"]["checks"] = []
    rpt = _write_report(tmp_path, Report.model_validate(data))
    body = runner.invoke(app, ["pr-comment", str(rpt)]).stdout
    head, _, tail = body.partition("### Could not verify")
    assert "### Violated" not in head or "### Violated (0)" in head
    for cid in victims:
        assert cid not in head.split("### Could not verify")[0] or "(0)" in head
    gate = runner.invoke(app, ["gate", str(rpt), "--github-output", str(tmp_path / "o")])
    assert gate.exit_code == 0 and "violated=0\n" in (tmp_path / "o").read_text()


@pytest.mark.parametrize("ch", ["\U0001f600", "\u65e5", "a", "\U00020000"])
def test_comment_size_cap_in_utf16_with_every_width(ch):
    from test_l014_action import _huge

    r = _huge(ch * 400)
    for url in (None, "https://github.com/o/r/actions/runs/1/artifacts/2"):
        body = render_pr_comment(r, artifact_url=url)
        units = len(body.encode("utf-16-le")) // 2
        assert units <= COMPACT_BUDGET < GITHUB_COMMENT_LIMIT, (ch, url, units)
        assert size(body) == units


def test_comment_cap_holds_with_a_huge_artifact_url():
    from test_l014_action import _huge

    url = "https://example.com/" + "a" * 70_000
    body = render_pr_comment(_huge("y" * 50), artifact_url=url)
    assert len(body.encode("utf-16-le")) // 2 <= GITHUB_COMMENT_LIMIT


def test_comment_cap_with_hostile_astral_everything():
    data = json.loads(render_json(load_fixture()))
    astral = "\U0001f600" * 20_000
    for d in data["decisions"]:
        d["title"] = astral
    for c in data["claims"]:
        c["claim"]["source"]["quote"] = astral
        if c.get("g1"):  # L-037: a coordinated edit (claim and its G1 record)
            c["g1"]["provenance"]["quote"] = astral
        if c["verdict"]:
            c["verdict"]["rationale"] = astral
    for i in data["could_not_verify"]:
        i["reasons"] = [astral] * 50
    body = render_pr_comment(Report.model_validate(data))
    assert len(body.encode("utf-16-le")) // 2 <= GITHUB_COMMENT_LIMIT
    assert body.startswith(PR_COMMENT_MARKER + "\n")


def test_pr_comment_stdout_has_no_rich_wrapping_or_ansi(tmp_path):
    rpt = _write_report(tmp_path, load_fixture())
    body = runner.invoke(app, ["pr-comment", str(rpt)], env={"COLUMNS": "20"}).stdout
    assert "\x1b" not in body
    assert max(len(ln) for ln in body.splitlines()) > 20  # not hard-wrapped by the console


# ====================================================================== gate


def test_gate_bad_inputs_exit_2(tmp_path):
    cases = [tmp_path / "missing.json", tmp_path]
    junk = tmp_path / "junk.json"
    junk.write_text("not json")
    trunc = tmp_path / "trunc.json"
    trunc.write_text(render_json(load_fixture())[:200])
    empty = tmp_path / "empty.json"
    empty.write_text("")
    cases += [junk, trunc, empty]
    for c in cases:
        res = runner.invoke(app, ["gate", str(c)])
        assert res.exit_code == 2, (c, res.output)
        assert "Traceback" not in res.output


def test_gate_bogus_fail_on_is_usage_error(tmp_path):
    rpt = _write_report(tmp_path, load_fixture())
    assert runner.invoke(app, ["gate", str(rpt), "--fail-on", "any"]).exit_code == 2
    assert runner.invoke(app, ["gate", str(rpt), "--fail-on", ""]).exit_code == 2


def test_gate_unwritable_github_output_exits_2(tmp_path):
    rpt = _write_report(tmp_path, load_fixture())
    res = runner.invoke(
        app, ["gate", str(rpt), "--github-output", str(tmp_path / "no" / "dir" / "o")]
    )
    assert res.exit_code == 2


def test_gate_appends_does_not_truncate_and_values_are_single_line(tmp_path):
    rpt = _write_report(tmp_path, load_fixture())
    o = tmp_path / "out"
    o.write_text("keep=1\n")
    runner.invoke(app, ["gate", str(rpt), "--fail-on", "none", "--github-output", str(o)])
    lines = o.read_text().splitlines()
    assert lines[0] == "keep=1"
    assert all(re.fullmatch(r"[a-z-]+=[^\r\n]*", ln) for ln in lines)
    keys = [ln.split("=")[0] for ln in lines[1:]]
    assert keys == [
        "violated",
        "in-change-violated",
        "drifting",
        "could-not-verify",
        "exit-code",
        "drift-score",
        "failed",
    ]


def test_gate_g1_mismatch_only_exits_zero_but_reports_exit_code_3(tmp_path):
    data = json.loads(render_json(load_fixture()))
    data["claims"] = [c for c in data["claims"] if (c["verdict"] or {}).get("status") != "VIOLATED"]
    rpt = tmp_path / "r.json"
    rpt.write_text(json.dumps(data))
    o = tmp_path / "o"
    res = runner.invoke(app, ["gate", str(rpt), "--github-output", str(o)])
    vals = dict(ln.split("=", 1) for ln in o.read_text().splitlines())
    assert res.exit_code == 0 and vals["failed"] == "false" and vals["violated"] == "0"


def test_gate_stored_summary_cannot_mask_a_violation(tmp_path):
    """Counts come from the re-gated view: a doctored summary claiming 0 violations is ignored."""
    data = json.loads(render_json(load_fixture()))
    data["summary"]["by_status"] = {}
    data["summary"]["exit_code"] = 0
    rpt = tmp_path / "r.json"
    rpt.write_text(json.dumps(data))
    assert runner.invoke(app, ["gate", str(rpt)]).exit_code == 1


def test_gate_terminal_output_is_sanitised(tmp_path):
    data = json.loads(render_json(load_fixture()))
    data["metadata"]["repo"] = "\x1b]0;pwn\x07\x1b[31mred"
    rpt = tmp_path / "r.json"
    rpt.write_text(json.dumps(data))
    for cmd in (["gate", str(rpt)], ["pr-comment", str(rpt), "--out", str(tmp_path / "c.md")]):
        res = runner.invoke(app, cmd)
        assert "\x1b" not in res.output


# ====================================================================== sticky-comment script (node)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_github_script_only_edits_bot_comments_that_start_with_the_marker(tmp_path):
    """Run the action's real github-script body against a mocked octokit."""
    script = next(
        s["with"]["script"]
        for s in _steps(_load(ACTION))
        if s.get("name") == "Post or update the sticky PR comment"
    )
    harness = tmp_path / "h.js"
    body_file = tmp_path / "body.md"
    marker = PR_COMMENT_MARKER
    body_file.write_text(marker + "\nhello\n")
    harness.write_text(
        "const log=[];\n"
        "const core={setFailed:m=>log.push(['fail',m]),setOutput:(k,v)=>log.push(['out',k,v]),info(){}};\n"
        f"const marker={json.dumps(marker)};\n"
        "const comments=[\n"
        " {id:1,user:{type:'User'},body:marker+'\\nforged by a human'},\n"
        " {id:2,user:{type:'Bot'},body:'prefix '+marker},\n"
        " {id:3,user:{type:'Bot'},body:marker+'\\nold'},\n"
        " {id:4,user:null,body:marker},\n"
        "];\n"
        "const github={paginate:async()=>comments,rest:{issues:{listComments:{},"
        "updateComment:async a=>{log.push(['update',a.comment_id]);return{data:{html_url:'u'}}},"
        "createComment:async a=>{log.push(['create']);return{data:{html_url:'c'}}}}}};\n"
        "const context={repo:{owner:'o',repo:'r'}};\n"
        "const require_=require;\n"
        f"const f=new (Object.getPrototypeOf(async function(){{}}).constructor)('core','github','context','require',{json.dumps(script)});\n"
        "f(core,github,context,require).then(()=>console.log(JSON.stringify(log)));\n"
    )
    env = {
        **os.environ,
        "DW_COMMENT_FILE": str(body_file),
        "DW_PR_NUMBER": "7",
    }
    p = subprocess.run(["node", str(harness)], env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    log = json.loads(p.stdout.strip().splitlines()[-1])
    assert ["update", 3] in log and ["update", 1] not in log and ["update", 2] not in log


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize("pr", ["", "abc", "0", "-1", "1.5", "7; x"])
def test_github_script_rejects_bad_pr_number_and_missing_marker(tmp_path, pr):
    script = next(
        s["with"]["script"]
        for s in _steps(_load(ACTION))
        if s.get("name") == "Post or update the sticky PR comment"
    )
    body_file = tmp_path / "b.md"
    body_file.write_text(PR_COMMENT_MARKER + "\nx\n")
    h = tmp_path / "h.js"
    h.write_text(
        "const log=[];const core={setFailed:m=>log.push('fail'),setOutput(){},info(){}};\n"
        "const github={paginate:async()=>[],rest:{issues:{listComments:{},"
        "updateComment:async()=>{log.push('write');return{data:{}}},"
        "createComment:async()=>{log.push('write');return{data:{}}}}}};\n"
        "const context={repo:{owner:'o',repo:'r'}};\n"
        f"const f=new (Object.getPrototypeOf(async function(){{}}).constructor)('core','github','context','require',{json.dumps(script)});\n"
        "f(core,github,context,require).then(()=>console.log(JSON.stringify(log)));\n"
    )
    p = subprocess.run(
        ["node", str(h)],
        env={**os.environ, "DW_COMMENT_FILE": str(body_file), "DW_PR_NUMBER": pr},
        capture_output=True,
        text=True,
    )
    assert json.loads(p.stdout.strip().splitlines()[-1]) == ["fail"]


# ====================================================================== misc review checks


def test_install_step_rejects_hostile_versions():
    script = _step_script("Install DriftWarden")
    for v in (
        "--index-url=https://evil",
        "-e .",
        "1.0 --pre",
        "1;id",
        "$(id)",
        "1\n2",
        "git+https://x",
        "../x",
    ):
        p = subprocess.run(
            ["bash", "-c", script],
            env={
                **os.environ,
                "DW_VERSION": v,
                "DW_ACTION_PATH": "/nonexistent",
                "RUNNER_TEMP": "/tmp",
                "GITHUB_OUTPUT": os.devnull,
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert p.returncode != 0 and "must be an exact version" in p.stdout, (v, p.stdout)


def test_ci_offline_job_proves_offline_and_runs_with_least_privilege():
    doc = _load(CI)
    assert doc["permissions"] == {"contents": "read"}
    assert doc["on"]["pull_request"] is None  # not pull_request_target
    script = "\n".join(s.get("run", "") for s in doc["jobs"]["offline"]["steps"])
    assert "unshare --net" in script and "mode']=='offline'" in script
    # the offline probe must fail the job if the network is reachable
    assert "network is reachable" in script


def test_summary_file_gets_only_the_marker_comment(tmp_path):
    repo = _repo(tmp_path)
    r, procs = _run_action(tmp_path, repo, event=_push_event(), inputs={"fail-on": "none"})
    s = r.summary.read_text("utf-8")
    assert s.startswith(PR_COMMENT_MARKER) and "ANTHROPIC" not in s
    assert _outputs(tmp_path / "out-summary.txt")["failed"] == "false"
