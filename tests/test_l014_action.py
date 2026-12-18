"""L-014: GitHub Action (action.yml), demo workflow, `pr-comment`, `gate`, `scan --base`,
SARIF fingerprints across runs, and the S5 offline proof.

GitHub Actions cannot run here, so the action is tested in three layers:

* structure: action.yml and the workflows parse, have the required keys, pin every
  third-party action to a commit SHA, and never put a ``${{ }}`` expression inside a
  ``run:`` or ``script:`` body (inputs and event fields reach the shell only via env);
* wiring: the action's own bash steps (resolve, scan, summarise, render comment, check)
  are extracted from action.yml and run with bash against a real two-commit repository,
  with ``GITHUB_OUTPUT`` / ``GITHUB_STEP_SUMMARY`` files, as the runner would run them;
* Python: the comment renderer, escaping, truncation, the gate and the fingerprints.
"""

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
import yaml
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent))
from conftest import GIT_ENV  # noqa: E402
from driftwarden import git as dwgit  # noqa: E402
from driftwarden.cli import app  # noqa: E402
from driftwarden.report import render_json, render_sarif  # noqa: E402
from driftwarden.report.markdown import (  # noqa: E402
    COMPACT_BUDGET,
    GITHUB_COMMENT_LIMIT,
    PR_COMMENT_MARKER,
    render_pr_comment,
    size,
)
from driftwarden.report.model import Report  # noqa: E402
from driftwarden.report.sarif import FINGERPRINT_KEY  # noqa: E402
from test_l012_reporters import _injected, clone_claim, html_of, load_fixture  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / "action.yml"
DEMO = ROOT / ".github" / "workflows" / "driftwarden-demo.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"
DEMO_CONFIG = ROOT / ".github" / "driftwarden-demo.toml"
PYSHOP = ROOT / "tests" / "fixtures" / "judge_repos" / "pyshop"
ARTIFACT = "https://github.com/o/r/actions/runs/1/artifacts/2"
runner = CliRunner()


class _Attempts(list):
    pass


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Every socket connect / DNS lookup fails and is recorded (S5); no provider keys."""
    attempts = _Attempts()

    def blocked(*a, **_k):
        attempts.append(a)
        raise OSError("network access is disabled in tests")

    class BlockedSocket(socket.socket):
        def connect(self, *a, **_k):
            blocked(*a)

        def connect_ex(self, *a, **_k):
            blocked(*a)

    monkeypatch.setattr(socket, "socket", BlockedSocket)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    for key in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    for key in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(key, raising=False)
    return attempts


def _git(repo: Path, *args: str) -> str:
    env = {**os.environ, **GIT_ENV}
    return subprocess.run(
        ["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True
    ).stdout


def _repo(base: Path, name: str = "pyshop") -> Path:
    dest = base / name
    shutil.copytree(PYSHOP, dest)
    _git(dest, "init", "-q", "-b", "main")
    _git(dest, "config", "commit.gpgsign", "false")
    _git(dest, "add", "-A")
    _git(dest, "commit", "-q", "-m", "fixture")
    return dest


def _pr_change(repo: Path) -> str:
    """A second commit touching only src/shop/reports.py; returns the base SHA."""
    base = _git(repo, "rev-parse", "HEAD").strip()
    p = repo / "src" / "shop" / "reports.py"
    p.write_text(p.read_text() + "\n\ndef noop() -> None:\n    pass\n")
    _git(repo, "commit", "-qam", "touch reports")
    return base


def _write_report(tmp: Path, report: Report) -> Path:
    p = tmp / "report.json"
    p.write_text(render_json(report), encoding="utf-8")
    return p


# =========================================================================== structure


def _load(path: Path) -> dict:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    # YAML 1.1 reads the bare key `on` as True.
    if True in doc:
        doc["on"] = doc.pop(True)
    return doc


EXPR = re.compile(r"\$\{\{")
SHA_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def _steps(doc: dict) -> list[dict]:
    if "runs" in doc:
        return doc["runs"]["steps"]
    return [s for job in doc["jobs"].values() for s in job.get("steps", [])]


def test_action_metadata_shape():
    doc = _load(ACTION)
    assert doc["name"] and doc["description"]
    assert doc["runs"]["using"] == "composite"
    for name in (
        "path",
        "mode",
        "base-ref",
        "fail-on",
        "format",
        "github-token",
        "upload-sarif",
        "comment",
        "analysis",
        "driftwarden-version",
    ):
        assert name in doc["inputs"], name
        assert "description" in doc["inputs"][name]
    assert doc["inputs"]["analysis"]["default"] == "offline"  # offline by default (S5)
    assert doc["inputs"]["fail-on"]["default"] == "verified-violation"
    for out in doc["outputs"].values():
        assert out["value"].startswith("${{ steps.")
    for step in doc["runs"]["steps"]:
        assert "name" in step
        if "run" in step:
            assert step["shell"] == "bash"  # composite run steps need an explicit shell


@pytest.mark.parametrize("path", [ACTION, DEMO, CI], ids=lambda p: p.name)
def test_no_expression_inside_shell_or_script(path):
    """Template injection guard: `${{ }}` is expanded before the shell parses the script,
    so an untrusted value (a branch name, a PR title) could run as code. Values go via env."""
    for step in _steps(_load(path)):
        for key in ("run",):
            if key in step:
                assert not EXPR.search(step[key]), (path.name, step.get("name"))
        script = (step.get("with") or {}).get("script")
        if script is not None:
            assert not EXPR.search(script), (path.name, step.get("name"))


def test_untrusted_event_fields_only_in_env():
    text = ACTION.read_text(encoding="utf-8")
    for field in ("github.event.pull_request", "github.head_ref", "github.event.comment"):
        for line in text.splitlines():
            if field in line and "${{" in line:
                # e.g. `DW_PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}`
                assert re.match(r"^\s+DW_[A-Z_]+: \$\{\{ [\w.-]+ \}\}$", line), line
    assert "github.head_ref" not in text and "pull_request.title" not in text


@pytest.mark.parametrize("path", [ACTION, DEMO], ids=lambda p: p.name)
def test_third_party_actions_are_pinned_to_a_sha(path):
    for step in _steps(_load(path)):
        uses = step.get("uses")
        if uses and not uses.startswith("./"):
            assert SHA_PIN.match(uses), uses


def test_action_uses_the_expected_actions():
    uses = [s.get("uses", "") for s in _steps(_load(ACTION))]
    assert any(u.startswith("github/codeql-action/upload-sarif@") for u in uses)
    assert any(u.startswith("actions/upload-artifact@") for u in uses)
    assert any(u.startswith("actions/github-script@") for u in uses)
    by_name = {s["name"]: s for s in _steps(_load(ACTION))}
    up = by_name["Upload SARIF to code scanning"]
    assert "inputs.upload-sarif == 'true'" in up["if"] and "can-write == 'true'" in up["if"]
    post = by_name["Post or update the sticky PR comment"]
    assert "inputs.comment == 'true'" in post["if"] and "can-write == 'true'" in post["if"]
    assert PR_COMMENT_MARKER in post["with"]["script"]
    # The scan step gets no token at all.
    assert "token" not in json.dumps(by_name["Scan"].get("env", {})).lower()


def test_demo_workflow():
    doc = _load(DEMO)
    assert "pull_request" in doc["on"] and "pull_request_target" not in doc["on"]
    assert doc["permissions"] == {"contents": "read"}
    job = doc["jobs"]["driftwarden"]
    assert job["permissions"] == {
        "contents": "read",
        "pull-requests": "write",
        "security-events": "write",
    }
    steps = job["steps"]
    assert steps[0]["uses"].startswith("actions/checkout@")
    assert steps[0]["with"]["fetch-depth"] == 0
    dw = next(s for s in steps if s.get("uses") == "./")
    assert dw["with"]["fail-on"] == "none"
    assert dw["with"]["config"] == ".github/driftwarden-demo.toml"


def test_ci_has_an_offline_job():
    job = _load(CI)["jobs"]["offline"]
    script = "\n".join(s.get("run", "") for s in job["steps"])
    assert "unshare --net" in script
    assert "-u ANTHROPIC_API_KEY -u OPENAI_API_KEY" in script


def test_actionlint_if_available():
    exe = shutil.which("actionlint")
    if exe is None:
        pytest.skip("actionlint not installed (pip install actionlint-py)")
    proc = subprocess.run(
        [exe, str(DEMO), str(CI)], cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_demo_config_scans_only_the_fixture():
    from driftwarden.config import load_config
    from driftwarden.index.files import _Excludes

    cfg = load_config(ROOT, DEMO_CONFIG)
    ex = _Excludes(cfg.exclude)
    keep = "tests/fixtures/judge_repos/pyshop/"
    for rel in dwgit.ls_tree(ROOT, "HEAD") if dwgit.is_repo(ROOT) else []:
        assert ex(rel) == (not rel.startswith(keep)), rel


# =========================================================================== action steps


def _step_script(name: str) -> str:
    return next(s["run"] for s in _steps(_load(ACTION)) if s["name"] == name)


def _bin_dir() -> Path:
    d = Path(sys.executable).parent
    if not (d / "driftwarden").exists() and not (d / "driftwarden.exe").exists():
        pytest.skip("driftwarden console script not installed next to this python")
    return d


def _outputs(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            k, _, v = line.partition("=")
            out[k] = v
    return out


BASH = shutil.which("bash") or "bash"


class _Runner:
    """Runs the action's bash steps in order, like the composite runner does."""

    def __init__(self, tmp: Path, repo: Path, event: dict[str, str], inputs: dict[str, str]):
        self.tmp, self.repo = tmp, repo
        self.temp = tmp / "runner-temp"
        self.temp.mkdir(exist_ok=True)
        self.summary = tmp / "step-summary.md"
        self.event, self.inputs = event, inputs
        self.steps: dict[str, dict[str, str]] = {}

    def run(self, name: str, step_id: str, env: dict[str, str]) -> subprocess.CompletedProcess:
        out = self.tmp / f"out-{step_id}.txt"
        full = {
            **{k: v for k, v in os.environ.items() if k not in ("GITHUB_OUTPUT",)},
            **GIT_ENV,
            "RUNNER_TEMP": str(self.temp),
            "GITHUB_OUTPUT": str(out),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            **env,
        }
        # Exactly how GitHub runs `shell: bash`: errexit and pipefail ON, script from a file.
        script = self.tmp / f"step-{step_id}.sh"
        script.write_text(_step_script(name), encoding="utf-8")
        proc = subprocess.run(
            [BASH, "--noprofile", "--norc", "-e", "-o", "pipefail", str(script)],
            cwd=self.repo,
            env=full,
            capture_output=True,
            text=True,
            check=False,
        )
        self.steps[step_id] = _outputs(out)
        return proc


def _run_action(
    tmp: Path, repo: Path, *, event: dict, inputs: dict, bin_dir: Path | None = None
) -> tuple[_Runner, dict]:
    if shutil.which("bash") is None or os.name == "nt":
        pytest.skip("needs bash")
    b = str(bin_dir or _bin_dir())
    inp = {
        "path": ".",
        "mode": "auto",
        "base-ref": "",
        "format": "json,sarif,md,html",
        "analysis": "offline",
        "fail-on": "verified-violation",
        "upload-sarif": "true",
        "comment": "true",
        "config": "",
        **inputs,
    }
    r = _Runner(tmp, repo, event, inp)
    procs = {}
    procs["resolve"] = r.run(
        "Resolve inputs",
        "resolve",
        {
            "DW_PATH": inp["path"],
            "DW_MODE": inp["mode"],
            "DW_BASE_REF": inp["base-ref"],
            "DW_FORMAT": inp["format"],
            "DW_ANALYSIS": inp["analysis"],
            "DW_FAIL_ON": inp["fail-on"],
            "DW_UPLOAD_SARIF": inp["upload-sarif"],
            "DW_COMMENT": inp["comment"],
            "DW_ARTIFACT_NAME": inp.get("artifact-name", ""),
            "DW_PR_USER": "",
            **event,
        },
    )
    if procs["resolve"].returncode != 0:
        return r, procs
    res = r.steps["resolve"]
    procs["scan"] = r.run(
        "Scan",
        "scan",
        {
            "DW_BIN": b,
            "DW_PATH": inp["path"],
            "DW_ANALYSIS": inp["analysis"],
            "DW_CONFIG": inp["config"],
            "DW_MODE": res["mode"],
            "DW_BASE": res["base"],
            "DW_FORMATS": res["formats"],
            "DW_OUT": res["out-dir"],
            "DW_JSON": res["report-json"],
            "ANTHROPIC_API_KEY": "must-not-be-seen",
        },
    )
    if procs["scan"].returncode != 0:
        return r, procs
    common = {"DW_BIN": b, "DW_JSON": res["report-json"], "DW_OUT": res["out-dir"]}
    procs["summary"] = r.run("Summarise", "summary", common)
    procs["comment"] = r.run(
        "Render PR comment", "comment", {**common, "DW_ARTIFACT_URL": ARTIFACT}
    )
    procs["check"] = r.run("Check", "check", {**common, "DW_FAIL_ON": inp["fail-on"]})
    return r, procs


def _pr_event(base: str, *, fork: bool = False) -> dict[str, str]:
    return {
        "DW_EVENT": "pull_request",
        "DW_ACTOR": "someone",
        "DW_REPO": "o/r",
        "DW_PR_NUMBER": "7",
        "DW_PR_BASE_SHA": base,
        "DW_PR_HEAD_REPO": "fork/r" if fork else "o/r",
    }


def test_action_pr_mode_end_to_end(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    r, procs = _run_action(tmp_path, repo, event=_pr_event(base), inputs={})
    assert procs["resolve"].returncode == 0, procs["resolve"].stdout + procs["resolve"].stderr
    res = r.steps["resolve"]
    assert res["mode"] == "pr" and res["base"] == base
    assert res["is-pr"] == "true" and res["can-write"] == "true"
    assert res["formats"] == "json,sarif,md,html"
    assert procs["scan"].returncode == 0, procs["scan"].stdout + procs["scan"].stderr
    assert r.steps["scan"]["exit-code"] in ("1", "3")
    out = Path(res["out-dir"])
    for ext in ("json", "sarif", "md", "html"):
        assert (out / f"driftwarden.{ext}").stat().st_size > 0
    report = Report.model_validate_json((out / "driftwarden.json").read_text("utf-8"))
    assert report.metadata.mode == "offline"
    assert report.metadata.changed_paths == ["src/shop/reports.py"]
    tagged = {c.id: c.in_change for c in report.claims}
    assert tagged["ADR-0002.c1"] is True  # boto3 import lives in the changed file
    assert tagged["ADR-0001.c1"] is False
    s = r.steps["summary"]
    assert s["violated"] == "3" and s["in-change-violated"] == "1" and s["failed"] == "false"
    comment = (out / "pr-comment.md").read_text("utf-8")
    assert comment.startswith(PR_COMMENT_MARKER + "\n")
    assert "### Violated in this change (1)" in comment
    assert "### Already present before this change (2)" in comment
    assert f"]({ARTIFACT})" in comment
    assert r.summary.read_text("utf-8").startswith(PR_COMMENT_MARKER)
    assert procs["check"].returncode == 1  # fail-on verified-violation, 3 violations
    assert "::error" in procs["check"].stdout


def test_action_fail_on_none_and_fork_read_only(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    r, procs = _run_action(
        tmp_path, repo, event=_pr_event(base, fork=True), inputs={"fail-on": "none"}
    )
    res = r.steps["resolve"]
    assert res["can-write"] == "false" and "::notice" in procs["resolve"].stdout
    assert procs["check"].returncode == 0
    assert r.steps["summary"]["violated"] == "3"


def test_action_full_mode_on_push(tmp_path):
    repo = _repo(tmp_path)
    event = {"DW_EVENT": "push", "DW_ACTOR": "x", "DW_REPO": "o/r", "DW_PR_NUMBER": ""}
    event |= {"DW_PR_BASE_SHA": "", "DW_PR_HEAD_REPO": ""}
    r, procs = _run_action(tmp_path, repo, event=event, inputs={"format": "md"})
    res = r.steps["resolve"]
    assert res["mode"] == "full" and res["is-pr"] == "false" and res["base"] == ""
    assert res["formats"] == "json,md,sarif"  # json always, sarif for the upload
    report = json.loads(Path(res["report-json"]).read_text("utf-8"))
    assert report["metadata"]["changed_paths"] is None


@pytest.mark.parametrize(
    "inputs, message",
    [
        ({"mode": "pr"}, "needs a pull_request event"),
        ({"analysis": "cloud"}, "analysis must be"),
        ({"fail-on": "anything"}, "fail-on must be"),
        ({"format": "json;rm -rf /"}, "format must be"),
        ({"format": "json,pdf"}, "unknown format"),
        ({"path": "--help"}, "must not start"),
        ({"mode": "pr", "base-ref": "--upload-pack=x"}, "must not start"),
    ],
)
def test_action_rejects_bad_inputs(tmp_path, inputs, message):
    repo = _repo(tmp_path)
    event = {"DW_EVENT": "push", "DW_ACTOR": "x", "DW_REPO": "o/r", "DW_PR_NUMBER": ""}
    event |= {"DW_PR_BASE_SHA": "", "DW_PR_HEAD_REPO": ""}
    r, procs = _run_action(tmp_path, repo, event=event, inputs=inputs)
    assert procs["resolve"].returncode == 1
    assert message in procs["resolve"].stdout


def test_action_scan_usage_error_fails_the_step(tmp_path):
    repo = _repo(tmp_path)
    r, procs = _run_action(
        tmp_path,
        repo,
        event=_pr_event(_git(repo, "rev-parse", "HEAD").strip()),
        inputs={"fail-on": "none", "config": "missing.toml"},
    )
    assert procs["resolve"].returncode == 0
    assert procs["scan"].returncode == 1
    assert r.steps["scan"]["exit-code"] == "2"
    assert "scan failed" in procs["scan"].stdout


def test_action_unknown_base_ref_fails_at_resolve(tmp_path):
    repo = _repo(tmp_path)
    r, procs = _run_action(tmp_path, repo, event=_pr_event("0" * 40), inputs={"fail-on": "none"})
    assert procs["resolve"].returncode == 1
    assert "base-ref is not a commit" in procs["resolve"].stdout
    assert "scan" not in procs


# =========================================================================== scan --base


def test_changed_paths_from_merge_base(tmp_path):
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()
    _git(repo, "checkout", "-qb", "feature")
    _git(repo, "mv", "src/shop/log.py", "src/shop/logging setup é.py")
    (repo / "new file.txt").write_text("x\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "rename")
    # main moves on: its change must not show up in the PR's diff (three-dot semantics)
    _git(repo, "checkout", "-q", "main")
    (repo / "unrelated.txt").write_text("y\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "main moves")
    _git(repo, "checkout", "-q", "feature")
    got = dwgit.changed_paths(repo, "main", "HEAD")
    assert got == sorted(["new file.txt", "src/shop/log.py", "src/shop/logging setup é.py"])
    assert dwgit.changed_paths(repo, base, "HEAD") == got
    for bad in ("nope", "-x", "", "--output=/tmp/x"):
        with pytest.raises(dwgit.GitError):
            dwgit.changed_paths(repo, bad)


def test_scan_base_cli(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    out = tmp_path / "out"
    res = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--mode",
            "offline",
            "--base",
            base,
            "--out",
            str(out),
            "--format",
            "json",
        ],
    )
    assert res.exit_code in (1, 3), res.output
    assert "PR mode: 1 changed path(s)" in res.output
    r = Report.model_validate_json((out / "driftwarden.json").read_text("utf-8"))
    assert r.metadata.changed_paths == ["src/shop/reports.py"]
    assert all(c.in_change is not None for c in r.claims if c.judged)
    # judged exactly as a full scan: PR mode never hides a violation
    full = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--mode",
            "offline",
            "--out",
            str(tmp_path / "full"),
            "--format",
            "json",
        ],
    )
    f = Report.model_validate_json((tmp_path / "full" / "driftwarden.json").read_text("utf-8"))
    assert full.exit_code == res.exit_code
    assert f.summary.by_status == r.summary.by_status


def test_scan_base_unknown_is_usage_error(tmp_path):
    repo = _repo(tmp_path)
    res = runner.invoke(app, ["scan", str(repo), "--mode", "offline", "--base", "deadbeef"])
    assert res.exit_code == 2
    assert "--base" in res.output


# =========================================================================== pr-comment


def test_pr_comment_cli_marker_links_and_regate(tmp_path, monkeypatch):
    rpt = _write_report(tmp_path, load_fixture())
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    res = runner.invoke(app, ["pr-comment", str(rpt), "--artifact-url", ARTIFACT])
    assert res.exit_code == 0, res.output
    body = res.stdout
    assert body.startswith(PR_COMMENT_MARKER + "\n")
    assert body.count(PR_COMMENT_MARKER) == 1
    assert "(https://github.com/o/r/blob/" in body  # ADR lines link to the blob
    assert body.rstrip().endswith(f"[DriftWarden report artifact]({ARTIFACT})")
    order = [body.index(h) for h in ("### Violated", "### Could not verify", "### Drifting")]
    assert order == sorted(order)
    # --out writes the same text
    out = tmp_path / "c.md"
    res2 = runner.invoke(
        app, ["pr-comment", str(rpt), "--artifact-url", ARTIFACT, "--out", str(out)]
    )
    assert res2.exit_code == 0 and out.read_text("utf-8") == body


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        "http://example.com/a",
        "https://example.com/a) [x](https://evil",
        "https://example.com/a?b=c",
        "https://example.com/a b",
    ],
)
def test_pr_comment_rejects_unsafe_artifact_url(tmp_path, url):
    rpt = _write_report(tmp_path, load_fixture())
    res = runner.invoke(app, ["pr-comment", str(rpt), "--artifact-url", url])
    assert res.exit_code == 0
    assert "report artifact" not in res.stdout and "evil" not in res.stdout
    assert "not linked" in res.stderr


def test_pr_comment_cli_bad_input(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert runner.invoke(app, ["pr-comment", str(bad)]).exit_code == 2
    assert runner.invoke(app, ["pr-comment", str(tmp_path / "missing.json")]).exit_code == 2


def test_pr_comment_shows_only_the_verified_view(tmp_path):
    """A violation whose evidence lost its VERIFIED ledger record is not shown as a
    violation: it is demoted to Could not verify (re-gate), in the comment and the gate."""
    r = load_fixture()
    data = json.loads(render_json(r))
    for c in data["claims"]:
        if c["claim"]["id"] == "ADR-0001.c1":
            c["verdict"]["checks"] = []  # forged: no verifier record behind the evidence
    rpt = _write_report(tmp_path, Report.model_validate(data))
    body = runner.invoke(app, ["pr-comment", str(rpt)]).stdout
    violated = body.split("### Could not verify")[0]
    assert "ADR-0001.c1" not in violated
    assert "ADR-0001.c1" in body.split("### Could not verify")[1]
    gate = runner.invoke(app, ["gate", str(rpt), "--github-output", str(tmp_path / "o")])
    assert "violated=2\n" in (tmp_path / "o").read_text()
    assert gate.exit_code == 1


def test_pr_comment_injection_is_inert(tmp_path):
    rpt = _write_report(tmp_path, _injected(load_fixture()))
    body = runner.invoke(app, ["pr-comment", str(rpt), "--artifact-url", ARTIFACT]).stdout
    html = html_of(body)
    assert "<script" not in html and "<img" not in html
    assert 'href="javascript' not in html.lower()
    outside_code = re.sub(r"<code[^>]*>.*?</code>", "", html, flags=re.S)
    assert "@octocat" not in outside_code and "@org/team" not in outside_code
    assert body.count(PR_COMMENT_MARKER) == 1


def test_pr_comment_cannot_forge_the_marker(tmp_path):
    r = load_fixture()
    data = json.loads(render_json(r))
    for d in data["decisions"]:
        d["title"] = PR_COMMENT_MARKER + " <!-- x -->"
    for c in data["claims"]:
        if c["verdict"]:
            c["verdict"]["rationale"] = "\n" + PR_COMMENT_MARKER
    body = render_pr_comment(Report.model_validate(data))
    assert body.count(PR_COMMENT_MARKER) == 1 and body.startswith(PR_COMMENT_MARKER)
    assert body.count("<!--") == 1


def _huge(text: str) -> Report:
    r = load_fixture()
    viol = next(c for c in r.claims if c.id == "ADR-0001.c1")
    claims = [c for c in r.claims if c.id != "ADR-0001.c1"]
    claims += [clone_claim(viol, f"ADR-0001.c{i + 1}", text) for i in range(3000)]
    return r.model_copy(update={"claims": claims})


@pytest.mark.parametrize("filler", ["y" * 300, "\U0001f600" * 300])
def test_pr_comment_truncates_under_the_github_limit_with_artifact_link(filler):
    body = render_pr_comment(_huge(filler), artifact_url=ARTIFACT)
    assert size(body) <= COMPACT_BUDGET < GITHUB_COMMENT_LIMIT
    assert len(body.encode("utf-16-le")) // 2 <= GITHUB_COMMENT_LIMIT
    assert "Violated (3002)" in body  # counts stay exact
    assert f"]({ARTIFACT})" in body
    assert body.startswith(PR_COMMENT_MARKER + "\n")


def test_pr_comment_default_output_unchanged():
    """No artifact URL: byte-identical to the L-012 golden comment."""
    golden = Path(__file__).parent / "fixtures" / "report_golden" / "pyshop.pr.md"
    assert render_pr_comment(load_fixture()) == golden.read_text(encoding="utf-8")


# =========================================================================== gate


def test_gate_counts_and_exit_codes(tmp_path):
    rpt = _write_report(tmp_path, load_fixture())
    o = tmp_path / "gh-output"
    res = runner.invoke(app, ["gate", str(rpt), "--github-output", str(o)])
    assert res.exit_code == 1 and "FAIL" in res.output
    vals = dict(line.split("=", 1) for line in o.read_text().splitlines())
    assert vals["violated"] == "3" and vals["failed"] == "true"
    assert vals["could-not-verify"] == "4" and vals["exit-code"] == "3"
    assert vals["in-change-violated"] == "0"
    res = runner.invoke(app, ["gate", str(rpt), "--fail-on", "none"])
    assert res.exit_code == 0 and "pass" in res.output


def test_gate_passes_without_violations_even_with_could_not_verify(tmp_path):
    r = load_fixture()
    claims = [c for c in r.claims if c.status != "VIOLATED"]
    kept = {c.claim.id for c in claims}
    timeline = [e for e in r.timeline if e.claim_id in kept]  # no orphaned timeline entries
    rpt = _write_report(tmp_path, r.model_copy(update={"claims": claims, "timeline": timeline}))
    res = runner.invoke(app, ["gate", str(rpt), "--github-output", str(tmp_path / "o")])
    assert res.exit_code == 0  # G1 mismatch / could-not-verify never fail the check
    assert "could-not-verify=4" in (tmp_path / "o").read_text()


# =========================================================================== SARIF


def _fingerprints(sarif: str) -> dict[str, tuple[str, int]]:
    doc = json.loads(sarif)
    out = {}
    for res in doc["runs"][0]["results"]:
        key = res["properties"].get("claimId") or res["properties"].get("recordId")
        reg = res["locations"][0]["physicalLocation"]["region"]["startLine"]
        out[key] = (res["partialFingerprints"][FINGERPRINT_KEY], reg)
    return out


def test_sarif_fingerprints_stable_across_runs_and_line_shifts(tmp_path):
    repo = _repo(tmp_path)
    a = tmp_path / "a"
    runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--out", str(a), "--format", "sarif"]
    )
    first = _fingerprints((a / "driftwarden.sarif").read_text("utf-8"))
    # Same commit, second run: identical.
    b = tmp_path / "b"
    runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--out", str(b), "--format", "sarif"]
    )
    assert _fingerprints((b / "driftwarden.sarif").read_text("utf-8")) == first
    # A new commit that shifts every line of the violating files: same fingerprints.
    for rel in ("src/shop/reports.py", "src/shop/legacy/catalog.py", "requirements.txt"):
        p = repo / rel
        prefix = "# shifted\n# shifted\n" if rel.endswith(".py") else "\n\n"
        p.write_text(prefix + p.read_text())
    _git(repo, "commit", "-qam", "shift lines")
    c = tmp_path / "c"
    runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--out", str(c), "--format", "sarif"]
    )
    third = _fingerprints((c / "driftwarden.sarif").read_text("utf-8"))
    assert {k: v[0] for k, v in third.items()} == {k: v[0] for k, v in first.items()}
    assert any(third[k][1] != first[k][1] for k in first)  # lines did move
    assert len({v[0] for v in first.values()}) == len(first)  # unique per result


def test_sarif_fingerprint_ignores_message_text():
    r = load_fixture()
    data = json.loads(render_json(r))
    for c in data["claims"]:
        if c["verdict"]:
            c["verdict"]["rationale"] = "a different explanation"
    a = _fingerprints(render_sarif(r))
    b = _fingerprints(render_sarif(Report.model_validate(data)))
    assert a == b


# =========================================================================== S5 offline


def test_s5_offline_scan_with_sockets_blocked_and_no_keys(tmp_path, no_network):
    """S5: `scan --mode auto` with no API key resolves to offline, opens no socket and
    still writes every report format."""
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    res = runner.invoke(
        app,
        ["scan", str(repo), "--mode", "auto", "--out", str(out), "--format", "json,sarif,md,html"],
    )
    assert res.exit_code in (0, 1, 3), res.output
    assert not no_network, f"network attempted: {no_network!r}"
    r = Report.model_validate_json((out / "driftwarden.json").read_text("utf-8"))
    assert r.metadata.mode == "offline" and r.metadata.provider is None
    for ext in ("sarif", "md", "html"):
        assert (out / f"driftwarden.{ext}").stat().st_size > 0


def test_s5_offline_scan_in_a_network_namespace(tmp_path):
    """The same proof with the kernel's help, where unprivileged network namespaces are
    allowed (`unshare -rn`); the CI `offline` job does it with sudo on every PR."""
    unshare = shutil.which("unshare")
    if unshare is None or sys.platform != "linux":
        pytest.skip("needs util-linux unshare")
    probe = subprocess.run([unshare, "-rn", "true"], capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip("unprivileged network namespaces are not allowed here")
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    env = {k: v for k, v in os.environ.items() if not k.endswith("_API_KEY")}
    code = (
        "import socket,sys\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 443), timeout=3)\n"
        "    sys.exit('network reachable')\n"
        "except OSError:\n"
        "    pass\n"
        "from driftwarden.cli import app\n"
        "app()\n"
    )
    proc = subprocess.run(
        [
            unshare,
            "-rn",
            sys.executable,
            "-c",
            code,
            "scan",
            str(repo),
            "--mode",
            "auto",
            "--out",
            str(out),
            "--format",
            "json,sarif",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode in (0, 1, 3), proc.stdout + proc.stderr
    r = json.loads((out / "driftwarden.json").read_text("utf-8"))
    assert r["metadata"]["mode"] == "offline"


# ------------------------------------------------- errexit regression (Codex P1, PR #35)


def _fake_scanner(tmp: Path, rc: int) -> Path:
    """A bin dir whose `driftwarden scan` writes the fixture report (3 verified
    violations, a G1 mismatch) and exits ``rc``; every other command is the real CLI."""
    real = _bin_dir() / "driftwarden"
    fake = tmp / f"fake-bin-{rc}"
    fake.mkdir()
    fixture = Path(__file__).parent / "fixtures" / "report_golden" / "pyshop.report.json"
    (fake / "driftwarden").write_text(
        "#!/usr/bin/env bash\n"
        'if [ "$1" = scan ]; then\n'
        "  out=; prev=\n"
        '  for a in "$@"; do [ "$prev" = --out ] && out="$a"; prev="$a"; done\n'
        f'  cp "{fixture}" "$out/driftwarden.json"\n'
        f"  exit {rc}\n"
        "fi\n"
        f'exec "{real}" "$@"\n',
        encoding="utf-8",
    )
    (fake / "driftwarden").chmod(0o755)
    return fake


@pytest.mark.parametrize("rc", [1, 3])
def test_action_scan_nonzero_exit_does_not_abort_under_errexit(tmp_path, rc):
    """GitHub's bash runs with -e: a scan exiting 1 (violation) or 3 (G1 mismatch) must
    not abort the step. With fail-on none every later step runs and the job passes."""
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    r, procs = _run_action(
        tmp_path,
        repo,
        event=_pr_event(base),
        inputs={"fail-on": "none"},
        bin_dir=_fake_scanner(tmp_path, rc),
    )
    assert procs["scan"].returncode == 0, procs["scan"].stdout + procs["scan"].stderr
    assert r.steps["scan"]["exit-code"] == str(rc)
    for step in ("summary", "comment", "check"):
        assert procs[step].returncode == 0, (step, procs[step].stdout + procs[step].stderr)
    assert r.steps["summary"]["violated"] == "3"
    assert (Path(r.steps["resolve"]["out-dir"]) / "pr-comment.md").exists()
    # and with fail-on verified-violation only the final Check step fails
    again = tmp_path / "again"
    again.mkdir()
    r2, procs2 = _run_action(
        again, repo, event=_pr_event(base), inputs={}, bin_dir=tmp_path / f"fake-bin-{rc}"
    )
    assert [procs2[s].returncode for s in ("scan", "summary", "comment")] == [0, 0, 0]
    assert procs2["check"].returncode == 1


def test_action_real_scan_exit_1_with_fail_on_none(tmp_path):
    """The real scan of pyshop exits 1 (verified violations): all steps still run."""
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    r, procs = _run_action(tmp_path, repo, event=_pr_event(base), inputs={"fail-on": "none"})
    assert r.steps["scan"]["exit-code"] == "1"
    assert all(p.returncode == 0 for p in procs.values()), {
        k: p.stdout + p.stderr for k, p in procs.items() if p.returncode
    }


def test_every_action_bash_step_is_errexit_safe():
    """Every run step runs under -e -o pipefail on GitHub; none may rely on a bare `$?`
    after a command that can fail, or on `cmd && x` as its last line."""
    for step in _steps(_load(ACTION)):
        body = step.get("run")
        if body is None:
            continue
        assert "set -euo pipefail" in body, step["name"]
        lines = [
            ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")
        ]
        for ln in lines:
            if re.search(r"(?<![|]{2} )\b\w+=\$\?", ln):
                assert "|| " in ln, (step["name"], ln)
        assert not re.match(r"^\[.*\] && ", lines[-1]), (step["name"], lines[-1])


# ------------------------------------------------- Sonnet system-test fixes (D1-D3 + hardening)


@pytest.mark.parametrize("key", ["base-ref", "path", "artifact-name", "format"])
def test_resolve_rejects_control_characters_before_any_output(tmp_path, key):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    val = {"base-ref": base, "path": ".", "artifact-name": "x", "format": "json"}[key]
    r, procs = _run_action(
        tmp_path, repo, event=_pr_event(base), inputs={key: val + "\ncan-write=true"}
    )
    assert procs["resolve"].returncode == 1
    assert "control character" in procs["resolve"].stdout
    assert r.steps["resolve"] == {}  # nothing was written to GITHUB_OUTPUT


def test_dependabot_pr_rerun_by_a_maintainer_is_read_only(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    ev = {**_pr_event(base), "DW_ACTOR": "maintainer", "DW_PR_USER": "dependabot[bot]"}
    r, procs = _run_action(tmp_path, repo, event=ev, inputs={"fail-on": "none"})
    assert r.steps["resolve"]["can-write"] == "false"


def test_artifact_name_default_is_unique_and_validated(tmp_path):
    repo = _repo(tmp_path)
    base = _pr_change(repo)
    names, dirs = set(), set()
    for i in range(2):  # two uses of the action in one job
        sub = tmp_path / f"use{i}"
        sub.mkdir()
        r, _ = _run_action(sub, repo, event=_pr_event(base), inputs={"fail-on": "none"})
        names.add(r.steps["resolve"]["artifact-name"])
        dirs.add(r.steps["resolve"]["out-dir"])
    assert len(names) == 2 and len(dirs) == 2
    assert all(re.fullmatch(r"driftwarden-report-[\w.-]+", n) for n in names)
    r, procs = _run_action(tmp_path, repo, event=_pr_event(base), inputs={"artifact-name": "a/b:c"})
    assert procs["resolve"].returncode == 1
    r, procs = _run_action(
        tmp_path, repo, event=_pr_event(base), inputs={"artifact-name": "my.r-1"}
    )
    assert r.steps["resolve"]["artifact-name"] == "my.r-1"


def test_sarif_and_comment_failures_are_non_fatal():
    steps = {s["name"]: s for s in _steps(_load(ACTION))}
    assert steps["Upload SARIF to code scanning"]["continue-on-error"] is True
    assert steps["Note a failed SARIF upload"]["if"] == "steps.sarif.outcome == 'failure'"
    script = steps["Post or update the sticky PR comment"]["with"]["script"]
    assert "e.status === 403" in script and "core.warning" in script
    assert "lastIndexOf('\\n')" in script  # re-truncation never splits a line


def test_long_artifact_url_is_omitted_and_the_cap_holds():
    from driftwarden.report.markdown import MAX_ARTIFACT_URL

    ok = "https://github.com/o/r/actions/runs/1/artifacts/" + "1" * 100
    long = "https://example.com/" + "a" * MAX_ARTIFACT_URL
    assert f"]({ok})" in render_pr_comment(load_fixture(), artifact_url=ok)
    body = render_pr_comment(_huge("y" * 300), artifact_url=long)
    assert "artifact link omitted" in body and long not in body
    assert size(body) <= COMPACT_BUDGET


def test_ledger_summary_on_disk_has_no_absolute_path(tmp_path):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    runner.invoke(app, ["scan", str(repo), "--mode", "offline", "--out", str(out)])
    (summ,) = (out / "logs" / "grounding").glob("*.summary.json")
    data = json.loads(summ.read_text("utf-8"))
    assert data["ledger"] == summ.name.replace(".summary.json", ".jsonl")
    assert (summ.parent / data["ledger"]).is_file()
