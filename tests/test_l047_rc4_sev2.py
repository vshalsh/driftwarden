"""L-047: the five Sev-2 findings left open by the black-box round on main @dd944b1 (RC4).

* F-5: code under ``specs/``, ``fixtures/``, ``testing/`` or ``e2e/`` was counted as test
  code, so a forbidden import there was DRIFTING with exit 0 instead of VIOLATED.
* F-6: a Python dependency declared only in ``setup.cfg``, ``setup.py`` or ``Pipfile``
  was not seen (HOLDING, "0 manifest(s)"); lock files and inline script metadata were
  not mentioned either.
* F-7: ``DRIFTWARDEN_GIT_TIMEOUT=inf`` (or any huge number) ended in a traceback, exit 1.
* F-8: an absolute glob in ``adr_paths`` ended in a traceback, exit 1.
* F-9: an accepted ADR that is front matter only made the whole scan exit 3.

Each test below fails on main @4d22c8c. Offline only: no network, no key.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent))

from conftest import git  # noqa: E402
from driftwarden import git as dwgit  # noqa: E402
from driftwarden.cli import app  # noqa: E402
from driftwarden.config import Config, ConfigError, load_config  # noqa: E402
from driftwarden.discover.adr import (  # noqa: E402
    NO_TEXT_NOTE,
    discover_adr_files,
    scan_adrs,
    scan_adrs_at,
)
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.index.manifests import detect, parse_manifest  # noqa: E402
from driftwarden.judge.evidence import is_test_path, load_snapshot, scope_note  # noqa: E402
from driftwarden.models import WORKTREE  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402
from driftwarden.report.model import Report  # noqa: E402

runner = CliRunner()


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


def adr(sentence: str, status: str = "Accepted") -> str:
    return f"# 1. Decision\n\nStatus: {status}\n\n## Decision\n\n{sentence}\n"


def scan(repo: Path, tmp_path: Path, commit: str = "HEAD") -> Report:
    return run_scan(
        repo, config=Config(), mode="offline", ledger=Ledger(tmp_path / "ledger"), commit=commit
    )


def only_verdict(report: Report):
    (c,) = report.claims
    return c.verdict


def cli_scan(repo: Path, tmp_path: Path, *extra: str, env: dict[str, str] | None = None):
    return runner.invoke(
        app,
        ["scan", str(repo), "--mode", "offline", "--out", str(tmp_path / "out"), *extra],
        env=env,
    )


NO_MONGO = adr("We will not use pymongo.")
NO_REQUESTS = adr("We will not use requests.")

# ===================================================== F-5: which paths count as tests


@pytest.mark.parametrize(
    "path",
    [
        "src/specs/model.py",
        "src/spec/model.py",
        "src/fixtures/load.py",
        "src/testing/client.py",
        "e2e/run.py",
    ],
)
def test_shipped_code_in_a_test_like_folder_is_violated_not_drifting(tmp_path, path):
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_REQUESTS, path: "import requests\n"})
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED"
    assert [(e.ref.path, e.ref.line_start) for e in v.evidence] == [(path, 1)]
    assert report.summary.exit_code == 1


@pytest.mark.parametrize(
    "path",
    [
        "tests/test_app.py",
        "test/helpers.py",
        "src/app/tests/fixtures/load.py",
        "src/__tests__/helpers.py",
        "pkg/testdata/gen.py",
        "src/test_app.py",
        "src/app_test.py",
        "src/conftest.py",
    ],
)
def test_real_test_code_is_still_drifting(tmp_path, path):
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_REQUESTS, path: "import requests\n"})
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert v.status == "DRIFTING", v.rationale
    assert "tests/dev scope only" in v.rationale
    assert report.summary.exit_code == 0


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/a.py", True),
        ("src/Tests/a.py", True),
        ("a/__tests__/b.js", True),
        ("pkg/testdata/x.go", True),
        ("src/app.spec.ts", True),
        ("src/FooTest.java", True),
        ("specs/a.py", False),
        ("spec/a.py", False),
        ("src/testing/a.py", False),
        ("e2e/a.py", False),
        ("fixtures/a.py", False),
        ("src/contest/a.py", False),
        ("src/latest/a.py", False),
    ],
)
def test_is_test_path_rule(path, expected):
    assert is_test_path(path) is expected


def test_the_test_path_rule_is_documented():
    docs = (Path(__file__).parent.parent / "docs" / "configuration.md").read_text("utf-8")
    assert "## What counts as test code" in docs
    for name in ("`tests`", "`__tests__`", "`testdata`", "`conftest.py`", "DRIFTING"):
        assert name in docs


# ============================================ F-6: setup.cfg, setup.py, Pipfile, locks

SETUP_CFG = "[metadata]\nname = x\n\n[options]\ninstall_requires =\n    requests\n    pymongo>=4\n"
SETUP_PY = (
    "from setuptools import setup\n"
    "\n"
    "setup(\n"
    '    name="x",\n'
    "    install_requires=[\n"
    '        "requests",\n'
    '        "pymongo>=4",\n'
    "    ],\n"
    ")\n"
)
PIPFILE = '[packages]\nrequests = "*"\npymongo = ">=4"\n\n[dev-packages]\npytest = "*"\n'


@pytest.mark.parametrize(
    ("path", "text", "line"),
    [("setup.cfg", SETUP_CFG, 7), ("setup.py", SETUP_PY, 7), ("Pipfile", PIPFILE, 3)],
    ids=["setup.cfg", "setup.py", "Pipfile"],
)
def test_dependency_declared_only_in_an_older_manifest_is_violated(tmp_path, path, text, line):
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, path: text})
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED", v.rationale
    assert [(e.ref.path, e.ref.line_start) for e in v.evidence] == [(path, line)]
    assert v.evidence[0].dependency is not None
    assert v.evidence[0].dependency.package == "pymongo"
    assert report.summary.exit_code == 1
    # G3 re-parsed the manifest with the same non-LLM parser and agreed.
    g3 = report.grounding_summary.by_check["G3"]
    assert g3.total >= 1 and g3.verified == g3.total


def _deps(path: str, text: str) -> list[tuple[str, str | None, int, str | None]]:
    res = parse_manifest(path, text)
    assert res.ok, res.errors
    return [(r.package, r.version_spec, r.line, r.scope) for r in res.refs]


def test_setup_cfg_sections_and_scopes():
    text = (
        "[options]\n"
        "setup_requires = wheel\n"
        "install_requires = requests>=2; pymongo\n"
        "tests_require =\n"
        "    pytest\n"
        "\n"
        "[options.extras_require]\n"
        "S3 =\n"
        "    boto3>=1.26\n"
        "\n"
        "[flake8]\n"
        "max-line-length = 100\n"
    )
    assert _deps("pkg/setup.cfg", text) == [
        ("requests", ">=2", 3, None),
        ("pymongo", None, 3, None),
        ("wheel", None, 2, "build"),
        ("pytest", None, 5, "test"),
        ("boto3", ">=1.26", 9, "optional:S3"),
    ]


def test_setup_cfg_without_options_declares_nothing():
    assert _deps("setup.cfg", "[flake8]\nmax-line-length = 100\n") == []


def test_setup_py_reads_literals_names_and_extras_without_running_the_file(tmp_path):
    marker = tmp_path / "ran"
    text = (
        "import setuptools\n"
        f"open({str(marker)!r}, 'w').write('x')\n"
        "REQS = [\n"
        "    'requests>=2',\n"
        "    'pymongo',\n"
        "]\n"
        "setuptools.setup(\n"
        "    name='x',\n"
        "    install_requires=REQS,\n"
        "    setup_requires=('wheel',),\n"
        "    tests_require=['pytest'],\n"
        "    extras_require={'s3': ['boto3']},\n"
        ")\n"
    )
    assert _deps("setup.py", text) == [
        ("requests", ">=2", 4, None),
        ("pymongo", None, 5, None),
        ("wheel", None, 10, "build"),
        ("pytest", None, 11, "test"),
        ("boto3", None, 12, "optional:s3"),
    ]
    assert parse_manifest("setup.py", text).unread == []
    assert not marker.exists()


@pytest.mark.parametrize(
    ("body", "unread"),
    [
        ("setup(install_requires=open('r.txt').read().split())", "install_requires"),
        ("R = ['a']\nR.append('pymongo')\nsetup(install_requires=R)", "install_requires"),
        ("R = ['a']\nR += ['pymongo']\nsetup(install_requires=R)", "install_requires"),
        ("R = ['a']\nif X:\n    R = ['b']\nsetup(install_requires=R)", "install_requires"),
        ("setup(install_requires=['a', name])", "install_requires"),
        ("setup(extras_require={k: ['a'] for k in K})", "extras_require"),
        ("setup(**config)", "**keywords"),
    ],
    ids=["read-file", "append", "augmented", "reassigned", "mixed", "extras", "kwargs"],
)
def test_setup_py_computed_value_is_reported_as_unread_never_guessed(body, unread):
    res = parse_manifest("setup.py", "from setuptools import setup\n" + body + "\n")
    assert res.ok and res.refs == []
    assert res.unread == [f"{unread} is computed"]


def test_setup_py_string_with_one_requirement_per_line():
    reqs = '"""\n    requests\n    pymongo>=4\n"""'
    text = f"from setuptools import setup\nsetup(install_requires={reqs})\n"
    assert _deps("setup.py", text) == [("requests", None, 3, None), ("pymongo", ">=4", 4, None)]


SETUP = "from setuptools import setup\n"


IR = "install_requires"


@pytest.mark.parametrize(
    ("body", "unread"),
    [
        # A parameter shadows the module-level name.
        ("R = ['pymongo']\ndef main(R=['requests']):\n    setup(install_requires=R)\nmain()", IR),
        ("R = ['pymongo']\ndef main():\n    R = ['requests']\n    setup(install_requires=R)", IR),
        ("R = ['pymongo']\nf = lambda R: setup(install_requires=R)", IR),
        # Changed through an index, a slice, a helper, a loop, an import, del.
        ("R = ['pymongo']\nR[0] = 'requests'\nsetup(install_requires=R)", IR),
        ("R = ['pymongo']\nR[:] = []\nsetup(install_requires=R)", IR),
        ("R = ['pymongo']\ndel R[0]\nsetup(install_requires=R)", IR),
        ("R = ['pymongo']\nfix(R)\nsetup(install_requires=R)", IR),
        ("R = ['pymongo']\nfor R in X:\n    pass\nsetup(install_requires=R)", IR),
        ("R = ['pymongo']\nfrom x import R\nsetup(install_requires=R)", IR),
        ("R = ['pymongo']\ndef f():\n    global R\n    R = []\nsetup(install_requires=R)", IR),
        ("A = ['pymongo']\nR = A\nsetup(install_requires=R)", IR),
        ("E = {'x': ['pymongo']}\nE['x'] = []\nsetup(extras_require=E)", "extras_require"),
        # A requirement continued with a backslash inside the string.
        ('setup(install_requires="""\npymongo \\\\\n>=4\n""")', IR),
        # Adjacent literals over several lines: the line of each part is not knowable.
        ("setup(install_requires=['a\\nb'\n    'c'])", IR),
    ],
)  # fmt: skip
def test_setup_py_name_that_may_not_hold_its_literal_is_unread(body, unread):
    res = parse_manifest("setup.py", SETUP + body + "\n")
    assert res.ok and res.refs == [], [(r.package, r.line) for r in res.refs]
    assert res.unread == [f"{unread} is computed"]


def test_setup_py_literal_inside_a_function_is_still_read():
    text = SETUP + "def main():\n    setup(install_requires=['pymongo'])\nmain()\n"
    assert _deps("setup.py", text) == [("pymongo", None, 3, None)]


def test_setup_py_escaped_newline_is_cited_on_its_physical_line(tmp_path):
    # No final newline: the next line does not exist.
    text = SETUP + "setup(install_requires=['requests\\npymongo>=4  # driver'])"
    assert _deps("setup.py", text) == [("requests", None, 2, None), ("pymongo", ">=4", 2, None)]
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "setup.py": text})
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED", v.rationale
    assert [(e.ref.path, e.ref.line_start) for e in v.evidence] == [("setup.py", 2)]


def test_setup_cfg_inline_comment_after_a_requirement_is_dropped():
    text = (
        "[options]\n"
        "install_requires =\n"
        "    pymongo>=4  # production driver\n"
        "    requests # http\n"
        "    pkg @ https://example.invalid/pkg.zip#sha256=abc\n"
    )
    assert _deps("setup.cfg", text) == [
        ("pymongo", ">=4", 3, None),
        ("requests", None, 4, None),
        ("pkg", "@ https://example.invalid/pkg.zip#sha256=abc", 5, None),
    ]


def test_setup_cfg_dangling_list_with_one_line_is_not_split_on_semicolons():
    text = "[options]\ninstall_requires =\n    requests # client; pymongo\n"
    assert _deps("setup.cfg", text) == [("requests", None, 3, None)]
    marker = "[options]\ninstall_requires =\n    requests; python_version < '3.9'\n"
    assert _deps("setup.cfg", marker) == [("requests", None, 3, None)]


def test_pipfile_vcs_ref_is_part_of_the_version():
    def spec(ref: str) -> str | None:
        line = f'pymongo = {{git = "https://example.invalid/pymongo.git", ref = "{ref}"}}'
        return _deps("Pipfile", f"[packages]\n{line}\n")[0][1]

    assert spec("v4.6") == "@ https://example.invalid/pymongo.git#rev=v4.6"
    assert spec("v4.6") != spec("v4.7")


def test_inline_script_metadata_in_a_crlf_file_is_named(tmp_path):
    script = b'# /// script\r\n# dependencies = ["pymongo"]\r\n# ///\r\nprint(1)\r\n'
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "tools/run.py": script})
    note = scope_note(load_snapshot(repo))
    assert note == "scope: dependency declarations not read: tools/run.py (inline script metadata)"


def test_setup_cfg_backslash_continuation_is_joined_and_cited_where_it_starts():
    text = "[options]\ninstall_requires =\n    requests\n    pymongo \\\n    >=4\n    flask\n"
    assert _deps("setup.cfg", text) == [
        ("requests", None, 3, None),
        ("pymongo", ">=4", 4, None),
        ("flask", None, 6, None),
    ]


def test_setup_cfg_backslash_at_the_end_of_a_comment_continues_nothing(tmp_path):
    text = "[options]\ninstall_requires =\n    requests # explanation \\\n    pymongo\n"
    assert _deps("setup.cfg", text) == [("requests", None, 3, None), ("pymongo", None, 4, None)]
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "setup.cfg": text})
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED", v.rationale
    assert [(e.ref.path, e.ref.line_start) for e in v.evidence] == [("setup.cfg", 4)]


def test_marker_only_extra_is_a_shipped_dependency(tmp_path):
    extras = "{':python_version >= \"3.8\"': ['pymongo'], 's3:x': ['b']}"
    py = SETUP + f"setup(extras_require={extras})\n"
    assert _deps("setup.py", py) == [("pymongo", None, 2, None), ("b", None, 2, "optional:s3")]
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "setup.py": py})
    assert only_verdict(scan(repo, tmp_path)).status == "VIOLATED"


def test_setup_cfg_requirement_is_cited_in_its_own_option_not_a_comment_above():
    text = (
        "# pymongo\n"
        "[metadata]\n"
        "description = pymongo\n"
        "[options]\n"
        "tests_require =\n"
        "    pymongo\n"
        "install_requires =\n"
        "    # pymongo\n"
        "    pymongo\n"
    )
    assert _deps("setup.cfg", text) == [("pymongo", None, 9, None), ("pymongo", None, 6, "test")]


def test_setup_py_imported_under_another_name_is_read():
    text = "from setuptools import setup as pkg_setup\npkg_setup(install_requires=['pymongo'])\n"
    assert _deps("setup.py", text) == [("pymongo", None, 2, None)]


def test_pipfile_file_source_is_part_of_the_version():
    text = "[packages]\npymongo = {file = 'https://example.invalid/pymongo-4.6.0.tar.gz'}\n"
    assert _deps("Pipfile", text)[0][1] == "@ https://example.invalid/pymongo-4.6.0.tar.gz"


def test_setup_py_that_is_not_python_3_is_an_evidence_gap(tmp_path):
    res = parse_manifest("setup.py", "print 'python 2'\nsetup(install_requires=['pymongo'])\n")
    assert not res.ok and res.refs == []
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "setup.py": "print 'python 2'\n"})
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "UNKNOWN"  # never HOLDING on a manifest that was not read


def test_pipfile_tables_and_scopes():
    text = (
        "[[source]]\n"
        'url = "https://pypi.org/simple"\n'
        "\n"
        "[packages]\n"
        'requests = "*"\n'
        'pymongo = {version = ">=4", extras = ["srv"]}\n'
        "\n"
        "[dev-packages]\n"
        'pytest = ">=7"\n'
    )
    assert _deps("Pipfile", text) == [
        ("requests", None, 5, None),
        ("pymongo", ">=4", 6, None),
        ("pytest", ">=7", 9, "dev"),
    ]


def test_pipfile_dev_package_is_drifting(tmp_path):
    text = '[packages]\nrequests = "*"\n\n[dev-packages]\npymongo = "*"\n'
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "Pipfile": text})
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "DRIFTING" and "tests/dev scope only" in v.rationale


@pytest.mark.parametrize(
    ("path", "text", "label"),
    [
        ("uv.lock", '[[package]]\nname = "pymongo"\nversion = "4.6"\n', "uv.lock (lock file)"),
        ("poetry.lock", '[[package]]\nname = "pymongo"\n', "poetry.lock (lock file)"),
        ("Pipfile.lock", '{"default": {"pymongo": {}}}\n', "Pipfile.lock (lock file)"),
        ("web/package-lock.json", "{}\n", "web/package-lock.json (lock file)"),
        ("environment.yml", "dependencies:\n  - pymongo\n", "environment.yml (conda environment)"),
        (
            "tools/run.py",
            '# /// script\n# dependencies = ["pymongo"]\n# ///\nprint(1)\n',
            "tools/run.py (inline script metadata)",
        ),
        (
            "setup.py",
            "from setuptools import setup\nsetup(install_requires=open('r').read().split())\n",
            "setup.py (install_requires is computed)",
        ),
        (
            "setup.cfg",
            "[options]\ninstall_requires = file: requirements/base.in\n",
            "setup.cfg (install_requires is read from another file)",
        ),
    ],
    ids=lambda v: v if isinstance(v, str) and "\n" not in v and "(" not in v else None,
)
def test_unread_dependency_file_is_named_in_the_scope_note(tmp_path, path, text, label):
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "src/app.py": "import os\n", path: text})
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    if path == "environment.yml":
        # L-050 (round 6 R6-8): the file names pymongo, a MongoDB client, so absence is not shown
        assert v.status == "UNKNOWN" and "environment.yml:2" in v.rationale, v.rationale
        return
    assert v.status == "HOLDING"
    assert f"scope: dependency declarations not read: {label}" in v.rationale


def test_scope_note_absent_when_every_dependency_file_is_read(tmp_path):
    files = {
        "docs/adr/0001-x.md": NO_MONGO,
        "src/app.py": "import os\n",
        "setup.py": SETUP_PY.replace("pymongo>=4", "flask"),
        "setup.cfg": "[flake8]\nmax-line-length = 100\n",
        "requirements.txt": "flask\n",
    }
    repo = make(tmp_path, files)
    assert scope_note(load_snapshot(repo)) is None
    assert "scope:" not in only_verdict(scan(repo, tmp_path)).rationale


def test_scope_note_lists_at_most_six_unread_files_and_skips_vendored(tmp_path):
    files = {"docs/adr/0001-x.md": NO_MONGO, "vendor/lib/uv.lock": "x\n"}
    files |= {f"s{i}/uv.lock": "x\n" for i in range(8)}
    note = scope_note(load_snapshot(make(tmp_path, files)))
    assert note is not None and note.endswith("s5/uv.lock (lock file) (+2 more)")
    assert "vendor/" not in note


def test_new_manifests_are_detected_by_name_only():
    assert detect("setup.cfg").kind == "setup.cfg"
    assert detect("svc/setup.py").kind == "setup.py"
    assert detect("Pipfile").kind == "pipfile"
    assert detect("docs/setup.py.txt") is None
    assert detect("my_setup.py") is None
    assert detect("Pipfile.lock") is None


def test_manifest_docs_list_the_new_files():
    root = Path(__file__).parent.parent
    for doc in (root / "README.md", root / "docs" / "configuration.md"):
        text = doc.read_text("utf-8")
        for name in ("`setup.cfg`", "`setup.py`", "`Pipfile`", "`uv.lock`"):
            assert name in text, (doc.name, name)


# ================================================== F-7: DRIFTWARDEN_GIT_TIMEOUT values


@pytest.mark.parametrize(
    "value",
    [
        "inf",
        "infinity",
        "+inf",
        "1e400",
        "1e10",
        "1e30",
        "99999999999999999999",
        "2147484",
        "1000001",
        "-5",
        "-inf",
        "0",
    ],
)
def test_git_timeout_without_a_usable_limit_means_no_limit(monkeypatch, value):
    monkeypatch.setenv("DRIFTWARDEN_GIT_TIMEOUT", value)
    assert dwgit.git_timeout() is None


@pytest.mark.parametrize("value", ["nan", "NaN", "abc", "", " ", "0x10", "1_0_"])
def test_git_timeout_that_is_not_a_number_means_the_default(monkeypatch, value):
    monkeypatch.setenv("DRIFTWARDEN_GIT_TIMEOUT", value)
    assert dwgit.git_timeout() == dwgit.DEFAULT_TIMEOUT


@pytest.mark.parametrize(("value", "seconds"), [("30", 30.0), ("0.5", 0.5), ("1000000", 1e6)])
def test_git_timeout_ordinary_value_is_kept(monkeypatch, value, seconds):
    monkeypatch.setenv("DRIFTWARDEN_GIT_TIMEOUT", value)
    assert dwgit.git_timeout() == seconds


def test_the_largest_accepted_timeout_is_one_the_platform_accepts():
    done = subprocess.run(
        [sys.executable, "-c", "pass"], capture_output=True, timeout=dwgit.MAX_TIMEOUT
    )
    assert done.returncode == 0


@pytest.mark.parametrize("value", ["inf", "1e30", "99999999999999999999"])
def test_scan_with_an_infinite_or_huge_timeout_runs_normally(tmp_path, value):
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "src/app.py": "import pymongo\n"})
    result = cli_scan(repo, tmp_path, env={"DRIFTWARDEN_GIT_TIMEOUT": value})
    assert result.exit_code == 1, result.output  # the seeded violation, not a crash
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Traceback" not in result.output and "OverflowError" not in result.output
    assert "1 VIOLATED" in result.output


# ======================================================= F-8: adr_paths outside the repo


@pytest.mark.parametrize(
    ("entry", "why"),
    [
        ("/tmp/outside_adr/*.md", "is an absolute path"),
        ("/etc/hostname", "is an absolute path"),
        ("C:\\adr\\*.md", "is an absolute path"),
        ("C:/adr", "is an absolute path"),
        ("\\\\server\\share\\adr", "is an absolute path"),
        ("~/adr", "starts with ~"),
        ("../outside_adr", "leaves the repository"),
        ("docs/../../outside/*.md", "leaves the repository"),
    ],
)
def test_adr_paths_entry_outside_the_repository_is_a_config_error(tmp_path, entry, why):
    with pytest.raises(ValueError, match="adr_paths entry"):
        Config(adr_paths=[entry])
    cfg = tmp_path / "driftwarden.toml"
    cfg.write_text(f"adr_paths = ['{entry}']\n", encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        load_config(tmp_path)
    assert why in str(exc.value) and "relative to the repository root" in str(exc.value)


@pytest.mark.parametrize(
    "entry", ["doc/decisions", "design/*.md", "docs/**/adr", "./adr", "docs/../adr", "a..b/x"]
)
def test_adr_paths_entry_inside_the_repository_is_accepted(entry):
    assert Config(adr_paths=[entry]).adr_paths == [entry]


def test_scan_with_an_absolute_adr_glob_exits_2_with_a_message(tmp_path):
    outside = tmp_path / "outside_adr"
    outside.mkdir()
    (outside / "0001-x.md").write_text(NO_MONGO, encoding="utf-8")
    files = {
        "driftwarden.toml": f'adr_paths = ["{outside.as_posix()}/*.md"]\n',
        "src/a.py": "import pymongo\n",
    }
    repo = make(tmp_path, files)
    result = cli_scan(repo, tmp_path)
    assert result.exit_code == 2, result.output
    assert "config error" in result.output and "is an absolute path" in result.output
    assert "Traceback" not in result.output and "NotImplementedError" not in result.output


@pytest.mark.parametrize("marker", ["/tmp/abs/*.md", "/etc", "../outside", "~/adr", "**x"])
def test_adr_dir_marker_pointing_outside_is_ignored_without_a_crash(tmp_path, marker):
    # ``.adr-dir`` comes from the scanned repository, so it cannot be a config error.
    files = {".adr-dir": marker + "\n", "docs/adr/0001-x.md": NO_MONGO, "src/a.py": "x = 1\n"}
    repo = make(tmp_path, files)
    assert discover_adr_files(repo) == ["docs/adr/0001-x.md"]
    assert only_verdict(scan(repo, tmp_path)).status == "HOLDING"


# ========================================================= F-9: front-matter-only ADR

FM_ONLY = "---\nstatus: accepted\n---\n"


@pytest.mark.parametrize(
    "text",
    [
        FM_ONLY,
        FM_ONLY + "\n\n",
        "---\nstatus: accepted\ndate: 2026-01-01\n---\n   \n",
        "---\n---\n",
    ],
    ids=["bare", "blank-lines", "with-date", "empty-front-matter"],
)
def test_front_matter_only_adr_is_skipped_not_a_grounding_failure(tmp_path, text):
    repo = make(tmp_path, {"docs/adr/0001-stub.md": text, "src/a.py": "import os\n"})
    for res in (scan_adrs(repo), scan_adrs_at(repo, "HEAD")):
        assert res.decisions == [] and res.errors == []
        assert res.skipped == [("docs/adr/0001-stub.md", NO_TEXT_NOTE)]
    report = scan(repo, tmp_path)
    assert report.decisions == []
    assert report.summary.exit_code == 0
    assert report.grounding_summary.mismatch == 0 and report.could_not_verify == []
    assert f"skipped ADR docs/adr/0001-stub.md: {NO_TEXT_NOTE}" in report.notes


def test_scan_of_a_front_matter_only_adr_exits_0_and_says_so(tmp_path):
    repo = make(tmp_path, {"docs/adr/0001-stub.md": FM_ONLY, "src/a.py": "import os\n"})
    result = cli_scan(repo, tmp_path)
    assert result.exit_code == 0, result.output
    assert "quote is empty" not in result.output
    assert "no decision text" in " ".join(result.output.split())


def test_stub_adr_does_not_hide_a_violation_of_another_adr(tmp_path):
    files = {
        "docs/adr/0001-stub.md": FM_ONLY,
        "docs/adr/0002-x.md": NO_MONGO.replace("# 1.", "# 2."),
        "src/a.py": "import pymongo\n",
    }
    repo = make(tmp_path, files)
    report = scan(repo, tmp_path)
    assert only_verdict(report).status == "VIOLATED"
    assert report.summary.exit_code == 1  # was 3: the stub's G1 failure outranked it


def test_uncommitted_front_matter_only_adr_is_skipped_too(tmp_path):
    repo = make(tmp_path, {"docs/adr/0002-x.md": NO_MONGO, "src/a.py": "import os\n"})
    (repo / "docs/adr/0001-stub.md").write_text(FM_ONLY, encoding="utf-8")
    res = scan_adrs(repo)
    assert res.skipped == [("docs/adr/0001-stub.md", NO_TEXT_NOTE)]
    assert [d.source.commit for d in res.decisions] != [WORKTREE]


@pytest.mark.parametrize(
    "text",
    [
        "---\nstatus: accepted\n---\n# 1. Title only\n",
        "---\nstatus: accepted\n---\nWe will not use pymongo.\n",
    ],
    ids=["title-only", "body-only"],
)
def test_adr_with_any_text_after_front_matter_is_still_a_decision(tmp_path, text):
    repo = make(tmp_path, {"docs/adr/0001-x.md": text, "src/a.py": "import os\n"})
    res = scan_adrs(repo)
    assert res.skipped == [] and len(res.decisions) == 1
    assert res.decisions[0].decision_text.strip()
