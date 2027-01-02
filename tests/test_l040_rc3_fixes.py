"""L-040: fixes for the third black-box RC test (RC3) findings F-1, F-3, F-5, F-6, F-7.

* F-1: a HOLDING by absence (forbid / only / boundary) states its scope when the
  snapshot holds source files whose language the import graph does not parse
  (``.ipynb``, ``.rb``, ...). Status and exit code are unchanged.
* F-3: evidence left uncited because its path cannot be cited is named in every
  reporter (terminal, Markdown, HTML, PR comment), and the capped-list count no longer
  blames the cap for it.
* F-5: an ADR with a NUL byte is not judged ("contains NUL bytes"), never parsed into a
  garbled claim.
* F-6: the note stores the raw path; reporters escape it for display.
* F-7: the PR-comment omitted line is one consistent sentence.

Offline only: no network, no key.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import git
from driftwarden.cli import app
from driftwarden.discover.adr import ADR_NUL, parse_adr
from driftwarden.judge.evidence import (
    collect_evidence,
    load_snapshot,
    scope_note,
    unscanned_sources,
)
from driftwarden.judge.judge import note_path, rule_verdict, with_scope_note
from driftwarden.models import WORKTREE, Claim, Provenance, Verdict
from driftwarden.report.markdown import omitted_lines
from driftwarden.report.view import disclosure_notes

runner = CliRunner()
SCOPE = (
    "scope: import graph covers Python, JavaScript/TypeScript, Java and Go; "
    "not import-scanned: .ipynb (1 file), .rb (1 file); dependency manifests were checked"
)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


def make(tmp_path: Path, files: dict[str, str | bytes], name: str = "r") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "commit.gpgsign", "false")
    git(repo, "config", "core.autocrlf", "false")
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


def scan(repo: Path, *args: str):
    return runner.invoke(app, ["scan", str(repo), "--mode", "offline", *args])


def run_all(tmp_path: Path, repo: Path) -> tuple[object, dict, str, str, str]:
    """Scan once: (result, json, md, html, pr comment)."""
    out = tmp_path / "out"
    res = scan(repo, "--format", "json,md,html", "--out", str(out))
    data = json.loads((out / "driftwarden.json").read_text(encoding="utf-8"))
    md = (out / "driftwarden.md").read_text(encoding="utf-8")
    html = (out / "driftwarden.html").read_text(encoding="utf-8")
    pr = runner.invoke(app, ["pr-comment", str(out / "driftwarden.json")])
    assert pr.exit_code == 0, pr.output
    return res, data, md, html, pr.output


def _verdict(data: dict, i: int = 0) -> dict:
    return data["claims"][i]["verdict"]


NOTEBOOK = '{"cells":[{"cell_type":"code","source":["import pymongo\\n"]}]}'


# =========================================================================== F-1


def test_f1_unscanned_sources_counts_only_unparsed_languages(tmp_path):
    repo = make(
        tmp_path,
        {
            "nb/a.ipynb": NOTEBOOK,
            "app/x.rb": "require 'mongo'\n",
            "vendor/lib/y.rb": "require 'mongo'\n",  # vendored: never evidence
            "svc/build.gradle.kts": "plugins { java }\n",  # a parsed manifest
            "src/a.py": "import os\n",
            "web/b.js": "const x = require('y');\n",
            "web/c.ts": "import x from 'y';\n",
            "go/m.go": "package m\n",
            "j/A.java": "class A {}\n",
            "run.sh": "echo hi\n",  # shell is not a package-import language
        },
    )
    for commit in ("HEAD", WORKTREE):
        snap = load_snapshot(repo, commit)
        assert unscanned_sources(snap) == {".ipynb": 1, ".rb": 1}
        assert scope_note(snap) == SCOPE


def test_f1_no_note_when_only_supported_languages(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": adr("We will not use pymongo."),
            "src/a.py": "import os\n",
            "web/b.js": "const x = require('lodash');\n",
            "go/m.go": "package m\n",
            "requirements.txt": "flask==3.0\n",
        },
    )
    assert scope_note(load_snapshot(repo)) is None
    res, data, md, html, pr = run_all(tmp_path, repo)
    assert res.exit_code == 0, res.output
    v = _verdict(data)
    assert v["status"] == "HOLDING"
    assert "scope:" not in v["rationale"] and "not import-scanned" not in res.output
    assert "not import-scanned" not in md + html + pr


def test_f1_notebook_holding_states_its_scope_everywhere(tmp_path):
    """The RC3 repro: a notebook importing a forbidden package. Still HOLDING with exit 0
    (the import graph does not read notebooks), but every output says so."""
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": adr("We will not use pymongo."),
            "nb/a.ipynb": NOTEBOOK,
            "app/x.rb": "puts 1\n",
            "src/a.py": "import os\n",
        },
    )
    res, data, md, html, pr = run_all(tmp_path, repo)
    assert res.exit_code == 0, res.output
    v = _verdict(data)
    assert (v["status"], v["grounding"]) == ("HOLDING", "VERIFIED")
    assert v["rationale"].startswith("no forbidden technology found (")
    assert v["rationale"].endswith(f"; {SCOPE}")
    assert data["summary"]["exit_code"] == 0
    flat = " ".join(res.output.split())
    assert "not import-scanned: .ipynb (1 file), .rb (1 file)" in flat
    for text in (md, html, pr):
        assert "not import-scanned: .ipynb (1 file), .rb (1 file)" in text


def test_f1_note_only_on_absence_holding(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-a.md": adr("We will not use pymongo.", 1),
            "docs/adr/0002-b.md": adr("We will use PostgreSQL as our database.", 2),
            "docs/adr/0003-c.md": adr("We will not use requests.", 3),
            "nb/a.ipynb": NOTEBOOK,
            "app/x.rb": "puts 1\n",
            "src/a.py": "import psycopg\nimport requests\n",
        },
    )
    res = scan(repo, "--json-out", str(tmp_path / "r.json"))
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    by = {c["claim"]["id"]: c["verdict"] for c in data["claims"]}
    assert by["ADR-0001.c1"]["status"] == "HOLDING"
    assert SCOPE in by["ADR-0001.c1"]["rationale"]
    assert by["ADR-0003.c1"]["status"] == "VIOLATED", res.output
    assert "scope:" not in by["ADR-0003.c1"]["rationale"]
    require = [v for k, v in by.items() if k.startswith("ADR-0002")]
    assert require and all("scope:" not in v["rationale"] for v in require)


def test_f1_only_and_boundary_holding_carry_the_note(tmp_path):
    repo = make(
        tmp_path,
        {
            "nb/a.ipynb": NOTEBOOK,
            "app/x.rb": "puts 1\n",
            "src/a.py": "import psycopg\n",
            "adapters/s3.py": "import boto3\n",
        },
    )
    # L-050 (round 6 R6-5): next to boto3 an "only" datastore claim is UNKNOWN (the
    # client can reach DynamoDB), so that claim is judged in a repository without it
    plain = make(
        tmp_path,
        {"nb/a.ipynb": NOTEBOOK, "app/x.rb": "puts 1\n", "src/a.py": "import psycopg\n"},
        "plain",
    )
    for kind, rule, snap in (
        ("only", {"only": ["postgresql"], "category": "database"}, load_snapshot(plain)),
        (
            "boundary",
            {"target": ["boto3"], "allowed_in": ["adapters/"]},
            load_snapshot(repo),
        ),
    ):
        src = Provenance(path="docs/adr/0001-a.md", line_start=7, line_end=7,
                         commit=snap.commit, quote="x")  # fmt: skip
        claim = Claim(id=f"ADR-0001.{kind}", decision_id="ADR-0001", kind=kind,
                      subject="codebase", rule=rule, source=src)  # fmt: skip
        v = rule_verdict(claim, collect_evidence(claim, snap))
        assert v.status == "HOLDING", (kind, v.rationale)
        assert v.rationale.endswith(f"; {SCOPE}"), kind


def test_f1_with_scope_note_is_idempotent_and_status_preserving(tmp_path):
    repo = make(tmp_path, {"nb/a.ipynb": NOTEBOOK, "app/x.rb": "puts 1\n"})
    snap = load_snapshot(repo)
    src = Provenance(path="a.md", line_start=1, line_end=1, commit=snap.commit, quote="x")
    claim = Claim(id="A.c1", decision_id="A", kind="forbid", subject="codebase",
                  rule={"forbid": ["pymongo"]}, source=src)  # fmt: skip
    es = collect_evidence(claim, snap)
    v = Verdict(claim_id="A.c1", commit=snap.commit, status="HOLDING", rationale="model says ok")
    once = with_scope_note(v, claim, es)
    assert once.status == "HOLDING" and once.rationale == f"model says ok; {SCOPE}"
    assert with_scope_note(once, claim, es) == once
    unknown = v.model_copy(update={"status": "UNKNOWN"})
    assert with_scope_note(unknown, claim, es) == unknown
    req = claim.model_copy(update={"kind": "require", "rule": {"require": ["pymongo"]}})
    assert with_scope_note(v, req, es) == v


def test_f1_js_package_of_same_name_is_not_the_python_package(tmp_path):
    """Documented: JavaScript is import-scanned, and technologies are matched per
    ecosystem. ``requests`` is the Python package; an npm ``requests`` is not it, so the
    claim holds and no scope note is added (nothing went unscanned)."""
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": adr("We will not use requests."),
            "src/client.js": "const r = require('requests');\nimport q from 'requests';\n",
        },
    )
    res = scan(repo, "--json-out", str(tmp_path / "r.json"))
    assert res.exit_code == 0, res.output
    v = _verdict(json.loads((tmp_path / "r.json").read_text(encoding="utf-8")))
    assert v["status"] == "HOLDING" and "2 import edge(s)" in v["rationale"]
    assert "scope:" not in v["rationale"]


# =========================================================================== F-3 / F-6


def test_f3_uncitable_evidence_is_named_everywhere_with_the_right_reason(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": adr("We will not use requests."),
            "src/t\tab.py": "import requests\n",
            "src/back\\slash.py": "import requests\n",
            "src/x.py": "import requests\n",
        },
    )
    res, data, md, html, pr = run_all(tmp_path, repo)
    assert res.exit_code == 1, res.output
    v = _verdict(data)
    assert (v["status"], v["grounding"]) == ("VIOLATED", "VERIFIED")
    assert [e["ref"]["path"] for e in v["evidence"]] == ["src/x.py"]
    # the uncitable items are not "capped": the count line does not blame the cap
    assert v["evidence_omitted"] == 0
    assert "cap 50" not in v["rationale"]
    assert "2 further item(s) not cited because their path cannot be cited" in v["rationale"]
    (note,) = disclosure_notes(v["notes"])
    # F-6: raw paths in the stored note (one backslash, a real tab)
    assert "src/back\\slash.py" in note and "src/back\\\\slash.py" not in note
    assert "src/t\tab.py" in note
    # terminal: one inert line, control character made visible
    flat = " ".join(res.output.split())
    assert "note evidence incomplete: 2 evidence item(s) not cited" in flat
    assert "src/t\\u0009ab.py" in res.output and "src/back\\slash.py" in res.output
    for text in (md, pr):
        line = next(x for x in text.splitlines() if x.startswith("  - Note: evidence incomplete"))
        assert "src/t\\\\u0009ab.py" in line  # markdown-escaped visible escape
        assert "src/back\\\\slash.py" in line  # one backslash once rendered
        assert "the list is capped" not in text
    assert "src/t[U+0009]ab.py" in html and "src/back\\slash.py" in html
    assert "the list is capped" not in html


def test_f3_cap_and_uncitable_counted_separately(tmp_path):
    files: dict[str, str | bytes] = {"docs/adr/0001-x.md": adr("We will not use requests.")}
    files.update({f"src/m{i:02d}.py": "import requests\n" for i in range(60)})
    files["src/A\\b.py"] = "import requests\n"
    repo = make(tmp_path, files)
    res = scan(repo, "--json-out", str(tmp_path / "r.json"))
    assert res.exit_code == 1, res.output
    v = _verdict(json.loads((tmp_path / "r.json").read_text(encoding="utf-8")))
    assert len(disclosure_notes(v["notes"])) == 1
    # 50 kept by the cap (49 cited + 1 uncitable), 11 dropped by the cap
    assert (len(v["evidence"]), v["evidence_omitted"]) == (49, 11)
    assert "11 further item(s) of the same kind found but not listed (cap 50" in v["rationale"]
    assert "1 further item(s) not cited because their path cannot be cited" in v["rationale"]


def test_f6_note_path_is_raw_and_utf8_safe():
    assert note_path("src/back\\slash.py") == "src/back\\slash.py"
    assert note_path("src/a\nb.py") == "src/a\nb.py"
    bad = note_path(os.fsdecode(b"bad\xff.py"))
    assert bad == "bad\\udcff.py"
    bad.encode("utf-8")  # storable in the UTF-8 JSON report


def test_f3_disclosure_notes_selects_only_uncited_notes():
    notes = [
        "evidence incomplete: 1 evidence item(s) not cited, their path cannot be cited: a",
        "incomplete evidence: 1 file(s) skipped: big.py (over the limit)",
        "restricted to src/",
    ]
    assert disclosure_notes(notes) == notes[:1]


# =========================================================================== F-5


def test_f5_parse_adr_with_nul_is_unknown_with_note():
    text = "# 1. No pymongo\n\nStatus: Accepted\n\n## Decision\n\nWe will not use pymongo.\x00\n"
    dec = parse_adr(text, "docs/adr/0001-x.md", "a" * 40)
    assert dec.status == "unknown"
    assert any(n.startswith(ADR_NUL) for n in dec.notes)


@pytest.mark.parametrize("tracked", [True, False])
def test_f5_adr_with_nul_is_not_judged_and_never_garbled(tmp_path, tracked):
    nul_adr = adr("We will not use pymongo.\x00").encode()
    files: dict[str, str | bytes] = {
        "docs/adr/0002-ok.md": adr("We will not use requests.", 2),
        "src/app.py": "import pymongo\n",
    }
    if tracked:
        files["docs/adr/0001-x.md"] = nul_adr
    repo = make(tmp_path, files)
    if not tracked:
        (repo / "docs/adr/0001-x.md").write_bytes(nul_adr)
    res = scan(repo, "--json-out", str(tmp_path / "r.json"))
    assert res.exit_code == 0, res.output
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    dec = {d["id"]: d for d in data["decisions"]}["ADR-0001"]
    assert dec["judged"] is False and dec["not_judged_reason"].startswith(ADR_NUL)
    assert dec["claim_ids"] == []
    assert all(not c["claim"]["id"].startswith("ADR-0001") for c in data["claims"])
    assert "\x00" not in json.dumps([c["claim"]["rule"] for c in data["claims"]])
    assert "not judged ADR-0001: contains NUL bytes" in " ".join(res.output.split())
    assert "pymongo.\\u0000" not in res.output
    assert data["summary"]["exit_code"] == 0


# =========================================================================== F-7


def test_f7_pr_comment_omitted_line_is_one_sentence():
    assert omitted_lines(5, 45, 2950) == [
        "- 3000 evidence item(s) found; 5 shown here; the full report lists 50 (the list is capped)"
    ]


# =========================================================================== docs


def test_scope_label_matches_the_import_graph():
    from driftwarden.index.files import EXTENSION_LANGUAGES
    from driftwarden.index.imports import IMPORT_LANGUAGES
    from driftwarden.judge.evidence import IMPORT_SCANNED_LABEL, UNSCANNED_SOURCE_EXTENSIONS

    assert IMPORT_LANGUAGES == ("python", "javascript", "typescript", "java", "go")
    assert IMPORT_SCANNED_LABEL == "Python, JavaScript/TypeScript, Java and Go"
    for ext in UNSCANNED_SOURCE_EXTENSIONS:  # never an import-scanned extension
        assert EXTENSION_LANGUAGES.get(ext) not in IMPORT_LANGUAGES, ext


def test_docs_state_what_is_scanned_and_the_rc3_limits():
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    conf = (root / "docs" / "configuration.md").read_text(encoding="utf-8")
    for phrase in (
        "### What is scanned",
        "not import-scanned",
        "Symlinks are never followed",
        "`0600`",
        "~/.cache/driftwarden/",
        "`password=hunter2`",
        "an ADR file's name cannot be cited",
        "contains NUL bytes",
        "the full report\n  lists 50",
    ):
        assert phrase in readme, phrase
    for phrase in ("## What is scanned", "not import-scanned", "`0600`", "Symlinks"):
        assert phrase in conf, phrase
