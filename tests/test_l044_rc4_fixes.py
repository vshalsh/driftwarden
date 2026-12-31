"""L-044: fixes for the black-box round on main @dd944b1 (RC4).

* F-1 (Sev-1): a UTF-16 source file was listed as binary by the indexer (NUL bytes), so
  its imports were never extracted, while the evidence layer decoded it as text and so
  did not list it as "not read". A forbidden import in it read HOLDING, exit 0, no note.
* F-2 (Sev-1): a directory with the name of an external package anywhere in the
  repository (``stubs/requests/``, ``tests/fixtures/requests/``) made ``import requests``
  in ``src/app.py`` a local import, so it was not an occurrence: HOLDING, exit 0.
* F-4 (Sev-2): a status that only contains the word ("Not accepted", "Draft, not yet
  accepted", "Accepted pending review", "Accepted, then withdrawn") was judged.

Offline only: no network, no key.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from conftest import git  # noqa: E402
from driftwarden.config import Config  # noqa: E402
from driftwarden.discover.adr import normalise_status  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.index.files import is_binary  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402
from driftwarden.report.model import Report  # noqa: E402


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


NO_MONGO = adr("We will not use pymongo.")
NO_REQUESTS = adr("We will not use requests.")

# ============================================================= F-1: UTF-16 source files


@pytest.mark.parametrize(
    "encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-32"], ids=lambda e: e
)
@pytest.mark.parametrize(
    ("path", "source", "line"),
    [
        ("src/app.py", "import os\nimport pymongo\n", 2),
        ("src/app.ts", 'import pymongo from "pymongo";\n', 1),
    ],
    ids=["python", "typescript"],
)
def test_utf16_source_file_is_read_and_the_import_is_cited(tmp_path, encoding, path, source, line):
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, path: source.encode(encoding)})
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED"
    assert [(e.ref.path, e.ref.line_start) for e in v.evidence] == [(path, line)]
    assert report.summary.exit_code == 1


def test_utf16_source_file_is_read_in_a_scan_of_a_commit_too(tmp_path):
    repo = make(
        tmp_path,
        {"docs/adr/0001-x.md": NO_MONGO, "src/app.py": "import pymongo\n".encode("utf-16")},
    )
    sha = git(repo, "rev-parse", "HEAD").strip()
    assert only_verdict(scan(repo, tmp_path, commit=sha)).status == "VIOLATED"


def test_binary_sniff_keeps_real_binaries_binary():
    assert is_binary(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00", "bin/tool")
    assert is_binary(b"abc\x00def", "data.bin")
    assert not is_binary("import pymongo\n".encode("utf-16"), "src/app.py")
    assert not is_binary("import pymongo\n".encode("utf-16-le"), "src/app.py")
    assert not is_binary(b"import pymongo\n", "src/app.py")
    assert is_binary("x".encode("utf-16"), "logo.png")  # binary extension still wins


def test_a_file_with_a_stray_nul_is_still_an_evidence_gap(tmp_path):
    repo = make(tmp_path, {"docs/adr/0001-x.md": NO_MONGO, "src/app.py": b"import pymongo\x00\n"})
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "UNKNOWN" and "evidence incomplete" in v.rationale


# ============================================================= F-2: same-named directory


def test_stub_package_elsewhere_does_not_hide_the_import(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": NO_REQUESTS,
            "src/app.py": "import requests\n",
            "stubs/requests/__init__.pyi": "def get(url: str) -> object: ...\n",
        },
    )
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED"
    assert [e.ref.path for e in v.evidence] == ["src/app.py"]
    assert report.summary.exit_code == 1


@pytest.mark.parametrize(
    "shadow", ["tests/fixtures/requests/__init__.py", "tools/legacy/requests/__init__.py"]
)
@pytest.mark.parametrize("stmt", ["import requests\n", "from requests import get\n"])
def test_runtime_package_in_an_unrelated_root_is_never_holding(tmp_path, shadow, stmt):
    repo = make(
        tmp_path,
        {"docs/adr/0001-x.md": NO_REQUESTS, "src/app.py": stmt, shadow: "def get(u): ...\n"},
    )
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert "evidence incomplete" in v.rationale and "src/app.py:1" in v.rationale
    assert shadow in v.rationale


@pytest.mark.parametrize("stmt", ["from requests import api\n", "from requests import get\n"])
def test_namespace_directory_in_an_unrelated_root_is_never_decided(tmp_path, stmt):
    """Codex on #50: a same-named directory without __init__ in a foreign root is as
    ambiguous as a package there: not HOLDING, and not a definite external import."""
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": NO_REQUESTS,
            "src/app.py": stmt,
            "tools/vendor/requests/api.py": "def get(u): ...\n",
            "tools/vendor/other/__init__.py": "",
        },
    )
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert "evidence incomplete" in v.rationale and "src/app.py:1" in v.rationale


def test_stubbed_child_of_a_runtime_package_stays_ambiguous(tmp_path):
    """Codex on #50: a .pyi child does not make a runtime package stub-only."""
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": NO_REQUESTS,
            "src/app.py": "from requests import api\n",
            "tools/legacy/requests/__init__.py": "api = object()\n",
            "tools/legacy/requests/api.pyi": "def get(u: str) -> object: ...\n",
        },
    )
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert "evidence incomplete" in v.rationale


def test_stub_only_package_with_stubbed_children_is_external(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": NO_REQUESTS,
            "src/app.py": "from requests import api\n",
            "stubs/requests/__init__.pyi": "",
            "stubs/requests/api.pyi": "def get(u: str) -> object: ...\n",
        },
    )
    assert only_verdict(scan(repo, tmp_path)).status == "VIOLATED"


def test_a_local_package_the_file_can_import_is_still_local(tmp_path):
    """The package sits in the importing file's own root: an ordinary local import."""
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": NO_REQUESTS,
            "src/app.py": "import requests\n",
            "src/requests/__init__.py": "def get(u): ...\n",
        },
    )
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_cross_root_local_import_of_another_name_is_unaffected(tmp_path):
    """A monorepo import across roots that matches no claim term changes nothing."""
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": NO_REQUESTS,
            "services/api/main.py": "import commonlib\n",
            "libs/common/commonlib/__init__.py": "X = 1\n",
        },
    )
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "HOLDING", (v.status, v.rationale)


# ============================================================= F-4: status wording


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Not accepted", "unknown"),
        ("Not yet approved", "unknown"),
        ("Never adopted", "unknown"),
        ("No longer active", "unknown"),
        ("Unaccepted", "unknown"),
        ("To be decided", "unknown"),
        ("Draft, not yet accepted", "proposed"),
        ("Proposed (accepted pending review)", "proposed"),
        ("Approved subject to security review", "unknown"),
        ("Accepted, then withdrawn", "rejected"),
        ("Accepted", "accepted"),
        ("**Accepted**", "accepted"),
        ("Accepted (2026-01-02)", "accepted"),
        ("Accepted; supersedes ADR-2", "accepted"),
        ("accepted on 2024-01-01, not yet implemented", "accepted"),
        ("Accepted, later superseded by ADR-5", "superseded"),
    ],
)
def test_status_wording(raw, expected):
    assert normalise_status(raw)[0] == expected


@pytest.mark.parametrize(
    "status", ["Not accepted", "Draft, not yet accepted", "Accepted, then withdrawn"]
)
def test_an_adr_that_is_not_in_force_is_not_judged(tmp_path, status):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": adr("We will not use pymongo.", status),
            "src/app.py": "import pymongo\n",
        },
    )
    report = scan(repo, tmp_path)
    assert report.claims == [] and report.summary.exit_code == 0
