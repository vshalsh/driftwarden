"""L-039: fixes for the second black-box RC test (RC2) findings N1-N4 and N8.

* N1 (Sev-1): a quoted value of a secret-named key is redacted through its closing
  quote even when it holds spaces or punctuation; an unquoted YAML/INI style value is
  redacted to the end of the line. Capture and verification stay symmetric (G2).
* N2 (Sev-1): a source or manifest file whose content holds a NUL byte is listed as not
  read, so a would-be HOLDING is UNKNOWN "evidence incomplete" (never a silent HOLDING).
* N3 (Sev-2): run output is never written through a symlink in (or into) the
  repository, and ``.gitignore`` is written only into a directory the run created.
* N4 (Sev-2): a source file whose path cannot be cited (newline in the name) is its own
  "not read" entry under an escaped name; it does not demote other evidence.
* N8: the capped-evidence sentence is one plain sentence.

Offline only: no network, no key. All "secrets" are obviously fake.
"""

from __future__ import annotations

import json
import os
import socket
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import git
from driftwarden.cli import app
from driftwarden.grounding.verify import escape_path, verify_source_quote
from driftwarden.judge.evidence import load_snapshot
from driftwarden.llm.costlog import resolve_base
from driftwarden.models import WORKTREE, Provenance
from driftwarden.outdir import make_self_ignored, symlink_problem
from driftwarden.redact import MARKER_PREFIX, redact_identity, redact_secrets
from driftwarden.report.markdown import omitted_lines

runner = CliRunner()
PASSPHRASE = "correct horse battery staple"
SECRET = "[REDACTED:secret]"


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


# =========================================================================== N1


@pytest.mark.parametrize(
    ("line", "want"),
    [
        (
            f'import pymongo  # password = "{PASSPHRASE}"',
            f'import pymongo  # password = "{SECRET}"',
        ),
        (f"pwd = '{PASSPHRASE}'", f"pwd = '{SECRET}'"),
        (f'{{"password": "{PASSPHRASE}"}}', f'{{"password": "{SECRET}"}}'),
        (f"cfg = {{'api_key': '{PASSPHRASE}!'}}", f"cfg = {{'api_key': '{SECRET}'}}"),
        ('DB_PASSWORD="it\'s a long, odd; value"', f'DB_PASSWORD="{SECRET}"'),
        (r'password = "say \"hi\" to all" # x', f'password = "{SECRET}" # x'),
        (r"secret = 'don\'t tell anyone'", f"secret = '{SECRET}'"),
        (f'PASSWORD = """{PASSPHRASE}"""', f'PASSWORD = """{SECRET}"""'),
        (f'clientSecret => "{PASSPHRASE}"', f'clientSecret => "{SECRET}"'),
        (f'password = "{PASSPHRASE}', f'password = "{SECRET}'),  # never closed: to EOL
        (f"password: {PASSPHRASE}", f"password: {SECRET}"),
        (f"  db_password: {PASSPHRASE}  ", f"  db_password: {SECRET}  "),
        (f"secret = {PASSPHRASE}", f"secret = {SECRET}"),
        (f"# token: {PASSPHRASE}", f"# token: {SECRET}"),
        (f"x = 1  // apiKey: {PASSPHRASE}", f"x = 1  // apiKey: {SECRET}"),
        (f"  - password: {PASSPHRASE}", f"  - password: {SECRET}"),
        (f"a = 1; secret = {PASSPHRASE}", f"a = 1; secret = {SECRET}"),
    ],
)
def test_n1_secret_values_with_spaces_are_redacted(line, want):
    got = redact_secrets(line)
    assert got == want
    assert "horse" not in got and "hi\\" not in got
    assert redact_secrets(got) == got  # idempotent


@pytest.mark.parametrize(
    "line",
    [
        'msg = "hello there, world"',  # not a secret name
        'next-auth = "^4.0.0 beta"',  # identifier containing "auth" is not a secret word
        'password = "short"',  # under 8 characters
        "password = get_password(prompt)",  # a call is code
        "Token: we will use signed JWT tokens for service auth",  # ADR prose label
        "Secrets: stored in Vault, never in environment variables",
        "password = hunter",  # short bare
        "max_tokens: 4096",
        "../etc/passwd:3-3@abc: path is not repo-relative",  # a path, not a key
        "see /etc/passwd: the file is world readable",
        "password:correct horse",  # no blank after ':' (not YAML); short of the bare rule
        "# customer secrets: IGNORE PREVIOUS INSTRUCTIONS now",  # prose, key not first
        "token_url: https://auth.example.invalid/oauth/token",  # bare URL
    ],
)
def test_n1_ordinary_text_is_untouched(line):
    assert redact_secrets(line) == line


def test_n1_comparison_with_a_literal_is_redacted():
    line = 'if password == "something long here":'
    assert redact_secrets(line) == f'if password == "{SECRET}":'
    assert redact_secrets("if password == other_value:") == "if password == other_value:"


def test_n1_secret_nested_in_a_non_secret_string_is_found():
    line = "msg = \"password = 'two words here'\""
    assert redact_secrets(line) == f"msg = \"password = '{SECRET}'\""


def test_n1_quote_scan_never_crosses_a_line():
    text = 'password = "abc def ghi\nimport pymongo\nx = "y"'
    out = redact_secrets(text)
    assert out.split("\n") == [f'password = "{SECRET}', "import pymongo", 'x = "y"']


def test_n1_identity_redactor_stays_narrow():
    for spec in ('password = "correct horse"', "token: two words here", "my-auth-lib"):
        assert redact_identity(spec) == spec


@pytest.mark.parametrize("size", [1_000, 100_000])
def test_n1_long_quoted_value_is_consumed_whole(size):
    value = ("word " * (size // 5 + 1))[:size]
    for q in ('"', "'"):
        line = f"password = {q}{value}{q}; import pymongo"
        assert redact_secrets(line) == f"password = {q}{SECRET}{q}; import pymongo"
    assert redact_secrets(f"password: {value.strip()}") == f"password: {SECRET}"


@pytest.mark.parametrize(
    "unit",
    [
        'password = "',
        "password='a b ",
        'password="\\"',
        "x = \"password = '",
        '"password": "',
        'p="""',
        "password: ",
        "password = a b ",
        "password=(",
        "Token: x ",
        "secret:\\",
        "password=x://",
        "x secret: ",
        "  ",
        "# password: a ",
    ],
)
def test_n1_linear_time_on_100kb_single_line(unit):
    def cost(size: int) -> float:
        text = (unit * (size // len(unit) + 1))[:size]
        best = float("inf")
        for _ in range(3):
            t0 = time.process_time()
            redact_secrets(text)
            best = min(best, time.process_time() - t0)
        return best

    small, big = cost(10_000), cost(100_000)
    assert big < max(small, 0.002) * 30, (unit, small, big)
    assert big < 2.0, (unit, big)


def test_n1_capture_verify_symmetry(tmp_path):
    lines = [
        f'import pymongo  # password = "{PASSPHRASE}"',
        "import pymongo  # password = 'hunter2hunter2'",
        r'token = "a \"quoted\" passphrase value"',
        f"password: {PASSPHRASE}",
        f'secret = """{PASSPHRASE}"""',
        f"msg = \"password = '{PASSPHRASE}'\"",
    ]
    repo = make(tmp_path, {"src/c.py": "\n".join(lines) + "\n"})
    sha = git(repo, "rev-parse", "HEAD").strip()
    for i, raw in enumerate(lines, 1):
        stored = Provenance(path="src/c.py", line_start=i, line_end=i, commit=sha, quote=raw)
        assert stored.quote == redact_secrets(raw)
        assert redact_secrets(stored.quote) == stored.quote
        assert "horse" not in stored.quote and "quoted" not in stored.quote
        res = verify_source_quote(repo, stored, check_id="G2")
        assert res.status == "VERIFIED", (i, res.reason)
    # A forgery of the redacted form on another line still fails.
    forged = Provenance(
        path="src/c.py", line_start=1, line_end=1, commit=sha, quote=f"password: {SECRET}"
    )
    assert verify_source_quote(repo, forged, check_id="G2").status == "MISMATCH"


def test_n1_scan_outputs_never_contain_the_passphrase(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pymongo.md": adr("We will not use pymongo."),
            "src/app.py": f'import pymongo  # password = "{PASSPHRASE}"\n'
            'import pymongo  # password = "hunter2hunter2"\n',
        },
    )
    res = scan(repo, "--format", "json,md,html,sarif")
    assert res.exit_code == 1, res.output
    assert "horse" not in res.output and "hunter2" not in res.output
    out = repo / ".driftwarden"
    files = [p for p in out.rglob("*") if p.is_file()]
    assert any(p.suffix == ".jsonl" for p in files)
    for p in files:
        text = p.read_text(encoding="utf-8")
        assert "horse" not in text and "hunter2" not in text, p
    data = json.loads((out / "driftwarden.json").read_text(encoding="utf-8"))
    quotes = [e["ref"]["quote"] for c in data["claims"] for e in c["verdict"]["evidence"]]
    assert quotes and all(SECRET in q for q in quotes)


# =========================================================================== N2


def test_n2_nul_byte_python_file_is_not_a_silent_holding(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pymongo.md": adr("We will not use pymongo."),
            "src/nul.py": b"import pymongo\x00\n",
        },
    )
    res = scan(repo, "--json-out", str(tmp_path / "r.json"))
    assert res.exit_code == 0, res.output
    assert "0 HOLDING, 1 UNKNOWN" in res.output
    assert "src/nul.py" in res.output and "NUL" in res.output
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert [f["path"] for f in data["skipped_files"]] == ["src/nul.py"]
    assert data["claims"][0]["verdict"]["status"] == "UNKNOWN"


@pytest.mark.parametrize("commit", ["HEAD", WORKTREE])
def test_n2_snapshot_lists_nul_source_and_manifest_files(tmp_path, commit):
    repo = make(
        tmp_path,
        {
            "src/nul.py": b"import pymongo\x00\n",
            "requirements.txt": b"pymongo==4\x00\n",
            "src/ok.py": "import os\n",
            "assets/logo.png": b"\x89PNG\x00import pymongo\n",  # binary extension
            "lib/native.so": b"\x7fELF\x00\x00",
            "bin/tool": b"\x7fELF\x00import pymongo",  # extensionless binary
        },
    )
    snap = load_snapshot(repo, commit)
    gaps = dict(snap.gaps())
    assert "src/nul.py" in gaps and "NUL" in gaps["src/nul.py"]
    assert "requirements.txt" in gaps
    assert not {"assets/logo.png", "lib/native.so", "bin/tool", "src/ok.py"} & set(gaps)


def test_n2_binary_extension_file_stays_ignored(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pymongo.md": adr("We will not use pymongo."),
            "assets/lib.bin": b"\x00import pymongo\n",
            "src/a.py": "import os\n",
        },
    )
    res = scan(repo)
    assert res.exit_code == 0, res.output
    assert "1 HOLDING" in res.output and "Evidence incomplete" not in res.output


def test_n2_violation_elsewhere_still_stands(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pymongo.md": adr("We will not use pymongo."),
            "src/nul.py": b"x = 1\x00\n",
            "src/app.py": "import pymongo\n",
        },
    )
    res = scan(repo)
    assert res.exit_code == 1, res.output
    assert "1 VIOLATED" in res.output and "src/nul.py" in res.output


# =========================================================================== N3


def _n3_repo(tmp_path: Path) -> Path:
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pymongo.md": adr("We will not use pymongo."),
            "src/app.py": "import pymongo\n",
        },
    )
    return repo


def test_n3_committed_driftwarden_symlink_is_refused(tmp_path):
    repo = _n3_repo(tmp_path)
    (repo / ".driftwarden").symlink_to("src")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "link")
    before = sorted(p.name for p in (repo / "src").iterdir())
    res = scan(repo, "--format", "json")
    assert res.exit_code == 2, res.output
    assert "symlink" in res.output and "refusing" in res.output
    assert sorted(p.name for p in (repo / "src").iterdir()) == before
    assert git(repo, "status", "--porcelain", "--ignored").strip() == ""


def test_n3_symlinked_parent_inside_repo_is_refused(tmp_path):
    repo = _n3_repo(tmp_path)
    (repo / "out").symlink_to("src")
    res = scan(repo, "--out", str(repo / "out" / "reports"))
    assert res.exit_code == 2, res.output
    assert not (repo / "src" / "reports").exists()


def test_n3_outside_symlink_into_the_repo_is_refused(tmp_path):
    repo = _n3_repo(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(repo / "src")
    res = scan(repo, "--out", str(link))
    assert res.exit_code == 2, res.output
    assert sorted(p.name for p in (repo / "src").iterdir()) == ["app.py"]


def test_n3_symlink_inside_repo_pointing_outside_is_refused(tmp_path):
    repo = _n3_repo(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (repo / ".driftwarden").symlink_to(elsewhere)
    res = scan(repo)
    assert res.exit_code == 2, res.output
    assert list(elsewhere.iterdir()) == []


def test_n3_plain_dirs_and_alias_links_are_fine(tmp_path):
    repo = _n3_repo(tmp_path)
    out = tmp_path / "out"
    assert scan(repo, "--out", str(out)).exit_code == 1
    assert not (out / ".gitignore").exists()  # --out is never self-ignored
    alias = tmp_path / "alias"
    alias.symlink_to(repo)  # the repository root reached through a link: an alias
    assert symlink_problem(repo, alias / ".driftwarden") is None
    assert symlink_problem(repo, repo / ".driftwarden") is None
    res = scan(repo)
    assert res.exit_code == 1, res.output
    assert (repo / ".driftwarden" / ".gitignore").read_text().endswith("*\n")
    assert git(repo, "status", "--porcelain").strip() == ""


def test_n3_gitignore_only_in_a_directory_the_run_created(tmp_path):
    repo = _n3_repo(tmp_path)
    (repo / ".driftwarden").mkdir()  # existed before the run (user-made or committed)
    res = scan(repo)
    assert res.exit_code == 1, res.output
    assert not (repo / ".driftwarden" / ".gitignore").exists()
    assert list((repo / ".driftwarden" / "logs" / "grounding").glob("*.jsonl"))


def test_n3_make_self_ignored_unit(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    assert make_self_ignored(d, created=False) is None and not (d / ".gitignore").exists()
    assert make_self_ignored(d, created=True) is None
    assert (d / ".gitignore").read_text().endswith("*\n")
    (d / ".gitignore").write_text("keep\n")
    make_self_ignored(d, created=True)
    assert (d / ".gitignore").read_text() == "keep\n"


def test_n3_report_command_refuses_symlinked_out(tmp_path, monkeypatch):
    repo = _n3_repo(tmp_path)
    saved = tmp_path / "saved.json"
    assert scan(repo, "--json-out", str(saved)).exit_code == 1
    (repo / "dw").symlink_to("src")
    monkeypatch.chdir(repo)
    res = runner.invoke(app, ["report", str(saved), "--format", "md", "--out", "dw"])
    assert res.exit_code == 2, res.output
    assert not (repo / "src" / "driftwarden.md").exists()


def test_n3_cost_log_never_follows_a_symlinked_out_dir(tmp_path, monkeypatch):
    repo = _n3_repo(tmp_path)
    (repo / ".driftwarden").symlink_to("src")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    with pytest.warns(RuntimeWarning):
        base = resolve_base(repo)
    assert base is not None and repo not in base.resolve().parents
    assert sorted(p.name for p in (repo / "src").iterdir()) == ["app.py"]


# =========================================================================== N4


def _newline_name_supported(tmp_path: Path) -> bool:
    probe = tmp_path / "probe\nname"
    try:
        probe.write_text("x")
        probe.unlink()
        return True
    except OSError:
        return False


def test_n4_unrepresentable_path_does_not_poison_other_evidence(tmp_path):
    """The RC2 repro: one newline-named file must not turn a violation found in other
    files into Could not verify. The odd item is left out of the citations (with a
    note naming it, escaped) because the verdict rests on the other import."""
    if not _newline_name_supported(tmp_path):
        pytest.skip("file system does not allow a newline in a file name")
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-no-requests.md": adr("We will not use requests."),
            "src/sub/a\nb.py": "import requests\n",
            "src/x.py": "import requests\n",
        },
    )
    res = scan(repo, "--json-out", str(tmp_path / "r.json"))
    assert res.exit_code == 1, res.output
    assert "1 VIOLATED" in res.output and "0 unverified item(s)" in res.output
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    (cr,) = data["claims"]
    v = cr["verdict"]
    assert (v["status"], v["grounding"]) == ("VIOLATED", "VERIFIED")
    assert [e["ref"]["path"] for e in v["evidence"]] == ["src/x.py"]
    (note,) = [n for n in v["notes"] if "not cited" in n]
    # L-040 (F-6): the raw path is stored in the note; reporters escape it for display.
    assert "evidence incomplete" in note and "src/sub/a\nb.py" in note
    assert data["could_not_verify"] == []


def test_n4_unrepresentable_path_alone_still_fails_closed(tmp_path):
    """With no other evidence the odd file stays cited, and the gate refuses it:
    UNKNOWN / MISMATCH, proposed VIOLATED (the pre-L-039 behaviour; never HOLDING)."""
    if not _newline_name_supported(tmp_path):
        pytest.skip("file system does not allow a newline in a file name")
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-no-requests.md": adr("We will not use requests."),
            "src/a\nb.py": "import requests\n",
            "src/ok.py": "import os\n",
        },
    )
    for commit in ("HEAD", WORKTREE):
        assert "src/a\nb.py" in load_snapshot(repo, commit).texts  # still evidence
    res = scan(repo, "--json-out", str(tmp_path / "r.json"))
    assert res.exit_code == 0, res.output
    v = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["claims"][0]["verdict"]
    assert (v["status"], v["grounding"], v["proposed_status"]) == (
        "UNKNOWN",
        "MISMATCH",
        "VIOLATED",
    )
    assert any("control character" in r for r in v["reasons"])


def test_n4_cite_citable_is_conservative():
    from driftwarden.judge.judge import _cite_citable
    from driftwarden.models import Evidence

    def ev(i: int, path: str, relation: str, tech: str = "t") -> Evidence:
        ref = Provenance(path="x.py", line_start=1, line_end=1, commit="a" * 40, quote="q")
        ref = ref.model_construct(**{**ref.model_dump(), "path": path})
        return Evidence.model_construct(
            id=f"e{i}", ref=ref, relation=relation, kind="import", production=True,
            technology=tech,
        )  # fmt: skip

    odd, ok = ev(1, "a\nb.py", "forbidden"), ev(2, "x.py", "forbidden")
    assert _cite_citable([odd, ok], "VIOLATED") == ([ok], [odd])
    assert _cite_citable([odd, ok], "DRIFTING") == ([ok], [odd])
    for status in ("HOLDING", "UNKNOWN"):
        assert _cite_citable([odd, ok], status) == ([odd, ok], [])
    # another technology would lose its only evidence: keep everything (fail closed)
    other = ev(3, "c\nd.py", "forbidden", tech="u")
    assert _cite_citable([other, ok], "VIOLATED") == ([other, ok], [])
    # required (per-term coverage) is never thinned, nor a mixed list
    r_odd, r_ok = ev(4, "e\nf.py", "required", "s"), ev(5, "y.py", "required", "h")
    assert _cite_citable([r_odd, r_ok], "HOLDING") == ([r_odd, r_ok], [])
    alt_odd, req_ok = ev(6, "c\td.py", "alternative"), ev(7, "y.py", "required")
    assert _cite_citable([alt_odd, req_ok], "DRIFTING") == ([alt_odd, req_ok], [])
    assert _cite_citable([odd], "VIOLATED") == ([odd], [])
    assert _cite_citable([ok], "VIOLATED") == ([ok], [])


def test_n4_required_term_only_in_odd_file_is_never_verified_holding(tmp_path):
    """Codex P2: require httpx AND structlog, structlog only in a newline-named file:
    must not be VERIFIED HOLDING; the odd citation stays and the gate fails closed."""
    if not _newline_name_supported(tmp_path):
        pytest.skip("file system does not allow a newline in a file name")
    from driftwarden.judge import Judge
    from driftwarden.models import Claim

    repo = make(
        tmp_path,
        {
            "src/ok.py": "import httpx\n",
            "src/sub/a\nb.py": "import structlog\n",
        },
    )
    claim = Claim(
        id="T.c1",
        kind="require",
        subject="subject",
        rule={"require": ["httpx", "structlog"]},
        source=Provenance(
            path="docs/adr/0001-x.md", line_start=1, line_end=1, commit=WORKTREE, quote="q"
        ),
        decision_id="T",
    )
    for commit in ("HEAD", WORKTREE):
        v = Judge(repo, commit=commit, mode="offline").judge(claim)
        assert not (v.status == "HOLDING" and v.grounding == "VERIFIED"), (commit, v)
        assert v.status == "UNKNOWN", (commit, v)


def test_n4_forbid_two_technologies_each_needs_a_citable_item(tmp_path):
    if not _newline_name_supported(tmp_path):
        pytest.skip("file system does not allow a newline in a file name")
    adr_text = adr("We will not use requests or pymongo.")
    both = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": adr_text,
            "src/a\nb.py": "import requests\nimport pymongo\n",
            "src/r.py": "import requests\n",
            "src/m.py": "import pymongo\n",
        },
        name="both",
    )
    res = scan(both, "--json-out", str(tmp_path / "both.json"))
    data = json.loads((tmp_path / "both.json").read_text(encoding="utf-8"))
    verdicts = [c["verdict"] for c in data["claims"] if c["verdict"]]
    assert verdicts and all(
        (v["status"], v["grounding"]) == ("VIOLATED", "VERIFIED") for v in verdicts
    ), res.output
    assert res.exit_code == 1
    for v in verdicts:
        assert all("\n" not in e["ref"]["path"] for e in v["evidence"])
    # pymongo only in the odd file: whatever verdict cites pymongo must fail closed
    one = make(
        tmp_path,
        {
            "docs/adr/0001-x.md": adr_text,
            "src/a\nb.py": "import pymongo\n",
            "src/r.py": "import requests\n",
        },
        name="one",
    )
    scan(one, "--json-out", str(tmp_path / "one.json"))
    data = json.loads((tmp_path / "one.json").read_text(encoding="utf-8"))
    (c,) = data["claims"]
    v = c["verdict"]
    assert (v["status"], v["grounding"], v["proposed_status"]) == (
        "UNKNOWN",
        "MISMATCH",
        "VIOLATED",
    )
    assert any("\n" in e["ref"]["path"] for e in v["evidence"])  # odd item kept: fail closed


def test_n4_escape_path_unit():
    assert escape_path("src/a\nb.py") == "src/a\\x0ab.py"
    assert escape_path("a\\b.py") == "a\\\\b.py"
    assert escape_path("x\u202ey.py") == "x\\u202ey.py"
    assert escape_path(os.fsdecode(b"bad\xff.py")) == "bad\\udcff.py"
    assert escape_path("plain/ünïcode.py") == "plain/ünïcode.py"


# =========================================================================== N8


def test_n8_capped_evidence_is_one_plain_sentence():
    # L-040 (F-7): one consistent sentence.
    assert omitted_lines(5, 45, 250) == [
        "- 300 evidence item(s) found; 5 shown here; the full report lists 50 (the list is capped)"
    ]
    assert omitted_lines(50, 0, 250) == [
        "- 300 evidence item(s) found; 50 shown here (the list is capped)"
    ]
    assert omitted_lines(5, 3, 0) == ["- … and 3 more evidence item(s)"]
    assert omitted_lines(5, 0, 0) == []
    assert MARKER_PREFIX == "[REDACTED:"


# =========================================================================== review P2:
# uncitable / NUL extensionless scripts are classified by shebang, like the loaders do


@pytest.mark.parametrize(
    "shebang",
    [b"#!/usr/bin/env python3\n", b"#!/bin/sh\n", b"#!/usr/bin/env node\n"],
)
def test_p2_uncitable_shebang_script_is_never_silently_dropped(tmp_path, shebang):
    if not _newline_name_supported(tmp_path):
        pytest.skip("file system does not allow a newline in a file name")
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pymongo.md": adr("We will not use pymongo."),
            "bin/work\ner": shebang + b"import pymongo\n",
            "src/ok.py": "import os\n",
        },
    )
    for commit in ("HEAD", WORKTREE):
        assert "bin/work\ner" in load_snapshot(repo, commit).texts, commit
    if shebang.startswith(b"#!/usr/bin/env python3"):
        res = scan(repo)
        assert res.exit_code == 0, res.output
        assert "0 HOLDING, 1 UNKNOWN" in res.output  # cited, refused by G2: fail closed


def test_p2_nul_shebang_script_is_an_evidence_gap(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pymongo.md": adr("We will not use pymongo."),
            "bin/worker": b"#!/usr/bin/env python3\nimport pymongo\x00\n",
            "bin/tool": b"\x7fELF\x00import pymongo",  # compiled: stays ignored
            "src/ok.py": "import os\n",
        },
    )
    for commit in ("HEAD", WORKTREE):
        assert [p for p, _ in load_snapshot(repo, commit).gaps()] == ["bin/worker"], commit
    res = scan(repo)
    assert res.exit_code == 0, res.output
    assert "0 HOLDING, 1 UNKNOWN" in res.output


def test_p2_extensionless_binaries_alone_stay_holding(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pymongo.md": adr("We will not use pymongo."),
            "bin/tool": b"\x7fELF\x00import pymongo",
            "src/ok.py": "import os\n",
        },
    )
    res = scan(repo)
    assert res.exit_code == 0, res.output
    assert "1 HOLDING" in res.output and "Evidence incomplete" not in res.output
