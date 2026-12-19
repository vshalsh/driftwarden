"""L-038: CLI messages and docs from the black-box report (S2-4, S2-6, S2-8, S3-2,
S3-3, S3-4, S3-10, S3-11)."""

from __future__ import annotations

import re
from pathlib import Path

from typer.testing import CliRunner

from conftest import git
from driftwarden import __version__
from driftwarden.cli import app
from driftwarden.config import Config

# CI may force colour (FORCE_COLOR / GITHUB_ACTIONS): ask for plain output and strip
# any ANSI that still comes through, so assertions see the text a user reads.
PLAIN_ENV = {"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "120", "FORCE_COLOR": ""}
runner = CliRunner(env=PLAIN_ENV)
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def plain(text: str) -> str:
    return _ANSI.sub("", text)


def _command_names(helptext: str) -> list[str]:
    """Names in the "Commands" panel of rich-click/typer help (one row each)."""
    names: list[str] = []
    in_commands = False
    for line in plain(helptext).splitlines():
        if "Commands" in line and line.lstrip().startswith(("╭", "+", "-")):
            in_commands = True
            continue
        if in_commands:
            if line.lstrip().startswith(("╰", "+")):
                break
            m = re.match(r"^\s*[│|]?\s+([a-z][a-z-]*)\s", line)
            if m:
                names.append(m.group(1))
    return names


ROOT = Path(__file__).resolve().parent.parent
ADR = "# 1. No requests\n\nStatus: Accepted\n\n## Decision\n\nWe will not use requests.\n"


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "r"
    (repo / "docs" / "adr").mkdir(parents=True)
    (repo / "docs" / "adr" / "0001-no-requests.md").write_text(ADR, encoding="utf-8")
    (repo / "app.py").write_text("import os\n", encoding="utf-8")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "commit.gpgsign", "false")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "c")
    return repo


def test_version_flag_matches_version_command():
    flag = runner.invoke(app, ["--version"])
    cmd = runner.invoke(app, ["version"])
    assert flag.exit_code == 0 and cmd.exit_code == 0
    assert plain(flag.output) == plain(cmd.output) == f"driftwarden {__version__}\n"


def test_verify_stub_is_hidden_from_help_and_says_not_available():
    helptext = runner.invoke(app, ["--help"]).output
    names = _command_names(helptext)
    assert {"scan", "report", "gate", "version"} <= set(names), names
    assert "verify" not in names
    assert "--version" in plain(helptext)
    res = runner.invoke(app, ["verify"])
    assert res.exit_code == 2 and "not yet available" in plain(res.output)


def test_scan_a_file_path_is_an_error(tmp_path):
    repo = _repo(tmp_path)
    res = runner.invoke(app, ["scan", str(repo / "app.py"), "--mode", "offline"])
    assert res.exit_code == 2
    assert "path is not a directory" in res.output
    assert not (repo / ".driftwarden").exists()  # nothing was scanned


def test_scan_out_pointing_at_a_file_says_not_a_directory(tmp_path):
    repo = _repo(tmp_path)
    f = tmp_path / "notadir"
    f.write_text("x", encoding="utf-8")
    res = runner.invoke(app, ["scan", str(repo), "--mode", "offline", "--out", str(f)])
    assert res.exit_code == 2
    assert "--out is not a directory" in res.output
    assert f.read_text(encoding="utf-8") == "x"


def test_report_out_pointing_at_a_file_says_not_a_directory(tmp_path):
    repo = _repo(tmp_path)
    out = tmp_path / "o"
    assert runner.invoke(app, ["scan", str(repo), "--mode", "offline", "--format", "json",
                               "--out", str(out)]).exit_code == 0  # fmt: skip
    f = tmp_path / "notadir"
    f.write_text("x", encoding="utf-8")
    res = runner.invoke(app, ["report", str(out / "driftwarden.json"), "--out", str(f)])
    assert res.exit_code == 2 and "--out is not a directory" in res.output


def test_config_error_shows_real_line_breaks(tmp_path):
    repo = _repo(tmp_path)
    bad = tmp_path / "turbo.toml"
    bad.write_text('mode = "turbo"\n', encoding="utf-8")
    res = runner.invoke(app, ["scan", str(repo), "--config", str(bad)])
    assert res.exit_code == 2
    assert "config error" in res.output
    assert "\\u000a" not in res.output
    lines = res.output.splitlines()
    assert any(ln.strip() == "mode" for ln in lines), res.output
    assert any("validation error" in ln for ln in lines)


def test_config_error_lines_still_cannot_drive_the_terminal(tmp_path):
    repo = _repo(tmp_path)
    bad = tmp_path / "esc.toml"
    bad.write_text('"\\u001b]8;;x\\u0007" = 1\n', encoding="utf-8")
    res = runner.invoke(app, ["scan", str(repo), "--config", str(bad)])
    assert res.exit_code == 2
    # Our own styling may add SGR colour codes when colour is forced; the injected
    # OSC 8 hyperlink sequence and BEL from the config file must never get through.
    assert "\x1b]" not in res.output and "\x07" not in res.output
    assert "\x1b" not in plain(res.output)


# --------------------------------------------------------------------------- docs


def test_readme_is_current():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "is not built yet" not in readme  # S2-6: the timeline exists
    assert "--json-out report.json" not in readme  # S3-10: would dirty the repo
    assert "## Known limits" in readme
    for phrase in ("not judged", "Contradictory ADRs", "LLM mode", "[REDACTED:"):
        assert phrase in readme, phrase


def test_configuration_doc_lists_every_config_key_and_the_rules():
    doc = (ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
    for key in Config.model_fields:
        if key == "source":  # informational, not a config key
            continue
        assert f"`{key}`" in doc, key
    from driftwarden.discover.adr import ADR_DIRS

    for d in ADR_DIRS:
        assert f"`{d}`" in doc, d
    for phrase in ("never\n  judged", "size limit", "at most 50 evidence items", "best effort"):
        assert phrase in doc, phrase
