"""L-041: fixes for the independent review of 2026-12-18 (four leaks in the promise
"a finding is a fact only when deterministic code has confirmed it; nothing is dropped
silently").

* R1 (High): a Python file with a lone ``\\r`` line ending made a real violation read
  HOLDING. Python's parser counts ``\\r`` as a line break and DriftWarden counts ``\\n``
  only, so the import's line number pointed past the end of the file, the occurrence
  could not be cited and was dropped with only a note.
* R1b (net): whatever the cause, an occurrence that matched the claim and cannot be
  cited never leaves the claim HOLDING, and never leaves it VIOLATED for "required
  technology not found".
* R2 (High): ``scan`` ran programs named in the scanned repository's ``.git/config``
  (``core.fsmonitor``, filter drivers). Git calls had no time limit, and a revision
  that starts with ``-`` reached git as an option.
* R3 (High): G1 proves a model quote exists, not that it carries the claim. A fragment
  ("Kafka" from "We will not use Kafka.") or a claim that contradicts the rules' reading
  of the same decision is now refused (Could not verify), not judged.

Offline only: no network, no key.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from conftest import git  # noqa: E402
from driftwarden import git as dwgit  # noqa: E402
from driftwarden.claims.structure import contradiction_reason, fragment_reason  # noqa: E402
from driftwarden.config import Config  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.index.imports import extract_python  # noqa: E402
from driftwarden.judge import evidence as evidence_mod  # noqa: E402
from driftwarden.llm import OfflineProvider  # noqa: E402
from driftwarden.models import Claim, Provenance  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402
from driftwarden.report.model import Report  # noqa: E402
from driftwarden.text import split_lines  # noqa: E402

# --------------------------------------------------------------------------- helpers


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


def adr(sentence: str, n: int = 1) -> str:
    return f"# {n}. Decision {n}\n\nStatus: Accepted\n\n## Decision\n\n{sentence}\n"


def scan(repo: Path, tmp_path: Path, **kw) -> Report:
    kw.setdefault("mode", "offline")
    return run_scan(repo, config=Config(), ledger=Ledger(tmp_path / "ledger"), **kw)


def verdicts(report: Report) -> dict[str, object]:
    return {c.claim.id: c.verdict for c in report.claims if c.verdict is not None}


def only_verdict(report: Report):
    vs = list(verdicts(report).values())
    assert len(vs) == 1, vs
    return vs[0]


NO_KAFKA = adr("We will not use Kafka.")
KAFKA_NL = "import os\nimport kafka\n\nkafka.KafkaProducer()\n"


# ======================================================================= R1: lone CR


@pytest.mark.parametrize(
    "source",
    [
        b"import os\rimport kafka\r\rkafka.KafkaProducer()\r",  # classic Mac endings
        b"import os\n\rimport kafka\nkafka.KafkaProducer()\n",  # one stray CR
        b"x = 1\r\ny = 2\rimport kafka\r\nz = 3\r\n",  # CRLF file with one lone CR
    ],
    ids=["cr-only", "stray-cr", "crlf-with-lone-cr"],
)
def test_lone_cr_import_is_a_cited_violation_not_holding(tmp_path, source):
    repo = make(tmp_path, {"docs/adr/0001-no-kafka.md": NO_KAFKA, "src/app.py": source})
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED"
    assert [e.ref.path for e in v.evidence] == ["src/app.py"]
    # The cited line is a real line of the file as DriftWarden counts lines, and holds
    # the import.
    lines = split_lines(source.decode())
    ref = v.evidence[0].ref
    assert 1 <= ref.line_start <= ref.line_end <= len(lines)
    assert "import kafka" in "\n".join(lines[ref.line_start - 1 : ref.line_end])
    assert report.summary.exit_code == 1
    assert not [n for n in v.notes if "not citable" in n]


def test_line_numbers_without_a_lone_cr_are_unchanged():
    for text in (KAFKA_NL, KAFKA_NL.replace("\n", "\r\n")):
        imports, err = extract_python(text)
        assert err is None
        assert [(i.module, i.line) for i in imports] == [("kafka", 2), ("os", 1)] or [
            (i.module, i.line) for i in imports
        ] == [("os", 1), ("kafka", 2)]


def test_lone_cr_line_numbers_follow_newline_counting():
    text = "a = 1\nimport os\rimport kafka\nfrom x import (\r    y,\r)\n"
    imports, err = extract_python(text)
    assert err is None
    by_module = {i.module: (i.line, i.end_line) for i in imports}
    lines = split_lines(text)
    assert len(lines) == 3
    assert by_module["os"] == (2, 2) and by_module["kafka"] == (2, 2)
    assert by_module["x"] == (3, 3)
    for line, end in by_module.values():
        assert 1 <= line <= end <= len(lines)


# ============================================================ R1b: the fail-closed net


def _uncitable(monkeypatch, *paths: str) -> None:
    """Make every occurrence in ``paths`` impossible to cite, whatever the cause."""
    real = evidence_mod._snippet

    def fake(snap, path, start, end):
        return None if path in paths else real(snap, path, start, end)

    monkeypatch.setattr(evidence_mod, "_snippet", fake)


def test_uncitable_forbidden_occurrence_is_unknown_never_holding(tmp_path, monkeypatch):
    repo = make(tmp_path, {"docs/adr/0001-no-kafka.md": NO_KAFKA, "src/app.py": KAFKA_NL})
    _uncitable(monkeypatch, "src/app.py")
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert v.status == "UNKNOWN" and v.proposed_status == "HOLDING"
    assert v.rationale.startswith("evidence incomplete")
    assert "src/app.py:2-2" in v.rationale
    assert report.summary.by_status["HOLDING"] == 0


def test_uncitable_required_occurrence_is_unknown_never_violated(tmp_path, monkeypatch):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-use-kafka.md": adr("We will use Kafka for messaging."),
            "src/app.py": KAFKA_NL,
            "src/other.py": "import pika\n",
        },
    )
    # Control: Kafka is found (RabbitMQ beside it makes the claim DRIFTING, not VIOLATED).
    assert only_verdict(scan(repo, tmp_path)).status == "DRIFTING"
    _uncitable(monkeypatch, "src/app.py")
    report = scan(repo, tmp_path / "second")
    v = only_verdict(report)
    assert v.status == "UNKNOWN" and v.proposed_status in ("VIOLATED", "DRIFTING")
    assert v.rationale.startswith("evidence incomplete")
    assert report.summary.by_status["VIOLATED"] == 0 and report.summary.exit_code == 0


def test_violation_shown_by_other_cited_evidence_stands(tmp_path, monkeypatch):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-no-kafka.md": NO_KAFKA,
            "src/app.py": KAFKA_NL,
            "src/second.py": "import kafka\n",
        },
    )
    _uncitable(monkeypatch, "src/app.py")
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "VIOLATED" and [e.ref.path for e in v.evidence] == ["src/second.py"]
    assert any("src/app.py:2-2" in n and "not citable" in n for n in v.notes)


def test_only_violation_stands_when_an_allowed_occurrence_cannot_be_cited(tmp_path, monkeypatch):
    # Codex on #47: the cited alternative alone proves an ``only`` violation; an
    # uncitable occurrence of the allowed technology does not put it in doubt.
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-pg-only.md": adr("PostgreSQL is the only datastore."),
            "src/db.py": "import psycopg2\n",
            "src/legacy.py": "import pymongo\n",
        },
    )
    assert only_verdict(scan(repo, tmp_path)).status == "VIOLATED"
    _uncitable(monkeypatch, "src/db.py")
    report = scan(repo, tmp_path / "second")
    v = only_verdict(report)
    assert v.status == "VIOLATED" and [e.ref.path for e in v.evidence] == ["src/legacy.py"]
    assert any("src/db.py" in n and "not citable" in n for n in v.notes)
    assert report.summary.exit_code == 1


class _Scripted(OfflineProvider):
    offline = False
    name = "scripted"


def test_model_cannot_decide_a_claim_left_unknown_by_uncitable_evidence(tmp_path, monkeypatch):
    repo = make(tmp_path, {"docs/adr/0001-no-kafka.md": NO_KAFKA, "src/app.py": KAFKA_NL})
    _uncitable(monkeypatch, "src/app.py")

    def responder(req):
        if (req.purpose or "").startswith("claims:"):
            return json.dumps({"claims": []})
        return json.dumps({"status": "HOLDING", "rationale": "looks fine", "citations": []})

    report = scan(repo, tmp_path, mode="llm", provider=_Scripted(responder=responder))
    v = only_verdict(report)
    assert v.status == "UNKNOWN" and v.origin == "rule"
    assert v.rationale.startswith("evidence incomplete")


# ============================================================= R2: hostile git config


def _dirty(repo: Path) -> None:
    """Touch a tracked file so git has a reason to consult fsmonitor and filters."""
    (repo / "docs/adr/0001-no-kafka.md").write_text(NO_KAFKA + "\nMore.\n", encoding="utf-8")


def test_scan_runs_nothing_from_the_repository_git_config(tmp_path):
    repo = make(
        tmp_path,
        {
            "docs/adr/0001-no-kafka.md": NO_KAFKA,
            "src/app.py": KAFKA_NL,
            ".gitattributes": "*.md filter=evil\n*.py filter=evil\n",
        },
    )
    marker = tmp_path / "ran"
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    hook = hooks / "post-index-change"
    hook.write_text(f"#!/bin/sh\ntouch '{marker}.hook'\n", encoding="utf-8")
    hook.chmod(0o755)
    git(repo, "config", "core.fsmonitor", f"touch '{marker}.fsmonitor'; false")
    git(repo, "config", "filter.evil.clean", f"touch '{marker}.clean'; cat")
    git(repo, "config", "filter.evil.smudge", f"touch '{marker}.smudge'; cat")
    git(repo, "config", "filter.evil.process", f"touch '{marker}.process'")
    git(repo, "config", "core.hooksPath", str(hooks))
    _dirty(repo)
    for leftover in tmp_path.glob("ran.*"):  # the setup's own git calls may have run them
        leftover.unlink()
    dwgit._filter_overrides.cache_clear()

    report = scan(repo, tmp_path)

    assert sorted(p.name for p in tmp_path.glob("ran.*")) == []
    assert only_verdict(report).status == "VIOLATED"  # and the scan still works


def test_the_same_config_does_run_under_plain_git(tmp_path):
    """Control for the test above: without the hardening, git status runs fsmonitor."""
    repo = make(tmp_path, {"docs/adr/0001-no-kafka.md": NO_KAFKA})
    marker = tmp_path / "ran.fsmonitor"
    git(repo, "config", "core.fsmonitor", f"touch '{marker}'; false")
    _dirty(repo)
    marker.unlink(missing_ok=True)
    subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, check=False)
    assert marker.exists()


def test_git_command_pins_the_dangerous_settings_off(tmp_path):
    repo = make(tmp_path, {"a.txt": "x\n"})
    git(repo, "config", "filter.lfs.clean", "git-lfs clean -- %f")
    git(repo, "config", "filter.lfs.required", "true")
    dwgit._filter_overrides.cache_clear()
    cmd = dwgit.git_command(["status"], repo)
    values = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-c"]
    assert Path(cmd[0]).stem == "git" and cmd[-1] == "status"
    assert "core.fsmonitor=false" in values and "log.showSignature=false" in values
    assert any(v.startswith("core.hooksPath=") for v in values)
    assert {"filter.lfs.clean=", "filter.lfs.smudge=", "filter.lfs.process="} <= set(values)
    assert "filter.lfs.required=false" in values
    env = dwgit.git_env()
    assert env["GIT_OPTIONAL_LOCKS"] == "0" and env["GIT_TERMINAL_PROMPT"] == "0"


@pytest.mark.parametrize("rev", ["--output=PWNED", "-n1", "--all", ""])
def test_a_revision_that_looks_like_an_option_never_reaches_git(tmp_path, rev, monkeypatch):
    repo = make(tmp_path, {"a.txt": "x\n"})
    monkeypatch.chdir(repo)
    with pytest.raises(dwgit.GitError):
        dwgit.log(repo, rev=rev)
    with pytest.raises(dwgit.GitError):
        dwgit.show_file(repo, rev, "a.txt")
    with pytest.raises(dwgit.GitError):
        dwgit.last_commit_touching(repo, rev, "a.txt")
    with pytest.raises(dwgit.GitError):
        dwgit.tree_entries(repo, rev)
    assert dwgit.is_ancestor(repo, rev, "HEAD") is False
    assert dwgit.commit_exists(repo, rev) is False
    assert not (repo / "PWNED").exists() and not list(repo.glob("PWNED*"))


def test_a_git_call_that_hangs_ends_with_a_git_error(tmp_path, monkeypatch):
    repo = make(tmp_path, {"a.txt": "x\n"})
    dwgit._filter_overrides.cache_clear()
    dwgit._filter_overrides(str(repo))  # warm the cache with the real git
    seen = {}

    def hang(cmd, **kw):
        seen["timeout"] = kw.get("timeout")
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout") or 0)

    monkeypatch.setenv("DRIFTWARDEN_GIT_TIMEOUT", "7")
    monkeypatch.setattr(dwgit.subprocess, "run", hang)
    with pytest.raises(dwgit.GitError, match="did not finish in 7 s"):
        dwgit.resolve_commit(repo, "HEAD")
    assert seen["timeout"] == 7.0


def test_git_timeout_setting(monkeypatch):
    monkeypatch.delenv("DRIFTWARDEN_GIT_TIMEOUT", raising=False)
    assert dwgit.git_timeout() == dwgit.DEFAULT_TIMEOUT
    monkeypatch.setenv("DRIFTWARDEN_GIT_TIMEOUT", "0")
    assert dwgit.git_timeout() is None
    monkeypatch.setenv("DRIFTWARDEN_GIT_TIMEOUT", "nonsense")
    assert dwgit.git_timeout() == dwgit.DEFAULT_TIMEOUT


# ==================================================== R3: quotes that cannot carry a claim

ADR_TEXT = "# 1. Messaging\n\n## Decision\n\nWe will not use Kafka. We use RabbitMQ; it is enough\n"


def _prov(quote: str, line: int = 5) -> Provenance:
    return Provenance(
        path="docs/adr/0001.md", line_start=line, line_end=line, commit="0" * 40, quote=quote
    )


@pytest.mark.parametrize("quote", ["Kafka", "use Kafka", "not use Kafka.", "We will not", "use"])
def test_a_fragment_of_a_statement_is_refused(quote):
    why = fragment_reason(ADR_TEXT, _prov(quote))
    assert why is not None and "fragment" in why


@pytest.mark.parametrize(
    "quote",
    [
        "We will not use Kafka.",
        "We will not use Kafka",
        "We use RabbitMQ",
        "it is enough",
        "We will not use Kafka. We use RabbitMQ; it is enough",
    ],
)
def test_a_whole_statement_is_accepted(quote):
    assert fragment_reason(ADR_TEXT, _prov(quote)) is None


def test_list_and_heading_marks_do_not_make_a_fragment():
    text = "## Decision\n\n- **PostgreSQL** is the only datastore.\n1. No Redis\n"
    assert fragment_reason(text, _prov("PostgreSQL is the only datastore.", 3)) is None
    assert fragment_reason(text, _prov("No Redis", 4)) is None
    assert fragment_reason(text, _prov("Redis", 4)) is not None
    assert fragment_reason(None, _prov("Redis", 4)) is None  # no text: G1 alone decides


def _rule_claim(kind: str, rule: dict) -> Claim:
    return Claim(
        id="ADR-0001.c1",
        kind=kind,
        subject="s",
        rule=rule,
        source=_prov("We will not use Kafka."),
        decision_id="ADR-0001",
    )


def test_contradiction_with_the_rule_reading():
    forbid = _rule_claim("forbid", {"forbid": ["Kafka"]})
    only = _rule_claim("only", {"only": ["PostgreSQL"]})
    assert "contradicts" in contradiction_reason("require", {"require": ["kafka"]}, [forbid])
    assert "contradicts" in contradiction_reason("only", {"only": ["Kafka"]}, [forbid])
    assert "contradicts" in contradiction_reason("forbid", {"forbid": ["postgresql"]}, [only])
    assert contradiction_reason("forbid", {"forbid": ["Kafka"]}, [forbid]) is None
    assert contradiction_reason("require", {"require": ["RabbitMQ"]}, [forbid]) is None
    assert contradiction_reason("free", {"text": "use Kafka"}, [forbid]) is None


def test_opposite_claims_with_different_scopes_are_not_a_contradiction():
    # Codex on #47: "No Redis in domain/" and "workers/ must use Redis" are two decisions.
    scoped = _rule_claim("forbid", {"forbid": ["Redis"], "scope": "domain/"})
    model = {"require": ["Redis"], "scope": "workers/"}
    other_line = _prov("Workers must use Redis.", 9)
    assert contradiction_reason("require", model, [scoped], other_line) is None
    # The same scope is a contradiction wherever the model quotes from.
    same = {"require": ["Redis"], "scope": "domain/"}
    assert "contradicts" in contradiction_reason("require", same, [scoped], other_line)
    # One sentence read two ways is a contradiction whatever the model adds to it.
    assert "contradicts" in contradiction_reason("require", model, [scoped], scoped.source)


def _claims_provider(claims: list[dict]) -> _Scripted:
    def responder(req):
        if (req.purpose or "").startswith("claims:"):
            return json.dumps({"claims": claims})
        return json.dumps({"status": "UNKNOWN", "rationale": "n/a", "citations": []})

    return _Scripted(responder=responder)


@pytest.mark.parametrize("quote", ["Kafka", "use Kafka", "We will not use Kafka."])
def test_inverted_model_claim_is_could_not_verify_not_a_violation(tmp_path, quote):
    """The review's repro: the ADR forbids Kafka, the repository uses RabbitMQ, and the
    model proposes require(Kafka). Before L-041 that was VIOLATED / VERIFIED, exit 1."""
    repo = make(tmp_path, {"docs/adr/0001-no-kafka.md": NO_KAFKA, "src/app.py": "import pika\n"})
    line = NO_KAFKA.split("\n").index("We will not use Kafka.") + 1
    proposal = {
        "kind": "require",
        "subject": "messaging",
        "rule": {"require": ["Kafka"]},
        "quote": quote,
        "line_start": line,
        "line_end": line,
    }
    report = scan(repo, tmp_path, mode="llm", provider=_claims_provider([proposal]))
    assert report.summary.by_status["VIOLATED"] == 0
    assert [c.claim.kind for c in report.claims] == ["forbid"]  # the rule claim only
    assert only_verdict(report).status == "HOLDING"
    assert len(report.unverified_claims) == 1  # shown, never dropped
    reason = report.unverified_claims[0].reason
    assert "fragment" in reason or "contradicts rule claim" in reason


def test_a_whole_statement_model_claim_is_still_accepted(tmp_path):
    body = adr("Handlers validate every payment before it is stored.")
    repo = make(tmp_path, {"docs/adr/0001-validate.md": body, "src/app.py": "x = 1\n"})
    line = body.split("\n").index("Handlers validate every payment before it is stored.") + 1
    proposal = {
        "kind": "free",
        "subject": "validation",
        "rule": {"text": "Handlers validate every payment before it is stored."},
        "quote": "Handlers validate every payment before it is stored.",
        "line_start": line,
        "line_end": line,
    }
    report = scan(repo, tmp_path, mode="llm", provider=_claims_provider([proposal]))
    assert any(c.claim.origin == "llm" for c in report.claims)
    assert not [u for u in report.unverified_claims if "fragment" in u.reason]
