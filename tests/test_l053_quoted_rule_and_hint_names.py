"""L-053: two faults noticed while held-out set 4 was written (reported in PR #60).

* Offline, a rule inside quotation marks (an example of how to write one, or somebody's
  words) was read as a decision of the document and judged: a false VIOLATED.
* A front-matter hint that names a package whose name is also a protocol, a language or
  a product (``forbid: ['graphql']``) was UNKNOWN "cannot map", with the npm package
  ``graphql`` declared and imported.

The examples here are written for this ticket; no text of the held-out sets is used.
Each test marked "fails on main" fails on main @7d1c71e. Offline only: no network, no key.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from conftest import git  # noqa: E402
from driftwarden.claims.rules import match_sentence, quoted_stretches  # noqa: E402
from driftwarden.config import Config  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.judge import catalog  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402

ADR_PATH = "docs/adr/0001-d.md"
MONGO = {"src/m.py": "import pymongo\n", "requirements.txt": "pymongo\n"}
CLEAN = {"src/app.py": "import os\n"}


def make(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "commit.gpgsign", "false")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-q", "-m", "initial")
    return repo


def adr(body: str) -> str:
    return f"# 1. Decision\n\n## Status\n\nAccepted\n\n## Decision\n\n{body}\n"


def hint_adr(front: str) -> str:
    return f"---\ndriftwarden:\n  {front}\n---\n" + adr("See the rule above.")


def claims(tmp_path: Path, adr_text: str, files: dict[str, str]):
    repo = make(tmp_path, {ADR_PATH: adr_text, **files})
    report = run_scan(repo, config=Config(), mode="offline", ledger=Ledger(tmp_path / "ledger"))
    return report.claims


def kinds(sentence: str) -> list[str]:
    return [m.kind for m in match_sentence(sentence)]


# ============================================================ a quoted rule is not a decision


@pytest.mark.parametrize(
    "body",
    [
        # a sentence that is only a quotation
        '"We will not use MongoDB."',
        # a quoted block, explained by the next paragraph
        '> "We will not use MongoDB."\n\nThe line above shows how a rule is written.',
        # a list of sample sentences
        'Rules look like this:\n\n- "We will not use MongoDB."\n- "MongoDB must not be used."',
        # other quotation marks
        "«We will not use MongoDB.»",
        "“We will not use MongoDB.”",
        # a quotation of two sentences: the splitter cuts it in two
        '"We will not use MongoDB. MongoDB must not be used."',
    ],
)
def test_a_quoted_rule_yields_no_claim_in_a_scan(tmp_path, body):
    """Fails on main: a forbid claim, VIOLATED by ``pymongo``, in every row."""
    assert claims(tmp_path, adr(body), MONGO) == []


def test_words_in_front_of_a_quoted_rule_are_not_its_actor(tmp_path):
    """Fails on main: one claim with the actor "Write it like 'We" (UNKNOWN)."""
    assert claims(tmp_path, adr("Write it like 'We will not use MongoDB.'"), MONGO) == []


@pytest.mark.parametrize(
    "sentence",
    [
        '"We will not use MongoDB."',
        '"MongoDB must not be used."',
        '"Services must not import boto3 outside adapters/."',
        '"All services must use PostgreSQL."',
        '"PostgreSQL is the only datastore."',
        "«Redis must not be used.»",
        '"We will not use MongoDB.',  # the first sentence of a longer quotation
        "Write it like 'Redis must not be used.'",
        "Write it like 'We will not use MongoDB.'",
    ],
)
def test_match_sentence_refuses_a_quoted_rule(sentence):
    assert match_sentence(sentence) == []


@pytest.mark.parametrize(
    ("sentence", "kind"),
    [
        ("We will not use MongoDB.", "forbid"),
        ("MongoDB must not be used.", "forbid"),
        ("All services must use PostgreSQL.", "require"),
        # an apostrophe is not a quotation mark
        ("We don't use MongoDB.", "forbid"),
        ("Services' code must not use MongoDB.", "forbid"),
        ("The team's services must not use MongoDB.", "forbid"),
        ("The '90s stack is gone; we will not use MongoDB.", "forbid"),
        # a quoted term or a quoted remark is not a quoted rule
        ("We will not use 'MongoDB'.", "forbid"),
        ('Our motto is "keep it simple"; we will not use MongoDB.', "forbid"),
    ],
)
def test_an_unquoted_rule_is_still_read(sentence, kind):
    """Same result as on main: the filter only removes a rule that is inside the marks."""
    assert kinds(sentence) == [kind]


def test_an_unquoted_rule_is_still_judged(tmp_path):
    (c,) = claims(tmp_path, adr("We will not use MongoDB."), MONGO)
    assert c.verdict.status == "VIOLATED"


def test_a_real_rule_next_to_a_quoted_one_is_kept(tmp_path):
    body = 'We will not use MongoDB.\n\nWrong: "All services must use MongoDB."'
    (c,) = claims(tmp_path, adr(body), MONGO)
    assert c.claim.kind == "forbid"
    assert c.verdict.status == "VIOLATED"


@pytest.mark.parametrize(
    ("text", "spans"),
    [
        ("no marks here", []),
        ('say "one two" now', [(4, 13)]),
        ("say 'one two' now", [(4, 13)]),
        ("we don't and services' code can't", []),
        ("«one» and “two”", [(0, 5), (10, 15)]),
        ('"opened and never closed.', [(0, 25)]),
        ('closed only at the end."', [(0, 24)]),
        ('say "one" then "two three', [(4, 9), (15, 25)]),
        ("it's 'fine' isn't it", [(5, 11)]),
    ],
)
def test_quoted_stretches(text, spans):
    assert quoted_stretches(text) == spans


# ============================================================ a hint names a package

NPM_GRAPHQL = {
    "package.json": '{"dependencies": {\n"graphql": "^16"\n}}\n',
    "src/a.js": "import { graphql } from 'graphql';\n",
}


@pytest.mark.parametrize(
    ("name", "files"),
    [
        ("graphql", NPM_GRAPHQL),
        ("graphql", {"requirements.txt": "graphql-core\n", "src/a.py": "import graphql\n"}),
        ("grpc", {"package.json": '{"dependencies": {\n"grpc": "^1"\n}}\n'}),
        ("docker", {"requirements.txt": "docker\n", "src/a.py": "import docker\n"}),
        ("kubernetes", {"requirements.txt": "kubernetes\n"}),
        ("typescript", {"package.json": '{"devDependencies": {\n"typescript": "^5"\n}}\n'}),
    ],
)
def test_a_forbid_hint_finds_the_package_of_that_name(tmp_path, name, files):
    """Fails on main: UNKNOWN "cannot map 'graphql' to a technology" in every row."""
    (c,) = claims(tmp_path, hint_adr(f"forbid: ['{name}']"), files)
    assert c.verdict.status in ("VIOLATED", "DRIFTING"), c.verdict.reasons
    assert c.verdict.grounding == "VERIFIED"
    assert c.verdict.evidence, "the package or import line is cited"


def test_a_forbid_hint_cites_the_declaration_and_the_import(tmp_path):
    (c,) = claims(tmp_path, hint_adr("forbid: ['graphql']"), NPM_GRAPHQL)
    assert c.verdict.status == "VIOLATED"
    assert {e.ref.path for e in c.verdict.evidence} == {"package.json", "src/a.js"}


def test_a_require_hint_is_met_by_the_package_of_that_name(tmp_path):
    """Fails on main: UNKNOWN."""
    (c,) = claims(tmp_path, hint_adr("require: ['graphql']"), NPM_GRAPHQL)
    assert c.verdict.status == "HOLDING"


@pytest.mark.parametrize(
    "files",
    [
        CLEAN,
        # GraphQL through packages with other names: nothing is called "graphql"
        {"requirements.txt": "graphene\n", "src/a.py": "import graphene\n"},
        {"package.json": '{"dependencies": {\n"@apollo/server": "^4"\n}}\n'},
    ],
)
@pytest.mark.parametrize("kind", ["forbid", "require"])
def test_with_nothing_of_that_name_the_hint_stays_unknown(tmp_path, kind, files):
    """Unchanged from main, on purpose: "graphql" is also the name of the technology,
    which can be in use through another package. Absence of the name proves nothing,
    so the claim is UNKNOWN: never HOLDING for forbid, never VIOLATED for require."""
    (c,) = claims(tmp_path, hint_adr(f"{kind}: ['graphql']"), files)
    assert c.verdict.status == "UNKNOWN"
    assert "cannot map 'graphql'" in c.verdict.rationale
    assert any("called exactly that" in n for n in c.verdict.notes), c.verdict.notes


def test_a_plain_word_in_a_hint_is_still_not_a_package(tmp_path):
    files = {"requirements.txt": "service\n", "src/a.py": "import service\n"}
    (c,) = claims(tmp_path, hint_adr("forbid: ['service']"), files)
    assert c.verdict.status == "UNKNOWN"


def test_prose_naming_the_protocol_is_unchanged(tmp_path):
    """Only a hint is written as a package name. "GraphQL" in a sentence is the
    technology, which the catalog does not know: UNKNOWN, as on main."""
    (c,) = claims(tmp_path, adr("We will not use GraphQL."), NPM_GRAPHQL)
    assert c.verdict.status == "UNKNOWN"


def test_an_ordinary_hint_name_is_unchanged(tmp_path):
    files = {"package.json": '{"dependencies": {\n"left-pad": "^1"\n}}\n'}
    (c,) = claims(tmp_path, hint_adr("forbid: ['left-pad']"), files)
    assert c.verdict.status == "VIOLATED"
    (tmp_path / "b").mkdir()
    (c,) = claims(tmp_path / "b", hint_adr("forbid: ['left-pad']"), CLEAN)
    assert c.verdict.status == "HOLDING"


@pytest.mark.parametrize(
    ("term", "found"),
    [
        ("graphql", True), ("GraphQL", True), ("docker", True), ("typescript", True),
        ("service", False), ("none", False), ("it", False),
        ("left-pad", False),  # an ordinary name: ``catalog.resolve`` handles it
        ("redis", False),  # a catalog technology
    ],
)  # fmt: skip
def test_hint_literal(term, found):
    lit = catalog.hint_literal(term)
    assert (lit is not None) is found
    if lit is not None:
        assert lit.literal
        assert f"npm:{term.lower()}" in lit.patterns
    # outside a hint the word is never a literal
    if found:
        assert catalog.literal_technology(term) is None
