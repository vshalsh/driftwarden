"""L-031: new offline phrasing families, end to end (rules -> G1 -> judge).

Every new claim reuses an existing claim shape (forbid / only / boundary), so the judge
evaluates it on its existing evidence paths; a shape it cannot establish from imports
(a call, an access) must come out UNKNOWN, never VIOLATED.
"""

from __future__ import annotations

import pytest

from driftwarden.claims.rules import match_sentence
from driftwarden.claims.structure import structure_scan
from driftwarden.discover.adr import scan_adrs
from driftwarden.grounding.verify import verify_source_quote
from driftwarden.judge.judge import judge_claims


def _one(sentence: str):
    ms = match_sentence(sentence)
    assert len(ms) == 1, (sentence, ms)
    return ms[0]


# ------------------------------------------------------------------ defects of main fixed


@pytest.mark.parametrize(
    "s",
    [
        # main: a whole-repo forbid that dropped the exclusion "outside storage/"
        "No code outside storage/ may use CockroachDB.",
        "No modules outside storage/ may import CockroachDB.",
    ],
)
def test_exclusion_is_a_boundary_not_a_whole_repo_ban(s):
    m = _one(s)
    assert m.kind == "boundary"
    assert m.rule["target"] == ["CockroachDB"] and m.rule["allowed_in"] == ["storage/"]


@pytest.mark.parametrize(
    "s",
    [
        "No code outside storage/ was reviewed.",  # main: boundary target 'code'
        "New dependencies on Django are not allowed.",  # main: forbid 'New dependencies on Django'
        "No service may add a dependency on Django.",  # main: forbid 'dependency on Django'
        "Direct database access from controllers is forbidden.",
    ],
)
def test_nominal_or_clause_fragments_are_not_terms(s):
    assert match_sentence(s) == []


def test_dependency_nouns_name_the_technology():
    m = _one("Dependencies on Django are not allowed.")
    assert m.rule == {"forbid": ["Django"], "action": "depend on"}


def test_team_decision_speaks_for_the_codebase_but_a_person_does_not():
    m = _one("The architecture team decided not to use Cassandra.")
    assert m.subject == "codebase" and m.rule["forbid"] == ["Cassandra"]
    assert match_sentence("Alice decided not to use Cassandra.") == []


# ------------------------------------------------------------------ end to end

ADR = """# 1. Rules

Date: 2024-01-01

## Status

Accepted

## Decision

{text}

## Consequences

None.
"""

FILES = {
    "requirements.txt": "boto3==1.34.0\nrequests==2.31.0\npsycopg==3.1.0\n",
    "adapters/s3.py": "import boto3\n",
    "app/handlers.py": "import boto3\nimport requests\n",
    "app/db.py": "import psycopg\n",
}


@pytest.mark.parametrize(
    ("text", "status"),
    [
        ("Nothing outside adapters/ may import boto3.", "VIOLATED"),
        ("No code outside adapters/ and app/ may use boto3.", "HOLDING"),
        ("Use of boto3 is restricted to the adapters/ package.", "VIOLATED"),
        ("boto3 is only allowed in adapters/.", "VIOLATED"),
        ("We have no dependency on requests.", "VIOLATED"),
        ("The team decided not to use requests.", "VIOLATED"),
        ("We are not going to use MongoDB.", "HOLDING"),
        ("No service uses MongoDB.", "HOLDING"),
        ("The only datastore is PostgreSQL.", "HOLDING"),
        # an import cannot establish a call or an access: UNKNOWN, never VIOLATED
        ("Calls to boto3 are forbidden.", "UNKNOWN"),
        ("boto3 access is limited to adapters/.", "UNKNOWN"),
    ],
)
def test_new_shapes_are_g1_verified_and_judged_on_existing_paths(make_repo, text, status):
    repo = make_repo({**FILES, "docs/adr/0001-rules.md": ADR.format(text=text)})
    scan = scan_adrs(str(repo))
    accepted = [d for d in scan.decisions if d.status == "accepted"]
    claims = [c for s in structure_scan(accepted, str(repo), mode="offline") for c in s.claims]
    assert len(claims) == 1, (text, claims)
    c = claims[0]
    assert c.origin == "rule"
    assert verify_source_quote(str(repo), c.source).status == "VERIFIED"
    (v,) = judge_claims(str(repo), claims, mode="offline")
    assert v.status == status, (text, v.rationale)
    if status == "VIOLATED":
        assert any(e.ref.path == "app/handlers.py" for e in v.evidence), v.evidence
