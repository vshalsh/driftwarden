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
        # L-050 (round 6 R6-5): boto3 is in the fixture and can reach DynamoDB
        ("The only datastore is PostgreSQL.", "UNKNOWN"),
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


# ------------------------------------------------------------------ Codex round 1 (PR #36)

P1_FILES = {
    "requirements.txt": "boto3==1.34.0\n",
    "adapters/s3.py": "import boto3\n",
    "handlers/api.py": "import os\n",
}


def _judge(make_repo, files: dict[str, str], text: str):
    repo = make_repo({**files, "docs/adr/0001-rules.md": ADR.format(text=text)})
    scan = scan_adrs(str(repo))
    accepted = [d for d in scan.decisions if d.status == "accepted"]
    claims = [c for s in structure_scan(accepted, str(repo), mode="offline") for c in s.claims]
    return str(repo), claims


def test_p1_present_tense_actor_is_not_widened_to_the_whole_repo(make_repo):
    """Codex P1: clean handlers/ + legitimate boto3 in adapters/ was a false VIOLATED."""
    repo, claims = _judge(make_repo, P1_FILES, "No handler imports boto3.")
    (c,) = claims
    assert c.rule.get("actor") == ["handler"]
    (v,) = judge_claims(repo, claims, mode="offline")
    assert v.status == "HOLDING", v.rationale


def test_p1_judge_scopes_a_present_tense_subject_without_an_explicit_actor(make_repo):
    """Judge side: a claim that carries only the subject is still scoped to it."""
    repo, claims = _judge(make_repo, P1_FILES, "No handler imports boto3.")
    (c,) = claims
    bare = c.model_copy(update={"rule": {k: v for k, v in c.rule.items() if k != "actor"}})
    (v,) = judge_claims(repo, [bare], mode="offline")
    assert v.status == "HOLDING", v.rationale


_DIRTY = {**P1_FILES, "handlers/api.py": "import os\nimport boto3\n"}
_NO_ACTOR_DIR = {k: v for k, v in P1_FILES.items() if not k.startswith("handlers/")}


@pytest.mark.parametrize(
    "text",
    [
        "No handler imports boto3.",
        "No handlers import boto3.",
        "No handler uses boto3.",
        "No handler depends on boto3.",
        "No handler ever imports boto3.",
        "No handler references boto3.",
    ],
)
@pytest.mark.parametrize(
    ("files", "status"),
    [(P1_FILES, "HOLDING"), (_DIRTY, "VIOLATED"), (_NO_ACTOR_DIR, "UNKNOWN")],
    ids=["clean-actor", "dirty-actor", "actor-not-in-repo"],
)
def test_p1_sweep_present_tense_bans_over_actor_repos(make_repo, text, files, status):
    repo, claims = _judge(make_repo, files, text)
    assert len(claims) == 1, claims
    (v,) = judge_claims(repo, claims, mode="offline")
    assert v.status == status, (text, v.rationale)
    if status == "VIOLATED":
        assert all(e.ref.path.startswith("handlers/") for e in v.evidence), v.evidence


def test_p1_call_site_action_stays_unknown(make_repo):
    repo, claims = _judge(make_repo, _DIRTY, "No handler calls boto3.")
    (v,) = judge_claims(repo, claims, mode="offline")
    assert v.status == "UNKNOWN"


@pytest.mark.parametrize(
    ("sentence", "target", "allowed"),
    [
        ("No boto3 outside vendor/.", "boto3", "vendor/"),
        ("No SQL outside src/access/.", "SQL", "src/access/"),
        ("No pandas imports outside lib/use/.", "pandas", "lib/use/"),
        ("No psycopg outside db/import/.", "psycopg", "db/import/"),
        ("Nothing outside pkg/call/ may import grpc.", "grpc", "pkg/call/"),
        ("Nothing outside app/load/ may import yaml.", "yaml", "app/load/"),
        ("No code outside tools/run/ may use docker.", "docker", "tools/run/"),
        ("No module outside x/depend/ imports attrs.", "attrs", "x/depend/"),
    ],
)
def test_p2_verb_like_path_segments_keep_the_boundary(sentence, target, allowed):
    """Codex P2: a path segment that looks like a verb is not a clause verb."""
    m = _one(sentence)
    assert m.kind == "boundary"
    assert m.rule["target"] == [target] and m.rule["allowed_in"] == [allowed]


# ------------------------------------------------------------------ Codex round 2 (PR #36)

TEAM_FILES = {
    "requirements.txt": "boto3==1.34.0\n",
    "adapters/s3.py": "import boto3\n",
    "frontend_team/app.py": "import os\n",
}
TEAM_DIRTY = {**TEAM_FILES, "frontend_team/app.py": "import os\nimport boto3\n"}


@pytest.mark.parametrize(
    "text",
    [
        "The frontend team must not import boto3.",  # modal ban: subject exactly as on main
        "The frontend team does not import boto3.",
        "The frontend team shall never import boto3.",
    ],
)
@pytest.mark.parametrize(("files", "status"), [(TEAM_FILES, "HOLDING"), (TEAM_DIRTY, "VIOLATED")])
def test_r2_named_team_modal_ban_stays_scoped_to_the_team(make_repo, text, files, status):
    """Codex round 2: 'The frontend team must not import boto3' was widened to the whole
    codebase (false VIOLATED from adapters/s3.py)."""
    repo, claims = _judge(make_repo, files, text)
    (c,) = claims
    assert c.subject == "frontend team"
    (v,) = judge_claims(repo, claims, mode="offline")
    assert v.status == status, (text, v.rationale)
    if status == "VIOLATED":
        assert all(e.ref.path.startswith("frontend_team/") for e in v.evidence), v.evidence


@pytest.mark.parametrize(
    "text",
    [
        "The frontend team decided not to use boto3.",
        "The frontend team decided against boto3.",
        "The payments team chose not to use boto3.",
        "The data team is not going to use boto3.",
        "Alice decided not to use boto3.",
    ],
)
def test_r2_named_team_decision_is_no_claim(text):
    """A decision by a named team or a person is not a codebase-wide ban (fail closed)."""
    assert match_sentence(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "We decided not to use boto3.",
        "The team decided not to use boto3.",
        "The architecture team decided against boto3.",
        "The engineering team chose not to use boto3.",
        "Our team has decided not to use boto3.",
    ],
)
@pytest.mark.parametrize(("files", "status"), [(TEAM_FILES, "VIOLATED")])
def test_r2_deciding_speaker_bans_the_codebase(make_repo, text, files, status):
    repo, claims = _judge(make_repo, files, text)
    (c,) = claims
    assert c.subject == "codebase"
    (v,) = judge_claims(repo, claims, mode="offline")
    assert v.status == status


@pytest.mark.parametrize(("files", "status"), [(TEAM_FILES, "HOLDING"), (TEAM_DIRTY, "VIOLATED")])
def test_r2_present_tense_team_actor_is_explicit(make_repo, files, status):
    repo, claims = _judge(make_repo, files, "No frontend team module imports boto3.")
    (c,) = claims
    assert c.rule.get("actor") == ["frontend team module"] or c.subject != "codebase"
    (v,) = judge_claims(repo, claims, mode="offline")
    assert v.status in (status, "UNKNOWN"), v.rationale  # never a repo-wide VIOLATED
    if v.status == "VIOLATED":
        assert all(e.ref.path.startswith("frontend_team/") for e in v.evidence)


# ------------------------------------------------------------------ Codex round 3 (PR #36)

R3_CLEAN = {
    "requirements.txt": "boto3==1.34.0\nrequests==2.31.0\n",
    "adapters/s3.py": "import boto3\nimport requests\n",
    "handlers/api.py": "import os\n",
}
R3_DIRTY = {**R3_CLEAN, "handlers/api.py": "import os\nimport boto3\nimport requests\n"}

# every verb form the new present-tense / lexical patterns accept, with the handlers as subject
_R3_FORMS = (
    [f"Handlers {v} no dependencies on boto3." for v in ("have", "carry", "declare", "take")]
    + [f"The handler {v} no dependency on boto3." for v in ("has", "carries", "declares", "takes")]
    + [f"Handlers {v} neither boto3 nor requests." for v in ("use", "import", "reference")]
    + [
        f"No handler {v} boto3."
        for v in (
            "uses",
            "imports",
            "depends on",
            "references",
            "includes",
            "adds",
            "introduces",
            "bundles",
            "installs",
            "vendors",
            "adopts",
            "relies on",
            "calls",
            "accesses",
            "talks to",
        )
    ]
    # "None of the handlers ..." forms disabled in Codex round 6 (documented limit)
)


@pytest.mark.parametrize("text", _R3_FORMS)
def test_r3_lexical_verb_subject_is_never_widened_to_the_repo(make_repo, text):
    """Codex round 3 P1: clean handlers/ + boto3 in adapters/ must never be VIOLATED."""
    repo, claims = _judge(make_repo, R3_CLEAN, text)
    assert claims, text
    for v in judge_claims(repo, claims, mode="offline"):
        assert v.status != "VIOLATED", (text, v.rationale)


@pytest.mark.parametrize("text", _R3_FORMS)
def test_r3_lexical_verb_subject_dirty_actor_cites_only_the_actor(make_repo, text):
    repo, claims = _judge(make_repo, R3_DIRTY, text)
    for v in judge_claims(repo, claims, mode="offline"):
        assert v.status in ("VIOLATED", "UNKNOWN"), (text, v.rationale)
        if v.status == "VIOLATED":
            assert all(e.ref.path.startswith("handlers/") for e in v.evidence), v.evidence


@pytest.mark.parametrize(
    ("text", "terms"),
    [
        ("We must not use both Redis and Memcached.", None),  # joint use: not two bans
        ("We decided not to use both Redis and Memcached.", None),
        ("We will not use both Redis and Memcached.", None),
        ("We must not use Redis and Memcached together.", None),
        ("We must not use Redis and Memcached at the same time.", None),
        ("Services must not use Redis and Memcached in combination.", None),
        ("Services must not use Redis and Memcached simultaneously.", None),
        ("Services must use neither Redis nor Memcached.", ["Redis", "Memcached"]),
        ("We decided not to use either Redis or Memcached.", ["Redis", "Memcached"]),
        ("We will not use Redis or Memcached.", ["Redis", "Memcached"]),
        ("We will not use Redis and Memcached.", ["Redis", "Memcached"]),  # as on main
    ],
)
def test_r3_quantifier_forms(text, terms):
    """Codex round 3 P2: 'both X and Y' / 'together' ban the combination (no claim);
    'neither ... nor', 'either ... or', plain lists ban each member."""
    ms = match_sentence(text)
    if terms is None:
        assert ms == [], ms
    else:
        (m,) = ms
        assert m.kind == "forbid" and m.rule["forbid"] == terms


@pytest.mark.parametrize(
    ("text", "kinds"),
    [
        ("No boto3 outside adapters/, and we must not use Redis.", ["boundary", "forbid"]),
        ("No boto3 outside adapters/ and PostgreSQL is the only datastore.", ["boundary", "only"]),
        ("Code outside adapters/ must not import boto3, and we must not use Redis.", ["forbid"]),
        ("Code outside src/use/ must not import boto3.", ["boundary"]),  # path kept whole
        ("Nothing outside lib/import/ may import yaml, and we must not use Redis.", None),
    ],
)
def test_r3_exclusion_guard_is_per_clause(text, kinds):
    """Codex round 3 P2: only the claim whose own clause holds an unrepresented exclusion is
    dropped; independent clauses keep their claims; path tokens are never cut."""
    ms = match_sentence(text)
    if kinds is None:
        assert ("boundary", ["lib/import/"]) in [(m.kind, m.rule.get("allowed_in")) for m in ms]
        assert any(m.kind == "forbid" and m.rule["forbid"] == ["Redis"] for m in ms)
        return
    assert sorted(m.kind for m in ms) == sorted(kinds), ms
    for m in ms:
        if m.kind == "forbid":
            assert m.rule["forbid"] == ["Redis"]


# ------------------------------------------------------------------ Sonnet v2 (V1, V3)

_V1_SUBJECTS = [
    ("The mobile app", "mobile_app"),
    ("The billing service", "billing_service"),
    ("Our CLI", "cli"),
    ("The batch team", "batch_team"),
    ("The reporting tool", "reporting_tool"),
    ("The admin site", "admin_site"),
    ("The domain layer", "domain"),
]
_V1_VERBS = ["does not use", "must not import", "never imports", "shall not depend on"]


def _v1_repo(actor_dir: str, dirty: bool) -> dict[str, str]:
    files = {
        "requirements.txt": "stripe==8.0.0\n",
        "services/x.py": "import stripe\n",  # the code the ADR says nothing about
        "app/x.py": "import stripe\n",  # a bare 'app' directory: not 'the mobile app'
        f"{actor_dir}/main.py": "import os\n",
    }
    if dirty:
        files[f"{actor_dir}/main.py"] = "import os\nimport stripe\n"
    return files


@pytest.mark.parametrize("verb", _V1_VERBS)
@pytest.mark.parametrize(("subject", "actor_dir"), _V1_SUBJECTS)
@pytest.mark.parametrize("dirty", [False, True], ids=["clean-actor", "dirty-actor"])
def test_v1_named_subject_is_never_a_repo_wide_ban(make_repo, subject, actor_dir, verb, dirty):
    """Sonnet v2 V1 (Sev-1): 'The mobile app does not use Stripe.' with stripe in services/
    was a repo-wide VIOLATED. A named subject is the actor; unresolvable -> UNKNOWN."""
    repo, claims = _judge(make_repo, _v1_repo(actor_dir, dirty), f"{subject} {verb} Stripe.")
    assert claims
    for v in judge_claims(repo, claims, mode="offline"):
        if not dirty:
            assert v.status != "VIOLATED", (subject, verb, v.rationale)
        elif v.status == "VIOLATED":
            assert all(e.ref.path.startswith(actor_dir + "/") for e in v.evidence), v.evidence


@pytest.mark.parametrize(
    "text",
    [
        "Stripe may be used only in the gateways module.",
        "Stripe is confined to the gateways layer.",
        "Only code in the gateways module may import Stripe.",
        "Nothing outside the gateways layer may import Stripe.",
        "Stripe is permitted only in the gateways package.",
    ],
)
@pytest.mark.parametrize(("dirty", "status"), [(False, "HOLDING"), (True, "VIOLATED")])
def test_v3_allowed_in_with_a_location_noun_resolves(make_repo, text, dirty, status):
    """Sonnet v2 V3: 'the gateways module' resolves to gateways/ (one directory)."""
    files = {
        "requirements.txt": "stripe==8.0.0\n",
        "gateways/pay.py": "import stripe\n",
        "app/x.py": "import stripe\n" if dirty else "import os\n",
    }
    repo, claims = _judge(make_repo, files, text)
    (v,) = judge_claims(repo, claims, mode="offline")
    assert v.status == status, (text, v.rationale)


def test_v3_unresolvable_location_phrase_fails_closed(make_repo):
    files = {"requirements.txt": "stripe==8.0.0\n", "app/x.py": "import stripe\n"}
    repo, claims = _judge(make_repo, files, "Stripe is confined to the payments layer.")
    (v,) = judge_claims(repo, claims, mode="offline")
    assert v.status == "UNKNOWN"


# ------------------------------------------------------------------ Codex round 4: invariant sweep
#
# One row per pattern (every L-031 pattern id and the pre-existing boundary / forbid
# builders): the emitted claim must carry exactly the fields the sentence implies -- the
# actor / subject (and whether it is generic), the action, the exclusion (allowed_in), the
# quantifier (joint "both" / "neither" -> no claim) -- and the judge, on a repo where the
# subject's own code is clean and the technology lives only where the sentence allows it,
# must never answer VIOLATED.

_REQ = {"requirements.txt": "boto3==1.34.0\nrequests==2.31.0\n"}


def _tech_in(*dirs: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    files = dict(_REQ)
    for d in dirs:
        files[f"{d}/m.py"] = "import boto3\nimport requests\n"
    files.update(extra or {})
    return files


_CLEAN = {"handlers/h.py": "import os\n", "services/s.py": "import os\n"}
# a whole-codebase ban: the repo keeps it only when the technology is absent everywhere
_NO_BOTO3 = {"requirements.txt": "requests==2.31.0\n", "app/x.py": "import os\n"}

# (pattern id or None for "no claim", sentence, kind, subject, exact rule, clean repo files)
SWEEP = [
    # ---- boundary
    ("boundary-nothing-outside", "Nothing outside adapters/ may import boto3.", "boundary",
     "boto3", {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "import"},
     _tech_in("adapters", extra=_CLEAN)),
    ("boundary-nothing-outside", "Code outside adapters/ must not import boto3.", "boundary",
     "boto3", {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "import"},
     _tech_in("adapters", extra=_CLEAN)),
    (None, "Services outside adapters/ must not import boto3.", None, None, None, None),
    # Codex round 5: the restricted verb is carried by every verb-bearing boundary form
    ("boundary-not-outside", "We must not connect to boto3 outside adapters/.", "boundary",
     "boto3", {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "connect to"},
     _tech_in("adapters", "app")),  # only connections restricted: an import is no proof
    ("boundary-not-outside", "boto3 must not be called outside adapters/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "call"},
     _tech_in("adapters", "app")),
    ("boundary-no-outside", "No boto3 calls outside adapters/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "call"},
     _tech_in("adapters", "app")),
    (None, "We vetoed the proposal that PostgreSQL is the only datastore.", None, None, None, None),
    # Codex (3302d9a): "the only C used / adopted by every X" may mean "the C every X uses";
    # not an exclusivity claim -- no claim
    (None, "PostgreSQL is the only datastore used by every service.", None, None, None, None),
    (None, "PostgreSQL is the only datastore adopted by each team.", None, None, None, None),
    (None, "PostgreSQL is the only datastore used by all services.", None, None, None, None),
    (None, "PostgreSQL is the only datastore used by every module.", None, None, None, None),
    (None, "The only datastore used by every service is PostgreSQL.", None, None, None, None),
    # Codex round 8: the nominal head's action; "both" in a location list is the union
    ("forbid-absent", "There shall be no imports of boto3.", "forbid", "codebase",
     {"forbid": ["boto3"], "action": "import"},
     dict(_REQ, **{"app/x.py": "import os\n"})),  # declared, never imported: no violation
    ("boundary-no-outside", "No boto3 outside both adapters/ and infra/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/", "infra/"]},
     _tech_in("adapters", "infra", extra=_CLEAN)),
    (None, "We had decided not to use boto3, but now we use boto3.", None, None, None, None),
    ("boundary-no-outside", "No boto3 outside adapters/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"]}, _tech_in("adapters", extra=_CLEAN)),
    ("boundary-not-outside", "Handlers must not import boto3 outside adapters/.", "boundary",
     "boto3", {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "import",
               "actor": ["Handlers"]},
     _tech_in("adapters", extra=_CLEAN)),
    ("boundary-restricted-to", "boto3 imports are restricted to adapters/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "import"},
     _tech_in("adapters", extra=_CLEAN)),
    ("boundary-restricted-to", "We keep boto3 strictly inside adapters/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"]}, _tech_in("adapters", extra=_CLEAN)),
    ("boundary-restricted-to", "boto3 access is limited to adapters/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "access"},
     _tech_in("adapters", "app")),  # access is call-site: UNKNOWN even with imports elsewhere
    ("boundary-only-from", "boto3 may be imported only from adapters/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "import"},
     _tech_in("adapters", extra=_CLEAN)),
    ("boundary-only-from", "requests is only to be called in adapters/.", "boundary", "requests",
     {"target": ["requests"], "allowed_in": ["adapters/"], "action": "call"},
     _tech_in("adapters", "app")),  # only calls are restricted: an import elsewhere is no proof
    ("boundary-only-from", "boto3 may be called only by adapters/.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "call"},
     _tech_in("adapters", "app")),
    ("boundary-only-place", "adapters/ is the only place boto3 may be used.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "use"},
     _tech_in("adapters", extra=_CLEAN)),
    ("boundary-only-actor-may", "Only adapters/ may import boto3.", "boundary", "boto3",
     {"target": ["boto3"], "allowed_in": ["adapters/"], "action": "import"},
     _tech_in("adapters", extra=_CLEAN)),
    ("boundary-go-through", "All boto3 calls must go through adapters/.", "boundary",
     "boto3 calls", {"target": ["boto3 calls"], "via": ["adapters/"]}, _tech_in("adapters", "app")),
    # ---- only
    ("only-category-inverted", "The only cloud SDK is boto3.", "only", "cloud sdk",
     {"only": ["boto3"], "category": "cloud SDK"}, _tech_in("adapters")),
    ("only-use-for", "Only boto3 may be used as the cloud SDK.", "only", "cloud sdk",
     {"only": ["boto3"], "category": "cloud SDK"}, _tech_in("adapters")),
    # DISABLED (Codex round 7): a role restriction on X, not exclusivity of X for the role
    (None, "We run boto3 exclusively as our cloud SDK.", None, None, None, None),
    (None, "We use Redis only as a cache.", None, None, None, None),
    # ---- forbid: named actor (explicit, scoped) vs generic subject (kept, no actor)
    ("forbid-must-not", "Handlers must not import boto3.", "forbid", "handlers",
     {"forbid": ["boto3"], "action": "import", "actor": ["Handlers"]},
     _tech_in("adapters", extra=_CLEAN)),
    ("forbid-must-not", "The mobile app does not use boto3.", "forbid", "mobile app",
     {"forbid": ["boto3"], "action": "use", "actor": ["mobile app"]},
     _tech_in("app", "services", extra={"mobile_app/m.py": "import os\n"})),
    ("forbid-must-not", "Services must not use boto3.", "forbid", "services",
     {"forbid": ["boto3"], "action": "use"}, _tech_in("adapters", extra=_CLEAN)),
    ("forbid-must-not", "The team decided not to use boto3.", "forbid", "codebase",
     {"forbid": ["boto3"], "action": "use"}, _NO_BOTO3),
    (None, "The frontend team decided not to use boto3.", None, None, None, None),
    (None, "We must not use both boto3 and requests.", None, None, None, None),
    (None, "We forbid neither boto3 nor requests.", None, None, None, None),
    (None, "We have ruled out neither boto3 nor requests.", None, None, None, None),
    ("forbid-must-not", "Services must use neither boto3 nor requests.", "forbid", "services",
     {"forbid": ["boto3", "requests"], "action": "use"}, _tech_in("adapters", extra=_CLEAN)),
    ("forbid-no-actor-may", "No handler imports boto3.", "forbid", "handler",
     {"forbid": ["boto3"], "action": "import", "actor": ["handler"]},
     _tech_in("adapters", extra=_CLEAN)),
    ("forbid-no-actor-may", "No service uses boto3.", "forbid", "service",
     {"forbid": ["boto3"], "action": "use"}, _tech_in("adapters", extra=_CLEAN)),
    # DISABLED (Codex round 6, termination rule): "none of ..." and "in our codebase"
    # actor modifiers give no claim -- see test_r6_disabled_actor_modifiers_documented_limit
    (None, "None of the handlers import boto3.", None, None, None, None),
    (None, "None of our services ever use boto3.", None, None, None, None),
    (None, "No service in our codebase uses boto3.", None, None, None, None),
    ("forbid-no-dependency", "Handlers carry no dependencies on boto3.", "forbid", "handlers",
     {"forbid": ["boto3"], "action": "depend on", "actor": ["Handlers"]},
     _tech_in("adapters", extra=_CLEAN)),
    ("forbid-absent", "Services make no use of boto3.", "forbid", "services",
     {"forbid": ["boto3"], "action": "use"}, _tech_in("adapters", extra=_CLEAN)),
    ("forbid-absent", "Handlers make no use of boto3.", "forbid", "handlers",
     {"forbid": ["boto3"], "action": "use", "actor": ["Handlers"]},
     _tech_in("adapters", extra=_CLEAN)),
    ("forbid-dependency-ban", "Services must stay free of boto3.", "forbid", "services",
     {"forbid": ["boto3"], "action": "depend on"}, _tech_in("adapters", extra=_CLEAN)),
    ("forbid-dependency-ban", "Handlers must stay free of any boto3 dependency.", "forbid",
     "handlers", {"forbid": ["boto3"], "action": "depend on", "actor": ["Handlers"]},
     _tech_in("adapters", extra=_CLEAN)),
    ("forbid-dependency-ban", "No boto3 dependency may be added.", "forbid", "codebase",
     {"forbid": ["boto3"], "action": "depend on"}, _NO_BOTO3),
    ("forbid-we-forbid", "We forbid dependencies on boto3.", "forbid", "codebase",
     {"forbid": ["boto3"], "action": "depend on"}, _NO_BOTO3),
    ("forbid-not-allowed", "Dependencies on boto3 are not allowed.", "forbid", "codebase",
     {"forbid": ["boto3"], "action": "depend on"}, _NO_BOTO3),
    ("forbid-never", "Handlers never import boto3.", "forbid", "handlers",
     {"forbid": ["boto3"], "action": "import"}, _tech_in("adapters", extra=_CLEAN)),
    ("forbid-must-not-be-used", "boto3 must not be imported by handlers.", "forbid", "codebase",
     {"forbid": ["boto3"], "action": "import", "scope": ["handlers"]},
     _tech_in("adapters", extra=_CLEAN)),
]  # fmt: skip

_L031_PATTERNS = {
    "boundary-nothing-outside", "boundary-restricted-to", "boundary-only-place",
    "only-category-inverted", "forbid-no-dependency", "forbid-absent", "forbid-dependency-ban",
    "forbid-we-forbid",
}  # fmt: skip


def test_sweep_covers_every_l031_and_boundary_forbid_pattern():
    from driftwarden.claims.rules import RULES

    covered = {pid for pid, *_ in SWEEP if pid}
    wanted = _L031_PATTERNS | {p.id for p in RULES if p.kind in ("boundary", "forbid")}
    assert wanted <= covered, sorted(wanted - covered)


@pytest.mark.parametrize(
    ("pid", "sentence", "kind", "subject", "rule"),
    [r[:5] for r in SWEEP],
    ids=[r[1] for r in SWEEP],
)
def test_sweep_claim_fields_are_exactly_what_the_sentence_says(pid, sentence, kind, subject, rule):
    ms = match_sentence(sentence)
    if pid is None:
        assert ms == [], ms
        return
    (m,) = ms
    assert (m.pattern, m.kind, m.subject) == (pid, kind, subject), m
    assert m.rule == rule, m.rule


@pytest.mark.parametrize(
    ("sentence", "files"), [(r[1], r[5]) for r in SWEEP if r[0]], ids=[r[1] for r in SWEEP if r[0]]
)
def test_sweep_judge_never_violated_on_a_repo_that_keeps_the_rule(make_repo, sentence, files):
    repo, claims = _judge(make_repo, files, sentence)
    assert claims
    for v in judge_claims(repo, claims, mode="offline"):
        assert v.status != "VIOLATED", (sentence, v.rationale)


# ------------------------------------------------------------------ Codex round 5: global guards
#
# A proposition that is discussed (not decided), a past-perfect decision, and a reversal in
# the same sentence or the next sentence of the paragraph yield NO claim from ANY pattern:
# templates x every positive sweep sentence (every pattern id and its verb forms).

_POSITIVE = [r[1] for r in SWEEP if r[0]]


def _embed(s: str) -> str:
    body = s.rstrip(".")
    return body[0].lower() + body[1:]


_GUARD_TEMPLATES = [
    "We vetoed the proposal that {e}.",
    "We rejected the idea that {e}.",
    "The team turned down the suggestion that {e}.",
    "We ruled out the option that {e}.",
    "It is unclear whether {e}.",
    "We had decided that {e}.",
    "{s}, but now that has been reversed.",
    "{s}; since then we have revisited it.",
    "{s}; however, we now do otherwise.",
]


@pytest.mark.parametrize("template", _GUARD_TEMPLATES)
@pytest.mark.parametrize("sentence", _POSITIVE)
def test_global_guard_proposition_history_reversal_yields_no_claim(template, sentence):
    text = template.format(e=_embed(sentence), s=sentence.rstrip("."))
    assert match_sentence(text) == [], text


@pytest.mark.parametrize("sentence", _POSITIVE)
@pytest.mark.parametrize(
    "follow", ["Since then, this has been reversed.", "This was later overturned."]
)
def test_global_guard_reversal_in_the_next_sentence_of_the_paragraph(sentence, follow):
    from driftwarden.claims.rules import extract_rule_claims
    from driftwarden.models import Decision, Provenance

    body = f"{sentence} {follow}"
    d = Decision(
        id="ADR-0001",
        title="x",
        status="accepted",
        format="nygard",
        decision_text=body,
        source=Provenance(
            path="docs/adr/0001-x.md", line_start=1, line_end=1, commit="0" * 40, quote=body
        ),
    )
    assert extract_rule_claims(d).claims == [], body
    # a blank line ends the paragraph: the next paragraph does not reverse the rule
    d2 = d.model_copy(update={"decision_text": f"{sentence}\n\n{follow}"})
    assert extract_rule_claims(d2).claims, sentence


# ------------------------------------------------------------------ Codex round 6


@pytest.mark.xfail(
    strict=True,
    reason="documented limit (Codex round 6, termination rule): the 'none of <actor>' and "
    "'<actor> in our codebase' forms are disabled -- their generic-actor claim was judged "
    "repo-wide (judge _is_acting does not read these modifiers)",
)
@pytest.mark.parametrize(
    "text", ["None of our services ever use Redis.", "No service in our codebase uses Redis."]
)
def test_r6_disabled_actor_modifiers_documented_limit(text):
    assert match_sentence(text)


def _para_claims(body: str):
    from driftwarden.claims.rules import extract_rule_claims
    from driftwarden.models import Decision, Provenance

    d = Decision(
        id="ADR-0001",
        title="x",
        status="accepted",
        format="nygard",
        decision_text=body,
        source=Provenance(
            path="docs/adr/0001-x.md", line_start=1, line_end=1, commit="0" * 40, quote=body
        ),
    )
    return extract_rule_claims(d).claims


@pytest.mark.parametrize(
    ("body", "kept"),
    [
        # not a retraction: the claim stays (Codex round 6)
        ("We must not import boto3. We will evaluate Redis later.", True),
        ("We must not import boto3. Since then, we now use Redis.", True),  # other technology
        ("We must not import boto3. Later we may add a cache.", True),
        # an explicit retraction that refers to the claim: dropped
        ("We must not import boto3. This was later overturned.", False),
        ("We must not import boto3. Since then, boto3 has been allowed again.", False),
        ("We must not import boto3. We now use boto3 in adapters/.", False),
        ("We must not import boto3. That decision was superseded.", False),
        # a negated retraction retracts nothing (Codex, 3302d9a)
        ("We must not import boto3. This ban has not been reversed.", True),
        ("We must not import boto3. It was never overturned.", True),
        ("We must not import boto3. This ban still stands and was not superseded.", True),
        ("We must not import boto3. It hasn't been reversed.", True),
        # only the retracted claim goes (Codex round 8)
        (
            "We must not import boto3 and we must not use Redis. "
            "Since then, Redis has been allowed again.",
            True,
        ),
    ],
)
def test_r6_next_sentence_retraction_needs_a_retraction_and_a_reference(body, kept):
    assert bool(_para_claims(body)) is kept, body


@pytest.mark.xfail(
    strict=True,
    reason="documented limit (Codex round 7, termination rule): 'We use / run X only / "
    "exclusively as a <role>' is disabled -- it restricts X's role, which an only-claim "
    "(no other technology for the role) misreads",
)
@pytest.mark.parametrize(
    "text", ["We use Redis only as a cache.", "We run Kafka exclusively as our message broker."]
)
def test_r7_role_restriction_documented_limit(text):
    assert match_sentence(text)


def test_r7_role_restriction_is_no_claim_and_exclusivity_still_is():
    assert match_sentence("We use Redis only as a cache.") == []
    (m,) = match_sentence("We use only Redis as the cache.")
    assert m.rule == {"only": ["Redis"], "category": "cache"}


def test_r8_retraction_drops_only_the_claims_it_names():
    claims = _para_claims(
        "We must not import boto3 and we must not use Redis. Since then, Redis has been allowed "
        "again."
    )
    assert [c.rule["forbid"] for c in claims] == [["boto3"]]
