"""L-051: decisions the rules refused to judge because of an ordinary wording.

The first valid llm-mode run on the held-out set (2027-01-02, Actions run 53260325604)
found 57.3 % of the seeded violations. Reading the misses showed four groups where the
claim was read correctly, the evidence was in the repository, and the verdict was still
UNKNOWN because the rules took an ordinary wording for a restriction they cannot check:

1. a verb that means no more than presence ("must not be added as a dependency");
2. a scope or actor that names the whole codebase ("our services", "the platform");
3. a category followed by its own job ("web framework for HTTP services");
4. the job of a category as the purpose or the subject of a require claim ("httpx for
   outbound HTTP calls", "Database access must use SQLAlchemy").

The wordings below are written from general usage, not copied from the held-out set,
but the groups were found by reading that set. It is therefore no longer an unseen
measure for these wordings (see bench/README.md).

Every loosening has its guard here: the same claim with a word that narrows it ("new
services", "the checkout service", "for telemetry", "add new dependencies") must stay
UNKNOWN, and the clean repository must never be VIOLATED.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from driftwarden.judge import Judge, catalog
from driftwarden.judge.evidence import whole_repo_phrase
from driftwarden.judge.judge import presence_action
from driftwarden.models import WORKTREE, Claim, Provenance


def _git(repo: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "T",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "T",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)


@pytest.fixture(scope="module")
def repos(tmp_path_factory):
    """One git repository per distinct file set, built once for the module."""
    root = tmp_path_factory.mktemp("l051")
    built: dict[str, Path] = {}

    def get(name: str) -> Path:
        if name not in built:
            repo = root / name
            repo.mkdir()
            _git(repo, "init", "-q", "-b", "main")
            _git(repo, "config", "commit.gpgsign", "false")
            for rel, text in REPOS[name].items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "c")
            built[name] = repo
        return built[name]

    return get


REPOS: dict[str, dict[str, str]] = {
    "clean": {"app/main.py": "import os\n", "requirements.txt": "attrs==23.2.0\n"},
    "kafka": {"app/main.py": "import kafka\n", "requirements.txt": "kafka-python==2.0.2\n"},
    "kafka_decl": {"app/main.py": "import os\n", "requirements.txt": "kafka-python==2.0.2\n"},
    "kafka_tests": {
        "app/main.py": "import os\n",
        "tests/test_x.py": "import kafka\n",
        "requirements-dev.txt": "kafka-python==2.0.2\n",
    },
    "kafka_in_services_dir": {
        "services/orders.py": "import os\n",
        "tools/replay.py": "import kafka\n",
        "requirements.txt": "kafka-python==2.0.2\n",
    },
    "kafka_beside_platform_dir": {
        "platform/core.py": "import os\n",
        "tools/replay.py": "import kafka\n",
        "requirements.txt": "kafka-python==2.0.2\n",
    },
    "mongo": {"app/main.py": "import pymongo\n", "requirements.txt": "pymongo==4.6.1\n"},
    "pg": {"app/db.py": "import psycopg2\n", "requirements.txt": "psycopg2==2.9.9\n"},
    "log_services_dir": {
        "services/api.py": "import structlog\n",
        "tools/replay.py": "import loguru\n",
        "requirements.txt": "structlog==24.1.0\nloguru==0.7.2\n",
    },
    "log_no_services_dir": {
        "app/api.py": "import structlog\n",
        "tools/replay.py": "import loguru\n",
        "requirements.txt": "structlog==24.1.0\nloguru==0.7.2\n",
    },
    "pg_sqla": {
        "app/db.py": "import psycopg2\nimport sqlalchemy\n",
        "requirements.txt": "psycopg2==2.9.9\nSQLAlchemy==2.0.25\n",
    },
    "sqla_only": {"app/db.py": "import sqlalchemy\n", "requirements.txt": "SQLAlchemy==2.0.25\n"},
    "http_services_dir": {
        "services/api.py": "import httpx\n",
        "tools/replay.py": "import requests\n",
        "requirements.txt": "httpx==0.27.0\nrequests==2.31.0\n",
    },
    "db_access_dir": {
        "database_access/db.py": "import sqlalchemy\n",
        "tools/replay.py": "import peewee\n",
        "requirements.txt": "SQLAlchemy==2.0.25\npeewee==3.17.0\n",
    },
    "pg_flask": {
        "app/main.py": "import psycopg2\nimport flask\n",
        "requirements.txt": "psycopg2==2.9.9\nFlask==3.0.0\n",
    },
    "boto_outside": {
        "infra/client.py": "import boto3\n",
        "app/handlers.py": "import boto3\n",
        "requirements.txt": "boto3==1.34.0\n",
    },
    "boto_inside": {
        "infra/client.py": "import boto3\n",
        "app/handlers.py": "import json\n",
        "requirements.txt": "boto3==1.34.0\n",
    },
    "requests": {"app/main.py": "import requests\n", "requirements.txt": "requests==2.31.0\n"},
    "httpx": {"app/main.py": "import httpx\n", "requirements.txt": "httpx==0.27.0\n"},
    "peewee": {"app/main.py": "import peewee\n", "requirements.txt": "peewee==3.17.0\n"},
    "sqlalchemy": {
        "app/main.py": "import sqlalchemy\n",
        "requirements.txt": "SQLAlchemy==2.0.0\n",
    },
    "fastapi_flask": {
        "app/main.py": "import fastapi\nimport flask\n",
        "requirements.txt": "fastapi==0.110.0\nflask==3.0.0\n",
    },
    "fastapi": {"app/main.py": "import fastapi\n", "requirements.txt": "fastapi==0.110.0\n"},
}


def claim(kind: str, rule: dict, quote: str = "text", subject: str = "x", origin: str = "llm"):
    return Claim(
        id="T.c1",
        kind=kind,  # type: ignore[arg-type]
        subject=subject,
        rule=rule,
        source=Provenance(
            path="docs/adr/0001-x.md", line_start=1, line_end=1, commit=WORKTREE, quote=quote
        ),
        decision_id="T",
        origin=origin,  # type: ignore[arg-type]
    )


def status(repo: Path, c: Claim) -> tuple[str, str]:
    v = Judge(repo, mode="offline").judge(c)
    return v.status, v.rationale


# --------------------------------------------------------------------------- 1. verbs

DEPENDENCY_ACTIONS = [
    "add as dependency",
    "add as a dependency",
    "add dependency",
    "introduce dependency",
    "introduce a dependency on",
    "take a dependency on",
    "depend",
    "dependency",
    "use or import",
    "import or use",
    "add or use",
]


@pytest.mark.parametrize("action", DEPENDENCY_ACTIONS)
def test_a_dependency_verb_is_presence(repos, action):
    c = claim("forbid", {"forbid": ["Kafka"], "action": action})
    assert status(repos("kafka"), c)[0] == "VIOLATED"
    assert status(repos("kafka_decl"), c)[0] == "VIOLATED"  # declared is enough
    assert status(repos("clean"), c)[0] == "HOLDING"
    assert status(repos("kafka_tests"), c)[0] == "DRIFTING"  # tests only, as for "use"


@pytest.mark.parametrize(
    "action",
    ["add new dependencies", "add a new dependency", "call", "instantiate", "use directly",
     "call or import", "mock"],
)  # fmt: skip
def test_a_narrowing_verb_in_a_forbid_claim_stays_unknown(repos, action):
    c = claim("forbid", {"forbid": ["Kafka"], "action": action})
    st, why = status(repos("kafka"), c)
    assert st == "UNKNOWN", why
    assert "call-site analysis" in why
    assert status(repos("clean"), c)[0] == "HOLDING"


def test_directly_in_a_forbid_claim_stays_unknown(repos):
    # the wrapper that is allowed to use it directly is not named: nothing to compare
    c = claim("forbid", {"forbid": ["Kafka"], "action": "use", "manner": "directly"})
    assert status(repos("kafka"), c)[0] == "UNKNOWN"
    c = claim("forbid", {"forbid": ["Kafka"]}, quote="Code must not use Kafka directly.")
    assert status(repos("kafka"), c)[0] == "UNKNOWN"


@pytest.mark.parametrize(
    "extra",
    [{"action": "call"}, {"action": "access"}, {"action": "talk to"}, {"manner": "directly"},
     {"action": "call", "manner": "directly"}],
    ids=lambda e: " ".join(e.values()),
)  # fmt: skip
def test_a_reach_verb_in_a_boundary_claim_is_not_changed(repos, extra):
    # Left as it was on purpose: "only infra/ may call X" with X imported elsewhere is
    # UNKNOWN, because an import does not establish a call (L-025, L-031). L-051 first
    # loosened this and took it back: it contradicts that reviewed decision.
    c = claim("boundary", {"target": ["AWS SDK"], "allowed_in": ["infra/"], **extra})
    st, why = status(repos("boto_outside"), c)
    assert st == "UNKNOWN", why
    assert "call-site analysis" in why
    assert status(repos("boto_inside"), c)[0] == "HOLDING"


def test_presence_action_mapping():
    assert presence_action("Add as a Dependency") == "depend on"
    assert presence_action("use") == "use"
    assert presence_action("import") == "import"
    assert presence_action("use or import") == "use"
    assert presence_action("add new dependencies") == "add new dependencies"
    assert presence_action("call") == "call"
    assert presence_action(None) is None


# --------------------------------------------------------------------------- 2. scopes

WHOLE = [
    "services",
    "our services",
    "the services",
    "production services",
    "all services",
    "any service in this repository",
    "the platform",
    "anywhere in the platform",
    "the product",
    "production",
    "the codebase",
    "this repository",
    "application code",
    "product code",
    "the system",
    "the whole system",
    "all projects",
]
NOT_WHOLE = [
    "new services",
    "the checkout service",
    "client libraries",
    "shared libraries",
    "the plugin runtime",
    "worker images",
    "the mobile gateway",
    "legacy code",
    "all projects, including small side projects",
    "locks",
    "session storage",
    "request handlers",
    "the ingest path",
    "billing-api",
    "the CLI",
    "",
]


@pytest.mark.parametrize("phrase", WHOLE)
def test_whole_repo_phrases(phrase):
    assert whole_repo_phrase(phrase)


@pytest.mark.parametrize("phrase", NOT_WHOLE)
def test_phrases_that_name_a_part_or_a_purpose(phrase):
    assert not whole_repo_phrase(phrase)


@pytest.mark.parametrize("phrase", WHOLE)
@pytest.mark.parametrize("field", ["scope", "actor"])
def test_a_whole_repo_scope_is_no_restriction(repos, phrase, field):
    value = phrase if field == "scope" else [phrase]
    c = claim("forbid", {"forbid": ["Kafka"], field: value})
    st, why = status(repos("kafka"), c)
    assert st == "VIOLATED", why
    assert status(repos("clean"), c)[0] == "HOLDING"


@pytest.mark.parametrize("phrase", [p for p in NOT_WHOLE if p])
@pytest.mark.parametrize("field", ["scope", "actor"])
def test_a_narrower_scope_stays_unknown(repos, phrase, field):
    value = phrase if field == "scope" else [phrase]
    c = claim("forbid", {"forbid": ["Kafka"], field: value})
    st, why = status(repos("kafka"), c)
    assert st == "UNKNOWN", why


def test_a_directory_of_that_name_still_wins(repos):
    # "services" with a services/ directory is that directory, as before: Kafka in tools/
    # is outside it.
    repo = repos("kafka_in_services_dir")
    for rule in ({"forbid": ["Kafka"], "scope": "services"},
                 {"forbid": ["Kafka"], "actor": ["services"]}):  # fmt: skip
        st, why = status(repo, claim("forbid", rule))
        assert st != "VIOLATED", why


def test_a_rule_subject_that_is_also_a_directory_keeps_its_directory(repos):
    # Codex on PR #61: "The platform must not use Kafka" with a platform/ directory is
    # about that directory, as before L-051; Kafka in tools/ is outside it.
    c = claim(
        "forbid",
        {"forbid": ["Kafka"]},
        quote="The platform must not use Kafka.",
        subject="the platform",
        origin="rule",
    )
    st, why = status(repos("kafka_beside_platform_dir"), c)
    assert st != "VIOLATED", why
    # without such a directory the subject is the repository
    assert status(repos("kafka"), c)[0] == "VIOLATED"
    assert status(repos("clean"), c)[0] == "HOLDING"


def test_scope_note_says_how_the_scope_was_read(repos):
    c = claim("forbid", {"forbid": ["Kafka"], "scope": "our services"})
    v = Judge(repos("kafka"), mode="offline").judge(c)
    assert v.status == "VIOLATED"


# --------------------------------------------------------------------------- 3 and 4. purposes


@pytest.mark.parametrize(
    "phrase, cat",
    [
        ("outbound HTTP calls", "http-client"),
        ("outgoing HTTP requests", "http-client"),
        ("all outbound HTTP", "http-client"),
        ("database access", "orm"),
        ("data access", "orm"),
        ("HTTP services", "web-framework"),
        ("HTTP services in this repository", "web-framework"),
        ("web applications at the company", "web-framework"),
        ("cloud API calls", "cloud-sdk"),
        ("data storage", "datastore"),
    ],
)
def test_the_job_of_a_category(phrase, cat):
    assert catalog.purpose_category(phrase) == cat
    assert catalog.claimed_category(phrase) == cat
    # never a technology: as a claim term it resolves to nothing the catalog knows
    r = catalog.resolve(phrase)
    assert r is None or r.kind != "technology"


@pytest.mark.parametrize(
    "phrase",
    [
        "telemetry",
        "session storage",
        "calls to the legacy gateway",
        "data access in the reporting service",
        "logging in workers",
        "crawler requests",
        "sending SMS",
        "error reporting",
        "internal tooling services",
        "publishing domain events",
        "locks",
        "anything financial",
        # some members of the category serve it and others do not (L-025 D7)
        "application logging",
        "audit logging",
        "background jobs",
        "asynchronous jobs",
        "event streaming",
        "transactional data",
        "the order pipeline",
    ],
)
def test_a_narrower_purpose_is_not_a_category(phrase):
    assert catalog.purpose_category(phrase) is None
    assert catalog.claimed_category(phrase) is None


@pytest.mark.parametrize(
    "phrase, cat",
    [
        ("web framework for HTTP services", "web-framework"),
        ("HTTP client for outbound calls", "http-client"),
        ("cloud SDK in application code", "cloud-sdk"),
        ("logging library in our services", "logging"),
        ("ORM for database access", "orm"),
        ("web framework", "web-framework"),
    ],
)
def test_a_category_followed_by_its_own_job(phrase, cat):
    assert catalog.claimed_category(phrase) == cat


@pytest.mark.parametrize(
    "phrase",
    [
        "web framework for the admin API",
        "telemetry datastore",
        "datastore for telemetry",
        "payment provider SDK",
        "logging library in workers/",
        "HTTP client for calls to the legacy gateway",
        "cache for sessions",
        "production database",
    ],
)
def test_a_category_followed_by_something_narrower(phrase):
    assert catalog.claimed_category(phrase) is None


def test_require_with_the_job_as_purpose(repos):
    c = claim("require", {"require": ["httpx"], "for": "outbound HTTP calls"})
    st, why = status(repos("requests"), c)
    assert st == "VIOLATED", why
    assert "requests" in why
    assert status(repos("httpx"), c)[0] == "HOLDING"
    # nothing of the category at all: absence is still not evidence
    assert status(repos("clean"), c)[0] == "UNKNOWN"


def test_require_with_a_narrower_purpose_stays_unknown(repos):
    for purpose in ("calls to the legacy gateway", "crawler requests", "telemetry"):
        c = claim("require", {"require": ["httpx"], "for": purpose})
        st, why = status(repos("requests"), c)
        assert st == "UNKNOWN", (purpose, why)


@pytest.mark.parametrize(
    "quote, subject, tech, bad, good",
    [
        ("Database access must use SQLAlchemy.", "database access", "SQLAlchemy",
         "peewee", "sqlalchemy"),
        ("Outbound HTTP calls must use httpx.", "outbound HTTP calls", "httpx",
         "requests", "httpx"),
        ("Production services must use httpx.", "production services", "httpx",
         "requests", "httpx"),
    ],
)  # fmt: skip
def test_rule_claim_whose_subject_is_the_job_or_the_whole_repo(
    repos, quote, subject, tech, bad, good
):
    c = claim("require", {"require": [tech]}, quote=quote, subject=subject, origin="rule")
    st, why = status(repos(bad), c)
    assert st == "VIOLATED", why
    assert status(repos(good), c)[0] == "HOLDING"


def test_subject_purpose_selects_the_alternatives(repos):
    # Codex on PR #61: "Full-text search must use PostgreSQL" next to MongoDB. MongoDB
    # is another datastore, not another full-text search: nothing shows it serves search.
    c = claim(
        "require",
        {"require": ["PostgreSQL"]},
        quote="Full-text search must use PostgreSQL.",
        subject="full-text search",
        origin="rule",
    )
    st, why = status(repos("mongo"), c)
    assert st == "UNKNOWN", why
    same = claim("require", {"require": ["PostgreSQL"], "for": "full-text search"})
    assert status(repos("mongo"), same)[0] == "UNKNOWN"


@pytest.mark.parametrize(
    "action",
    ["declare a direct dependency", "add as a direct dependency", "add a top-level dependency",
     "add as a transitive dependency"],
)  # fmt: skip
def test_a_direct_dependency_is_not_plain_presence(repos, action):
    # Codex on PR #61: an import does not show a direct declaration
    c = claim("forbid", {"forbid": ["Kafka"], "action": action})
    st, why = status(repos("kafka"), c)
    assert st == "UNKNOWN", why
    assert presence_action(action) == action


@pytest.mark.parametrize(
    "phrase",
    ["logging library in backend code", "logging library in the backend",
     "HTTP client in service code", "web framework for backend services"],
)  # fmt: skip
def test_a_category_in_one_part_of_the_system_is_narrower(phrase):
    # Codex on PR #61: "backend" names a part when there is a frontend
    assert catalog.claimed_category(phrase) is None


@pytest.mark.parametrize("action", ["use and import", "import and use", "depend on and import"])
def test_a_conjunction_with_import_is_not_plain_presence(action):
    # Codex on PR #61: "and import" also needs an import; a declaration alone is not it
    assert presence_action(action) == action
    assert presence_action("use or import") == "use"


def test_a_purpose_subject_of_a_forbid_claim_stays_an_unresolved_actor(repos):
    # Codex on PR #61: "No full-text search may use PostgreSQL." next to a PostgreSQL
    # storage client: nothing shows PostgreSQL serves search there.
    c = claim(
        "forbid",
        {"forbid": ["PostgreSQL"]},
        quote="No full-text search may use PostgreSQL.",
        subject="full-text search",
        origin="rule",
    )
    st, why = status(repos("pg"), c)
    assert st == "UNKNOWN", why


def test_a_category_in_a_directory_that_exists_is_narrower(repos):
    # Codex on PR #61: with a services/ directory, "in our services" is that directory;
    # loguru in tools/ says nothing about it. Without such a directory it is the repo.
    c = claim("only", {"only": ["structlog"], "category": "logging library in our services"})
    st, why = status(repos("log_services_dir"), c)
    assert st == "UNKNOWN", why
    assert status(repos("log_no_services_dir"), c)[0] == "VIOLATED"
    r = claim("require", {"require": ["structlog"], "for": "logging library in our services"})
    assert status(repos("log_services_dir"), r)[0] == "UNKNOWN"


@pytest.mark.parametrize("repo", ["pg_sqla", "sqla_only"])
def test_a_purpose_of_another_category_than_the_required_technology(repos, repo):
    # Codex on PR #61: "Database access must use PostgreSQL": database access is the
    # job of an ORM, PostgreSQL is a datastore; SQLAlchemy is no alternative to it.
    c = claim(
        "require",
        {"require": ["PostgreSQL"]},
        quote="Database access must use PostgreSQL.",
        subject="database access",
        origin="rule",
    )
    st, why = status(repos(repo), c)
    assert st == "UNKNOWN", why
    same = claim("require", {"require": ["PostgreSQL"], "for": "database access"})
    assert status(repos(repo), same)[0] == "UNKNOWN"


@pytest.mark.parametrize("scope", ["all services", "every service", "services", "our services"])
def test_a_quantified_scope_that_is_a_directory_keeps_the_directory(repos, scope):
    # Codex on PR #61: services/ exists and is clean; Kafka is imported in tools/ only
    c = claim("forbid", {"forbid": ["Kafka"], "scope": [scope]})
    st, why = status(repos("kafka_in_services_dir"), c)
    assert st == "HOLDING", why


def test_only_with_a_job_of_another_category_than_the_allowed_technology(repos):
    # Codex on PR #61: an ORM reaches the allowed PostgreSQL, it does not compete with it
    c = claim("only", {"only": ["PostgreSQL"], "category": "database access"})
    st, why = status(repos("pg_sqla"), c)
    assert st == "UNKNOWN", why


def test_a_job_in_a_directory_that_exists_is_narrower(repos):
    # Codex on PR #61: the job form of "HTTP client in our services"
    c = claim("only", {"only": ["httpx"], "category": "outbound HTTP calls in our services"})
    st, why = status(repos("http_services_dir"), c)
    assert st == "UNKNOWN", why
    same = claim("only", {"only": ["httpx"], "category": "HTTP client in our services"})
    assert status(repos("http_services_dir"), same)[0] == "UNKNOWN"


@pytest.mark.parametrize(
    "scope", ["any service in this repository", "all services in our codebase", "services here"]
)
def test_a_scope_with_a_repository_tail_that_is_a_directory_keeps_it(repos, scope):
    # Codex on PR #61: the tail is dropped before the name is looked up
    c = claim("forbid", {"forbid": ["Kafka"], "scope": [scope]})
    st, why = status(repos("kafka_in_services_dir"), c)
    assert st == "HOLDING", why
    a = claim("forbid", {"forbid": ["Kafka"], "actor": [scope]})
    assert status(repos("kafka_in_services_dir"), a)[0] == "HOLDING"


def test_a_job_subject_that_is_also_a_directory_keeps_its_directory(repos):
    # Codex on PR #61: database_access/ exists; Peewee in tools/ is outside it
    c = claim(
        "require",
        {"require": ["SQLAlchemy"]},
        quote="Database access must use SQLAlchemy.",
        subject="database access",
        origin="rule",
    )
    st, why = status(repos("db_access_dir"), c)
    assert st == "HOLDING", why


@pytest.mark.parametrize("kind", ["require", "only"])
def test_a_job_that_overrides_a_category_reading_is_checked_too(repos, kind):
    # Codex on PR #61: "HTTP services" is the job of a web framework although
    # category_for reads "HTTP"; Flask is no alternative to PostgreSQL
    rule = (
        {"require": ["PostgreSQL"], "for": "HTTP services"}
        if kind == "require"
        else {"only": ["PostgreSQL"], "category": "HTTP services"}
    )
    st, why = status(repos("pg_flask"), claim(kind, rule))
    assert st == "UNKNOWN", why


def test_rule_claim_whose_subject_is_a_component_stays_unknown(repos):
    c = claim(
        "require",
        {"require": ["httpx"]},
        quote="The crawler must use httpx.",
        subject="the crawler",
        origin="rule",
    )
    st, why = status(repos("requests"), c)
    assert st == "UNKNOWN", why


def test_only_with_a_category_and_its_job(repos):
    c = claim("only", {"only": ["FastAPI"], "category": "web framework for HTTP services"})
    st, why = status(repos("fastapi_flask"), c)
    assert st == "VIOLATED", why
    assert "flask" in why
    assert status(repos("fastapi"), c)[0] == "HOLDING"


def test_only_with_a_narrower_category_stays_unknown(repos):
    c = claim("only", {"only": ["FastAPI"], "category": "web framework for the admin API"})
    st, why = status(repos("fastapi_flask"), c)
    assert st == "UNKNOWN", why


def test_purposes_name_existing_categories_and_do_not_collide():
    for cat, phrases in catalog.PURPOSES.items():
        assert cat in catalog.CATEGORIES
        for p in phrases:
            # a purpose phrase is not also a category phrase or a technology alias. The
            # one exception was there before: "HTTP services" loses its generic tail and
            # reads "HTTP" (http-client); as a purpose it is what a web framework is for.
            if p == "http services":
                assert catalog.claimed_category(p) == "web-framework"
                continue
            assert catalog.category_for(p) is None, p
            r = catalog.resolve(p)
            assert r is None or r.kind == "literal", (p, r)
