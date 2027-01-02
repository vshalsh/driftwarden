"""L-050: the two Sev-1 and the six Sev-2 findings of black-box round 6 (main @743ffe7).

* R6-1 (Sev-1): a name written with a slash or a colon ("We will not use
  requests/httpx.") was taken for a package coordinate, and a coordinate nothing
  declares is absent: verified HOLDING, exit 0, with both libraries imported.
* R6-2 (Sev-1): a catalog technology used through a client library the catalog does
  not list (Redis through ``django-redis``) was HOLDING.
* R6-3: a literal name was matched by its spelling only (``python-dateutil`` against
  ``import dateutil``, ``psycopg2`` against ``psycopg2-binary``).
* R6-4: a technology present only as infrastructure (a Terraform resource, a Kubernetes
  custom resource, a Compose image with a default) was HOLDING without a note.
* R6-5: "Only PostgreSQL may be used as a datastore" next to ``boto3`` was HOLDING while
  "We will not use DynamoDB" next to the same client was UNKNOWN.
* R6-6: ``core.worktree`` in the scanned repository's configuration sent the scan to
  another directory, or ended it with a traceback.
* R6-7: a second rule that leans on the first ("Nor will we use requests.") was not read.
* R6-8: more places that declare dependencies were neither read nor named.

Each test marked "fails on main" fails on main @743ffe7. Offline only: no network, no key.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent))

from conftest import git  # noqa: E402
from driftwarden import git as dwgit  # noqa: E402
from driftwarden.claims.rules import match_sentence  # noqa: E402
from driftwarden.cli import app  # noqa: E402
from driftwarden.config import Config  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.index.manifests import parse_manifest, unread_dependency_file  # noqa: E402
from driftwarden.index.manifests.python import matches_requirements  # noqa: E402
from driftwarden.judge import catalog  # noqa: E402
from driftwarden.judge.evidence import collect_evidence, load_snapshot  # noqa: E402
from driftwarden.models import WORKTREE, Claim, Provenance  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402
from driftwarden.report.model import Report  # noqa: E402

runner = CliRunner()
ADR_PATH = "docs/adr/0001-d.md"


def make(tmp_path: Path, files: dict[str, str], name: str = "r") -> Path:
    repo = tmp_path / name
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


def adr(sentence: str) -> str:
    return f"# 1. Decision\n\n## Status\n\nAccepted\n\n## Decision\n\n{sentence}\n"


def hint_adr(front: str) -> str:
    return f"---\ndriftwarden:\n  {front}\n---\n" + adr("See the rule above.")


def scan(repo: Path, tmp_path: Path) -> Report:
    return run_scan(repo, config=Config(), mode="offline", ledger=Ledger(tmp_path / "ledger"))


def verdicts(tmp_path: Path, sentence: str, files: dict[str, str], *, raw_adr: str | None = None):
    repo = make(tmp_path, {ADR_PATH: raw_adr or adr(sentence), **files})
    return [c.verdict for c in scan(repo, tmp_path).claims]


def verdict(tmp_path: Path, sentence: str, files: dict[str, str], *, raw_adr: str | None = None):
    (v,) = verdicts(tmp_path, sentence, files, raw_adr=raw_adr)
    return v


CLEAN = {"src/app.py": "import os\n"}

# ============================================================ R6-1: a slash is not a coordinate


@pytest.mark.parametrize(
    ("sentence", "files", "named"),
    [
        (
            "We will not use requests/httpx.",
            {"src/m.py": "import requests\nimport httpx\n", "requirements.txt": "requests\n"},
            "requests",
        ),
        ("We will not use Flask/Django.", {"src/m.py": "import flask\n"}, "flask"),
        ("We will not use Kafka/RabbitMQ.", {"src/m.py": "import pika\n"}, "rabbitmq"),
        (
            "We will not use MongoDB/Mongoose.",
            {"package.json": '{"dependencies": {\n"mongoose": "^8"\n}}\n'},
            "mongo",
        ),
        ("We will not use Pub/Sub.", {"requirements.txt": "google-cloud-pubsub\n"}, "pubsub"),
    ],
)
def test_a_name_with_a_slash_is_each_of_its_parts(tmp_path, sentence, files, named):
    """Fails on main: HOLDING, exit 0, in every row."""
    v = verdict(tmp_path, sentence, files)
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED", (v.status, v.rationale)
    assert named in v.rationale.lower()


def test_a_slash_pair_that_is_absent_still_holds(tmp_path):
    v = verdict(tmp_path, "We will not use requests/httpx.", CLEAN)
    assert v.status == "HOLDING", (v.status, v.rationale)


@pytest.mark.parametrize("term", ["TCP/IP", "acme/widgets"])
def test_a_slash_or_colon_name_nobody_knows_is_not_holding(tmp_path, term):
    """Fails on main: HOLDING (taken for a coordinate that is absent)."""
    v = verdict(tmp_path, f"We will not use {term}.", {"src/db.py": "import oracledb\n"})
    assert v.status != "HOLDING", (v.status, v.rationale)
    assert v.status == "UNKNOWN" and "cannot map" in v.rationale, (v.status, v.rationale)


@pytest.mark.parametrize("term", ["db:oracle", "foo:bar", "requests/nothing"])
def test_a_name_the_model_extracted_with_a_colon_is_not_holding(tmp_path, term):
    """Fails on main: the rule verdict was HOLDING, and it stood over the model's."""
    repo = make(tmp_path, {ADR_PATH: adr("No Oracle."), "src/db.py": "import oracledb\n"})
    claim = Claim(
        id="T.c1",
        kind="forbid",
        subject="codebase",
        rule={"forbid": [term]},
        source=Provenance(path=ADR_PATH, line_start=9, line_end=9, commit=WORKTREE, quote="x"),
        decision_id="T",
        origin="llm",
    )
    es = collect_evidence(claim, load_snapshot(repo))
    assert es.undecidable and "cannot map" in es.undecidable, es
    assert es.unlocated  # a model's HOLDING is not accepted either


@pytest.mark.parametrize(
    ("term", "coordinate"),
    [
        ("@acme/left-pad", True),
        ("github.com/acme/widget", True),
        ("org.apache.kafka:kafka-clients", True),
        ("requests/httpx", False),
        ("Pub/Sub", False),
        ("db:oracle", False),
        ("hashicorp/aws", False),
    ],
)
def test_what_counts_as_a_coordinate(term, coordinate):
    assert catalog.is_coordinate(term) is coordinate


def test_real_coordinates_still_hold_by_absence(tmp_path):
    for i, term in enumerate(["@acme/left-pad", "github.com/acme/widget"]):
        sub = tmp_path / str(i)
        sub.mkdir()
        v = verdict(sub, f"We will not use {term}.", CLEAN)
        assert v.status == "HOLDING", (term, v.status, v.rationale)


def test_alternatives_only_splits_names_it_knows():
    assert catalog.alternatives("requests/httpx") == ["requests", "httpx"]
    assert catalog.alternatives("Kafka/RabbitMQ") == ["kafka", "rabbitmq"]
    assert catalog.alternatives("Pub/Sub") is None
    assert catalog.alternatives("hashicorp/aws") is None
    assert catalog.alternatives("requests") is None


# ============================================================ R6-2: helper libraries

# Now in the catalog: the client is the technology's own.
LISTED_NOW = [
    ("We will not use PostgreSQL.", "aiopg", "import aiopg\n"),
    ("We will not use Redis.", "django-redis", "import django_redis\n"),
    ("We will not use Redis.", "rq", "import rq\n"),
    ("We will not use RabbitMQ.", "aiormq", "import aiormq\n"),
    ("We will not use DynamoDB.", "pynamodb", "import pynamodb\n"),
    ("We will not use SQLite.", "apsw", "import apsw\n"),
]


@pytest.mark.parametrize(("sentence", "dep", "src"), LISTED_NOW)
def test_more_client_libraries_are_the_technology(tmp_path, sentence, dep, src):
    """Fails on main: HOLDING, exit 0."""
    v = verdict(tmp_path, sentence, {"requirements.txt": dep + "\n", "src/c.py": src})
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED", (v.status, v.rationale)


# Not in the catalog, and the name says which technology it serves: never HOLDING.
NAMED_AFTER = [
    ("We will not use Redis.", {"requirements.txt": "redis-helper-kit\n"}, "redis-helper-kit"),
    ("We will not use Redis.", {"src/c.py": "import acme_redis_pool\n"}, "acme_redis_pool"),
    ("We will not use Kafka.", {"requirements.txt": "acme-kafka-tools\n"}, "acme-kafka-tools"),
    (
        "We will not use MongoDB.",
        {"package.json": '{"dependencies": {\n"acme-mongodb-kit": "^1"\n}}\n'},
        "acme-mongodb-kit",
    ),
    (
        "We will not use Elasticsearch.",
        {"requirements.txt": "acme-elasticsearch-sync\n"},
        "acme-elasticsearch-sync",
    ),
]


@pytest.mark.parametrize(("sentence", "files", "name"), NAMED_AFTER)
def test_a_package_named_after_the_technology_keeps_it_unknown(tmp_path, sentence, files, name):
    """Fails on main: HOLDING, exit 0."""
    v = verdict(tmp_path, sentence, {**CLEAN, **files})
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert name in v.rationale and "may be in use through" in v.rationale


def test_related_name_needs_the_name_not_a_fragment():
    redis = catalog.resolve("Redis").technologies[0]
    assert catalog.related_name(redis, "django-redis")
    assert catalog.related_name(redis, "acme_redis_pool")
    assert not catalog.related_name(redis, "rq")
    assert not catalog.related_name(redis, "flask")
    pg = catalog.resolve("PostgreSQL").technologies[0]
    assert not catalog.related_name(pg, "go-pg")


def test_an_unrelated_package_leaves_the_verdict_alone(tmp_path):
    v = verdict(
        tmp_path,
        "We will not use Redis.",
        {"requirements.txt": "flask\nhttpx\n", "src/c.py": "import flask\n"},
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_a_helper_outside_the_claims_scope_does_not_count(tmp_path):
    v = verdict(
        tmp_path,
        "The api module must not use Redis.",
        {"src/api/a.py": "import os\n", "src/jobs/j.py": "import acme_redis_pool\n"},
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


# ============================================================ R6-3: literal names


def test_a_hint_names_the_distribution_and_the_code_imports_the_module(tmp_path):
    """Fails on main: HOLDING."""
    v = verdict(
        tmp_path,
        "",
        {"src/c.py": "import dateutil\n"},
        raw_adr=hint_adr("forbid: [python-dateutil]"),
    )
    assert v.status == "VIOLATED", (v.status, v.rationale)


@pytest.mark.parametrize(
    ("hint", "files"),
    [
        ("attrs", {"src/c.py": "import attr\n"}),
        ("dateutil", {"requirements.txt": "python-dateutil\n"}),
        ("pyyaml", {"src/c.py": "import yaml\n"}),
        ("beautifulsoup4", {"src/c.py": "from bs4 import BeautifulSoup\n"}),
    ],
)
def test_distribution_and_module_names_are_one_package(tmp_path, hint, files):
    """Fails on main: HOLDING."""
    v = verdict(tmp_path, "", files, raw_adr=hint_adr(f"forbid: [{hint}]"))
    assert v.status == "VIOLATED", (v.status, v.rationale)


def test_the_binary_distribution_is_the_package(tmp_path):
    """Fails on main: HOLDING with the declaration shown as evidence."""
    v = verdict(
        tmp_path, "We will not use psycopg2.", {**CLEAN, "requirements.txt": "psycopg2-binary\n"}
    )
    assert v.status == "VIOLATED", (v.status, v.rationale)


def test_a_literal_next_to_a_package_named_after_it_is_unknown(tmp_path):
    v = verdict(
        tmp_path,
        "",
        {**CLEAN, "requirements.txt": "requests-oauthlib\n"},
        raw_adr=hint_adr("forbid: [requests]"),
    )
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert "requests-oauthlib" in v.rationale


# ============================================================ R6-4: infrastructure

INFRA_ONLY = [
    (
        "We will not use DynamoDB.",
        "infra/main.tf",
        'resource "aws_dynamodb_table" "t" {\n  name = "t"\n}\n',
    ),
    (
        "We will not use Redis.",
        "infra/main.tf",
        'resource "aws_elasticache_cluster" "c" {\n  engine = "redis"\n}\n',
    ),
    (
        "We will not use PostgreSQL.",
        "infra/main.tf",
        'resource "aws_db_instance" "d" {\n  engine = "postgres"\n}\n',
    ),
    (
        "We will not use Kafka.",
        "deploy/kafka.yaml",
        "apiVersion: kafka.strimzi.io/v1beta2\nkind: Kafka\nmetadata:\n  name: c\n",
    ),
    (
        "We will not use Kafka.",
        "chart/Chart.yaml",
        "apiVersion: v2\nname: app\ndependencies:\n  - name: kafka\n    version: 1.0.0\n",
    ),
    (
        "We will not use DynamoDB.",
        "cfn/stack.json",
        '{"Resources": {"T": {\n"Type": "AWS::DynamoDB::Table"\n}}}\n',
    ),
    (
        "We will not use Redis.",
        "chart/values.yaml",
        "cache:\n  image:\n    repository: bitnami/redis\n",
    ),
]


@pytest.mark.parametrize(("sentence", "path", "text"), INFRA_ONLY)
def test_a_technology_named_in_infrastructure_is_not_holding(tmp_path, sentence, path, text):
    """Fails on main: HOLDING, exit 0, no note."""
    v = verdict(tmp_path, sentence, {**CLEAN, path: text})
    assert v.status in ("UNKNOWN", "VIOLATED"), (v.status, v.rationale)
    if v.status == "UNKNOWN":
        assert path in v.rationale


def test_a_compose_image_default_is_the_image(tmp_path):
    """Fails on main: HOLDING."""
    v = verdict(
        tmp_path,
        "We will not use Kafka.",
        {
            **CLEAN,
            "docker-compose.yml": "services:\n  k:\n    image: ${KAFKA_IMAGE:-bitnami/kafka}\n",
        },
    )
    assert v.status == "VIOLATED", (v.status, v.rationale)


@pytest.mark.parametrize("image", ["postgis/postgis:16", "timescale/timescaledb:latest-pg16"])
def test_images_built_on_postgres_are_postgres(tmp_path, image):
    """Fails on main: HOLDING."""
    v = verdict(
        tmp_path,
        "We will not use PostgreSQL.",
        {**CLEAN, "docker-compose.yml": f"services:\n  db:\n    image: {image}\n"},
    )
    assert v.status == "VIOLATED", (v.status, v.rationale)


def test_a_library_name_in_a_yaml_file_is_not_a_deployment(tmp_path):
    """``requests:`` in a Kubernetes manifest is a resource request, not the library."""
    v = verdict(
        tmp_path,
        "We will not use requests.",
        {**CLEAN, "deploy/d.yaml": "resources:\n  requests:\n    cpu: 1\n"},
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_infrastructure_that_does_not_name_it_leaves_the_verdict(tmp_path):
    v = verdict(
        tmp_path,
        "We will not use Kafka.",
        {**CLEAN, "infra/main.tf": 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'},
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


# ============================================================ R6-5: only + generic client


def test_only_agrees_with_forbid_about_a_generic_client(tmp_path):
    """Fails on main: HOLDING "only postgresql used as datastore", no note."""
    v = verdict(
        tmp_path,
        "Only PostgreSQL may be used as a datastore.",
        {"src/c.py": "import psycopg2\nimport boto3\n"},
    )
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert "generic client" in v.rationale and "boto3" in v.rationale


def test_only_names_the_cache_and_search_engine_it_did_not_compare(tmp_path):
    """Fails on main: HOLDING with no note."""
    v = verdict(
        tmp_path,
        "Only PostgreSQL may be used as a datastore.",
        {"src/c.py": "import psycopg2\nimport redis\nimport elasticsearch\n"},
    )
    assert v.status == "HOLDING", (v.status, v.rationale)
    assert "redis (cache)" in v.rationale and "elasticsearch (search)" in v.rationale


def test_only_with_nothing_else_present_is_plain_holding(tmp_path):
    v = verdict(
        tmp_path, "Only PostgreSQL may be used as a datastore.", {"src/c.py": "import psycopg2\n"}
    )
    assert v.status == "HOLDING", (v.status, v.rationale)
    assert "not counted" not in v.rationale and "generic client" not in v.rationale


def test_only_still_reports_a_real_alternative_next_to_a_generic_client(tmp_path):
    v = verdict(
        tmp_path,
        "Only PostgreSQL may be used as a datastore.",
        {"src/c.py": "import psycopg2\nimport boto3\nimport pymongo\n"},
    )
    assert v.status == "VIOLATED", (v.status, v.rationale)


# ============================================================ R6-6: core.worktree


def _two_repos(tmp_path: Path) -> tuple[Path, Path]:
    clean = make(tmp_path, {ADR_PATH: adr("We will not use requests."), **CLEAN}, "clean")
    bad = make(
        tmp_path,
        {ADR_PATH: adr("We will not use requests."), "src/c.py": "import requests\n"},
        "bad",
    )
    return clean, bad


def test_core_worktree_cannot_send_the_scan_elsewhere(tmp_path):
    """Fails on main: HOLDING, exit 0, reading the other directory."""
    clean, bad = _two_repos(tmp_path)
    git(bad, "config", "core.worktree", str(clean))
    res = runner.invoke(
        app, ["scan", str(bad), "--mode", "offline", "--out", str(tmp_path / "out")]
    )
    assert res.exit_code == 2, res.output
    assert "core.worktree" in res.output and "Traceback" not in res.output
    assert "HOLDING" not in res.output


def test_core_worktree_to_a_directory_that_is_no_repository_is_a_clean_error(tmp_path):
    """Fails on main: traceback (NotAGitRepoError), exit 1."""
    _, bad = _two_repos(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    git(bad, "config", "core.worktree", str(elsewhere))
    res = runner.invoke(
        app, ["scan", str(bad), "--mode", "offline", "--out", str(tmp_path / "out")]
    )
    assert res.exit_code == 2, res.output
    assert res.exception is None or isinstance(res.exception, SystemExit)


def test_repo_root_refuses_a_redirected_work_tree(tmp_path):
    clean, bad = _two_repos(tmp_path)
    git(bad, "config", "core.worktree", str(clean))
    with pytest.raises(dwgit.GitError, match=r"core\.worktree"):
        dwgit.repo_root(bad)


def test_a_normal_repository_and_its_subdirectory_still_resolve(tmp_path):
    clean, _ = _two_repos(tmp_path)
    assert dwgit.repo_root(clean) == clean.resolve()
    assert dwgit.repo_root(clean / "src") == clean.resolve()


# ============================================================ R6-7: the second rule


@pytest.mark.parametrize(
    "sentence",
    [
        "We will not use Flask. Nor will we use requests.",
        "We will not use Flask; requests is also forbidden.",
        "We will not use Flask, nor will we use requests.",
        "We will not use Flask. We also will not use requests.",
        "We will not use Flask. requests is forbidden too.",
        "We will not use Flask. Neither will we use requests.",
    ],
)
def test_the_second_rule_is_read_and_judged(tmp_path, sentence):
    """Fails on main: one claim (Flask), HOLDING, exit 0, with requests imported."""
    vs = verdicts(tmp_path, sentence, {"src/c.py": "import requests\n"})
    assert sorted(v.status for v in vs) == ["HOLDING", "VIOLATED"], [
        (v.status, v.rationale) for v in vs
    ]


@pytest.mark.parametrize(
    ("sentence", "kind", "term"),
    [
        ("Nor will we use requests.", "forbid", "requests"),
        ("Nor may services import requests.", "forbid", "requests"),
        ("requests is likewise banned.", "forbid", "requests"),
        ("Services must not use Redis either.", "forbid", "Redis"),
    ],
)
def test_additive_words_do_not_hide_a_rule(sentence, kind, term):
    (m,) = match_sentence(sentence)
    assert m.kind == kind and term in m.rule[kind]


@pytest.mark.parametrize(
    "sentence",
    [
        "Neither option is good.",
        "Redis is also used by the billing team.",
        "We may also use Redis.",
        "Nor is this a problem for us.",
    ],
)
def test_additive_words_do_not_invent_a_rule(sentence):
    assert match_sentence(sentence) == []


# ============================================================ R6-8: unread declarations


@pytest.mark.parametrize(
    "path",
    [
        "reqs.txt",
        "requirements.prod",
        "requirements/prod/base.txt",
        "deps/reqs.pip",
        "reqs-prod.txt",
    ],
)
def test_requirement_files_by_other_names_are_read(tmp_path, path):
    """Fails on main: HOLDING, no note."""
    assert matches_requirements(path)
    v = verdict(tmp_path, "We will not use requests.", {**CLEAN, path: "requests==2.31\n"})
    assert v.status == "VIOLATED", (v.status, v.rationale)


@pytest.mark.parametrize(
    "path", ["requirements.md", "docs/requirements.rst", "notes.txt", "requirements.py"]
)
def test_documents_are_not_requirement_files(path):
    assert not matches_requirements(path)


@pytest.mark.parametrize(
    "line",
    [
        "./wheels/requests-2.31.0-py3-none-any.whl",
        "https://files.example.org/packages/requests-2.31.0.tar.gz",
        "-e git+https://github.com/psf/requests.git#egg=requests",
    ],
)
def test_a_requirement_given_as_an_archive_is_named(tmp_path, line):
    """Fails on main (the archives): HOLDING, no note."""
    res = parse_manifest("requirements.txt", line + "\n")
    assert [d.package for d in res.refs] == ["requests"], res
    v = verdict(tmp_path, "We will not use requests.", {**CLEAN, "requirements.txt": line + "\n"})
    assert v.status == "VIOLATED", (v.status, v.rationale)


@pytest.mark.parametrize(
    "line",
    [
        "git+https://github.com/psf/requests.git",
        "git+https://github.com/psf/requests.git@v2.31.0",
        "-e git+https://github.com/psf/requests.git",
    ],
)
def test_a_repository_requirement_does_not_say_what_it_installs(tmp_path, line):
    """Fails on main: HOLDING, no note. The repository's name is not the package's name
    (review of PR 58), so it is not a finding; it is named, and it keeps the claim open."""
    res = parse_manifest("requirements.txt", line + "\n")
    assert res.refs == [] and "line 1 installs from a repository" in res.unread[0]
    v = verdict(tmp_path, "We will not use requests.", {**CLEAN, "requirements.txt": line + "\n"})
    assert v.status == "UNKNOWN" and "requirements.txt:1" in v.rationale, (v.status, v.rationale)
    sub = tmp_path / "b"
    sub.mkdir()
    v2 = verdict(sub, "We will not use flask.", {**CLEAN, "requirements.txt": line + "\n"})
    assert v2.status == "HOLDING" and "installs from a repository" in v2.rationale


def test_a_password_in_an_archive_requirement_is_not_repeated():
    res = parse_manifest(
        "requirements.txt",
        "https://user:s3cr3tpassw0rd@files.example.org/p/requests-2.31.0.tar.gz\n",
    )
    (d,) = res.refs
    assert d.package == "requests" and "s3cr3tpassw0rd" not in (d.version_spec or "")


def test_an_include_of_a_missing_file_is_named(tmp_path):
    """Fails on main: HOLDING, no note."""
    v = verdict(
        tmp_path,
        "We will not use requests.",
        {**CLEAN, "requirements.txt": "-r requirements/base.txt\nflask\n"},
    )
    assert v.status == "HOLDING", (v.status, v.rationale)
    assert "includes missing requirements/base.txt" in v.rationale


# (file, content): the forbidden package is named where the rules do not read.
NAMED_WHERE_NOT_READ = [
    ("Makefile", "dev:\n\tpip install requests\n"),
    ("scripts/setup.sh", "#!/bin/sh\npip3 install --upgrade requests\n"),
    (".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - run: pip install requests\n"),
    ("Dockerfile", 'FROM python:3.12\nRUN ["pip", "install", "requests"]\n'),
    ("Dockerfile", "FROM continuumio/miniconda3\nRUN conda install -y requests\n"),
    (
        "noxfile.py",
        'import nox\n\n@nox.session\ndef t(session):\n    session.install("requests")\n',
    ),
    ("pixi.toml", '[dependencies]\nrequests = "*"\n'),
    ("conda.yaml", "dependencies:\n  - requests\n"),
    (
        "pyproject.toml",
        '[project]\nname = "a"\nversion = "1"\n\n[tool.uv.sources]\n'
        'requests = { git = "https://example.org/r" }\n',
    ),
    ("paket.dependencies", "source https://api.nuget.org/v3/index.json\nnuget requests\n"),
    ("bower.json", '{"dependencies": {\n"requests": "1.0"\n}}\n'),
    ("deno.json", '{"imports": {\n"r": "npm:requests@1"\n}}\n'),
]


@pytest.mark.parametrize(("path", "text"), NAMED_WHERE_NOT_READ)
def test_a_package_named_in_an_unread_declaration_is_unknown(tmp_path, path, text):
    """Fails on main: HOLDING, most rows without a note."""
    v = verdict(tmp_path, "We will not use requests.", {**CLEAN, path: text})
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert path in v.rationale and "its absence is not shown" in v.rationale


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("Makefile", "dev:\n\tpip install flask\n"),
        ("Dockerfile", "FROM python:3.12\nRUN pip3 install -r reqs.pip.lock\n"),
        ("pixi.toml", '[dependencies]\nflask = "*"\n'),
        ("deno.json", '{"imports": {\n"x": "npm:left-pad@1"\n}}\n'),
    ],
)
def test_an_unread_declaration_without_the_name_holds_with_a_note(tmp_path, path, text):
    """Fails on main (Makefile, pixi.toml, deno.json): HOLDING with no note."""
    v = verdict(tmp_path, "We will not use requests.", {**CLEAN, path: text})
    assert v.status == "HOLDING", (v.status, v.rationale)
    assert path in v.rationale, v.rationale


def test_install_commands_that_name_nothing_add_no_note(tmp_path):
    v = verdict(
        tmp_path,
        "We will not use requests.",
        {
            **CLEAN,
            "requirements.txt": "flask\n",
            "Makefile": (
                "dev:\n\tpip install -e . && pip install -r requirements.txt\n\tnpm install\n"
            ),
        },
    )
    assert v.status == "HOLDING", (v.status, v.rationale)
    assert "Makefile" not in v.rationale


@pytest.mark.parametrize(
    "name", ["pixi.toml", "conda.yaml", "bower.json", "paket.dependencies", "pylock.toml"]
)
def test_more_files_are_known_as_unread(name):
    assert unread_dependency_file(name) is not None


def test_an_npm_dependency_taken_from_a_repository_keeps_the_claim_open(tmp_path):
    """Fails on main: HOLDING, no note. The repository's name is not evidence of the
    package inside it (review of PR 58): UNKNOWN, not VIOLATED."""
    pkg = '{"dependencies": {\n"u": "github:lodash/lodash#4.17.21"\n}}\n'
    res = parse_manifest("package.json", pkg)
    assert [d.package for d in res.refs] == ["u"] and res.unread == ["taken from a repository: u"]
    v = verdict(tmp_path, "We will not use lodash.", {**CLEAN, "package.json": pkg})
    assert v.status == "UNKNOWN" and "package.json:2" in v.rationale, (v.status, v.rationale)


def test_a_same_named_package_of_another_ecosystem_is_not_a_helper(tmp_path):
    """Review of PR 58: the npm package `requests` is not the Python library (L-040)."""
    v = verdict(
        tmp_path,
        "We will not use requests.",
        {
            "src/a.js": "const r = require('requests');\n",
            "package.json": '{"dependencies": {\n"requests": "1"\n}}\n',
        },
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_only_timescaledb_with_its_postgres_client_is_not_a_violation(tmp_path):
    """Review of PR 58: psycopg2 reaches the allowed TimescaleDB; it is no alternative."""
    v = verdict(
        tmp_path,
        "Only TimescaleDB may be used as a datastore.",
        {
            "src/c.py": "import psycopg2\n",
            "docker-compose.yml": "services:\n  db:\n    image: timescale/timescaledb:pg16\n",
        },
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_a_go_replace_target_is_a_dependency(tmp_path):
    """Fails on main: HOLDING."""
    gomod = (
        "module example.com/m\n\ngo 1.22\n\nrequire example.com/x v1.0.0\n\n"
        "replace example.com/x => github.com/gin-gonic/gin v1.9.0\n"
    )
    res = parse_manifest("go.mod", gomod)
    assert "github.com/gin-gonic/gin" in [d.package for d in res.refs]
    v = verdict(tmp_path, "We will not use Gin.", {**CLEAN, "go.mod": gomod})
    assert v.status == "VIOLATED", (v.status, v.rationale)


def test_a_go_replace_with_a_local_path_adds_nothing():
    res = parse_manifest(
        "go.mod", "module example.com/m\n\ngo 1.22\n\nreplace example.com/x => ../x\n"
    )
    assert res.refs == []


def test_a_comment_in_an_infrastructure_file_names_nothing(tmp_path):
    """The seeded benchmark's cloudbase ADR-0011: a comment about a removed image."""
    v = verdict(
        tmp_path,
        "",
        {
            **CLEAN,
            "docker-compose.yml": (
                "services:\n  # mysql image removed from staging in March\n"
                "  search:\n    image: nginx\n"
            ),
        },
        raw_adr=hint_adr("forbid: [mysql]"),
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_a_commented_install_line_names_nothing(tmp_path):
    v = verdict(
        tmp_path,
        "We will not use requests.",
        {**CLEAN, "Makefile": "dev:\n\t# pip install requests\n\techo ok\n"},
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_only_with_a_dev_only_alternative_stays_drifting_next_to_a_generic_client(tmp_path):
    """The seeded benchmark's datahub ADR-0002."""
    v = verdict(
        tmp_path,
        "PostgreSQL is the only datastore.",
        {
            "src/c.py": "import psycopg2\nimport boto3\n",
            "tests/test_db.py": "import pymysql\n",
        },
    )
    assert v.status == "DRIFTING", (v.status, v.rationale)


def test_a_go_replace_of_a_module_nobody_requires_adds_nothing(tmp_path):
    """Review of PR 58: an unused replacement never enters the build."""
    gomod = (
        "module example.com/m\n\ngo 1.22\n\n"
        "replace example.com/unused => github.com/gin-gonic/gin v1.9.0\n"
    )
    assert parse_manifest("go.mod", gomod).refs == []
    v = verdict(tmp_path, "We will not use Gin.", {**CLEAN, "go.mod": gomod})
    assert v.status != "VIOLATED", (v.status, v.rationale)


def test_mentions_outside_the_scope_do_not_hide_the_one_inside(tmp_path):
    """Review of PR 58: the index kept the first three lines per word, whatever the file."""
    files = {f"ops/{i}.yaml": "cache:\n  engine: redis\n" for i in range(4)}
    v = verdict(
        tmp_path,
        "The api module must not use Redis.",
        {**files, "src/api/a.py": "import os\n", "src/api/deploy.yaml": "engine: redis\n"},
    )
    assert v.status == "UNKNOWN" and "src/api/deploy.yaml" in v.rationale, (v.status, v.rationale)


def test_a_comment_does_not_complete_a_two_word_name(tmp_path):
    """Review of PR 58: the phrase lookup read lines the index had skipped as comments."""
    v = verdict(
        tmp_path,
        "We will not use SQL Server.",
        {**CLEAN, "deploy/config.yaml": "sql: enabled\n# SQL Server was removed\n"},
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_a_hosted_service_named_in_terraform_is_not_holding(tmp_path):
    """Review of PR 58: Google Pub/Sub has no image or provider pattern of its own."""
    v = verdict(
        tmp_path,
        "We will not use Google Pub/Sub.",
        {**CLEAN, "infra/main.tf": 'resource "google_pubsub_topic" "t" {\n  name = "t"\n}\n'},
    )
    assert v.status == "UNKNOWN" and "infra/main.tf:1" in v.rationale, (v.status, v.rationale)


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("https://example.org/redis-2fa-1.0.tar.gz", "redis-2fa"),
        ("./dist/my_pkg-1.0-py3-none-any.whl", "my_pkg"),
        ("./dist/requests-2.31.0.zip", "requests"),
        ("./dist/notes.zip", None),
    ],
)
def test_an_archive_name_is_split_at_the_version(line, name):
    """Review of PR 58: ``redis-2fa-1.0.tar.gz`` is ``redis-2fa``, not ``redis``."""
    refs = parse_manifest("requirements.txt", line + "\n").refs
    assert [d.package for d in refs] == ([name] if name else [])


def test_preact_is_not_react_and_rhea_is_not_proof_of_rabbitmq(tmp_path):
    """Review of PR 58."""
    react = catalog.resolve("React").technologies[0]
    assert not catalog.name_matches(react, "npm", ["preact"])
    v = verdict(
        tmp_path,
        "We will not use RabbitMQ.",
        {**CLEAN, "package.json": '{"dependencies": {\n"rhea": "^3"\n}}\n'},
    )
    assert v.status == "UNKNOWN" and "generic client" in v.rationale, (v.status, v.rationale)


def test_review_ruamel_yaml_is_its_own_module_not_the_shared_namespace():
    """``ruamel`` is a namespace shared by several packages: another one is not ruamel.yaml."""
    tech = catalog.literal_technology("ruamel.yaml")
    assert catalog.name_matches(tech, "py", ["ruamel.yaml"])
    assert catalog.name_matches(tech, "py", ["ruamel.yaml.comments"])
    assert not catalog.name_matches(tech, "py", ["ruamel.std.zipfile"])
    assert not catalog.name_matches(tech, "py", ["ruamel"])


def test_a_go_replace_of_an_indirect_requirement_stays_indirect(tmp_path):
    """Review of PR 58: the target stands in for the requirement, with its scope."""
    gomod = (
        "module example.com/m\n\ngo 1.22\n\nrequire example.com/x v1.0.0 // indirect\n\n"
        "replace example.com/x => github.com/gin-gonic/gin v1.9.0\n"
    )
    refs = parse_manifest("go.mod", gomod).refs
    assert [(d.package, d.scope) for d in refs] == [
        ("example.com/x", "indirect"),
        ("github.com/gin-gonic/gin", "indirect"),
    ]
    plain = parse_manifest("go.mod", gomod.replace(" // indirect", "")).refs
    assert plain[-1].scope == "replace"
    v = verdict(tmp_path, "We will not use Gin.", {**CLEAN, "go.mod": gomod})
    assert v.status != "VIOLATED", (v.status, v.rationale)


def test_a_minio_client_does_not_prove_amazon_s3(tmp_path):
    """Review of PR 58: it speaks the S3 protocol to any compatible store."""
    v = verdict(
        tmp_path,
        "We will not use Amazon S3.",
        {"requirements.txt": "minio\n", "src/c.py": "from minio import Minio\n"},
    )
    assert v.status == "UNKNOWN", (v.status, v.rationale)


def test_a_go_replace_of_another_version_is_weak_evidence(tmp_path):
    """Review of PR 58: ``replace x v1.1.0 => y`` applies to that version of x only.

    go.mod names the least version, which another module can raise, so the target
    is kept as weak (indirect) evidence: neither VIOLATED nor HOLDING.
    """
    gomod = (
        "module example.com/m\n\ngo 1.22\n\nrequire example.com/x v1.0.0\n\n"
        "replace example.com/x v1.1.0 => github.com/gin-gonic/gin v1.9.0\n"
    )
    assert parse_manifest("go.mod", gomod).refs[-1].scope == "indirect"
    same = parse_manifest("go.mod", gomod.replace("v1.1.0", "v1.0.0")).refs
    assert (same[-1].package, same[-1].scope) == ("github.com/gin-gonic/gin", "replace")
    v = verdict(tmp_path, "We will not use Gin.", {**CLEAN, "go.mod": gomod})
    assert v.status not in ("VIOLATED", "HOLDING"), (v.status, v.rationale)


def test_nor_must_we_is_not_read_as_a_prohibition():
    """Review of PR 58: it continues "we are not required to", it forbids nothing."""
    from driftwarden.claims.rules import match_sentence

    found = match_sentence("We are not required to use Flask; nor must we use requests.")
    assert not [m for m in found if "requests" in str(m).lower()], found
    assert match_sentence("Nor will we use requests.")


def test_a_go_replace_of_the_exact_version_comes_before_the_one_for_all_versions(tmp_path):
    """Review of PR 58: the versioned replacement wins; the other stays weak evidence."""
    gomod = (
        "module example.com/m\n\ngo 1.22\n\nrequire example.com/x v1.0.0\n\n"
        "replace example.com/x => github.com/gin-gonic/gin v1.9.0\n"
        "replace example.com/x v1.0.0 => example.com/safe v1.0.0\n"
    )
    scopes = {d.package: d.scope for d in parse_manifest("go.mod", gomod).refs}
    assert scopes["example.com/safe"] == "replace"
    assert scopes["github.com/gin-gonic/gin"] == "indirect"
    v = verdict(tmp_path, "We will not use Gin.", {**CLEAN, "go.mod": gomod})
    assert v.status != "VIOLATED", (v.status, v.rationale)


def sub(base: Path, name: str) -> Path:
    (base / name).mkdir()
    return base / name


def test_a_read_line_of_a_partly_read_manifest_is_not_a_mention(tmp_path):
    """Review of PR 58: the npm package ``requests`` next to an unread repository
    dependency is judged as an npm dependency, not as a mention of the Python library."""
    pkg = (
        '{\n  "dependencies": {\n    "requests": "^1.0.0",\n'
        '    "u": "github:acme/unrelated"\n  }\n}\n'
    )
    v = verdict(tmp_path, "We will not use requests.", {**CLEAN, "package.json": pkg})
    plain = verdict(
        sub(tmp_path, "b"),
        "We will not use requests.",
        {**CLEAN, "package.json": pkg.replace(',\n    "u": "github:acme/unrelated"', "")},
    )
    assert v.status == plain.status, (v.status, v.rationale, plain.status)
    named = verdict(
        sub(tmp_path, "c"),
        "We will not use Redis.",
        {**CLEAN, "package.json": '{"dependencies": {"u": "github:acme/redis-fork"}}\n'},
    )
    assert named.status == "UNKNOWN", (named.status, named.rationale)


def test_a_fourth_repository_dependency_is_still_a_mention(tmp_path):
    """Review of PR 58: the unread note shows three names; the fourth is unread too."""
    pkg = (
        '{"dependencies": {\n"a": "github:x/a",\n"b": "github:x/b",\n"c": "github:x/c",\n'
        '"u": "github:lodash/lodash"\n}}\n'
    )
    v = verdict(tmp_path, "We will not use lodash.", {**CLEAN, "package.json": pkg})
    assert v.status == "UNKNOWN" and "package.json:5" in v.rationale, (v.status, v.rationale)


def test_a_shared_module_does_not_say_which_distribution(tmp_path):
    """Review of PR 58: ``import psycopg2`` comes from psycopg2 or psycopg2-binary."""
    rule = hint_adr("forbid: [psycopg2-binary]")
    code = {"src/c.py": "import psycopg2\n"}
    source = verdict(
        sub(tmp_path, "a"), "", {**code, "requirements.txt": "psycopg2\n"}, raw_adr=rule
    )
    assert source.status == "UNKNOWN", (source.status, source.rationale)
    binary = verdict(
        sub(tmp_path, "b"), "", {**code, "requirements.txt": "psycopg2-binary\n"}, raw_adr=rule
    )
    assert binary.status == "VIOLATED", (binary.status, binary.rationale)


def test_a_repository_dependency_on_a_shared_line_is_still_a_mention(tmp_path):
    """Review of PR 58: a compact package.json holds read and unread entries on one line."""
    pkg = '{"dependencies":{"safe":"1.0.0","u":"github:lodash/lodash"}}\n'
    v = verdict(tmp_path, "We will not use lodash.", {**CLEAN, "package.json": pkg})
    assert v.status == "UNKNOWN", (v.status, v.rationale)


def test_a_local_go_replace_of_the_exact_version_also_comes_first(tmp_path):
    """Review of PR 58: ``replace x v1.0.0 => ../safe`` adds nothing and still wins."""
    gomod = (
        "module example.com/m\n\ngo 1.22\n\nrequire example.com/x v1.0.0\n\n"
        "replace example.com/x => github.com/gin-gonic/gin v1.9.0\n"
        "replace example.com/x v1.0.0 => ../safe\n"
    )
    scopes = {d.package: d.scope for d in parse_manifest("go.mod", gomod).refs}
    assert scopes == {"example.com/x": None, "github.com/gin-gonic/gin": "indirect"}
    v = verdict(tmp_path, "We will not use Gin.", {**CLEAN, "go.mod": gomod})
    assert v.status != "VIOLATED", (v.status, v.rationale)
