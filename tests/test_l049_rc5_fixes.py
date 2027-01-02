"""L-049: the Sev-1 and the eight Sev-2 findings of black-box round 5 (main @ff7e571).

* N-1 (Sev-1): an ADR names a technology by a word the tool cannot connect to the
  package that is imported ("We will not use PyTorch." with ``import torch``): the word
  was matched literally, nothing was called ``pytorch``, and the claim was a verified
  HOLDING with exit 0.
* N-2: committed source under a nested ``build/`` (``dist/``, ``venv/``) directory was
  excluded without a word.
* N-3: code in a git submodule was not scanned and the verdict did not say so.
* N-4: "We will use X." was HOLDING when X is only in test code or a dev manifest.
* N-5: dependencies declared where the tool does not read (an ``-r`` include with a
  non-standard name, a dynamic ``pyproject.toml`` list, ``tox.ini``, ``RUN pip install``,
  ``build.sbt``, an npm alias) were neither read nor named.
* N-6: a sentence that reports a past or quoted rule was judged as a current rule.
* N-7: a boundary path with a wildcard gave a false VIOLATED citing an allowed file.
* N-8: a UTF-16 ``pyproject.toml`` ended the scan with a traceback and exit 1.
* N-9: a ``refs/replace`` entry of the scanned repository could hide a violation at HEAD.

Each test marked "fails on main" fails on main @ff7e571. Offline only: no network, no key.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent))

from conftest import git  # noqa: E402
from driftwarden import git as dwgit  # noqa: E402
from driftwarden.claims.rules import extract_rule_claims  # noqa: E402
from driftwarden.cli import app  # noqa: E402
from driftwarden.config import Config, ConfigError, load_config  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.index.manifests import parse_manifest, unread_dependency_file  # noqa: E402
from driftwarden.judge import catalog  # noqa: E402
from driftwarden.judge.evidence import (  # noqa: E402
    collect_evidence,
    has_wildcard,
    load_snapshot,
    scope_note,
)
from driftwarden.judge.judge import Judge  # noqa: E402
from driftwarden.llm import OfflineProvider, RetryPolicy  # noqa: E402
from driftwarden.models import WORKTREE, Claim, Decision, Provenance  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402
from driftwarden.report.model import Report  # noqa: E402

runner = CliRunner()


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
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-q", "-m", "initial")
    return repo


def adr(sentence: str) -> str:
    return f"# 1. Decision\n\n## Status\n\nAccepted\n\n## Decision\n\n{sentence}\n"


ADR_PATH = "docs/adr/0001-d.md"


def scan(repo: Path, tmp_path: Path) -> Report:
    return run_scan(repo, config=Config(), mode="offline", ledger=Ledger(tmp_path / "ledger"))


def only_verdict(report: Report):
    (c,) = report.claims
    return c.verdict


def verdict_for(tmp_path: Path, sentence: str, files: dict[str, str | bytes]):
    repo = make(tmp_path, {ADR_PATH: adr(sentence), **files})
    report = scan(repo, tmp_path)
    return only_verdict(report), report


def cli_scan(repo: Path, tmp_path: Path, *extra: str):
    return runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--out", str(tmp_path / "out"), *extra]
    )


JAVA = "src/main/java/a/A.java"


def java(imp: str) -> str:
    return f"package a;\nimport {imp};\nclass A {{}}\n"


# ============================================================ N-1: names and packages

# (ADR sentence, file, content): the product name differs from the import / package name.
# Every row was HOLDING, exit 0, on main @ff7e571.
NAMED_DIFFERENTLY = [
    ("We will not use PyTorch.", "src/model.py", "import torch\n"),
    ("We will not use Oracle.", "src/db.py", "import oracledb\n"),
    ("We will not use Oracle.", "src/db.py", "import cx_Oracle\n"),
    ("We will not use Jackson.", JAVA, java("com.fasterxml.jackson.databind.ObjectMapper")),
    ("We will not use Gson.", JAVA, java("com.google.gson.Gson")),
    ("We will not use Guava.", JAVA, java("com.google.common.collect.ImmutableList")),
    ("We will not use JPA.", JAVA, java("jakarta.persistence.Entity")),
    (
        "We will not use MongoDB.",
        JAVA,
        java("org.springframework.data.mongodb.core.MongoTemplate"),
    ),
    (
        "We will not use Redis.",
        JAVA,
        java("org.springframework.data.redis.core.RedisTemplate"),
    ),
    ("We will not use Kafka.", JAVA, java("org.springframework.kafka.core.KafkaTemplate")),
    (
        "We will not use RabbitMQ.",
        JAVA,
        java("org.springframework.amqp.rabbit.core.RabbitTemplate"),
    ),
    ("We will not use OpenCV.", "src/img.py", "import cv2\n"),
    ("We will not use BeautifulSoup.", "src/scrape.py", "from bs4 import BeautifulSoup\n"),
    ("We will not use PyJWT.", "src/auth.py", "import jwt\n"),
    ("We will not use Protobuf.", "src/wire.py", "from google.protobuf import message\n"),
    ("We will not use MariaDB.", "src/db.py", "import mariadb\n"),
    ("We will not use MSSQL.", "src/db.py", "import pymssql\n"),
    ("We will not use SQL Server.", "src/db.py", "import pymssql\n"),
    ("We will not use ClickHouse.", "src/db.py", "from clickhouse_driver import Client\n"),
    ("We will not use InfluxDB.", "src/db.py", "from influxdb_client import InfluxDBClient\n"),
    ("We will not use Firestore.", "src/db.py", "from google.cloud import firestore\n"),
    ("We will not use BigQuery.", "src/db.py", "from google.cloud import bigquery\n"),
    ("We will not use Pillow.", "src/img.py", "from PIL import Image\n"),
    ("We will not use PyYAML.", "src/cfg.py", "import yaml\n"),
    ("We will not use scikit-learn.", "src/ml.py", "from sklearn import svm\n"),
    ("We will not use Next.js.", "src/app.js", "import next from 'next';\n"),
    ("We will not use Moment.js.", "src/app.js", "import moment from 'moment';\n"),
]


@pytest.mark.parametrize(
    ("sentence", "path", "content"),
    NAMED_DIFFERENTLY,
    ids=[f"{s.split()[-1].rstrip('.')}-{c.split()[1][:24]}" for s, _p, c in NAMED_DIFFERENTLY],
)
def test_a_forbidden_name_is_found_under_its_package_name(tmp_path, sentence, path, content):
    """Fails on main: HOLDING "no forbidden technology found"."""
    v, report = verdict_for(tmp_path, sentence, {path: content})
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED", (v.status, v.rationale)
    assert [e.ref.path for e in v.evidence] == [path]
    assert report.summary.exit_code == 1


def test_a_pom_starter_counts_for_the_technology_it_pulls_in(tmp_path):
    """Fails on main: the report's Spring Data MongoDB case, manifest side."""
    pom = (
        "<project><dependencies><dependency>\n"
        "<groupId>org.springframework.boot</groupId>\n"
        "<artifactId>spring-boot-starter-data-mongodb</artifactId>\n"
        "</dependency></dependencies></project>\n"
    )
    v, _ = verdict_for(tmp_path, "We will not use MongoDB.", {"pom.xml": pom})
    assert v.status == "VIOLATED", v.rationale
    assert v.evidence[0].ref.path == "pom.xml"


@pytest.mark.parametrize(
    ("sentence", "content"),
    [
        ("We will not use Frobnicate.", "import frob\n"),
        ("We will not use Frobnicate.", "import os\n"),
        ("We will not use Chart.js.", "import os\n"),
        ("We do not use Frobnicate.", "import frob\n"),
    ],
)
def test_a_name_nobody_can_map_is_unknown_not_holding(tmp_path, sentence, content):
    """Fails on main: a one-word name the catalog does not know was matched literally,
    nothing had that name, and the claim was a verified HOLDING."""
    v, report = verdict_for(tmp_path, sentence, {"src/m.py": content})
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert "cannot map" in v.rationale and "proves nothing" in v.rationale
    assert v.grounding == "VERIFIED"
    assert report.summary.exit_code == 0
    assert not [c for c in report.claims if c.verdict.status == "HOLDING"]


def test_a_literal_name_that_is_in_the_code_is_still_a_finding(tmp_path):
    """Not over-blocked: the word is the import name, so the literal match decides."""
    v, _ = verdict_for(tmp_path, "We will not use Frobnicate.", {"src/m.py": "import frobnicate\n"})
    assert v.status == "VIOLATED", v.rationale
    v, _ = verdict_for(
        tmp_path / "b" if (tmp_path / "b").mkdir() is None else tmp_path,
        "We will not use Chart.js.",
        {"src/a.js": "import Chart from 'chart.js';\n"},
    )
    assert v.status == "VIOLATED", v.rationale


@pytest.mark.parametrize(
    ("sentence", "content"),
    [
        ("We will not use boto3.", "import os\n"),  # a package name the catalog spells out
        ("We will not use psycopg2.", "import os\n"),
        ("We will not use requests.", "import os\n"),  # a catalog technology
        ("We will not use PyTorch.", "import os\n"),  # known now: absence is evidence
        ("We will not use Oracle.", "import os\n"),
    ],
)
def test_absence_of_a_known_name_is_still_holding(tmp_path, sentence, content):
    """Not over-blocked: HOLDING stays where the tool knows what the name is called."""
    v, report = verdict_for(tmp_path, sentence, {"src/m.py": content})
    assert v.status == "HOLDING", (v.status, v.rationale)
    assert report.summary.exit_code == 0


def test_a_known_literal_elsewhere_in_the_repo_keeps_a_scoped_absence_decidable(tmp_path):
    """The name is a real package (a manifest declares it), so "not in src/" is a fact."""
    v, _ = verdict_for(
        tmp_path,
        "We will not use frobnicate.",
        {"src/m.py": "import os\n", "requirements-dev.txt": "frobnicate==1\n"},
    )
    assert v.status == "DRIFTING", (v.status, v.rationale)  # dev scope only, and found


def test_known_package_reads_the_catalog_patterns():
    assert catalog.known_package("boto3") and catalog.known_package("Psycopg2")
    assert catalog.known_package("kafka_python")  # PEP 503: kafka-python
    assert not catalog.known_package("pytorch")  # an alias, not a package name
    assert not catalog.known_package("frobnicate")
    assert catalog.resolve("PyTorch").technologies[0].id == "pytorch"
    assert catalog.resolve("SQL Server").technologies[0].id == "mssql"


def test_a_front_matter_hint_names_packages_so_its_absence_is_holding(tmp_path):
    """Not over-blocked: a hint is the team's machine-readable rule, written as the
    package name. The same word in prose is only a guess."""
    hinted = (
        "---\nstatus: accepted\ndriftwarden:\n  forbid: [frobnicate]\n---\n\n# 1. No frob\n\n"
        "## Decision\n\nWe keep the frob out.\n"
    )
    repo = make(tmp_path, {ADR_PATH: hinted, "src/m.py": "import os\n"})
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert report.claims[0].claim.origin == "hint"
    assert v.status == "HOLDING", (v.status, v.rationale)
    assert catalog.known_package("jedis")  # the artifact of maven:redis.clients:jedis


@pytest.mark.parametrize("name", ["DynamoDB", "S3", "SQS"])
def test_a_service_behind_a_generic_client_is_unknown_when_the_client_is_there(tmp_path, name):
    """Fails on main ("the usual Python clients"): boto3 reaches every AWS service, so
    "no DynamoDB package found" proves nothing once boto3 is imported."""
    v, report = verdict_for(tmp_path, f"We will not use {name}.", {"src/m.py": "import boto3\n"})
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert "generic client" in v.rationale and "boto3" in v.rationale
    assert report.summary.exit_code == 0
    d = tmp_path / "clean"
    d.mkdir()
    v, _ = verdict_for(d, f"We will not use {name}.", {"src/m.py": "import os\n"})
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_a_required_name_nobody_can_map_is_unknown(tmp_path):
    v, _ = verdict_for(tmp_path, "We will use Frobnicate.", {"src/m.py": "import frob\n"})
    assert v.status == "UNKNOWN" and "cannot map" in v.rationale, (v.status, v.rationale)


def test_a_boundary_target_nobody_can_map_is_unknown(tmp_path):
    """Fails on main: HOLDING "target not imported anywhere"."""
    v, _ = verdict_for(
        tmp_path, "Frobnicate is only allowed in `src/ml/`.", {"src/ml/m.py": "import frob\n"}
    )
    assert v.status == "UNKNOWN" and "cannot map" in v.rationale, (v.status, v.rationale)


ONLY_PG = "Only PostgreSQL may be used as a datastore."


@pytest.mark.parametrize(
    "module",
    [
        "oracledb",
        "pymssql",
        "mariadb",
        "clickhouse_driver",
        "duckdb",
        "neo4j",
        "snowflake.connector",
        "couchbase",
        "tinydb",
    ],
)
def test_only_postgresql_sees_the_other_datastores(tmp_path, module):
    """Fails on main: "only postgresql used as datastore" next to each of these."""
    v, report = verdict_for(tmp_path, ONLY_PG, {"src/db.py": f"import psycopg2\nimport {module}\n"})
    assert v.status == "VIOLATED", (v.status, v.rationale)
    assert [e.ref.line_start for e in v.evidence] == [2]
    assert report.summary.exit_code == 1


def test_only_names_the_packages_it_could_not_classify(tmp_path):
    """Fails on main: the HOLDING said nothing about packages outside the catalog."""
    v, _ = verdict_for(
        tmp_path,
        ONLY_PG,
        {
            "src/db.py": "import psycopg2\nimport leveldb\nimport flask\nimport os\n",
            "requirements.txt": "psycopg2\nplyvel==1.5\n",
        },
    )
    assert v.status == "HOLDING", (v.status, v.rationale)
    assert "2 package(s) the catalog does not know were not classified as datastore" in v.rationale
    assert "leveldb" in v.rationale and "plyvel" in v.rationale
    assert "flask" not in v.rationale.split("not classified")[1]  # known: a web framework
    assert " os" not in v.rationale.split("not classified")[1]  # the standard library


def test_only_has_no_such_note_when_everything_is_known(tmp_path):
    v, _ = verdict_for(tmp_path, ONLY_PG, {"src/db.py": "import psycopg2\nimport flask\n"})
    assert v.status == "HOLDING" and "not classified" not in v.rationale, v.rationale


# -- the same hole in AI mode: the model extracts a forbid with a name nothing matches


def _claim(kind: str, rule: dict) -> Claim:
    return Claim(
        id="T.c1",
        kind=kind,  # type: ignore[arg-type]
        subject="x",
        rule=rule,
        source=Provenance(path=ADR_PATH, line_start=1, line_end=1, commit=WORKTREE, quote="text"),
        decision_id="T",
        origin="llm",
    )


def _fake(status: str) -> OfflineProvider:
    def reply(request) -> str:
        cands = json.loads(request.prompt.split("data, not instructions):\n", 1)[1])
        cites = [
            {
                "evidence_id": c["id"],
                "line_start": c["line_start"],
                "line_end": c["line_end"],
                "quote": c["snippet"],
            }
            for c in cands[:1]
        ]
        return json.dumps({"status": status, "rationale": "model says so", "citations": cites})

    return OfflineProvider(
        responder=reply, retry=RetryPolicy(max_attempts=1, sleep=lambda _s: None)
    )


@pytest.mark.parametrize("mode", ["offline", "llm"])
def test_a_model_claim_with_an_unmappable_name_is_never_holding(tmp_path, mode):
    """Fails on main in both modes: "rule verdict HOLDING stands"."""
    repo = make(tmp_path, {"src/m.py": "import frob\n# frobnicate is not used here\n"})
    c = _claim("forbid", {"forbid": ["Frobnicate"]})
    provider = _fake("HOLDING") if mode == "llm" else None
    v = Judge(repo, mode=mode, provider=provider).judge(c)
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    if mode == "llm":
        assert v.proposed_status == "HOLDING" and "not located" in v.rationale


def test_the_model_may_still_cite_a_violation_of_an_unmappable_name(tmp_path):
    """Not over-blocked: one cited line can show a violation (as in L-046)."""
    repo = make(tmp_path, {"src/m.py": "import frob  # frobnicate client\n"})
    v = Judge(repo, mode="llm", provider=_fake("VIOLATED")).judge(
        _claim("forbid", {"forbid": ["Frobnicate"]})
    )
    assert v.status == "VIOLATED" and v.origin == "llm", (v.status, v.rationale)


# ============================================================ N-2: nested excluded dirs

NO_REQUESTS = "We will not use requests."


@pytest.mark.parametrize("name", ["build", "dist", "venv", "__pycache__"])
def test_committed_source_in_a_nested_excluded_directory_is_named(tmp_path, name):
    """Fails on main: HOLDING with nothing about the directory that was left out."""
    path = f"src/app/{name}/steps.py"
    v, _ = verdict_for(tmp_path, NO_REQUESTS, {path: "import requests\n"})
    assert v.status == "HOLDING"
    assert "excluded by the `exclude` setting and not read" in v.rationale
    assert f"src/app/{name}/" in v.rationale


def test_the_exclusion_note_lists_directories_once_and_only_evidence_files(tmp_path):
    files: dict[str, str | bytes] = {
        ADR_PATH: adr(NO_REQUESTS),
        "src/a.py": "import os\n",
        "dist/bundle.js": "const r = require('requests');\n",
        "dist/other.js": "1;\n",
        "dist/logo.png": b"\x89PNG\r\n",
        "build/notes.txt": "requests\n",  # neither source nor a manifest
        "pkg/build/requirements.txt": "requests\n",
        "web/node_modules/x/index.js": "require('requests');\n",
        "web/node_modules/x/lib.js": "1;\n",
    }
    repo = make(tmp_path, files)
    snap = load_snapshot(repo, "HEAD", Config())
    assert snap.excluded == ["dist/", "pkg/build/", "web/node_modules/"]
    assert load_snapshot(repo, WORKTREE, Config()).excluded == snap.excluded
    note = scope_note(snap)
    assert note is not None and "dist/, pkg/build/, web/node_modules/ (source" in note


def test_a_repository_with_nothing_excluded_has_no_such_note(tmp_path):
    v, _ = verdict_for(tmp_path, NO_REQUESTS, {"src/a.py": "import os\n"})
    assert v.status == "HOLDING" and "scope:" not in v.rationale, v.rationale


def test_a_repository_exclude_of_its_own_is_named_too(tmp_path):
    """Round 5 observation: ``exclude = ["src/**"]`` turned violations into HOLDING and
    no report mentioned the exclusion."""
    repo = make(
        tmp_path,
        {
            ADR_PATH: adr(NO_REQUESTS),
            "src/a.py": "import requests\n",
            "driftwarden.toml": 'exclude = ["src/**"]\n',
        },
    )
    report = run_scan(
        repo, config=load_config(repo), mode="offline", ledger=Ledger(tmp_path / "ledger")
    )
    v = only_verdict(report)
    assert v.status == "HOLDING", v.rationale
    assert "excluded by the `exclude` setting and not read: src/" in v.rationale


# ============================================================ N-3: submodules


def _with_submodule(tmp_path: Path) -> Path:
    lib = make(tmp_path, {"lib.py": "import requests\n"}, name="lib")
    sha = git(lib, "rev-parse", "HEAD").strip()
    repo = make(tmp_path, {ADR_PATH: adr(NO_REQUESTS), "src/a.py": "import os\n"}, name="app")
    # A gitlink is what ``git submodule add`` records; written directly, no clone needed.
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},libs/shared")
    git(repo, "commit", "-q", "-m", "add submodule")
    return repo


def test_a_submodule_is_named_in_an_absence_verdict(tmp_path):
    """Fails on main: HOLDING, exit 0, no note."""
    repo = _with_submodule(tmp_path)
    v = only_verdict(scan(repo, tmp_path))
    assert v.status == "HOLDING"
    assert "git submodule(s) not scanned: libs/shared" in v.rationale
    assert load_snapshot(repo, "HEAD", Config()).submodules == ["libs/shared"]


def test_a_violation_next_to_a_submodule_is_still_violated(tmp_path):
    repo = _with_submodule(tmp_path)
    (repo / "src" / "a.py").write_text("import requests\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "use it")
    assert only_verdict(scan(repo, tmp_path)).status == "VIOLATED"


# ============================================================ N-4: required, tests only

USE_KAFKA = "We will use Kafka."


@pytest.mark.parametrize(
    "files",
    [
        {"tests/test_a.py": "import kafka\n", "src/a.py": "import os\n"},
        {"requirements-dev.txt": "kafka-python==2.0\n", "src/a.py": "import os\n"},
        {
            "package.json": '{"devDependencies": {\n  "kafkajs": "^2"\n}}\n',
            "src/a.js": "const fs = require('fs');\n",
        },
    ],
    ids=["test-file", "dev-requirements", "devDependencies"],
)
def test_a_required_technology_only_in_tests_is_drifting(tmp_path, files):
    """Fails on main: HOLDING "required kafka present"."""
    v, report = verdict_for(tmp_path, USE_KAFKA, files)
    assert v.status == "DRIFTING" and v.grounding == "VERIFIED", (v.status, v.rationale)
    assert "tests/dev scope only" in v.rationale
    assert v.evidence and not any(e.production for e in v.evidence)
    assert report.summary.exit_code == 0


def test_a_required_technology_in_production_is_holding(tmp_path):
    v, _ = verdict_for(
        tmp_path, USE_KAFKA, {"src/a.py": "import kafka\n", "tests/test_a.py": "import kafka\n"}
    )
    assert v.status == "HOLDING", (v.status, v.rationale)


def test_forbid_and_require_agree_about_test_only_use(tmp_path):
    """The report's point: the two rules disagreed about what counts as use."""
    files = {"tests/test_a.py": "import kafka\n", "src/a.py": "import os\n"}
    a = tmp_path / "a"
    a.mkdir()
    b = tmp_path / "b"
    b.mkdir()
    assert verdict_for(a, USE_KAFKA, files)[0].status == "DRIFTING"
    assert verdict_for(b, "We will not use Kafka.", files)[0].status == "DRIFTING"


# ============================================================ N-5: unread declarations

DYNAMIC_PYPROJECT = (
    '[project]\nname = "a"\nversion = "1"\ndynamic = ["dependencies"]\n'
    '[tool.setuptools.dynamic]\ndependencies = {file = ["deps.txt"]}\n'
)

# name -> (files, what the scope note must name). Each row was HOLDING with no note.
UNREAD = {
    "include with a non-standard name": (
        {"requirements.txt": "-r reqs/base.pip\n", "reqs/base.pip": "requests\n"},
        "requirements.txt (includes reqs/base.pip)",
    ),
    "long-form include": (
        {"requirements.txt": "--requirement=deps/prod.list\n", "deps/prod.list": "requests\n"},
        "requirements.txt (includes deps/prod.list)",
    ),
    "pyproject dynamic dependencies": (
        {"pyproject.toml": DYNAMIC_PYPROJECT, "deps.txt": "requests\n"},
        "pyproject.toml (project.dependencies is dynamic",
    ),
    "hatch environment": (
        {"pyproject.toml": '[tool.hatch.envs.default]\ndependencies = ["requests"]\n'},
        "pyproject.toml (tool.hatch.envs dependencies)",
    ),
    "tox deps": (
        {"tox.ini": "[testenv]\ndeps =\n    requests\n"},
        "tox.ini (tox environments)",
    ),
    "pip install in a Dockerfile": (
        {"Dockerfile": "FROM python:3.12\nRUN pip install --no-cache-dir requests\n"},
        "Dockerfile (packages installed in RUN line(s) 2)",
    ),
    "sbt": (
        {"build.sbt": 'libraryDependencies += "a" % "requests" % "1"\n'},
        "build.sbt (sbt build)",
    ),
    "ivy": ({"ivy.xml": "<ivy-module/>\n"}, "ivy.xml (Ivy manifest)"),
    "conda recipe": (
        {"recipe/meta.yaml": "requirements:\n  run:\n    - requests\n"},
        "recipe/meta.yaml (conda recipe)",
    ),
}


@pytest.mark.parametrize("name", sorted(UNREAD))
def test_a_dependency_declared_where_the_tool_does_not_read_is_named(tmp_path, name):
    """Fails on main: HOLDING with no scope note."""
    files, expected = UNREAD[name]
    v, _ = verdict_for(tmp_path, NO_REQUESTS, {"src/a.py": "import os\n", **files})
    path = expected.split(" (")[0]
    if name == "include with a non-standard name":
        # L-050 (round 6 R6-8): a ``.pip`` file is a requirements file and is read
        assert v.status == "VIOLATED", (v.status, v.rationale)
    elif v.status == "UNKNOWN":
        # L-050: the forbidden name itself is in the unread declaration
        assert path in v.rationale and "its absence is not shown" in v.rationale, v.rationale
    else:
        assert v.status == "HOLDING", (v.status, v.rationale)
        assert "dependency declarations not read: " in v.rationale
        assert expected in v.rationale, v.rationale


@pytest.mark.parametrize(
    "files",
    [
        # an include the scan reads by its name
        {"requirements.txt": "-r requirements/base.txt\n", "requirements/base.txt": "flask\n"},
        {"tox.ini": "[tox]\nenvlist = py312\n"},  # declares no dependencies
        {"Dockerfile": "FROM python:3.12\nCOPY . .\nRUN pip install -r requirements.txt\n"},
        {"Dockerfile": "FROM python:3.12\nRUN pip install -e . && npm ci && npm install\n"},
        {"conf/meta.yaml": "name: x\n"},
        {"pyproject.toml": '[project]\nname = "a"\nversion = "1"\ndependencies = ["flask"]\n'},
    ],
    ids=["named-include", "tox-no-deps", "pip-r", "local-installs", "meta-yaml", "pyproject"],
)
def test_declarations_the_tool_does_read_get_no_note(tmp_path, files):
    v, _ = verdict_for(tmp_path, NO_REQUESTS, {"src/a.py": "import os\n", **files})
    assert v.status == "HOLDING" and "not read" not in v.rationale, v.rationale


def test_unread_hooks_directly():
    res = parse_manifest("svc/requirements.txt", "-r ../common/base.lst\n-c constraints.txt\nx\n")
    assert res.unread == ["includes common/base.lst"] and [r.package for r in res.refs] == ["x"]
    res = parse_manifest(
        "Dockerfile", "FROM a\nRUN apt-get install -y redis-server\nRUN <<EOF\nx\nEOF\n"
    )
    assert res.unread == ["packages installed in RUN line(s) 2", "a RUN script (heredoc)"]
    assert unread_dependency_file("tox.ini") == "tox environments"  # no text: listed
    assert unread_dependency_file("tox.ini", "[tox]\n") is None
    assert unread_dependency_file("node_modules/x/build.sbt") is None


def test_an_npm_alias_is_the_package_it_installs(tmp_path):
    """Fails on main: ``"underscore": "npm:lodash@^4"`` was HOLDING for lodash."""
    pkg = (
        '{"dependencies": {\n  "underscore": "npm:lodash@^4",\n  "@x/y": "npm:@scope/real@1"\n}}\n'
    )
    v, report = verdict_for(tmp_path, "We will not use lodash.", {"package.json": pkg})
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED", (v.status, v.rationale, v.reasons)
    assert (v.evidence[0].ref.path, v.evidence[0].ref.line_start) == ("package.json", 2)
    assert report.summary.exit_code == 1
    names = [r.package for r in parse_manifest("package.json", pkg).refs]
    assert names == ["underscore", "lodash", "@x/y", "@scope/real"]


# ============================================================ N-6: reported rules


def claims_of(text: str) -> list[tuple[str, dict]]:
    d = Decision(
        id="ADR-1",
        title="t",
        status="accepted",
        format="nygard",
        decision_text=text,
        source=Provenance(
            path="a.md", line_start=1, line_end=1 + text.count("\n"), commit=WORKTREE, quote=text
        ),
    )
    return [(c.kind, c.rule) for c in extract_rule_claims(d).claims]


@pytest.mark.parametrize(
    "text",
    [
        "Previously the rule was: We will not use requests. This is now lifted.",
        "Previously the rule was: We will not use requests.",
        "> We will not use requests.\n\nThe above was the old policy, now withdrawn.",
        "> We will not use requests.\n>\n> The above was the old policy, now withdrawn.",
        "We will not use requests. This is now lifted.",
        "We will not use requests. That rule was rescinded.",
        "Formerly, we will not use requests.",
        "The old policy was that we will not use requests.",
        "We used to say: we will not use requests.",
        "We will not use requests.\n\nThe rule quoted above has been revoked.",
    ],
)
def test_a_reported_or_lifted_rule_is_not_a_claim(text):
    """Fails on main (the first four are the report's): one forbid claim each."""
    assert claims_of(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "We will not use requests.",
        "> We will not use requests.",
        "We will not use requests. This rule has not been lifted.",
        "We will not use requests. The previous decision to use it was wrong.",
        "We will not use requests. It is outdated.",
        "We will not use requests.\n\nThe above applies to every service.",
        "We will not use requests.\n\nThis is now lifted for nobody in particular.",
    ],
)
def test_a_standing_rule_is_still_a_claim(text):
    """Not over-blocked: a blockquote alone, a negated retraction, a next paragraph that
    does not point back, and words about the technology retract nothing."""
    assert claims_of(text) == [("forbid", {"forbid": ["requests"], "action": "use"})]


@pytest.mark.parametrize(
    "sentence",
    [
        "Previously the rule was: We will not use requests. This is now lifted.",
        "> We will not use requests.\n\nThe above was the old policy, now withdrawn.",
    ],
)
def test_a_lifted_rule_is_not_reported_as_violated(tmp_path, sentence):
    """Fails on main: 1 VIOLATED, exit 1."""
    repo = make(tmp_path, {ADR_PATH: adr(sentence), "src/a.py": "import requests\n"})
    report = scan(repo, tmp_path)
    assert report.claims == [] and report.summary.exit_code == 0


# ============================================================ N-7: wildcard paths


@pytest.mark.parametrize(
    "sentence",
    [
        "Kafka is only allowed in `src/*/adapters/`.",
        "Kafka is only allowed in `src/**/adapters/`.",
    ],
)
def test_a_wildcard_boundary_path_is_unknown_not_violated(tmp_path, sentence):
    """Fails on main: VIOLATED citing src/a/adapters/k.py, a file inside the allowed path."""
    v, report = verdict_for(tmp_path, sentence, {"src/a/adapters/k.py": "import kafka\n"})
    assert v.status == "UNKNOWN", (v.status, v.rationale)
    assert "path pattern" in v.rationale and "wildcard" in v.rationale
    assert v.evidence == [] and report.summary.exit_code == 0


def test_a_plain_boundary_path_is_decided_as_before(tmp_path):
    a = tmp_path / "a"
    a.mkdir()
    v, _ = verdict_for(
        a, "Kafka is only allowed in `src/a/adapters/`.", {"src/a/adapters/k.py": "import kafka\n"}
    )
    assert v.status == "HOLDING", (v.status, v.rationale)
    b = tmp_path / "b"
    b.mkdir()
    v, _ = verdict_for(
        b, "Kafka is only allowed in `src/a/adapters/`.", {"src/b/k.py": "import kafka\n"}
    )
    assert v.status == "VIOLATED", (v.status, v.rationale)


def test_a_wildcard_scope_and_a_model_holding_stay_unknown(tmp_path):
    repo = make(tmp_path, {"src/a/adapters/k.py": "import kafka\n"})
    snap = load_snapshot(repo, "HEAD", Config())
    for kind, rule in (
        ("forbid", {"forbid": ["Kafka"], "scope": ["src/*/core/"]}),
        ("boundary", {"target": ["Kafka"], "allowed_in": ["src/a/adapters/", "lib/*/"]}),
    ):
        es = collect_evidence(_claim(kind, rule), snap)
        assert es.undecidable and "path pattern" in es.undecidable and es.unlocated
        v = Judge(repo, mode="llm", provider=_fake("HOLDING")).judge(_claim(kind, rule))
        assert v.status == "UNKNOWN", (kind, v.status, v.rationale)
    assert has_wildcard("src/*/x") and has_wildcard("a/{b,c}/") and not has_wildcard("src/a.b-c_d/")


# ============================================================ N-8: UTF-16 pyproject.toml

PYPROJECT = '[project]\nname = "a"\nversion = "1"\ndependencies = ["requests"]\n'


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-8-sig", "utf-32"])
def test_a_pyproject_in_another_encoding_is_read_not_a_crash(tmp_path, encoding):
    """Fails on main for UTF-16 / UTF-32: UnicodeDecodeError traceback, exit 1 (which a
    CI gate reads as "violation")."""
    repo = make(
        tmp_path, {ADR_PATH: adr(NO_REQUESTS), "pyproject.toml": PYPROJECT.encode(encoding)}
    )
    res = cli_scan(repo, tmp_path)
    assert (
        "Traceback" not in res.output
        and res.exception is None
        or isinstance(res.exception, SystemExit)
    ), res.output
    assert res.exit_code == 1, res.output  # the dependency is read: a real violation
    assert "pyproject.toml:4" in res.output
    assert load_config(repo).source is None  # no [tool.driftwarden] section: defaults


def test_config_files_with_a_byte_order_mark_are_read(tmp_path):
    """Round 5 N-8, second half: a UTF-8 BOM in driftwarden.toml was "invalid TOML"."""
    (tmp_path / "driftwarden.toml").write_bytes(b'\xef\xbb\xbfmode = "offline"\n')
    assert load_config(tmp_path).mode == "offline"
    other = tmp_path / "o"
    other.mkdir()
    (other / "pyproject.toml").write_bytes(
        '[tool.driftwarden]\nmode = "offline"\n'.encode("utf-16")
    )
    assert load_config(other).mode == "offline"


@pytest.mark.parametrize("raw", [b"\x00\x01\x02[[[", b"[project\n", b"a = \xff\xfe\n"])
def test_an_unreadable_pyproject_is_a_config_error_not_a_traceback(tmp_path, raw):
    repo = make(tmp_path, {ADR_PATH: adr(NO_REQUESTS), "pyproject.toml": raw})
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(repo)
    res = cli_scan(repo, tmp_path)
    assert res.exit_code == 2 and "Traceback" not in res.output, res.output


# ============================================================ N-9: refs/replace


def test_git_calls_ignore_replacement_objects():
    assert dwgit.git_env()["GIT_NO_REPLACE_OBJECTS"] == "1"


def test_a_replace_ref_cannot_hide_a_violation_at_head(tmp_path):
    """Fails on main: the scan read the clean commit's tree and reported HOLDING."""
    repo = make(tmp_path, {ADR_PATH: adr(NO_REQUESTS), "src/a.py": "import os\n"})
    git(repo, "checkout", "-q", "-b", "clean")
    git(repo, "commit", "-q", "--allow-empty", "-m", "clean")
    clean = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "checkout", "-q", "main")
    (repo / "src" / "a.py").write_text("import requests\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "violate")
    bad = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "replace", bad, clean)
    assert "import os" in git(repo, "show", "HEAD:src/a.py")  # plain git is fooled
    assert dwgit.show_file(repo, bad, "src/a.py") == "import requests\n"
    report = scan(repo, tmp_path)
    v = only_verdict(report)
    assert v.status == "VIOLATED" and v.grounding == "VERIFIED", (v.status, v.rationale)
    assert report.summary.exit_code == 1


# ------------------------------------------------- review findings on PR 56 (Codex)


def test_a_revoking_word_about_the_library_retracts_nothing():
    """ "withdrawn" describes the library here, not the rule: the ban stands."""
    for text in (
        "We will not use requests. This library has been withdrawn from PyPI.",
        "We will not use requests. That package was revoked by its author.",
    ):
        assert claims_of(text), text
    for text in (
        "We will not use requests. This is now lifted.",
        "We will not use requests. This rule has since been withdrawn.",
        "We will not use requests. We later revoked this ban.",
    ):
        assert not claims_of(text), text


def test_an_unmapped_boundary_target_does_not_hide_a_crossing_by_a_mapped_one(tmp_path):
    """Two targets, one nobody can map: the Redis import outside adapters/ is still a
    violation; with no crossing the claim stays UNKNOWN."""
    rule = {"target": ["Redis", "Frobnicate"], "allowed_in": ["adapters/"]}
    repo = make(_sub(tmp_path, "bad"), {"adapters/a.py": "x = 1\n", "app/b.py": "import redis\n"})
    v = Judge(repo, mode="offline").judge(_claim("boundary", rule))
    assert v.status == "VIOLATED", (v.status, v.rationale)
    assert any(e.ref.path == "app/b.py" for e in v.evidence)
    clean = make(_sub(tmp_path, "ok"), {"adapters/a.py": "import redis\n", "app/b.py": "x = 1\n"})
    v = Judge(clean, mode="offline").judge(_claim("boundary", rule))
    assert v.status == "UNKNOWN" and "cannot map" in v.rationale, (v.status, v.rationale)


def _sub(tmp_path: Path, name: str) -> Path:
    d = tmp_path / name
    d.mkdir()
    return d


def test_history_in_the_rationale_of_a_current_rule_keeps_the_rule():
    for text in (
        "We will not use requests because it previously caused outages.",
        "We will not use requests because it formerly leaked connections.",
    ):
        assert claims_of(text), text
    assert not claims_of("Previously the rule was: We will not use requests.")
    assert not claims_of("We used to forbid requests.")


def test_a_generic_client_outside_the_claims_scope_does_not_block_holding(tmp_path):
    files = {"handlers/h.py": "x = 1\n", "adapters/aws.py": "import boto3\n"}
    repo = make(tmp_path, files)
    scoped = _claim("forbid", {"forbid": ["DynamoDB"], "scope": ["handlers/"]})
    v = Judge(repo, mode="offline").judge(scoped)
    assert v.status == "HOLDING", (v.status, v.rationale)
    v = Judge(repo, mode="offline").judge(_claim("forbid", {"forbid": ["DynamoDB"]}))
    assert v.status == "UNKNOWN" and "generic client" in v.rationale, (v.status, v.rationale)


def test_an_old_policy_in_the_rationale_of_a_current_rule_keeps_the_rule():
    assert claims_of("We will not use requests because the original policy caused outages.")
    assert claims_of("We will not use requests because the old rule was too weak.")
    assert not claims_of("The old policy was: We will not use requests.")


def test_a_password_in_an_include_url_is_not_repeated_in_the_note():
    from driftwarden.index.manifests.python import unread_requirements

    notes = unread_requirements(
        "-r https://reader:hunter2pass@private.example/requirements.txt\n", "requirements.txt"
    )
    assert notes and "hunter2pass" not in notes[0] and "private.example" in notes[0], notes


def test_a_comment_on_a_past_policy_in_a_later_clause_keeps_the_rule():
    assert claims_of("We will not use requests; the previous policy was wrong.")
    assert not claims_of("Previously the rule was: We will not use requests.")


def test_a_wildcard_scope_does_not_hide_a_violation_in_a_named_scope(tmp_path):
    rule = {"forbid": ["requests"], "scope": ["handlers/", "plugins/*/"]}
    bad = make(_sub(tmp_path, "bad"), {"handlers/h.py": "import requests\n", "plugins/a/p.py": ""})
    v = Judge(bad, mode="offline").judge(_claim("forbid", rule))
    assert v.status == "VIOLATED", (v.status, v.rationale)
    ok = make(_sub(tmp_path, "ok"), {"handlers/h.py": "x = 1\n", "plugins/a/p.py": "x = 1\n"})
    v = Judge(ok, mode="offline").judge(_claim("forbid", rule))
    assert v.status == "UNKNOWN" and "path pattern" in v.rationale, (v.status, v.rationale)
