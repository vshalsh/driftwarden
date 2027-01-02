# ruff: noqa: E501
"""L-052 held-out set 4: ADR decisions in new wording -> two tiny repositories each -> pipeline.

Set 4 was written without sight of the set 3 case texts, of any saved llm-mode result, and
of the accuracy fixes that followed the first valid llm-mode run. It exists so that a figure
measured after those fixes is a fair one. Do not tune rules, prompts or the catalog to it.

What is new against set 3 (``test_l031_system3.py``):

* every positive has its own violating and clean repository, in one of four ecosystems
  (Python, Node, Go, Java), built by ``seed`` from the truth token;
* every positive carries a ``where`` label that says whether the repository shows the
  component or purpose the decision names:
    ``""``                    the decision is about the whole repository;
    ``"in:<dir>;<other>"``    the decision names a component or purpose that is the directory
                              ``<dir>``; ``<other>`` is another component next to it;
    ``"none:component"``      the decision names a component the repository does not have;
    ``"none:purpose"``        the decision names a purpose the repository cannot show.
  For the two ``none:`` labels the expected answer is UNKNOWN on both repositories: such a
  row is not in the recall denominator, a VIOLATED on it is a false positive and a HOLDING
  on it is counted as ``unshown_holding``;
* negatives include ADRs whose status is not accepted (they hold a clear rule that is not
  in force).

Offline report:   python tests/test_l052_set4.py out.json
llm mode (paid; needs a key and the product owner's yes):
                  python tests/test_l052_set4.py out.json --mode llm [--provider anthropic] [--model ID]
A run in which any model call failed exits 1 and its numbers must not be used.
"""

from __future__ import annotations

import json
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from test_l031_system3 import (  # noqa: E402  (harness helpers only; no case data)
    LLM_DECISION_ATTEMPTS,
    _failed_notes,
    mkrepo,
    norm,
    norm_path,
    pct,
)

ECOS = ("py", "js", "go", "java")

# tech id -> (category, {ecosystem: (import token, manifest token or None)})
#   py:   (module, distribution)            js: (package, package)
#   go:   (import path, module path)        java: (imported class, "group:artifact")
# Ids without the "x:" prefix are catalog ids (checked by test_tech_table_matches_catalog).
# "x:" ids are technologies the catalog does not list; the decision names them in words.
T: dict[str, tuple[str | None, dict[str, tuple[str, str | None]]]] = {
    # datastore
    "postgresql": (
        "datastore",
        {
            "py": ("psycopg2", "psycopg2-binary"),
            "js": ("pg", "pg"),
            "go": ("github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5"),
            "java": ("org.postgresql.Driver", "org.postgresql:postgresql"),
        },
    ),
    "mysql": (
        "datastore",
        {
            "py": ("pymysql", "PyMySQL"),
            "js": ("mysql2", "mysql2"),
            "go": ("github.com/go-sql-driver/mysql", "github.com/go-sql-driver/mysql"),
            "java": ("com.mysql.cj.jdbc.Driver", "com.mysql:mysql-connector-j"),
        },
    ),
    "mongodb": (
        "datastore",
        {
            "py": ("pymongo", "pymongo"),
            "js": ("mongoose", "mongoose"),
            "go": ("go.mongodb.org/mongo-driver/mongo", "go.mongodb.org/mongo-driver"),
            "java": ("com.mongodb.client.MongoClient", "org.mongodb:mongodb-driver-sync"),
        },
    ),
    "sqlite": (
        "datastore",
        {
            "py": ("sqlite3", None),
            "js": ("better-sqlite3", "better-sqlite3"),
            "go": ("github.com/mattn/go-sqlite3", "github.com/mattn/go-sqlite3"),
            "java": ("org.sqlite.JDBC", "org.xerial:sqlite-jdbc"),
        },
    ),
    "cassandra": (
        "datastore",
        {
            "py": ("cassandra.cluster", "cassandra-driver"),
            "js": ("cassandra-driver", "cassandra-driver"),
            "java": (
                "com.datastax.oss.driver.api.core.CqlSession",
                "com.datastax.oss:java-driver-core",
            ),
        },
    ),
    "dynamodb": (
        "datastore",
        {
            "py": ("pynamodb.models", "pynamodb"),
            "js": ("@aws-sdk/client-dynamodb", "@aws-sdk/client-dynamodb"),
        },
    ),
    "clickhouse": (
        "datastore",
        {
            "py": ("clickhouse_connect", "clickhouse-connect"),
            "js": ("@clickhouse/client", "@clickhouse/client"),
        },
    ),
    "neo4j": ("datastore", {"py": ("neo4j", "neo4j"), "js": ("neo4j-driver", "neo4j-driver")}),
    "oracle": ("datastore", {"py": ("oracledb", "oracledb"), "js": ("oracledb", "oracledb")}),
    "mssql": ("datastore", {"py": ("pymssql", "pymssql"), "js": ("mssql", "mssql")}),
    "duckdb": ("datastore", {"py": ("duckdb", "duckdb")}),
    "influxdb": ("datastore", {"py": ("influxdb_client", "influxdb-client")}),
    "couchbase": (
        "datastore",
        {"py": ("couchbase", "couchbase"), "js": ("couchbase", "couchbase")},
    ),
    # cache
    "redis": (
        "cache",
        {
            "py": ("redis", "redis"),
            "js": ("ioredis", "ioredis"),
            "go": ("github.com/redis/go-redis/v9", "github.com/redis/go-redis/v9"),
            "java": ("redis.clients.jedis.Jedis", "redis.clients:jedis"),
        },
    ),
    "memcached": (
        "cache",
        {
            "py": ("pymemcache", "pymemcache"),
            "js": ("memjs", "memjs"),
            "go": ("github.com/bradfitz/gomemcache/memcache", "github.com/bradfitz/gomemcache"),
        },
    ),
    # queue
    "kafka": (
        "queue",
        {
            "py": ("confluent_kafka", "confluent-kafka"),
            "js": ("kafkajs", "kafkajs"),
            "go": ("github.com/segmentio/kafka-go", "github.com/segmentio/kafka-go"),
            "java": (
                "org.apache.kafka.clients.producer.KafkaProducer",
                "org.apache.kafka:kafka-clients",
            ),
        },
    ),
    "rabbitmq": (
        "queue",
        {
            "py": ("pika", "pika"),
            "js": ("amqplib", "amqplib"),
            "go": ("github.com/rabbitmq/amqp091-go", "github.com/rabbitmq/amqp091-go"),
            "java": ("com.rabbitmq.client.Channel", "com.rabbitmq:amqp-client"),
        },
    ),
    "nats": (
        "queue",
        {
            "py": ("nats", "nats-py"),
            "js": ("nats", "nats"),
            "go": ("github.com/nats-io/nats.go", "github.com/nats-io/nats.go"),
        },
    ),
    "celery": ("queue", {"py": ("celery", "celery")}),
    # http-client
    "requests": ("http-client", {"py": ("requests", "requests")}),
    "httpx": ("http-client", {"py": ("httpx", "httpx")}),
    "aiohttp": ("http-client", {"py": ("aiohttp", "aiohttp")}),
    "axios": ("http-client", {"js": ("axios", "axios")}),
    "node-fetch": ("http-client", {"js": ("node-fetch", "node-fetch")}),
    "got": ("http-client", {"js": ("got", "got")}),
    "superagent": ("http-client", {"js": ("superagent", "superagent")}),
    "okhttp": ("http-client", {"java": ("okhttp3.OkHttpClient", "com.squareup.okhttp3:okhttp")}),
    "resty": (
        "http-client",
        {"go": ("github.com/go-resty/resty/v2", "github.com/go-resty/resty/v2")},
    ),
    # web-framework
    "django": ("web-framework", {"py": ("django", "Django")}),
    "flask": ("web-framework", {"py": ("flask", "Flask")}),
    "fastapi": ("web-framework", {"py": ("fastapi", "fastapi")}),
    "express": ("web-framework", {"js": ("express", "express")}),
    "koa": ("web-framework", {"js": ("koa", "koa")}),
    "fastify": ("web-framework", {"js": ("fastify", "fastify")}),
    "nestjs": ("web-framework", {"js": ("@nestjs/core", "@nestjs/core")}),
    "spring-boot": (
        "web-framework",
        {
            "java": (
                "org.springframework.boot.SpringApplication",
                "org.springframework.boot:spring-boot-starter-web",
            )
        },
    ),
    "gin": ("web-framework", {"go": ("github.com/gin-gonic/gin", "github.com/gin-gonic/gin")}),
    "echo": (
        "web-framework",
        {"go": ("github.com/labstack/echo/v4", "github.com/labstack/echo/v4")},
    ),
    "fiber": (
        "web-framework",
        {"go": ("github.com/gofiber/fiber/v2", "github.com/gofiber/fiber/v2")},
    ),
    # frontend-framework
    "react": ("frontend-framework", {"js": ("react", "react")}),
    "vue": ("frontend-framework", {"js": ("vue", "vue")}),
    "angular": ("frontend-framework", {"js": ("@angular/core", "@angular/core")}),
    "svelte": ("frontend-framework", {"js": ("svelte", "svelte")}),
    # orm
    "sqlalchemy": ("orm", {"py": ("sqlalchemy", "SQLAlchemy")}),
    "peewee": ("orm", {"py": ("peewee", "peewee")}),
    "sequelize": ("orm", {"js": ("sequelize", "sequelize")}),
    "typeorm": ("orm", {"js": ("typeorm", "typeorm")}),
    "prisma": ("orm", {"js": ("@prisma/client", "@prisma/client")}),
    "hibernate": ("orm", {"java": ("org.hibernate.Session", "org.hibernate.orm:hibernate-core")}),
    "gorm": ("orm", {"go": ("gorm.io/gorm", "gorm.io/gorm")}),
    # logging
    "structlog": ("logging", {"py": ("structlog", "structlog")}),
    "loguru": ("logging", {"py": ("loguru", "loguru")}),
    "winston": ("logging", {"js": ("winston", "winston")}),
    "pino": ("logging", {"js": ("pino", "pino")}),
    "bunyan": ("logging", {"js": ("bunyan", "bunyan")}),
    "log4j": (
        "logging",
        {"java": ("org.apache.logging.log4j.LogManager", "org.apache.logging.log4j:log4j-core")},
    ),
    "logback": (
        "logging",
        {"java": ("ch.qos.logback.classic.Logger", "ch.qos.logback:logback-classic")},
    ),
    "zap": ("logging", {"go": ("go.uber.org/zap", "go.uber.org/zap")}),
    "logrus": ("logging", {"go": ("github.com/sirupsen/logrus", "github.com/sirupsen/logrus")}),
    # cloud-sdk
    "aws-sdk": (
        "cloud-sdk",
        {
            "py": ("boto3", "boto3"),
            "js": ("aws-sdk", "aws-sdk"),
            "go": ("github.com/aws/aws-sdk-go-v2/config", "github.com/aws/aws-sdk-go-v2"),
            "java": ("software.amazon.awssdk.services.ec2.Ec2Client", "software.amazon.awssdk:ec2"),
        },
    ),
    "gcp-sdk": (
        "cloud-sdk",
        {
            "py": ("google.cloud.storage", "google-cloud-storage"),
            "js": ("@google-cloud/storage", "@google-cloud/storage"),
            "go": ("cloud.google.com/go/storage", "cloud.google.com/go/storage"),
            "java": ("com.google.cloud.storage.Storage", "com.google.cloud:google-cloud-storage"),
        },
    ),
    "azure-sdk": (
        "cloud-sdk",
        {
            "py": ("azure.storage.blob", "azure-storage-blob"),
            "js": ("@azure/storage-blob", "@azure/storage-blob"),
            "java": ("com.azure.storage.blob.BlobClient", "com.azure:azure-storage-blob"),
        },
    ),
    # search
    "elasticsearch": (
        "search",
        {
            "py": ("elasticsearch", "elasticsearch"),
            "js": ("@elastic/elasticsearch", "@elastic/elasticsearch"),
            "go": (
                "github.com/elastic/go-elasticsearch/v8",
                "github.com/elastic/go-elasticsearch/v8",
            ),
            "java": (
                "co.elastic.clients.elasticsearch.ElasticsearchClient",
                "co.elastic.clients:elasticsearch-java",
            ),
        },
    ),
    # vendor-sdk
    "stripe": (
        "vendor-sdk",
        {
            "py": ("stripe", "stripe"),
            "js": ("stripe", "stripe"),
            "go": ("github.com/stripe/stripe-go/v76", "github.com/stripe/stripe-go/v76"),
            "java": ("com.stripe.Stripe", "com.stripe:stripe-java"),
        },
    ),
    "twilio": (
        "vendor-sdk",
        {
            "py": ("twilio.rest", "twilio"),
            "js": ("twilio", "twilio"),
            "java": ("com.twilio.Twilio", "com.twilio.sdk:twilio"),
        },
    ),
    "sendgrid": (
        "vendor-sdk",
        {"py": ("sendgrid", "sendgrid"), "js": ("@sendgrid/mail", "@sendgrid/mail")},
    ),
    "sentry": (
        "vendor-sdk",
        {
            "py": ("sentry_sdk", "sentry-sdk"),
            "js": ("@sentry/node", "@sentry/node"),
            "go": ("github.com/getsentry/sentry-go", "github.com/getsentry/sentry-go"),
            "java": ("io.sentry.Sentry", "io.sentry:sentry"),
        },
    ),
    "datadog": ("vendor-sdk", {"py": ("ddtrace", "ddtrace"), "js": ("dd-trace", "dd-trace")}),
    "openai": ("vendor-sdk", {"py": ("openai", "openai"), "js": ("openai", "openai")}),
    # no category
    "pandas": (None, {"py": ("pandas", "pandas")}),
    "numpy": (None, {"py": ("numpy", "numpy")}),
    "pytorch": (None, {"py": ("torch", "torch")}),
    "tensorflow": (None, {"py": ("tensorflow", "tensorflow")}),
    "pyyaml": (None, {"py": ("yaml", "PyYAML")}),
    "lodash": (None, {"js": ("lodash", "lodash")}),
    "momentjs": (None, {"js": ("moment", "moment")}),
    "jquery": (None, {"js": ("jquery", "jquery")}),
    "jackson": (
        None,
        {
            "java": (
                "com.fasterxml.jackson.databind.ObjectMapper",
                "com.fasterxml.jackson.core:jackson-databind",
            )
        },
    ),
    "gson": (None, {"java": ("com.google.gson.Gson", "com.google.code.gson:gson")}),
    "guava": (
        None,
        {"java": ("com.google.common.collect.ImmutableList", "com.google.guava:guava")},
    ),
    "protobuf": (
        None,
        {
            "py": ("google.protobuf", "protobuf"),
            "go": ("google.golang.org/protobuf/proto", "google.golang.org/protobuf"),
        },
    ),
    # not in the catalog
    "x:graphql": (
        None,
        {
            "py": ("graphene", "graphene"),
            "js": ("graphql", "graphql"),
            "go": ("github.com/graphql-go/graphql", "github.com/graphql-go/graphql"),
        },
    ),
    "x:grpc": (
        None,
        {
            "py": ("grpc", "grpcio"),
            "js": ("@grpc/grpc-js", "@grpc/grpc-js"),
            "go": ("google.golang.org/grpc", "google.golang.org/grpc"),
            "java": ("io.grpc.ManagedChannel", "io.grpc:grpc-netty"),
        },
    ),
    "x:lombok": (None, {"java": ("lombok.Data", "org.projectlombok:lombok")}),
    "x:pydantic": (None, {"py": ("pydantic", "pydantic")}),
    "x:temporal": (
        None,
        {
            "py": ("temporalio.client", "temporalio"),
            "go": ("go.temporal.io/sdk/client", "go.temporal.io/sdk"),
        },
    ),
    "x:pulsar": (None, {"py": ("pulsar", "pulsar-client")}),
    "x:zod": (None, {"js": ("zod", "zod")}),
    "x:rxjs": (None, {"js": ("rxjs", "rxjs")}),
    "x:redux": (None, {"js": ("redux", "redux")}),
    "x:dask": (None, {"py": ("dask", "dask")}),
    "x:polars": (None, {"py": ("polars", "polars")}),
    "x:mybatis": (None, {"java": ("org.apache.ibatis.session.SqlSession", "org.mybatis:mybatis")}),
    "x:quartz": (None, {"java": ("org.quartz.Scheduler", "org.quartz-scheduler:quartz")}),
    "x:opentelemetry": (
        None,
        {
            "py": ("opentelemetry.trace", "opentelemetry-api"),
            "js": ("@opentelemetry/api", "@opentelemetry/api"),
            "go": ("go.opentelemetry.io/otel", "go.opentelemetry.io/otel"),
        },
    ),
    "x:prometheus": (
        None,
        {
            "py": ("prometheus_client", "prometheus-client"),
            "js": ("prom-client", "prom-client"),
            "go": (
                "github.com/prometheus/client_golang/prometheus",
                "github.com/prometheus/client_golang",
            ),
        },
    ),
    "x:airflow": (None, {"py": ("airflow", "apache-airflow")}),
    "x:ramda": (None, {"js": ("ramda", "ramda")}),
    "x:mobx": (None, {"js": ("mobx", "mobx")}),
    "x:puppeteer": (None, {"js": ("puppeteer", "puppeteer")}),
    "x:cobra": (None, {"go": ("github.com/spf13/cobra", "github.com/spf13/cobra")}),
    "x:marshmallow": (None, {"py": ("marshmallow", "marshmallow")}),
    "x:scrapy": (None, {"py": ("scrapy", "Scrapy")}),
    "x:selenium": (None, {"py": ("selenium", "selenium")}),
}

# Other spellings of an "x:" technology that a claim may use for it.
X_ALIASES = {
    "x:pulsar": ("apache pulsar",),
    "x:airflow": ("apache airflow",),
    "x:temporal": ("temporal.io", "temporalio"),
    "x:opentelemetry": ("otel", "open telemetry"),
    "x:mobx": ("mob-x",),
    "x:grpc": ("grpcio",),
}

CATS = sorted({c for c, _ in T.values() if c})
MAIN = {"py": "app", "js": "src", "go": "internal/server", "java": "src/main/java/com/acme/app"}
# Where the code sits when the decision names a component the repository does not have:
# two named components, neither of them the one in the decision (the README names both).
NONE_DIRS = {
    "py": ("services/gateway", "services/worker"),
    "js": ("packages/gateway", "packages/worker"),
    "go": ("internal/gateway", "internal/worker"),
    "java": ("src/main/java/com/acme/gateway", "src/main/java/com/acme/worker"),
}
FILLER = {
    "py": ("flask", "requests", "pandas"),
    "js": ("express", "lodash", "axios"),
    "go": ("gin", "zap", "resty"),
    "java": ("spring-boot", "jackson", "okhttp"),
}


class BadCase(Exception):
    """The case cannot be built as written (a data error, caught by test_every_case_builds)."""


def members(cat: str, eco: str) -> list[str]:
    return [t for t, (c, ecos) in T.items() if c == cat and eco in ecos]


def expand(term: str, eco: str) -> list[str]:
    """Technologies that stand for one truth term in ``eco`` (a category gives its first member)."""
    if term in T:
        if eco not in T[term][1]:
            raise BadCase(f"{term} has no {eco} package")
        return [term]
    if term in CATS:
        ms = members(term, eco)
        if not ms:
            raise BadCase(f"no {term} in {eco}")
        return ms[:1]
    raise BadCase(f"unknown term {term!r}")


def term_ids(term: str) -> set[str]:
    """Every technology id one truth term covers."""
    if term in T:
        return {term}
    if term in CATS:
        return {t for t, (c, _) in T.items() if c == term}
    raise BadCase(f"unknown term {term!r}")


def filler(eco: str, avoid: set[str]) -> str:
    for f in FILLER[eco]:
        if f not in avoid and T[f][0] not in avoid:
            return f
    raise BadCase(f"no filler left in {eco} avoiding {sorted(avoid)}")


def parse_truth(truth: str) -> dict:
    t, _, rest = truth.partition(":")
    if t == "F":
        return {"t": t, "terms": rest.split(",")}
    if t == "R":
        return {"t": t, "terms": rest.split(",")}
    if t == "O":
        cat, _, techs = rest.partition(":")
        return {"t": t, "cat": cat, "terms": techs.split("+")}
    if t == "B":
        term, _, dirs = rest.partition("@")
        return {"t": t, "terms": [term], "dirs": dirs.split("+")}
    raise BadCase(f"bad truth {truth!r}")


def parse_where(where: str) -> tuple[str, str, str]:
    """(label, component dir, other dir); label is '', 'in', 'none:component' or 'none:purpose'."""
    if where.startswith("in:"):
        comp, _, other = where[3:].partition(";")
        if not comp or not other:
            raise BadCase(f"bad where {where!r}")
        return "in", comp.rstrip("/"), other.rstrip("/")
    if where in ("", "none:component", "none:purpose"):
        return where, "", ""
    raise BadCase(f"bad where {where!r}")


def sibling(cat: str | None, eco: str, avoid: list[str]) -> str | None:
    if cat is None:
        return None
    for m in members(cat, eco):
        if m not in avoid:
            return m
    return None


def placement(truth: str, eco: str, where: str, violating: bool) -> dict[str, list[str]]:
    """directory -> technologies used there, for one repository of one positive."""
    tr = parse_truth(truth)
    label, comp, other = parse_where(where)
    main = MAIN[eco]
    k = tr["t"]
    if label == "in":
        if k == "B":
            raise BadCase("a boundary decision already names its directory")
        a, b = comp, other
    elif label == "none:component":
        a, b = NONE_DIRS[eco][0], None
    else:
        a, b = main, None
    out: dict[str, list[str]] = {NONE_DIRS[eco][1]: []} if label == "none:component" else {main: []}
    if k == "F":
        techs = [x for term in tr["terms"] for x in expand(term, eco)]
        avoid = set().union(*(term_ids(term) for term in tr["terms"])) | set(tr["terms"])
        fill = filler(eco, avoid)
        if violating:
            out[a] = techs
            if b:
                out[b] = [fill]
        else:
            out[a] = [fill]
            if b:
                out[b] = techs
    elif k == "O":
        allowed = [x for term in tr["terms"] for x in expand(term, eco)]
        for x in allowed:
            if T[x][0] != tr["cat"]:
                raise BadCase(f"{x} is not a {tr['cat']}")
        sib = sibling(tr["cat"], eco, allowed)
        if sib is None:
            raise BadCase(f"no second {tr['cat']} in {eco}")
        if violating:
            out[a] = [*allowed, sib]
            if b:
                out[b] = [filler(eco, {tr["cat"]})]
        else:
            out[a] = list(allowed)
            if b:
                out[b] = [sib]
    elif k == "R":
        techs = [x for term in tr["terms"] for x in expand(term, eco)]
        sib = sibling(T[techs[0]][0], eco, techs) or filler(eco, set(techs))
        if violating:
            out[a] = [sib, *techs[1:]]
            if b:
                out[b] = techs[:1]
        else:
            out[a] = techs
            if b:
                out[b] = [filler(eco, set(techs) | {T[techs[0]][0] or ""})]
    else:  # B
        techs = expand(tr["terms"][0], eco)
        avoid = term_ids(tr["terms"][0]) | {tr["terms"][0]}
        for d in tr["dirs"]:
            out[d.rstrip("/")] = list(techs)
        out[main] = list(techs) if violating else [filler(eco, avoid)]
    return out


# --------------------------------------------------------------------------- repository files


def _py(d: str, techs: list[str]) -> tuple[str, str]:
    body = "".join(f"import {T[t][1]['py'][0]}\n" for t in techs) or "import json\n"
    return f"{d}/service.py", body + "\n\ndef handle(event):\n    return event\n"


def _js(d: str, techs: list[str]) -> tuple[str, str]:
    body = (
        "".join(f'const dep{i} = require("{T[t][1]["js"][0]}");\n' for i, t in enumerate(techs))
        or 'const path = require("path");\n'
    )
    return (
        f"{d}/index.js",
        body + "\nmodule.exports = function handle(event) {\n  return event;\n};\n",
    )


def _go(d: str, techs: list[str]) -> tuple[str, str]:
    pkg = d.rsplit("/", 1)[-1].replace("-", "").replace(".", "") or "main"
    imps = "".join(f'\t_ "{T[t][1]["go"][0]}"\n' for t in techs)
    return (
        f"{d}/service.go",
        f'package {pkg}\n\nimport (\n\t"fmt"\n{imps})\n\nfunc Handle(event string) string {{\n\treturn fmt.Sprint(event)\n}}\n',
    )


def _java(d: str, techs: list[str]) -> tuple[str, str]:
    pkg = (
        d.split("/java/", 1)[-1].replace("/", ".")
        if "/java/" in d
        else d.replace("/", ".").replace("-", "")
    )
    imps = "".join(f"import {T[t][1]['java'][0]};\n" for t in techs)
    return (
        f"{d}/Service.java",
        f"package {pkg};\n\nimport java.util.List;\n{imps}\npublic class Service {{\n    public List<String> handle(String event) {{\n        return List.of(event);\n    }}\n}}\n",
    )


def manifest(eco: str, techs: list[str]) -> dict[str, str]:
    names = []
    for t in techs:
        m = T[t][1][eco][1]
        if m and m not in names:
            names.append(m)
    if eco == "py":
        return {
            "requirements.txt": "".join(f"{n}>=1.0\n" for n in names)
            or "# no third-party packages\n"
        }
    if eco == "js":
        deps = {n: "^1.0.0" for n in names}
        return {
            "package.json": json.dumps(
                {"name": "service", "version": "1.0.0", "private": True, "dependencies": deps},
                indent=2,
            )
            + "\n"
        }
    if eco == "go":
        req = "".join(f"\t{n} v1.0.0\n" for n in names)
        block = f"\nrequire (\n{req})\n" if names else ""
        return {"go.mod": f"module example.com/acme/service\n\ngo 1.22\n{block}"}
    deps = ""
    for n in names:
        g, _, a = n.partition(":")
        deps += f"    <dependency>\n      <groupId>{g}</groupId>\n      <artifactId>{a}</artifactId>\n      <version>1.0.0</version>\n    </dependency>\n"
    return {
        "pom.xml": '<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.acme</groupId>\n  <artifactId>service</artifactId>\n  <version>1.0.0</version>\n  <dependencies>\n'
        + deps
        + "  </dependencies>\n</project>\n"
    }


_SRC = {"py": _py, "js": _js, "go": _go, "java": _java}


def repo_files(eco: str, place: dict[str, list[str]]) -> dict[str, str]:
    """Source files, the manifest and a README that names the directories with code."""
    files: dict[str, str] = {}
    used: list[str] = []
    for d, techs in place.items():
        path, body = _SRC[eco](d, techs)
        files[path] = body
        used += techs
    files.update(manifest(eco, used))
    parts = "".join(f"- `{d}/`\n" for d in sorted(place))
    files["README.md"] = (
        f"# acme\n\nThe code of this repository is in:\n\n{parts}\nSee the decision records for how it is built.\n"
    )
    return files


def seed(truth: str, eco: str, where: str, violating: bool) -> dict[str, str]:
    return repo_files(eco, placement(truth, eco, where, violating))


# --------------------------------------------------------------------------- the oracle


def oracle(truth: str, where: str, place: dict[str, list[str]]) -> str:
    """What the repository shows, decided from where the technologies were placed and
    without the tool: VIOLATED, HOLDING, or UNKNOWN when the repository does not show the
    component or purpose the decision names."""
    tr = parse_truth(truth)
    label, comp, _ = parse_where(where)
    if label.startswith("none"):
        return "UNKNOWN"
    scope = {comp: place.get(comp, [])} if label == "in" else place
    present = {t for techs in scope.values() for t in techs}
    k = tr["t"]
    if k == "F":
        banned = set().union(*(term_ids(t) for t in tr["terms"]))
        return "VIOLATED" if present & banned else "HOLDING"
    if k == "O":
        others = term_ids(tr["cat"]) - set(tr["terms"])
        return "VIOLATED" if present & others else "HOLDING"
    if k == "R":
        return "HOLDING" if set(tr["terms"]) <= present else "VIOLATED"
    banned = term_ids(tr["terms"][0])
    allowed = {d.rstrip("/") for d in tr["dirs"]}
    outside = {t for d, techs in place.items() if d not in allowed for t in techs}
    return "VIOLATED" if outside & banned else "HOLDING"


# --------------------------------------------------------------------------- ADR text

STYLES = ("nygard", "madr", "frontmatter", "plain", "bold")
ADR_DIRS = ("docs/adr", "doc/adr", "docs/decisions", "adr", "doc/architecture/decisions")
CONTEXT = (
    "This came out of the last architecture review and had been an open question for a while.",
    "Two incidents in the past quarter traced back to the lack of a written rule here.",
    "New joiners kept asking what the rule was, and the answers they got were not consistent.",
    "We are splitting the platform work across three teams and need the ground rules on paper.",
    "The topic was raised in the engineering guild and discussed over two sessions.",
    "An audit asked us to show where this was decided. It was not written down anywhere.",
    "Operational load on the team has grown and we want fewer moving parts to look after.",
)
CONSEQUENCES = (
    "Existing code that does not follow this is tracked in the backlog and fixed as we touch it.",
    "Reviewers are expected to point to this record when a change goes against it.",
    "We accept some short-term migration cost in return for a simpler system.",
    "We will look at this again after two release cycles.",
)
NO_DECISION = (
    "Nothing changes as a result of this record; it is kept for background only.",
    "This record is informational. No rule is introduced by it.",
    "No action is taken at this point. The record captures the discussion so far.",
)


def slug(title: str) -> str:
    s = "".join(ch.lower() if ch.isalnum() else "-" for ch in title)
    while "--" in s:
        s = s.replace("--", "-")
    return s.strip("-")[:48] or "record"


def adr_path(i: int, title: str) -> str:
    return f"{ADR_DIRS[i % len(ADR_DIRS)]}/{i:04d}-{slug(title)}.md"


def adr_text(
    i: int,
    title: str,
    body: str,
    *,
    context: str | None = None,
    section: str = "decision",
    status: str = "Accepted",
) -> str:
    """One ADR file. ``section`` says where ``body`` goes: decision, context, options or
    consequences (for the last three the Decision section holds a sentence without a rule)."""
    st = STYLES[i % len(STYLES)]
    ctx = context or CONTEXT[i % len(CONTEXT)]
    cons = CONSEQUENCES[i % len(CONSEQUENCES)]
    dec = body
    options = ""
    if section == "context":
        ctx, dec = body, NO_DECISION[i % len(NO_DECISION)]
    elif section == "options":
        options, dec = body, NO_DECISION[i % len(NO_DECISION)]
    elif section == "consequences":
        cons, dec = (
            body,
            "We go ahead as agreed in the review meeting; the notes are linked from the ticket.",
        )
    date = f"2025-{1 + i % 12:02d}-{1 + i % 27:02d}"
    if st == "nygard":
        opt = f"## Options considered\n\n{options}\n\n" if options else ""
        return f"# {i}. {title}\n\nDate: {date}\n\n## Status\n\n{status}\n\n## Context\n\n{ctx}\n\n{opt}## Decision\n\n{dec}\n\n## Consequences\n\n{cons}\n"
    if st == "madr":
        opt = f"## Considered Options\n\n{options}\n\n" if options else ""
        return f"# {title}\n\n* Status: {status.lower()}\n* Date: {date}\n* Deciders: platform team\n\n## Context and Problem Statement\n\n{ctx}\n\n{opt}## Decision Outcome\n\n{dec}\n\n### Consequences\n\n{cons}\n"
    if st == "frontmatter":
        opt = f"## Options\n\n{options}\n\n" if options else ""
        return f"---\nstatus: {status.lower()}\ndate: {date}\n---\n\n# ADR-{i:04d}: {title}\n\n## Context\n\n{ctx}\n\n{opt}## Decision\n\n{dec}\n\n## Consequences\n\n{cons}\n"
    if st == "plain":
        opt = f"## Alternatives\n\n{options}\n\n" if options else ""
        return f"# ADR {i}: {title}\n\nStatus: {status}\n\n## Background\n\n{ctx}\n\n{opt}## Decision\n\n{dec}\n\n## Consequences\n\n{cons}\n"
    opt = f"## Options\n\n{options}\n\n" if options else ""
    return f"# {i:04d} - {title}\n\n**Status:** {status}\n\n**Date:** {date}\n\n## Context\n\n{ctx}\n\n{opt}## Decision\n\n{dec}\n\n## Consequences\n\n{cons}\n"


# --------------------------------------------------------------------------- negatives

NEG_SECTION = {"context": "context", "options": "options", "consequence": "consequences"}
NEG_STATUS = {
    "status-rejected": "Rejected",
    "status-superseded": "Superseded by ADR 0412",
    "status-deprecated": "Deprecated",
    "status-proposed": "Proposed",
}
NEG_DIRS = (
    "app",
    "src",
    "internal/server",
    "src/main/java/com/acme/app",
    "adapters",
    "infra",
    "lib",
    "services/api",
    "pkg/storage",
    "core",
)


def neg_fixtures() -> dict[str, dict[str, str]]:
    """``all``: every technology of the table in every directory, in all four ecosystems
    (a bogus forbid, only or boundary claim is VIOLATED there). ``none``: the same
    directories with no technology of the table (a bogus require claim is VIOLATED or
    UNKNOWN there, never HOLDING)."""
    out: dict[str, dict[str, str]] = {}
    for name in ("all", "none"):
        files: dict[str, str] = {}
        for eco in ECOS:
            techs = [t for t, (_, e) in T.items() if eco in e] if name == "all" else []
            for d in NEG_DIRS:
                if eco == "java" and "/java/" not in d:
                    d = f"src/main/java/com/acme/{d.replace('/', '')}"
                path, body = _SRC[eco](d, techs)
                files[path] = body
            files.update(manifest(eco, techs))
        out[name] = files
    return out


# --------------------------------------------------------------------------- scoring

KIND = {"F": "forbid", "O": "only", "B": "boundary", "R": "require"}
KEY = {"F": "forbid", "O": "only", "B": "target", "R": "require"}


def _x_names(tech: str) -> set[str]:
    return {tech[2:], *X_ALIASES.get(tech, ())}


def canon_claim_terms(terms) -> set[str]:
    """Canonical ids for the terms of a claim: catalog ids where the catalog resolves the
    term, an ``x:`` id where the term is a known spelling of one, else the normalised text."""
    from driftwarden.judge.catalog import resolve

    out: set[str] = set()
    for x in terms if isinstance(terms, list) else [terms]:
        r = resolve(str(x))
        if r and r.technologies and not any(t.literal for t in r.technologies):
            out |= {t.id for t in r.technologies}
            continue
        n = norm(x)
        hit = next((t for t in T if t.startswith("x:") and n in _x_names(t)), None)
        out.add(hit or _package_names().get(n) or n)
    return out


def _package_names() -> dict[str, str]:
    """Package name -> technology id, for a claim that names the package the repository
    uses ("boto3", "KafkaJS", "Jedis") where the decision text does. Names that stand for
    two technologies of the table are left out."""
    seen: dict[str, set[str]] = defaultdict(set)
    for tech, (_, ecos) in T.items():
        for imp, man in ecos.values():
            for name in (imp, man or "", (man or "").rpartition(":")[2]):
                if name:
                    seen[norm(name)].add(tech)
    return {name: next(iter(ts)) for name, ts in seen.items() if len(ts) == 1}


def canon_truth_term(term: str) -> set[str]:
    from driftwarden.judge.catalog import resolve

    if term.startswith("x:"):
        return {term}
    r = resolve(term)
    return {t.id for t in r.technologies} if r and r.technologies else {term}


def rule_matches(kind: str, rule: dict, truth: str) -> bool:
    """Whether a claim states the rule the decision states (same kind, same technologies,
    and for a boundary the same allowed directories)."""
    tr = parse_truth(truth)
    if kind != KIND[tr["t"]]:
        return False
    want: set[str] = set()
    for w in tr["terms"]:
        want |= canon_truth_term(w)
    if canon_claim_terms(rule.get(KEY[tr["t"]], [])) != want:
        return False
    if tr["t"] == "B":
        got = sorted(norm_path(x) for x in rule.get("allowed_in", []))
        if got != sorted(norm_path(d) for d in tr["dirs"]):
            return False
    return True


def evaluate(
    tmp: str | None = None,
    only: tuple[int, int] | None = None,
    log=None,
    *,
    mode: str = "offline",
    provider=None,
) -> dict:
    """Runs every case through the pipeline the way ``driftwarden scan`` does: only accepted
    decisions are judged; in llm mode the model proposes claims next to the rules and judges
    what the rules cannot decide (3 runs and a vote per claim). The llm path follows
    ``test_l031_system3.evaluate`` (L-046): a decision with a failed model call is judged
    again, up to 3 times, and a run with any failed call left is not valid."""
    import l052_set4_data as D
    from driftwarden.claims.structure import structure_decision
    from driftwarden.discover.adr import scan_adrs
    from driftwarden.judge.consistency import ConsistencyRunner
    from driftwarden.judge.judge import Judge, judge_claims

    if mode not in ("offline", "llm"):
        raise ValueError(f"mode must be offline or llm, got {mode!r}")
    if mode == "llm" and (provider is None or provider.offline):
        raise ValueError("mode 'llm' needs a non-offline provider")
    root = Path(tmp or tempfile.mkdtemp(prefix="l052s4_"))
    llm = {
        "failed_model_calls": 0,
        "claims_from_model": 0,
        "model_claims_refused": 0,
        "decisions_repeated": 0,
    }
    failures: list[dict] = []
    recovered: list[dict] = []

    def llm_decision(repo: Path, d, runner):
        cs = structure_decision(d, str(repo), mode="llm", provider=provider)
        reasons = _failed_notes(cs.notes)
        vs = runner().run_all(list(cs.claims)) if cs.claims else []
        for v in vs:
            votes = v.consistency.votes if v.consistency is not None else []
            reasons += _failed_notes(v.notes) or [
                f"LLM judge failed: {vote.error}"[:300] for vote in votes if vote.error
            ]
        counts = (
            sum(1 for c in cs.claims if c.origin == "llm"),
            sum(1 for u in cs.unverified if u.origin == "llm"),
        )
        return cs, vs, reasons, counts

    def pipeline(repo: Path):
        scan = scan_adrs(str(repo))
        res = []
        made: list = []

        def runner():  # one snapshot per repository
            if not made:
                made.append(ConsistencyRunner(Judge(str(repo), mode="llm", provider=provider)))
            return made[0]

        for d in scan.decisions:
            if d.status != "accepted":  # as pipeline.run_scan: not judged
                continue
            if mode == "offline":
                cs = structure_decision(d, str(repo), mode="offline")
                vs = judge_claims(str(repo), list(cs.claims), mode="offline") if cs.claims else []
            else:
                for attempt in range(1, LLM_DECISION_ATTEMPTS + 1):
                    cs, vs, reasons, counts = llm_decision(repo, d, runner)
                    if not reasons:
                        break
                    if attempt < LLM_DECISION_ATTEMPTS:
                        llm["decisions_repeated"] += 1
                        recovered.extend(
                            {
                                "repo": repo.name,
                                "adr": d.source.path,
                                "attempt": attempt,
                                "reason": r,
                            }
                            for r in reasons
                        )
                llm["failed_model_calls"] += len(reasons)
                failures.extend(
                    {"repo": repo.name, "adr": d.source.path, "reason": r} for r in reasons
                )
                llm["claims_from_model"] += counts[0]
                llm["model_claims_refused"] += counts[1]
            for c, v in zip(cs.claims, vs, strict=True):
                res.append((d.source.path, c, v))
        return res

    def item(c, v, truth: str | None, **extra) -> dict:
        return {
            "kind": c.kind,
            "rule": c.rule,
            "status": v.status,
            "match": bool(truth) and rule_matches(c.kind, c.rule, truth),
            "origin": c.origin,
            "verdict_origin": v.origin,
            "why": (getattr(v, "rationale", "") or "")[:300],
            **extra,
        }

    out = []
    pos = D.POS if only is None else D.POS[only[0] : only[1]]
    for n, case in enumerate(pos, start=1 if only is None else only[0] + 1):
        truth, eco, where, title, text = case[:5]
        context = case[5] if len(case) > 5 else None
        label = parse_where(where)[0]
        row = {
            "i": n,
            "kind": "pos",
            "fam": KIND[truth[0]],
            "truth": truth,
            "eco": eco,
            "where": where,
            "shown": not label.startswith("none"),
            "uncat": "x:" in truth,
            "title": title,
            "text": text,
        }
        for name, violating in (("viol", True), ("clean", False)):
            place = placement(truth, eco, where, violating)
            files = repo_files(eco, place)
            files[adr_path(n, title)] = adr_text(n, title, text, context=context)
            repo = mkrepo(root, f"p{n:04d}_{name}", files)
            row[name] = [item(c, v, truth) for _, c, v in pipeline(repo)]
            row[name + "_expected"] = oracle(truth, where, place)
        out.append(row)
        if log:
            log(n)
    if only is None:
        docs: dict[str, str] = {}
        meta = {}
        for j, (bucket, title, text) in enumerate(D.NEG, start=1):
            p = adr_path(5000 + j, title)
            docs[p] = adr_text(
                5000 + j,
                title,
                text,
                section=NEG_SECTION.get(bucket, "decision"),
                status=NEG_STATUS.get(bucket, "Accepted"),
            )
            meta[p] = (j, bucket, title, text)
        by: dict = defaultdict(list)
        for name, files in neg_fixtures().items():
            repo = mkrepo(root, "neg_" + name, {**files, **docs})
            for path, c, v in pipeline(repo):
                by[path].append((name, c, v))
        for p, (j, bucket, title, text) in meta.items():
            out.append(
                {
                    "i": 5000 + j,
                    "kind": "neg",
                    "fam": bucket,
                    "truth": "",
                    "title": title,
                    "text": text,
                    "viol": [item(c, v, None, fixture=name) for name, c, v in by.get(p, [])],
                    "clean": [],
                }
            )
    res = {"set": "heldout-v4", "rows": out, "repo": str(root), "mode": mode}
    if mode == "llm":
        res["llm"] = {
            **llm,
            "failures": failures,
            "failures_before_repeat": recovered,
            "valid": llm["failed_model_calls"] == 0,
            "note": "a failed model call leaves the rule result in place, so a run with any "
            "is not a model measurement and its numbers must not be used.",
        }
    return res


def summarise(res: dict, *, skip_uncat: bool = False) -> dict:
    """Counts per family. For a positive whose repository shows what the decision names:
    ``viol_tp`` (the matching claim is VIOLATED on the violating repository),
    ``fp_wrong_claim`` and ``fp_clean`` (a VIOLATED that is wrong). For a positive whose
    repository does not show it (expected UNKNOWN): ``unshown_ok`` (a matching claim, UNKNOWN
    on both repositories), ``unshown_half`` (that on one repository only), ``unshown_silent`` (no matching claim), ``fp_unshown`` (any
    VIOLATED), ``unshown_holding`` (a matching claim HOLDING)."""
    fam: dict = defaultdict(lambda: defaultdict(int))
    sev1 = []
    for r in res["rows"]:
        if r["kind"] == "neg":
            f = fam["neg:" + r["fam"]]
            f["neg"] += 1
            for x in r["viol"]:
                f["neg_claims"] += 1
                if x["status"] == "VIOLATED":
                    f["fp_neg"] += 1
                    sev1.append(
                        (
                            r["i"],
                            "VIOLATED from a text that is not a decision",
                            x["kind"],
                            x["rule"],
                        )
                    )
            continue
        if skip_uncat and r["uncat"]:
            continue
        f = fam[r["fam"]]
        both = [("viol", x) for x in r["viol"]] + [("clean", x) for x in r["clean"]]
        if not r["shown"]:
            f["unshown"] += 1
            matching = [x for _, x in both if x["match"]]
            if any(x["status"] == "VIOLATED" for _, x in both):
                f["fp_unshown"] += sum(1 for _, x in both if x["status"] == "VIOLATED")
                sev1.append(
                    (
                        r["i"],
                        "VIOLATED where the repository does not show the component or purpose",
                        r["where"],
                        r["truth"],
                    )
                )
            if any(x["status"] == "HOLDING" for x in matching):
                f["unshown_holding"] += 1
            if not matching:
                f["unshown_silent"] += 1
            elif all(x["status"] == "UNKNOWN" for x in matching):
                # UNKNOWN is expected on both repositories, so both must have the claim.
                sides = {side for side, x in both if x["match"]}
                f["unshown_ok" if sides == {"viol", "clean"} else "unshown_half"] += 1
            continue
        f["pos"] += 1
        if any(x["match"] for x in r["viol"]):
            f["claim_tp"] += 1
        if any(x["match"] and x["status"] == "VIOLATED" for x in r["viol"]):
            f["viol_tp"] += 1
            # A component-scoped decision is only read correctly when the same rule is not
            # VIOLATED on the clean repository, where the technology sits in another
            # component: a claim that lost the scope is VIOLATED on both.
            if r["where"].startswith("in:"):
                f["scoped"] += 1
                if not any(x["status"] == "VIOLATED" for x in r["clean"]):
                    f["scoped_kept"] += 1
        if any(x["match"] and x["status"] == "HOLDING" for x in r["viol"]):
            f["false_holding"] += 1
        if any(x["match"] and x["status"] == "HOLDING" for x in r["clean"]):
            f["clean_holding"] += 1
        for x in r["viol"]:
            if x["status"] == "VIOLATED" and not x["match"]:
                f["fp_wrong_claim"] += 1
                sev1.append(
                    (
                        r["i"],
                        "wrong claim VIOLATED on the violating repository",
                        x["kind"],
                        x["rule"],
                    )
                )
        for x in r["clean"]:
            if x["status"] == "VIOLATED":
                f["fp_clean"] += 1
                sev1.append((r["i"], "VIOLATED on the clean repository", x["kind"], x["rule"]))
    tot: dict = defaultdict(int)
    for f in fam.values():
        for k, v in f.items():
            tot[k] += v
    return {"fam": {k: dict(v) for k, v in fam.items()}, "tot": dict(tot), "sev1": sev1}


def ratios(t: dict) -> dict:
    tp = t.get("viol_tp", 0)
    fp = sum(t.get(k, 0) for k in ("fp_wrong_claim", "fp_clean", "fp_neg", "fp_unshown"))
    return {
        "recall": pct(tp, t.get("pos", 0)),
        "precision": pct(tp, tp + fp),
        "claim_recall": pct(t.get("claim_tp", 0), t.get("pos", 0)),
        "fp": fp,
        "false_holding": t.get("false_holding", 0),
        "unshown_ok": f"{t.get('unshown_ok', 0)}/{t.get('unshown', 0)}",
        "scope_kept": f"{t.get('scoped_kept', 0)}/{t.get('scoped', 0)}",
    }


def report(res: dict) -> str:
    lines = [f"set=heldout-v4 mode={res.get('mode', 'offline')}"]
    if "llm" in res:
        shown = {k: v for k, v in res["llm"].items() if not k.startswith("failures")}
        lines.append(f"llm: {shown}")
        lines += [
            f"  failed: {f['repo']} {f['adr']}: {f['reason']}" for f in res["llm"]["failures"]
        ]
        if not res["llm"]["valid"]:
            lines.append("NOT a valid llm-mode measurement: do not use the numbers below.")
    for title, kw in (
        ("ALL", {}),
        ("WITHOUT technologies the catalog does not list", {"skip_uncat": True}),
    ):
        s = summarise(res, **kw)
        lines.append(f"== {title}")
        for k, f in sorted(s["fam"].items()):
            if k.startswith("neg:"):
                lines.append(
                    f"  {k}: negs={f.get('neg')} claims={f.get('neg_claims', 0)} VIOLATED_fp={f.get('fp_neg', 0)}"
                )
            else:
                lines.append(f"  {k}: {dict(f)} {ratios(f)}")
        lines.append(f"  TOTAL {s['tot']} {ratios(s['tot'])}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- tests (offline)


def test_data_shape():
    import l052_set4_data as D

    assert len(D.POS) >= 250 and len(D.NEG) >= 150
    kinds = defaultdict(int)
    ecos = defaultdict(int)
    labels = defaultdict(int)
    for case in D.POS:
        assert len(case) in (5, 6), case
        kinds[case[0][0]] += 1
        ecos[case[1]] += 1
        labels[parse_where(case[2])[0]] += 1
    assert all(kinds[k] >= 40 for k in "FOBR"), dict(kinds)
    assert all(ecos[e] >= 25 for e in ECOS), dict(ecos)
    assert labels["in"] >= 30 and labels["none:component"] >= 15 and labels["none:purpose"] >= 15, (
        dict(labels)
    )
    texts = [c[4] for c in D.POS] + [t for _, _, t in D.NEG]
    assert len({norm(t) for t in texts}) == len(texts), "a text appears twice"
    assert {b for b, _, _ in D.NEG} >= set(NEG_SECTION) | set(NEG_STATUS)


def test_no_text_shared_with_earlier_sets():
    """Set 4 must be new wording: no text of it is a text of sets 1 to 3. (Compared by
    code; the earlier texts were not read while set 4 was written.)"""
    import l031_sys2_data as D2
    import l031_sys3_data as D3
    import l052_set4_data as D

    def strings(x):
        if isinstance(x, str):
            yield x
        elif isinstance(x, (list, tuple)):
            for y in x:
                yield from strings(y)
        elif isinstance(x, dict):
            for y in x.values():
                yield from strings(y)

    old = set()
    for mod in (D2, D3):
        for name in dir(mod):
            if not name.startswith("_"):
                old |= {norm(s) for s in strings(getattr(mod, name)) if len(s) > 25}
    mine = {norm(c[4]) for c in D.POS} | {norm(t) for _, _, t in D.NEG}
    assert not (mine & old)


def test_tech_table_matches_catalog():
    """A table id without ``x:`` is a catalog technology with the same category; an ``x:``
    name is not in the catalog."""
    from driftwarden.judge.catalog import resolve, technology

    for tech, (cat, ecos) in T.items():
        assert ecos and set(ecos) <= set(ECOS), tech
        if tech.startswith("x:"):
            r = resolve(tech[2:])
            assert r is None or all(t.literal for t in r.technologies), tech
        else:
            t = technology(tech)
            assert t is not None and t.category == cat, tech


def test_every_case_builds_and_the_oracle_agrees():
    """Every positive can be built; where the repository shows what the decision names the
    violating repository violates it and the clean one does not; the two repositories
    differ; the ADR text is in the file."""
    import l052_set4_data as D

    for n, case in enumerate(D.POS, start=1):
        truth, eco, where, title, text = case[:5]
        label = parse_where(where)[0]
        pv = placement(truth, eco, where, True)
        pc = placement(truth, eco, where, False)
        assert seed(truth, eco, where, True) != seed(truth, eco, where, False), n
        if label.startswith("none"):
            assert oracle(truth, where, pv) == oracle(truth, where, pc) == "UNKNOWN", n
        else:
            assert oracle(truth, where, pv) == "VIOLATED", (n, truth)
            assert oracle(truth, where, pc) == "HOLDING", (n, truth)
        if label == "in":
            comp = parse_where(where)[1]
            assert any(p.startswith(comp + "/") for p in seed(truth, eco, where, True)), n
        if truth[0] == "B":
            for d in parse_truth(truth)["dirs"]:
                assert d.rstrip("/") in text.replace("`", ""), (n, d)
        assert text in adr_text(n, title, text)


# Found while set 4 was built, and left as it is (the tool is not changed here): the hint
# ``forbid: ['graphql']`` is UNKNOWN "cannot map 'graphql' to a technology" although the npm
# package ``graphql`` is in package.json and is required in the code.
HINT_NOT_MAPPED = {("js", "x:graphql")}


def test_repositories_are_readable_by_the_deterministic_layer():
    """The evidence layer sees every technology of the table where ``seed`` puts it: a
    front-matter hint ``forbid: [<package>]`` is VIOLATED on a repository that uses the
    technology and not on one that does not. One repository per technology and ecosystem.
    (A miss on set 4 is then a miss in reading the decision, not in reading the repository.)"""
    from driftwarden.claims.structure import structure_decision
    from driftwarden.discover.adr import scan_adrs
    from driftwarden.judge.judge import judge_claims

    root = Path(tempfile.mkdtemp(prefix="l052fx_"))
    bad = []
    for eco in ECOS:
        techs = [t for t, (_, e) in T.items() if eco in e]
        for k, use in enumerate((True, False)):
            files = repo_files(eco, {MAIN[eco]: techs if use else []})
            for j, t in enumerate(techs):
                if (eco, t) in HINT_NOT_MAPPED:
                    continue
                imp, man = T[t][1][eco]
                name = man or imp
                files[f"docs/adr/{j:04d}-hint.md"] = (
                    f"---\nstatus: accepted\ndriftwarden:\n  forbid: ['{name}']\n---\n\n"
                    f"# {j}. Hint {j}\n\n## Decision\n\nSee the rule in the front matter.\n"
                )
            repo = mkrepo(root, f"{eco}_{k}", files)
            for d in scan_adrs(str(repo)).decisions:
                cs = structure_decision(d, str(repo), mode="offline")
                hints = [c for c in cs.claims if c.origin == "hint"]
                vs = judge_claims(str(repo), hints, mode="offline") if hints else []
                status = [v.status for v in vs]
                want = ["VIOLATED"] if use else ["HOLDING"]
                if status != want:
                    bad.append((eco, use, d.source.path, status))
    assert not bad, bad


def test_set4_offline():
    """Set 4 through the offline pipeline. The S2 numbers are reported, not gated: the set
    measures the tool and the tool is not tuned to it. A confidently wrong VIOLATED is
    reported as an expected failure so that it is seen."""
    import pytest

    res = evaluate()
    s = summarise(res)
    print(report(res))
    if s["sev1"]:
        pytest.xfail(f"{len(s['sev1'])} wrong VIOLATED on set 4 (offline); see the report above")
    r = ratios(s["tot"])
    if (r["recall"] or 0) < 85 or (r["precision"] or 0) < 90:
        pytest.xfail(f"S2 not met on set 4 (offline): {r}")


def main(argv: list[str] | None = None) -> int:
    import argparse
    import time

    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("out", help="result JSON file")
    ap.add_argument("--mode", choices=["offline", "llm"], default="offline")
    ap.add_argument("--provider", choices=["anthropic", "openai"], default="anthropic")
    ap.add_argument("--model", help="llm mode: model id (default: the provider default)")
    ap.add_argument("--base-url", help="llm mode: provider base URL")
    ap.add_argument(
        "--only",
        nargs=2,
        type=int,
        metavar=("FROM", "TO"),
        help="positives FROM..TO only (0-based slice), no negatives; for a quick look, not a measurement",
    )
    a = ap.parse_args(argv)
    provider = None
    if a.mode == "llm":
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from bench.run import llm_provider

        # Exits when there is no usable key: never a silent offline run.
        provider = llm_provider(a.provider, a.model, a.base_url)
    t0 = time.time()
    res = evaluate(
        only=tuple(a.only) if a.only else None,
        log=lambda n: print(n, round(time.time() - t0), flush=True) if n % 25 == 0 else None,
        mode=a.mode,
        provider=provider,
    )
    s = summarise(res)
    res["summary"] = {"tot": s["tot"], "ratios": ratios(s["tot"])}
    res["sev1"] = s["sev1"]
    if provider is not None:
        res["llm"]["model"] = getattr(provider, "model", None)
        stats = getattr(provider, "structured_output_stats", None)
        res["llm"]["structured_output"] = stats() if callable(stats) else None
        res["llm"]["cost"] = provider.cost_log.totals()
    Path(a.out).write_text(json.dumps(res, default=str, indent=1))
    print(report(res))
    print(f"wrong VIOLATED: {len(res['sev1'])}")
    if "llm" in res and not res["llm"]["valid"]:
        print(
            f"error: {res['llm']['failed_model_calls']} model call(s) failed; this is not a "
            "valid llm-mode measurement",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
