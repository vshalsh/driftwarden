"""Built-in technology catalog: what a claim term means in manifests and imports.

A claim says "PostgreSQL is the only datastore" or "No cloud SDK outside
adapters/". To check it deterministically, the judge must know which
dependencies and imports *are* PostgreSQL, and which other technologies are
datastores. This module is that table. It is deliberately small, generic and
easy to extend; it is not an attempt to list every package in every ecosystem.

**Technologies.** A :class:`Technology` has an ``id`` (``"mongodb"``), a
``category`` (``"datastore"``), ``aliases`` (the words an ADR uses for it:
``"mongo"``, ``"mongodb"``) and ``patterns``. A pattern is
``"<namespace>:<glob>"``; the glob is matched (``fnmatch``, case-insensitive) on:

============  ===============================================================
namespace     matched against
============  ===============================================================
``pypi``      PyPI distribution names (PEP 503-normalised on both sides)
``py``        Python import modules (the top-level name *and* the dotted path)
``npm``       npm package names, and JS/TS import package names
``maven``     Maven/Gradle coordinates ``group:artifact``
``java``      Java import names (``com.mongodb.client.MongoClient``)
``go``        Go module paths (go.mod) and Go import paths
``nuget``     NuGet package ids
``docker``    container images, by repository basename (``bitnami/redis`` -> ``redis``)
              and by full canonical name
``terraform`` Terraform provider / module sources
============  ===============================================================

**Categories.** :data:`CATEGORIES` maps a category id to the phrases an ADR uses
for it ("datastore", "database", "message broker", "cloud SDK", ...).
``only``-claims use it to find *other members* of the same category; boundary
claims use it when the restricted thing is a category ("cloud SDK").

**Extending.** Call :func:`register_technology` / :func:`register_category`
(e.g. from a plugin or a test), or add entries below. Ids must be unique; a
technology may name a category that is not in :data:`CATEGORIES` only if that
category is registered too.

**Literal fallback.** A term that is neither a technology alias nor a category
phrase, but looks like a package name (one token such as ``boto3``,
``requests``, ``@aws-sdk/client-s3``, ``org.mongodb:mongodb-driver-sync``), is
matched literally against every namespace (see :func:`literal_technology`).
Plain words, programming languages and protocols are never literal matches:
they yield no resolution, and the judge reports UNKNOWN rather than guess.

Terraform: providers are matched by source (``hashicorp/aws`` -> AWS, ``hashicorp/google``
-> GCP, ``hashicorp/azurerm`` -> Azure, ``mongodb/mongodbatlas``, ``confluentinc/confluent``,
``elastic/ec``, ...). Terraform *resources* (``aws_db_instance`` with
``engine = "postgres"``) are not parsed by the manifest layer, so a datastore created
only as a managed cloud resource is not seen.

**Unknown names (L-049).** A literal match is a guess that the ADR's word is the
package name. "PyTorch" is imported as ``torch`` and "Oracle" as ``oracledb``, so
finding nothing called ``pytorch`` proves nothing. The judge therefore treats an
unmatched literal as UNKNOWN "cannot map", unless the catalog itself spells that
name out as a package (:func:`known_package`: ``boto3``, ``psycopg2``). A literal
that does match a dependency or an import is a finding as before.

Known limits: the catalog is name-based. A technology used through a generic client
is not seen; for the AWS services in the catalog (DynamoDB, SQS, S3) a generic AWS
client in the repository (``boto3``; ``Technology.via``) makes a forbid claim UNKNOWN
instead of HOLDING. A URL in config (``mongodb://`` in an env file) and vendored
source code are not seen.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

# --------------------------------------------------------------------------- types

NAMESPACES = ("pypi", "py", "npm", "maven", "java", "go", "nuget", "docker", "terraform")


@dataclass(frozen=True)
class Technology:
    """One technology: how ADRs name it and how it shows up in code."""

    id: str
    category: str | None
    aliases: tuple[str, ...] = ()
    patterns: tuple[str, ...] = ()
    literal: bool = field(default=False, compare=False)
    """True for a pseudo-technology built from a literal package-like term."""
    via: tuple[str, ...] = field(default=(), compare=False)
    """Patterns of generic clients that can reach this technology without any package of
    its own (DynamoDB through ``boto3``). When one of them is present and no own pattern
    matched, absence of the technology cannot be claimed (L-049)."""

    def __post_init__(self) -> None:
        for p in (*self.patterns, *self.via):
            ns, sep, glob = p.partition(":")
            if not sep or ns not in NAMESPACES or not glob:
                raise ValueError(f"{self.id}: bad pattern {p!r} (want '<namespace>:<glob>')")

    def globs(self, namespace: str) -> list[str]:
        pre = namespace + ":"
        return [p[len(pre) :] for p in self.patterns if p.startswith(pre)]

    def generic_clients(self) -> Technology | None:
        """A pseudo-technology matching the generic clients in ``via``, or None."""
        if not self.via:
            return None
        return Technology(id=f"{self.id} (generic client)", category=None, patterns=self.via)


@dataclass(frozen=True)
class Resolution:
    """What a claim term resolved to."""

    term: str
    kind: str  # "technology" | "category" | "literal"
    technologies: tuple[Technology, ...]
    category: str | None = None

    @property
    def label(self) -> str:
        if self.kind == "category":
            return f"category {self.category}"
        return ", ".join(t.id for t in self.technologies)


# --------------------------------------------------------------------------- tables

CATEGORIES: dict[str, tuple[str, ...]] = {
    "datastore": (
        "datastore", "data store", "database", "db", "primary database", "relational database",
        "sql database", "document store", "document database", "nosql database",
        "persistence store", "storage backend", "primary datastore",
    ),
    "cache": (
        "cache",
        "caching",
        "cache layer",
        "caching layer",
        "cache tier",
        "caching tier",
        "cache store",
        "cache server",
        "in-memory cache",
    ),
    "queue": (
        "queue", "message queue", "message broker", "broker", "messaging", "messaging system",
        "event bus", "event broker", "streaming platform", "pub/sub", "task queue", "job queue",
    ),
    "http-client": (
        "http client", "http library", "http client library", "http", "http requests",
        "rest client",
    ),
    "web-framework": (
        "web framework", "backend framework", "api framework", "http framework",
        "server framework", "web server framework",
    ),
    "frontend-framework": (
        "frontend framework", "front-end framework", "ui framework", "ui library",
        "frontend library", "front-end library", "spa framework",
    ),
    "orm": ("orm", "object relational mapper", "object-relational mapper"),
    "logging": ("logging", "logger", "logging library", "log library", "structured logging"),
    "cloud-sdk": (
        "cloud sdk", "cloud provider sdk", "cloud client", "cloud library", "cloud api client",
    ),
    "search": ("search engine", "search index", "full-text search engine"),
    "vendor-sdk": (
        "vendor sdk", "third-party sdk", "third party sdk", "saas sdk", "vendor api client",
    ),
}  # fmt: skip

_T = Technology

# The AWS clients that reach any AWS service without a package per service.
_AWS_GENERIC = (
    "pypi:boto3", "pypi:botocore", "pypi:aioboto3", "pypi:aiobotocore", "pypi:boto",
    "py:boto3", "py:botocore", "py:aioboto3", "py:aiobotocore", "py:boto", "npm:aws-sdk",
    "maven:com.amazonaws:aws-java-sdk", "maven:com.amazonaws:aws-java-sdk-bundle",
    "maven:software.amazon.awssdk:aws-sdk-java", "nuget:awssdk.core",
    "go:github.com/aws/aws-sdk-go", "go:github.com/aws/aws-sdk-go/aws*",
    "go:github.com/aws/aws-sdk-go-v2", "go:github.com/aws/aws-sdk-go-v2/aws*",
    "go:github.com/aws/aws-sdk-go-v2/config*",
)  # fmt: skip

TECHNOLOGIES: list[Technology] = [
    # ---- datastores
    _T("postgresql", "datastore", ("postgresql", "postgres", "postgre sql", "pgsql"), (
        "pypi:psycopg2", "pypi:psycopg2-binary", "pypi:psycopg", "pypi:psycopg-binary",
        "pypi:asyncpg", "pypi:pg8000", "py:psycopg2", "py:psycopg", "py:asyncpg", "py:pg8000",
        "npm:pg", "npm:pg-promise", "npm:postgres", "maven:org.postgresql:*",
        "java:org.postgresql*", "go:github.com/lib/pq*", "go:github.com/jackc/pgx*",
        "nuget:npgsql*", "docker:postgres", "docker:postgresql",
        "terraform:*cyrilgdn/postgresql",
    )),
    _T("mysql", "datastore", ("mysql", "mariadb"), (
        "pypi:mysqlclient", "pypi:pymysql", "pypi:mysql-connector-python", "pypi:aiomysql",
        "py:mysqldb", "py:pymysql", "py:mysql.connector*", "py:aiomysql", "npm:mysql",
        "npm:mysql2", "npm:mariadb", "maven:mysql:mysql-connector-java", "maven:com.mysql:*",
        "maven:org.mariadb.jdbc:*", "java:com.mysql*", "java:org.mariadb*", "pypi:mariadb",
        "py:mariadb", "go:github.com/go-sql-driver/mysql*",
        "nuget:mysql.data*", "nuget:mysqlconnector*", "docker:mysql", "docker:mariadb",
        "terraform:*petoju/mysql",
    )),
    _T("sqlite", "datastore", ("sqlite", "sqlite3"), (
        "py:sqlite3", "pypi:aiosqlite", "py:aiosqlite", "npm:sqlite3", "npm:better-sqlite3",
        "maven:org.xerial:sqlite-jdbc", "java:org.sqlite*", "go:github.com/mattn/go-sqlite3*",
        "nuget:microsoft.data.sqlite*", "nuget:system.data.sqlite*",
    )),
    _T("mongodb", "datastore", ("mongodb", "mongo", "mongo db"), (
        "pypi:pymongo", "pypi:motor", "pypi:mongoengine", "pypi:beanie", "py:pymongo",
        "py:motor", "py:mongoengine", "py:beanie", "npm:mongodb", "npm:mongoose",
        "maven:org.mongodb:*", "java:com.mongodb*",
        "maven:org.springframework.data:spring-data-mongodb*",
        "maven:org.springframework.boot:spring-boot-starter-data-mongodb*",
        "java:org.springframework.data.mongodb*", "go:go.mongodb.org/mongo-driver*",
        "nuget:mongodb.driver*", "docker:mongo", "docker:mongodb",
        "docker:mongodb-community-server", "terraform:*mongodb/mongodbatlas",
    )),
    _T("cassandra", "datastore", ("cassandra", "apache cassandra", "scylladb", "scylla"), (
        "pypi:cassandra-driver", "py:cassandra", "npm:cassandra-driver",
        "maven:com.datastax.oss:*", "java:com.datastax*",
        "java:org.springframework.data.cassandra*",
        "maven:org.springframework.boot:spring-boot-starter-data-cassandra*",
        "go:github.com/gocql/gocql*",
        "docker:cassandra", "docker:scylla",
    )),
    _T("dynamodb", "datastore", ("dynamodb", "dynamo db", "amazon dynamodb"), (
        "npm:@aws-sdk/client-dynamodb", "npm:@aws-sdk/lib-dynamodb", "pypi:pynamodb",
        "py:pynamodb", "maven:software.amazon.awssdk:dynamodb*",
        "java:software.amazon.awssdk.services.dynamodb*",
        "maven:com.amazonaws:aws-java-sdk-dynamodb", "java:com.amazonaws.services.dynamodbv2*",
        "go:github.com/aws/aws-sdk-go/service/dynamodb*",
        "go:github.com/aws/aws-sdk-go-v2/service/dynamodb*", "nuget:awssdk.dynamodbv2",
        "docker:dynamodb-local",
    ), via=_AWS_GENERIC),
    _T("oracle", "datastore", ("oracle", "oracle database", "oracle db", "oracledb"), (
        "pypi:oracledb", "pypi:cx-oracle", "py:oracledb", "py:cx_oracle", "npm:oracledb",
        "maven:com.oracle.database.jdbc:*", "java:oracle.jdbc*",
        "go:github.com/sijms/go-ora*", "go:github.com/godror/godror*",
        "nuget:oracle.manageddataaccess*", "docker:oracle-xe", "docker:oracle-free",
    )),
    _T("mssql", "datastore",
       ("sql server", "mssql", "ms sql", "ms sql server", "microsoft sql server"), (
        "pypi:pymssql", "py:pymssql", "npm:mssql", "npm:tedious",
        "maven:com.microsoft.sqlserver:*", "java:com.microsoft.sqlserver*",
        "go:github.com/microsoft/go-mssqldb*", "go:github.com/denisenkom/go-mssqldb*",
        "nuget:microsoft.data.sqlclient*", "nuget:system.data.sqlclient*",
        "docker:*mssql/server", "docker:azure-sql-edge",
    )),
    _T("clickhouse", "datastore", ("clickhouse",), (
        "pypi:clickhouse-driver", "pypi:clickhouse-connect", "py:clickhouse_driver",
        "py:clickhouse_connect", "npm:@clickhouse/client", "maven:com.clickhouse:*",
        "java:com.clickhouse*", "go:github.com/clickhouse/clickhouse-go*",
        "docker:clickhouse", "docker:clickhouse-server",
    )),
    _T("influxdb", "datastore", ("influxdb", "influx"), (
        "pypi:influxdb", "pypi:influxdb-client", "py:influxdb", "py:influxdb_client",
        "npm:influx", "npm:@influxdata/influxdb-client", "maven:com.influxdb:*",
        "java:com.influxdb*", "go:github.com/influxdata/influxdb-client-go*",
        "docker:influxdb",
    )),
    _T("firestore", "datastore", ("firestore", "cloud firestore"), (
        "pypi:google-cloud-firestore", "py:google.cloud.firestore*",
        "npm:@google-cloud/firestore", "maven:com.google.cloud:google-cloud-firestore",
        "java:com.google.cloud.firestore*", "go:cloud.google.com/go/firestore*",
        "nuget:google.cloud.firestore*",
    )),
    _T("bigquery", "datastore", ("bigquery", "big query", "google bigquery"), (
        "pypi:google-cloud-bigquery", "py:google.cloud.bigquery*",
        "npm:@google-cloud/bigquery", "maven:com.google.cloud:google-cloud-bigquery",
        "java:com.google.cloud.bigquery*", "go:cloud.google.com/go/bigquery*",
        "nuget:google.cloud.bigquery*",
    )),
    _T("duckdb", "datastore", ("duckdb",), (
        "pypi:duckdb", "py:duckdb", "npm:duckdb", "maven:org.duckdb:*", "java:org.duckdb*",
        "go:github.com/marcboeker/go-duckdb*",
    )),
    _T("neo4j", "datastore", ("neo4j",), (
        "pypi:neo4j", "pypi:py2neo", "py:neo4j", "py:py2neo", "npm:neo4j-driver",
        "maven:org.neo4j*", "java:org.neo4j*", "go:github.com/neo4j/neo4j-go-driver*",
        "docker:neo4j",
    )),
    _T("snowflake", "datastore", ("snowflake",), (
        "pypi:snowflake-connector-python", "pypi:snowflake-sqlalchemy",
        "py:snowflake.connector*", "py:snowflake.sqlalchemy*", "npm:snowflake-sdk",
        "maven:net.snowflake:*", "java:net.snowflake*",
        "go:github.com/snowflakedb/gosnowflake*", "nuget:snowflake.data*",
    )),
    _T("couchbase", "datastore", ("couchbase",), (
        "pypi:couchbase", "py:couchbase", "npm:couchbase", "maven:com.couchbase.client:*",
        "java:com.couchbase*", "go:github.com/couchbase/gocb*", "docker:couchbase",
    )),
    _T("couchdb", "datastore", ("couchdb",), ("pypi:couchdb", "py:couchdb", "docker:couchdb")),
    _T("tinydb", "datastore", ("tinydb",), ("pypi:tinydb", "py:tinydb")),
    _T("timescaledb", "datastore", ("timescaledb", "timescale db", "timescale"), (
        "docker:timescaledb", "docker:timescaledb-ha", "terraform:*timescale/timescale",
    )),
    _T("cockroachdb", "datastore", ("cockroachdb", "cockroach db"), (
        "pypi:sqlalchemy-cockroachdb", "py:sqlalchemy_cockroachdb",
        "go:github.com/cockroachdb/cockroach-go*", "docker:cockroach",
    )),
    # ---- caches
    _T("redis", "cache", ("redis", "valkey"), (
        "pypi:redis", "pypi:aioredis", "pypi:redis-py-cluster", "py:redis", "py:aioredis",
        "npm:redis", "npm:ioredis", "maven:redis.clients:jedis", "maven:io.lettuce:*",
        "java:redis.clients*", "java:io.lettuce*",
        "maven:org.springframework.data:spring-data-redis*",
        "maven:org.springframework.boot:spring-boot-starter-data-redis*",
        "java:org.springframework.data.redis*", "go:github.com/redis/go-redis*",
        "go:github.com/go-redis/redis*", "go:github.com/gomodule/redigo*",
        "nuget:stackexchange.redis*", "docker:redis", "docker:valkey", "docker:redis-stack*",
        "terraform:*redislabs/rediscloud",
    )),
    _T("memcached", "cache", ("memcached", "memcache"), (
        "pypi:pymemcache", "pypi:python-memcached", "pypi:pylibmc", "py:pymemcache",
        "py:memcache", "py:pylibmc", "npm:memjs", "npm:memcached",
        "go:github.com/bradfitz/gomemcache*", "docker:memcached",
    )),
    # ---- queues / brokers
    _T("kafka", "queue", ("kafka", "apache kafka", "redpanda"), (
        "pypi:kafka-python", "pypi:confluent-kafka", "pypi:aiokafka", "py:kafka",
        "py:confluent_kafka", "py:aiokafka", "npm:kafkajs", "npm:node-rdkafka",
        "maven:org.apache.kafka:*", "maven:org.springframework.kafka:*", "java:org.apache.kafka*",
        "java:org.springframework.kafka*",
        "go:github.com/segmentio/kafka-go*", "go:github.com/confluentinc/confluent-kafka-go*",
        "go:github.com/ibm/sarama*", "go:github.com/shopify/sarama*", "nuget:confluent.kafka*",
        "docker:kafka", "docker:cp-kafka", "docker:redpanda",
        "terraform:*confluentinc/confluent", "terraform:*mongey/kafka",
    )),
    _T("rabbitmq", "queue", ("rabbitmq", "rabbit mq", "amqp"), (
        "pypi:pika", "pypi:aio-pika", "pypi:kombu", "py:pika", "py:aio_pika", "py:kombu",
        "npm:amqplib", "npm:amqp-connection-manager", "maven:com.rabbitmq:*",
        "maven:org.springframework.amqp:*", "java:com.rabbitmq*", "java:org.springframework.amqp*",
        "maven:org.springframework.boot:spring-boot-starter-amqp",
        "go:github.com/rabbitmq/amqp091-go*", "go:github.com/streadway/amqp*",
        "nuget:rabbitmq.client*", "docker:rabbitmq",
    )),
    _T("google-pubsub", "queue", (
        "google pub/sub", "google pubsub", "cloud pub/sub", "gcp pub/sub", "google cloud pub/sub",
        "pubsub",
    ), (
        "pypi:google-cloud-pubsub", "py:google.cloud.pubsub*", "npm:@google-cloud/pubsub",
        "maven:com.google.cloud:google-cloud-pubsub*", "java:com.google.cloud.pubsub*",
        "go:cloud.google.com/go/pubsub*", "nuget:google.cloud.pubsub*",
    )),
    _T("nats", "queue", ("nats", "nats.io"), (
        "pypi:nats-py", "py:nats", "npm:nats", "maven:io.nats:*", "java:io.nats*",
        "go:github.com/nats-io/*", "docker:nats",
    )),
    _T("sqs", "queue", ("sqs", "amazon sqs", "aws sqs"), (
        "npm:@aws-sdk/client-sqs", "maven:software.amazon.awssdk:sqs",
        "java:software.amazon.awssdk.services.sqs*", "maven:com.amazonaws:aws-java-sdk-sqs",
        "java:com.amazonaws.services.sqs*", "go:github.com/aws/aws-sdk-go/service/sqs*",
        "go:github.com/aws/aws-sdk-go-v2/service/sqs*", "nuget:awssdk.sqs",
    ), via=_AWS_GENERIC),
    _T("celery", "queue", ("celery",), ("pypi:celery", "py:celery")),
    # ---- HTTP clients
    _T("requests", "http-client", ("requests", "python requests"),
       ("pypi:requests", "py:requests")),
    _T("httpx", "http-client", ("httpx",), ("pypi:httpx", "py:httpx")),
    _T("aiohttp", "http-client", ("aiohttp",), ("pypi:aiohttp", "py:aiohttp")),
    _T("urllib3", "http-client", ("urllib3",), ("pypi:urllib3", "py:urllib3")),
    _T("axios", "http-client", ("axios",), ("npm:axios",)),
    _T("node-fetch", "http-client", ("node-fetch",), ("npm:node-fetch", "npm:cross-fetch")),
    _T("got", "http-client", ("got",), ("npm:got",)),
    _T("superagent", "http-client", ("superagent",), ("npm:superagent",)),
    _T("okhttp", "http-client", ("okhttp",), ("maven:com.squareup.okhttp3:*", "java:okhttp3*")),
    _T("resty", "http-client", ("resty",), ("go:github.com/go-resty/resty*",)),
    # ---- web frameworks
    _T("django", "web-framework", ("django",), ("pypi:django", "py:django")),
    _T("flask", "web-framework", ("flask",), ("pypi:flask", "py:flask")),
    _T("fastapi", "web-framework", ("fastapi", "fast api"), ("pypi:fastapi", "py:fastapi")),
    _T("express", "web-framework", ("express", "express.js", "expressjs"), ("npm:express",)),
    _T("koa", "web-framework", ("koa",), ("npm:koa",)),
    _T("fastify", "web-framework", ("fastify",), ("npm:fastify",)),
    _T("nestjs", "web-framework", ("nestjs", "nest.js"), ("npm:@nestjs/*",)),
    _T("spring-boot", "web-framework", ("spring boot", "spring-boot", "spring"), (
        "maven:org.springframework.boot:*", "java:org.springframework*",
    )),
    _T("gin", "web-framework", ("gin",), ("go:github.com/gin-gonic/gin*",)),
    _T("echo", "web-framework", ("echo",), ("go:github.com/labstack/echo*",)),
    _T("fiber", "web-framework", ("fiber",), ("go:github.com/gofiber/fiber*",)),
    # ---- frontend frameworks
    _T("react", "frontend-framework", ("react", "react.js", "reactjs"), ("npm:react",)),
    _T("vue", "frontend-framework", ("vue", "vue.js", "vuejs"), ("npm:vue",)),
    _T("angular", "frontend-framework", ("angular",), ("npm:@angular/core",)),
    _T("svelte", "frontend-framework", ("svelte", "sveltekit"), ("npm:svelte",)),
    _T("solidjs", "frontend-framework", ("solidjs", "solid.js"), ("npm:solid-js",)),
    # ---- ORMs
    _T("sqlalchemy", "orm", ("sqlalchemy",), ("pypi:sqlalchemy", "py:sqlalchemy")),
    _T("peewee", "orm", ("peewee",), ("pypi:peewee", "py:peewee")),
    _T("tortoise-orm", "orm", ("tortoise", "tortoise orm"), ("pypi:tortoise-orm", "py:tortoise")),
    _T("sequelize", "orm", ("sequelize",), ("npm:sequelize",)),
    _T("typeorm", "orm", ("typeorm",), ("npm:typeorm",)),
    _T("prisma", "orm", ("prisma",), ("npm:prisma", "npm:@prisma/client")),
    _T("hibernate", "orm", ("hibernate",), ("maven:org.hibernate*", "java:org.hibernate*")),
    _T("gorm", "orm", ("gorm",), ("go:gorm.io/gorm*", "go:github.com/jinzhu/gorm*")),
    # ---- logging
    _T("structlog", "logging", ("structlog",), ("pypi:structlog", "py:structlog")),
    _T("loguru", "logging", ("loguru",), ("pypi:loguru", "py:loguru")),
    _T("winston", "logging", ("winston",), ("npm:winston",)),
    _T("pino", "logging", ("pino",), ("npm:pino",)),
    _T("bunyan", "logging", ("bunyan",), ("npm:bunyan",)),
    _T("log4j", "logging", ("log4j", "log4j2"), ("maven:org.apache.logging.log4j:*",
                                                 "java:org.apache.logging.log4j*")),
    _T("logback", "logging", ("logback",), ("maven:ch.qos.logback:*", "java:ch.qos.logback*")),
    _T("zap", "logging", ("zap",), ("go:go.uber.org/zap*",)),
    _T("logrus", "logging", ("logrus",), ("go:github.com/sirupsen/logrus*",)),
    _T("serilog", "logging", ("serilog",), ("nuget:serilog*",)),
    # ---- cloud SDKs
    _T("aws-sdk", "cloud-sdk", ("aws sdk", "aws", "amazon web services", "boto"), (
        "pypi:boto3", "pypi:botocore", "pypi:aioboto3", "pypi:boto", "py:boto3", "py:botocore",
        "py:aioboto3", "py:boto", "npm:aws-sdk", "npm:@aws-sdk/*",
        "maven:software.amazon.awssdk:*", "maven:com.amazonaws:*",
        "java:software.amazon.awssdk*", "java:com.amazonaws*", "go:github.com/aws/aws-sdk-go*",
        "nuget:awssdk.*", "terraform:*hashicorp/aws", "terraform:aws",
    )),
    _T("gcp-sdk", "cloud-sdk", ("google cloud sdk", "gcp sdk", "google cloud", "gcp"), (
        "pypi:google-cloud-*", "pypi:google-api-python-client", "py:google.cloud*",
        "py:googleapiclient", "npm:@google-cloud/*", "npm:googleapis",
        "maven:com.google.cloud:*", "java:com.google.cloud*", "go:cloud.google.com/go*",
        "nuget:google.cloud.*", "terraform:*hashicorp/google", "terraform:*hashicorp/google-beta",
        "terraform:google", "terraform:google-beta",
    )),
    _T("azure-sdk", "cloud-sdk", ("azure sdk", "azure"), (
        "pypi:azure-*", "py:azure*", "npm:@azure/*", "maven:com.azure:*",
        "maven:com.microsoft.azure:*", "java:com.azure*", "java:com.microsoft.azure*",
        "go:github.com/azure/azure-sdk-for-go*", "nuget:azure.*", "terraform:*hashicorp/azurerm",
        "terraform:azurerm",
    )),
    # ---- search
    _T("elasticsearch", "search", ("elasticsearch", "elastic search", "opensearch"), (
        "pypi:elasticsearch", "pypi:opensearch-py", "py:elasticsearch", "py:opensearchpy",
        "npm:@elastic/elasticsearch", "npm:@opensearch-project/opensearch",
        "maven:co.elastic.clients:*", "maven:org.elasticsearch*", "java:co.elastic*",
        "java:org.elasticsearch*", "java:org.springframework.data.elasticsearch*",
        "go:github.com/elastic/go-elasticsearch*",
        "docker:elasticsearch", "docker:opensearch", "terraform:*elastic/ec",
        "terraform:*elastic/elasticstack",
    )),
    # ---- vendor (SaaS) SDKs
    _T("stripe", "vendor-sdk", ("stripe",), (
        "pypi:stripe", "py:stripe", "npm:stripe", "maven:com.stripe:*", "java:com.stripe*",
        "go:github.com/stripe/stripe-go*", "nuget:stripe.net",
    )),
    _T("twilio", "vendor-sdk", ("twilio",), (
        "pypi:twilio", "py:twilio", "npm:twilio", "maven:com.twilio.sdk:*", "java:com.twilio*",
        "go:github.com/twilio/twilio-go*", "nuget:twilio",
    )),
    _T("sendgrid", "vendor-sdk", ("sendgrid",), (
        "pypi:sendgrid", "py:sendgrid", "npm:@sendgrid/*", "maven:com.sendgrid:*",
        "java:com.sendgrid*", "go:github.com/sendgrid/*", "nuget:sendgrid*",
    )),
    _T("sentry", "vendor-sdk", ("sentry",), (
        "pypi:sentry-sdk", "py:sentry_sdk", "npm:@sentry/*", "maven:io.sentry:*", "java:io.sentry*",
        "go:github.com/getsentry/sentry-go*", "nuget:sentry*", "terraform:*jianyuan/sentry",
    )),
    _T("datadog", "vendor-sdk", ("datadog",), (
        "pypi:ddtrace", "pypi:datadog", "py:ddtrace", "py:datadog", "npm:dd-trace",
        "maven:com.datadoghq:*", "go:github.com/datadog/*", "go:gopkg.in/datadog/*",
        "terraform:*datadog/datadog",
    )),
    _T("openai", "vendor-sdk", ("openai",), (
        "pypi:openai", "py:openai", "npm:openai", "go:github.com/sashabaranov/go-openai*",
    )),
    _T("anthropic", "vendor-sdk", ("anthropic",), (
        "pypi:anthropic", "py:anthropic", "npm:@anthropic-ai/sdk",
    )),
    # ---- names whose package or import is spelled differently from the product (L-049,
    # black-box round 5 N-1). No category: they are matched when an ADR names them.
    _T("s3", None, ("s3", "amazon s3", "aws s3"), (
        "npm:@aws-sdk/client-s3", "maven:software.amazon.awssdk:s3",
        "java:software.amazon.awssdk.services.s3*", "maven:com.amazonaws:aws-java-sdk-s3",
        "java:com.amazonaws.services.s3*", "go:github.com/aws/aws-sdk-go/service/s3*",
        "go:github.com/aws/aws-sdk-go-v2/service/s3*", "nuget:awssdk.s3", "pypi:s3fs",
        "py:s3fs",
    ), via=_AWS_GENERIC),
    _T("jpa", "orm", ("jpa", "jakarta persistence", "java persistence api"), (
        "maven:jakarta.persistence:*", "maven:javax.persistence:*",
        "maven:org.springframework.boot:spring-boot-starter-data-jpa",
        "maven:org.springframework.data:spring-data-jpa", "java:jakarta.persistence*",
        "java:javax.persistence*", "java:org.springframework.data.jpa*",
    )),
    _T("pytorch", None, ("pytorch", "torch"), ("pypi:torch", "py:torch")),
    _T("tensorflow", None, ("tensorflow",), (
        "pypi:tensorflow", "pypi:tensorflow-cpu", "pypi:tensorflow-gpu", "py:tensorflow",
        "pypi:tf-nightly", "pypi:tf-nightly-cpu", "pypi:tensorflow-macos", "pypi:tensorflow-intel",
        "npm:@tensorflow/*",
    )),
    _T("opencv", None, ("opencv", "open cv"), (
        "pypi:opencv-python*", "pypi:opencv-contrib-python*", "py:cv2",
        "maven:org.openpnp:opencv", "java:org.opencv*", "go:gocv.io/x/gocv*",
        "npm:opencv4nodejs", "npm:@techstark/opencv-js",
    )),
    _T("beautifulsoup", None, ("beautifulsoup", "beautiful soup", "beautifulsoup4", "bs4"),
       ("pypi:beautifulsoup4", "pypi:bs4", "py:bs4")),
    _T("pyjwt", None, ("pyjwt",), ("pypi:pyjwt", "py:jwt")),
    _T("protobuf", None, ("protobuf", "protobufs", "protocol buffers"), (
        "pypi:protobuf", "py:google.protobuf*", "npm:protobufjs", "npm:google-protobuf",
        "maven:com.google.protobuf:*", "java:com.google.protobuf*",
        "go:google.golang.org/protobuf*", "go:github.com/golang/protobuf*",
        "nuget:google.protobuf",
    )),
    _T("pillow", None, ("pillow", "pil"), ("pypi:pillow", "py:pil")),
    _T("pyyaml", None, ("pyyaml",), ("pypi:pyyaml", "py:yaml")),
    _T("scikit-learn", None, ("scikit-learn", "scikit learn", "sklearn"),
       ("pypi:scikit-learn", "py:sklearn")),
    _T("numpy", None, ("numpy",), ("pypi:numpy", "py:numpy")),
    _T("pandas", None, ("pandas",), ("pypi:pandas", "py:pandas")),
    _T("jackson", None, ("jackson",),
       ("maven:com.fasterxml.jackson*", "java:com.fasterxml.jackson*")),
    _T("gson", None, ("gson",), ("maven:com.google.code.gson:*", "java:com.google.gson*")),
    _T("guava", None, ("guava",), ("maven:com.google.guava:*", "java:com.google.common*")),
    _T("nextjs", "frontend-framework", ("next.js", "nextjs"), ("npm:next",)),
    _T("momentjs", None, ("moment.js", "momentjs", "moment"),
       ("npm:moment", "npm:moment-timezone")),
    _T("lodash", None, ("lodash",), ("npm:lodash", "npm:lodash-es", "npm:lodash.*")),
    _T("jquery", None, ("jquery",), ("npm:jquery",)),
]  # fmt: skip

# Words that are never matched literally (languages, protocols, plain words): a claim
# about "Go" or "REST" is not a claim about a package called "go" or "rest".
NOT_LITERAL = frozenset(
    """go golang python java javascript js typescript ts rust kotlin c c++ c# csharp ruby php
    scala swift elixir erlang haskell clojure perl lua dart bash shell sql nosql rest grpc
    graphql http https tcp udp json yaml xml toml csv utf-8 utf8 ascii unicode markdown html
    css docker kubernetes k8s terraform helm linux windows macos code service services api apis
    module modules package packages library libraries framework frameworks tool tools data
    database databases system systems app apps application applications server servers client
    clients layer layers it this that none""".split()
)

# The plain words among them. The rest (languages, protocols, products) are also the
# names of real packages (npm ``graphql`` and ``typescript``, PyPI ``docker`` and
# ``kubernetes``): see :func:`hint_literal`.
_PLAIN_WORDS = frozenset(
    """code service services api apis module modules package packages library libraries
    framework frameworks tool tools data database databases system systems app apps
    application applications server servers client clients layer layers it this that
    none""".split()
)

_GENERIC_TAIL = re.compile(
    r"\s+(?:library|libraries|lib|libs|package|packages|module|modules|client|clients|driver|"
    r"drivers|sdk|sdks|framework|frameworks|dependency|dependencies|server|servers|"
    r"database|databases|db|engine|broker|service|instance|instances|cluster|imports?)$"
)
# Only these tails may be dropped before a *literal* match: "the requests library"
# names the package requests, "the payments database" does not name a package payments.
_SOFTWARE_TAIL = re.compile(
    r"\s+(?:library|lib|package|module|client|driver|sdk|dependency|imports?)$"
)
_LITERAL_TERM = re.compile(r"^@?[a-z0-9][a-z0-9._\-/@:+]*$")
_TERRAFORM_REGISTRY_HOSTS = ("registry.terraform.io/", "registry.opentofu.org/")
_FILLER_PARTS = frozenset("as to of and or for the a an in on with by".split())


# --------------------------------------------------------------------------- registry


def _norm(term: str) -> str:
    t = term.lower().strip().strip("`'\".,;:!?()[]{}")
    return " ".join(t.split())


_BY_ID: dict[str, Technology] = {}
_BY_ALIAS: dict[str, Technology] = {}
_CATEGORY_BY_PHRASE: dict[str, str] = {}


def register_category(category: str, phrases: Iterable[str] = ()) -> None:
    """Add (or extend) a category and the phrases that name it."""
    existing = CATEGORIES.get(category, ())
    merged = tuple(dict.fromkeys((*existing, *phrases, category)))
    CATEGORIES[category] = merged
    for p in merged:
        _CATEGORY_BY_PHRASE[_norm(p)] = category


def register_technology(tech: Technology, *, replace: bool = False) -> None:
    """Add a technology. Its aliases (and id) resolve to it; an existing id or alias
    is an error unless ``replace``."""
    if tech.category is not None and tech.category not in CATEGORIES:
        raise ValueError(f"{tech.id}: unknown category {tech.category!r}; register it first")
    if tech.id in _BY_ID and not replace:
        raise ValueError(f"duplicate technology id {tech.id!r}")
    for a in (tech.id, *tech.aliases):
        owner = _BY_ALIAS.get(_norm(a))
        if owner is not None and owner.id != tech.id and not replace:
            raise ValueError(f"alias {a!r} of {tech.id} already names {owner.id}")
    if tech.id in _BY_ID:
        TECHNOLOGIES[:] = [t for t in TECHNOLOGIES if t.id != tech.id]
    if tech not in TECHNOLOGIES:
        TECHNOLOGIES.append(tech)
    _BY_ID[tech.id] = tech
    for a in (tech.id, *tech.aliases):
        _BY_ALIAS[_norm(a)] = tech


# L-050 (black-box round 6, R6-2): client libraries that reach a technology and were
# not listed, so "We will not use Redis." read HOLDING next to ``django-redis``. Kept
# apart from the table above so the additions of that round stay visible. A Python
# entry "dist=module" names the distribution and the module it is imported as.
_MORE_CLIENTS: dict[str, tuple[str, ...]] = {
    "redis": (
        "pypi:django-redis=django_redis", "pypi:rq", "pypi:hiredis", "pypi:flask-redis=flask_redis",
        "pypi:redis-om=redis_om", "pypi:coredis", "pypi:walrus", "pypi:django-rq=django_rq",
        "npm:bullmq", "npm:bull", "npm:connect-redis", "npm:@upstash/redis",
        "npm:@redis/*", "npm:redis-om", "npm:cache-manager-redis-store", "maven:org.redisson:*",
        "java:org.redisson*", "go:github.com/redis/rueidis*", "go:github.com/rueian/rueidis*",
    ),
    "sqlalchemy": ("pypi:flask-sqlalchemy=flask_sqlalchemy", "pypi:sqlmodel", "pypi:geoalchemy2"),
    "elasticsearch": (
        "pypi:elasticsearch-dsl=elasticsearch_dsl", "pypi:elasticsearch7", "pypi:elasticsearch8",
        "pypi:django-elasticsearch-dsl=django_elasticsearch_dsl", "npm:elasticsearch",
        "go:github.com/olivere/elastic*", "go:gopkg.in/olivere/elastic*",
    ),
    "kafka": (
        "pypi:faust", "pypi:faust-streaming=faust", "pypi:pykafka", "npm:kafka-node",
        "npm:@confluentinc/kafka-javascript", "maven:io.projectreactor.kafka:*",
        "java:reactor.kafka*", "go:github.com/twmb/franz-go*", "docker:cp-server",
    ),
    "postgresql": (
        "pypi:aiopg", "pypi:pgvector", "pypi:psycopg-pool=psycopg_pool", "pypi:psycopg2cffi",
        "npm:pg-pool", "npm:slonik", "npm:@neondatabase/serverless", "npm:pg-native",
        "npm:pg-cursor", "maven:io.r2dbc:r2dbc-postgresql", "java:io.r2dbc.postgresql*",
        "go:github.com/go-pg/pg*", "go:gorm.io/driver/postgres*",
        "go:github.com/uptrace/bun/driver/pgdriver*", "docker:postgis", "docker:timescaledb",
        "docker:timescaledb-ha", "docker:pgvector",
    ),
    "mongodb": (
        "pypi:odmantic", "pypi:djongo", "pypi:flask-pymongo=flask_pymongo", "npm:monk",
        "npm:@typegoose/typegoose", "npm:@nestjs/mongoose", "maven:dev.morphia.morphia:*",
        "maven:org.mongodb.morphia:*", "java:dev.morphia*", "java:org.mongodb.morphia*",
        "go:gopkg.in/mgo.v2*", "go:github.com/globalsign/mgo*",
    ),
    "rabbitmq": ("pypi:amqp", "pypi:aiormq", "pypi:rabbitpy"),
    "log4j": ("maven:log4j:log4j", "java:org.apache.log4j*"),
    "sqlite": (
        "pypi:apsw", "pypi:sqlite-utils=sqlite_utils", "npm:sql.js", "go:modernc.org/sqlite*",
        "go:gorm.io/driver/sqlite*",
    ),
    "mssql": ("pypi:mssql-django=mssql",),
    "mysql": ("pypi:asyncmy", "docker:percona", "docker:percona-server"),
    "memcached": (
        "pypi:aiomcache", "maven:net.spy:spymemcached", "java:net.spy.memcached*",
    ),
    "neo4j": ("pypi:neomodel",),
    "cassandra": ("pypi:cqlengine",),
    "dynamodb": ("npm:dynamoose", "pypi:pynamodb"),
    "react": ("npm:react-dom",),  # not preact: another implementation, not React
    "couchdb": ("npm:nano",),
}  # fmt: skip

# Databases that speak another one's protocol (L-050): host -> the ones built on it.
_BUILT_ON: dict[str, tuple[str, ...]] = {
    "postgresql": ("timescaledb",),
}

# ODBC reaches SQL Server (and others) with no package of its own.
_MORE_VIA: dict[str, tuple[str, ...]] = {
    "mssql": ("pypi:pyodbc", "py:pyodbc", "npm:odbc"),
    # an AMQP 1.0 client: RabbitMQ, ActiveMQ, Qpid or a peer; it does not say which
    "rabbitmq": ("npm:rhea",),
    # MinIO's clients speak the S3 protocol to any compatible store, a self-hosted
    # MinIO server included: they do not show that Amazon S3 is the one in use
    "s3": (
        "pypi:minio", "py:minio", "py:minio.*", "npm:minio", "go:github.com/minio/minio-go*",
        "maven:io.minio:minio", "java:io.minio*",
    ),
}  # fmt: skip


def _expand_clients(entries: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    for e in entries:
        ns, _, name = e.partition(":")
        if ns != "pypi":
            out.append(e)
            continue
        dist, _, module = name.partition("=")
        module = module or dist.replace("-", "_")
        out += [f"pypi:{dist}", f"py:{module}", f"py:{module}.*"]
    return tuple(dict.fromkeys(out))


def _with_more_clients(techs: list[Technology]) -> list[Technology]:
    out = []
    by_id = {t.id: t for t in techs}
    for base, ids in _BUILT_ON.items():
        # an extension or a distribution of another database is reached with that
        # database's own clients: they show it may be in use, not that it is
        host = by_id[base]
        clients = tuple(
            dict.fromkeys(
                p
                for p in (*host.patterns, *_expand_clients(_MORE_CLIENTS.get(base, ())))
                if not p.startswith(("docker:", "terraform:"))
            )
        )
        for tid in ids:
            by_id[tid] = replace(by_id[tid], via=(*by_id[tid].via, *clients))
    techs = [by_id[t.id] for t in techs]
    for t in techs:
        more, via = _MORE_CLIENTS.get(t.id), _MORE_VIA.get(t.id)
        if more or via:
            t = replace(
                t,
                patterns=tuple(dict.fromkeys((*t.patterns, *_expand_clients(more or ())))),
                via=tuple(dict.fromkeys((*t.via, *(via or ())))),
            )
        out.append(t)
    missing = (set(_MORE_CLIENTS) | set(_MORE_VIA)) - {t.id for t in techs}
    if missing:
        raise ValueError(f"extra clients for unknown technologies: {sorted(missing)}")
    return out


def _build() -> None:
    for cat, phrases in list(CATEGORIES.items()):
        register_category(cat, phrases)
    initial = _with_more_clients(list(TECHNOLOGIES))
    TECHNOLOGIES.clear()
    for t in initial:
        register_technology(t)


_build()


def technology(tech_id: str) -> Technology | None:
    return _BY_ID.get(tech_id)


def members(category: str) -> list[Technology]:
    """Every catalog technology of ``category``."""
    return [t for t in TECHNOLOGIES if t.category == category]


# --------------------------------------------------------------------------- resolution


def _variants(term: str) -> list[str]:
    """``term`` plus its singular form and the form without a generic tail word
    ("the requests library" -> "requests", "Cloud SDKs" -> "cloud sdk")."""
    out = [term]
    for t in list(out):
        if t.endswith("ies") and len(t) > 4:
            out.append(t[:-3] + "y")
        elif t.endswith("s") and not t.endswith("ss") and len(t) > 3:
            out.append(t[:-1])
    for t in list(out):
        stripped = _GENERIC_TAIL.sub("", t)
        if stripped != t and stripped:
            out.append(stripped)
    return list(dict.fromkeys(out))


def category_for(phrase: str | None) -> str | None:
    """Category id named by ``phrase`` ("datastores", "the message broker"), or None."""
    if not phrase:
        return None
    t = re.sub(r"^(?:the|a|an|our|any|other|another|all)\s+", "", _norm(phrase))
    for v in _variants(t):
        if v in _CATEGORY_BY_PHRASE:
            return _CATEGORY_BY_PHRASE[v]
    return None


# L-051: what a category is *for*, in the words decisions use ("httpx for outbound HTTP
# calls", "database access must use SQLAlchemy"). A phrase is listed only when it names
# everything the category does, so that it does not narrow the claim and the category's
# other members are alternatives. A purpose that some members serve and others do not is
# NOT listed and stays undecidable (L-026, D7): "application logging" (another logger may
# serve build scripts), "background jobs" or "event streaming" (a second queue may serve
# the other), "session storage", "telemetry", "the reporting service". When in doubt,
# leave it out: a missing phrase costs an UNKNOWN, a wrong one a false VIOLATED.
# These phrases are never terms or categories of their own: ``resolve`` and
# ``category_for`` do not read them.
PURPOSES: dict[str, tuple[str, ...]] = {
    "http-client": (
        "outbound http", "outgoing http", "outbound http calls", "outgoing http calls",
        "outbound http requests", "outgoing http requests", "outbound calls",
        "outbound requests", "outgoing requests", "outgoing calls", "http calls",
        "making http requests", "making http calls", "calling http apis",
    ),
    "web-framework": (
        "http services", "web services", "http apis", "rest apis", "web apis", "http endpoints",
        "web applications", "web apps", "web backends", "serving http",
        "building http services", "building web services", "building apis",
    ),
    "orm": (
        "database access", "data access", "db access", "object-relational mapping",
        "object relational mapping", "database access layer", "data access layer",
        "database queries", "querying the database", "talking to the database",
    ),
    "datastore": ("data storage", "persistent storage", "persistence", "data persistence"),
    "cloud-sdk": (
        "cloud access", "cloud api calls", "cloud calls", "cloud apis",
        "cloud interactions", "calling cloud apis", "talking to the cloud",
        "cloud provider access",
    ),
    "search": ("full-text search", "full text search", "text search"),
}  # fmt: skip
_PURPOSE_BY_PHRASE = {_norm(p): cat for cat, phrases in PURPOSES.items() for p in phrases}
_PURPOSE_LEAD = re.compile(r"^(?:the|a|an|our|any|all|every)\s+")
# Words after a purpose or a category that add no restriction: where the decision holds
# is the repository it is written in.
_HERE_TAIL = re.compile(
    r"\s+(?:in|within|across|throughout|for|of|at|from)\s+(?:(?:the|this|our|all|any|every)\s+)*"
    r"(?:(?:application|production|product)\s+)?"
    r"(?:repository|repo|codebase|code|project|projects|system|platform|product|company|"
    r"organisation|organization|service|services|application|applications|app|apps)$"
    r"|\s+(?:here|anywhere|everywhere)$"
)


def _purpose_norm(phrase: str) -> str:
    t = _PURPOSE_LEAD.sub("", _norm(phrase))
    t = _PURPOSE_LEAD.sub("", t)
    return _HERE_TAIL.sub("", t).strip()


def purpose_category(phrase: str | None) -> str | None:
    """Category whose whole job ``phrase`` names ("outbound HTTP calls" -> http-client),
    or None. Also None for a phrase that is itself a category name: ``category_for``
    reads those."""
    if not phrase:
        return None
    t = _purpose_norm(phrase)
    for v in (t, t.replace("-", " ")):
        if v in _PURPOSE_BY_PHRASE:
            return _PURPOSE_BY_PHRASE[v]
    return None


_FOR_SPLIT = re.compile(r"\s+(?:for|used\s+for|used\s+in|in|of|across|within)\s+")


def claimed_category(phrase: str | None) -> str | None:
    """Category a claim's ``for`` / ``category`` phrase stands for, or None (L-051).

    A category name ("HTTP client"), the category's whole job ("outbound HTTP calls"),
    or a category name followed by its own job or by nothing that narrows it ("web
    framework for HTTP services", "cloud SDK in application code", "logging library in
    our services"). Anything else after the category name narrows the claim to
    something the evidence does not show, and the answer is None."""
    # the job first: "HTTP services" is what a web framework is for, although its
    # generic tail makes category_for read "HTTP"
    cat = purpose_category(phrase) or category_for(phrase)
    if cat or not phrase:
        return cat
    t = _PURPOSE_LEAD.sub("", _norm(phrase))
    for m in _FOR_SPLIT.finditer(t):
        head, tail = t[: m.start()], t[m.end() :]
        cat = category_for(head)
        if cat is None:
            continue
        if (
            purpose_category(tail) == cat
            or _purpose_norm("x " + m.group(0).strip() + " " + tail) == "x"
        ):
            return cat
    return None


def hint_literal(term: str) -> Technology | None:
    """The literal match for a front-matter hint term that is also a language, a
    protocol or a product name (``graphql``, ``docker``, ``typescript``), or None for
    any other term (L-053).

    A hint term is written for this tool as a package name, and npm ``graphql`` is a
    real package. The word is still ambiguous, so the caller uses this match only when
    something in the repository carries exactly that name: a dependency or import
    called ``graphql`` is the package the hint names, while finding nothing called
    ``graphql`` does not show that GraphQL is not in use."""
    t = _norm(term)
    if t not in NOT_LITERAL or t in _PLAIN_WORDS:
        return None
    return literal_technology(t, _trusted=True)


def literal_technology(term: str, *, _trusted: bool = False) -> Technology | None:
    """A pseudo-technology that matches ``term`` literally as a package/import name,
    or None if ``term`` does not look like a package name."""
    t = _norm(term)
    for host in _TERRAFORM_REGISTRY_HOSTS:
        # The manifest side canonicalises the public registry host away
        # (manifests.terraform.canonical_source); do the same for the claim term
        # (L-026, D-L025-11). Only a full namespace/name address after the host counts.
        if t.startswith(host) and "/" in t[len(host) :]:
            t = t[len(host) :]
            break
    if not _LITERAL_TERM.match(t) or (t in NOT_LITERAL and not _trusted):
        return None
    parts = re.split(r"[-_]", t)
    if len(parts) > 1 and any(p in _FILLER_PARTS for p in parts):
        return None  # "cache-as-database" is prose, not a package
    py = t.replace("-", "_")
    # A Python distribution and the module it installs often differ (python-dateutil is
    # imported as dateutil; psycopg2-binary installs psycopg2): the literal matches both
    # sides of the pairs it knows (L-050, black-box round 6 R6-3).
    dist = _pep503(t)
    other: list[str] = [f"pypi:{t}-binary"]
    via: list[str] = []
    for module in _DIST_MODULES.get(dist, ()):
        # a module that more than one distribution installs (psycopg2 comes from
        # psycopg2 and from psycopg2-binary) shows that one of them is in use, not
        # which: the import alone leaves the named distribution undecided
        shared = len(_MODULE_DISTS.get(module, ())) > 1 or dist.endswith(("-binary", "-headless"))
        (via if shared else other).extend([f"py:{module}", f"py:{module}.*"])
    for d in _MODULE_DISTS.get(py, ()):
        other.append(f"pypi:{d}")
    return Technology(
        id=t,
        category=None,
        aliases=(t,),
        patterns=(
            f"pypi:{t}", f"py:{py}", f"py:{py}.*", f"npm:{t}", f"go:{t}", f"go:{t}/*",
            f"maven:{t}", f"maven:*:{t}", f"java:{t}", f"java:{t}.*", f"nuget:{t}",
            f"docker:{t}", f"terraform:{t}", f"terraform:*/{t}", *other,
        ),
        via=tuple(via),
        literal=True,
    )  # fmt: skip


# Python distribution (PEP 503 form) -> the modules it is imported as, where the two
# differ. Not complete, and it cannot be: a pair that is missing is caught by
# ``related_name`` as UNKNOWN when the names resemble each other.
_DIST_MODULES: dict[str, tuple[str, ...]] = {
    "python-dateutil": ("dateutil",), "attrs": ("attr", "attrs"), "pyyaml": ("yaml",),
    "beautifulsoup4": ("bs4",), "pillow": ("PIL",), "scikit-learn": ("sklearn",),
    "opencv-python": ("cv2",), "opencv-python-headless": ("cv2",), "pyjwt": ("jwt",),
    "python-dotenv": ("dotenv",), "python-jose": ("jose",), "pycryptodome": ("Crypto",),
    "pyzmq": ("zmq",), "protobuf": ("google.protobuf",), "msgpack-python": ("msgpack",),
    "python-magic": ("magic",), "pyserial": ("serial",), "python-multipart": ("multipart",),
    "pymysql": ("pymysql",), "mysqlclient": ("MySQLdb",), "psycopg2-binary": ("psycopg2",),
    "psycopg-binary": ("psycopg",), "ruamel-yaml": ("ruamel.yaml",),
    "setuptools": ("pkg_resources",),
    "python-memcached": ("memcache",), "pyopenssl": ("OpenSSL",), "python-ldap": ("ldap",),
    "scikit-image": ("skimage",), "faiss-cpu": ("faiss",), "grpcio": ("grpc",),
    "websocket-client": ("websocket",), "python-slugify": ("slugify",),
    "python-json-logger": ("pythonjsonlogger",), "py-redis": ("redis",),
}  # fmt: skip
_MODULE_DISTS: dict[str, tuple[str, ...]] = {}
for _d, _mods in _DIST_MODULES.items():
    for _m in _mods:
        _MODULE_DISTS.setdefault(_m.lower().replace(".", "_"), ())
        _MODULE_DISTS[_m.lower().replace(".", "_")] += (_d,)


def resolve(term: str) -> Resolution | None:
    """Resolve a claim term: a catalog technology (by alias), a category, or a literal
    package name. None when it is none of these."""
    t = re.sub(r"^(?:the|a|an|our|any|all)\s+", "", _norm(term))
    if not t:
        return None
    for v in _variants(t):
        tech = _BY_ALIAS.get(v)
        if tech is not None:
            return Resolution(term, "technology", (tech,), tech.category)
    if t.endswith(".js") and len(t) > 3 and literal_technology(t[:-3]) is not None:
        # "Chart.js" is the npm package chart.js or chart: both spellings are matched.
        # Neither is trusted as a package name unless the catalog spells it out.
        both = Technology(
            id=t, category=None, aliases=(t,), literal=True,
            patterns=(f"npm:{t}", f"npm:{t[:-3]}"),
        )  # fmt: skip
        return Resolution(term, "literal", (both,), None)
    cat = category_for(t)
    if cat is not None:
        return Resolution(term, "category", tuple(members(cat)), cat)
    bare = _SOFTWARE_TAIL.sub("", t)
    for v in dict.fromkeys((t, bare)):
        lit = literal_technology(v)
        if lit is not None:
            return Resolution(term, "literal", (lit,), None)
    return None


def _exact_names() -> frozenset[str]:
    """Every package / import name a catalog pattern spells out in full (no wildcard)."""
    out: set[str] = set()
    for tech in TECHNOLOGIES:
        for p in tech.patterns:
            ns, _, glob = p.partition(":")
            if not any(ch in glob for ch in "*?["):
                out.add(glob.lower())
                if ns == "pypi":
                    out.add(_pep503(glob))
                elif ns == "maven" and ":" in glob:
                    out.add(glob.rsplit(":", 1)[1].lower())  # the artifact: jedis
    return frozenset(out)


def known_package(term: str) -> bool:
    """True when the literal ``term`` is a package or import name the catalog itself
    spells out (``boto3``, ``psycopg2``, ``pymongo``), or is written as a package
    coordinate (``@scope/name``, a Go module path, ``group:artifact``). Such a name is
    known to be the real name of a package, so finding nothing by that name is
    evidence of absence.
    Any other literal is only a guess that the ADR's word is the package name
    ("PyTorch" is imported as ``torch``): see ``judge.evidence`` (L-049)."""
    t = _norm(term)
    names = _exact_names()
    if t in names or _pep503(t) in names:
        return True
    return is_coordinate(t)


_SCOPED = re.compile(r"^@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$")
_HOST_PATH = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+/\S+$")  # github.com/x/y, gorm.io/gorm
_GROUP_ARTIFACT = re.compile(r"^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+:[a-z0-9._-]+$")  # org.x:artifact


def is_coordinate(term: str) -> bool:
    """True when ``term`` is written as a package coordinate and cannot be anything
    else: an npm scope (``@aws-sdk/client-s3``), a module path that starts with a host
    name (``github.com/x/y``), or a Maven ``group.id:artifact`` with a dotted group.
    A bare ``a/b`` or ``a:b`` is not one: people write "requests/httpx" for "requests or
    httpx" and "Pub/Sub" for a product (L-050, black-box round 6 R6-1)."""
    t = _norm(term)
    return bool(_SCOPED.match(t) or _HOST_PATH.match(t) or _GROUP_ARTIFACT.match(t))


def alternatives(term: str) -> list[str] | None:
    """The parts of an "a/b" term when every part is a name the catalog knows (an alias,
    or a package it spells out) and the whole is not a coordinate: "requests/httpx",
    "Flask/Django", "Kafka/RabbitMQ". None otherwise ("Pub/Sub", "hashicorp/aws")."""
    t = _norm(term)
    if "/" not in t or is_coordinate(t) or t in _exact_names() or t in _BY_ALIAS:
        return None
    parts = [p.strip() for p in t.split("/")]
    if len(parts) < 2 or not all(parts):
        return None
    for part in parts:
        if any(v in _BY_ALIAS for v in _variants(part)):
            continue
        if part in _exact_names() or _pep503(part) in _exact_names():
            continue
        return None
    return parts


_STEM_PREFIX = re.compile(r"^(?:python|py|node|go|lib|aio|django|flask)[-_.]?(?=[a-z]{4})")
_STEM_SUFFIX = re.compile(r"(?:[-_.]?(?:python|py|js|binary|client|core|lib|sdk)|[-_.]?v?\d+|s)$")


def _stem(name: str) -> str:
    """``name`` without the decorations package names carry: ``python-dateutil`` ->
    ``dateutil``, ``elasticsearch7`` -> ``elasticsearch``, ``attrs`` -> ``attr``."""
    t = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    for _ in range(3):
        new = _STEM_SUFFIX.sub("", _STEM_PREFIX.sub("", t)).strip("-")
        if new == t or len(new) < 3:
            break
        t = new
    return t.replace("-", "")


def related_name(tech: Technology, name: str) -> bool:
    """True when the package or module ``name`` looks like it belongs to ``tech`` although
    no pattern of ``tech`` matches it: the technology's own name is part of it
    (``django-redis``, ``reactor-kafka``, ``elasticsearch7`` for Redis, Kafka,
    Elasticsearch), or the two names differ only by the usual decorations
    (``python-dateutil`` / ``dateutil``, ``attrs`` / ``attr``). Such a package is a
    reason not to claim the technology is absent (L-050, R6-2 and R6-3). A guess by
    spelling: it is used to withhold HOLDING, never to report a violation."""
    n = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    if not n:
        return False
    flat, tokens, stem = n.replace("-", ""), n.split("-"), _stem(name)
    for alias in dict.fromkeys((tech.id, *tech.aliases)):
        a = re.sub(r"[^a-z0-9]+", "", alias.lower())
        if len(a) < 3:
            continue
        if a == stem or _stem(alias) == stem:
            return True
        if len(a) >= 5 and a in flat:
            return True
        if a in tokens or any(_stem(tok) == a for tok in tokens):
            return True
    return False


# --------------------------------------------------------------------------- matching


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _docker_names(image: str) -> list[str]:
    n = image.lower().split("@", 1)[0]
    last = n.rsplit("/", 1)[-1]
    if ":" in last:  # tag
        n = n[: len(n) - len(last)] + last.split(":", 1)[0]
        last = last.split(":", 1)[0]
    return list(dict.fromkeys([last, n]))


def name_matches(tech: Technology, namespace: str, names: Iterable[str]) -> bool:
    """True if any of ``names`` matches one of ``tech``'s globs in ``namespace``."""
    globs = tech.globs(namespace)
    if not globs:
        return False
    for raw in names:
        if not raw:
            continue
        cands = [raw.lower()]
        if namespace == "pypi":
            cands = [_pep503(raw)]
        elif namespace == "docker":
            cands = _docker_names(raw)
        for g in globs:
            g2 = _pep503(g.replace("*", "\0")).replace("\0", "*") if namespace == "pypi" else g
            if any(fnmatch.fnmatchcase(c, g2.lower()) for c in cands):
                return True
    return False


# Dependency ecosystem (DependencyRef.ecosystem) -> catalog namespace.
ECOSYSTEM_NAMESPACE = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "gradle-plugin": "maven",
    "go": "go",
    "nuget": "nuget",
    "dotnet-sdk": "nuget",
    "docker": "docker",
    "terraform": "terraform",
    "terraform-provider": "terraform",
    "terraform-module": "terraform",
}

# Import language -> catalog namespace.
LANGUAGE_NAMESPACE = {
    "python": "py",
    "javascript": "npm",
    "typescript": "npm",
    "java": "java",
    "go": "go",
}
