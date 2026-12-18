# ruff: noqa: E501
"""Held-out phrasing data for the L-031 system test (written from the six family descriptions only).

POS rows: (family, sentence, truth).  truth = "F:A,B" forbid terms | "O:Term" only | "B:Term@dir/" boundary.
NEG rows: (family, sentence).  The right answer is NO bare claim (a claim that carries an extra
scope / condition key is accepted as 'scoped', a bare claim is a leak).
Families: inv (inverted only), res (restricted-to), out (nothing outside Z), dec (decided against),
pres (present tense), dep (dependency nouns).
"""

_P: list[tuple[str, str, str]] = []
_N: list[tuple[str, str]] = []


def P(fam: str, truth: str, *sentences: str) -> None:
    for s in sentences:
        _P.append((fam, s, truth))


def N(fam: str, *sentences: str) -> None:
    for s in sentences:
        _N.append((fam, s))


# ----------------------------------------------------------------------------- inverted only
P(
    "inv",
    "O:Kafka",
    "The only message broker in this system is Kafka.",
    "Kafka is the only message broker we operate.",
    "- Kafka is the only message broker.",
    "From now on, Kafka is our only event broker.",
    "Kafka is the exclusive message broker.",
    "Kafka is the only streaming platform.",
    "`Kafka` is the only event bus.",
)
P(
    "inv",
    "O:PostgreSQL",
    "Our sole datastore is PostgreSQL.",
    "PostgreSQL is the sole datastore for the platform.",
    "Decision: The only datastore is PostgreSQL.",
    "In short, PostgreSQL is the only database.",
    "PostgreSQL is the exclusive datastore.",
    "We standardise on PostgreSQL as the only database.",
)
P("inv", "O:MongoDB", "**MongoDB** is the one and only document store.")
P(
    "inv",
    "O:Redis",
    "The single cache layer is Redis.",
    "Redis is our only cache.",
    "We agreed that Redis is the only cache.",
    "Redis is the only in-memory cache.",
)
P(
    "inv",
    "O:Celery",
    "Celery is the only task queue used by the backend.",
    "The only queue is Celery.",
)
P(
    "inv",
    "O:requests",
    "The only HTTP client library is requests.",
    "requests is the only HTTP client.",
)
P(
    "inv",
    "O:httpx",
    "httpx will be the only HTTP client going forward.",
    "Going forward, httpx is the only HTTP client.",
)
P("inv", "O:Django", "Django is the only web framework.", "Django is the only backend framework.")
P("inv", "O:Flask", "The only web framework we use is Flask.")
P("inv", "O:SQLAlchemy", "SQLAlchemy is the only ORM.", "The only ORM we ship is SQLAlchemy.")
P("inv", "O:boto3", "boto3 is the only cloud SDK.", "The only cloud SDK is boto3.")
P(
    "inv",
    "O:Elasticsearch",
    "Elasticsearch is the only search engine.",
    "Elasticsearch is our one and only search index.",
)
P("inv", "O:MySQL", "The one and only database is MySQL.", "MySQL is the sole relational database.")
P(
    "inv",
    "O:RabbitMQ",
    "RabbitMQ is the only broker.",
    "The sole message queue is RabbitMQ.",
    "The only supported message broker is RabbitMQ.",
)
P("inv", "O:Cassandra", "Cassandra is the sole database.")
P("inv", "O:Memcached", "Memcached is the only caching layer.")
P("inv", "O:structlog", "The only logging library is structlog.", "structlog is the sole logger.")
P("inv", "O:loguru", "loguru is the only logging library.")
P(
    "inv",
    "O:FastAPI",
    "The only API framework is FastAPI.",
    "FastAPI is the only API framework we use.",
)
P(
    "inv",
    "O:Kafka",
    "Kafka will be the only message broker.",
    "Our only message broker is Kafka.",
    "The platform's only broker is Kafka.",
)
P(
    "inv",
    "O:PostgreSQL",
    "PostgreSQL is our only database.",
    "PostgreSQL is the only relational database.",
    "The only database is PostgreSQL.",
)
P("inv", "O:Redis", "Redis is the sole cache.", "Redis is the only caching layer.")
P(
    "inv",
    "O:MongoDB",
    "MongoDB is the only document database.",
    "The sole document store is MongoDB.",
)

# ----------------------------------------------------------------------------- restricted to
P(
    "res",
    "B:boto3@adapters/",
    "Use of boto3 is restricted to adapters/.",
    "boto3 usage is limited to the adapters/ package.",
    "We restrict boto3 to adapters/.",
    "boto3 is confined to the adapters/ layer.",
    "Only code under adapters/ is allowed to import boto3.",
    "boto3 must only be imported by modules in adapters/.",
    "boto3 should only be used in adapters/.",
    "Imports of boto3 are only allowed from adapters/.",
    "adapters/ is the only place boto3 may be used.",
    "**Constraint:** boto3 is usable only from adapters/.",
    "boto3 is only to be used in adapters/.",
)
P(
    "res",
    "B:MongoDB@storage/",
    "Access to MongoDB is confined to storage/.",
    "Only modules in storage/ are permitted to use MongoDB.",
    "MongoDB is only to be used in storage/.",
    "MongoDB usage must stay inside storage/.",
)
P(
    "res",
    "B:Redis@infra/",
    "Redis may only be used in infra/.",
    "Redis may be used only within infra/.",
    "infra/ is the only package allowed to use Redis.",
    "Redis is reserved for infra/.",
    "Keep Redis confined to infra/.",
    "Restrict Redis to infra/.",
)
P(
    "res",
    "B:Kafka@adapters/",
    "Only adapters/ may use Kafka.",
    "Kafka is allowed only in adapters/.",
    "The only place that may import Kafka is adapters/.",
    "Use of Kafka is restricted to adapters/.",
    "Kafka may be imported only in adapters/.",
)
P(
    "res",
    "B:RabbitMQ@adapters/",
    "Only the adapters/ package may import RabbitMQ.",
    "RabbitMQ is limited to adapters/.",
)
P(
    "res",
    "B:Stripe@gateways/",
    "Stripe may only be imported from gateways/.",
    "Use Stripe only inside gateways/.",
    "Stripe is restricted to gateways/.",
)
P(
    "res",
    "B:requests@gateways/",
    "The use of requests is limited to gateways/.",
    "requests is allowed only in gateways/.",
)
P(
    "res",
    "B:Celery@infra/",
    "Imports of Celery are restricted to infra/.",
    "Celery may only be used in infra/.",
)
P(
    "res",
    "B:SQLAlchemy@storage/",
    "Direct use of SQLAlchemy is permitted only in storage/.",
    "SQLAlchemy may be imported only by storage/.",
)
P("res", "B:psycopg2@storage/", "The psycopg2 driver may only be imported in storage/.")
P(
    "res",
    "B:MySQL@storage/",
    "MySQL usage must stay inside storage/.",
    "MySQL is restricted to storage/.",
)
P(
    "res",
    "B:openai@adapters/",
    "openai may be used only from adapters/.",
    "Use of openai is restricted to adapters/.",
)
P("res", "B:httpx@gateways/", "Use httpx only in gateways/.", "httpx is limited to gateways/.")
P("res", "B:Flask@gateways/", "Restrict Flask to gateways/.", "Flask is allowed only in gateways/.")
P(
    "res",
    "B:Cassandra@storage/",
    "Cassandra is limited to storage/.",
    "Use of Cassandra is restricted to storage/.",
)
P("res", "B:Elasticsearch@storage/", "Elasticsearch may only be used in storage/.")

# ----------------------------------------------------------------------------- nothing outside Z
P(
    "out",
    "B:boto3@adapters/",
    "Nothing outside adapters/ may import boto3.",
    "Nobody outside adapters/ may import boto3.",
    "Outside adapters/, nothing may import boto3.",
    "Apart from adapters/, nothing may import boto3.",
    "Code outside adapters/ must not import boto3.",
    "No import of boto3 outside adapters/ is allowed.",
    "boto3 must not be imported outside adapters/.",
    "boto3 must not be used outside of adapters/.",
    "Nothing outside `adapters/` may import `boto3`.",
    "**Nothing outside adapters/ may import boto3.**",
    "In no case may code outside adapters/ import boto3.",
    "Outside adapters/, boto3 is off limits.",
    "Nothing outside adapters/ should import boto3.",
    "No one except adapters/ code may import boto3.",
)
P(
    "out",
    "B:Kafka@adapters/",
    "Nothing outside of adapters/ may use Kafka.",
    "No code outside adapters/ may import Kafka.",
    "Except in adapters/, no module may import Kafka.",
    "No imports of Kafka outside of adapters/.",
)
P(
    "out",
    "B:MongoDB@storage/",
    "No module outside storage/ is allowed to import MongoDB.",
    "Modules outside storage/ must not import MongoDB.",
    "Never import MongoDB outside storage/.",
)
P(
    "out",
    "B:Redis@infra/",
    "No file outside infra/ may depend on Redis.",
    "Do not import Redis outside infra/.",
    "Outside infra/, Redis must not be imported.",
)
P("out", "B:SQLAlchemy@storage/", "Outside of storage/, no code may use SQLAlchemy.")
P(
    "out",
    "B:Celery@infra/",
    "Outside infra/ no module may import Celery.",
    "No code outside of infra/ is permitted to use Celery.",
)
P("out", "B:psycopg2@storage/", "No package other than storage/ may import psycopg2.")
P("out", "B:Stripe@gateways/", "Anything outside gateways/ is forbidden to import Stripe.")
P(
    "out",
    "B:requests@gateways/",
    "Nothing outside gateways/ is allowed to import requests.",
    "Import of requests anywhere but gateways/ is prohibited.",
)
P("out", "B:openai@adapters/", "Nothing outside adapters/ should import openai.")
P("out", "B:Elasticsearch@storage/", "Nothing outside storage/ shall use Elasticsearch.")
P("out", "B:MySQL@storage/", "- No code outside storage/ may use MySQL.")
P("out", "B:httpx@gateways/", "Nothing outside gateways/ may import httpx.")
P(
    "out",
    "B:RabbitMQ@adapters/",
    "No module outside adapters/ may import RabbitMQ.",
    "Nothing outside the adapters/ package may use RabbitMQ.",
)
P("out", "B:Flask@gateways/", "No code outside gateways/ may use Flask.")

# ----------------------------------------------------------------------------- decided against
P(
    "dec",
    "F:Redis",
    "We decided against Redis.",
    "We decided to not use Redis.",
    "We have chosen not to introduce Redis.",
    "We said no to Redis.",
    "Decision: do not use Redis.",
    "We therefore decided not to use Redis.",
    "We opted not to use Redis.",
)
P(
    "dec",
    "F:MongoDB",
    "We decided not to use MongoDB.",
    "After weighing options, we decided against MongoDB.",
    "**We decided against MongoDB.**",
    "We decided against using MongoDB.",
)
P(
    "dec",
    "F:Kafka",
    "The team decided against adopting Kafka.",
    "We've decided against using Kafka.",
    "We decided, after much debate, not to use Kafka.",
    "We are not going to use Kafka.",
    "The team has decided not to adopt Kafka.",
)
P(
    "dec",
    "F:RabbitMQ",
    "We have decided not to adopt RabbitMQ.",
    "We will not adopt `RabbitMQ`.",
    "We elected not to use RabbitMQ.",
)
P(
    "dec",
    "F:Celery",
    "The team chose not to use Celery.",
    "- We decided not to use Celery.",
    "We decided to avoid Celery.",
)
P(
    "dec",
    "F:Cassandra",
    "We will not be using Cassandra.",
    "It was decided not to use Cassandra.",
    "We have consciously decided against Cassandra.",
)
P(
    "dec",
    "F:Elasticsearch",
    "We are not going to use Elasticsearch.",
    "The group resolved not to use Elasticsearch.",
)
P("dec", "F:Django", "We won't use Django.", "We agreed against using Django.")
P("dec", "F:requests", "We no longer use requests.", "We will no longer use requests.")
P("dec", "F:Flask", "We decided not to use Flask.", "It was decided against adopting Flask.")
P(
    "dec",
    "F:MySQL",
    "The decision is not to use MySQL.",
    "The architecture board decided not to adopt MySQL.",
)
P("dec", "F:boto3", "We agreed not to use boto3.", "We will refrain from using boto3.")
P("dec", "F:SQLAlchemy", "We are not adopting SQLAlchemy.")
P("dec", "F:Memcached", "We opted against Memcached.")
P("dec", "F:Stripe", "We opted not to use Stripe.")
P("dec", "F:Redis,Memcached", "We decided not to use either Redis or Memcached.")
P("dec", "F:MongoDB,Cassandra", "We decided not to use MongoDB or Cassandra.")
P("dec", "F:Flask,Django", "We decided against both Flask and Django.")
P("dec", "F:openai", "We decided not to use openai.", "We chose not to adopt openai.")
P("dec", "F:httpx", "We decided against httpx.")

# ----------------------------------------------------------------------------- present tense
P(
    "pres",
    "F:MongoDB",
    "No service uses MongoDB.",
    "Nobody uses MongoDB.",
    "Services do not use MongoDB.",
    "No service talks to MongoDB.",
    "**No service uses MongoDB.**",
)
P(
    "pres",
    "F:boto3",
    "No module imports boto3.",
    "No part of the system uses boto3.",
    "No code imports boto3.",
    "We do not rely on boto3.",
)
P(
    "pres",
    "F:Redis",
    "No service in the codebase uses Redis.",
    "We do not use Redis.",
    "Our services do not depend on Redis.",
    "The system does not rely on Redis.",
    "No application code uses Redis.",
)
P(
    "pres",
    "F:Kafka",
    "None of our services use Kafka.",
    "We don't use Kafka.",
    "No microservice depends on Kafka.",
    "No service uses Kafka today.",
)
P(
    "pres",
    "F:Celery",
    "None of the modules import Celery.",
    "No service relies on Celery.",
    "- No module imports Celery.",
)
P(
    "pres",
    "F:Django",
    "Nothing in the codebase depends on Django.",
    "No package in this repo uses Django.",
)
P("pres", "F:Cassandra", "Nothing here uses Cassandra.", "None of the repositories use Cassandra.")
P("pres", "F:requests", "The codebase does not use requests.", "We never use requests.")
P("pres", "F:Flask", "The project doesn't import Flask.", "No Python module imports Flask.")
P(
    "pres",
    "F:Elasticsearch",
    "The backend uses no Elasticsearch.",
    "None of the repositories use Elasticsearch.",
)
P("pres", "F:Redis,Memcached", "Our services use neither Redis nor Memcached.")
P(
    "pres",
    "F:MySQL",
    "No component uses MySQL.",
    "No service uses either MySQL or Cassandra.".replace("either MySQL or Cassandra", "MySQL"),
)
P("pres", "F:MySQL,Cassandra", "No service uses either MySQL or Cassandra.")
P("pres", "F:openai", "No code imports openai.")
P("pres", "F:RabbitMQ", "No worker uses RabbitMQ.")
P("pres", "F:SQLAlchemy", "No application code imports SQLAlchemy.")
P("pres", "F:Memcached", "We do not rely on Memcached.")
P("pres", "F:httpx", "Nothing imports httpx.")

# ----------------------------------------------------------------------------- dependency nouns
P(
    "dep",
    "F:Django",
    "Dependencies on Django are not allowed.",
    "Our codebase shall have no dependency on Django.",
    "We forbid dependencies on Django.",
)
P(
    "dep",
    "F:requests",
    "We have no dependency on requests.",
    "Dependencies on `requests` are not allowed.",
)
P(
    "dep",
    "F:Kafka",
    "A dependency on Kafka is forbidden.",
    "We forbid dependencies on Kafka.",
    "A hard dependency on Kafka is unacceptable.",
)
P(
    "dep",
    "F:Redis",
    "Dependency on Redis is prohibited.",
    "The service has zero dependencies on Redis.",
    "Introducing a dependency on Redis is prohibited.",
    "Reliance on Redis is forbidden.",
)
P(
    "dep",
    "F:Flask",
    "There must be no dependency on Flask.",
    "The service tree has no dependency on Flask.",
)
P(
    "dep",
    "F:MongoDB",
    "Taking a dependency on MongoDB is not permitted.",
    "**No dependency on MongoDB.**",
)
P(
    "dep",
    "F:Celery",
    "We will not take a dependency on Celery.",
    "Having a dependency on Celery is not acceptable.",
    "Python packages must not declare a dependency on Celery.",
)
P(
    "dep",
    "F:Cassandra",
    "No dependency on Cassandra is allowed.",
    "Depending on Cassandra is not allowed.",
)
P(
    "dep",
    "F:Elasticsearch",
    "No dependencies on Elasticsearch are permitted.",
    "Dependency on Elasticsearch is banned.",
)
P(
    "dep",
    "F:boto3",
    "We take no dependency on boto3.",
    "Any dependency on boto3 is forbidden.",
    "No library dependency on boto3 is allowed.",
)
P(
    "dep",
    "F:RabbitMQ",
    "Services must have no dependency on RabbitMQ.",
    "- No dependency on RabbitMQ is allowed.",
)
P("dep", "F:openai", "Avoid any dependency on openai.")
P("dep", "F:SQLAlchemy", "The project must not have a dependency on SQLAlchemy.")
P("dep", "F:httpx", "The build must carry no dependency on httpx.")
P("dep", "F:MySQL", "Dependencies on MySQL are prohibited.")
P("dep", "F:Stripe", "There shall be no dependencies on Stripe.")
P("dep", "F:Memcached", "Never depend on Memcached.")

P(
    "out",
    "B:boto3@adapters/",
    "Anything outside adapters/ is forbidden to import boto3.",
    "boto3 is off limits to code outside adapters/.",
    "No class outside adapters/ may import boto3.",
)
P("out", "B:Redis@infra/", "Nothing outside of infra/ may import Redis.")
P("out", "B:Kafka@adapters/", "Outside adapters/, no code may import Kafka.")
P(
    "dep",
    "F:Django",
    "Taking a dependency on Django is prohibited.",
    "No dependency on Django is allowed.",
    "Django must not be a dependency of any package.",
)
P(
    "dep",
    "F:Kafka",
    "There shall be no dependency on Kafka.",
    "Having a dependency on Kafka is forbidden.",
)
P(
    "dep",
    "F:requests",
    "Any dependency on requests is banned.",
    "Depending on requests is prohibited.",
)
P("dep", "F:Flask", "Dependencies on Flask are prohibited.")
P("dep", "F:MongoDB", "A dependency on MongoDB is not acceptable.")

# =============================================================================== hard negatives
N(
    "inv",
    "The only broker we evaluated was Kafka.",
    "The only reason to pick Kafka is throughput.",
    "The only option on the table was Redis.",
    "Kafka is not the only message broker.",
    "Until 2023 the only datastore was MongoDB.",
    "Alice thinks the only cache should be Redis.",
    "Maybe the only message broker will be Kafka.",
    "For example, the only datastore might be PostgreSQL.",
    "Proposal: the only broker is Kafka.",
    "Should PostgreSQL be the only database?",
    "The only broker the vendor supports is RabbitMQ.",
    "The only cache that passed the benchmark was Redis.",
    "We considered making Redis the only cache but rejected the idea.",
    "The only datastore for the reporting service is ClickHouse.",
    "In the prototype the only database was SQLite.",
    "The only message broker our on-call team knows is Kafka.",
    "Our only datastore until the migration finishes is MySQL.",
    "If we need only one broker, Kafka is the only candidate.",
    'Bob: "the only cache is Redis".',
    "The only thing that matters is Redis latency.",
    '"The only message broker is Kafka" was the claim in the old wiki, which is out of date.',
    "It would be nice if Kafka were the only message broker.",
    "In tests the only HTTP client is requests.",
    "The only datastore in the dev container is SQLite.",
    "Redis is the only cache that supports this feature, so we benchmarked it.",
    "Kafka was the only message broker in 2019, before RabbitMQ was introduced.",
    "Whether PostgreSQL is the only database is still open.",
    "Some argue Kafka should be the only message broker; we did not agree.",
    "The only datastore we may standardise on one day is PostgreSQL.",
    "The only message broker mentioned in the vendor email is Kafka.",
)
N(
    "res",
    "Access to boto3 used to be restricted to adapters/, but this was lifted.",
    "We considered restricting boto3 to adapters/ but rejected it.",
    "Should boto3 be restricted to adapters/?",
    "boto3 may be used in adapters/.",
    "Alice proposed that Kafka be limited to adapters/.",
    "It might make sense to limit MongoDB to storage/.",
    "Ideally, requests would be restricted to gateways/.",
    "If we adopt Celery, its use should be restricted to infra/.",
    "In the prototype, Redis was confined to infra/.",
    "The use of boto3 is restricted to adapters/ in staging.",
    "Stripe is restricted to gateways/ for the payments team only.",
    "Use of boto3 is restricted by IAM policy.",
    "Access to the database is restricted to authorised engineers.",
    "The Kafka cluster is restricted to the data-platform team.",
    "Use of Redis is restricted to approved cases.",
    "For example, MongoDB could be limited to storage/.",
    "Restricting Flask to gateways/ was discussed but no decision was taken.",
    "Use of requests is limited to 10 calls per second.",
    'The option "boto3 limited to adapters/" was rejected because it is too strict.',
    "Only senior engineers may merge changes that import boto3.",
    "boto3 is allowed in adapters/ and also in app/.",
    "We used to limit MongoDB to storage/; as of 2024 it may be used anywhere.",
    "The proposal to restrict Kafka to adapters/ is superseded by ADR-9.",
    "Teams may choose to restrict MongoDB to storage/ if they wish.",
    "requests is limited to gateways/ unless the team lead approves otherwise.",
    "Per the audit, Stripe was limited to gateways/ at the time, which is no longer true.",
    "Only adapters/ may be exempt from the lint rule.",
    "Use of Redis is restricted to infra/ until the platform team ships the new client.",
    "Use of boto3 is restricted to adapters/ when running on Windows.",
)
N(
    "out",
    "Nothing outside adapters/ was reviewed.",
    "No code outside storage/ was changed in this release.",
    "Nothing outside adapters/ may import boto3 in staging.",
    "We considered saying nothing outside adapters/ may import boto3, but rejected it.",
    "Should nothing outside adapters/ import boto3?",
    "Ideally nothing outside adapters/ would import Kafka.",
    "Alice wants nothing outside adapters/ to import boto3; the team disagrees.",
    "Nothing outside adapters/ imported Redis before the refactor.",
    "Nothing outside adapters/ may import boto3 unless approved by the architect.",
    "No code outside storage/ may use MongoDB, except the migration scripts.",
    "Nothing outside adapters/ is covered by this decision.",
    "Nothing outside adapters/ may import boto3 once the migration is done.",
    "Nothing outside our network may reach the Kafka brokers.",
    "Nothing outside adapters/ may be deployed on Fridays.",
    "No code outside storage/ should be slow.",
    "Nothing outside adapters/ may import boto3, but this applies to the payments team only.",
    "It is not true that nothing outside adapters/ may import Kafka.",
    "The linter flagged nothing outside adapters/ that imports boto3.",
    "No code outside storage/ is allowed to be merged without review.",
    "Nothing outside adapters/ is mocked in the tests.",
    "Bob wrote that no module outside infra/ may use Redis, which I do not accept.",
    "Nothing outside adapters/ needs to import boto3.",
    "We will decide later whether nothing outside adapters/ may import boto3.",
    "In the legacy service, nothing outside adapters/ may import boto3.",
    "Nothing outside adapters/ was allowed to import boto3 in v1.",
    "Whether code outside storage/ may use MongoDB is out of scope.",
    "Some engineers believe nothing outside adapters/ should import boto3.",
    'For example, "nothing outside adapters/ may import boto3" is the kind of rule we might adopt.',
)
N(
    "dec",
    "We decided against Redis for the session store but use it elsewhere.",
    "Alice decided not to use Cassandra.",
    "Bob has decided against Kafka, but the team has not.",
    "We have not yet decided whether to use MongoDB.",
    "We have not decided against Redis.",
    "We did not decide against Kafka; we deferred the question.",
    "We decided against Redis in 2019, but revisited this and now use it.",
    "In the first draft we decided against Flask; this was reversed.",
    "We decided not to use MongoDB for the prototype.",
    "We decided against using Redis unless latency exceeds 50ms.",
    "We decided not to use Cassandra for now.",
    "If the load grows we may decide against Kafka.",
    "The vendor decided against supporting RabbitMQ.",
    "Our competitor decided not to use Kubernetes.",
    "We decided against building our own cache and use Redis instead.",
    "We considered MongoDB and decided against it only for the billing service.",
    '"We decided against Redis" is what the intern wrote; it is wrong.',
    "Should we decide against Kafka?",
    "We are not going to use Elasticsearch until the licence issue is resolved.",
    "We decided not to use Django in the new admin tool.",
    "We decided not to use boto3 for local development.",
    "Management may decide against Kafka next quarter.",
    "We decided not to use a hosted Redis.",
    "We decided against Redis cluster mode.",
    "We decided not to use MongoDB Atlas.",
    "We were not going to use Kafka, but the customer insisted so we do.",
    "He chose not to adopt Celery, in his own prototype.",
    "We decided not to use the Kafka Streams library.",
    "Previously we decided not to use Redis; that decision was reversed by ADR-12.",
)
N(
    "pres",
    "No service uses MongoDB in production.",
    "No service used MongoDB before 2022.",
    "If no service uses MongoDB by Q4, we will remove the dependency.",
    "Does any service use Redis?",
    "We do not use Redis for sessions.",
    "No service uses Kafka, according to the survey, but we have not verified it.",
    "Alice says no module imports boto3.",
    "We don't use Redis yet.",
    "At the moment no service uses Cassandra, but that may change.",
    "No service in the legacy tier uses MongoDB.",
    "No service uses MongoDB directly; they go through the data layer.",
    "We do not use Kafka in the tests.",
    "Nobody uses Celery apart from the batch team.",
    "The batch team does not use Redis.",
    "No service uses RabbitMQ, which is why we picked Kafka.",
    "Many teams do not use Flask.",
    "We do not use Redis' pub/sub feature.",
    '"No module imports boto3" is what the linter report says.',
    "If no service uses Django, we can drop it.",
    "We do not use MongoDB's aggregation framework.",
    "In the prototype no service used Cassandra.",
    "No service uses MySQL 5.7.",
    "Few services use Kafka.",
    "No service uses Redis on Windows.",
    "It is not true that no service uses Elasticsearch.",
    "We usually do not use Memcached, but we may.",
    'For instance, "no service uses MongoDB" would be a valid rule.',
    "No service we audited uses Kafka.",
    "We do not use Kafka, but the vendor tooling we bought does.",
)
N(
    "dep",
    "We have no dependency on requests in the test suite.",
    "Dependencies on Django are allowed but discouraged.",
    "Dependencies on Redis are not allowed in the prototype.",
    "A dependency on Kafka is forbidden for the mobile client only.",
    "We have no dependency on Flask yet.",
    "Should we have no dependency on MongoDB?",
    "A dependency on Celery is not forbidden.",
    "We had no dependency on Redis until 2022.",
    "Dependencies on boto3 are not allowed unless approved by security.",
    "We considered forbidding dependencies on Django but rejected the idea.",
    "The fewer the dependencies on Elasticsearch, the better.",
    "A dependency on RabbitMQ is acceptable if wrapped by the adapter.",
    "Alice wants no dependency on Kafka.",
    "No dependency on SQLAlchemy may be added to the core package.",
    "Dependencies on Stripe are not allowed in the SDK; they are fine elsewhere.",
    "Taking a dependency on Cassandra requires approval from the architect.",
    "A dependency on Redis is discouraged.",
    "A dependency on httpx is optional.",
    "There should be no dependency on MongoDB, ideally.",
    "We removed our dependency on Memcached last year.",
    "A dependency on openai is not allowed, but we will review that next year.",
    "Dependencies on MySQL were forbidden under the old policy, which was repealed.",
    "No dependency on Kafka was found in the audit.",
    "There are no dependencies on Celery in the lockfile.",
    "It is not true that we have no dependency on requests.",
    "We have no dependency on boto3 at build time, only at run time.",
    "Dependencies on Kafka are forbidden when running on Windows.",
    "Dependencies on Django are forbidden only for the mobile app.",
)

POS = list(_P)
NEG = list(_N)
