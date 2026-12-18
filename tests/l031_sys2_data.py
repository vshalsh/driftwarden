# ruff: noqa: E501
"""Held-out set v2 for the L-031 system test (written from the six family descriptions only,
BEFORE reading rules.py, the Opus held-out test or the v1 data).

POS rows: (family, sentence, truth)  truth = "F:T" forbid | "O:T" only | "B:T@dir/" boundary.
NEG rows: (family, sentence)         correct answer = NO bare claim.
Every sentence is generated deterministically from a template x technology x style/prefix grid.
"""

from __future__ import annotations

import random

# name as written in the sentence -> (import module, pip name, category noun, category key)
TECH = {
    "Kafka": ("kafka", "kafka-python", "message broker", "broker"),
    "RabbitMQ": ("pika", "pika", "message broker", "broker"),
    "PostgreSQL": ("psycopg2", "psycopg2", "relational database", "db"),
    "MySQL": ("pymysql", "pymysql", "relational database", "db"),
    "MongoDB": ("pymongo", "pymongo", "database", "db"),
    "Redis": ("redis", "redis", "cache", "cache"),
    "Memcached": ("pymemcache", "pymemcache", "cache", "cache"),
    "requests": ("requests", "requests", "HTTP client", "http"),
    "httpx": ("httpx", "httpx", "HTTP client", "http"),
    "Django": ("django", "django", "web framework", "web"),
    "Flask": ("flask", "flask", "web framework", "web"),
    "FastAPI": ("fastapi", "fastapi", "web framework", "web"),
    "SQLAlchemy": ("sqlalchemy", "sqlalchemy", "ORM", "orm"),
    "Peewee": ("peewee", "peewee", "ORM", "orm"),
    "structlog": ("structlog", "structlog", "logging library", "log"),
    "loguru": ("loguru", "loguru", "logging library", "log"),
    "Celery": ("celery", "celery", "task queue", "queue"),
    "Elasticsearch": ("elasticsearch", "elasticsearch", "search engine", "search"),
    "Stripe": ("stripe", "stripe", "payment provider", "pay"),
    "OpenAI": ("openai", "openai", "LLM provider", "llm"),
}
MODS = sorted({v[0] for v in TECH.values()} | {"boto3", "cassandra"})
PIP = {v[0]: v[1] for v in TECH.values()} | {"boto3": "boto3", "cassandra": "cassandra-driver"}
CAT = {v[0]: v[3] for v in TECH.values()} | {"cassandra": "db"}
RELATED = {
    "broker": ["celery"]
}  # task queues that also act as brokers: removed from clean repos of broker truths
DIRS_OK = [
    "adapters",
    "gateways",
    "infra",
    "storage",
    "integrations",
    "clients",
    "connectors",
    "platform",
]
DIRS_OTHER = ["app", "core", "services"]

ALIAS = {
    "postgres": "postgresql",
    "mongo": "mongodb",
    "rabbit": "rabbitmq",
    "memcache": "memcached",
}

STYLE = ["plain", "code", "bold", "plain", "plain"]


def style(t: str, i: int) -> str:
    s = STYLE[i % len(STYLE)]
    return f"`{t}`" if s == "code" else f"**{t}**" if s == "bold" else t


def zname(z: str, i: int) -> str:
    """How directory z is written (truth dir is always z + '/')."""
    forms = [
        f"`{z}/`",
        f"the {z}/ package",
        f"the {z} layer",
        f"{z}/",
        f"the `{z}/` directory",
        f"the {z} module",
    ]
    return forms[i % len(forms)]


PREFIX = ["", "", "", "Going forward, ", "After review, ", "Effective immediately, ", "As agreed, "]
LOWER_OK = (
    "We ",
    "The ",
    "Our ",
    "No ",
    "None ",
    "Nothing ",
    "Nobody ",
    "Code ",
    "Anything ",
    "Modules ",
    "Every",
)


def prefixed(s: str, i: int) -> str:
    p = PREFIX[i % len(PREFIX)]
    if p and s.startswith(LOWER_OK):
        return p + s[0].lower() + s[1:]
    return s


# template lists (each uses {T}; inv uses {C}; boundary uses {Z})
INV = [
    "{T} is the single {C} for the whole platform.",
    "We run {T} exclusively as our {C}.",
    "Solely {T} may serve as the {C}.",
    "{C} duties are handled by {T} and nothing else.",
    "The team has standardised on {T} as the one and only {C}.",
    "Across all services, {T} shall be the only {C}.",
    "{T} is the sole {C} in production.",
    "{T} must remain the only {C} in use.",
    "The sole approved {C} is {T}.",
    "Only {T} is used as a {C}.",
    "Exclusively {T} serves as our {C}.",
    "The platform's {C} layer consists solely of {T}.",
    "{T} is to be the only {C} adopted by every team.",
    "Our one and only {C} is {T}.",
    "For every service, {T} is the {C}, strictly and without exception.",
]
RES = [
    "{T} may be used only in {Z}.",
    "Use of {T} is permitted only within {Z}.",
    "{T} is confined to {Z}.",
    "Imports of {T} are restricted to {Z}.",
    "{T} access is limited to {Z}.",
    "{T} calls live exclusively in {Z}.",
    "Only code in {Z} is allowed to talk to {T}.",
    "{T} usage shall be strictly limited to {Z}.",
    "We keep {T} strictly inside {Z}.",
    "The use of {T} is reserved for {Z}.",
    "Direct {T} access is allowed solely from {Z}.",
    "{T} is only to be imported from {Z}.",
    "{T} is permitted only in {Z}.",
    "{T} is to be used exclusively by {Z}.",
    "The only place that may use {T} is {Z}.",
]
OUT = [
    "Nothing outside {Z} may import {T}.",
    "No code outside {Z} is permitted to use {T}.",
    "Outside {Z}, {T} is off limits.",
    "{T} is out of bounds for everything but {Z}.",
    "Modules other than {Z} must not touch {T}.",
    "Anywhere beyond {Z}, {T} is prohibited.",
    "{T} must never be imported outside of {Z}.",
    "Code living outside {Z} should never call {T}.",
    "Nobody outside {Z} is allowed to depend on {T}.",
    "Everything except {Z} is forbidden from using {T}.",
    "Beyond {Z}, the use of {T} is banned.",
    "{T} is not permitted anywhere other than {Z}.",
    "No module apart from {Z} shall use {T}.",
    "Using {T} outside {Z} is prohibited.",
    "Anything outside {Z} must not reference {T}.",
]
DEC = [
    "We decided against adopting {T}.",
    "The team has ruled out {T}.",
    "We will not be using {T}.",
    "We have chosen not to introduce {T}.",
    "{T} will not be adopted.",
    "We are not going with {T}.",
    "After evaluation, we reject {T}.",
    "We opted against {T} for this codebase.",
    "We have decided not to use {T} anywhere.",
    "{T} is off the table.",
    "The decision is to avoid {T}.",
    "We won't adopt {T}.",
    "The group elected not to build on {T}.",
    "It was decided that {T} would not be used.",
    "We turned down {T}.",
]
PRES = [
    "No service uses {T}.",
    "None of our services use {T}.",
    "Our codebase does not use {T}.",
    "We do not use {T} in any service.",
    "{T} is not used anywhere in this repository.",
    "Nothing in this system uses {T}.",
    "No module in the repo imports {T}.",
    "We don't run {T}.",
    "Our services never import {T}.",
    "No part of the product calls {T}.",
    "{T} does not appear in our code.",
    "There is no use of {T} in the stack.",
    "Not a single service relies on {T}.",
    "The platform makes no use of {T}.",
    "Nobody here uses {T}.",
]
DEP = [
    "No {T} dependency may be added.",
    "A {T} dependency is not allowed.",
    "We take no dependency on {T}.",
    "{T} must not be a dependency of this project.",
    "Adding {T} as a dependency is prohibited.",
    "Do not add a dependency on {T}.",
    "The project must stay free of any {T} dependency.",
    "Dependencies on {T} are banned.",
    "No {T} client library may appear in requirements.",
    "{T} must not be listed in our requirements.",
    "Introducing a {T} dependency is out of bounds.",
    "A dependency on {T} is not permitted.",
    "There shall be no {T} dependency.",
    "{T} is not an allowed dependency.",
    "We refuse any dependency on {T}.",
]

TECHS_FREE = [
    "Redis",
    "Kafka",
    "MongoDB",
    "Celery",
    "Elasticsearch",
    "Stripe",
    "OpenAI",
    "Memcached",
    "RabbitMQ",
    "Django",
    "Flask",
    "loguru",
]
TECHS_BOUND = [
    "Redis",
    "Kafka",
    "MongoDB",
    "PostgreSQL",
    "requests",
    "Stripe",
    "Elasticsearch",
    "Celery",
    "boto3x",
    "OpenAI",
    "RabbitMQ",
    "httpx",
]
TECHS_BOUND = [t for t in TECHS_BOUND if t in TECH]
TECHS_ONLY = [
    "Kafka",
    "PostgreSQL",
    "Redis",
    "httpx",
    "FastAPI",
    "SQLAlchemy",
    "structlog",
    "RabbitMQ",
    "MySQL",
    "Memcached",
    "requests",
    "Django",
    "loguru",
    "Peewee",
    "Flask",
]

POS: list[tuple[str, str, str]] = []
NEG: list[tuple[str, str]] = []


def _gen() -> None:
    n = 0
    for fam, tpl, techs, kind in (
        ("inv", INV, TECHS_ONLY, "O"),
        ("res", RES, TECHS_BOUND, "B"),
        ("out", OUT, TECHS_BOUND, "B"),
        ("dec", DEC, TECHS_FREE, "F"),
        ("pres", PRES, TECHS_FREE, "F"),
        ("dep", DEP, TECHS_FREE, "F"),
    ):
        k = 0
        rng = random.Random(f"pos-{fam}")
        pick = [rng.sample(techs, 5) for _ in tpl]
        for ti, t in enumerate(tpl):
            for j in range(5):  # 15 templates x 5 techs = 75 per family
                tech = pick[ti][j]
                z = DIRS_OK[(ti + j * 3) % len(DIRS_OK)]
                n += 1
                s = t.format(T=style(tech, n), C=TECH[tech][2], Z=zname(z, n))
                s = prefixed(s, n)
                truth = (
                    f"O:{tech}" if kind == "O" else f"B:{tech}@{z}/" if kind == "B" else f"F:{tech}"
                )
                if (fam, s) in {(f, x) for f, x, _ in POS}:
                    continue
                POS.append((fam, s, truth))
                k += 1


_gen()

NEG_INV = [
    "We considered making {T} the only {C}, but rejected the idea.",
    "{T} may become the only {C} once the migration finishes, pending review.",
    "If the audit passes, {T} will be the sole {C}.",
    "Some teams treat {T} as the only {C}; this ADR takes no position.",
    "Historically {T} was the only {C} we ran.",
    "The data team's only {C} is {T}.",
    "Jo argued that {T} should be the only {C}, but nobody agreed.",
    "Example: {T} is the only {C} in the sample project.",
    "{T} is the only {C} the vendor certifies; we remain free to choose others.",
    "Is {T} the only {C} we should keep? Open question.",
    "In the sandbox environment, {T} is the only {C}.",
    "Unless costs change, {T} is our only {C}.",
]
NEG_RES = [
    "{T} may be used in {Z}.",
    "We considered restricting {T} to {Z} but dropped the idea.",
    "If needed, {T} could be confined to {Z} later.",
    "Previously {T} was limited to {Z}; that limit has been lifted.",
    "The mobile team keeps {T} inside {Z}; other teams are unaffected.",
    "Ana proposed that {T} be restricted to {Z}; the proposal is on hold.",
    "For example, {T} is used only in {Z} in the reference project.",
    "At the moment {T} is used only in {Z}, which is an observation, not a rule.",
    "Whether {T} should be restricted to {Z} remains open.",
    "{T} is allowed in {Z} and anywhere else a team needs it.",
    "In the sandbox, {T} is permitted only in {Z}.",
    "If the pilot succeeds, {T} will be limited to {Z}.",
]
NEG_OUT = [
    "We discussed forbidding {T} outside {Z} but chose not to.",
    "Nobody outside {Z} used {T} last year.",
    "The security team wants everything outside {Z} to avoid {T}; we have not agreed.",
    "If feasible, code outside {Z} should avoid {T}.",
    "Code outside {Z} may use {T} with approval from the architects.",
    "Consider banning {T} outside {Z}.",
    "The old rule, no code outside {Z} importing {T}, was retired.",
    'Dana\'s opinion in review: "nothing outside {Z} may touch {T}".',
    "Until the migration completes, {T} is tolerated outside {Z}.",
    "For the legacy importer only, nothing outside {Z} may use {T}.",
    "Outside {Z}, {T} is permitted when a team asks for it.",
    "Perhaps {T} should be off limits outside {Z}; we will revisit.",
]
NEG_DEC = [
    "We considered not using {T} but decided to keep it.",
    "We might decide against {T} later.",
    "The data team decided against {T}; other teams remain free to use it.",
    "We have not yet decided whether to adopt {T}.",
    "Whether to rule out {T} is deferred.",
    "We decided against {T} in 2019 but revisited that and now use it.",
    'Bob said, "we decided against {T}", but this ADR does not confirm that.',
    "If the benchmark fails, we will decide against {T}.",
    "We decided against {T} for the mobile app only.",
    "Should we decide against {T}? See the discussion below.",
    "We rejected the proposal to ban {T}.",
    "The vendor decided against {T}, not us.",
]
NEG_PRES = [
    "No service in the sandbox uses {T}.",
    "No service uses {T} yet, but that is likely to change.",
    "In the billing team's services, nobody uses {T}.",
    'Example: "No service uses {T}" is the kind of statement a rule engine can check.',
    "Currently no service uses {T}; this ADR does not forbid it.",
    "We used to say that no service uses {T}; this is no longer true.",
    "Alice claims no service uses {T}, which needs verifying.",
    "If no service uses {T} by Q3, we will drop the budget line.",
    "{T} is not used by the reporting job.",
    "It is possible that no service uses {T}.",
    "Only the batch team does not use {T}.",
    "The mobile app does not use {T}.",
]
NEG_DEP = [
    "A {T} dependency may be added with approval.",
    "We considered banning {T} dependencies but chose not to.",
    "If a {T} dependency is needed, it must be reviewed first.",
    "The infra team has no {T} dependency.",
    "A {T} dependency is allowed in tests.",
    "Previously there was a ban on {T} dependencies; it has been lifted.",
    "No {T} dependency was found in last year's audit.",
    "Dana suggested forbidding any {T} dependency; we have not decided.",
    "For the mobile client only, no {T} dependency may be added.",
    "Whether to avoid {T} dependencies is still open.",
    "{T} dependencies are tolerated until the rewrite lands.",
    "Reviewers, not this ADR, decide whether a {T} dependency is acceptable.",
]


def _gen_neg() -> None:
    n = 0
    for fam, tpl, techs in (
        ("inv", NEG_INV, TECHS_ONLY),
        ("res", NEG_RES, TECHS_BOUND),
        ("out", NEG_OUT, TECHS_BOUND),
        ("dec", NEG_DEC, TECHS_FREE),
        ("pres", NEG_PRES, TECHS_FREE),
        ("dep", NEG_DEP, TECHS_FREE),
    ):
        rng = random.Random(f"neg-{fam}")
        pick = [rng.sample(techs, 3) for _ in tpl]
        for ti, t in enumerate(tpl):
            for j in range(3):  # 12 x 3 = 36 per family
                n += 1
                tech = pick[ti][j]
                z = DIRS_OK[(ti + j * 3 + 1) % len(DIRS_OK)]
                NEG.append((fam, t.format(T=style(tech, n), C=TECH[tech][2], Z=zname(z, n))))


_gen_neg()
