# Changelog

User-visible changes to DriftWarden, newest first. The full delivery record, with the
evidence for each ticket, is in [DELIVERY_LOG.md](DELIVERY_LOG.md). No version has been
released yet; everything below is on `main` ahead of v0.1.0.

## 2027-01-02: a quoted example read as a rule, and a hint named `graphql` (L-053)

Two faults were noticed while a new test set was written (L-052). Both were reproduced on
`main` @7d1c71e with examples written for this change, and both have tests in
`tests/test_l053_quoted_rule_and_hint_names.py`.

### Fixed

- **Offline, a rule inside quotation marks is no longer read as a decision.** An ADR that
  showed how a rule is written (`> "We will not use MongoDB."`, a list of quoted sample
  sentences, a sentence that is only a quotation) got a forbid claim, and with `pymongo`
  in the repository a VIOLATED finding. Such a sentence now yields no claim. A quoted
  name (`We will not use 'MongoDB'.`), an apostrophe ("don't", "services' code") and a
  rule next to a quoted remark are read as before.
- **A front-matter hint that names a package such as `graphql` finds it.**
  `forbid: ['graphql']` with the npm package `graphql` declared and imported was UNKNOWN
  "cannot map", because the word is on the list of languages, protocols and products that
  are never tried as package names. In a hint it is now tried: a dependency or import
  called exactly that is cited, so the claim is VIOLATED (`require: [graphql]`: HOLDING).
  The same holds for `grpc`, `docker`, `kubernetes`, `typescript` and the other names on
  that list.

### Behaviour changes you may meet

- A decision that is really meant and is written inside quotation marks is no longer
  judged offline. Write it without the marks.
- `forbid: [graphql]` in a repository where nothing is called `graphql` is UNKNOWN, as
  before, and now says why in a note. It is not HOLDING: GraphQL can be in use through a
  package with another name (`graphene`, `@apollo/server`).

### Not changed

- "We will not use GraphQL." in a sentence is still UNKNOWN: the catalog does not know
  GraphQL as a technology.
- LLM mode has no check of its own for a quoted example.
## 2027-01-02: held-out set 4, a fresh test set for LLM mode (L-052)

### Added

- `tests/l052_set4_data.py` and `tests/test_l052_set4.py`: 258 ADR decisions in new wording,
  each with a violating and a clean repository (Python, Node, Go, Java), and 150 texts that
  are not decisions. Each decision is labelled with whether its repository shows the
  component or purpose it names; where it does not, the expected answer is UNKNOWN.
- Written independently of held-out set 3, of the saved LLM-mode results and of the accuracy
  fixes that followed them, so that a later LLM-mode figure on it is a fair one.

### Measured

- Offline only, `main` at `9b2d020`: recall 18.3 % (40 of 218), precision 97.6 % (one wrong
  VIOLATED, from an example sentence in quotation marks), no false HOLDING. **No LLM-mode run
  has been made on set 4.**
## 2027-01-02: ordinary wordings the rules took for a restriction (L-051)

The first valid LLM-mode run on the held-out set found 57.3 % of the seeded violations.
In many misses the claim was read correctly and the evidence was in the repository, but
the verdict was UNKNOWN because of an ordinary wording.

### Changed

- **A dependency verb is presence.** "Kafka must not be added as a dependency",
  "introduce a dependency on", "use or import": a declared dependency or an import
  decides it, as for "use". Before: `qualifier needs call-site analysis`, UNKNOWN. A
  verb that narrows ("add **new** dependencies", "call", "use directly") is still UNKNOWN.
- **A scope that names everything is no restriction.** "in our services", "production
  services", "the platform", "the product", "any service in this repository",
  "application code". Before: `does not name a repository directory`, UNKNOWN. A directory
  of that name still wins, and "new services", "the checkout service", "client libraries"
  are still UNKNOWN.
- **The whole job of a category is that category.** "httpx for outbound HTTP calls",
  "Database access must use SQLAlchemy", "FastAPI is the only web framework for HTTP
  services". Before: `purpose is not a catalog category`, UNKNOWN. Only phrases that name
  everything the category does are listed (`catalog.PURPOSES`); "application logging",
  "background jobs", "telemetry", "session storage" are not, and stay UNKNOWN.

### Not changed, on purpose

- "Only `infra/` may call X" and "... directly" with X imported elsewhere stay UNKNOWN.
  An import does not establish a call (L-025, L-031). L-051 loosened this at first and
  took it back when the older tests showed it reverses that reviewed decision.

### Measured

- 180 tests in `tests/test_l051_common_wordings.py`; every loosening has a guard with a
  narrowing word and a clean repository.
- Seeded benchmark, offline: unchanged (precision 1.000, recall 0.935, 102 of 118).
- Held-out set v3, offline: 52 of 255 (20.4 %), precision 100 %, against 43 (16.9 %)
  before. A tuned figure, see below; the README keeps 16.9 % as the unseen figure.
- **Estimate, not a measurement:** replaying the claims recorded in the held-out run
  against the changed rules, without calling the model, turns 22 of the 109 misses into
  VIOLATED and none of their clean repositories. That would be about 66 % (168 of 255).

### Not done

- No LLM-mode run has been made with this change.
- **The held-out set is no longer unseen for these wordings**: the groups were found by
  reading its misses. A fair figure needs a set written without sight of this change.
- The largest group of misses, a named component or purpose the repository does not
  show, is not a wording problem and is unchanged.

## 2027-01-02: two false HOLDINGs and six other findings of black-box round 6 (L-050)

A second independent re-test, again with no view of the source, ran on `main` @743ffe7
after L-049 was merged. It confirmed the round 5 fixes and found two serious defects
(R6-1, R6-2) and six medium ones (R6-3 to R6-8). Each was reproduced before it was
changed, and each has tests in `tests/test_l050_rc6_fixes.py`.

### Fixed

- **A name written with a slash or a colon is no longer taken for a package coordinate
  (R6-1).** "We will not use requests/httpx." with both imported was a verified HOLDING,
  exit 0; so were "Flask/Django", "Kafka/RabbitMQ", "MongoDB/Mongoose", and a name such as
  `db:oracle` extracted by the model. Now "a/b" where both parts are names DriftWarden
  knows forbids each part (VIOLATED), and any other such name is UNKNOWN "cannot map". A
  coordinate is only `@scope/name`, a module path that starts with a host name
  (`github.com/x/y`) or a Maven `group.id:artifact`. "Google Pub/Sub" is in the catalog.
- **A technology used through a client library the catalog did not list is no longer
  HOLDING (R6-2).** "We will not use Redis." with `django-redis` was HOLDING. Three changes:
  - The catalog lists about 100 more client packages for 18 technologies (`django-redis`,
    `rq`, `bullmq`, `aiopg`, `pg-promise`, `mongoist`, `aiormq`, `pynamodb`, ...). These
    are VIOLATED now.
  - A package the catalog does not list, whose name contains the technology's name
    (`acme-redis-pool` for Redis) or shares its stem, keeps the claim at UNKNOWN: "redis
    may be in use through acme-redis-pool (requirements.txt:3)".
  - TimescaleDB is reached with PostgreSQL clients, so next to one it is UNKNOWN.

  On the tester's own list of 425 technology and library pairs, HOLDING went from 76 to 0,
  VIOLATED from 276 to 344, UNKNOWN from 73 to 81.
- **A literal package name is matched as distribution and as module (R6-3).**
  `forbid: [python-dateutil]` matches `import dateutil`, `attrs` matches `import attr`,
  and "We will not use psycopg2." matches `psycopg2-binary` in a requirements file.
- **A technology that appears only as infrastructure is not HOLDING (R6-4).** A Terraform
  resource (`aws_dynamodb_table`, `aws_elasticache_cluster` with `engine = "redis"`), a
  Kubernetes custom resource (`kind: Kafka`), a Helm chart dependency or values file, and
  a CloudFormation type name the technology without an image DriftWarden can match. A
  forbid claim that found nothing else is now UNKNOWN and cites the file and line. A
  Compose image with a default (`${KAFKA_IMAGE:-bitnami/kafka}`) is read as that image,
  and `postgis/postgis` and `timescale/timescaledb` are PostgreSQL images.
- **"Only X as a datastore" agrees with "We will not use Y" about a generic client
  (R6-5).** Next to `boto3` it is UNKNOWN (the client can reach DynamoDB), as the forbid
  claim already was. A HOLDING also names a cache or search engine that is present and
  was not compared: `scope: present and not counted as datastore: redis (cache)`.
- **`core.worktree` in the scanned repository's configuration cannot send the scan to
  another directory (R6-6).** It was HOLDING, exit 0, on files of a different directory,
  or a traceback. The scan now stops with a one-line error, exit 2.
- **A second rule that leans on the first is read (R6-7).** "We will not use Flask. Nor
  will we use requests." and "...; requests is also forbidden." gave one claim. Both
  rules are judged now ("nor will we", "neither will we", "also", "likewise", "too",
  "as well", "either").
- **More places that declare dependencies are read or named (R6-8).** Read now:
  requirement files called `reqs.txt`, `requirements.prod`, `*.pip` or placed anywhere
  under a `requirements/` directory; a requirement given as a wheel or sdist path; the
  target of a `go.mod` `replace` of a required module. Named in the scope note: a
  requirement or an npm dependency taken from a repository (`git+https://...`,
  `"u": "github:lodash/lodash"`; the repository's name does not prove what it holds), `pixi.toml`, `conda.yaml`,
  `pylock.toml`, `deno.json`, `bower.json`, `paket.dependencies`, `noxfile.py`,
  `[tool.uv.sources]`, an `-r` include of a missing file, and install commands in a
  Makefile, shell script, CI workflow or Dockerfile. **When the forbidden name itself
  appears in one of these unread places, the claim is UNKNOWN, not HOLDING.**

### Changed

- A Terraform registry address (`hashicorp/random`, `terraform-aws-modules/vpc/aws`) is a
  coordinate only in a repository that has Terraform files; elsewhere "a/b" is a word.
- Results that change on purpose, because a package named after the technology now keeps
  the claim open: "no MongoDB" next to `mongo-utils` or a `mongo-express` image, "no
  Redis" next to `fakeredis`, "no PostgreSQL" next to a `postgres-exporter` image, and "no
  MySQL" next to a module called `mysql` were HOLDING and are UNKNOWN.
- A Compose image default (`${TAG:-1.2}`) is reported as the image and tag it stands for.
- A scan of a repository whose `.git/config` sets `core.worktree` to another directory
  exits 2.

### Not done

- **The helper-library gap is narrowed, not closed.** A client library that is not in
  the catalog and whose name does not resemble the technology (a hypothetical `fastq`
  for Redis) is still HOLDING. This stays a documented limit.
- From R6-8: Gradle custom configurations and a dependency held in a Gradle variable, a
  vendored Go module without `go.mod`, and npm `bundledDependencies` are still not read
  and not named.
- From R6-7: a sentence the rules cannot read at all is still skipped without a note.
- The Sev-3 findings of rounds 4 to 6, and the git filter name containing `=` (needs a
  machine with plain git).
- No black-box re-test of these fixes yet.

## 2027-01-02: first valid held-out measurement in LLM mode (L-048)

### Measured

- Held-out set v3, LLM mode, `main` at `0af49c9`, `claude-opus-5-5` (Actions run
  53260325604): **valid**. 2,894 model calls, none failed, none repeated. Every judge reply
  (1,934) was held to its schema by the API; claim structuring (960 replies) is still
  prompt-only.
- Strict recall 57.3 % (146 of 255), precision 88.0 %, claim found 94.1 %. No VIOLATED on
  255 clean repositories or from 150 pieces of non-decision text. The 20 results the strict
  scorer counts as wrong are VIOLATED on the violating repository from a differently worded
  claim. Offline, the same set gives 16.9 % recall.
- Seeded benchmark, same run: valid. Precision 1.000, recall 0.968 (30 of 31), 107 of 118
  decisions, S4 1.000 over 290 ledger rows.

### Not done

- One run only, so the spread between runs is not known.
- The run does not include the black-box round 6 fixes, which were not merged.
- `require` decisions are found in 2 of 27 held-out cases; not investigated.

## 2027-01-01: a false HOLDING and eight other findings of black-box round 5 (L-049)

An independent tester with no view of the source re-tested `main` @ff7e571. The round
found one serious defect (N-1) and eight medium ones (N-2 to N-9). Each was reproduced
before it was changed, and each has tests in `tests/test_l049_rc5_fixes.py`.

### Fixed

- **A decision that names a technology by a word DriftWarden could not connect to its
  package is no longer HOLDING (N-1).** "We will not use PyTorch." with `import torch`
  was a verified HOLDING, exit 0; so were Oracle (`oracledb`), Jackson, OpenCV (`cv2`),
  Spring Data MongoDB and "Only PostgreSQL may be used as a datastore." next to an
  Oracle or DuckDB client. Two changes:
  - The catalog knows 33 more technologies and more package names for the ones it
    had (Oracle, SQL Server, ClickHouse, InfluxDB, Firestore, BigQuery, DuckDB, Neo4j,
    Snowflake, Couchbase, PyTorch, TensorFlow, OpenCV, BeautifulSoup, PyJWT, Protobuf,
    Pillow, PyYAML, scikit-learn, Jackson, Gson, Guava, JPA, Next.js, Moment.js, S3, and
    the Spring Data / Spring Kafka / Spring AMQP packages). These are now VIOLATED.
  - **A word the catalog does not know, with nothing of that name in the repository, is
    UNKNOWN "cannot map", not HOLDING.** The package may go by another name, so finding
    nothing proves nothing. This applies to forbid, require and boundary claims, in
    offline and in LLM mode (a model HOLDING on such a claim is not accepted; a violation
    the model can cite still is).
- **"Only X as a datastore" says which packages it could not classify.** A HOLDING
  verdict lists the packages the catalog does not know.
- **DynamoDB, SQS and S3 behind a generic AWS client are UNKNOWN**, not HOLDING, when
  `boto3` (or another generic AWS client) is in the repository.
- **Committed source in a nested `build/`, `dist/`, `venv/` or `__pycache__/` directory is
  named (N-2).** These directories are still left out at any depth, but a HOLDING absence
  verdict now says which excluded directories held source files or manifests. The same
  note appears for a repository's own `exclude` patterns.
- **Git submodules are named (N-3).** A HOLDING absence verdict says which submodules
  were not scanned.
- **"We will use X." with X only in test code or a dev dependency is DRIFTING, not
  HOLDING (N-4)**, as the forbid rule already treated the same evidence.
- **More places that declare dependencies are named in the scope note (N-5):** an `-r`
  include with a non-standard file name, `dynamic` or tool-specific dependency tables in
  `pyproject.toml`, `tox.ini`, packages installed by a Dockerfile `RUN` line, `build.sbt`,
  `ivy.xml`, a conda `meta.yaml` and a few more. An npm alias
  (`"underscore": "npm:lodash@^4"`) is read as the package it installs.
- **A sentence that reports a past or quoted rule is not judged as a current rule
  (N-6).** "Previously the rule was: We will not use requests. This is now lifted." and a
  quoted rule followed by "The above was the old policy, now withdrawn." gave a false
  VIOLATED with exit 1. They give no claim now.
- **A boundary path with a wildcard (`src/*/adapters/`) is UNKNOWN (N-7).** It was a
  false VIOLATED that cited a file inside the allowed path.
- **A `pyproject.toml` saved as UTF-16 no longer ends the scan with a traceback and exit
  1 (N-8).** It is decoded and read. A UTF-8 byte-order mark in `driftwarden.toml` is
  accepted too. A file that still is not TOML is a config error (exit 2).
- **A `refs/replace` entry in the scanned repository can no longer hide a violation at
  HEAD (N-9).** Every git call ignores replacement objects.

### Changed

- **Some decisions that were HOLDING are now UNKNOWN.** "We will not use Dask." in a
  repository without Dask is UNKNOWN, because Dask is not in the catalog and the tool
  cannot tell whether the word is the package name. HOLDING is kept for a catalog
  technology, a package name the catalog lists (`boto3`), a package coordinate
  (`@scope/name`, `github.com/x/y`, `group:artifact`) and a front-matter hint
  (`driftwarden:` / `forbid: [dask]`). On the seeded benchmark this moves one decision
  from HOLDING to UNKNOWN; VIOLATED precision and recall are unchanged (see the
  delivery log).
- **Some "We will use X." decisions that were HOLDING are now DRIFTING** (X only in
  tests or dev dependencies).

### Not done

- The scope notes of N-2, N-3 and N-5 tell the reader what was not read; they do not
  turn the HOLDING into UNKNOWN. Whether "chosen not to read" should count as incomplete
  evidence is an open policy question.
- The round's seven minor findings (N-10 to N-16), the minor findings left from round 4,
  and the git filter question (a filter whose name contains `=`; not testable in the
  tester's environment) are not part of this change.
- The fixes have not been re-tested by the black-box tester.
## 2027-01-01: the reply-schema fix did not take effect in a real run (L-048, corrected)

One paid run was made on `main` after L-048. It showed that the fix was switched off
during the run.

### Fixed

- **One refused reply schema no longer switches the others off.** The API refused the
  claims schema (it has a field with no fixed type). The fallback then stopped sending
  every schema, so judge replies were not held to theirs. A refusal now applies to that
  schema only.
- **A schema with an untyped part is not sent**, because the API answers 400 to it. The
  claims reply is therefore asked for in the prompt only, as before L-048.
- The status list in the judge schema is sent with its type named.

### Added

- `python -m bench.probe_schemas`, and the choice `probe` in the LLM benchmark workflow:
  three small calls that report, per reply schema, whether the API accepted it. Meant to
  be run before a full measurement.
- Result files of LLM-mode runs count how many replies were held to a schema and how many
  were not, and list what the API refused.

### Measured

- Seeded benchmark, LLM mode, `main` at `ff7e571`: valid. Precision 1.000, recall 0.968
  (30 of 31), 109 of 118 decisions, S4 1.000 over 259 ledger rows.
- Held-out set v3, LLM mode, run 3: **not a valid measurement** (1 of 3,057 model calls
  failed). Indication only: 147 of 255, as in runs 1 and 2.
- Both ran with JSON asked for in the prompt only. See `bench/README.md`.

### Not verified

- The probe was run on `main` at `290258c`: the API accepted the judge schema and the
  polish schema. **No full run has been made since**, so whether the invalid judge replies
  are gone is still not measured.

## 2027-01-01: model replies that could not be read (L-048)

In the two held-out runs in LLM mode, the judge reply for three decisions was not valid
JSON on every one of nine tries, so neither run counted as a measurement. The three
recorded faults are reproduced with test doubles (`tests/test_l048_json_replies.py`);
no paid run was made.

### Fixed

- **The Anthropic provider now sends the reply's JSON Schema to the API**
  (`output_config.format`), so the API holds the model's reply to it: keys spelled as
  declared, one JSON value, strings escaped. Before, the model was only asked in the
  prompt. Size limits the API does not accept are left out of what is sent; DriftWarden
  still checks every reply against the full schema. New config key `structured_output`
  (default `true`) turns it off.
- **If the API refuses the schema (HTTP 400), the request is sent once more without
  it**, and the rest of the run goes on as before this change.
- **A key written with a space in front (`" rationale"`) is read**, when the name is a
  declared property that is otherwise missing. Values are never changed.
- **The same answer written twice in one reply is read.** Two different answers, or text
  after the answer, are still refused.
- **A reply that was cut off is never used**, even when the text happens to parse.

### Not verified

- **Nothing here was run against the real API.** That the API accepts the three schemas
  DriftWarden sends, and that the invalid replies are gone, is shown only by the API's
  documentation and by test doubles. The next LLM-mode run will show it; the held-out
  result file now records whether the schema was sent or refused.
- An unescaped quote inside a string cannot be repaired after the fact. It is prevented
  only when the API holds the reply to the schema.

## 2026-12-31: first measurements in LLM mode, and a false HOLDING fixed (L-046)

The benchmark ran with a model for the first time (`claude-opus-5-5`). It found two
decisions reported as HOLDING that should be UNKNOWN.

### Fixed

- **In LLM mode, "X is only used for <a purpose>" no longer reads HOLDING.** The model
  turned "Redis is only used for rate limiting" into "Redis is allowed only in *rate
  limiting*", which names no place in the repository, and then said HOLDING from one
  import line. When what a decision allows cannot be located in the repository, a model
  HOLDING now stays UNKNOWN, with the model's answer shown as a proposal. A violation the
  model can cite is still reported.

### Added

- `python tests/test_l031_system3.py out.json --mode llm` runs the held-out set v3 with a
  model. A run in which any model call failed is marked not valid and lists the failed calls.
- `.github/workflows/llm-benchmark.yml` runs both LLM-mode measurements by hand from the
  Actions tab, with the repository secret `ADL_LLM_API_KEY`. It never runs on pull
  requests or on `main` by itself, because it spends provider credit.

### Measured (see `bench/README.md` for the full figures)

- Seeded benchmark, LLM mode, after the fix: precision 1.000, recall 0.968 (30 of 31),
  no UNKNOWN decision reported as HOLDING. Valid run.
- Held-out set v3, LLM mode, run twice: **neither run is a valid measurement** (11 of
  2,922 and 8 of 3,069 model calls failed). As an indication only: the seeded violation
  was reported in 147 and 149 of 255 cases (offline: 16.9 %), with no VIOLATED on any
  clean repository or non-decision text in either run.

### Known limit found

- In LLM mode the model's judge reply is sometimes not valid JSON, and for a few claims
  it stays invalid on every retry. Such a claim keeps the rule result (usually UNKNOWN)
  with a note. It is never shown as a finding.

## 2026-12-31: the five remaining findings of the fourth black-box round (L-047)

The fourth black-box round left five significant findings open. All five are fixed and
covered by tests (`tests/test_l047_rc4_sev2.py`).

### Fixed

- **Python dependencies in `setup.cfg`, `setup.py` and `Pipfile` are now read.** A
  dependency declared only there was not seen, and a forbid claim read HOLDING with
  "0 manifest(s)". `setup.py` is read as text and never run; only requirement lists that
  are written out as strings are read.
- **Dependency files that are not read are now named.** Lock files (`uv.lock`,
  `poetry.lock`, `Pipfile.lock`, `package-lock.json`, ...), conda `environment.yml`, inline
  script metadata (PEP 723), `Gemfile`, `Cargo.toml`, `composer.json`, and a `setup.py` or
  `setup.cfg` requirement list that is computed are still not read. A HOLDING absence
  verdict now says so: `scope: dependency declarations not read: uv.lock (lock file)`.
- **Code under `specs/`, `spec/`, `fixtures/`, `testing/` or `e2e/` is no longer counted
  as test code.** A forbidden import in `src/specs/model.py` was DRIFTING with exit 0; it
  is now VIOLATED with exit 1. Test code is a directory named `test`, `tests`, `__tests__`
  or `testdata`, or a file named like a test. The rule and the meaning of DRIFTING are now
  in `docs/configuration.md`.
- **`DRIFTWARDEN_GIT_TIMEOUT=inf` or a huge number no longer crashes.** It ended in a
  traceback with exit 1, which a CI job reads as a violation. `inf`, a negative number
  and anything above 1,000,000 seconds now mean no limit; `nan` means the default.
- **An `adr_paths` entry outside the repository is a config error (exit 2).** An absolute
  glob ended in a traceback with exit 1; an absolute path or a `../` path was dropped
  without a word. The same value in a `.adr-dir` file is ignored without a crash.
- **An ADR that is front matter only no longer makes the scan exit 3.** It has no text to
  quote, so it is listed as `skipped ADR ...: no decision text (front matter only)` and
  the exit code comes from the other ADRs.

### Changed behaviour to be aware of

- A repository that relied on `specs/`, `fixtures/`, `testing/` or `e2e/` being treated
  as test code can now get VIOLATED (exit 1) where it got DRIFTING (exit 0).
- A repository with a forbidden package in `setup.py`, `setup.cfg` or `Pipfile` can now
  get VIOLATED where it got HOLDING. A `setup.py` that is not valid Python 3, or a
  `setup.cfg` that cannot be parsed, is listed as not read, and claims that depend on it
  are UNKNOWN.

## 2026-12-30: a draft ADR names the decision it goes against (L-042)

The last open item from the 2026-12-18 review that changes what a report says.

### Fixed

- **A technology that violates an existing ADR was drafted as if no decision existed.**
  With "PostgreSQL is the only datastore." and `pymongo` in the code, the scan reported
  the claim VIOLATED and also drafted "Use Mongodb for datastore". The draft never
  mentioned the PostgreSQL ADR, so accepting it would have left two ADRs that contradict
  each other. The technology is still listed under *Undocumented decisions* (it is in the
  code and no ADR names it), but the record now says which decision it goes against:
  - the terminal, Markdown, HTML and SARIF reports show "goes against ADR-0001.c1
    (VIOLATED)" with the ADR line, and the JSON report has it under
    `undocumented[].violates`;
  - the draft ADR says so after its context paragraph, quotes the ADR line under
    "Decisions this choice goes against", and adds a `TODO: confirm` item: supersede or
    amend that decision, or remove the technology instead of accepting the draft.
- The link is checked like every other fact. The quoted ADR line must be found at its
  cited lines (G1) and must be the source of that claim; otherwise the record is listed
  under *Could not verify* and no draft is made. In LLM mode the model cannot reword or
  drop the conflict text.

### Unchanged

- Exit codes, and which technologies are listed as undocumented. A technology the ADR
  names ("We will not use MongoDB.") was never drafted and still is not.

## 2026-12-30: fourth black-box round (L-044) and benchmark in LLM mode (L-043)

A black-box round on `main` at `dd944b1` found two ways a real violation could read as
HOLDING, and one way an ADR that is not in force could fail a build. All three are fixed
and covered by tests (`tests/test_l044_rc4_fixes.py`).

### Fixed

- **A source file saved as UTF-16 or UTF-32 is now read.** It was treated as binary and
  left out of the import scan without a note, so a forbidden import in it read HOLDING.
- **A folder with the name of an external package no longer hides imports of that
  package.** With `stubs/requests/` in the repository, `import requests` in `src/app.py`
  was read as an import of that folder. A stub folder (`.pyi` only) elsewhere in the
  repository is now ignored for this. A same-named folder with runtime code in a part of
  the repository the importing file does not belong to makes the claim UNKNOWN
  "evidence incomplete"; it is never HOLDING.
- **A status that only contains the word "accepted" is no longer judged.** "Not
  accepted", "Draft, not yet accepted", "Accepted pending review" and "Accepted, then
  withdrawn" were all treated as accepted and could end a scan with exit code 1.

### Added

- `python -m bench.run --mode llm` runs the benchmark with a model, for S2 in LLM mode and
  S4. A run in which any model call failed is marked invalid. See `bench/README.md`.

### Still open from that round

- Nothing at Sev-1 or Sev-2: the five findings listed here before were fixed on
  2026-12-31 (L-047, above). The round's Sev-3 findings are not fixed.

## 2026-12-30: faster drift timeline (L-045)

### Changed

- **The drift timeline starts far fewer git processes.** Finding where a violation started
  judges many commits, and each judged commit cost about twelve git calls. It now costs
  two where the claim holds and four where it is violated: one tree listing and one
  `git cat-file` read per commit, shared by the ADR check, the file index and the
  manifest parsers. A window of 300 commits goes from about 7,000 git calls to about
  2,000. Results are unchanged.
- A normal scan reads the manifests of the scanned commit in the same call as its source
  files, instead of one `git show` per manifest.

## 2026-12-22: review hardening (L-041, #47)

An independent review on 2026-12-18 found three ways a wrong result could get through.
All three were reproduced, fixed and covered by tests (`tests/test_l041_fortify.py`).

### Fixed

- **A real violation could be reported as HOLDING, with exit code 0.** A Python file with
  a lone carriage return (`\r`) as a line ending made the import's line number point past
  the end of the file, so the import was dropped with only a note. Such a file is now read
  correctly and the violation is reported with its evidence.
- **A match that cannot be quoted no longer counts as "nothing found".** Whatever the
  cause, when an occurrence matches a claim but cannot be cited, the claim is UNKNOWN
  "evidence incomplete". It is never HOLDING, and a `require` claim is never VIOLATED for
  "required technology not found".
- **`scan` could run a program named in the scanned repository's `.git/config`**
  (`core.fsmonitor`, filter drivers, hooks). Every git call now turns those off. This
  mattered for a repository obtained as an archive or a copied directory, not for one you
  cloned yourself.
- **In LLM mode, a claim could state the opposite of the ADR and be reported as VIOLATED.**
  A model claim that quoted only "Kafka" from "We will not use Kafka." passed the quote
  check. A model claim must now quote a whole statement, and a claim that contradicts what
  the rules read from the same decision is refused. Both are listed under *Could not
  verify*.

- Review of #47 (Codex): an `only` or boundary violation shown by cited evidence is no
  longer made UNKNOWN because an occurrence of the allowed technology could not be cited;
  only a `require` verdict depends on that. A model claim is refused as contradicting a
  rule claim only when both cite the same lines or carry the same scope, so "No Redis in
  domain/" and "workers/ must use Redis" are both judged.

### Added

- `DRIFTWARDEN_GIT_TIMEOUT` (seconds, default 300, `0` for no limit): a git call that
  hangs ends the scan with an error.
- git's location is looked up once per `PATH`, not on every call. The safety settings
  made each call slightly slower; over the thousands of calls in a drift timeline that
  pushed the 300-commit speed test past its 20 s limit. It is back under it.
- A revision or commit argument that starts with `-` is refused before git sees it.
- README sections "Scanning a repository you did not create" and new entries under
  "Limits and conventions" and "Known limits".

### Still a limit

- The quote check proves that words are in the file, not that a statement follows from
  them. A model claim that quotes a whole sentence the rules cannot read, and misstates
  it, is judged as written. A model verdict on a free-form claim is checked for a real
  citation and for agreement across three runs, not for relevance.
- Your own global and system git configuration is trusted. A partial clone may still
  fetch a missing object from its remote.

## 2026-12-18 to 2026-12-19: work merged since the Day 6 ledger entry

Listed from the merge commits on `main`; see each pull request for its evidence.

- L-014 GitHub Action with PR mode and PR comment (#35).
- L-031 offline rule-library phrasing coverage for recall (#36, #40).
- L-034 drift timeline wired into `scan` and every report format (#37).
- L-036 benchmark runs through the real `scan` pipeline (#38).
- L-016 core coverage gate at 85 % in CI (#39).
- L-018 published scan of a real open-source repository in `examples/` (#41).
- L-037 incomplete evidence fails closed; true evidence counts (#43).
- L-038 secrets redacted in evidence; documentation and CLI fixes (#42).
- L-039 fixes for the second black-box run, including file names that cannot be cited (#44).
- L-040 fixes for the third black-box run: scope notes, uncited-evidence notes in every report, final README (#45).
