# Configuration, ADR discovery and limits

This page covers where DriftWarden looks for ADRs, the configuration keys, which ADRs are
judged, what is scanned, the limits a scan works within, and how secrets in evidence are
redacted.

## Where ADRs are found

`driftwarden scan` reads Markdown files (`.md`, `.markdown`) from these places, relative
to the repository root. Sub-directories are included.

1. The built-in directories:
   `docs/adr`, `docs/adrs`, `doc/adr`, `adr`, `adrs`, `docs/decisions`,
   `docs/architecture/decisions`, `doc/architecture/decisions`, `architecture/decisions`
   and `docs/architecture-decisions`.
2. The directory named in a `.adr-dir` file at the repository root, if there is one
   (the convention used by `adr-tools`).
3. Every entry in the `adr_paths` config key. An entry can be a directory, a single file
   or a glob such as `design/**/*.md`. It must be relative to the repository root and stay
   inside the repository: an absolute path (`/srv/adr`, `C:\adr`), a `~` path or a path
   that leaves the repository with `..` is a config error (exit 2). The same kind of
   value in a `.adr-dir` file is ignored, because that file belongs to the scanned
   repository.

Files named `README`, `index`, `_index`, `template` or `adr-template`, files ending in
`-template` or `_template`, and `0000-*template*` files are skipped. Files matching an
`exclude` pattern are skipped too.

An ADR file that is empty, or holds only front matter (no title and no text), has no
decision to quote. It is listed as `skipped ADR <path>: ...` in the notes and does not
change the exit code.

Anything else is not read. For example, `doc/decisions/` or a `design/design.md` file
is not discovered unless you add it to `adr_paths`. When no ADR is found, the scan says
`No ADRs found` and exits 0, even if it lists undocumented decisions.

## Which ADRs are judged

Only ADRs whose status is **accepted** are judged. The status comes from a `Status:` line
(Nygard and MADR style) or a `status:` front-matter key.

- An ADR with **no status line** has status `unknown`. It is listed, but it is **never
  judged**. The scan prints `not judged ADR-xxxx: status is unknown; only accepted
  decisions are judged`.
- Proposed, rejected, deprecated and superseded ADRs are listed and not judged. A
  superseded ADR names its successor in the reason.
- An accepted ADR whose decision text the offline rule library cannot turn into a
  testable claim is printed as `not judged ... no testable claim was extracted`. It never
  gets a verdict, true or false. See *Known limits* in the README.
- An ADR whose YAML front matter cannot be parsed, or whose file contains NUL bytes, is
  never guessed from: its status is `unknown`, it is not judged, and the reason
  ("front matter could not be parsed", "contains NUL bytes") is printed as a warning.
- An ADR whose **file name** the verifier cannot cite (a newline, tab or other control
  character, or a backslash) fails G1: it is listed under *Could not verify* and `scan`
  exits 3. Rename the file.

## Configuration file

Configuration is optional. The first of these that exists is used:

1. `--config FILE`: a `driftwarden.toml`, or a `pyproject.toml` with a
   `[tool.driftwarden]` table.
2. `driftwarden.toml` at the repository root.
3. The `[tool.driftwarden]` table of `pyproject.toml` at the repository root.
4. Built-in defaults.

Unknown keys are an error (exit 2), so a typo is never ignored. A `pyproject.toml` at the
repository root is always parsed when there is no `driftwarden.toml`, even if it has no
`[tool.driftwarden]` table: a TOML syntax error in it stops the scan with exit 2 and the
parser's message. Fix the file, or add a `driftwarden.toml` (which is read instead).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `adr_paths` | list of strings | `[]` | Extra ADR locations (directories, files or globs), on top of the built-in directories |
| `exclude` | list of globs | `.git/**`, `.driftwarden/**`, `node_modules/**`, `.venv/**`, `venv/**`, `dist/**`, `build/**`, `__pycache__/**` | Repository paths that are never read, neither as ADRs nor as code. Setting it replaces the default list. `.driftwarden/**` is always added. A pattern of the form `name/**` matches a directory of that name **at any depth** (`build/**` also leaves out `src/app/build/`); any other pattern is matched against the whole path. When a pattern leaves out source files or dependency manifests, a HOLDING absence verdict names the directories in its rationale (`scope: excluded by the `exclude` setting and not read: ...`) |
| `mode` | `auto`, `offline` or `llm` | `auto` | Default for `--mode`. `auto` uses the LLM when a provider key is set, else offline |
| `provider` | `anthropic` or `openai` | `anthropic` | LLM provider. `openai` means any OpenAI-compatible endpoint, including a local one |
| `model` | string | provider default | Model name |
| `base_url` | string | none | Endpoint for the provider. Must start with `http://` or `https://` |
| `api_key_env` | string | `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` | The **name** of the environment variable that holds the API key. Never the key itself; a value that looks like a key is rejected |
| `timeout_s` | number > 0 | `600` | Per-request timeout for the LLM, in seconds |
| `max_attempts` | integer 1 to 10 | `3` | Attempts per LLM request |
| `structured_output` | `true` or `false` | `true` | Anthropic provider only. Also send the reply's JSON Schema to the API, so the API holds the model's reply to it (the judge verdict; the claims reply has an untyped field the API does not accept, so it is asked for in the prompt only). Replies are checked by DriftWarden either way. Set `false` for an endpoint that does not accept `output_config` |
| `input_cost_per_mtok` | number ≥ 0 | none | Price per million input tokens, for the cost log |
| `output_cost_per_mtok` | number ≥ 0 | none | Price per million output tokens, for the cost log |

Example `driftwarden.toml`:

```toml
adr_paths = ["doc/decisions", "design/design.md"]
mode = "offline"
```

## What is scanned

| What | Files | Used for |
|---|---|---|
| Python imports | `.py`, `.pyi`, `.pyw`, extensionless scripts with a `python` shebang | forbid / require / only / boundary rules |
| JavaScript/TypeScript imports | `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`, `node`/`deno` shebangs | same |
| Java imports | `.java` | same |
| Go imports | `.go` | same |
| Python dependencies | `requirements*.txt`, `*requirements*.in`, `requirements/*.txt`, `constraints.txt`, `pyproject.toml`, `setup.cfg` (`[options]` and `[options.extras_require]`), `Pipfile`, `setup.py` (the `setup()` arguments `install_requires`, `extras_require`, `setup_requires`, `tests_require` when written out as strings; the file is never run) | same |
| Lock files and other dependency files | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `gradle.lockfile`, `packages.lock.json`, `Gemfile[.lock]`, `Cargo.toml`, `Cargo.lock`, `composer.json`, `composer.lock`, conda `environment.yml`, inline script metadata in a `.py` file (PEP 723) | **not** read; named in the scope note |
| More places that declare dependencies (L-049) | a file included with `-r` / `-c` whose own name is not a requirements file name; `pyproject.toml` dependencies that are `dynamic`, or in `tool.hatch.envs`, `tool.pdm.dev-dependencies`, `tool.uv.dev-dependencies`, `tool.tox`; `tox.ini` with `deps`; packages installed by a Dockerfile `RUN` line (`pip`, `npm`, `yarn`, `pnpm`, `go`, `gem`, `cargo`, `apt`, `apk`, `yum` / `dnf`); `build.sbt`, `ivy.xml`, conda `meta.yaml`, `pubspec.yaml`, `mix.exs`, `Package.swift`, `Podfile` | **not** read; named in the scope note |
| npm dependencies | `package.json` (not under `node_modules/`). An alias (`"underscore": "npm:lodash@^4"`) counts as the package it installs | same |
| Git submodules | the path recorded in the commit | **not** read (the code is in another repository); named in the scope note |
| Maven / Gradle dependencies | `pom.xml`, `*.pom`, `build.gradle[.kts]`, `settings.gradle[.kts]`, `*.versions.toml` | same |
| Go modules | `go.mod` | same |
| .NET packages | MSBuild project files (`*.csproj` ...), `Directory.Packages.props`, `Directory.Build.props`, `packages.config` | same |
| Container images, infrastructure | Dockerfiles, Compose files, Kubernetes manifests, Terraform (`.tf`, `.tf.json`, `.tofu`) | same |
| Other source (Kotlin, Scala, C#, Ruby, Rust, PHP, Swift, C/C++, Vue, Svelte, `.ipynb` notebooks, R, Julia, Lua, Dart, Elixir, ...) | listed, imports **not** read | only through the manifests above; named in the scope note |
| Shell, SQL, YAML and other text | read as text | never rule evidence; keyword context for the LLM judge only |

Technologies are matched per ecosystem: `requests` in an ADR is the Python package, so a
JavaScript `require('requests')` (an npm package of the same name) does not match it.

**Scope note.** When an absence claim (forbid, "only X", or a boundary) is HOLDING and
the repository holds source files whose imports are not read, the verdict's rationale ends
with a note such as `scope: import graph covers Python, JavaScript/TypeScript, Java and
Go; not import-scanned: .ipynb (1 file), .rb (2 files); dependency manifests were
checked`. It appears wherever the rationale does (terminal, Markdown, HTML, PR comment,
JSON). It does not change the status or the exit code. Vendored code, symlinks and
manifests are not counted in it.

The same note names dependency declarations that were not read: lock files and the other
files in the table row above, and a `setup.py` or `setup.cfg` whose requirement list is
computed or read from another file. For example: `scope: dependency declarations not
read: uv.lock (lock file), setup.py (install_requires is computed)`. Up to six are
listed, then a count. A dependency that appears only in such a place is not seen, so
read a HOLDING with this note as "nothing found in what was read".

The note also names git submodules (`git submodule(s) not scanned: libs/shared`) and
directories that `exclude` left out although they hold source files or manifests
(`excluded by the `exclude` setting and not read: src/app/build/`), and, for an "only X
as a <category>" claim, the packages the catalog does not know (`2 package(s) the catalog
does not know were not classified as datastore or not: leveldb, plyvel`).

### Names the tool does not know

An ADR names a technology in words ("PyTorch", "Oracle"); code names a package (`torch`,
`oracledb`). The built-in catalog connects the two for about 100 technologies. A word
that is not in the catalog is tried as a package name exactly as written:

| The word is | Something in the repository has that name | Nothing has that name |
|---|---|---|
| a catalog technology ("PyTorch", "SQL Server", "requests") | VIOLATED / DRIFTING | HOLDING |
| a package name the catalog lists (`boto3`), a coordinate (`@scope/name`, `github.com/x/y`, `group.id:artifact`), or a term of a front-matter hint | VIOLATED / DRIFTING | HOLDING |
| a hint term that is also a language, protocol or product name (`graphql`, `docker`; L-053) | VIOLATED / DRIFTING | **UNKNOWN** "cannot map" |
| two known names joined by a slash ("requests/httpx", "Kafka/RabbitMQ"; L-050) | each part is judged as above | HOLDING |
| any other word ("Dask", "Frobnicate"), including one with a slash or a colon that is not a coordinate ("db:oracle") | VIOLATED / DRIFTING | **UNKNOWN** "cannot map": the package may go by another name |

"Nothing has that name" is not always the end (L-050). A forbid claim that found nothing
is UNKNOWN, not HOLDING, when:

- a package is present whose name contains the technology's name and which the catalog
  does not list (`acme-redis-pool` for Redis; `requests-oauthlib` for a literal
  `requests`);
- the name appears in a dependency file the rules do not read (`pixi.toml`,
  `[tool.uv.sources]`, ...) or on a line that runs an installer (`pip install requests`
  in a Makefile, a shell script, a CI workflow or a Dockerfile);
- the technology can be deployed and is named in a Terraform, YAML or JSON file
  (`aws_dynamodb_table`, `kind: Kafka`);
- a generic client that can reach it is present (`boto3` for DynamoDB, a PostgreSQL
  driver for TimescaleDB).

A client library that the catalog does not list and that is not named after the
technology is not noticed. Name it in a hint.

To get a verdict for a package the catalog does not know, state the rule as a hint in the
ADR's YAML front matter, with the package name as it is declared or imported:

```yaml
---
status: accepted
driftwarden:
  forbid: [dask]
---
```

A hint term that is also the name of a language, a protocol or a product (`graphql`,
`grpc`, `docker`, `kubernetes`, `typescript`, `python`, ...) is treated with more care
(L-053). When a dependency or an import in the repository is called exactly that, it is
the package the hint names: `forbid: [graphql]` with the npm package `graphql` is VIOLATED
and cites the lines, `require: [graphql]` is HOLDING. When nothing is called that, the
claim is UNKNOWN "cannot map", not HOLDING: the word may mean the technology, and GraphQL
can be in use through `graphene` or `@apollo/server`. Name those packages in the hint to
get a verdict. Plain words (`service`, `client`, `data`, ...) are never package names.

For the AWS services in the catalog (DynamoDB, SQS, S3), a forbid claim is UNKNOWN when a
generic AWS client (`boto3`, `botocore`, `aws-sdk` v2, ...) is in the repository:
manifests and imports do not show which services that client calls.

## What counts as test code

A forbidden technology that is found only in test code, or only in a dependency group
that does not ship, gives **DRIFTING** instead of VIOLATED. DRIFTING means "present, but
not in shipped code"; it exits 0 (see the exit codes in the README). A required
technology ("We will use Kafka.") found only there is DRIFTING too, not HOLDING (L-049).

A file is test code when either is true:

- a directory in its path is named `test`, `tests`, `__tests__` or `testdata` (any
  letter case), at any depth;
- its file name is `test_*.py`, `*_test.py`, `conftest.py`, `*_test.go`, `*.test.*` or
  `*.spec.*` for JavaScript/TypeScript (`app.spec.ts`), or `*Test` / `*Tests` for Java,
  Kotlin and C# (`OrderTest.java`).

Directories named `spec`, `specs`, `fixtures`, `testing` or `e2e` are **not** test code
by name: they hold shipped code in many projects (`src/specs/model.py`,
`src/testing/client.py`). Test files inside them still count through their file names.

A dependency does not ship when its manifest says so (npm `devDependencies`, a Poetry or
PEP 735 group, a Python extra, `[dev-packages]` in a `Pipfile`, Maven `test` scope, Gradle
`testImplementation`, Go `// indirect`), when the manifest's file name has a word such
as `dev`, `test`, `ci`, `docs` or `lint` (`requirements-dev.txt`), or when the manifest
is test code by the rule above.

**Symlinks** are never followed. A symlink to a file outside the repository is ignored
(a CI checkout would not have that file either); a symlink to a file inside the repository
adds nothing, because the target file is scanned under its own path.

## Limits

- **File size.** Files over the size limit (2 MiB) are not read, and they make the
  verdicts that depend on them UNKNOWN.
- **Evidence cap.** Each claim keeps at most 50 evidence items per kind of evidence.
  When there are more, every report states the true total ("300 evidence item(s) found;
  50 shown here (the list is capped)"). An undocumented decision keeps at most 10 evidence
  items per technology.
- **Uncitable file names.** Evidence in a file whose name has a newline, tab or other
  control character, or a backslash, cannot be cited. When other evidence of the same kind
  exists, the item is left out with an "evidence incomplete: ... not cited" note (shown in
  every report, not counted as capped). When it is the only evidence, the claim is UNKNOWN
  under *Could not verify*, and the exit code stays 0 (fail closed: no verdict rests on a
  path the verifier cannot check).
- **Output location and permissions.** Report files are mode `0600`. If
  `<repo>/.driftwarden` cannot be written (for example, it is a regular file), the default
  output goes to `$XDG_CACHE_HOME/driftwarden/<repo>-<hash>/` (by default `~/.cache/...`),
  then to the temp directory, with a warning; use `--out DIR` in CI.
- **Drift timeline.** For each VIOLATED claim, the scan searches history for the first
  commit at which it stopped holding (G4). Histories up to 300 commits are searched
  in full. In a shallow clone, older commits are not available, and the entry says so.

## Git safety and time limit

Every git call turns off the settings that make git run a program from the scanned
repository's own configuration (`core.fsmonitor`, hooks, `log.showSignature`, filter
drivers), never prompts, takes no optional locks, and ignores the repository's
replacement objects (`refs/replace`). See "Scanning a repository you did
not create" in the README for what this covers and what it does not.

| Environment variable | Default | Meaning |
|---|---|---|
| `DRIFTWARDEN_GIT_TIMEOUT` | `300` | Seconds one git call may run before the scan stops with an error. `0`, a negative number, `inf` and anything above 1,000,000 (about 11.5 days) mean no limit. A value that is not a number (`abc`, `nan`, empty) means the default. |

## Secrets in evidence

Each evidence item quotes the source line it cites, and that text goes into every
output: the JSON, Markdown, HTML and SARIF reports, the PR comment, the job summary, the
terminal and the grounding ledger. A secret on such a line would be published with it.

So DriftWarden replaces secret-like text with a visible marker such as
`[REDACTED:github-token]` when the evidence is captured, before anything is stored,
rendered or sent to an LLM. Evidence summaries and verifier reasons are redacted the
same way. Dependency names and version specs (for example a Terraform module source
`git::https://user:password@host/...?token=...`) are identities, so they get only the
narrow URL rules (`url-credentials` and `url-secret`); the other shapes never touch them,
so the host, path and other parameters still match the technology catalog and the G3
verifier. Context lines sent to an LLM are cut from a file that
was redacted as a whole. If redaction itself fails, every non-empty line is replaced by
`[REDACTED:unredactable]` rather than the scan stopping.

| Marker | What it replaces |
|---|---|
| `github-token` | GitHub tokens: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and `github_pat_` |
| `aws-access-key-id` | AWS access key ids (`AKIA`, `ASIA` and the other 4-letter prefixes, plus 16 characters) |
| `aws-secret-key` | A 40-character value after an `aws_secret...` key |
| `slack-token`, `slack-webhook` | Slack tokens (`xoxb-`, `xoxp-` and so on) and Slack webhook URLs |
| `stripe-key` | Stripe secret and restricted keys (`sk_live_`, `rk_live_`, `sk_test_`, `rk_test_`) |
| `google-api-key` | Google API keys (`AIza` plus 35 characters) |
| `jwt` | JWT-shaped tokens: three dot-separated parts, the first two starting `eyJ` |
| `private-key` | PEM private key blocks, from `-----BEGIN ... PRIVATE KEY-----` to the END line. Each line of the block keeps its place, so line numbers do not change |
| `key-material` | A line that is only a long base64 run (40+ characters, mixed case and digits), the shape of a key body. This catches a quote or context window that starts inside a PEM block whose BEGIN line is outside it |
| `url-secret` | The value of a secret URL query or fragment parameter (`token=`, `access_token=`, `password=`, `key=`, `secret=`, `sig=`...). Other parameters, such as `ref=`, are kept |
| `url-credentials` | The user info of a URL: `user:password` in `https://user:password@host/`, or a user name that is a token (token-shaped, or 20+ mixed letters and digits). Short user names such as `git` in `ssh://git@host` are kept. Host, port, path, query and fragment are never changed |
| `secret` | The value assigned to a name that says it is a secret (`password`, `passwd`, `pwd`, `pass`, `secret`, `token`, `api_key`, `access_key`, `private_key`, `credential`...): a quoted value of 8 or more characters, up to its closing quote even when it holds spaces or punctuation (`password = "correct horse battery staple"`; backslash-escaped quotes are skipped); a single unquoted token of 12 or more characters (so `password=hunter2`, 7 characters, is kept); or an unquoted value of 8 or more characters to the end of the line in YAML/INI style (`password: correct horse`, `secret = two words`). The end-of-line form needs a blank after `:` or `=` and the name first on its line, comment or list item (`# password: ...`, `- token: ...`); it skips a Titlecase prose label (`Token: ...` in an ADR), prose such as `customer secrets: ...`, a value with a call `(`, and a bare URL |

The verifier (G1, G2) applies the same redaction to the file text it re-reads before it
compares, so redacted evidence still verifies. A forged quote still fails. A marker
stands for any secret of its kind, so the verifier confirms that a token of that kind is
at the cited line, not which token.

This is **best effort**. It is not a secret scanner, and text that does not match one
of these shapes is shown as written. The full ADR text (for example the decision text in
the JSON report) is not redacted. Commit subjects shown in the drift timeline and in
drafted ADRs are redacted, and the G4 verifier compares the redacted form.
Keep secrets out of source control, and rotate any secret that was committed.
