# DriftWarden

**Keep your codebase honest to its own architecture decisions.**

DriftWarden reads your Architecture Decision Records and design docs, then checks your code, dependencies, infrastructure and git history to answer three questions:

1. **Which decisions still hold, which are drifting, and which are violated?**
2. **What has the code decided that nobody wrote down?** DriftWarden drafts the missing ADR for you.
3. **When did each decision start to rot, and which commit did it?**

Every finding comes with `file:line@commit` evidence that a deterministic verifier has checked. If the evidence doesn't check out, DriftWarden tells you it *could not verify* the finding rather than presenting a guess as fact.

> 🚧 **Under active development; v0.1.0 is not released yet** (the original target, 2026-11-02, has passed). Progress is tracked in [DELIVERY_LOG.md](DELIVERY_LOG.md), and user-visible changes in [CHANGELOG.md](CHANGELOG.md).
>
> **Last updated 2027-01-02 (L-053):** offline, a rule inside quotation marks (an example of how to write one) is no longer read as a decision, and a front-matter hint that names a package such as `graphql` finds it. Earlier the same day **(L-050, fixes for black-box round 6):** a second independent re-test found two more ways to a false HOLDING: a name written with a slash ("We will not use requests/httpx.") and a technology used through a client library the catalog did not list (Redis through `django-redis`). Both are fixed, with six smaller findings; on the tester's 425 technology and library pairs HOLDING went from 76 to 0. A client library that is not in the catalog and is not named after the technology is still a [known limit](#known-limits). See [CHANGELOG.md](CHANGELOG.md). Earlier (2027-01-01, L-049): a name nobody can map is UNKNOWN, never HOLDING. Earlier (2026-12-22, L-041): a scan no longer runs programs named in the scanned repository's `.git/config`; see [Scanning a repository you did not create](#scanning-a-repository-you-did-not-create).

## Quick start

```bash
pip install "driftwarden @ git+https://github.com/vshalsh/driftwarden"   # or: pip install driftwarden-*.whl
cd your-repo
driftwarden scan .                          # auto: llm if ANTHROPIC_API_KEY is set, else offline
driftwarden scan . --mode offline           # no network, no key
driftwarden scan . --json-out ../report.json  # the full Report as JSON (written outside the repo)
driftwarden scan . --draft-adrs             # also draft ADRs for undocumented decisions (shown, never written)
driftwarden scan . --format json,md,sarif   # report files in .driftwarden/ (or --out DIR)
driftwarden report .driftwarden/driftwarden.json --format md,sarif --out ../dw-out/   # re-render, no rescan
driftwarden --version
```

`pip install driftwarden` works once v0.1.0 is on PyPI; a built wheel installs the same
way (`pip install dist/driftwarden-<version>-py3-none-any.whl`). Contributors install from a
checkout instead, with the test and lint tools: `pip install -e ".[dev]"`.

Reports go to `<repo>/.driftwarden/` by default, which ignores itself. A path you give
to `--json-out` or `--out` is used as is: point it outside the repository (as above), or
at an ignored path, so the scan leaves `git status` clean.

`scan` runs the whole pipeline: ADR discovery, claim structuring, evidence and judgement at
HEAD, undocumented-decision detection and (with `--draft-adrs`) ADR drafting. It prints the
decisions table, the verdicts grouped by status, everything it *could not verify* with the
reason, the undocumented decisions (each with the existing decision it goes against, when
the judge found it VIOLATED or DRIFTING because of that technology; the draft then quotes
that ADR line and asks whether to supersede it), each verified ADR draft in full (numbered consecutively,
never written into the repository) and a grounding summary; every verifier result goes to the
grounding ledger (`<repo>/.driftwarden/logs/grounding/`, or `--out DIR`). In auto mode, a
provider that fails to start falls back to offline mode with a warning; `--mode llm` exits 2
instead. For each VIOLATED claim it also prints the drift timeline: the first commit at
which the claim stopped holding, checked by the G4 verifier.

Where ADRs are found, the configuration keys, which ADRs are judged and the limits of a
scan are in [docs/configuration.md](docs/configuration.md). In short: ADRs are read from
`docs/adr/` and the other usual ADR directories, from `.adr-dir`, and from the `adr_paths`
config key; only ADRs with an accepted status are judged, so an ADR with no `Status:` line
is listed but never judged.

### What is scanned

- **Imports** are read from **Python** (`.py`, `.pyi`, `.pyw`, and extensionless scripts
  with a `python` shebang), **JavaScript/TypeScript** (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`,
  `.mts`, `.cts`, `.tsx`; `node`/`deno` shebangs), **Java** (`.java`) and **Go** (`.go`).
- **Dependency manifests** are parsed for Python (`requirements*.txt`, `requirements/*.txt`,
  `constraints.txt`, `pyproject.toml`, `setup.cfg`, `Pipfile`, and `setup.py` where the
  requirement lists are written out; the file is read, never run), npm (`package.json`), Maven (`pom.xml`, `*.pom`),
  Gradle (`build.gradle[.kts]`, `settings.gradle[.kts]`, `*.versions.toml`), Go
  (`go.mod`) and .NET (`*.csproj` and other MSBuild project files, `Directory.Packages.props`,
  `Directory.Build.props`, `packages.config`); container images and providers from
  Dockerfiles, Compose files, Kubernetes manifests and Terraform (`.tf`, `.tf.json`, `.tofu`).
- **Other files** are not import-scanned. Source in other languages (Kotlin, Scala, C#,
  Ruby, Rust, PHP, Swift, C/C++, Vue/Svelte single-file components, notebooks `.ipynb`, R,
  Julia, ...) is seen only through the manifests above. When an absence claim (forbid,
  "only X", or a boundary) is HOLDING and the repository holds such files, the verdict's
  rationale says so in every output, for example `scope: import graph covers Python,
  JavaScript/TypeScript, Java and Go; not import-scanned: .ipynb (1 file), .rb (2 files);
  dependency manifests were checked`. The status and the exit code are not changed by it.
- **Lock files are not read** (`uv.lock`, `poetry.lock`, `Pipfile.lock`,
  `package-lock.json`, `yarn.lock`, ...), nor are conda `environment.yml`, inline script
  metadata (PEP 723), `Gemfile`, `Cargo.toml` and `composer.json`, nor a `setup.py` /
  `setup.cfg` requirement list that is computed or read from another file. A HOLDING
  absence verdict names them in the same note, for example `scope: dependency
  declarations not read: uv.lock (lock file), setup.py (install_requires is computed)`.
- **More places that declare dependencies are named, not read** (L-049): a file pulled
  in with `-r` / `-c` whose name is not a requirements file name (`-r reqs/base.pip`), a
  `pyproject.toml` whose dependencies are `dynamic` or sit in Hatch, PDM, uv or tox
  tables, `tox.ini` with `deps`, packages installed by a Dockerfile `RUN` line
  (`pip install requests`, `npm install x`, `apt-get install ...`), `build.sbt`,
  `ivy.xml`, a conda `meta.yaml`, `pubspec.yaml`, `mix.exs`, `Package.swift` and
  `Podfile`. An npm alias (`"underscore": "npm:lodash@^4"`) is read as the package it
  installs (`lodash`). Since L-050 the list also has `pixi.toml`, `conda.yaml`,
  `pylock.toml`, `deno.json`, `bower.json`, `paket.dependencies`, `noxfile.py`,
  `[tool.uv.sources]`, an `-r` include of a file that is missing, and install commands
  (`pip install x`, `npm install x`, `conda install x`) in a Makefile, a shell script or a
  CI workflow. **If the forbidden name itself appears in one of these unread places, the
  claim is UNKNOWN, not HOLDING**: `'requests' is named in Makefile:2, which declares or
  installs dependencies in a form the rules do not read`. Read as dependencies since
  L-050: requirement files named `reqs.txt`, `requirements.prod` or `*.pip`, or anywhere
  under a `requirements/` directory; a requirement given as a wheel or sdist path; the
  target of a `go.mod` `replace` of a required module. A requirement or an npm dependency
  taken from a repository (`git+https://...`, `github:user/repo`) is named, not read: the
  repository's name does not prove which package it holds. Still not read and not named: Gradle
  custom configurations, a dependency held in a Gradle variable, a vendored Go module
  without `go.mod`, npm `bundledDependencies`.
- **Infrastructure is matched by container image and Terraform provider.** A technology
  that is only named in a Terraform resource (`aws_dynamodb_table`), a Kubernetes custom
  resource (`kind: Kafka`), a Helm chart or a CloudFormation template is not a finding,
  and it is not an absence either: a forbid claim that found nothing else is UNKNOWN and
  cites the line (L-050). This applies to technologies that can be deployed (databases,
  caches, queues, search engines, cloud services), not to libraries: `requests:` in a
  Kubernetes manifest says nothing about the `requests` package.
- **Excluded directories match at any depth.** `build/**`, `dist/**`, `venv/**` and the
  other `name/**` patterns of `exclude` leave out every directory of that name, so a
  committed package `src/app/build/` is not read. When source files or manifests were left
  out this way, a HOLDING absence verdict names the directories: `scope: excluded by the
  `exclude` setting and not read: src/app/build/ (source or manifest files)`. The same note
  appears for a repository's own `exclude` patterns.
- **Git submodules are not scanned.** Their code lives in another repository. A HOLDING
  absence verdict says `scope: git submodule(s) not scanned: libs/shared`.
- **Test code** is a file under a directory named `test`, `tests`, `__tests__` or
  `testdata`, or a file named like a test (`test_*.py`, `*_test.py`, `conftest.py`,
  `*_test.go`, `*.test.ts`, `*.spec.ts`, `FooTest.java`). A forbidden technology found
  only there, or only in a dev/test dependency group, is **DRIFTING** (exit 0), not
  VIOLATED. The same holds the other way round since L-049: "We will use Kafka." with
  Kafka only in test code or a dev dependency is DRIFTING, not HOLDING. Folders such as `specs/`, `fixtures/`, `testing/` and `e2e/` are not test
  code by name. See [docs/configuration.md](docs/configuration.md#what-counts-as-test-code).
  Shell scripts, SQL and other text files are never rule evidence; in LLM mode they can
  only be shown to the model as keyword context for claims the rules cannot decide.
- **Technology names go through a built-in catalog** of about 100 technologies
  (`src/driftwarden/judge/catalog.py`), which knows that PyTorch is imported as `torch`,
  Oracle as `oracledb`, OpenCV as `cv2`, and that Spring Data MongoDB is MongoDB. A word
  the catalog does not know is tried as a package name as written. If a dependency or an
  import has that name, it is a finding. **If nothing has that name, the claim is UNKNOWN
  "cannot map", not HOLDING** (L-049): the package may be called something else, so
  finding nothing proves nothing. This costs some true HOLDINGs: "We will not use Dask."
  in a repository without Dask is now UNKNOWN. Three spellings keep the HOLDING: a package
  name the catalog itself lists (`boto3`, `psycopg2`), a package coordinate
  (`@scope/name`, a module path that starts with a host name such as `github.com/x/y`, a
  Maven `group.id:artifact`, and in a repository with Terraform files a registry address
  such as `hashicorp/random`; since L-050 any other `a/b` or `a:b` is not a coordinate:
  "requests/httpx" forbids both, "db:oracle" is UNKNOWN), and a front-matter hint
  (`driftwarden:` / `  forbid: [dask]` in the ADR's YAML front matter), which is the
  team's own machine-readable rule. One kind of hint term does not keep the HOLDING
  (L-053): a word that is also a language, a protocol or a product (`graphql`, `grpc`,
  `docker`, `kubernetes`, `typescript`). A dependency or import called exactly that is
  found and cited (`forbid: [graphql]` with the npm package `graphql` is VIOLATED); with
  nothing of that name the claim is UNKNOWN, because GraphQL can be in use through a
  package with another name. For "only X as a datastore", a HOLDING verdict lists
  the packages the catalog could not classify (`scope: 2 package(s) the catalog does not
  know were not classified as datastore or not: leveldb, plyvel`).
- **A client library the catalog does not list can hide a technology.** The catalog
  lists the usual clients of each technology (for Redis: `redis`, `ioredis`, `jedis`,
  `django-redis`, `rq`, `bullmq` and more). A package it does not list, whose name
  contains the technology's name (`acme-redis-pool`), keeps a forbid claim at UNKNOWN
  (L-050); so do a `mongo-express` image for MongoDB and `fakeredis` for Redis, which are
  not the technology but show it is around. **A package it does not list and that is not
  named after the technology is not noticed: the claim is HOLDING.** If your code reaches a datastore through an
  in-house or unusual wrapper, name the wrapper in a front-matter hint
  (`forbid: [acme_cache]`). A literal package name matches its distribution and its
  module (`python-dateutil` / `dateutil`, `psycopg2` / `psycopg2-binary`).
- **Technologies are matched per ecosystem.** `requests` in an ADR is the Python package;
  `require('requests')` in JavaScript is a different (npm) package of the same name, so it
  does not break "We will not use requests.".
- **Symlinks are never followed.** A symlink to a file outside the repository is ignored
  (a CI checkout would not have that file either). A symlink to a file inside the
  repository adds nothing: the target file is scanned under its own path.

### Secrets in evidence

Evidence quotes the source line it cites. Secret-like text on that line (GitHub, AWS,
Slack, Stripe and Google keys, JWTs, PEM private keys, `user:password@` in URLs, and
long values assigned to names such as `password` or `api_key`, including quoted
passphrases with spaces) is replaced by a marker. "Long" means a quoted value of 8 or more
characters (`password = "abcdefgh"`), or an unquoted single token of 12 or more
(`password=hunter2hunter2`); `password=hunter2` and `password="hunter2"` (7 characters)
are not redacted. The full rule, including the YAML/INI end-of-line form, is in the
table linked below. Such text
such as `[REDACTED:github-token]` when the evidence is captured. Every output inherits
this: the reports, the PR comment, the job summary, the terminal and the grounding
ledger. The verifier redacts the file text the same way before it compares, so redacted
evidence still verifies. This is best effort, not a secret scanner; the full list is in
[docs/configuration.md](docs/configuration.md#secrets-in-evidence).

### Report files

`--format` takes a comma list of `json`, `md`, `sarif` and `html`, and writes
`OUT/driftwarden.<ext>` for each one. `OUT` is `--out DIR`, or `<repo>/.driftwarden` by
default (that directory ignores itself, so the default never dirties the repository; an
`--out` or `--json-out` path inside the repository is not ignored). The written paths are
printed.

Report files (and `--json-out`) are written atomically through a temporary file and keep
its mode, `0600` (readable and writable by the owner only). A CI step running as the same
user (such as `actions/upload-artifact`) reads them as is; to share them in a directory
other users read, `chmod` them (for example `chmod a+r .driftwarden/driftwarden.*`).

If `<repo>/.driftwarden` cannot be written (for example, it exists as a regular file), the
default output falls back to `$XDG_CACHE_HOME/driftwarden/<repo>-<hash>/` (by default
`~/.cache/driftwarden/...`), then to `<tmp>/driftwarden-<user>/<repo>-<hash>/`, with a
`warning: cannot write ...` line; the printed `Wrote ...` paths show where the files went.
A CI step that uploads `.driftwarden/` would then find nothing, so pass `--out DIR` in CI.

| Format | File | What it is |
|---|---|---|
| `json` | `driftwarden.json` | The canonical Report: pretty-printed, keys sorted, one trailing newline. Byte-identical to `--json-out` |
| `md` | `driftwarden.md` | A Markdown report for GitHub: header, summary, Violated, Drifting, Could not verify (always present), Undocumented decisions (drafts collapsed), Holding (collapsed), Unknown, grounding summary, drift timeline (when present) |
| `sarif` | `driftwarden.sarif` | SARIF 2.1.0 for GitHub code scanning (below) |
| `html` | `driftwarden.html` | The self-contained HTML report (L-013). In a build without it, `--format html` exits 2 with "html report not available in this build" before scanning |

`driftwarden report REPORT.json --format md,sarif,html --out DIR` renders the same files
from a saved Report JSON without rescanning (default format `md`, default `--out` the
directory of `REPORT.json`; exit 0, or 2 for an unreadable or invalid file; with
`--exit-code` it exits with the re-checked report's 0, 1 or 3, as `scan` does). The GitHub
Action uses it. Before rendering, `report` re-gates the loaded file once: a finding whose
evidence has no matching VERIFIED verifier record inside the file becomes `UNKNOWN`
(grounding `MISMATCH`, proposed status kept), is listed under *Could not verify* with
"re-render: no matching VERIFIED ledger record", and the summary, drift score and exit
code are recomputed, so every format, JSON included, agrees.

ADR links in `driftwarden.md` are relative to the file itself (for example
`../docs/adr/0001-x.md#L13` from `.driftwarden/`). `report` needs the repository root
for that: `--repo PATH`, or by default the current directory when it is the git root
holding the report's ADR files; otherwise the locations are plain text. The PR comment
(`render_pr_comment`) links only to `https://<server>/<owner>/<repo>/blob/<sha>/...`
(`github_blob_base`, from `GITHUB_SERVER_URL` and `GITHUB_REPOSITORY`), because relative
links do not resolve in a comment; without those it shows plain text.

**Known limit:** `report` can only check a saved file against itself. A JSON whose verifier
records were forged along with its findings cannot be detected without re-scanning:
`report` re-renders, `scan` verifies. The ADR quote shown for each claim is checked too:
it must equal the claim's own VERIFIED G1 record in the report (`claims[].g1`); an edited
quote or line range is *Could not verify* with check G1 (exit 3 with `--exit-code`).
Reports written before this check have no claim record; their claim quotes must lie inside
the decision's VERIFIED G1 record, or the finding is *Could not verify* (re-scan to fix).

### Limits and conventions

- **Per-file parse limit: 2 MiB** (`MAX_PARSE_BYTES`, 2,097,152 bytes) for source files; a
  dependency manifest over 2,000,000 bytes is not parsed. A file at the limit is read; a
  larger one is not. **Incomplete evidence fails closed:** while any file that could hold
  evidence was not read (over the limit, a manifest that could not be parsed, a file that
  could not be read), no claim is reported as HOLDING. A claim that would hold is UNKNOWN
  "evidence incomplete", naming the files, even when the skipped file looks unrelated to the
  claim. VIOLATED and DRIFTING found in the files that were read stand. The files are listed
  in the terminal summary, the Markdown report, the PR comment, the HTML report and the
  JSON (`skipped_files`). UNKNOWN does not change the exit code (0 when nothing is
  VIOLATED), so read the "evidence incomplete" line before treating a pass as "all good",
  or exclude generated files with `exclude` in the config. A file named as source or as a
  manifest (`.py`, `package.json`, ...), or an extensionless script with a recognised
  shebang, whose content holds NUL bytes is listed as not read too (a UTF-16 or UTF-32
  text file is decoded and read like any other). Files with a binary
  extension (`.png`, `.so`, `.jar`, `.zip`, ...), extensionless binaries and extensionless
  files over the limit are not counted as skipped source.
- **File names the verifier cannot cite** (a newline, tab or other control character, or a
  backslash) never verify. When a verdict has other evidence of the same kind, such an
  item is left out of its citations with an "evidence incomplete: N evidence item(s) not
  cited, their path cannot be cited" note naming the file, so the verdict stands. The note
  is shown under the finding in the terminal, Markdown, HTML and PR comment, and stored in
  the JSON `verdict.notes` with the raw path (a control character is shown as a visible
  escape such as `src/a\u000ab.py`). When such a file is the **only** evidence, the claim is
  UNKNOWN and listed under *Could not verify* with the reason (`control character '\n'`):
  never HOLDING, but, like every UNKNOWN, it does not change the exit code (0), so read the
  *Could not verify* section. This is fail-closed by design: a verdict is never based on a
  path the verifier cannot check. Rename the file to get a verdict.
- **ADR file names the verifier cannot cite** (same rule) make that ADR's decision fail G1:
  it is listed as not judged under *Could not verify* `decision ... [G1]` with the reason,
  and `scan` exits 3 (G1 mismatch), not 1, even if its rules would be violated. Rename the
  ADR file.
- **A match that cannot be quoted fails closed** (L-041). When DriftWarden finds an
  occurrence that matches a claim but has no source text it can cite (a line number it
  cannot resolve, a dependency with no line), the claim is not reported as HOLDING: it is
  UNKNOWN "evidence incomplete", naming the place. A `require` claim is not reported as
  VIOLATED for "required technology not found" either, because the technology that could
  not be cited may be the required one. A VIOLATED or DRIFTING that other, cited evidence
  demonstrates stands. In LLM mode the model cannot overturn that UNKNOWN.
- **Line numbers count `\n` only**, as git and editors do. A Python file with a lone
  `\r` (old Mac line endings, or one stray carriage return) is still read: an import in
  it is cited at the `\n`-counted line that holds it.
- **Evidence lists are capped** at 50 items per group (relation, kind, production). Every
  report states the true total ("300 evidence item(s) found; 5 shown here; the full report
  lists 50 (the list is capped)"); SARIF results carry `evidenceTotal` /
  `evidenceOmitted`. Items left out because their path cannot be cited are not counted
  as capped; the note above names them.
- **Status:** only `accepted` decisions are judged; an ADR without a status is `unknown` and
  is listed as not judged. A status that negates or conditions the word ("Not accepted",
  "Draft, not yet accepted", "Accepted pending review") is not `accepted`, and a
  withdrawn decision is `rejected`. **YAML front matter that is not valid YAML** (for example an
  unclosed `[` or quote, or an unquoted `title: Use: Postgres`) is not guessed from: the
  status is `unknown`, the decision is not judged, and a "front matter could not be parsed"
  note is printed as a warning. An **ADR file containing NUL bytes** is treated the same
  way: never parsed into a claim, listed as not judged with "contains NUL bytes", and
  printed as a warning.

All user-controlled text (ADR text, commit subjects, paths) is escaped in Markdown,
`@mentions` cannot ping anyone, and draft ADRs are shown as inert source. Every reporter
also re-checks, without git, that each evidence item matches its own VERIFIED verifier
record inside the report; a finding that fails (for example, a saved JSON edited by hand)
is shown under *Could not verify* and never becomes a violation or a SARIF location.

### Scanning a repository you did not create

`git` runs programs that a repository's own `.git/config` names. That file is never part
of a clone, so a repository you cloned yourself is not affected. It does travel inside an
unpacked archive, a copied directory, a shared checkout or a CI cache. Since L-041 every
git call DriftWarden makes:

- turns off `core.fsmonitor`, hooks (`core.hooksPath`), `log.showSignature` and every
  `filter.<name>` clean / smudge / process command the repository's configuration defines;
- never pages, never prompts, and takes no optional locks, so it does not rewrite the
  index;
- stops after 300 seconds (`DRIFTWARDEN_GIT_TIMEOUT=<seconds>`; `0` means no limit) with an
  error instead of hanging;
- refuses a revision or commit that starts with `-` before git sees it;
- ignores the repository's replacement objects (`refs/replace`, through
  `GIT_NO_REPLACE_OBJECTS`; L-049), which could make git hand out a clean tree for a
  HEAD commit that holds a violation;
- refuses a repository whose configuration points the work tree somewhere else
  (`core.worktree`; L-050): the scan would read another directory's files and report them
  under this repository's name. The scan ends with an error, exit 2.

What this does not cover: your own global and system git configuration is trusted. A
partial clone may still fetch a missing object from its configured remote. Because filters
are off, a file that a filter rewrites (Git LFS, for example) reads as modified, so an ADR
stored that way is read from the working tree, not from HEAD. Treat a directory from
someone you do not trust with the same care you would give any code you are about to run
tools on.

### GitHub code scanning (SARIF)

One rule per claim kind (`forbid`, `require`, `only`, `boundary`, `free`) plus
`undocumented-decision` and `could-not-verify`. VIOLATED is an `error`, DRIFTING a
`warning`, undocumented decisions and *Could not verify* items are `note`s; HOLDING and
UNKNOWN produce no alert. A finding is located at its first verified evidence line, with
the ADR lines and the other evidence as related locations; a *Could not verify* item is
located at the ADR line, never at the unverified code line. `partialFingerprints` leave
out commits and line numbers, so an alert keeps its identity across runs. Output stays
within GitHub's limits (25,000 results per run, 10 MB); anything cut is recorded in
`runs[0].properties.driftwarden.truncated`.

```yaml
# .github/workflows/driftwarden.yml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write      # needed to upload SARIF
jobs:
  driftwarden:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0      # full history for undocumented-decision detection
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install "driftwarden @ git+https://github.com/vshalsh/driftwarden"
      - run: driftwarden scan . --mode offline --format sarif,md --out dw-out || true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: dw-out/driftwarden.sarif
          category: driftwarden
```

`|| true` keeps the job going when the scan exits 1 (violations) or 3 (G1 mismatch) so
the SARIF is still uploaded; drop it to fail the job as well.

PR mode (`run_scan(..., changed_paths=[...])`, used by the Action in L-014) judges every
accepted claim exactly as a full scan does, so a change can never hide a violation and the
exit code counts every verified violation. The changed paths only tag each verdict
`in_change: true/false` (the claim's ADR file changed, a changed path is one of its evidence
files or a path its rule names, or, for require/only claims, a file was deleted or renamed or
a manifest changed), so reports can lead with what the change touches.

From the command line, PR mode is `driftwarden scan --base <base-sha>`.

GitHub Action (L-014; full guide in [docs/github-action.md](docs/github-action.md)):

```yaml
- uses: actions/checkout@v6
  with:
    fetch-depth: 0
- uses: vshalsh/driftwarden@v0     # pin a release tag or a commit SHA
  with:
    mode: auto                     # pr on pull_request: every claim judged, this diff's first
    fail-on: verified-violation    # or none; Could not verify never fails the check
    upload-sarif: true             # findings in Security → Code scanning (security-events: write)
    comment: true                  # one sticky PR comment (pull-requests: write)
```

Offline by default (no API key, no network during the scan). On fork PRs the token is
read-only, so the comment and the SARIF upload are skipped and the report goes to the job
summary and the artifact.

## What a finding looks like

Real output of `driftwarden scan . --mode offline` on the `pyshop` test fixture
(`tests/fixtures/judge_repos/pyshop`), excerpt:

```
Verdicts (7 judged of 7 claim(s)): 3 VIOLATED, 1 DRIFTING, 2 HOLDING, 1 UNKNOWN
VIOLATED (3), grounding VERIFIED
  ADR-0001.c1  only(datastore) = [PostgreSQL]  docs/adr/0001-postgresql-only.md:13@f9f785c
    other datastore mongodb used (e1, e2)
    evidence  requirements.txt:2@f9f785c  declares pymongo ==4.6.1
    evidence  src/shop/legacy/catalog.py:3@f9f785c  imports pymongo
...
Undocumented UD-queue-kafka: Use Kafka as queue / message broker (introduced f9f785c)
    goes against  ADR-0005.c1 (VIOLATED)  docs/adr/0005-message-broker.md:13@f9f785c
    evidence  requirements.txt:6@f9f785c  declares kafka-python ==2.0.2
    evidence  src/shop/events.py:1@f9f785c  imports kafka
Grounding (all checks): 92/92 VERIFIED, pass rate 100.0% [G1 17/17, G2 23/23, G3 7/7, G4 35/35, G5 10/10, G6 n/a]
Summary: drift score 66.7% (decided claims not HOLDING), 1 UNKNOWN, 0 unverified item(s), 3 undocumented decision(s), 0 draft(s); exit code 1
```

Each verdict line is `claim id  rule  ADR file:line@commit`; each evidence line is
`file:line@commit` plus what is there. Only VERIFIED verdicts are listed under a status.
Anything that failed a verifier is printed as `Could not verify <kind> <id> [<check>]:
<reason>` instead. The drift score is the share of decided claims (HOLDING, DRIFTING,
VIOLATED) that are not HOLDING; UNKNOWN is counted separately.

## Known limits

- The offline rule library understands only a subset of ADR phrasings, such as
  "We will not use X.", "Only X may be used as a datastore." or "X is only allowed in
  `adapters/`.". An accepted ADR it cannot read is printed as `not judged ... no testable
  claim was extracted`. It gets no verdict, never a false one, and it does not change the
  exit code.
- A rule inside quotation marks is not read as a decision (L-053): `Write it like "We will
  not use MongoDB."` and a list of quoted sample sentences yield no claim. A decision that
  is really meant and is written inside quotation marks is therefore not judged offline;
  write it without the marks. A quoted name (`We will not use 'MongoDB'.`) is unaffected.
  Of a quotation that runs over three or more sentences, only the first and the last
  sentence are recognised as quoted. LLM mode has no such check of its own: a model claim
  taken from a quoted example is judged like any other.
- Free-form prose needs LLM mode (`--mode llm` or `auto` with a provider key).
- In LLM mode a model claim must quote a whole statement and must not contradict what
  the rules read from the same decision; otherwise it is listed under *Could not verify*
  and is not judged (L-041). What remains: when the rules cannot read a sentence at all, a
  model claim that quotes the whole sentence and still misstates it is judged as written.
  The quote check proves the words are in the ADR, not that the claim follows from them.
- A decision that names a part of the system or a purpose the repository does not show
  is UNKNOWN, in every mode: "the checkout service does not use RabbitMQ" in a repository
  with no directory or module named like it, "new services must not use Kafka", "Redis is
  forbidden for locks", "structlog for audit logging". Manifests and imports do not show
  which code is "new" or what a library is used for. On the held-out set this is the
  largest group of misses (about 30 of 109). Three wordings are read as no restriction
  (L-051): a scope that names everything ("our services", "the platform", "production
  services"), the whole job of a technology's category ("httpx for outbound HTTP calls",
  "database access must use SQLAlchemy"), and a dependency verb ("must not be added as a
  dependency").
- "Only `infra/` may **call** the AWS SDK", or "... use it **directly**": with the SDK
  imported outside `infra/` this is UNKNOWN, not VIOLATED. An import does not establish
  a call, and the rules do no call-site analysis (L-025).
- In LLM mode a decision that limits something to a purpose ("Redis is only used for rate
  limiting") is UNKNOWN when it holds: code does not show what a library is used for, and a
  model HOLDING on a place or set that cannot be located in the repository is not accepted
  (L-046). A violation the model can cite is still reported.
- In LLM mode a model reply that DriftWarden cannot read (not valid JSON, or not the
  expected shape, after every retry) is never used: the claim keeps the rule result, usually
  UNKNOWN, with a note. With the Anthropic provider the API is asked to hold each reply to
  its judge schema (L-048). In the one full run made since (2,894 model calls on the
  held-out set, 2027-01-02) no reply was unreadable; one run does not show it cannot happen.
  The same holds for a model verdict on a free-form claim: its citation is checked to
  exist, and three runs must agree, but relevance is the model's judgement.
- The technology catalog is a fixed list. A technology it knows is matched only through
  the package and import names listed for it, so a client library that is not listed is
  missed and the claim can read HOLDING. A technology reached through a generic client is
  not seen: for DynamoDB, SQS and S3 a forbid claim is UNKNOWN when `boto3` (or another
  generic AWS client) is present; other such cases (a database behind a generic ODBC
  driver, a URL in a config file) are not covered. A name the catalog does not know gives
  UNKNOWN when nothing by that name is found (see [What is scanned](#what-is-scanned)).
- A boundary or scope path with a wildcard (``src/*/adapters/``) is not expanded: the
  claim is UNKNOWN (L-049).
- A sentence that reports a past rule ("Previously the rule was: ...", "The old policy
  was ...") or that the next sentence lifts ("This is now lifted.", "The above was the old
  policy, now withdrawn.") gives no claim (L-049). The word list is short; other ways of
  retracting a rule are still read as the rule.
- Git submodules, directories left out by `exclude`, lock files and the other unread
  dependency declarations are named in the rationale of a HOLDING absence verdict, but do
  not turn it into UNKNOWN (unlike a file that could not be read).
- Contradictory ADRs (for example "We will use X." and "We will not use X.", both
  accepted) are not detected. Each one is judged on its own.
- Files over the size limit (2 MiB) are not read, and they make the verdicts that depend
  on them UNKNOWN. Each claim keeps at most 50 evidence items per kind of evidence.
- `--json-out FILE` and `--out DIR` are used exactly as given: an existing file at that
  path (even a tracked one, such as an ADR) is overwritten without asking. Point them
  outside the repository or at an ignored path.
- Run output is never written through a symlink in the repository: a committed
  `.driftwarden` symlink (or an `--out` reached through a symlink into the repository) makes
  `scan` exit 2. The `.driftwarden/.gitignore` is written only when the scan creates that
  directory.
- Secret redaction is best effort (see [Secrets in evidence](#secrets-in-evidence)).
- Imports are read only from Python, JavaScript/TypeScript, Java and Go (see
  [What is scanned](#what-is-scanned)). A HOLDING absence claim says in its rationale
  which other source files were not import-scanned; it is not turned into UNKNOWN.
- Symlinks are never followed; a symlink to a file outside the repository is ignored
  without a note.
- An evidence file whose name the verifier cannot cite gives UNKNOWN (exit 0) when it is
  the only evidence, and an ADR file with such a name gives exit 3 (see *Limits and
  conventions*).
- Report files are mode `0600`; the default output falls back to `~/.cache/driftwarden/`
  when `<repo>/.driftwarden` cannot be written (see [Report files](#report-files)).
- `driftwarden verify` (re-verify a ledger on its own) is not available yet. `scan`
  verifies every record, and `report` re-gates a saved report.

## Measured accuracy

These are the numbers behind the claims above, measured on the repository at the release candidate. They are not all good, and they are listed together on purpose.

| What | Result |
|---|---|
| VIOLATED precision and recall on the seeded benchmark (8 repos, 285 labelled records, offline pipeline) | precision 1.000, recall 0.935 (29 of 31). This corpus was used while the rule library was built, so it is an in-sample figure |
| Findings shown as facts that passed their verifier | 69 of 69 |
| Independent held-out ADR phrasings, written by a separate tester after the rules were frozen (two sets) | VIOLATED recall 0.833 on the first; 16.9 % (43 of 255) on the second, which uses realistic prose. Precision stayed at 100 % with no false VIOLATED verdict on clean repositories in both |
| Real repository | [log4brains](examples/log4brains/README.md): 11 of 11 decisions quote-verified, 0 findings, 2 weak claims judged UNKNOWN |
| Independent black-box tests (a tester with no source access) | Five rounds. The first three are in [tests/blackbox/REPORT.md](tests/blackbox/REPORT.md). Rounds 4 (2026-12-30) and 5 (2027-01-01) found 3 Sev-1 and 14 Sev-2 defects; all are fixed (L-044, L-047, L-049). The round 5 fixes have not been re-tested by the black-box tester, and one round 4 question (a git filter whose name contains `=`) is still untested |

What this means for you: offline mode only reads the ADR phrasings its rule library knows (see Known limits). On free-form prose it mostly extracts nothing, and says so (`not judged`), so it stays quiet instead of guessing. The 16.9 % held-out recall is an upper bound, because scope qualifiers such as "only in the plugin directory" are not modelled in that measurement. Model-assisted extraction (`--mode llm`) is meant for free-form ADRs and needs a provider key. On the same held-out set it found 57.3 % of the seeded violations (146 of 255) with 88.0 % precision and no VIOLATED on a clean repository, in one valid run on 2027-01-02 with `claude-opus-5-5`, before L-051. That is below the 0.85 target. See [bench/README.md](bench/README.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No VIOLATED claim and no G1 grounding mismatch |
| 1 | At least one VERIFIED claim is VIOLATED |
| 2 | Usage or config error (including `--mode llm` with no usable provider, an invalid root `pyproject.toml`, or a symlinked output directory) |
| 3 | G1 grounding mismatch: an ADR decision or claim quote is not at its cited lines, or an ADR file's name cannot be cited (a newline, tab or other control character, or a backslash). Wins over 1. Only `scan` and `report --exit-code` return 3 |

`gate` (the GitHub Action's pass/fail check) is narrower: it exits 1 only for a VERIFIED
violation (with `--fail-on verified-violation`, the default) and never fails on a G1
mismatch, a *Could not verify* item or a drifting claim; 2 means an unreadable report or
an unwritable output file.

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md). The short version is that **the LLM proposes and deterministic code disposes.**

## Grounding & traceability

DriftWarden is itself an AI system, so it is held to the standard it enforces. Every AI-produced statement carries a provenance record, and a plain Python function (no second model) checks it against the repository before the statement is shown as fact.

| # | What the AI produces | Provenance it must return | Verifier | Sample & threshold | Evidence | What the user sees on failure |
|---|---|---|---|---|---|---|
| G1 | A testable claim extracted from an ADR | `path, line_start, line_end, commit, quote` | `grounding/verify.py::verify_source_quote` | Every claim, every run; benchmark ≥ 200 records | `logs/grounding/*.jsonl`, ledger | Claim listed under *Could not verify* with the mismatch reason; it is not judged |
| G2 | Code evidence cited for a verdict | `path, line_start, line_end, commit, snippet` | `verify_source_quote` (via `judge/judge.py::gate`) | Every cited item | same | The verdict becomes `UNKNOWN` (grounding `MISMATCH`) and is shown under *Could not verify* with the verifier's reasons; the unverified evidence stays listed |
| G3 | "Dependency X is present / was added" | `manifest_path, package, version_spec, commit` | `verify_dependency` (non-LLM manifest parsers) | Every dependency claim | same | As G2 |
| G4 | "First violated at commit C" | `commit, parent, evidence_ref` | `verify_first_violation` | Every timeline entry | same | Timeline entry shown as "first seen: unknown" |
| G5 | Drafted ADR for an undocumented decision | `introducing_commits[], evidence_refs[]`, plus the quoted ADR line of each decision it goes against (G1) | `verify_commits_exist` + G2 | Every draft | same | Draft not emitted; listed as a *candidate* with the reason |
| G6 | Verdict stability | 3 independent judgements | `judge/consistency.py` | Every LLM verdict | same | Disagreement → `UNKNOWN` |
| G7 | Whole-system accuracy | — | `bench/run.py` on seeded fixtures | ≥ 6 repos, ≥ 200 records; precision ≥ 0.90, recall ≥ 0.85; raw citation accuracy ≥ 90 % | `bench/results/` | Release blocked (Gate 3) |

**How do we know a "VIOLATED" is real?** The claim's quote was found verbatim at the cited lines of the ADR at that commit (G1). Each piece of evidence was found verbatim at its cited lines (G2). Any dependency was re-parsed from the manifest by a non-LLM parser (G3). A finding that fails any of these checks is never displayed as a violation. Every report format renders through one cross-record check, `report/view.py::build_view`: an evidence item is shown, or becomes a SARIF location, only when the report itself holds a VERIFIED G2 (and, for dependencies, G3) record for exactly that item; otherwise the finding moves to *Could not verify*.

## Development

Built with a fixed delivery crew: Vishal Sharma (Product Owner), Fable (PM and gate), Opus (developer + UI/UX), Sonnet (system tests) and Haiku (black-box customer tests). See [PROJECT_BRIEF.md](PROJECT_BRIEF.md) and [DELIVERY_LOG.md](DELIVERY_LOG.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
