# DriftWarden GitHub Action

The action at the root of this repository (`action.yml`) scans a repository against its
own architecture decisions (ADRs) and, on a pull request:

- posts **one sticky PR comment** (updated in place on every push) with the verified
  findings, and a separate **Could not verify** section;
- uploads **SARIF** to GitHub code scanning, so violations show as alerts in the
  Security tab and on the PR's changed lines;
- uploads a **report artifact** (`driftwarden.json`, `.sarif`, `.md`, `.html`,
  `pr-comment.md` and the grounding ledger) and writes the comment to the job summary;
- **fails the check only on VERIFIED violations** when `fail-on: verified-violation`.

It runs **offline by default**: deterministic rules, no API key, no network access
during the scan.

## Usage

```yaml
name: DriftWarden
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  driftwarden:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write     # the sticky PR comment
      security-events: write   # the SARIF upload
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0       # PR mode diffs against the base; history for undocumented decisions
      - uses: vshalsh/driftwarden@v0   # pin a release tag or, better, a commit SHA
        with:
          fail-on: verified-violation
```

`.github/workflows/driftwarden-demo.yml` runs the action on this repository's own PRs
(with `fail-on: none` and a demo config that scans only the `pyshop` test fixture).

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Repository, or a directory inside it, to scan. |
| `mode` | `auto` | `full`, `pr` or `auto` (`pr` on `pull_request` events, else `full`). |
| `base-ref` | PR base SHA | PR-mode base: a SHA or a ref that exists locally (`origin/main`). |
| `fail-on` | `verified-violation` | `verified-violation` or `none`. |
| `format` | `json,sarif,md,html` | Report files to write; `json` is always written, `sarif` too when uploading. |
| `analysis` | `offline` | `offline`, `auto` or `llm` (see Security). |
| `config` | | Config file for `driftwarden scan --config`. |
| `github-token` | `github.token` | Used only by the SARIF upload and the comment step. |
| `upload-sarif` | `true` | Upload SARIF to code scanning. |
| `sarif-category` | `driftwarden` | Code-scanning category. |
| `comment` | `true` | Post or update the sticky PR comment. |
| `artifact-name` | unique per use | Artifact name; default `driftwarden-report-<job>-<attempt>-<random>`, so two uses in a job or a matrix never collide. |
| `driftwarden-version` | | Install `driftwarden==<version>` from PyPI instead of the action's own checkout. |
| `python-version` | `3.12` | Python for `actions/setup-python`; empty uses the runner's `python3`. |

Outputs: `violated`, `in-change-violated`, `could-not-verify`, `drift-score`,
`exit-code`, `report-dir`, `sarif-file`, `artifact-name`, `artifact-url`, `comment-url`.

## Full scan and PR mode

**Full** (`driftwarden scan`) judges every accepted ADR claim at `HEAD`.

**PR mode** (`driftwarden scan --base <base-sha>`) judges exactly the same claims (a
change can never hide a violation) and tags each finding *in this change* or *present
before this change*, from `git diff <base>...HEAD` (merge-base semantics, as GitHub shows
the PR). A claim is in the change when its ADR file changed, a changed path is one of its
evidence files or a path its rule names, or, for require/only claims, a file was deleted
or renamed or a dependency manifest changed. The comment then lists **Violated in this
change** and **Already present before this change** separately.

PR mode needs the base commit and the history between them. Use `fetch-depth: 0` on
`actions/checkout`; on a shallow clone the action fetches the full history itself.

## The PR comment

- Rendered by `driftwarden pr-comment` from the report JSON, after the same re-gate as
  `driftwarden report`: only findings whose evidence has its own VERIFIED verifier record
  are shown as facts. Everything else is under **Could not verify**, which is always
  present and never counted as a violation.
- One comment per PR: it starts with the hidden marker `<!-- driftwarden-report -->`; the
  action updates the first bot comment that starts with it, and never edits a person's
  comment.
- Escaping: every value that comes from the repository (ADR text, titles, paths, commit
  subjects, rationale) is escaped or put in an inert code span. It cannot create HTML,
  links, images, tables, `@mentions`, issue references or a second marker.
- Size: GitHub allows 65,536 characters. The comment stays under 60,000 (counted in
  UTF-16 units, as GitHub counts): long sections are cut with "… and N more", and a
  pathological report is truncated on a line boundary. Both point to the report
  artifact, which is linked at the end of the comment (an artifact URL longer than 2,000
  characters is not linked: "artifact link omitted").

## SARIF

One result per VIOLATED (error) or DRIFTING (warning) claim, per undocumented decision
(note) and per Could-not-verify item that has an ADR line (note). Each result carries
`partialFingerprints["driftwarden/v1"]`, a hash of the rule, the claim or record id and
the primary file path. It leaves out commits, line numbers and message text, so an alert
keeps its identity across runs, line shifts and wording changes, and GitHub closes it
when the violation is fixed. Size limits (25,000 results, 10 MB) are enforced by the
renderer.

## Permissions and forks

| Permission | Needed for |
|---|---|
| `contents: read` | checkout |
| `pull-requests: write` | the sticky comment |
| `security-events: write` | the SARIF upload |

On a PR from a fork, and on Dependabot PRs, GitHub gives the workflow a read-only token.
The action detects this (head repository differs from the base repository, or the actor
or the PR author is Dependabot, which also covers a maintainer re-running a Dependabot
PR), **skips the comment and the SARIF upload**, prints a notice, and still
scans, writes the job summary and uploads the artifact. The check passes or fails on
`fail-on` exactly as for any other PR.

The SARIF upload and the comment are also non-fatal elsewhere: if the API refuses them
(403, e.g. code scanning not enabled or a missing permission), the action prints a
warning and goes on; only the final Check step decides the job's status.

Use the `pull_request` event. `pull_request_target` runs with a write token on untrusted
PR content; the action warns when it sees it.

## Offline mode (S5)

`analysis: offline` (the default) uses only the deterministic rules. The scan step runs
with `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` removed from its environment and needs no
network. CI proves it on every PR: the `offline` job in `.github/workflows/ci.yml` runs
`driftwarden scan --mode auto` inside a network namespace with only loopback and no
keys, and `tests/test_l014_action.py` does the same with sockets blocked.

Installing the action itself needs PyPI (or your package mirror): it installs
driftwarden and its dependencies into a virtualenv under `$RUNNER_TEMP`.

## Security

- No `${{ }}` expression appears inside a `run:` or `script:` body. Inputs and event
  fields reach the shell only through environment variables, and are validated there
  (`mode`, `analysis`, `fail-on`, booleans, `format`, paths and refs that start with
  `-`, and `driftwarden-version`, which must be an exact version, never a URL or a pip
  option). Every value is rejected if it holds a control character (a newline would
  forge `$GITHUB_OUTPUT` entries) before anything is written there, and a `base-ref`
  that is not a commit in the clone fails the resolve step. Tests enforce this.
- The uploaded artifact holds no runner, home or temp paths (the ledger summary names
  its ledger file relative to itself).
- The scan step never receives the token.
- Secret-like text on an evidence line (tokens, keys, `user:password@` in URLs) is
  replaced by a `[REDACTED:<kind>]` marker before it reaches the PR comment, the job
  summary, the reports or the artifact. This is best effort; see
  [Secrets in evidence](configuration.md#secrets-in-evidence).
- Third-party actions are pinned to commit SHAs.
- `analysis: auto` or `llm` reads the provider settings, including `base_url` and the
  *name* of the environment variable that holds the API key, from the scanned
  repository's config. On a pull request that config comes from the PR. Do not enable
  them on PRs from untrusted contributors while a provider key is in the job's
  environment: a PR could point `base_url` at its own server. Prefer `offline` for PRs,
  or pass `config:` from a trusted location.

## Limits

- Files over the 2 MiB per-file parse limit (and unparseable manifests) are not read. While
  any is listed, no claim is HOLDING (it is UNKNOWN "evidence incomplete"), the files are
  listed in the comment and the job summary, and `gate` prints "evidence incomplete". This
  does not fail the check on its own; see the README "Limits and conventions".
- Linux and macOS runners (bash); Windows is not tested.
- `base-ref` must be a SHA or a ref that exists in the clone (`origin/main`, not `main`).
- The comment is updated, never deleted: a PR that stops producing findings keeps a
  comment that says so.
- Code scanning must be available for the repository (public repositories, or GitHub
  Advanced Security). Where it is not, set `upload-sarif: false`.
- What only a real Actions run can show: the comment posting and updating, the SARIF
  upload and the alerts, the artifact URL, and the fork fallback. Their shell and Python
  parts are tested locally (`tests/test_l014_action.py`).
