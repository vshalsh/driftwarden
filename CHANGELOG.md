# Changelog

User-visible changes to DriftWarden, newest first. The full delivery record, with the
evidence for each ticket, is in [DELIVERY_LOG.md](DELIVERY_LOG.md). No version has been
released yet; everything below is on `main` ahead of v0.1.0.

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
