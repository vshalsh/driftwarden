# DriftWarden — Architecture

> Status: proposed (Gate 2). Owner: Fable. Implemented by Opus.

## Principle: the LLM proposes, deterministic code disposes

The language model is used for the parts that need judgement: reading prose decisions, turning them into testable claims, weighing evidence, and drafting ADRs. **Every fact the model asserts is re-checked by deterministic code before anything reaches the user.** A finding that fails the check is shown as *Could not verify*. It is never shown as a violation and never dropped silently.

What the deterministic check proves, and what it does not (L-041): it proves that a quote
is in the file at the cited lines and commit. It does not prove that the quote supports
the statement built on it. Three rules close the gap where code can:

- a match the tool cannot quote never becomes "nothing found": the claim is UNKNOWN
  "evidence incomplete", not HOLDING (`judge/judge.py::_demote_uncitable`);
- a model claim must quote a whole statement, not a fragment of one
  (`claims/structure.py::fragment_reason`);
- a model claim that contradicts the rules' reading of the same decision is refused
  (`claims/structure.py::contradiction_reason`).

Where code cannot decide (free-form claims and verdicts), three runs must agree (G6), and
the README lists the limit.

## Trust boundary

The scanned repository is untrusted input: its file contents, file names, commit subjects
and its `.git/config`. Text from it is escaped or redacted before it is shown, and git is
run so that the repository's configuration cannot start a program (`git.py::git_command`,
`git.py::git_env`; see the module docstring for the known limits). Git calls have a time
limit and never receive a revision that could be read as an option.

## Pipeline

```
           ┌──────────────┐   ┌───────────────┐   ┌────────────┐
 repo ───► │ 1 Discover   │──►│ 2 Extract     │──►│ 3 Structure│──► Claims (+G1 provenance)
 (git)     │ ADRs, docs   │   │ decisions     │   │ claims     │
           └──────────────┘   └───────────────┘   └────────────┘
                                                         │
           ┌──────────────┐   ┌───────────────┐          ▼
 repo ───► │ 4 Index      │──►│ 5 Collect     │──► Evidence (+G2/G3 provenance)
           │ files, deps, │   │ evidence per  │          │
           │ imports, IaC │   │ claim         │          ▼
           └──────────────┘   └───────────────┘   ┌────────────┐
                                                  │ 6 Judge    │──► Verdicts (cited)
                                                  │ (3× vote)  │          │
                                                  └────────────┘          ▼
                    ┌──────────────────────────────────────────────────────────┐
                    │ 7 GROUNDING GATE — deterministic verifiers G1–G5          │
                    │   VERIFIED → findings      MISMATCH → "Could not verify" │
                    └──────────────────────────────────────────────────────────┘
                                   │                        │
             ┌─────────────────────┼────────────────┐       │
             ▼                     ▼                ▼       ▼
     8 Undocumented        9 Timeline (bisect,   10 Reporters: JSON · Markdown ·
       decisions →           G4 verified)           SARIF · HTML · PR comment
       ADR drafts (G5)
```

An undocumented technology can also be the reason an existing decision is VIOLATED
("PostgreSQL is the only datastore" never names MongoDB). Step 8 therefore reads the
verdicts of step 7: the record lists the claims it goes against
(`UndocumentedDecision.violates`, `undocumented/detect.py::violated_claims`), each with
the claim's G1 provenance, and the draft quotes those ADR lines in fixed text (L-042).
The record is kept, never dropped: the choice is in the code and no ADR names it.

## Package layout

```
src/driftwarden/
  cli.py                 # Typer app: scan, version, verify, bench
  config.py              # driftwarden.toml / [tool.driftwarden] in pyproject
  models.py              # Pydantic: Provenance, Decision, Claim, Evidence, Verdict, Finding, Report
  git.py                 # thin subprocess wrapper: show, log, blame, rev-parse, diff
  discover/adr.py        # find + parse ADRs (Nygard, MADR, free-form)
  index/files.py         # file walk, language detection, ignore rules
  index/imports.py       # import-graph per language
  index/manifests/*.py   # one parser per ecosystem (non-LLM)
  claims/rules.py        # offline rule library (forbid / require / only / boundary)
  claims/structure.py    # LLM structuring with JSON-schema output
  llm/base.py            # Provider protocol
  llm/anthropic.py, llm/openai_compat.py, llm/offline.py
  judge/evidence.py      # deterministic evidence per claim, at one commit (G2/G3 provenance)
  judge/catalog.py       # technology/category table (datastore, queue, cloud SDK...)
  judge/judge.py         # verdicts with citations + grounding gate
  judge/consistency.py   # 3× vote
  undocumented/detect.py, undocumented/draft.py
  timeline/bisect.py
  grounding/verify.py    # verify_source_quote, verify_dependency, verify_first_violation, verify_commits_exist
  grounding/ledger.py    # writes logs/grounding/*.jsonl + summary
  report/json.py, report/markdown.py, report/sarif.py, report/html/ (Jinja2 + tokens.css)
action/                  # GitHub Action (composite) + PR-comment script
bench/                   # seeded fixture repos + runner
tests/                   # Sonnet's suite; tests/blackbox/REPORT.md by Haiku
```

## Core data model

```python
class Provenance:      # attached to every AI-produced statement
    path: str          # canonical repo-relative POSIX path, byte-exact (L-023)
    line_start: int; line_end: int
    commit: str        # full lowercase 40/64-hex SHA the quote was taken from, or
                       # "WORKTREE"; HEAD/branches/tags/short or uppercase SHAs never
                       # verify (L-023; callers resolve refs when they create provenance)
    quote: str         # verbatim text the model relied on

class Claim:           # one testable statement derived from a decision
    id: str            # e.g. "ADR-0007.c1"
    kind: Literal["forbid", "require", "only", "boundary", "free"]
    subject: str       # e.g. "datastore", "module:payments"
    rule: dict         # machine-checkable form, e.g. {"only": ["postgresql"]}
    source: Provenance # G1

class Evidence:
    kind: Literal["code", "dependency", "import", "infra", "commit"]
    ref: Provenance    # G2
    dependency: DependencyRef | None   # G3

class Verdict:
    claim_id: str
    status: Literal["HOLDING", "DRIFTING", "VIOLATED", "UNKNOWN"]
    evidence: list[Evidence]
    grounding: Literal["VERIFIED", "MISMATCH", "PARTIAL"]
    reasons: list[str]  # verifier messages on mismatch
```

## Two run modes

| Mode | LLM | Use |
|---|---|---|
| `offline` | none | CI without secrets. Claims come from the rule library plus front-matter hints in ADRs; judgement is purely deterministic. Lower recall, very high precision. |
| `llm` (default when a key is present) | Anthropic or OpenAI-compatible | Free-form decisions, nuanced verdicts, and ADR drafting. All output still passes the grounding gate. |

## Cost control

The LLM layer logs tokens and cost per call to `logs/llm/*.jsonl`. Evidence collection is deterministic and narrows the context so the model sees only the candidate snippets for each claim, never the whole repo. PR mode scans only claims touched by the diff.
