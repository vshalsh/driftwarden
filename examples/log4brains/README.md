# Example: scanning a real open-source repository (log4brains)

A real run of `driftwarden scan` on [thomvaill/log4brains](https://github.com/thomvaill/log4brains), a project that keeps its decisions as ADRs in `docs/adr/`.

- **Pinned commit:** `17e32021a8c5130386f17e921d4efa6da7709a66` (149 commits of history)
- **Command:** `driftwarden scan . --mode offline --format json,md,sarif,html --out <dir>`
- **Mode:** offline: no network, no API key, no LLM
- **Time:** about 1.6 seconds
- **Files here:** `driftwarden.md`, `driftwarden.html`, `driftwarden.json`, `driftwarden.sarif` (written unedited by the command above)

To reproduce: clone log4brains, `git checkout 17e32021a8c5130386f17e921d4efa6da7709a66`, run the command.

## What it found

| | |
|---|---|
| Decisions discovered | 11 (10 MADR, 1 Nygard format), each quote **VERIFIED** against the cited lines at the pinned commit |
| Claims extracted | 2 |
| Verdicts | 0 violated, 0 drifting, 0 holding, **2 unknown** |
| Not judged | 9 decisions: 2 superseded (only accepted decisions are judged), 7 with no testable claim in the text |
| Undocumented decisions | 0 |
| Exit code | 0 |

## An honest read

This is not a drift report on log4brains, and the repository is not shown to be clean or drifting. What the run shows is the tool's fail-closed behaviour on prose it was not built around:

- **Every decision is cited accurately.** The 11 source quotes are checked against the file at the pinned commit (grounding gate G1, 11/11).
- **Most decisions are not testable by the offline rule library.** log4brains ADRs are mostly process and product choices ("use Lunr for search", "switch back to GitHub flow"), not rules about which dependency or directory may be used. Seven of them yield no claim. DriftWarden says so ("no testable claim was extracted") instead of inventing one.
- **The two claims it did extract are weak, and it refuses to judge them.** One reads a MADR option heading (`Option 2: Lunr.js`) as a required technology, and one reads the phrase "ADR numbers" as something to forbid. The judge cannot map either to a technology, so both are **UNKNOWN**, never a violation. A bad extraction costs a noisy line here, not a false finding.
- **No finding is shown without evidence.** Because nothing was judged violated, there are no evidence rows to show.

For free-form ADRs like these, `--mode llm` structures the claims with a model. The model only proposes; every claim and finding is still checked by the same deterministic gates. LLM mode needs a provider key and is not part of this example.

See the project's README for the full model and the success-criteria measurements.
