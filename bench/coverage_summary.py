"""Summarise coverage.json per package and gate the CORE total (L-016).

Usage: python bench/coverage_summary.py coverage.json [--fail-under N]

Prints a markdown table (suitable for $GITHUB_STEP_SUMMARY). The core is the set of
modules/packages listed in CORE; cli, config and llm are reported but not gated.
Branch coverage is included: percent = covered / (statements + branches).
"""

from __future__ import annotations

import json
import sys
from collections import OrderedDict

CORE = [
    "claims",
    "discover",
    "grounding",
    "index",
    "judge",
    "models",
    "pipeline",
    "report",
    "timeline",
    "undocumented",
    "git",
    "text",
]


def unit(path: str) -> str:
    parts = path.replace("\\", "/").split("src/driftwarden/", 1)[-1].split("/")
    return parts[0][:-3] if parts[0].endswith(".py") else parts[0]


def main(argv: list[str]) -> int:
    data = json.load(open(argv[1]))
    fail_under = float(argv[argv.index("--fail-under") + 1]) if "--fail-under" in argv else None
    acc: dict[str, list[int]] = OrderedDict()
    for path, f in sorted(data["files"].items()):
        s = f["summary"]
        a = acc.setdefault(unit(path), [0, 0, 0, 0])
        a[0] += s["covered_lines"]
        a[1] += s["num_statements"]
        a[2] += s.get("covered_branches", 0)
        a[3] += s.get("num_branches", 0)

    def pct(c: int, n: int) -> float:
        return 100.0 if n == 0 else 100.0 * c / n

    lines = ["| unit | stmts | miss | branches | cover % | core |", "|---|---|---|---|---|---|"]
    tot = [0, 0, 0, 0]
    for name, a in acc.items():
        core = name in CORE
        if core:
            tot = [x + y for x, y in zip(tot, a, strict=True)]
        lines.append(
            f"| {name} | {a[1]} | {a[1] - a[0]} | {a[3]} | "
            f"{pct(a[0] + a[2], a[1] + a[3]):.1f} | {'yes' if core else ''} |"
        )
    total = pct(tot[0] + tot[2], tot[1] + tot[3])
    lines.append(
        f"| **CORE total** | {tot[1]} | {tot[1] - tot[0]} | {tot[3]} | **{total:.1f}** | |"
    )
    print("\n".join(lines))
    if fail_under is not None and total < fail_under:
        print(f"\nCORE coverage {total:.1f}% < required {fail_under}%", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
