# ruff: noqa: E501
"""Harness for the L-031 system test v2: sentence -> own ADR -> scan_adrs -> structure_decision (rules+G1) -> judge, offline.

Violating repo: every catalog module imported in every directory (so every correct claim is VIOLATED).
Clean repos (one per distinct truth label): code that satisfies exactly that rule, so the correct
claim is HOLDING; any VIOLATED verdict there is a false VIOLATED.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import l031_sys2_data as D  # noqa: E402

ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@e.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@e.invalid",
}
WRAP = ["decision", "bullet", "numbered", "preamble"]
ALLDIRS = D.DIRS_OK + D.DIRS_OTHER


def wrap(i: int, s: str) -> str:
    w = WRAP[i % len(WRAP)]
    body = s[2:] if s.startswith("- ") else s
    head = f"# {i}. Rule {i}\n\nDate: 2024-01-01\n\n## Status\n\nAccepted\n\n"
    if w == "decision":
        return (
            head
            + f"## Context\n\nWe reviewed the options.\n\n## Decision\n\n{s}\n\n## Consequences\n\nNone.\n"
        )
    if w == "bullet":
        return head + f"## Decision\n\n- {body}\n\n## Consequences\n\nNone.\n"
    if w == "numbered":
        return (
            head + f"## Decision\n\n1. {body}\n2. Review in a year.\n\n## Consequences\n\nNone.\n"
        )
    return (
        head
        + f"## Decision\n\nAfter a long discussion with the platform group, the following applies. {s}\n\n## Consequences\n\nNone.\n"
    )


def code_files(mods_by_dir: dict[str, list[str]], reqs: list[str]) -> dict[str, str]:
    files = {"requirements.txt": "".join(D.PIP[m] + "\n" for m in reqs)}
    for d, ms in mods_by_dir.items():
        files[f"{d}/mod.py"] = "".join(f"import {m}\n" for m in ms) or "pass\n"
    return files


def violating_code() -> dict[str, str]:
    return code_files({d: D.MODS for d in ALLDIRS}, D.MODS)


def clean_code(truth: str) -> dict[str, str]:
    t, _, rest = truth.partition(":")
    if t == "F":
        m = D.TECH[rest][0]
        mods = [x for x in D.MODS if x != m]
        return code_files({d: mods for d in ALLDIRS}, mods)
    if t == "O":
        m = D.TECH[rest][0]
        cat = D.CAT[m]
        mods = [
            x for x in D.MODS if x == m or (D.CAT.get(x) != cat and x not in D.RELATED.get(cat, []))
        ]
        return code_files({d: mods for d in ALLDIRS}, mods)
    term, _, z = rest.partition("@")
    z = z.rstrip("/")
    m = D.TECH[term][0]
    without = [x for x in D.MODS if x != m]
    return code_files({d: (D.MODS if d == z else without) for d in ALLDIRS}, D.MODS)


def norm(x) -> str:
    x = re.sub(r"[`*_]", "", str(x)).strip().lower().rstrip("/")
    x = re.sub(r"\s+(dependency|dependencies|library|client|package|sdk)$", "", x)
    return D.ALIAS.get(x, x)


def norm_dir(x) -> str:
    x = re.sub(r"[`*]", "", str(x)).strip().lower().rstrip("/")
    x = re.sub(r"^the\s+", "", x)
    x = re.sub(r"\s+(package|layer|directory|folder|module)$", "", x)
    return x.rstrip("/")


def matches(claim, truth: str) -> bool:
    t, _, rest = truth.partition(":")
    if t == "F":
        return claim.kind == "forbid" and {norm(x) for x in claim.rule["forbid"]} == {norm(rest)}
    if t == "O":
        return claim.kind == "only" and [norm(x) for x in claim.rule["only"]] == [norm(rest)]
    term, _, d = rest.partition("@")
    return (
        claim.kind == "boundary"
        and [norm(x) for x in claim.rule["target"]] == [norm(term)]
        and [norm_dir(x) for x in claim.rule.get("allowed_in", [])] == [norm_dir(d)]
    )


BASE = {
    "forbid": {"forbid", "action"},
    "only": {"only", "category"},
    "boundary": {"target", "allowed_in", "action", "via"},
}


def extra_keys(claim) -> set[str]:
    return set(claim.rule) - BASE.get(claim.kind, set())


def run_repo(
    root: Path, code: dict[str, str], adrs: dict[int, tuple[str, str, str, str]]
) -> list[dict]:
    """adrs: i -> (kind, fam, sentence, truth). Returns one record per ADR."""
    from driftwarden.claims.structure import structure_decision
    from driftwarden.discover.adr import scan_adrs
    from driftwarden.judge.judge import judge_claims

    root.mkdir(parents=True)
    files = dict(code)
    for i, (_k, _f, s, _t) in adrs.items():
        files[f"docs/adr/{i:04d}-r.md"] = wrap(i, s)
    for rel, c in files.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(c)
    for a in (
        ["init", "-q", "-b", "main"],
        ["add", "-A"],
        ["-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"],
    ):
        subprocess.run(["git", *a], cwd=root, env=ENV, check=True, capture_output=True)
    scan = scan_adrs(str(root))
    recs, allc = {}, []
    for d in scan.decisions:
        i = int(Path(d.source.path).name[:4])
        cs = structure_decision(d, str(root), mode="offline")
        recs[i] = {"claims": list(cs.claims)}
        allc += list(cs.claims)
    vs = judge_claims(str(root), allc, mode="offline") if allc else []
    vmap = {c.id + "|" + c.decision_id: v for c, v in zip(allc, vs, strict=True)}
    out = []
    for i, (kind, fam, s, truth) in adrs.items():
        res = []
        for c in recs.get(i, {"claims": []})["claims"]:
            v = vmap.get(c.id + "|" + c.decision_id)
            res.append(
                {
                    "kind": c.kind,
                    "rule": c.rule,
                    "status": v.status if v else None,
                    "match": matches(c, truth) if kind == "pos" else False,
                    "extra": sorted(extra_keys(c)),
                }
            )
        out.append({"i": i, "kind": kind, "fam": fam, "s": s, "truth": truth, "res": res})
    return out


def evaluate(tmp: str | None = None) -> dict:
    root = Path(tmp or tempfile.mkdtemp(prefix="l031s2"))
    rows = [("pos", f, s, t) for f, s, t in D.POS] + [("neg", f, s, "") for f, s in D.NEG]
    adrs = {i: r for i, r in enumerate(rows, start=1)}
    viol = run_repo(root / "violating", violating_code(), adrs)
    groups: dict[str, dict[int, tuple]] = defaultdict(dict)
    for i, r in adrs.items():
        if r[0] == "pos":
            groups[r[3]][i] = r
    clean = []
    for n, (truth, sub) in enumerate(sorted(groups.items())):
        clean += run_repo(root / f"clean{n}", clean_code(truth), sub)
    return {"viol": viol, "clean": clean}


def summarise(res: dict) -> dict:
    fam = defaultdict(lambda: defaultdict(int))
    for r in res["viol"]:
        f = fam[r["fam"]]
        if r["kind"] == "pos":
            f["pos"] += 1
            if any(x["match"] for x in r["res"]):
                f["claim_tp"] += 1
            if any(x["match"] and x["status"] == "VIOLATED" for x in r["res"]):
                f["viol_tp"] += 1
            for x in r["res"]:
                if not x["match"] and x["status"] == "VIOLATED":
                    f["wrong_viol"] += 1
        else:
            f["neg"] += 1
            for x in r["res"]:
                if x["extra"]:
                    f["scoped"] += 1
                else:
                    f["leak"] += 1
                    if x["status"] == "VIOLATED":
                        f["leak_viol"] += 1
    for r in res["clean"]:
        f = fam[r["fam"]]
        f["clean_n"] += 1
        if any(x["match"] and x["status"] == "HOLDING" for x in r["res"]):
            f["clean_hold_tp"] += 1
        if any(x["status"] == "VIOLATED" for x in r["res"]):
            f["clean_false_viol"] += 1
    tot = defaultdict(int)
    for f in fam.values():
        for k, v in f.items():
            tot[k] += v
    return {"fam": {k: dict(v) for k, v in fam.items()}, "tot": dict(tot)}


def ratios(t: dict) -> dict:
    v_tp = t.get("viol_tp", 0)
    v_all = v_tp + t.get("wrong_viol", 0) + t.get("leak_viol", 0) + t.get("clean_false_viol", 0)
    return {
        "recall_viol": v_tp / max(1, t.get("pos", 0)),
        "prec_viol": v_tp / max(1, v_all),
        "prec_viol_no_clean": v_tp / max(1, v_tp + t.get("wrong_viol", 0) + t.get("leak_viol", 0)),
        "recall_claim": t.get("claim_tp", 0) / max(1, t.get("pos", 0)),
        "clean_false_viol_rate": t.get("clean_false_viol", 0) / max(1, t.get("clean_n", 0)),
    }


def sev1(res: dict) -> list[tuple[str, str, str]]:
    out = []
    for r in res["viol"]:
        for x in r["res"]:
            if x["status"] == "VIOLATED" and not x["match"]:
                why = (
                    "leak"
                    if r["kind"] == "neg" and not x["extra"]
                    else "scoped-neg"
                    if r["kind"] == "neg"
                    else "wrong-claim"
                )
                out.append((why, r["s"], f"{x['kind']} {x['rule']}"))
    for r in res["clean"]:
        for x in r["res"]:
            if x["status"] == "VIOLATED":
                out.append(("clean-false-violated", r["s"], f"{x['kind']} {x['rule']}"))
    return out


if __name__ == "__main__":
    import json
    import time

    t0 = time.time()
    res = evaluate()
    print("elapsed", round(time.time() - t0, 1))
    Path(sys.argv[1]).write_text(json.dumps(res, default=str, indent=1))
    sm = summarise(res)
    for f, t in sorted(sm["fam"].items()):
        print(f, dict(t), {k: round(v, 3) for k, v in ratios(t).items()})
    print("TOTAL", sm["tot"], {k: round(v, 3) for k, v in ratios(sm["tot"]).items()})
