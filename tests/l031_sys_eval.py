# ruff: noqa: E501
"""Evaluation harness for the L-031 system test: sentence -> ADR -> rules -> G1 -> judge, on a seeded repo."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import l031_sys_data as D  # noqa: E402

ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@e.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@e.invalid",
}

SEED = {
    "requirements.txt": "boto3\nrequests\nhttpx\ndjango\nflask\nfastapi\nsqlalchemy\npeewee\nredis\npymemcache\nkafka-python\npika\ncelery\npymongo\npsycopg2\npymysql\ncassandra-driver\nelasticsearch\nstripe\nopenai\nstructlog\nloguru\n",
}
MODS = [
    "boto3",
    "requests",
    "httpx",
    "django",
    "flask",
    "fastapi",
    "sqlalchemy",
    "peewee",
    "redis",
    "pymemcache",
    "kafka",
    "pika",
    "celery",
    "pymongo",
    "psycopg2",
    "pymysql",
    "cassandra",
    "elasticsearch",
    "stripe",
    "openai",
    "structlog",
    "loguru",
]
for d in ("app", "adapters", "infra", "storage", "gateways"):
    SEED[f"{d}/mod.py"] = "".join(f"import {m}\n" for m in MODS)

WRAP = ["decision", "bullet", "preamble", "consequences", "context", "numbered"]


FORCE = os.environ.get("L031_WRAP")


def wrap(i: int, s: str, force: str | None = None) -> tuple[str, str]:
    w = force or FORCE or WRAP[i % len(WRAP)]
    body = s[2:] if s.startswith("- ") else s
    head = f"# {i}. Rule {i}\n\nDate: 2024-01-01\n\n## Status\n\nAccepted\n\n"
    if w == "decision":
        return (
            w,
            head
            + f"## Context\n\nWe reviewed the options.\n\n## Decision\n\n{s}\n\n## Consequences\n\nNone.\n",
        )
    if w == "bullet":
        return w, head + f"## Decision\n\n- {body}\n\n## Consequences\n\nNone.\n"
    if w == "preamble":
        return (
            w,
            head
            + f"## Decision\n\nAfter a long discussion with the platform group, the following applies. {s}\n\n## Consequences\n\nNone.\n",
        )
    if w == "consequences":
        return (
            w,
            head + f"## Decision\n\nSee the consequences section.\n\n## Consequences\n\n- {body}\n",
        )
    if w == "context":
        return w, head + f"## Context\n\n{s}\n\n## Decision\n\nSee the context section.\n"
    return w, head + f"## Decision\n\n1. {body}\n2. Review in a year.\n\n## Consequences\n\nNone.\n"


def norm(x) -> str:
    return re.sub(r"[`*_]", "", str(x)).strip().lower().rstrip("/")


def norm_dir(x) -> str:
    x = norm(x)
    x = re.sub(r"^the\s+", "", x)
    x = re.sub(r"\s+(package|layer|directory|folder|module)$", "", x)
    return x.rstrip("/")


BASE_KEYS = {
    "forbid": {"forbid", "action"},
    "only": {"only", "category"},
    "boundary": {"target", "allowed_in", "action", "via"},
}


def matches(claim, truth: str) -> bool:
    t, _, rest = truth.partition(":")
    if t == "F":
        return claim.kind == "forbid" and {norm(x) for x in claim.rule["forbid"]} == {
            norm(x) for x in rest.split(",")
        }
    if t == "O":
        return claim.kind == "only" and [norm(x) for x in claim.rule["only"]] == [norm(rest)]
    term, _, d = rest.partition("@")
    return (
        claim.kind == "boundary"
        and [norm(x) for x in claim.rule["target"]] == [norm(term)]
        and [norm_dir(x) for x in claim.rule.get("allowed_in", [])] == [norm_dir(d)]
    )


def extra_keys(claim) -> set[str]:
    return set(claim.rule) - BASE_KEYS.get(claim.kind, set())


def evaluate(tmp: str | None = None, with_judge: bool = True, force: str | None = None) -> dict:
    from driftwarden.claims.structure import structure_decision
    from driftwarden.discover.adr import scan_adrs
    from driftwarden.grounding.verify import verify_source_quote
    from driftwarden.judge.judge import judge_claims

    rows = [("pos", f, s, t) for f, s, t in D.POS] + [("neg", f, s, "") for f, s in D.NEG]
    root = Path(tmp or tempfile.mkdtemp(prefix="l031sys"))
    repo = root / "repo"
    files = dict(SEED)
    meta = {}
    for i, (kind, fam, s, truth) in enumerate(rows, start=1):
        w, text = wrap(i, s, force)
        p = f"docs/adr/{i:04d}-r.md"
        files[p] = text
        meta[p] = (i, kind, fam, s, truth, w)
    repo.mkdir(parents=True)
    for rel, c in files.items():
        f = repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(c)
    for a in (
        ["init", "-q", "-b", "main"],
        ["add", "-A"],
        ["-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"],
    ):
        subprocess.run(["git", *a], cwd=repo, env=ENV, check=True, capture_output=True)
    scan = scan_adrs(str(repo))
    out = []
    allclaims = []
    for d in scan.decisions:
        i, kind, fam, s, truth, w = meta[d.source.path]
        cs = structure_decision(d, str(repo), mode="offline")
        for c in cs.claims:
            g = verify_source_quote(str(repo), c.source).status
            allclaims.append((c, d, g))
        out.append(
            {
                "i": i,
                "kind": kind,
                "fam": fam,
                "s": s,
                "truth": truth,
                "w": w,
                "claims": [c for c in cs.claims],
                "unverified": len(cs.unverified),
            }
        )
    {o["i"]: o for o in out}
    verdicts = {}
    if with_judge and allclaims:
        vs = judge_claims(str(repo), [c for c, _, _ in allclaims], mode="offline")
        for (c, _d, _g), v in zip(allclaims, vs, strict=True):
            verdicts[c.id + "|" + c.decision_id] = v
    for o in out:
        o["res"] = []
        for c in o["claims"]:
            v = verdicts.get(c.id + "|" + c.decision_id)
            o["res"].append(
                {
                    "kind": c.kind,
                    "rule": c.rule,
                    "status": v.status if v else None,
                    "match": matches(c, o["truth"]) if o["kind"] == "pos" else False,
                    "extra": sorted(extra_keys(c)),
                }
            )
        del o["claims"]
    return {"rows": out, "repo": str(repo)}


def summarise(res: dict, exclude_wrappers: tuple[str, ...] = ()) -> dict:
    rows = [r for r in res["rows"] if r["w"] not in exclude_wrappers]
    fam = defaultdict(lambda: defaultdict(int))
    for r in rows:
        f = fam[r["fam"]]
        if r["kind"] == "pos":
            f["pos"] += 1
            ok = [x for x in r["res"] if x["match"]]
            if ok:
                f["claim_tp"] += 1
            if any(x["match"] and x["status"] == "VIOLATED" for x in r["res"]):
                f["viol_tp"] += 1
            for x in r["res"]:
                if not x["match"]:
                    f["wrong"] += 1
                    if x["status"] == "VIOLATED":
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
    tot = defaultdict(int)
    for f in fam.values():
        for k, v in f.items():
            tot[k] += v
    return {"fam": {k: dict(v) for k, v in fam.items()}, "tot": dict(tot)}


def ratios(t: dict) -> dict:
    v_tp = t.get("viol_tp", 0)
    v_all = v_tp + t.get("wrong_viol", 0) + t.get("leak_viol", 0)
    c_tp = t.get("claim_tp", 0)
    c_all = c_tp + t.get("wrong", 0) + t.get("leak", 0)
    return {
        "recall_viol": v_tp / max(1, t.get("pos", 0)),
        "prec_viol": v_tp / max(1, v_all),
        "recall_claim": c_tp / max(1, t.get("pos", 0)),
        "prec_claim": c_tp / max(1, c_all),
    }


if __name__ == "__main__":
    import json
    import time

    t0 = time.time()
    res = evaluate()
    print("elapsed", round(time.time() - t0, 1))
    Path(sys.argv[1]).write_text(json.dumps(res, default=str, indent=1))
    for ex in ((), ("context", "consequences")):
        sm = summarise(res, ex)
        print("EXCLUDING", ex)
        for f, t in sorted(sm["fam"].items()):
            print(f, dict(t), {k: round(v, 3) for k, v in ratios(t).items()})
        print("TOTAL", sm["tot"], {k: round(v, 3) for k, v in ratios(sm["tot"]).items()})
