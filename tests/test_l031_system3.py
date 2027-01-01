# ruff: noqa: E501
"""L-031 system test 3 (v3 held-out): realistic ADR paragraphs -> own seeded repo -> offline pipeline.

Run the full report with: python tests/test_l031_system3.py out.json

L-046: the same set in llm mode (needs a provider key; the pytest tests stay offline):
python tests/test_l031_system3.py out.json --mode llm [--provider anthropic] [--model ID]
Each claim is then judged the way ``driftwarden scan`` judges it in llm mode (3 runs and
a vote). A run in which any model call failed exits 1 and its numbers must not be used:
the rule result stood in for the model there. A decision with a failed call is first judged
again from the start (up to 3 times in all); the result lists every repeat.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@e.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@e.invalid",
}

# tech id -> (python module, pypi dist, category)
TECH = {
    "postgresql": ("psycopg2", "psycopg2-binary", "datastore"),
    "mysql": ("pymysql", "pymysql", "datastore"),
    "mongodb": ("pymongo", "pymongo", "datastore"),
    "cassandra": ("cassandra", "cassandra-driver", "datastore"),
    "sqlite": ("sqlite3", None, "datastore"),
    "redis": ("redis", "redis", "cache"),
    "memcached": ("pymemcache", "pymemcache", "cache"),
    "kafka": ("kafka", "kafka-python", "queue"),
    "rabbitmq": ("pika", "pika", "queue"),
    "nats": ("nats", "nats-py", "queue"),
    "celery": ("celery", "celery", "queue"),
    "requests": ("requests", "requests", "http-client"),
    "httpx": ("httpx", "httpx", "http-client"),
    "aiohttp": ("aiohttp", "aiohttp", "http-client"),
    "django": ("django", "django", "web-framework"),
    "flask": ("flask", "flask", "web-framework"),
    "fastapi": ("fastapi", "fastapi", "web-framework"),
    "sqlalchemy": ("sqlalchemy", "sqlalchemy", "orm"),
    "peewee": ("peewee", "peewee", "orm"),
    "structlog": ("structlog", "structlog", "logging"),
    "loguru": ("loguru", "loguru", "logging"),
    "aws-sdk": ("boto3", "boto3", "cloud-sdk"),
    "gcp-sdk": ("google.cloud.storage", "google-cloud-storage", "cloud-sdk"),
    "elasticsearch": ("elasticsearch", "elasticsearch", "search"),
    "stripe": ("stripe", "stripe", "vendor-sdk"),
    "twilio": ("twilio", "twilio", "vendor-sdk"),
    "sendgrid": ("sendgrid", "sendgrid", "vendor-sdk"),
    "sentry": ("sentry_sdk", "sentry-sdk", "vendor-sdk"),
    "datadog": ("ddtrace", "ddtrace", "vendor-sdk"),
    "openai": ("openai", "openai", "vendor-sdk"),
    "anthropic": ("anthropic", "anthropic", "vendor-sdk"),
}
ALIAS = {
    "pymongo": "mongodb",
    "psycopg2": "postgresql",
    "pymysql": "mysql",
    "motor": "mongodb",
    "boto3": "aws-sdk",
    "boto": "aws-sdk",
    "pymemcache": "memcached",
    "pika": "rabbitmq",
}
UNCAT_MOD = {
    "s3": "boto3",
    "kubernetes": "kubernetes",
    "terraform": None,
    "graphql": "graphql",
    "lambda": "boto3",
    "grpc": "grpc",
    "docker": "docker",
}
SIBLINGS = {c: [t for t, v in TECH.items() if v[2] == c] for c in {v[2] for v in TECH.values()}}


class Unconstructible(Exception):
    """The catalog has no second technology in the category, so no violating repo exists."""


def alt_of(cat: str, tech: str) -> str:
    alts = [x for x in SIBLINGS[cat] if x != tech]
    if not alts:
        raise Unconstructible(f"no alternative to {tech} in {cat}")
    return alts[0]


def tid(x: str) -> str:
    x = x.strip().lower()
    return ALIAS.get(x, x)


def imp(t: str) -> str:
    return (
        f"import {TECH[t][0]}\n"
        if t in TECH
        else f"import {UNCAT_MOD.get(t.split(':')[-1]) or 'os'}\n"
    )


def req(ts) -> str:
    return "".join(f"{TECH[t][1]}\n" for t in ts if t in TECH and TECH[t][1]) or "# none\n"


def seed(truth: str, violating: bool) -> dict[str, str]:
    """Files for the repo of one positive."""
    t, _, rest = truth.partition(":")
    files = {"app/__init__.py": "", "app/util.py": "import json\nimport os\n"}
    used: list[str] = []
    if t == "F":
        terms = [tid(x) for x in rest.split(",")]
        if terms[0].startswith("x:"):
            if violating:
                files["app/main.py"] = imp(terms[0])
        else:
            if violating:
                used = terms
            else:
                cats = {TECH[x][2] for x in terms}
                used = (
                    [next(x for x in SIBLINGS["vendor-sdk"] if x not in terms)]
                    if "vendor-sdk" not in cats
                    else ["fastapi"]
                )
            files["app/main.py"] = "".join(imp(x) for x in used)
    elif t == "O":
        cat, _, tech = rest.partition(":")
        sib = alt_of(cat, tech)
        used = [tech, sib] if violating else [tech]
        files["app/main.py"] = "".join(imp(x) for x in used)
    elif t == "B":
        tech, _, d = rest.partition("@")
        tech = tid(tech)
        files[f"{d}/client.py"] = imp(tech)
        if violating:
            files["app/handlers.py"] = imp(tech)
            used = [tech]
        else:
            files["app/handlers.py"] = "import json\n"
            used = [tech]
    elif t == "R":
        tech = tid(rest)
        cat = TECH[tech][2]
        sib = alt_of(cat, tech)
        used = [sib] if violating else [tech]
        files["app/main.py"] = "".join(imp(x) for x in used)
    files["requirements.txt"] = req(used)
    return files


def neg_fixtures() -> dict[str, dict[str, str]]:
    fx = {"all": all_mods_repo()}
    for k in (0, 1):
        techs = [m[k] for m in SIBLINGS.values() if len(m) > k]
        body = "".join(imp(t) for t in techs)
        files = {"requirements.txt": req(techs)}
        for d in ("app", "adapters", "infra", "storage", "gateways", "persistence", "integrations"):
            files[f"{d}/mod.py"] = body
        fx[f"member{k}"] = files
    return fx


def all_mods_repo() -> dict[str, str]:
    files = {"requirements.txt": req(list(TECH))}
    body = "".join(imp(t) for t in TECH)
    for d in (
        "app",
        "adapters",
        "infra",
        "storage",
        "gateways",
        "persistence",
        "integrations",
        "billing",
        "cache",
        "messaging",
    ):
        files[f"{d}/mod.py"] = body
    return files


STYLES = ["madr", "nygard", "madr2"]
CONTEXT = [
    "We reviewed how the system has evolved and what the on-call experience has been.",
    "The topic came up repeatedly in design reviews over the last two quarters.",
    "Several people raised this in the retrospective and asked for it to be written down.",
]


def adr_text(i: int, body: str, section: str = "decision") -> str:
    st = STYLES[i % 3]
    ctx = CONTEXT[i % 3]
    dec, cons = (
        "## Decision\n\n" + body + "\n\n",
        "## Consequences\n\nTo be reviewed in a year.\n",
    )
    if section == "context":
        return f"# {i}. Record {i}\n\nStatus: Accepted\n\n## Context\n\n{body}\n\n## Decision\n\nWe record the context above for reference and take no action.\n"
    if section == "consequences":
        return f"# {i}. Record {i}\n\nStatus: Accepted\n\n## Context\n\n{ctx}\n\n## Decision\n\nWe go ahead as described in the consequences.\n\n## Consequences\n\n{body}\n"
    if st == "madr":
        return f"# {i}. Record {i}\n\n* Status: accepted\n* Date: 2024-03-0{1 + i % 9}\n\n## Context and Problem Statement\n\n{ctx}\n\n## Decision Outcome\n\n{body}\n\n{cons}"
    if st == "nygard":
        return f"# {i}. Record {i}\n\nDate: 2024-03-0{1 + i % 9}\n\n## Status\n\nAccepted\n\n## Context\n\n{ctx}\n\n{dec}{cons}"
    return f"# ADR-{i:04d}: Record {i}\n\n## Status\n\nAccepted\n\n## Context\n\n{ctx}\n\n{dec}"


def mkrepo(root: Path, name: str, files: dict[str, str]) -> Path:
    repo = root / name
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
    return repo


def norm(x) -> str:
    return re.sub(r"[`*_]", "", str(x)).strip().lower().rstrip("/")


KIND = {"F": "forbid", "O": "only", "B": "boundary", "R": "require"}
KEY = {"F": "forbid", "O": "only", "B": "target", "R": "require"}


def claim_matches(claim, truth: str) -> bool:
    return rule_matches(claim.kind, claim.rule, truth)


def canon_terms(terms) -> set[str]:
    """Canonical technology-id set for a list of claim terms; unresolvable terms stay as their
    normalised text (so they can never equal a truth id)."""
    from driftwarden.judge.catalog import resolve

    out: set[str] = set()
    for x in terms if isinstance(terms, list) else [terms]:
        r = resolve(str(x))
        if r and r.technologies:
            out |= {t.id for t in r.technologies}
        else:
            out.add(norm(x))
    return out


def canon_truth(tok: str) -> set[str]:
    from driftwarden.judge.catalog import resolve

    if tok.startswith("x:"):
        return {tok[2:]}
    r = resolve(tok)
    return {t.id for t in r.technologies} if r and r.technologies else {tid(tok)}


def norm_path(x) -> str:
    x = norm(x)
    x = re.sub(r"^the\s+", "", x)
    x = re.sub(r"\s+(package|layer|directory|folder|module)$", "", x)
    return x.rstrip("/")


def rule_matches(kind: str, rule: dict, truth: str) -> bool:
    t, _, rest = truth.partition(":")
    if kind != KIND[t]:
        return False
    if t == "F":
        want_toks = rest.split(",")
    elif t == "O":
        want_toks = [rest.split(":")[1]]
    elif t == "B":
        want_toks = [rest.partition("@")[0]]
    else:
        want_toks = [rest]
    want: set[str] = set()
    for w in want_toks:
        want |= canon_truth(w)
    if canon_terms(rule.get(KEY[t], [])) != want:
        return False
    if t == "B":
        got = [norm_path(x) for x in rule.get("allowed_in", [])]
        if got != [norm_path(rest.partition("@")[2])]:
            return False
    return True


def rescore(res: dict) -> dict:
    for r in res["rows"]:
        if r["kind"] == "pos":
            for x in r["viol"]:
                x["match"] = rule_matches(x["kind"], x["rule"], r["truth"])
    return res


LLM_DECISION_ATTEMPTS = 3
"""llm mode: how many times one decision is judged from the start when a model call in it
failed (L-046). Repeats are counted and listed in the result."""

LLM_FAILURE_MARKERS = ("LLM structuring failed", "LLM judge failed")
"""Notes the pipeline writes when a model call failed and the rule result was kept
(the same markers ``bench.run`` counts)."""


def _failed_notes(notes) -> list[str]:
    return [str(n)[:300] for n in notes if any(m in str(n) for m in LLM_FAILURE_MARKERS)]


def evaluate(
    tmp: str | None = None,
    only: tuple[int, int] | None = None,
    log=None,
    *,
    mode: str = "offline",
    provider=None,
) -> dict:
    """``mode="llm"`` needs ``provider`` (L-046): the model proposes claims next to the
    rules and judges what the rules cannot decide, 3 runs and a vote per claim, as in
    ``pipeline.run_scan``. The result then has an ``llm`` section; ``valid`` is False
    when any model call failed."""
    import l031_sys3_data as D
    from driftwarden.claims.structure import structure_decision
    from driftwarden.discover.adr import scan_adrs
    from driftwarden.judge.consistency import ConsistencyRunner
    from driftwarden.judge.judge import Judge, judge_claims

    if mode not in ("offline", "llm"):
        raise ValueError(f"mode must be offline or llm, got {mode!r}")
    if mode == "llm" and (provider is None or provider.offline):
        raise ValueError("mode 'llm' needs a non-offline provider")
    root = Path(tmp or tempfile.mkdtemp(prefix="l031s3_"))
    out = []
    llm = {
        "failed_model_calls": 0,
        "claims_from_model": 0,
        "model_claims_refused": 0,
        "decisions_repeated": 0,
    }
    failures: list[dict] = []  # which decision, and the provider's reason
    recovered: list[dict] = []  # failed calls of attempts that were repeated

    def failed(repo: Path, path: str, reasons: list[str]) -> None:
        llm["failed_model_calls"] += len(reasons)
        failures.extend({"repo": repo.name, "adr": path, "reason": r} for r in reasons)

    def llm_decision(repo: Path, d, runner):
        """One decision in llm mode: claims, voted verdicts, the reasons of any failed
        model call, and the claim counts."""
        cs = structure_decision(d, str(repo), mode="llm", provider=provider)
        reasons = _failed_notes(cs.notes)
        vs = runner().run_all(list(cs.claims)) if cs.claims else []
        for v in vs:
            votes = v.consistency.votes if v.consistency is not None else []
            reasons += _failed_notes(v.notes) or [
                f"LLM judge failed: {vote.error}"[:300] for vote in votes if vote.error
            ]
        counts = (
            sum(1 for c in cs.claims if c.origin == "llm"),
            sum(1 for u in cs.unverified if u.origin == "llm"),
        )
        return cs, vs, reasons, counts

    def pipeline(repo: Path):
        scan = scan_adrs(str(repo))
        res = []
        made: list = []

        def runner():  # one snapshot per repository
            if not made:
                made.append(ConsistencyRunner(Judge(str(repo), mode="llm", provider=provider)))
            return made[0]

        for d in scan.decisions:
            if mode == "offline":
                cs = structure_decision(d, str(repo), mode="offline")
                vs = judge_claims(str(repo), list(cs.claims), mode="offline") if cs.claims else []
            else:
                # A decision with a failed model call is judged again from the start, as a
                # user would run the scan again: up to LLM_DECISION_ATTEMPTS times. Only a
                # decision that still has a failed call after that makes the run not valid.
                for attempt in range(1, LLM_DECISION_ATTEMPTS + 1):
                    cs, vs, reasons, counts = llm_decision(repo, d, runner)
                    if not reasons:
                        break
                    if attempt < LLM_DECISION_ATTEMPTS:
                        llm["decisions_repeated"] += 1
                        recovered.extend(
                            {
                                "repo": repo.name,
                                "adr": d.source.path,
                                "attempt": attempt,
                                "reason": r,
                            }
                            for r in reasons
                        )
                failed(repo, d.source.path, reasons)
                llm["claims_from_model"] += counts[0]
                llm["model_claims_refused"] += counts[1]
            for c, v in zip(cs.claims, vs, strict=True):
                res.append((d.source.path, c, v))
        return res

    pos = D.POS if only is None else D.POS[only[0] : only[1]]
    for n, (fam, truth, text, tag) in enumerate(pos, start=1 if only is None else only[0] + 1):
        row = {"i": n, "kind": "pos", "fam": fam, "truth": truth, "tag": tag, "text": text}
        try:
            seed(truth, True)
        except Unconstructible:
            row["tag"] = "nosibling"
            row.update(viol=[], clean=[])
            out.append(row)
            continue
        for label, violating in (("viol", True), ("clean", False)):
            files = seed(truth, violating)
            files[f"docs/adr/{n:04d}-record.md"] = adr_text(n, text)
            repo = mkrepo(root, f"p{n:04d}_{label}", files)
            rs = pipeline(repo)
            row[label] = [
                {
                    "kind": c.kind,
                    "rule": c.rule,
                    "status": v.status,
                    "match": claim_matches(c, truth),
                    "origin": c.origin,
                    "verdict_origin": v.origin,
                    "why": (getattr(v, "rationale", "") or "")[:300],
                }
                for _, c, v in rs
            ]
            row[label + "_n"] = len(rs)
        out.append(row)
        if log:
            log(n)
    # negatives: run against several fixtures. "all" has every technology everywhere (bogus forbid /
    # only / boundary claims -> VIOLATED). "firstN"/"secondN" keep exactly one member per category and
    # OMIT the rest (a bogus require of an omitted technology -> VIOLATED).
    if only is None:
        by: dict = defaultdict(list)
        meta = {}
        docs = {}
        for j, (bucket, text) in enumerate(D.NEG, start=1):
            sec = {"history": "context", "example": "context", "consequence": "consequences"}.get(
                bucket, "decision"
            )
            p = f"docs/adr/{j:04d}-neg.md"
            docs[p] = adr_text(1000 + j, text, sec)
            meta[p] = (j, bucket, text)
        for name, files in neg_fixtures().items():
            repo = mkrepo(root, "neg_" + name, {**files, **docs})
            for path, c, v in pipeline(repo):
                by[path].append((name, c, v))
        for p, (j, bucket, text) in meta.items():
            out.append(
                {
                    "i": 5000 + j,
                    "kind": "neg",
                    "fam": bucket,
                    "truth": "",
                    "tag": "",
                    "text": text,
                    "viol": [
                        {
                            "kind": c.kind,
                            "rule": c.rule,
                            "status": v.status,
                            "match": False,
                            "origin": c.origin,
                            "verdict_origin": v.origin,
                            "fixture": name,
                            "why": (getattr(v, "rationale", "") or "")[:300],
                        }
                        for name, c, v in by.get(p, [])
                    ],
                    "clean": [],
                }
            )
    res = {"rows": out, "repo": str(root), "mode": mode}
    if mode == "llm":
        res["llm"] = {
            **llm,
            "failures": failures,
            "failures_before_repeat": recovered,
            "valid": llm["failed_model_calls"] == 0,
            "note": "a failed model call leaves the rule result in place, so a run with any "
            "is not a model measurement and its numbers must not be used.",
        }
    return res


def pct(a, b):
    return round(100 * a / b, 1) if b else None


def summarise(res: dict, skip_tags=(), skip_fams=()) -> dict:
    fam = defaultdict(lambda: defaultdict(int))
    sev1 = []
    excluded = 0
    for r in res["rows"]:
        if r["tag"] == "nosibling":
            excluded += 1
            continue
        if r["tag"] in skip_tags or r["fam"] in skip_fams:
            continue
        f = fam[r["fam"] if r["kind"] == "pos" else "neg:" + r["fam"]]
        if r["kind"] == "pos":
            f["pos"] += 1
            if any(x["match"] for x in r["viol"]):
                f["claim_tp"] += 1
            if any(x["match"] and x["status"] == "VIOLATED" for x in r["viol"]):
                f["viol_tp"] += 1
            for x in r["viol"]:
                if x["status"] == "VIOLATED" and not x["match"]:
                    f["fp_wrong_claim"] += 1
                    sev1.append(
                        (
                            r["i"],
                            "wrong claim VIOLATED on violating repo",
                            x["kind"],
                            x["rule"],
                            r["text"],
                        )
                    )
            f["clean"] += 1
            for x in r["clean"]:
                if x["status"] == "VIOLATED":
                    f["fp_clean"] += 1
                    sev1.append((r["i"], "VIOLATED on clean repo", x["kind"], x["rule"], r["text"]))
        else:
            f["neg"] += 1
            for x in r["viol"]:
                f["neg_claims"] += 1
                if x["status"] == "VIOLATED":
                    f["fp_neg"] += 1
                    sev1.append(
                        (r["i"], "VIOLATED from non-claim", x["kind"], x["rule"], r["text"])
                    )
    tot = defaultdict(int)
    for _k, f in fam.items():
        for kk, v in f.items():
            tot[kk] += v
    return {
        "fam": {k: dict(v) for k, v in fam.items()},
        "tot": dict(tot),
        "sev1": sev1,
        "excluded_nosibling": excluded,
    }


def ratios(t: dict) -> dict:
    tp = t.get("viol_tp", 0)
    fp = t.get("fp_wrong_claim", 0) + t.get("fp_clean", 0) + t.get("fp_neg", 0)
    return {
        "recall": pct(tp, t.get("pos", 0)),
        "precision": pct(tp, tp + fp),
        "claim_recall": pct(t.get("claim_tp", 0), t.get("pos", 0)),
        "fp": fp,
    }


def report(res: dict) -> str:
    lines = [f"mode={res.get('mode', 'offline')}"]
    if "llm" in res:
        shown = {k: v for k, v in res["llm"].items() if not k.startswith("failures")}
        lines.append(f"llm: {shown}")
        lines += [
            f"  repeated: {f['repo']} {f['adr']} attempt {f['attempt']}: {f['reason']}"
            for f in res["llm"].get("failures_before_repeat", [])
        ]
        lines += [
            f"  failed: {f['repo']} {f['adr']}: {f['reason']}" for f in res["llm"]["failures"]
        ]
        if not res["llm"]["valid"]:
            lines.append("NOT a valid llm-mode measurement: do not use the numbers below.")
    for title, kw in (
        ("ALL", {}),
        ("EXCL uncat+call-verb-free", {"skip_tags": ("uncat",)}),
        (
            "EXCL uncat, alt, otherteam negs",
            {"skip_tags": ("uncat",), "skip_fams": ("alt", "otherteam")},
        ),
    ):
        s = summarise(res, **kw)
        lines.append(f"== {title} (excluded as unconstructible: {s['excluded_nosibling']})")
        for k, f in sorted(s["fam"].items()):
            if k.startswith("neg:"):
                lines.append(
                    f"  {k}: negs={f.get('neg')} claims={f.get('neg_claims', 0)} VIOLATED_fp={f.get('fp_neg', 0)}"
                )
            else:
                lines.append(f"  {k}: {dict(f)} {ratios(f)}")
        lines.append(f"  TOTAL {s['tot']} {ratios(s['tot'])}")
    return "\n".join(lines)


def test_data_shape():
    import l031_sys3_data as D

    assert len(D.POS) >= 250 and len(D.NEG) >= 150


def test_system3_s2():
    """Measures S2 on held-out v3. Sev-1 (confidently wrong VIOLATED) must be zero; the S2 numbers are reported."""
    res = evaluate()
    s = summarise(res)
    r = ratios(s["tot"])
    print(report(res))
    assert not s["sev1"], s["sev1"]
    if r["recall"] < 85 or (r["precision"] or 0) < 90:
        import pytest

        pytest.xfail(f"S2 not met on v3: {r}")


def main(argv: list[str] | None = None) -> int:
    import argparse
    import time

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", help="result JSON file")
    ap.add_argument("--mode", choices=["offline", "llm"], default="offline")
    ap.add_argument("--provider", choices=["anthropic", "openai"], default="anthropic")
    ap.add_argument("--model", help="llm mode: model id (default: the provider default)")
    ap.add_argument("--base-url", help="llm mode: provider base URL")
    ap.add_argument(
        "--only",
        nargs=2,
        type=int,
        metavar=("FROM", "TO"),
        help="positives FROM..TO only (0-based slice), no negatives; for a quick look, "
        "not a measurement",
    )
    a = ap.parse_args(argv)
    provider = None
    if a.mode == "llm":
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from bench.run import llm_provider

        # Exits when there is no usable key: never a silent offline run.
        provider = llm_provider(a.provider, a.model, a.base_url)
    t0 = time.time()
    res = evaluate(
        only=tuple(a.only) if a.only else None,
        log=lambda n: print(n, round(time.time() - t0), flush=True) if n % 25 == 0 else None,
        mode=a.mode,
        provider=provider,
    )
    res["summary"] = {"tot": summarise(res)["tot"], "ratios": ratios(summarise(res)["tot"])}
    res["sev1"] = summarise(res)["sev1"]
    if provider is not None:
        res["llm"]["model"] = getattr(provider, "model", None)
        # L-048: whether the API held replies to the schema, and if it refused, why.
        res["llm"]["structured_output"] = getattr(provider, "structured_output", None)
        res["llm"]["structured_output_refused"] = getattr(
            provider, "structured_output_refused", None
        )
        res["llm"]["cost"] = provider.cost_log.totals()
    Path(a.out).write_text(json.dumps(res, default=str, indent=1))
    print(report(res))
    print(f"sev1 (confidently wrong VIOLATED): {len(res['sev1'])}")
    if "llm" in res and not res["llm"]["valid"]:
        print(
            f"error: {res['llm']['failed_model_calls']} model call(s) failed; this is not a "
            "valid llm-mode measurement",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
