"""Benchmark runner: build the corpus in a temp dir, run DriftWarden on each repo, score.

    python -m bench.run [--keep DIR] [--out bench/results] [--ledger-dir DIR]
                        [--predictor pipeline|library] [--repo NAME ...] [--name NAME]
                        [--no-compare-library]

``--predictor pipeline`` (the default; ``scan`` is an old alias) runs the real product:
``driftwarden.pipeline.run_scan`` in offline mode at each corpus repo's HEAD, exactly as
``driftwarden scan --offline`` does, and scores what a user would see. ``predict(repo_path)``
is that seam. ``--predictor library`` runs ``bench.probe_library`` instead (the rule library
called directly; a calibration aid, not the product path).

Pipeline mapping (L-036): one prediction per judged claim with the verdict's own status and
grounding. A claim counts as VIOLATED only when the verdict is VIOLATED *and* VERIFIED; a
*Could not verify* verdict (grounding not VERIFIED, status UNKNOWN), an UNKNOWN, HOLDING or
DRIFTING verdict are all "not VIOLATED". Decisions the pipeline does not judge because of
their status are SKIPPED; an accepted decision with no judged claim has no prediction.

Besides the scorer's result, a pipeline run adds a ``pipeline`` section (S3 shown-findings
check with an independent re-verification of every cited location, Could-not-verify counts,
claims by status, S4 inputs, per-decision differences from the library predictor). Wall-clock
timing is written separately to ``<name>.timing.json`` so ``<name>.json`` and ``<name>.md``
stay byte-identical between runs. By default no network and no API key is used: offline mode, no
provider.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import shutil
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

from bench.build_corpus import REPOS, build_corpus
from bench.score import _fmt, merge_decision, render_markdown, score, write_results

RESULTS_DIR = Path(__file__).resolve().parent / "results"
LEDGER_DIRNAME = ".dw-bench-ledgers"
"""Under the corpus root, next to (never inside) the fixture repos."""

VERDICT_STATUSES = ("HOLDING", "DRIFTING", "VIOLATED", "UNKNOWN")


# --------------------------------------------------------------------------- pipeline seam


def scan_repo(
    repo_path: str | Path,
    ledger_base: str | Path | None = None,
    *,
    mode: str = "offline",
    provider: Any = None,
) -> Any:
    """``run_scan`` on one repo at HEAD, offline unless ``mode="llm"`` and a ``provider``
    are given (L-043). Returns the Report.

    The ledger goes to ``ledger_base`` (default: a sibling directory of the repo) with a
    fixed run id, so nothing is written inside the repository and reruns are identical."""
    from driftwarden.config import load_config
    from driftwarden.grounding.ledger import Ledger
    from driftwarden.pipeline import run_scan

    repo = Path(repo_path)
    base = Path(ledger_base) if ledger_base is not None else repo.parent / LEDGER_DIRNAME
    ledger = Ledger(base / repo.name, run_id=f"bench-{repo.name}")
    if ledger.path.exists():
        ledger.path.unlink()
    return run_scan(repo, config=load_config(repo), mode=mode, provider=provider, ledger=ledger)


def _structured_stats(provider: Any) -> dict[str, Any]:
    stats = getattr(provider, "structured_output_stats", None)
    return stats() if callable(stats) else {}


def llm_provider(
    provider: str = "anthropic", model: str | None = None, base_url: str | None = None
) -> Any:
    """The provider for an llm-mode benchmark run (L-043), built the way ``scan`` builds
    it; the key is read from the provider's usual environment variable. Raises
    ``SystemExit`` when no usable provider can be built: an llm-mode benchmark must
    never fall back to offline and report offline numbers as model numbers."""
    from driftwarden.config import Config
    from driftwarden.llm import get_provider, key_env_name
    from driftwarden.llm.base import ProviderConfigError

    cfg = Config(mode="llm", provider=provider, model=model, base_url=base_url)
    try:
        prov = get_provider(cfg)
        reason = getattr(prov, "reason", "no provider") if prov.offline else None
    except ProviderConfigError as exc:
        reason = str(exc)
    if reason is not None:
        raise SystemExit(
            f"--mode llm needs a usable provider: {reason} "
            f"(set {key_env_name(cfg)}, or --provider openai with --base-url and --model)"
        )
    return prov


LLM_FAILURE_MARKERS = ("LLM structuring failed", "LLM judge failed")
"""Notes the pipeline writes when a model call failed and the rule result was kept."""


def model_failures(report: Any) -> int:
    """How many notes anywhere in a Report JSON record a failed model call. A run with
    any is not a model measurement of those claims: the rule verdict stood in."""
    if isinstance(report, dict):
        n = sum(model_failures(v) for k, v in report.items() if k != "notes")
        notes = report.get("notes")
        if isinstance(notes, list):
            n += sum(
                1 for x in notes if isinstance(x, str) and any(m in x for m in LLM_FAILURE_MARKERS)
            )
            n += sum(model_failures(x) for x in notes if not isinstance(x, str))
        return n
    if isinstance(report, list):
        return sum(model_failures(x) for x in report)
    return 0


def predict(repo_path: str | Path) -> list[dict[str, Any]]:
    """Run DriftWarden (offline mode) on one repo and return scorer predictions."""
    report = scan_repo(repo_path)
    return report_to_predictions(report.model_dump(mode="json"), Path(repo_path).name)


def report_to_predictions(report: dict[str, Any], repo: str) -> list[dict[str, Any]]:
    """Map a Report JSON (``Report.model_dump(mode="json")`` or ``scan --json-out``) to
    scorer predictions.

    Fields read (names as in ``driftwarden.report.model``):

    * ``decisions[]``: ``id``, ``status``, ``judged``. A decision that is not ``accepted``
      is emitted as ``SKIPPED`` (the pipeline lists it and never judges it).
    * ``claims[]``: ``claim.decision_id`` and ``verdict.{status, grounding,
      evidence[].ref.{path, line_start, line_end}}``. One prediction per judged claim; the
      scorer merges the claims of one decision and scores a verdict whose grounding is not
      VERIFIED (*Could not verify*) as UNKNOWN, so it is never a VIOLATED finding.
    * ``undocumented[]``: the verified findings only (``technology``, ``category``,
      ``introducing_commits``, ``grounding``, ``evidence[].ref.{path, line_start}``). The
      pipeline keeps the could-not-verify records in ``could_not_verify``, without a
      technology, so they are simply not reported.
    """
    preds: list[dict[str, Any]] = []
    for d in report.get("decisions", []):
        if d.get("status") != "accepted":
            preds.append(
                {
                    "repo": repo,
                    "decision_id": d["id"],
                    "status": "SKIPPED",
                    "evidence": [],
                    "grounding": "VERIFIED",
                }
            )
    for cr in report.get("claims", []):
        v = cr.get("verdict")
        if not cr.get("judged") or v is None:
            continue
        preds.append(
            {
                "repo": repo,
                "decision_id": cr["claim"]["decision_id"],
                "claim_id": cr["claim"]["id"],
                "status": v["status"],
                "evidence": [
                    {
                        "path": e["ref"]["path"],
                        "line_start": e["ref"]["line_start"],
                        "line_end": e["ref"].get("line_end", e["ref"]["line_start"]),
                    }
                    for e in v.get("evidence", [])
                ],
                "grounding": v.get("grounding", "VERIFIED"),
            }
        )
    for u in report.get("undocumented", []):
        preds.append(
            {
                "repo": repo,
                "kind": "undocumented",
                "technology": u["technology"],
                "category": u.get("category"),
                "introducing_commits": list(u.get("introducing_commits", [])),
                "evidence": [
                    {"path": e["ref"]["path"], "line": e["ref"]["line_start"]}
                    for e in u.get("evidence", [])
                ],
                "grounding": u.get("grounding", "VERIFIED"),
            }
        )
    return preds


# --------------------------------------------------------------------------- S3 / S4 inputs


def _reverify(root: Path, evidence: list[Any], subject: str) -> list[str]:
    """Re-run G2 (and G3 for a dependency) on every cited item, independently of the
    pipeline's own gate. Returns the failure reasons (empty: all verified)."""
    from driftwarden.grounding.verify import verify_dependency, verify_source_quote

    bad: list[str] = []
    for ev in evidence:
        g2 = verify_source_quote(root, ev.ref, check_id="G2", subject=subject)
        if g2.status != "VERIFIED":
            bad.append(f"{ev.ref.path}:{ev.ref.line_start}: {g2.reason}")
        if ev.dependency is not None:
            g3 = verify_dependency(root, ev.dependency, check_id="G3", subject=subject)
            if g3.status != "VERIFIED":
                bad.append(f"{ev.dependency.manifest_path}: {g3.reason}")
    return bad


def pipeline_stats(report: Any, repo_path: str | Path) -> dict[str, Any]:
    """Per-repo S3 / S4 inputs and counts from one Report (deterministic, no timing).

    *Shown findings* are what the report presents as facts a user acts on: every judged
    claim shown as VIOLATED or DRIFTING (not *Could not verify*) and every undocumented
    finding. Each one is counted VERIFIED only if its grounding is VERIFIED **and** every
    location it cites re-verifies here (G2, plus G3 for a manifest entry). Every verdict
    that is *Could not verify* must also appear in ``could_not_verify`` (never dropped)."""
    root = Path(repo_path)
    by_status: Counter[str] = Counter({s: 0 for s in VERDICT_STATUSES})
    cnv_verdicts = 0
    shown = shown_ok = 0
    failures: list[str] = []
    dropped: list[str] = []
    model_rows = model_ok = 0
    cnv_ids = {(i.kind, i.id) for i in report.could_not_verify}
    for cr in report.claims:
        v = cr.verdict
        if not cr.judged or v is None:
            continue
        if v.could_not_verify:
            cnv_verdicts += 1
            by_status["COULD_NOT_VERIFY"] += 1
            if ("verdict", cr.claim.id) not in cnv_ids:
                dropped.append(cr.claim.id)
        else:
            by_status[v.status] += 1
        if v.origin == "llm":  # S4: only citations a model produced, before the gate
            for c in v.checks:
                if c.check_id in ("G2", "G3"):
                    model_rows += 1
                    model_ok += c.status == "VERIFIED"
        if v.could_not_verify or v.status not in ("VIOLATED", "DRIFTING"):
            continue
        shown += 1
        bad = _reverify(root, v.evidence, cr.claim.id)
        if not v.evidence:
            bad.append("no evidence cited")
        if bad:
            failures.append(f"{cr.claim.id}: " + "; ".join(bad))
        else:
            shown_ok += 1
    for rec in report.undocumented:
        if rec.could_not_verify:
            continue
        shown += 1
        bad = _reverify(root, rec.evidence, rec.id)
        if bad:
            failures.append(f"{rec.id}: " + "; ".join(bad))
        else:
            shown_ok += 1
    cnv_kinds = Counter(i.kind for i in report.could_not_verify)
    gs = report.grounding_summary
    return {
        "commit": report.metadata.commit,
        "mode": report.metadata.mode,
        "decisions": report.summary.decisions,
        "decisions_judged": report.summary.decisions_judged,
        "claims_judged": report.summary.claims_judged,
        "claims_by_status": dict(sorted(by_status.items())),
        "could_not_verify": {
            "items": len(report.could_not_verify),
            "verdicts": cnv_verdicts,
            "by_kind": dict(sorted(cnv_kinds.items())),
            "silently_dropped": dropped,
        },
        "undocumented_findings": len(report.undocumented),
        "shown_findings": shown,
        "shown_findings_verified": shown_ok,
        "shown_findings_failures": failures,
        "ledger": {"rows": gs.total, "verified": gs.verified, "pass_rate": gs.pass_rate},
        "model_citation_rows": model_rows,
        "model_citation_verified": model_ok,
        "exit_code": report.summary.exit_code,
    }


def _decision_statuses(preds: list[dict[str, Any]]) -> dict[tuple[str, str], str]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for p in preds:
        if p.get("kind") != "undocumented":
            groups.setdefault((p["repo"], p["decision_id"]), []).append(p)
    return {k: merge_decision(v)[0] for k, v in groups.items()}


def compare_predictions(
    truths: dict[str, dict[str, Any]],
    pipeline: list[dict[str, Any]],
    library: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Decisions whose merged status differs between the pipeline and the library probe."""
    truth = {
        (repo, r["decision_id"]): r["status"]
        for repo, t in truths.items()
        for r in t["records"]
        if r["type"] == "claim"
    }
    a, b = _decision_statuses(pipeline), _decision_statuses(library)
    out = []
    for key in sorted(set(a) | set(b)):
        pa, pb = a.get(key, "NONE"), b.get(key, "NONE")
        if pa != pb:
            out.append(
                {
                    "repo": key[0],
                    "decision_id": key[1],
                    "truth": truth.get(key, "(unlabelled)"),
                    "pipeline": pa,
                    "library": pb,
                }
            )
    return out


def summarise_pipeline(
    per_repo: dict[str, dict[str, Any]], diffs: list[dict[str, Any]] | None
) -> dict[str, Any]:
    tot_status: Counter[str] = Counter()
    for s in per_repo.values():
        tot_status.update(s["claims_by_status"])
    shown = sum(s["shown_findings"] for s in per_repo.values())
    shown_ok = sum(s["shown_findings_verified"] for s in per_repo.values())
    dropped = sum(len(s["could_not_verify"]["silently_dropped"]) for s in per_repo.values())
    m_rows = sum(s["model_citation_rows"] for s in per_repo.values())
    m_ok = sum(s["model_citation_verified"] for s in per_repo.values())
    s3_rate = shown_ok / shown if shown else None
    return {
        "per_repo": per_repo,
        "claims_by_status": dict(sorted(tot_status.items())),
        "could_not_verify_items": sum(s["could_not_verify"]["items"] for s in per_repo.values()),
        "S3": {
            "shown_findings": shown,
            "verified": shown_ok,
            "rate": s3_rate,
            "silently_dropped": dropped,
            "pass": bool(shown and shown_ok == shown and dropped == 0),
            "note": "shown = VIOLATED/DRIFTING verdicts not marked Could not verify, plus "
            "undocumented findings; each cited location re-verified here (G2, G3). S3 needs "
            "100 % and no Could-not-verify verdict missing from the report.",
        },
        "S4_inputs": {
            "model_citation_rows": m_rows,
            "verified": m_ok,
            "pass_rate": m_ok / m_rows if m_rows else None,
            "pass": None,
            "note": "only citations whose verdict origin is llm count; an offline run has "
            "none, so S4 is not measured here (it needs an llm-mode run).",
        },
        "vs_library": diffs,
    }


def render_pipeline_markdown(p: dict[str, Any]) -> str:
    """The pipeline section: a table the README can embed, plus S3 / S4 and diffs."""
    cols = ["HOLDING", "DRIFTING", "VIOLATED", "UNKNOWN", "COULD_NOT_VERIFY"]
    L = [
        f"## Pipeline run (run_scan, {'llm' if p.get('mode') == 'llm' else 'offline'})",
        "",
        "| Repo | Decisions (judged) | " + " | ".join(cols) + " | Could-not-verify items | "
        "Shown findings (verified) | Ledger rows (pass rate) |",
        "|---|---|" + "---|" * len(cols) + "---|---|---|",
    ]
    for repo, s in sorted(p["per_repo"].items()):
        st = s["claims_by_status"]
        L.append(
            f"| {repo} | {s['decisions']} ({s['decisions_judged']}) | "
            + " | ".join(str(st.get(c, 0)) for c in cols)
            + f" | {s['could_not_verify']['items']} | {s['shown_findings']} "
            f"({s['shown_findings_verified']}) | {s['ledger']['rows']} "
            f"({_fmt(s['ledger']['pass_rate'])}) |"
        )
    st = p["claims_by_status"]
    L.append(
        "| **all** | | "
        + " | ".join(str(st.get(c, 0)) for c in cols)
        + f" | {p['could_not_verify_items']} | {p['S3']['shown_findings']} "
        f"({p['S3']['verified']}) | |"
    )
    s3, s4 = p["S3"], p["S4_inputs"]
    llm = p.get("llm")
    if llm is not None and not llm["valid"]:
        L += [
            "",
            f"**INVALID llm-mode run: {llm['failed_model_calls']} model call(s) failed and the "
            "rule result was kept. Do not use the S2 or S4 figures of this run.**",
        ]
    mark = {True: "PASS", False: "FAIL", None: "not measured"}
    L += [
        "",
        f"- S3: {s3['verified']} of {s3['shown_findings']} shown findings VERIFIED "
        f"({_fmt(s3['rate'])}); Could-not-verify verdicts missing from the report: "
        f"{s3['silently_dropped']}. **{mark[s3['pass']]}**.",
        (
            f"- S4 inputs: {s4['model_citation_rows']} citation rows behind llm-origin "
            f"verdicts, {s4['verified']} VERIFIED. The S4 result is the ledger row in the "
            "thresholds table."
            if p.get("mode") == "llm"
            else f"- S4 inputs: {s4['model_citation_rows']} model-origin citation rows "
            f"(offline: none). {mark[s4['pass']]}."
        ),
    ]
    for repo, s in sorted(p["per_repo"].items()):
        for f in s["shown_findings_failures"]:
            L.append(f"  - S3 failure {repo} {f}")
    diffs = p.get("vs_library")
    if diffs is not None:
        L += ["", "### Differences from the library predictor", ""]
        if not diffs:
            L.append("None: every decision gets the same merged status.")
        else:
            L += ["| Repo | Decision | Truth | Pipeline | Library |", "|---|---|---|---|---|"]
            for d in diffs:
                L.append(
                    f"| {d['repo']} | {d['decision_id']} | {d['truth']} | {d['pipeline']} | "
                    f"{d['library']} |"
                )
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- runner


def default_name(predictor: str, mode: str = "offline") -> str:
    if predictor == "library":
        return "latest"
    suffix = "-llm" if mode == "llm" else ""
    return f"{_dt.date.today().isoformat()}-pipeline{suffix}"


def run(
    out_dir: str | Path = RESULTS_DIR,
    *,
    keep: str | Path | None = None,
    ledger_dir: str | Path | None = None,
    predictor: str = "pipeline",
    name: str | None = None,
    repos: list[str] | None = None,
    compare_library: bool = True,
    mode: str = "offline",
    provider: Any = None,
) -> dict[str, Any]:
    if predictor == "scan":
        predictor = "pipeline"
    if predictor not in ("pipeline", "library"):
        raise ValueError(f"unknown predictor {predictor!r}")
    if mode not in ("offline", "llm"):
        raise ValueError(f"unknown mode {mode!r} (expected offline or llm)")
    if mode == "llm" and predictor != "pipeline":
        raise ValueError("mode 'llm' needs the pipeline predictor")
    if mode == "llm" and provider is None:
        raise ValueError("mode 'llm' needs a provider")
    name = name or default_name(predictor, mode)
    ctx = tempfile.TemporaryDirectory(prefix="dw-bench-") if keep is None else None
    root = Path(ctx.name if ctx else keep)  # type: ignore[arg-type]
    try:
        truths = build_corpus(root, repos)
        predictions: list[dict[str, Any]] = []
        per_repo: dict[str, dict[str, Any]] = {}
        timing: dict[str, float] = {}
        library_preds: list[dict[str, Any]] = []
        failed_calls: dict[str, int] = {}
        ledger_base = root / LEDGER_DIRNAME
        if mode == "llm":
            # A run-owned directory, emptied first: with --keep and a narrower --repo an
            # older run's ledgers must not count towards this run's S4.
            ledger_base = ledger_base / "llm-run"
            shutil.rmtree(ledger_base, ignore_errors=True)
        for repo in sorted(truths):
            path = root / repo
            t0 = time.perf_counter()
            if predictor == "library":
                from bench.probe_library import predict_library

                predictions.extend(predict_library(path))
                timing[repo] = time.perf_counter() - t0
                continue
            report = scan_repo(path, ledger_base, mode=mode, provider=provider)
            timing[repo] = time.perf_counter() - t0
            report_json = report.model_dump(mode="json")
            predictions.extend(report_to_predictions(report_json, repo))
            per_repo[repo] = pipeline_stats(report, path)
            if mode == "llm":
                failed_calls[repo] = model_failures(report_json)
            if compare_library:
                from bench.probe_library import predict_library

                library_preds.extend(predict_library(path))
        if mode == "llm" and ledger_dir is None:
            # S4 is counted over the model-origin rows of this run's own ledgers.
            ledger_dir = ledger_base
        res = score(truths, predictions, ledger_dir, meta={"predictor": predictor, "mode": mode})
        if predictor == "pipeline":
            diffs = compare_predictions(truths, predictions, library_preds)
            res["pipeline"] = summarise_pipeline(per_repo, diffs if compare_library else None)
            if mode == "llm":
                res["pipeline"]["mode"] = "llm"
                total_failed = sum(failed_calls.values())
                res["pipeline"]["llm"] = {
                    "failed_model_calls": total_failed,
                    "failed_model_calls_per_repo": dict(sorted(failed_calls.items())),
                    "valid": total_failed == 0,
                    # L-048: how many replies the API held to their schema. The refusal
                    # reasons carry request ids, so they go to the timing file.
                    "structured_output": {
                        k: v
                        for k, v in _structured_stats(provider).items()
                        if k != "refusal_reasons"
                    }
                    or None,
                    "note": "a failed model call leaves the rule result in place, so a run "
                    "with any is not a model measurement; S2 and S4 from it must not be used.",
                }
        md, _ = write_results(res, out_dir, name)
        if "pipeline" in res:
            md.write_text(
                md.read_text(encoding="utf-8") + "\n" + render_pipeline_markdown(res["pipeline"]),
                encoding="utf-8",
            )
        timing_doc = {
            "seconds_per_repo": {k: round(v, 3) for k, v in sorted(timing.items())},
            "seconds_total": round(sum(timing.values()), 3),
            "note": "wall clock, scan only (corpus build excluded); not deterministic, so "
            "kept out of the result JSON",
        }
        if mode == "llm" and _structured_stats(provider).get("refusal_reasons"):
            timing_doc["structured_output_refusal_reasons"] = _structured_stats(provider)[
                "refusal_reasons"
            ]
        (Path(out_dir) / f"{name}.timing.json").write_text(
            json.dumps(timing_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        res["_timing"] = timing_doc  # returned to the caller only, never in <name>.json
        res["_paths"] = {"md": str(md), "json": str(Path(out_dir) / f"{name}.json")}
        return res
    finally:
        if ctx:
            ctx.cleanup()


def render_timing(t: dict[str, Any]) -> str:
    L = ["## Timing (wall clock, not part of the deterministic result)", ""]
    L += ["| Repo | Seconds |", "|---|---|"]
    for repo, s in t["seconds_per_repo"].items():
        L.append(f"| {repo} | {s:.2f} |")
    L.append(f"| **total** | {t['seconds_total']:.2f} |")
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(RESULTS_DIR))
    ap.add_argument("--keep", help="build the corpus here and keep it")
    ap.add_argument("--ledger-dir", help="directory holding grounding-ledger *.jsonl files")
    ap.add_argument("--predictor", choices=["pipeline", "scan", "library"], default="pipeline")
    ap.add_argument("--name", help="result file stem (default <date>-pipeline / latest)")
    ap.add_argument("--repo", action="append", choices=REPOS, help="only this repo (repeatable)")
    ap.add_argument(
        "--no-compare-library",
        action="store_true",
        help="pipeline only: skip the per-decision comparison with the library predictor",
    )
    ap.add_argument(
        "--mode",
        choices=["offline", "llm"],
        default="offline",
        help="offline (default: no provider, no network) or llm (needs a provider key; "
        "measures S2 with the model and S4 over this run's model citations)",
    )
    ap.add_argument("--provider", choices=["anthropic", "openai"], default="anthropic")
    ap.add_argument("--model", help="llm mode: model id (default: the provider default)")
    ap.add_argument("--base-url", help="llm mode: provider base URL")
    a = ap.parse_args(argv)
    if a.mode == "llm" and a.predictor == "library":
        ap.error("--mode llm needs --predictor pipeline")
    provider = llm_provider(a.provider, a.model, a.base_url) if a.mode == "llm" else None
    res = run(
        a.out,
        keep=a.keep,
        ledger_dir=a.ledger_dir,
        predictor=a.predictor,
        name=a.name,
        repos=a.repo,
        compare_library=not a.no_compare_library,
        mode=a.mode,
        provider=provider,
    )
    sys.stdout.write(render_markdown(res))
    if "pipeline" in res:
        sys.stdout.write("\n" + render_pipeline_markdown(res["pipeline"]))
    sys.stdout.write("\n" + render_timing(res["_timing"]))
    print(f"\nwrote {res['_paths']['md']} and {res['_paths']['json']}")
    llm = res.get("pipeline", {}).get("llm")
    if llm is not None and not llm["valid"]:
        print(
            f"error: {llm['failed_model_calls']} model call(s) failed; this is not a valid "
            "llm-mode measurement",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    raise SystemExit(main())
