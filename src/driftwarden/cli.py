"""DriftWarden command-line interface."""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
import unicodedata
from enum import Enum
from pathlib import Path, PurePath

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from driftwarden import __version__, git
from driftwarden.config import ConfigError, load_config
from driftwarden.discover.adr import scan_adrs
from driftwarden.grounding.ledger import Ledger
from driftwarden.llm import get_provider
from driftwarden.models import WORKTREE
from driftwarden.outdir import make_self_ignored, symlink_problem
from driftwarden.pipeline import run_scan
from driftwarden.report import (
    EXTENSIONS,
    HTML_UNAVAILABLE,
    RENDERERS,
    RendererUnavailable,
    render_json,
    renderer_available,
)
from driftwarden.report.markdown import (
    NO_LINKS,
    artifact_link,
    github_blob_base,
    render_pr_comment,
)
from driftwarden.report.model import REPORT_SCHEMA_VERSION, Report, rule_text
from driftwarden.report.view import build_view, disclosure_notes, regate, view_stats

app = typer.Typer(
    name="driftwarden",
    help="Keep your codebase honest to its own architecture decisions.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console(soft_wrap=True)
err = Console(stderr=True, soft_wrap=True)

VALID_FORMATS = ("json", "md", "sarif", "html")


class Mode(str, Enum):
    auto = "auto"
    offline = "offline"
    llm = "llm"


def _parse_formats(value: str | None) -> list[str]:
    if not value:
        return []
    fmts = [f.strip().lower() for f in value.split(",") if f.strip()]
    bad = [f for f in fmts if f not in VALID_FORMATS]
    if bad:
        raise typer.BadParameter(
            f"unknown format(s): {', '.join(bad)}; choose from {', '.join(VALID_FORMATS)}"
        )
    return list(dict.fromkeys(fmts))  # de-duplicated, in the order given


def _require_renderers(fmts: list[str]) -> None:
    """Exit 2 before any work when a requested format is not in this build (html, L-013)."""
    for f in fmts:
        if not renderer_available(f):
            err.print(f"[red]error:[/red] {safe(HTML_UNAVAILABLE if f == 'html' else f)}")
            raise typer.Exit(2)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _link_base(root: Path | None, out_dir: Path) -> str:
    """Relative POSIX path from ``out_dir`` to the repo root, so the Markdown report's ADR
    links resolve from where the file is written; plain text when the root is unknown."""
    if root is None:
        return NO_LINKS
    try:
        rel = os.path.relpath(root.resolve(), out_dir.resolve())
    except ValueError:  # different drives (Windows)
        return NO_LINKS
    return PurePath(rel).as_posix()


def _write_reports(
    report: Report, fmts: list[str], out_dir: Path, *, repo_root: Path | None = None
) -> list[Path]:
    """Render each format and write ``out_dir/driftwarden.<ext>``; exit 2 on failure."""
    written: list[Path] = []
    for f in fmts:
        target = out_dir / f"driftwarden.{EXTENSIONS[f]}"
        try:
            if f in ("md", "html"):  # both link ADR lines relative to the output dir
                text = RENDERERS[f](report, link_base=_link_base(repo_root, out_dir))
            else:
                text = RENDERERS[f](report)
        except RendererUnavailable as exc:
            err.print(f"[red]error:[/red] {safe(exc)}")
            raise typer.Exit(2) from exc
        try:
            _atomic_write(target, text)
        except OSError as exc:
            err.print(f"[red]error:[/red] cannot write {safe(target)}: {safe(exc)}")
            raise typer.Exit(2) from exc
        written.append(target)
        console.print(f"Wrote {safe(f)}: {safe(target)}", highlight=False, soft_wrap=True)
    return written


DEFAULT_OUT_DIR = ".driftwarden"


class LedgerLocationError(Exception):
    """No writable directory for the grounding ledger."""


def _writable(base: Path) -> bool:
    """Create ``base/logs/grounding`` and prove a file can be written there."""
    try:
        target = base / "logs" / "grounding"
        target.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target, prefix=".probe-"):
            pass
        return True
    except OSError:
        return False


def _fallback_dirs(root: Path) -> list[Path]:
    """Per-repo ledger dirs outside the repo: user cache dir, then the temp dir."""
    tag = f"{root.name or 'repo'}-{hashlib.sha256(str(root).encode()).hexdigest()[:10]}"
    cache = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    user = os.environ.get("USER") or str(os.getuid() if hasattr(os, "getuid") else "user")
    return [
        Path(cache) / "driftwarden" / tag,
        Path(tempfile.gettempdir()) / f"driftwarden-{user}" / tag,
    ]


def _default_out(root: Path) -> Path:
    """``<repo>/.driftwarden``, self-ignored so a scan never dirties the scanned repo.

    D-004: when that directory cannot be written, fall back to a per-repo dir in the
    user cache or temp dir (with a warning). A failed ``.gitignore`` write alone is
    only a warning. Raises LedgerLocationError when nothing is writable.
    """
    base = root / DEFAULT_OUT_DIR
    created = not os.path.lexists(base)
    if _writable(base):
        # L-039 N3: the .gitignore goes only into a directory this run created.
        exc = make_self_ignored(base, created=created)
        if exc is not None:
            err.print(
                f"[yellow]warning:[/yellow] could not write {safe(str(base / '.gitignore'))}: "
                f"{safe(exc.strerror or str(exc))}; the ledger may show in git status"
            )
        return base
    for alt in _fallback_dirs(root):
        if _writable(alt):
            err.print(
                f"[yellow]warning:[/yellow] cannot write {safe(str(base))}; "
                f"writing the grounding ledger to {safe(str(alt))} instead (use --out DIR)",
                highlight=False,
            )
            return alt
    raise LedgerLocationError(str(base))


def _refuse_symlinked_output(root: Path | None, target: Path) -> None:
    """Exit 2 when ``target`` is reached through a symlink in (or into) the
    repository (L-039 N3): a committed ``.driftwarden -> src`` link must not make
    a scan write report files and a ``.gitignore`` into tracked source."""
    if root is None:
        return
    problem = symlink_problem(root, target)
    if problem is not None:
        err.print(
            f"[red]error:[/red] refusing to write run output to {safe(str(target))}: "
            f"{safe(problem)}. Remove the link or pass --out DIR (a real directory).",
            highlight=False,
        )
        raise typer.Exit(2)


@app.command()
def version() -> None:
    """Print the DriftWarden version."""
    console.print(f"driftwarden {__version__}")


def _version_flag(value: bool) -> None:
    if value:
        version()
        raise typer.Exit(0)


@app.callback()
def main(
    _version: bool = typer.Option(
        False,
        "--version",
        callback=_version_flag,
        is_eager=True,
        help="Print the DriftWarden version and exit (same as `driftwarden version`).",
    ),
) -> None:
    """Keep your codebase honest to its own architecture decisions."""


def _print_config_error(exc: Exception, prefix: str = "config error:") -> None:
    """A config error over several lines (pydantic lists one problem per line): each
    line printed through ``safe`` on its own, so the user sees real line breaks, not
    ``\\u000a`` escapes (black-box S3-3), and no line can drive the terminal."""
    lines = str(exc).split("\n")
    err.print(f"[red]{safe(prefix)}[/red] {safe(lines[0])}", highlight=False)
    for line in lines[1:]:
        err.print(f"  {safe(line)}", highlight=False)


def _resolve_provider(requested: str, cfg, root: Path) -> tuple[str, object | None]:
    """(mode, provider) for the scan. auto: llm when a provider key (or a local
    OpenAI-compatible base_url) is configured, else offline; a provider that fails to
    initialise falls back to offline with a warning. llm: a failure exits 2."""
    if requested == "offline":
        return "offline", None
    try:
        provider = get_provider(cfg.model_copy(update={"mode": requested}), root)
    except Exception as exc:  # noqa: BLE001 - any init failure: fallback or exit 2
        if requested == "llm":
            err.print(f"[red]error:[/red] LLM provider failed to initialise: {safe(str(exc))}")
            raise typer.Exit(2) from exc
        err.print(
            f"[yellow]warning:[/yellow] LLM provider failed to initialise "
            f"({safe(str(exc))}); falling back to offline mode",
            highlight=False,
        )
        return "offline", None
    if provider.offline:
        reason = getattr(provider, "reason", "offline mode")
        err.print(f"[dim]auto mode: {safe(reason)}[/dim]", highlight=False)
        return "offline", None
    return "llm", provider


def _loc(path: str, a: int, b: int, commit: str) -> str:
    sha = "worktree" if commit == WORKTREE else commit[:7]
    lines = f"{a}" if a == b else f"{a}-{b}"
    return f"{path}:{lines}@{sha}"


def safe(value: object) -> str:
    """THE output helper (L-028 D3): every repo-, user- or OS-derived value the CLI prints
    goes through here. ``terminal_safe`` first (ESC, OSC-8, C1, bidi and other control /
    format characters, and newlines, become visible ``\\uXXXX``, so one value is one inert
    line), then rich ``escape`` (so ``[...]`` is never markup). ``tests/test_l028_pipeline``
    checks with an AST walk that no f-string value printed by this module bypasses it."""
    return escape(terminal_safe(str(value), multiline=False))


def terminal_safe(text: str, *, multiline: bool = True) -> str:
    """``text`` with every control, format or separator character replaced by a visible
    ``\\uXXXX`` escape, so it cannot drive the terminal. ``multiline`` keeps newline and tab
    (for a whole document such as a draft); otherwise they are escaped too."""
    out = []
    keep = "\n\t" if multiline else ""
    for ch in text:
        if ch in keep:
            out.append(ch)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") or ch == "\x7f":
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


_FAILURE_NOTE = re.compile(
    r"\b(failed|error|could not read|cannot read|could not be parsed)\b", re.IGNORECASE
)


def is_failure_note(note: str) -> bool:
    """A report note that records a failure (LLM provider / claim extraction / judge,
    unreadable ADR): printed as a warning as well as in the Notes section."""
    return bool(_FAILURE_NOTE.search(note))


def _detail(ev) -> str:
    """An evidence item's detail without its leading ``path:line`` (already shown)."""
    head, _, rest = ev.detail.partition(" ")
    return rest if rest and head.startswith(f"{ev.ref.path}:") else ev.detail


def _print_timeline(report: Report) -> None:
    """The drift timeline from the verified view: a commit only for rows that passed G4
    and the report check; every other row says why its first commit is not known."""
    rows = build_view(report).timeline
    if not rows:
        return
    console.print(
        f"Drift timeline ({safe(len(rows))}), first violating commit per VIOLATED claim (G4)"
    )
    for t in rows:
        if t.known:
            line = f"  {safe(t.claim_id)}  {safe(t.text)}"
            if t.subject:
                line += f"  {safe(t.subject)}"
            console.print(line, highlight=False)
        else:
            console.print(
                f"  {safe(t.claim_id)}  [red]Could not verify[/red] {safe(t.text)}",
                highlight=False,
            )


def _print_report(report: Report) -> None:
    by = report.summary.by_status
    judged = [c for c in report.claims if c.judged and c.verdict is not None]
    console.print(
        f"Verdicts ({len(judged)} judged of {report.summary.claims} claim(s)): "
        + ", ".join(f"{by.get(s, 0)} {s}" for s in ("VIOLATED", "DRIFTING", "HOLDING", "UNKNOWN")),
        highlight=False,
    )
    colour = {"VIOLATED": "red", "DRIFTING": "yellow", "HOLDING": "green", "UNKNOWN": "dim"}
    for status in ("VIOLATED", "DRIFTING", "HOLDING", "UNKNOWN"):
        group = report.verdicts(status)  # VERIFIED only; failures are listed below
        if not group:
            continue
        console.print(
            f"[{colour[status]}]{status}[/{colour[status]}] ({len(group)}), grounding VERIFIED"
        )
        for cr in group:
            c, v = cr.claim, cr.verdict
            assert v is not None
            src = c.source
            console.print(
                f"  {safe(c.id)}  {safe(rule_text(c))}  "
                f"{safe(_loc(src.path, src.line_start, src.line_end, src.commit))}",
                highlight=False,
            )
            console.print(f"    {safe(v.rationale)}", highlight=False)
            for ev in v.evidence:
                r = ev.ref
                console.print(
                    f"    evidence  {safe(_loc(r.path, r.line_start, r.line_end, r.commit))}"
                    f"  {safe(_detail(ev))}",
                    highlight=False,
                )
            for note in disclosure_notes(v.notes):  # L-040 (F-3)
                console.print(f"    note  {safe(note)}", highlight=False)
    _print_timeline(report)
    skipped = [c for c in report.claims if not c.judged]
    for cr in skipped:
        console.print(
            f"[dim]not judged {safe(cr.id)}: {safe(cr.not_judged_reason or '')}[/dim]",
            highlight=False,
        )
    for item in report.could_not_verify:
        check = f" [{item.check_id}]" if item.check_id else ""
        reason = "; ".join(item.reasons)
        console.print(
            f"[red]Could not verify[/red] {safe(item.kind)} {safe(item.id)}{safe(check)}: "
            f"{safe(reason)}",
            highlight=False,
        )
    for rec in report.undocumented:
        first = rec.introducing_commits[0][:7] if rec.introducing_commits else "?"
        console.print(
            f"[yellow]Undocumented[/yellow] {safe(rec.id)}: {safe(rec.title)} "
            f"(introduced {safe(first)})",
            highlight=False,
        )
        for link in rec.violates:
            s = link.source
            console.print(
                f"    goes against  {safe(link.claim_id)} ({safe(link.status)})  "
                f"{safe(_loc(s.path, s.line_start, s.line_end, s.commit))}",
                highlight=False,
            )
        for ev in rec.evidence:
            r = ev.ref
            console.print(
                f"    evidence  {safe(_loc(r.path, r.line_start, r.line_end, r.commit))}"
                f"  {safe(_detail(ev))}",
                highlight=False,
            )
    for d in report.drafts:
        console.print(
            f"Draft ADR for {safe(d.record_id)}: {safe(d.title)} -> suggested path "
            f"{safe(d.path or '?')} (shown only, not written)",
            highlight=False,
        )
        # The verified markdown, as inert text: never parsed as rich markup, and any
        # control / format character (ANSI escapes included) shown as a visible escape.
        console.print(
            Panel(Text(terminal_safe(d.markdown or "")), title=safe(d.path or d.record_id)),
            highlight=False,
            soft_wrap=False,
        )
    if report.notes:
        console.print(f"Notes ({len(report.notes)}):", highlight=False)
        for note in report.notes:
            console.print(f"  - {safe(note)}", highlight=False)
            if is_failure_note(note):
                # A provider / extraction failure must be visible, not only in --json-out.
                err.print(f"[yellow]warning:[/yellow] {safe(note)}", highlight=False)
    _print_skipped_files(report)
    gs = report.grounding_summary
    parts = []
    for cid, cs in gs.by_check.items():
        if cs.total:
            parts.append(f"{cid} {cs.verified}/{cs.total}")
        else:
            parts.append(f"{cid} n/a")
    rate = f"{gs.pass_rate:.1%}" if gs.pass_rate is not None else "n/a"
    console.print(
        f"Grounding (all checks): {gs.verified}/{gs.total} VERIFIED, pass rate {rate} "
        f"[{', '.join(parts)}]",
        highlight=False,
    )
    s = report.summary
    drift = f"{s.drift_score:.1%}" if s.drift_score is not None else "n/a"
    gap = (
        f"evidence incomplete ({len(report.skipped_files)} file(s) not read, no claim is HOLDING), "
        if report.skipped_files
        else ""
    )
    console.print(
        f"Summary: drift score {drift} (decided claims not HOLDING), {s.unknown} UNKNOWN, "
        f"{safe(gap)}{s.could_not_verify} unverified item(s), {s.undocumented} undocumented "
        f"decision(s), {s.drafts} draft(s); exit code {s.exit_code}",
        highlight=False,
    )


SKIPPED_SHOWN = 20


def _print_skipped_files(report: Report) -> None:
    """L-037: files not read are part of the result, not only a JSON note."""
    files = report.skipped_files
    if not files:
        return
    console.print(
        f"[yellow]Evidence incomplete[/yellow]: {safe(len(files))} file(s) not read; every claim "
        "that would be HOLDING is UNKNOWN instead",
        highlight=False,
    )
    for f in files[:SKIPPED_SHOWN]:
        console.print(f"  not read  {safe(f.path)}: {safe(f.reason)}", highlight=False)
    if len(files) > SKIPPED_SHOWN:
        console.print(
            f"  ... and {safe(len(files) - SKIPPED_SHOWN)} more file(s) not read (list capped "
            f"at {safe(SKIPPED_SHOWN)}; all are in the JSON report)",
            highlight=False,
        )


@app.command()
def scan(
    path: Path = typer.Argument(Path("."), help="Repository to scan."),
    mode: Mode = typer.Option(
        Mode.auto,
        "--mode",
        help="auto (llm if a provider key is configured, else offline) | offline | llm",
    ),
    format: str = typer.Option(
        "",
        "--format",
        help="Comma list of report files to write: json,md,sarif,html. Each goes to "
        "OUT/driftwarden.<ext> (html needs the HTML report, L-013).",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        help="Output directory for --format files and the grounding ledger "
        "(OUT/logs/grounding). Default: <repo>/.driftwarden (self-ignored).",
    ),
    config: Path | None = typer.Option(None, "--config", help="Config file to use."),
    json_out: Path | None = typer.Option(
        None, "--json-out", help="Write the full Report as JSON to this file."
    ),
    draft_adrs: bool = typer.Option(
        False,
        "--draft-adrs",
        help="Draft MADR files for undocumented decisions (shown, never written to the repo).",
    ),
    base: str | None = typer.Option(
        None,
        "--base",
        help="PR mode: the base commit or ref (e.g. the PR's base SHA). Every claim is still "
        "judged; findings are tagged by whether `git diff BASE...HEAD` touches them.",
    ),
) -> None:
    """Scan a repository against its architecture decisions.

    PR mode (--base): judges exactly what a full scan judges (a change can never hide a
    violation) and tags each finding "in this change" or "present before this change".

    Exit codes:
    0 = no VIOLATED claim and no G1 grounding mismatch;
    1 = at least one VERIFIED VIOLATED claim;
    2 = usage or config error (including --mode llm with no usable provider);
    3 = G1 grounding mismatch (an ADR decision or claim quote not found at its
    cited lines). When both 1 and 3 apply, the exit code is 3.
    """
    fmts = _parse_formats(format)
    _require_renderers(fmts)
    if not path.exists():
        err.print(f"[red]error:[/red] path does not exist: {safe(path)}")
        raise typer.Exit(2)
    # Config errors are reported first (D-002): a broken config is a usage error the
    # user must see even when the path is also not a git repository.
    git_error: git.GitError | None = None
    try:
        root = git.repo_root(path)
    except git.GitError as exc:
        git_error = exc
        root = path if path.is_dir() else path.parent
    try:
        cfg = load_config(root, config)
    except ConfigError as exc:
        _print_config_error(exc)
        raise typer.Exit(2) from exc
    if not path.is_dir():  # black-box S3-11: never silently scan the enclosing repo
        err.print(
            f"[red]error:[/red] path is not a directory: {safe(path)} "
            "(scan takes the repository directory)"
        )
        raise typer.Exit(2)
    if out is not None and out.exists() and not out.is_dir():  # black-box S3-2
        err.print(f"[red]error:[/red] --out is not a directory: {safe(str(out))}")
        raise typer.Exit(2)
    if git_error is not None:
        err.print(f"[red]error:[/red] {safe(git_error)}")
        raise typer.Exit(2) from git_error

    changed: list[str] | None = None
    if base is not None:
        try:
            changed = git.changed_paths(root, base, "HEAD")
        except git.GitError as exc:
            err.print(f"[red]error:[/red] --base: {safe(str(exc))}")
            raise typer.Exit(2) from exc

    requested = cfg.mode if mode is Mode.auto else mode.value
    resolved, provider = _resolve_provider(requested, cfg, root)

    console.print(f"driftwarden {__version__} - scan {safe(root)}")
    console.print(
        f"mode={resolved} formats={','.join(fmts) or '(none)'} "
        f"config={safe(cfg.source or 'defaults')}",
        highlight=False,
    )
    if changed is not None:
        console.print(
            f"PR mode: {safe(len(changed))} changed path(s) since {safe(base)}", highlight=False
        )

    result = scan_adrs(root, cfg)
    if result.head is None:
        console.print("[yellow]note:[/yellow] repository has no commits; reading working tree")
    for rel, msg in result.errors:
        err.print(f"[yellow]warning:[/yellow] could not read {safe(rel)}: {safe(msg)}")
    for rel, note in result.skipped:
        console.print(f"[yellow]skipped[/yellow] {safe(rel)}: {safe(note)}", highlight=False)

    _refuse_symlinked_output(root, out if out is not None else root / DEFAULT_OUT_DIR)
    if out is not None:
        if not _writable(out):
            err.print(f"[red]error:[/red] cannot write ledger to {safe(str(out))}; use --out DIR")
            raise typer.Exit(2)
        ledger_base = out
    else:
        try:
            ledger_base = _default_out(root)
        except LedgerLocationError as exc:
            err.print(f"[red]error:[/red] cannot write ledger to {safe(str(exc))}; use --out DIR")
            raise typer.Exit(2) from exc
    ledger = Ledger(ledger_base)
    try:
        report = run_scan(
            root,
            config=cfg,
            mode=resolved,
            provider=provider,  # type: ignore[arg-type]
            ledger=ledger,
            draft_adrs=draft_adrs,
            changed_paths=changed,
            adrs=result,
        )
    except git.GitError as exc:
        err.print(f"[red]error:[/red] {safe(str(exc))}")
        raise typer.Exit(2) from exc

    decisions = report.decisions
    table = Table(title=f"Decisions ({len(decisions)})", show_lines=False)
    for col in ("id", "title", "status", "format", "lines", "grounding"):
        table.add_column(col, overflow="fold")
    for dec in decisions:
        src = dec.source
        commit = "worktree" if src.commit == WORKTREE else src.commit[:7]
        lines = f"{src.path}:{src.line_start}-{src.line_end}@{commit}"
        g = "[green]VERIFIED[/green]" if dec.g1.status == "VERIFIED" else "[red]MISMATCH[/red]"
        table.add_row(
            safe(dec.id), safe(dec.title), safe(dec.status), safe(dec.format), safe(lines), g
        )
    console.print(table)
    for dec in decisions:
        if not dec.judged and dec.g1.status == "VERIFIED":
            console.print(
                f"[dim]not judged {safe(dec.id)}: {safe(dec.not_judged_reason or '')}[/dim]",
                highlight=False,
            )

    g1_ok = sum(1 for d in decisions if d.g1.status == "VERIFIED")
    if decisions:
        console.print(
            f"Decisions (G1): {g1_ok}/{len(decisions)} VERIFIED, "
            f"pass rate {g1_ok / len(decisions):.1%}.",
            highlight=False,
        )
    elif result.skipped:
        console.print(
            f"No decisions to verify ({len(result.skipped)} empty ADR file(s) skipped). "
            "Grounding (G1): nothing to verify (pass rate n/a).",
            highlight=False,
        )
    else:
        console.print("No ADRs found. Grounding (G1): nothing to verify (pass rate n/a).")

    _print_report(report)
    ledger.write_summary()
    console.print(f"Ledger: {safe(ledger.path)}", highlight=False, soft_wrap=True)

    if json_out is not None:
        try:
            _atomic_write(json_out, render_json(report))
        except OSError as exc:
            err.print(f"[red]error:[/red] cannot write {safe(str(json_out))}: {safe(str(exc))}")
            raise typer.Exit(2) from exc
        console.print(f"Report JSON: {safe(json_out)}", highlight=False, soft_wrap=True)
    if fmts:
        _write_reports(report, fmts, ledger_base, repo_root=root)
    raise typer.Exit(report.summary.exit_code)


def _git_root(path: Path) -> Path | None:
    try:
        return git.repo_root(path)
    except (git.GitError, OSError):
        return None


def _default_repo(report: Report) -> Path | None:
    """The current directory, when it is a git root that holds every ADR file the report
    cites; otherwise None (Markdown locations are then plain text)."""
    cwd = Path.cwd()
    try:
        root = git.repo_root(cwd)
    except git.GitError:
        return None
    if root.resolve() != cwd.resolve():
        return None
    paths = {d.source.path for d in report.decisions}
    if not paths or not all((root / p).is_file() for p in paths):
        return None
    return root


def reverify_timeline(report: Report, repo: Path, config: Path | None = None) -> Report:
    """``report`` with every VERIFIED timeline entry re-checked by G4 against ``repo``
    (``verify_first_violation``, the scan-time verifier) under ``config`` (the scan's
    config file; default: the repository's own config, as ``scan`` without --config). An
    entry that fails becomes UNKNOWN / MISMATCH, and ``regate`` then lists it under Could
    not verify. A config other than the scan's can only demote an entry, never confirm
    a forged one."""
    from driftwarden.grounding.verify import verify_first_violation
    from driftwarden.timeline.bisect import apply_grounding

    root = git.repo_root(repo)
    cfg = load_config(root, config)  # the scan's config when given (--config)
    claims = {c.claim.id: c.claim for c in report.claims}
    out = []
    for e in report.timeline:
        claim = claims.get(e.claim_id)
        if e.grounding == "VERIFIED" and claim is not None:
            results = verify_first_violation(root, e, claim, cfg, head=e.head)
            bad = [r for r in results if r.status != "VERIFIED"]
            if bad:
                e = apply_grounding(e.model_copy(update={"checks": []}), bad)
        out.append(e)
    return report.model_copy(update={"timeline": out})


def _load_gated(
    report_json: Path,
    *,
    reverify: bool = False,
    repo: Path | None = None,
    config: Path | None = None,
) -> Report:
    """Read a saved Report JSON and re-gate it once (``view.regate``); exit 2 when it
    cannot be read, is not a Report, or is from a newer schema. With ``reverify`` the
    VERIFIED timeline entries are first re-checked against ``repo`` (``reverify_timeline``)."""
    try:
        raw = report_json.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        err.print(f"[red]error:[/red] cannot read {safe(report_json)}: {safe(exc)}")
        raise typer.Exit(2) from exc
    try:
        report = Report.model_validate_json(raw)
    except ValueError as exc:
        first = str(exc).splitlines()[0] if str(exc) else "invalid"
        err.print(
            f"[red]error:[/red] {safe(report_json)} is not a DriftWarden Report JSON: {safe(first)}"
        )
        raise typer.Exit(2) from exc
    if report.metadata.schema_version > REPORT_SCHEMA_VERSION:
        err.print(
            f"[red]error:[/red] report schema version {safe(report.metadata.schema_version)} "
            f"is newer than this build supports ({safe(REPORT_SCHEMA_VERSION)}); "
            "upgrade driftwarden"
        )
        raise typer.Exit(2)
    if reverify:
        if repo is None:
            err.print("[red]error:[/red] --reverify needs --repo PATH (a git repository)")
            raise typer.Exit(2)
        try:
            report = reverify_timeline(report, repo, config)
        except (git.GitError, ConfigError) as exc:
            _print_config_error(exc, "error: --reverify:")
            raise typer.Exit(2) from exc
    gated = regate(report)
    demoted = len(gated.could_not_verify) - len(report.could_not_verify)
    if demoted:
        err.print(
            f"[yellow]warning:[/yellow] {safe(demoted)} item(s) failed the re-render check and "
            "are reported as Could not verify",
            highlight=False,
        )
    return gated


@app.command("report")
def report_cmd(
    report_json: Path = typer.Argument(..., help="A Report JSON written by scan."),
    format: str = typer.Option(
        "md", "--format", help="Comma list of report files to write: json,md,sarif,html."
    ),
    out: Path | None = typer.Option(
        None, "--out", help="Output directory. Default: the directory of REPORT_JSON."
    ),
    exit_code: bool = typer.Option(
        False,
        "--exit-code",
        help="Exit with the re-checked report's exit code (0/1/3, as scan) instead of 0.",
    ),
    repo: Path | None = typer.Option(
        None,
        "--repo",
        help="Repository root, for Markdown ADR links relative to OUT. Default: the current "
        "directory when it is the git root holding the report's ADR files, else plain text.",
    ),
    reverify: bool = typer.Option(
        False,
        "--reverify",
        help="Re-run the G4 verifier on every VERIFIED drift-timeline entry against the git "
        "repository given by --repo (catches a forgery of the entry and its G4 rows). Give it "
        "the scan's config with --config: the report does not record the scan's exclusions, "
        "so by default the repository's own config (or the defaults) is used, and a "
        "different exclusion set can demote an authentic entry (never confirm a false one).",
    ),
    config: Path | None = typer.Option(
        None,
        "--config",
        help="Config file for --reverify: the one the scan used (as scan --config).",
    ),
) -> None:
    """Re-render report files from a saved Report JSON, without rescanning.

    Writes OUT/driftwarden.<ext> for each format. The loaded report is re-gated once first:
    a finding whose evidence has no matching VERIFIED verifier record inside the file is
    turned into Could not verify, and the summary and exit code are recomputed, so every
    format (json included) agrees. A file whose verifier records were forged as well can
    only be caught by re-scanning: report re-renders, scan verifies.
    Exit codes: 0 = written (with --exit-code: the re-checked report's 0, 1 or 3);
    2 = unreadable or invalid report, unknown or unavailable format, or an output that
    cannot be written.
    """
    fmts = _parse_formats(format)
    if not fmts:
        err.print("[red]error:[/red] --format needs at least one of json,md,sarif,html")
        raise typer.Exit(2)
    _require_renderers(fmts)
    gated = _load_gated(report_json, reverify=reverify, repo=repo, config=config)
    if repo is not None and not repo.is_dir():
        err.print(f"[red]error:[/red] --repo is not a directory: {safe(repo)}")
        raise typer.Exit(2)
    root = repo if repo is not None else _default_repo(gated)
    if out is not None and out.exists() and not out.is_dir():  # black-box S3-2
        err.print(f"[red]error:[/red] --out is not a directory: {safe(str(out))}")
        raise typer.Exit(2)
    out_dir = out if out is not None else report_json.parent
    for where in {root, _git_root(Path.cwd()), _git_root(report_json.resolve().parent)}:
        _refuse_symlinked_output(where, out_dir)
    _write_reports(gated, fmts, out_dir, repo_root=root)
    if exit_code:
        raise typer.Exit(gated.summary.exit_code)


class FailOn(str, Enum):
    verified_violation = "verified-violation"
    none = "none"


@app.command("pr-comment")
def pr_comment_cmd(
    report_json: Path = typer.Argument(..., help="A Report JSON written by scan."),
    out: Path | None = typer.Option(
        None, "--out", help="Write the comment to this file. Default: print it to stdout."
    ),
    artifact_url: str | None = typer.Option(
        None,
        "--artifact-url",
        help="https:// URL of the uploaded full report; linked from the comment and from "
        "any truncation note.",
    ),
    links: bool = typer.Option(
        True,
        "--links/--no-links",
        help="Link ADR lines to GITHUB_SERVER_URL/GITHUB_REPOSITORY/blob/<commit> when those "
        "variables are set (GitHub Actions); otherwise locations are plain text.",
    ),
) -> None:
    """Render the sticky GitHub PR comment from a saved Report JSON.

    The report is re-gated first (as `report` does), so only VERIFIED findings are shown
    as facts; everything else is under Could not verify. The comment starts with the
    hidden marker <!-- driftwarden-report -->, escapes every repo-derived value (no
    HTML, links, @mentions or marker forgery) and stays under GitHub's 65,536-character
    limit, truncating with a link to --artifact-url.
    Exit codes: 0 = written; 2 = unreadable report or unwritable output.
    """
    gated = _load_gated(report_json)
    link_base = github_blob_base(gated) if links else None
    if artifact_url and artifact_link(artifact_url) is None:
        err.print(
            "[yellow]warning:[/yellow] --artifact-url is not a plain https:// URL; not linked",
            highlight=False,
        )
    text = render_pr_comment(gated, link_base=link_base, artifact_url=artifact_url)
    if out is None:
        # Raw text on stdout (no rich markup or highlighting): the comment body itself.
        typer.echo(text, nl=False)
        return
    try:
        _atomic_write(out, text)
    except OSError as exc:
        err.print(f"[red]error:[/red] cannot write {safe(out)}: {safe(exc)}")
        raise typer.Exit(2) from exc
    console.print(f"Wrote PR comment: {safe(out)}", highlight=False, soft_wrap=True)


def _output_value(value: object) -> str:
    """One line, safe for a ``key=value`` line in ``$GITHUB_OUTPUT``."""
    return re.sub(r"[\r\n]", " ", str(value))


@app.command("gate")
def gate_cmd(
    report_json: Path = typer.Argument(..., help="A Report JSON written by scan."),
    fail_on: FailOn = typer.Option(
        FailOn.verified_violation,
        "--fail-on",
        help="verified-violation: exit 1 when any VERIFIED violation is shown; none: exit 0.",
    ),
    github_output: Path | None = typer.Option(
        None,
        "--github-output",
        help="Append key=value outputs (violated, drifting, could-not-verify, in-change-"
        "violated, exit-code, drift-score, failed) to this file, e.g. $GITHUB_OUTPUT.",
    ),
) -> None:
    """Decide pass/fail for CI from a saved Report JSON (the Action's check).

    Counts come from the re-gated, verified view (what every report shows), never from
    the stored summary. Only VERIFIED violations can fail: Could not verify items, G1
    mismatches and drifting claims never do.
    Exit codes: 0 = pass; 1 = --fail-on verified-violation and at least one VERIFIED
    violation; 2 = unreadable report or unwritable output file.
    """
    gated = _load_gated(report_json)
    view = build_view(gated)
    stats = view_stats(view)
    violated = len(view.violated)
    failed = fail_on is FailOn.verified_violation and violated > 0
    values = {
        "violated": violated,
        "in-change-violated": sum(1 for f in view.violated if f.in_change),
        "drifting": len(view.drifting),
        "could-not-verify": len(view.could_not_verify),
        "exit-code": stats.exit_code,
        "drift-score": "" if stats.drift_score is None else f"{stats.drift_score:.4f}",
        "failed": str(failed).lower(),
    }
    console.print(
        f"DriftWarden gate (fail-on {safe(fail_on.value)}): {safe(violated)} verified "
        f"violation(s), {safe(values['could-not-verify'])} could not verify, "
        f"{safe(values['drifting'])} drifting" + (" -> FAIL" if failed else " -> pass"),
        highlight=False,
    )
    if gated.skipped_files:
        # L-037: a pass on incomplete evidence must say so.
        console.print(
            f"evidence incomplete: {safe(len(gated.skipped_files))} file(s) not read, so no "
            "claim is HOLDING (see the report)",
            highlight=False,
        )
    if github_output is not None:
        try:
            with github_output.open("a", encoding="utf-8", newline="\n") as fh:
                for k, v in values.items():
                    fh.write(f"{k}={_output_value(v)}\n")
        except OSError as exc:
            err.print(f"[red]error:[/red] cannot write {safe(github_output)}: {safe(exc)}")
            raise typer.Exit(2) from exc
    raise typer.Exit(1 if failed else 0)


@app.command(hidden=True)
def verify() -> None:
    """Re-verify a grounding ledger (not yet available)."""
    # Hidden from --help until it exists (black-box S3-4); scan already verifies
    # every record, and `report` re-gates a saved report.
    err.print(
        "driftwarden verify is not yet implemented (not yet available); "
        "`driftwarden scan` verifies every record, `driftwarden report` re-gates a saved report"
    )
    raise typer.Exit(2)


if __name__ == "__main__":  # pragma: no cover
    app()
