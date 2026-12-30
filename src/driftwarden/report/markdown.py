"""Markdown reports (L-012): the full report and the compact PR comment.

``render_markdown(report)`` is a human report that reads well on GitHub;
``render_markdown(report, compact=True)`` and ``render_pr_comment(report)`` stay under
GitHub's 65,536-character comment limit (``COMPACT_BUDGET``) by truncating lists with
"… and N more".

What is shown as fact comes from :func:`driftwarden.report.view.build_view`: only
findings whose evidence carries its own VERIFIED verifier record. Everything else is
under **Could not verify**, a section that is always present.

**Escaping.** Every piece of user-controlled text (ADR text, titles, rationale,
reasons, commit subjects, paths, ids) goes through :func:`esc` (inline Markdown or,
inside ``<summary>``, HTML) or :func:`code` (a code span sized to its backticks).
``esc`` folds newlines and shows every other Unicode control, format, line or paragraph
separator character (categories Cc, Cf, Zl, Zp: bidi controls, zero-width characters,
BOM...) as a visible ``\\uXXXX``; it backslash-escapes the Markdown punctuation that
can open a link, image, emphasis, code span, HTML tag, entity, table cell or math span;
it puts a zero-width joiner after ``@`` (no ``@mention`` pings), after ``://``, ``www``,
``GH-`` and a ``#`` before a digit or name (no autolink or issue cross-reference), and
inside ``<!--`` (user text can never forge the PR-comment marker). Code spans and fenced
blocks get the same character and ``<!--`` treatment. Draft ADRs are shown as the
Markdown *source* in a fenced block longer than any backtick run inside them, so nothing
in a draft renders. Link targets are repo paths, percent-encoded (a ``javascript:``
target cannot form). Commit SHAs that are not hex are shown as ``invalid``.
"""

from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass, replace
from urllib.parse import quote

from driftwarden.models import DependencyRef, Evidence, Provenance
from driftwarden.report.model import Report, rule_text
from driftwarden.report.view import (
    Finding,
    ReportView,
    TimelineRow,
    Undocumented,
    Unverified,
    build_view,
    canonical_path,
    disclosure_notes,
    full_sha,
    short_sha,
    view_stats,
)
from driftwarden.timeline.bisect import EXHAUSTIVE_MAX_COMMITS

PR_COMMENT_MARKER = "<!-- driftwarden-report -->"
GITHUB_COMMENT_LIMIT = 65_536
COMPACT_BUDGET = 60_000  # headroom under the limit for the Action's own lines
MAX_ARTIFACT_URL = 2_000  # UTF-16 units; a longer artifact URL is not linked (L-014 D3)
ZWJ = "\u200d"

# --------------------------------------------------------------------------- escaping

_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>&|~$!#])")
_INVISIBLE = ("Cc", "Cf", "Zl", "Zp")
_AUTOLINK = (
    (re.compile(r"://"), ":" + ZWJ + "//"),
    (re.compile(r"(?i)\bwww(?=\.)"), "www" + ZWJ),
    (re.compile(r"#(?=[\w])"), "#" + ZWJ),
    (re.compile(r"(?i)\bGH-(?=\d)"), "GH-" + ZWJ),
)


def visible(text: str, keep: str = "") -> str:
    """Every Cc/Cf/Zl/Zp character not in ``keep`` as a visible ``\\uXXXX``; ``<!--``
    broken with a zero-width joiner so user text cannot forge an HTML comment / marker."""
    out = []
    for ch in text:
        if ch in keep:
            out.append(ch)
        elif unicodedata.category(ch) in _INVISIBLE:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out).replace("<!--", "<!" + ZWJ + "--")


def _clean(text: object, limit: int | None = None) -> str:
    s = str(text).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = " ".join(visible(s).split())  # one line, runs of spaces -> one space
    if limit is not None and len(s) > limit:
        s = s[: max(1, limit - 1)].rstrip() + "…"
    return s


def esc(text: object, *, html_ctx: bool = False, limit: int | None = None) -> str:
    """The one escaping helper for user-controlled text (see the module docstring)."""
    s = _clean(text, limit)
    if html_ctx:
        s = html.escape(s, quote=True)
    else:
        for pattern, repl in _AUTOLINK:
            s = pattern.sub(repl, s)
        s = _MD_SPECIAL.sub(r"\\\1", s)
    return s.replace("@", "@" + ZWJ)


def code(text: object, *, limit: int | None = None) -> str:
    """An inline code span holding ``text`` literally (one line)."""
    s = _clean(text, limit)
    if not s:
        return "` `"
    run = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (run + 1)
    pad = " " if (s.startswith("`") or s.endswith("`") or run) else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def fenced(text: str, info: str = "") -> list[str]:
    """A fenced block holding ``text`` verbatim (longer fence than any inside)."""
    body = visible(text.replace("\r\n", "\n").replace("\r", "\n"), keep="\n\t")
    run = max((len(m) for m in re.findall(r"`{3,}", body)), default=2)
    fence = "`" * max(3, run + 1)
    return [f"{fence}{info}", *body.rstrip("\n").split("\n"), fence]


def _lines(a: int, b: int) -> str:
    return f"{a}" if a >= b else f"{a}-{b}"


def _anchor(a: int, b: int) -> str:
    return f"#L{a}" if a >= b else f"#L{a}-L{b}"


NO_LINKS = ""
"""``link_base`` value for plain-text ADR locations (no link)."""

_HTTPS_BASE = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9._~%/-]*)?$")
_REL_BASE = re.compile(r"^(?:\.|[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*)$")


def _link_prefix(link_base: str | None) -> str | None:
    """What goes before the repo path in a link target, or None for no link.

    ``None``: repo-relative links (``path#Lline``). An ``https://`` URL (for example
    ``https://github.com/o/r/blob/<sha>``) makes them absolute. A relative POSIX path
    (``..``, ``../repo``; from the report file to the repo root) prefixes them. Anything
    else (another scheme, spaces, brackets) gives no link at all.
    """
    if link_base is None:
        return ""
    if _HTTPS_BASE.match(link_base):
        return link_base.rstrip("/") + "/"
    if _REL_BASE.match(link_base) and ":" not in link_base:
        return "" if link_base == "." else link_base.rstrip("/") + "/"
    return None


def github_blob_base(report: Report, env: dict[str, str] | None = None) -> str | None:
    """``<server>/<owner>/<repo>/blob/<sha>`` from ``GITHUB_SERVER_URL`` and
    ``GITHUB_REPOSITORY`` (set in GitHub Actions) and the report's commit, for
    ``render_pr_comment``: plain relative links do not resolve in a PR comment. None when
    the variables are missing or malformed, or the commit is not a full SHA."""
    import os

    env = os.environ if env is None else env
    server = (env.get("GITHUB_SERVER_URL") or "").rstrip("/")
    repo = env.get("GITHUB_REPOSITORY") or ""
    commit = report.metadata.commit
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit or ""):
        return None
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        return None
    base = f"{server}/{repo}/blob/{commit}"
    return base if _HTTPS_BASE.match(base) else None


def adr_link(p: Provenance, link_base: str | None = None) -> str:
    """``[path#Lline](path#Lline) @ `sha``` for an ADR source line."""
    # The path is user text; the #Lline anchor is ours (escaped, no joiner needed).
    text = esc(p.path) + "\\" + _anchor(p.line_start, p.line_end)
    sha = code(short_sha(p.commit))
    if not canonical_path(p.path):
        return f"{text} @ {sha}"
    if link_base == NO_LINKS:
        return f"{text} @ {sha}"
    target = quote(p.path, safe="/-._~") + _anchor(p.line_start, p.line_end)
    base = _link_prefix(link_base)
    if base is None:
        return f"{text} @ {sha}"
    return f"[{text}]({base}{target}) @ {sha}"


def _loc(path: str, a: int, b: int, commit: str | None) -> str:
    sha = code(short_sha(commit)) if commit else "`?`"
    return f"{code(f'{path}:{_lines(a, b)}')} @ {sha}"


def _detail(ev: Evidence) -> str:
    head, _, rest = ev.detail.partition(" ")
    return rest if rest and head.startswith(f"{ev.ref.path}:") else ev.detail


# --------------------------------------------------------------------------- limits


@dataclass(frozen=True)
class _Limits:
    findings: int | None = None  # violated, drifting, could not verify
    holding: int | None = None
    unknown: int | None = None
    undocumented: int | None = None
    evidence: int | None = None
    reasons: int | None = None
    notes: int | None = None
    drafts: bool = True
    text: int | None = 1000
    snippet: int = 200
    skipped: int = 200  # files not read, listed by name (the count is always stated)


_FULL = _Limits()
_LADDER = (
    _Limits(
        holding=20, unknown=20, evidence=5, reasons=5, notes=10, text=400, snippet=160, skipped=20
    ),
    _Limits(
        holding=20, unknown=20, evidence=5, reasons=5, notes=10, text=400, drafts=False, skipped=20
    ),
    _Limits(
        holding=10,
        unknown=10,
        undocumented=20,
        evidence=3,
        reasons=3,
        notes=5,
        text=300,
        drafts=False,
        snippet=120,
        skipped=10,
    ),
    _Limits(
        findings=50,
        holding=5,
        unknown=5,
        undocumented=10,
        evidence=2,
        reasons=2,
        notes=0,
        text=200,
        drafts=False,
        snippet=100,
        skipped=5,
    ),
    _Limits(
        findings=10,
        holding=0,
        unknown=0,
        undocumented=3,
        evidence=1,
        reasons=1,
        notes=0,
        text=120,
        drafts=False,
        snippet=80,
        skipped=3,
    ),
    _Limits(
        findings=0,
        holding=0,
        unknown=0,
        undocumented=0,
        evidence=0,
        reasons=0,
        notes=0,
        text=80,
        drafts=False,
        snippet=60,
        skipped=0,
    ),
)


def _take(items: list, n: int | None) -> tuple[list, int]:
    if n is None or len(items) <= n:
        return items, 0
    return items[:n], len(items) - n


def _more(n: int) -> list[str]:
    return [f"- … and {n} more (see the full report)"] if n else []


# --------------------------------------------------------------------------- items


@dataclass(frozen=True)
class _Ctx:
    view: ReportView
    lim: _Limits
    link_base: str | None
    h: str  # heading prefix, "##" or "###"


def _evidence_lines(
    evs: tuple[Evidence, ...] | list[Evidence], ctx: _Ctx, indent: str, omitted: int = 0
) -> list:
    """The evidence list. ``omitted``: items the verdict found but does not list (cap),
    so "and N more" always states the true total (L-037, S2-1)."""
    out: list[str] = []
    shown, more = _take(list(evs), ctx.lim.evidence)
    for ev in shown:
        r = ev.ref
        snippet = r.quote.strip().splitlines()[0] if r.quote.strip() else ""
        line = f"{indent}- {_loc(r.path, r.line_start, r.line_end, r.commit)}"
        detail = _detail(ev)
        if detail:
            line += f" {esc(detail, limit=ctx.lim.text)}"
        if snippet:
            line += f": {code(snippet, limit=ctx.lim.snippet)}"
        out.append(line)
    out += omitted_lines(len(shown), more, omitted, indent)
    return out


def omitted_lines(shown: int, more: int, omitted: int, indent: str = "") -> list[str]:
    """``… and N more`` for a capped evidence list: ``more`` listed in the report but not
    shown here, ``omitted`` found at scan time but not listed at all."""
    if not (more or omitted):
        return []
    total = shown + more + omitted
    if not omitted:
        return [f"{indent}- … and {more} more evidence item(s)"]
    # One plain sentence (L-039 N8, L-040 F-7): the true total, what is shown here and,
    # when this is a shortened view (PR comment), how many the full report lists.
    full = f"; the full report lists {shown + more}" if more else ""
    return [
        f"{indent}- {total} evidence item(s) found; {shown} shown here{full} (the list is capped)"
    ]


def _title(f: Finding) -> str:
    return f.decision.title if f.decision is not None else f.claim.decision_id


def _change_tag(in_change: bool | None) -> str:
    """PR mode only: whether the change touches the claim (``ClaimResult.in_change``)."""
    if in_change is None:
        return ""
    return " · **in this change**" if in_change else " · present before this change"


def _in_change_first(items: list) -> list:
    """Stable: items the change touches first (PR mode); unchanged order otherwise."""
    return sorted(items, key=lambda x: 0 if x.in_change else 1)


def _finding(f: Finding, ctx: _Ctx) -> list[str]:
    c, v, t = f.claim, f.verdict, ctx.lim.text
    out = [
        f"- **{esc(c.id)}** ({esc(c.decision_id)}: {esc(_title(f), limit=t)})"
        + _change_tag(f.in_change),
        f"  - Rule: {code(rule_text(c), limit=t)}",
        f"  - ADR: {adr_link(c.source, ctx.link_base)}: {esc(c.source.quote, limit=t)}",
    ]
    if v.rationale:
        out.append(f"  - Why: {esc(v.rationale, limit=t)}")
    if v.status == "VIOLATED" and (row := ctx.view.since(c.id)) is not None:
        out.append(f"  - Since: {_since(row, t)}")
    if v.status == "UNKNOWN":
        reasons, more = _take(list(v.reasons), ctx.lim.reasons)
        out.extend(f"  - Reason: {esc(r, limit=t)}" for r in reasons)
        if more:
            out.append(f"  - … and {more} more reason(s)")
    if f.evidence:
        out.append("  - Evidence:")
        out.extend(_evidence_lines(f.evidence, ctx, "    ", v.evidence_omitted))
    # L-040 (F-3): evidence found but not cited (its path cannot be cited) is named
    # here, not only in the JSON. ``visible`` first: a raw path may hold a newline.
    out.extend(f"  - Note: {esc(visible(n), limit=t)}" for n in disclosure_notes(v.notes))
    return out


def _cited(p: Provenance | DependencyRef | None) -> str | None:
    if isinstance(p, Provenance):
        return _loc(p.path, p.line_start, p.line_end, p.commit)
    if isinstance(p, DependencyRef):
        line = f":{p.line}" if p.line else ""
        return f"{code(p.manifest_path + line)} @ {code(short_sha(p.commit))} " + esc(
            f"declares {p.package} {p.version_spec or ''}".strip()
        )
    return None


def _unverified(u: Unverified, ctx: _Ctx) -> list[str]:
    t = ctx.lim.text
    head = f"- **{esc(u.kind)} {esc(u.id, limit=t)}**"
    if u.check_id:
        head += f" \\[{esc(u.check_id)}\\]"
    if u.proposed_status:
        head += f" (proposed {esc(u.proposed_status)}, not shown as a finding)"
    out = [head + _change_tag(u.in_change)]
    if u.anchor is not None:
        out.append(f"  - ADR: {adr_link(u.anchor, ctx.link_base)}")
    cited = _cited(u.provenance)
    if cited and not (isinstance(u.provenance, Provenance) and u.provenance == u.anchor):
        out.append(f"  - Cited (not verified): {cited}")
    reasons, more = _take(list(u.reasons), ctx.lim.reasons)
    out.extend(f"  - Reason: {esc(r, limit=t)}" for r in reasons)
    if more:
        out.append(f"  - … and {more} more reason(s)")
    if u.report_check:
        out.append("  - Found by the report-time evidence re-check (see README).")
    return out


def _violates_lines(rec, ctx: _Ctx) -> list[str]:
    """L-042: the existing decisions this technology goes against, before the evidence."""
    t = ctx.lim.text
    out = []
    for link in rec.violates:
        title = f": {esc(link.decision_title, limit=t)}" if link.decision_title else ""
        out.append(
            f"- Goes against **{esc(link.claim_id)}** ({esc(link.decision_id)}{title}), "
            f"reported as {esc(link.status)}. ADR: {adr_link(link.source, ctx.link_base)}: "
            f"{esc(link.source.quote, limit=t)}"
        )
    return out


def _undocumented(u: Undocumented, ctx: _Ctx) -> list[str]:
    rec, t = u.record, ctx.lim.text
    first = short_sha(rec.introducing_commits[0]) if rec.introducing_commits else "?"
    out = [
        f"**{esc(rec.id)}**: {esc(rec.title or rec.technology, limit=t)} "
        f"(category {esc(rec.category)}, introduced {code(first)})",
        "",
        *_violates_lines(rec, ctx),
        *_evidence_lines(u.evidence, ctx, ""),
        "",
    ]
    d = u.draft
    if d is not None and d.markdown and ctx.lim.drafts:
        where = f": suggested path {d.path}" if d.path else ""
        out += [
            "<details>",
            f"<summary>Draft ADR for {esc(rec.id, html_ctx=True)}"
            f"{esc(where, html_ctx=True)} (shown only, not written)</summary>",
            "",
            *fenced(d.markdown, "markdown"),
            "",
            "</details>",
            "",
        ]
    return out


# --------------------------------------------------------------------------- sections


def _pct(x: float | None) -> str:
    return f"{x:.1%}" if x is not None else "n/a"


def _header(ctx: _Ctx, title: str) -> list[str]:
    m = ctx.view.report.metadata
    stats = view_stats(ctx.view)  # from what is shown, never the stored summary (L-012b)
    rows = [
        ("Repository", esc(m.repo, limit=200)),
        ("Commit", code(full_sha(m.commit))),
        (
            "Mode",
            esc(m.mode) + (f" ({esc(m.provider)} {esc(m.model or '')})" if m.provider else ""),
        ),
        ("Scanned at", esc(m.scanned_at)),
        ("Drift score", _pct(stats.drift_score)),
        ("Exit code", str(stats.exit_code)),
    ]
    if m.changed_paths is not None:
        rows.append(("PR mode", f"{len(m.changed_paths)} changed path(s)"))
    out = [f"# {title}", "", "| | |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in rows]
    return out + [""]


def _summary(ctx: _Ctx) -> list[str]:
    v, s = ctx.view, ctx.view.report.summary
    cols = [
        ("Violated", len(v.violated)),
        ("Drifting", len(v.drifting)),
        ("Holding", len(v.holding)),
        ("Unknown", len(v.unknown)),
        ("Could not verify", len(v.could_not_verify)),
        ("Undocumented", len(v.undocumented)),
        ("Drafts", sum(1 for u in v.undocumented if u.draft is not None)),
    ]
    out = [
        f"{ctx.h} Summary",
        "",
        "| " + " | ".join(c for c, _ in cols) + " |",
        "|" + "---:|" * len(cols),
        "| " + " | ".join(str(n) for _, n in cols) + " |",
        "",
        f"{s.decisions} decision(s), {s.decisions_judged} judged; {s.claims} claim(s), "
        f"{s.claims_judged} judged"
        + (f", {len(v.not_judged)} not judged" if v.not_judged else "")
        + ". The drift score is the share of decided claims (holding, drifting, violated) "
        "that are not holding.",
        "",
    ]
    if v.pr_mode:
        touched = [f for f in v.violated + v.drifting if f.in_change]
        out += [
            f"PR mode: {sum(1 for f in touched if f.status == 'VIOLATED')} violated and "
            f"{sum(1 for f in touched if f.status == 'DRIFTING')} drifting claim(s) are in this "
            "change; the rest were already present before it.",
            "",
        ]
    if v.demoted:
        out += [
            f"{v.demoted} finding(s) failed the report-time evidence re-check and are listed "
            "under Could not verify.",
            "",
        ]
    return out


def _skipped_section(ctx: _Ctx) -> list[str]:
    """L-037: files that could hold evidence but were not read. Never only a JSON note:
    while any is listed, no claim is holding, and the section says why."""
    files = ctx.view.report.skipped_files
    if not files:
        return []
    out = [
        f"{ctx.h} Evidence incomplete: {len(files)} file(s) not read",
        "",
        "These files could hold evidence but were not read (for example over the 2 MiB "
        "per-file parse limit). A violation inside them cannot be seen, so no claim is "
        "reported as holding: a claim that would hold is Unknown.",
        "",
    ]
    shown, more = _take(list(files), ctx.lim.skipped)
    out += [
        f"- {code(f.path, limit=ctx.lim.text)}: {esc(f.reason, limit=ctx.lim.text)}" for f in shown
    ]
    if more:
        out.append(
            f"- … and {more} more file(s) not read (list capped at {len(shown)}; all are in "
            "the JSON report)"
        )
    return out + [""]


def _findings_section(name: str, items: list[Finding], ctx: _Ctx, n: int | None) -> list[str]:
    out = [f"{ctx.h} {name} ({len(items)})", ""]
    if not items:
        return out + ["None.", ""]
    shown, more = _take(items, n)
    for f in shown:
        out += _finding(f, ctx)
    return out + _more(more) + [""]


def _collapsed_section(name: str, items: list[Finding], ctx: _Ctx, n: int | None) -> list[str]:
    out = [f"{ctx.h} {name} ({len(items)})", ""]
    if not items:
        return out + ["None.", ""]
    shown, more = _take(items, n)
    out += ["<details>", f"<summary>Show {len(items)} {name.lower()} claim(s)</summary>", ""]
    for f in shown:
        out += _finding(f, ctx)
    return out + _more(more) + ["", "</details>", ""]


def _cnv_section(ctx: _Ctx) -> list[str]:
    items = ctx.view.could_not_verify
    out = [f"{ctx.h} Could not verify ({len(items)})", ""]
    if not items:
        return out + ["None: every finding above passed its verifier.", ""]
    out += [
        "These items failed a deterministic verifier. They are not findings and are never "
        "shown as violations.",
        "",
    ]
    shown, more = _take(_in_change_first(items), ctx.lim.findings)
    for u in shown:
        out += _unverified(u, ctx)
    return out + _more(more) + [""]


def _undocumented_section(ctx: _Ctx) -> list[str]:
    items = ctx.view.undocumented
    out = [f"{ctx.h} Undocumented decisions ({len(items)})", ""]
    if not items:
        return out + ["None.", ""]
    out += ["Technology choices in the code that no ADR covers.", ""]
    shown, more = _take(items, ctx.lim.undocumented)
    for u in shown:
        out += _undocumented(u, ctx)
    if not ctx.lim.drafts and any(u.draft for u in items):
        out += ["Draft ADRs are left out of this compact view; see the full report.", ""]
    return out + _more(more) + ([""] if more else [])


def _grounding_section(ctx: _Ctx) -> list[str]:
    gs = ctx.view.report.grounding_summary
    out = [
        f"{ctx.h} Grounding summary",
        "",
        "| Check | Total | Verified | Pass rate |",
        "|---|---:|---:|---:|",
    ]
    for cid, cs in gs.by_check.items():
        out.append(f"| {esc(cid)} | {cs.total} | {cs.verified} | {_pct(cs.pass_rate)} |")
    out.append(f"| **All** | {gs.total} | {gs.verified} | {_pct(gs.pass_rate)} |")
    return out + [""]


def _since(row: TimelineRow, limit: int) -> str:
    """One timeline row as Markdown: the commit only when the row is a verified fact."""
    if not row.known:
        return esc(row.text, limit=limit)
    out = f"first violated at commit {code(short_sha(row.commit))}"
    if row.date:
        out += f" ({esc(row.date)})"
    if row.subject:
        out += f": {esc(row.subject, limit=limit)}"
    if row.root:
        out += "; violated since the first commit"
    return out


def _timeline_section(ctx: _Ctx) -> list[str]:
    tl = ctx.view.timeline
    if not tl:
        return []
    out = [
        f"{ctx.h} Drift timeline",
        "",
        "| Claim | First violating commit | Parent | Date | Subject | Grounding |",
        "|---|---|---|---|---|---|",
    ]
    shown, more = _take(list(tl), ctx.lim.findings)
    for e in shown:
        if e.known:
            first = code(short_sha(e.commit))
            parent = code(short_sha(e.parent)) if e.parent else "root commit"
            date = esc(e.date or "")
            subject = esc(e.subject or "", limit=ctx.lim.text)
            grounding = "VERIFIED (G4)"
        else:
            first = esc(e.text, limit=ctx.lim.text)
            parent = date = subject = ""
            grounding = "Could not verify"
        out.append(f"| {esc(e.claim_id)} | {first} | {parent} | {date} | {subject} | {grounding} |")
    if more:
        out.append(f"| … and {more} more | | | | | |")
    sampled = sum(1 for e in tl if e.known and e.search == "sampled")
    out += [
        "",
        "The first violating commit is where the current violation started on the "
        "first-parent history, re-checked by the G4 verifier. History of up to "
        f"{EXHAUSTIVE_MAX_COMMITS} commits is searched exhaustively"
        + (
            f"; {sampled} longer histor{'y was' if sampled == 1 else 'ies were'} sampled "
            "(bounded, see Notes)."
            if sampled
            else "."
        ),
    ]
    return out + [""]


def _notes_section(ctx: _Ctx) -> list[str]:
    notes = ctx.view.report.notes
    if not notes or ctx.lim.notes == 0:
        return []
    shown, more = _take(list(notes), ctx.lim.notes)
    out = [f"{ctx.h} Notes ({len(notes)})", "", "<details>", "<summary>Scan notes</summary>", ""]
    out += [f"- {esc(n, limit=ctx.lim.text)}" for n in shown]
    return out + _more(more) + ["", "</details>", ""]


def _footer(report: Report) -> list[str]:
    return [
        "---",
        "",
        f"Generated by DriftWarden {esc(report.metadata.tool_version)}. Only findings whose "
        "evidence passed a deterministic verifier are shown as facts; everything else is "
        "under Could not verify.",
        "",
    ]


def _full(view: ReportView, lim: _Limits, link_base: str | None) -> str:
    ctx = _Ctx(view=view, lim=lim, link_base=link_base, h="##")
    out = _header(ctx, f"DriftWarden report: {esc(view.report.metadata.repo, limit=200)}")
    out += _summary(ctx)
    out += _skipped_section(ctx)
    out += _findings_section("Violated", _in_change_first(view.violated), ctx, lim.findings)
    out += _findings_section("Drifting", _in_change_first(view.drifting), ctx, lim.findings)
    out += _cnv_section(ctx)
    out += _undocumented_section(ctx)
    out += _collapsed_section("Holding", view.holding, ctx, lim.holding)
    out += _findings_section("Unknown", view.unknown, ctx, lim.unknown)
    out += _grounding_section(ctx)
    out += _timeline_section(ctx)
    out += _notes_section(ctx)
    out += _footer(view.report)
    return "\n".join(out).rstrip("\n") + "\n"


def _comment(view: ReportView, lim: _Limits, link_base: str | None) -> str:
    lim = replace(lim, drafts=False)  # drafts belong in the full report, not a comment
    ctx = _Ctx(view=view, lim=lim, link_base=link_base, h="###")
    m = view.report.metadata
    head = (
        f"## DriftWarden: {len(view.violated)} violated, "
        f"{len(view.could_not_verify)} could not verify, {len(view.drifting)} drifting"
    )
    out = [
        PR_COMMENT_MARKER,
        head,
        "",
        f"**{esc(m.repo, limit=200)}** @ {code(short_sha(m.commit))} · mode {esc(m.mode)} · "
        f"drift score {_pct(view_stats(view).drift_score)} · "
        f"exit code {view_stats(view).exit_code}",
        "",
    ]
    out += _skipped_section(ctx)
    if view.pr_mode:
        mine = [f for f in view.violated if f.in_change]
        before = [f for f in view.violated if not f.in_change]
        out += _findings_section("Violated in this change", mine, ctx, lim.findings)
        out += _findings_section("Already present before this change", before, ctx, lim.findings)
    else:
        out += _findings_section("Violated", view.violated, ctx, lim.findings)
    out += _cnv_section(ctx)
    out += _findings_section("Drifting", _in_change_first(view.drifting), ctx, lim.findings)
    out += _undocumented_section(ctx)
    out += _collapsed_section("Holding", view.holding, ctx, lim.holding)
    out += _findings_section("Unknown", view.unknown, ctx, lim.unknown)
    out += _grounding_section(ctx)
    out += _timeline_section(ctx)
    out += _notes_section(ctx)
    out += _footer(view.report)
    return "\n".join(out).rstrip("\n") + "\n"


def size(text: str) -> int:
    """Length as GitHub counts it for the comment limit: UTF-16 code units (an emoji or
    other astral character is two), never fewer than Python's code points."""
    return len(text.encode("utf-16-le")) // 2


def _cut(text: str, budget: int) -> str:
    """The longest prefix of ``text`` within ``budget`` UTF-16 units, on a line boundary."""
    lo, hi = 0, min(len(text), budget)
    while lo < hi:  # largest prefix that fits
        mid = (lo + hi + 1) // 2
        if size(text[:mid]) <= budget:
            lo = mid
        else:
            hi = mid - 1
    cut = text[:lo]
    return cut[: cut.rfind("\n")] if "\n" in cut else cut


def _fit(
    render, view: ReportView, link_base: str | None, budget: int, more: str = "see the full report"
) -> str:
    text = ""
    for lim in _LADDER:
        text = render(view, lim, link_base)
        if size(text) <= budget:
            return text
    # Last resort (pathological sizes): cut on a line boundary and say so.
    note = f"\n\n_Report truncated to fit the GitHub comment limit; {more}._\n"
    return _cut(text, budget - size(note)) + note


def render_markdown(
    report: Report, *, compact: bool = False, link_base: str | None = None, links: bool = True
) -> str:
    """The Markdown report. ``compact=True`` keeps it within ``COMPACT_BUDGET`` characters.

    ADR links: by default repo-relative ``path#Lline``. ``link_base`` is either an
    ``https://`` URL (``https://github.com/o/r/blob/<sha>``) or the relative path from the
    report file's directory to the repo root (``..``; what the CLI passes, so links resolve
    from ``.driftwarden/driftwarden.md``). ``links=False`` shows plain text locations.
    """
    if not links:
        link_base = NO_LINKS
    view = build_view(report)
    if not compact:
        return _full(view, _FULL, link_base)
    return _fit(_full, view, link_base, COMPACT_BUDGET)


def artifact_link(url: str | None) -> str | None:
    """``url`` when it is a plain ``https://`` URL that is safe as a Markdown link target
    (no spaces, brackets, parentheses, quotes or query string), else None."""
    if url and _HTTPS_BASE.match(url):
        return url
    return None


def render_pr_comment(
    report: Report, *, link_base: str | None = None, artifact_url: str | None = None
) -> str:
    """Compact PR comment (L-014): violations and could-not-verify first, with the hidden
    marker ``<!-- driftwarden-report -->`` so the Action can find and update it.

    Relative links do not resolve in a PR comment, so ADR locations are links only when
    ``link_base`` is an ``https://`` blob URL (``github_blob_base(report)`` in Actions);
    otherwise they are plain text. ``artifact_url`` (the uploaded report artifact, from
    ``actions/upload-artifact``) adds a link to the full report, which is also what every
    "… and N more" and a truncated comment point to; a URL longer than
    ``MAX_ARTIFACT_URL`` UTF-16 units is not linked ("artifact link omitted"). The result is at most
    ``COMPACT_BUDGET`` UTF-16 units (GitHub's limit is ``GITHUB_COMMENT_LIMIT``)."""
    if not (link_base and _HTTPS_BASE.match(link_base)):
        link_base = NO_LINKS
    url = artifact_link(artifact_url)
    if url is None:
        return _fit(_comment, build_view(report), link_base, COMPACT_BUDGET)
    if size(url) > MAX_ARTIFACT_URL:
        tail = (
            "Full report: in this workflow run's artifacts (artifact link omitted: the URL is "
            "too long).\n"
        )
        more = "see the report artifact"
    else:
        tail = f"Full report (JSON, SARIF, Markdown, HTML): [DriftWarden report artifact]({url})\n"
        more = f"see the [full report]({url})"
    body = _fit(_comment, build_view(report), link_base, COMPACT_BUDGET - size(tail) - 1, more)
    return body + "\n" + tail


__all__ = [
    "COMPACT_BUDGET",
    "GITHUB_COMMENT_LIMIT",
    "MAX_ARTIFACT_URL",
    "PR_COMMENT_MARKER",
    "adr_link",
    "artifact_link",
    "code",
    "esc",
    "fenced",
    "github_blob_base",
    "render_markdown",
    "render_pr_comment",
    "size",
]
