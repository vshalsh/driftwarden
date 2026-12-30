"""What a reporter may show as fact (L-012): one grounding cross-check for every format.

Every reporter (Markdown, PR comment, SARIF, and the HTML report of L-013) renders a
:class:`ReportView` built by :func:`build_view`, never the raw Report lists. The view
re-checks, with plain Python and no git access, that each finding's evidence carries
its own VERIFIED verifier record *in this report*:

* an evidence item is shown (and may become a SARIF location) only when the verdict's
  ``checks`` hold a VERIFIED G2 row for ``<claim id>/<evidence id>`` whose provenance
  equals the item's ``ref`` exactly, a VERIFIED G3 row whose provenance equals its
  ``dependency`` (dependency items), no failed row for that subject, the item's
  commit is the judged commit, its path is canonical and its lines are >= 1;
* undocumented decisions are held to the same rule (subject ``<record id>/<evidence id>``);
* a finding with any evidence item that fails this check is **not** shown under its
  status: it moves to *Could not verify* with the reason, anchored on the ADR line;
* the ADR quote shown for a claim (``claim.source``) must equal the claim's own VERIFIED
  G1 record (``ClaimResult.g1``); an edited quote or line range is *Could not verify*
  with check G1 (exit 3). Without a claim record (reports before L-037) the quote must
  lie inside its decision's VERIFIED G1 record. A decision whose ``source`` differs from
  its VERIFIED G1 provenance is *Could not verify* (G1) too (L-037, S2-5);
* a report that lists ``skipped_files`` (evidence not read) shows no HOLDING: such a
  verdict is *Could not verify* "evidence incomplete" (L-037, S1-1);
* a drift-timeline entry (L-034) is shown as a fact ("first violated at commit C") only
  when it is G4 VERIFIED, FOUND or TRUNCATED, belongs to a claim shown as VIOLATED, was
  built from that verdict's commit, carries its own G4 rows (all VERIFIED, subject
  ``<claim id>/timeline``), names full hex SHAs, and (FOUND) its evidence is located at
  C itself. Anything else is "first seen: unknown" and, when it claimed to be VERIFIED,
  a *Could not verify* item (check G4).

The pipeline already guarantees all of this for a fresh scan, so on a fresh scan the
check changes nothing. It matters for ``driftwarden report REPORT.json``, which
re-renders a saved file that anyone could have edited: a tampered evidence item
never reaches a report as a fact.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Any

from driftwarden.grounding.verify import g4_date_subject_row, normalise
from driftwarden.models import (
    UNCITED_NOTE_PREFIX,
    WORKTREE,
    Claim,
    DependencyRef,
    Evidence,
    GroundingResult,
    Provenance,
    UndocumentedDecision,
    Verdict,
)
from driftwarden.report.model import (
    VERDICT_STATUSES,
    ClaimResult,
    DecisionResult,
    Report,
    UnverifiedItem,
    natural_key,
)
from driftwarden.timeline.bisect import TimelineEntry
from driftwarden.undocumented.draft import DraftADR

AGAINST_RELATIONS = ("forbidden", "alternative", "outside_boundary")
_KIND_ORDER = {
    k: i
    for i, k in enumerate(
        ["decision", "claim", "verdict", "evidence", "undocumented", "draft", "check"]
    )
}


def canonical_path(path: str) -> bool:
    """A repo-relative POSIX path as the repository names it (no ``./``, ``..``, ``\\``)."""
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        return False
    if posixpath.normpath(path) != path:
        return False
    return not (path == ".." or path.startswith("../"))


def location_ok(ref: Provenance) -> bool:
    return canonical_path(ref.path) and 1 <= ref.line_start <= ref.line_end


def evidence_verified(
    ev: Evidence, checks: list[GroundingResult], subject: str, commit: str | None
) -> str | None:
    """None when ``ev`` is backed by its own VERIFIED rows in ``checks``; else why not."""
    ref = ev.ref
    where = f"{ref.path}:{ref.line_start}"
    if not location_ok(ref):
        return f"{ev.id}: {where} is not a canonical repo-relative path with lines >= 1"
    if commit and ref.commit != commit:
        return f"{ev.id}: {where} is from commit {ref.commit[:12]}, not the judged {commit[:12]}"
    mine = [c for c in checks if c.subject == subject]
    if not mine:
        return f"{ev.id}: {where} has no verifier record in this report"
    bad = [c for c in mine if c.status != "VERIFIED"]
    if bad:
        return f"{ev.id}: {bad[0].reason}"
    if not any(c.check_id == "G2" and c.provenance == ref for c in mine):
        return f"{ev.id}: {where} does not match its VERIFIED G2 record (edited after the scan?)"
    if ev.dependency is not None and not any(
        c.check_id == "G3" and c.provenance == ev.dependency for c in mine
    ):
        return f"{ev.id}: dependency {ev.dependency.package} does not match its VERIFIED G3 record"
    return None


def link_verified(link, checks: list[GroundingResult], record_id: str, commit: str) -> str | None:
    """None when a violated-decision link of an undocumented record (L-042) is backed by
    its own VERIFIED G1 row in ``checks``; else why not. Same rule as evidence: the ADR
    quote is displayed only when this report holds the verifier record for exactly it."""
    ref = link.source
    where = f"{ref.path}:{ref.line_start}"
    if not location_ok(ref):
        return f"{link.claim_id}: {where} is not a canonical repo-relative path with lines >= 1"
    if ref.commit != commit:
        return f"{link.claim_id}: {where} is from commit {ref.commit[:12]}, not {commit[:12]}"
    mine = [c for c in checks if c.subject == f"{record_id}/{link.claim_id}"]
    if not any(
        c.check_id == "G1" and c.status == "VERIFIED" and c.provenance == ref for c in mine
    ) or any(c.status != "VERIFIED" for c in mine):
        return (
            f"{link.claim_id}: the quoted ADR line {where} has no matching VERIFIED G1 "
            "record in this report"
        )
    return None


def claim_quote_problem(
    cr: ClaimResult, decision: DecisionResult | None
) -> tuple[str, bool] | None:
    """None when the ADR quote a reporter would display for ``cr`` (``claim.source``) is
    backed by a VERIFIED G1 record in this report; else ``(reason, contradicted)``.

    ``contradicted`` is True when the claim's own G1 record exists and says something
    else (a G1 mismatch: exit 3). A report written before L-037 has no claim record; then
    the quote must lie inside its decision's VERIFIED G1 record (same file and commit,
    lines inside, normalised quote contained), else it is not shown (L-037, S2-5)."""
    c = cr.claim
    src = c.source
    g1 = cr.g1
    if g1 is not None:
        if g1.check_id != "G1" or g1.status != "VERIFIED":
            return f"{c.id}: the claim's G1 record is not a VERIFIED G1 row", True
        if g1.provenance != src:
            return (
                f"{c.id}: the claim's ADR quote or location does not match its VERIFIED G1 "
                "record (edited after the scan?)",
                True,
            )
        return None
    if decision is None:
        return f"{c.id}: no G1 record for the claim or its decision in this report", False
    d = decision.g1
    dp = d.provenance
    if d.check_id != "G1" or d.status != "VERIFIED" or not isinstance(dp, Provenance):
        return f"{c.id}: its decision {decision.id} has no VERIFIED G1 record", False
    inside = (
        src.path == dp.path
        and src.commit == dp.commit
        and dp.line_start <= src.line_start <= src.line_end <= dp.line_end
        and bool(normalise(src.quote))
        and normalise(src.quote) in normalise(dp.quote)
    )
    if not inside:
        return (
            f"{c.id}: the claim's ADR quote is not inside the VERIFIED G1 record of "
            f"{decision.id} (and the report holds no G1 record for the claim)",
            False,
        )
    return None


def decision_quote_problem(d: DecisionResult) -> str | None:
    """A decision whose VERIFIED G1 record names another source than the one shown."""
    if d.g1.status == "VERIFIED" and d.g1.provenance != d.source:
        return (
            f"{d.id}: the decision's ADR quote or location does not match its VERIFIED G1 "
            "record (edited after the scan?)"
        )
    return None


INCOMPLETE_REASON = (
    "evidence incomplete: the report lists {n} file(s) not read, so no claim may be shown "
    "as HOLDING"
)


@dataclass(frozen=True)
class Finding:
    """A judged claim shown under its status: every evidence item passed the cross-check."""

    result: ClaimResult
    claim: Claim
    verdict: Verdict
    evidence: tuple[Evidence, ...]
    decision: DecisionResult | None

    @property
    def id(self) -> str:
        return self.claim.id

    @property
    def status(self) -> str:
        return self.verdict.status

    @property
    def in_change(self) -> bool | None:
        """PR mode: does the change touch this claim? None outside PR mode."""
        return self.result.in_change

    def primary(self) -> Evidence | None:
        """The evidence item a finding is located at: the first one against the claim."""
        for ev in self.evidence:
            if ev.relation in AGAINST_RELATIONS:
                return ev
        return self.evidence[0] if self.evidence else None


@dataclass(frozen=True)
class Undocumented:
    record: UndocumentedDecision
    evidence: tuple[Evidence, ...]
    draft: DraftADR | None


@dataclass(frozen=True)
class Unverified:
    """One *Could not verify* entry. ``anchor`` is the ADR line to locate it at (never
    the unverified code line); ``provenance`` is what the failed item cited, as data."""

    kind: str
    id: str
    check_id: str | None
    reasons: tuple[str, ...]
    decision_id: str | None = None
    claim_id: str | None = None
    provenance: Provenance | DependencyRef | None = None
    anchor: Provenance | None = None
    proposed_status: str | None = None
    report_check: bool = False  # True: failed the report-time cross-check, not the scan
    in_change: bool | None = None  # PR mode: the claim's ClaimResult.in_change


@dataclass(frozen=True)
class TimelineRow:
    """One drift-timeline entry as a reporter may show it. ``known`` is True only when
    the entry passed every check (module docstring); then ``commit`` (FOUND) or
    ``oldest`` (TRUNCATED) is a fact. Otherwise ``text`` says "first seen: unknown"
    with the reason, and no commit of the entry may be shown."""

    claim_id: str
    known: bool
    status: str  # FOUND / TRUNCATED when known; else the entry's status
    text: str  # one line, e.g. "first violated at 0123456789ab (2026-01-02)"
    commit: str | None = None
    parent: str | None = None
    date: str | None = None
    subject: str | None = None
    oldest: str | None = None
    truncated_by: str | None = None
    search: str | None = None
    commits_in_window: int = 0
    root: bool = False  # FOUND at the root commit: violated since the first commit
    reasons: tuple[str, ...] = ()
    in_change: bool | None = None


@dataclass
class ReportView:
    report: Report
    violated: list[Finding] = field(default_factory=list)
    drifting: list[Finding] = field(default_factory=list)
    holding: list[Finding] = field(default_factory=list)
    unknown: list[Finding] = field(default_factory=list)
    could_not_verify: list[Unverified] = field(default_factory=list)
    undocumented: list[Undocumented] = field(default_factory=list)
    not_judged: list[ClaimResult] = field(default_factory=list)
    decisions: dict[str, DecisionResult] = field(default_factory=dict)
    timeline: list[TimelineRow] = field(default_factory=list)

    def since(self, claim_id: str) -> TimelineRow | None:
        """The timeline row of ``claim_id``, or None when the report has none."""
        return next((t for t in self.timeline if t.claim_id == claim_id), None)

    @property
    def pr_mode(self) -> bool:
        return self.report.metadata.changed_paths is not None or any(
            c.in_change is not None for c in self.report.claims
        )

    @property
    def demoted(self) -> int:
        return sum(1 for u in self.could_not_verify if u.report_check)

    def bucket(self, status: str) -> list[Finding]:
        return {
            "VIOLATED": self.violated,
            "DRIFTING": self.drifting,
            "HOLDING": self.holding,
            "UNKNOWN": self.unknown,
        }[status]


def _anchor(
    item: UnverifiedItem,
    claims: dict[str, Claim],
    decisions: dict[str, DecisionResult],
    adr_paths: set[str],
) -> Provenance | None:
    if item.claim_id and item.claim_id in claims:
        return claims[item.claim_id].source
    if item.kind in ("decision", "claim") and isinstance(item.provenance, Provenance):
        return item.provenance  # the ADR line itself (it is what failed G1)
    if item.decision_id and item.decision_id in decisions:
        return decisions[item.decision_id].source
    p = item.provenance
    if isinstance(p, Provenance) and p.path in adr_paths:
        return p
    return None


def _sort(items: list[Unverified]) -> list[Unverified]:
    return sorted(
        items,
        key=lambda i: (
            _KIND_ORDER.get(i.kind, 99),
            natural_key(i.id),
            i.check_id or "",
            list(i.reasons),
        ),
    )


_FULL_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
TIMELINE_SUBJECT = "{}/timeline"


def _full(sha: object) -> bool:
    return isinstance(sha, str) and bool(_FULL_SHA.fullmatch(sha))


def timeline_problem(entry: TimelineEntry, finding: Finding | None, commit: str) -> str | None:
    """None when a VERIFIED FOUND / TRUNCATED ``entry`` may be shown as a fact; else why not.

    Plain Python, no git: the G4 re-check itself ran at scan time (its rows are in
    ``entry.checks`` and the ledger). This catches an entry edited after the scan, an
    entry for a claim that is not shown as VIOLATED, and an entry without its own G4
    rows. The commit and parent are bound to the G4 (a) row text, the author date and
    subject to the G4 (d) row text (L-034 D2). Known limit: a coordinated forgery of the
    entry AND its G4 row texts passes here, since a report has no git; ``scan`` catches it,
    and ``driftwarden report --repo PATH --reverify`` re-runs G4 against the repository."""
    cid = entry.claim_id
    if finding is None or finding.status != "VIOLATED":
        return f"{cid}: timeline entry for a claim that is not a verified VIOLATED finding"
    if not entry.checks:
        return f"{cid}: timeline entry has no G4 record in this report"
    subject = TIMELINE_SUBJECT.format(cid)
    for c in entry.checks:
        if c.check_id != "G4" or c.subject != subject:
            return f"{cid}: timeline record {c.check_id}/{c.subject} is not this entry's G4 row"
        if c.status != "VERIFIED":
            return f"{cid}: {c.reason}"
    head = entry.head
    if not _full(head):
        return f"{cid}: timeline head is not a full commit SHA"
    want = finding.verdict.commit or commit
    if head != want:
        return f"{cid}: timeline was built from {str(head)[:12]}, not the judged {str(want)[:12]}"
    if not _full(entry.oldest_available):
        return f"{cid}: timeline window start is not a full commit SHA"
    if entry.status == "FOUND":
        c_sha = entry.first_violating_commit
        if not _full(c_sha):
            return f"{cid}: first violating commit is not a full commit SHA"
        if entry.parent is not None and not _full(entry.parent):
            return f"{cid}: parent of the first violating commit is not a full commit SHA"
        # The G4 row (a) names C and its parent: they must be the entry's own.
        want_a = (
            f"(a) {c_sha[:12]} is the root commit"
            if entry.parent is None
            else f"(a) {entry.parent[:12]} is the first parent of {c_sha[:12]}"
        )
        if not any(c.reason == want_a for c in entry.checks):
            return f"{cid}: first violating commit or parent does not match its G4 record"
        # D2: the G4 (d) row names C's canonical author date and sanitised subject.
        want_d = g4_date_subject_row(c_sha, entry.author_date, entry.subject)
        if not any(c.reason == want_d for c in entry.checks):
            return f"{cid}: author date or subject does not match its G4 record"
        at = c_sha
    else:
        at = entry.oldest_available
    if not entry.evidence:
        return f"{cid}: timeline entry without evidence"
    for ev in entry.evidence:
        if not location_ok(ev.ref):
            return f"{cid}: timeline evidence {ev.id} is not at a canonical path with lines >= 1"
        if ev.ref.commit != at:
            return (
                f"{cid}: timeline evidence {ev.id} is from {ev.ref.commit[:12]}, not {str(at)[:12]}"
            )
    return None


def undated_reason(entry: TimelineEntry) -> str | None:
    """Why a G4-VERIFIED entry still names no first violating commit (TRUNCATED: violated
    at every commit that could be searched; NOT_VIOLATED_AT_HEAD: the offline rules do
    not reproduce the verdict), or None for a FOUND entry. Such a claim's timeline is
    *Could not verify*: its first violating commit is never guessed."""
    if entry.status == "TRUNCATED":
        why = (
            "shallow clone: older commits are not available"
            if entry.truncated_by == "shallow"
            else f"only the newest {entry.commits_in_window} commits were searched"
        )
        return (
            "first violating commit not found: the claim is violated at every searched "
            f"commit ({why})"
        )
    if entry.status == "NOT_VIOLATED_AT_HEAD":
        return (
            "first violating commit not found: the offline rules do not reproduce this "
            "violation at the scanned commit"
        )
    return None


def _timeline_rows(
    report: Report, violated: dict[str, Finding]
) -> tuple[list[TimelineRow], list[Unverified]]:
    """The timeline as reporters may show it, and a *Could not verify* item for every
    entry that claimed VERIFIED but failed :func:`timeline_problem` (report_check), for
    a duplicate entry, and for a MISMATCH entry a saved report lists nowhere else."""
    rows: list[TimelineRow] = []
    cnv: list[Unverified] = []
    seen: set[str] = set()
    counts = Counter(e.claim_id for e in report.timeline)
    listed = {(i.kind, i.id) for i in report.could_not_verify}
    claims = {c.claim.id: c.claim for c in report.claims}
    for e in report.timeline:
        cid = e.claim_id
        claim = claims.get(cid)
        f = violated.get(cid)
        item_id = TIMELINE_SUBJECT.format(cid)
        problem: str | None = None
        if counts[cid] > 1:  # fail closed: no entry of an ambiguous claim is shown
            problem = f"{cid}: more than one timeline entry for the claim"
            if cid in seen:
                rows.append(
                    TimelineRow(claim_id=cid, known=False, status=e.status,
                                text="first seen: unknown (duplicate timeline entry)",
                                reasons=(problem,))
                )  # fmt: skip
                continue
        seen.add(cid)
        base: dict[str, Any] = dict(
            kind="check",
            id=item_id,
            check_id="G4",
            decision_id=claim.decision_id if claim else None,
            claim_id=cid,
            anchor=claim.source if claim else None,
        )
        if e.grounding != "VERIFIED" or e.status == "UNKNOWN":
            why = tuple(e.reasons) or ("timeline entry is not VERIFIED",)
            if ("check", item_id) not in listed and problem is None:
                cnv.append(Unverified(**base, reasons=why))
            rows.append(
                TimelineRow(
                    claim_id=cid,
                    known=False,
                    status=e.status,
                    text="first seen: unknown (the timeline entry did not pass G4)",
                    reasons=why,
                )
            )
            continue
        undated = undated_reason(e)
        if undated is not None:
            # VERIFIED by G4, but it dates nothing: the first violating commit is not known.
            if ("check", item_id) not in listed and problem is None:
                cnv.append(Unverified(**{**base, "check_id": None}, reasons=(undated,)))
            rows.append(
                TimelineRow(
                    claim_id=cid,
                    known=False,
                    status=e.status,
                    text=f"first seen: could not verify ({undated})",
                    reasons=(undated,),
                )
            )
            continue
        if problem is None:
            problem = timeline_problem(e, f, report.metadata.commit)
        if problem is not None:
            cnv.append(Unverified(**base, reasons=(problem,), report_check=True))
            rows.append(
                TimelineRow(
                    claim_id=cid,
                    known=False,
                    status=e.status,
                    text="first seen: unknown (the timeline entry failed the report check)",
                    reasons=(problem,),
                )
            )
            continue
        assert e.first_violating_commit is not None
        day = (e.author_date or "")[:10]
        text = f"first violated at {e.first_violating_commit[:12]}" + (f" ({day})" if day else "")
        if e.parent is None:
            text += ", violated since the first commit"
        rows.append(
            TimelineRow(
                claim_id=cid,
                known=True,
                status=e.status,
                text=text,
                commit=e.first_violating_commit,
                parent=e.parent,
                date=(e.author_date or "")[:10] or None,
                subject=e.subject,
                oldest=e.oldest_available,
                truncated_by=e.truncated_by,
                search=e.search,
                commits_in_window=e.commits_in_window,
                root=e.status == "FOUND" and e.parent is None,
            )
        )
    return rows, cnv


def build_view(report: Report) -> ReportView:
    """Partition ``report`` into what may be shown as fact and what could not be verified."""
    decisions = {d.id: d for d in report.decisions}
    claims = {c.claim.id: c.claim for c in report.claims}
    adr_paths = {d.source.path for d in report.decisions}
    view = ReportView(report=report, decisions=decisions)
    cnv: list[Unverified] = []
    for item in report.could_not_verify:
        cnv.append(
            Unverified(
                kind=item.kind,
                id=item.id,
                check_id=item.check_id,
                reasons=tuple(item.reasons) or ("no reason recorded",),
                decision_id=item.decision_id,
                claim_id=item.claim_id,
                provenance=item.provenance,
                anchor=_anchor(item, claims, decisions, adr_paths),
                proposed_status=item.proposed_status,
            )
        )
    listed_verdicts = {u.claim_id for u in cnv if u.kind == "verdict"}
    listed = {(u.kind, u.id) for u in cnv}
    for d in report.decisions:
        why = decision_quote_problem(d)
        if why is not None and ("decision", d.id) not in listed:
            cnv.append(
                Unverified(
                    kind="decision",
                    id=d.id,
                    check_id="G1",
                    reasons=(why,),
                    decision_id=d.id,
                    provenance=d.g1.provenance,
                    anchor=None,
                    report_check=True,
                )
            )

    for cr in report.claims:
        v = cr.verdict
        if not cr.judged or v is None:
            view.not_judged.append(cr)
            continue
        claim = cr.claim
        if v.could_not_verify:
            if claim.id not in listed_verdicts:  # a saved report missing its item
                cnv.append(
                    Unverified(
                        kind="verdict",
                        id=claim.id,
                        check_id=None,
                        reasons=tuple(v.reasons),
                        decision_id=claim.decision_id,
                        claim_id=claim.id,
                        provenance=claim.source,
                        anchor=claim.source,
                        proposed_status=v.proposed_status,
                    )
                )
            continue
        quote = claim_quote_problem(cr, decisions.get(claim.decision_id))
        if quote is not None:
            # The ADR sentence a reporter would display is not the verified one (S2-5).
            why, contradicted = quote
            cnv.append(
                Unverified(
                    kind="verdict",
                    id=claim.id,
                    check_id="G1" if contradicted else None,
                    reasons=(why,),
                    decision_id=claim.decision_id,
                    claim_id=claim.id,
                    provenance=cr.g1.provenance if cr.g1 is not None else None,
                    anchor=cr.g1.provenance
                    if cr.g1 is not None and isinstance(cr.g1.provenance, Provenance)
                    else None,
                    proposed_status=v.status,
                    report_check=True,
                )
            )
            continue
        if v.status == "HOLDING" and report.skipped_files:
            # L-037: a saved report that lists files not read cannot hold a HOLDING.
            cnv.append(
                Unverified(
                    kind="verdict",
                    id=claim.id,
                    check_id=None,
                    reasons=(INCOMPLETE_REASON.format(n=len(report.skipped_files)),),
                    decision_id=claim.decision_id,
                    claim_id=claim.id,
                    provenance=claim.source,
                    anchor=claim.source,
                    proposed_status=v.status,
                    report_check=True,
                )
            )
            continue
        commit = v.commit or report.metadata.commit
        problems = [
            p
            for ev in v.evidence
            if (p := evidence_verified(ev, v.checks, f"{claim.id}/{ev.id}", commit)) is not None
        ]
        if problems or (v.status in ("VIOLATED", "DRIFTING") and not v.evidence):
            cnv.append(
                Unverified(
                    kind="verdict",
                    id=claim.id,
                    check_id="G2",
                    reasons=tuple(problems or [f"a {v.status} verdict without evidence"]),
                    decision_id=claim.decision_id,
                    claim_id=claim.id,
                    provenance=claim.source,
                    anchor=claim.source,
                    proposed_status=v.status,
                    report_check=True,
                )
            )
            continue
        view.bucket(v.status).append(
            Finding(
                result=cr,
                claim=claim,
                verdict=v,
                evidence=tuple(v.evidence),
                decision=decisions.get(claim.decision_id),
            )
        )

    drafts = {d.record_id: d for d in report.drafts if not d.could_not_verify and d.markdown}
    for rec in report.undocumented:
        problems = [
            p
            for ev in rec.evidence
            if (p := evidence_verified(ev, rec.checks, f"{rec.id}/{ev.id}", rec.commit)) is not None
        ]
        problems += [
            p
            for link in rec.violates
            if (p := link_verified(link, rec.checks, rec.id, rec.commit)) is not None
        ]
        if rec.could_not_verify:
            problems = list(rec.reasons) or ["record is not VERIFIED"]
        elif not rec.evidence:
            problems.append("an undocumented decision without evidence")
        if problems:
            cnv.append(
                Unverified(
                    kind="undocumented",
                    id=rec.id,
                    check_id="G2",
                    reasons=tuple(problems),
                    report_check=True,
                )
            )
            continue
        view.undocumented.append(
            Undocumented(record=rec, evidence=tuple(rec.evidence), draft=drafts.get(rec.id))
        )

    rows, tl_cnv = _timeline_rows(report, {f.id: f for f in view.violated})
    cnv += tl_cnv

    in_change = {c.claim.id: c.in_change for c in report.claims}
    view.timeline = [replace(t, in_change=in_change.get(t.claim_id)) for t in rows]
    cnv = [
        replace(u, in_change=in_change.get(u.claim_id)) if u.claim_id in in_change else u
        for u in cnv
    ]
    view.could_not_verify = _sort(cnv)
    return view


def disclosure_notes(notes: list[str] | tuple[str, ...]) -> list[str]:
    """The verdict notes every reporter shows next to the evidence: evidence that was
    found but is not cited because its path cannot be cited (L-039 N4; shown everywhere
    since L-040, F-3, not only in the JSON)."""
    return [n for n in notes if n.startswith(f"{UNCITED_NOTE_PREFIX}:") and "not cited" in n]


def drift_score(by_status: dict[str, int]) -> float | None:
    """The pipeline's definition (``report.model``): (DRIFTING + VIOLATED) /
    (HOLDING + DRIFTING + VIOLATED); UNKNOWN is left out; None when nothing was decided."""
    decided = by_status["HOLDING"] + by_status["DRIFTING"] + by_status["VIOLATED"]
    return (by_status["DRIFTING"] + by_status["VIOLATED"]) / decided if decided else None


def exit_code_for(by_status: dict[str, int], g1_mismatch: bool) -> int:
    """3 for a G1 mismatch (wins), 1 for a VIOLATED claim, else 0 (as ``scan``)."""
    return 3 if g1_mismatch else 1 if by_status["VIOLATED"] else 0


@dataclass(frozen=True)
class ViewStats:
    """Counts and scores computed from what a view shows, never from the stored summary."""

    by_status: dict[str, int]
    drift_score: float | None
    exit_code: int

    @property
    def unknown(self) -> int:
        return self.by_status["UNKNOWN"]


def view_stats(view: ReportView) -> ViewStats:
    """THE drift score and status counts for every reporter (L-012b): HOLDING, DRIFTING and
    VIOLATED are the verified findings the view shows; every other judged claim (UNKNOWN,
    Could not verify, demoted by the cross-check) counts as UNKNOWN. So a raw, edited
    report renders the same numbers as its ``regate``-d form."""
    judged = sum(1 for c in view.report.claims if c.judged and c.verdict is not None)
    shown = {st: len(view.bucket(st)) for st in ("HOLDING", "DRIFTING", "VIOLATED")}
    by_status = {**shown, "UNKNOWN": judged - sum(shown.values())}
    by_status = {st: by_status[st] for st in VERDICT_STATUSES}
    g1 = any(u.check_id == "G1" for u in view.could_not_verify)
    return ViewStats(
        by_status=by_status,
        drift_score=drift_score(by_status),
        exit_code=exit_code_for(by_status, g1),
    )


REGATE_REASON = "re-render: no matching VERIFIED ledger record"


def regate(report: Report) -> Report:
    """``report`` with the :func:`build_view` checks applied to the data itself (L-012 D1).

    ``driftwarden report`` calls this once on a loaded Report before rendering any format,
    so JSON, Markdown, SARIF and HTML agree. A finding that fails the cross-check becomes
    ``UNKNOWN`` / ``MISMATCH`` (its ``proposed_status`` kept), an undocumented record that
    fails is removed with its draft, each one gets a *Could not verify* item whose first
    reason is ``REGATE_REASON``, and the summary, drift score and exit code are recomputed.
    A report that passes is returned unchanged (same object), so a fresh scan's JSON
    round-trips byte for byte. Known limit: a file whose ledger rows were forged too cannot
    be caught without re-scanning (``report`` re-renders; ``scan`` verifies).
    """
    view = build_view(report)
    listed = {(i.kind, i.id) for i in report.could_not_verify}
    new = [u for u in view.could_not_verify if u.report_check or (u.kind, u.id) not in listed]
    if not new:
        return report
    demoted_claims = {u.claim_id for u in new if u.kind == "verdict" and u.claim_id}
    demoted_records = {u.id for u in new if u.kind == "undocumented"}
    demoted_timeline = {
        u.claim_id: u for u in new if u.report_check and u.check_id == "G4" and u.claim_id
    }

    claims: list[ClaimResult] = []
    for cr in report.claims:
        v = cr.verdict
        if cr.claim.id in demoted_claims and v is not None and not v.could_not_verify:
            why = next(u for u in new if u.claim_id == cr.claim.id)
            data = v.model_dump()
            data.update(
                status="UNKNOWN",
                grounding="MISMATCH",
                proposed_status=v.status,
                reasons=[REGATE_REASON, *why.reasons],
                rationale=f"{REGATE_REASON} (was {v.status})",
            )
            cr = cr.model_copy(update={"verdict": Verdict.model_validate(data)})
        claims.append(cr)

    items = list(report.could_not_verify)
    for u in new:
        reasons = (
            list(u.reasons)
            if u.reasons and u.reasons[0] == REGATE_REASON
            else [
                REGATE_REASON,
                *u.reasons,
            ]
        )
        items.append(
            UnverifiedItem(
                kind=u.kind,  # type: ignore[arg-type]
                id=u.id,
                check_id=u.check_id,
                reasons=reasons,
                decision_id=u.decision_id,
                claim_id=u.claim_id,
                provenance=u.provenance,
                proposed_status=u.proposed_status,  # type: ignore[arg-type]
            )
        )
    items.sort(
        key=lambda i: (_KIND_ORDER.get(i.kind, 99), natural_key(i.id), i.check_id or "", i.reasons)
    )
    undocumented = [r for r in report.undocumented if r.id not in demoted_records]
    drafts = [d for d in report.drafts if d.record_id not in demoted_records]
    timeline: list[TimelineEntry] = []
    for e in report.timeline:
        u = demoted_timeline.get(e.claim_id)
        if u is not None and e.grounding == "VERIFIED":
            data = e.model_dump()
            data.update(
                status="UNKNOWN",
                grounding="MISMATCH",
                proposed_status=e.status,
                reasons=[REGATE_REASON, *u.reasons],
            )
            e = TimelineEntry.model_validate(data)
        timeline.append(e)

    judged = [c for c in claims if c.judged and c.verdict is not None]
    by_status = {st: sum(1 for c in judged if c.status == st) for st in VERDICT_STATUSES}
    drift = drift_score(by_status)
    exit_code = exit_code_for(by_status, any(i.check_id == "G1" for i in items))
    summary = report.summary.model_copy(
        update={
            "claims_judged": len(judged),
            "by_status": by_status,
            "unknown": by_status["UNKNOWN"],
            "could_not_verify": len(items),
            "undocumented": len(undocumented),
            "drafts": len(drafts),
            "drift_score": drift,
            "exit_code": exit_code,
        }
    )
    return report.model_copy(
        update={
            "claims": claims,
            "could_not_verify": items,
            "undocumented": undocumented,
            "drafts": drafts,
            "timeline": timeline,
            "summary": summary,
        }
    )


_SHA = re.compile(r"[0-9a-f]{7,64}")


def valid_sha(commit: str | None) -> bool:
    """A lowercase hex SHA (or WORKTREE): anything else comes from an edited report."""
    return commit == WORKTREE or (commit is not None and bool(_SHA.fullmatch(commit)))


def full_sha(commit: str | None) -> str:
    """``commit`` for display, or ``invalid`` when it is not a hex SHA (L-012 D4)."""
    if not valid_sha(commit):
        return "invalid"
    return "worktree" if commit == WORKTREE else str(commit)


def short_sha(commit: str | None) -> str:
    """Seven hex digits, ``worktree``, or ``invalid`` for anything that is not a SHA."""
    if not valid_sha(commit):
        return "invalid"
    return "worktree" if commit == WORKTREE else str(commit)[:7]


__all__ = [
    "AGAINST_RELATIONS",
    "Finding",
    "ReportView",
    "TimelineRow",
    "Undocumented",
    "Unverified",
    "ViewStats",
    "REGATE_REASON",
    "build_view",
    "canonical_path",
    "claim_quote_problem",
    "decision_quote_problem",
    "drift_score",
    "exit_code_for",
    "evidence_verified",
    "full_sha",
    "location_ok",
    "regate",
    "short_sha",
    "timeline_problem",
    "undated_reason",
    "valid_sha",
    "view_stats",
]
