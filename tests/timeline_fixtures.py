"""Synthetic drift-timeline entries for reporter tests (L-034).

``verified_entry`` builds a FOUND / VERIFIED entry that passes the report-time check
(``report.view.timeline_problem``): its own G4 rows (subject ``<claim>/timeline``, the
``(a)`` row naming C and its parent), full SHAs, head = the judged commit, and evidence
located at C. ``mismatch_entry`` is a G4 MISMATCH entry. Plain data, no git.
"""

from __future__ import annotations

from typing import Any

from driftwarden.grounding.verify import date_subject_text
from driftwarden.models import Evidence, GroundingResult, Provenance
from driftwarden.timeline import TimelineEntry


def _g4(claim_id: str, reason: str, ok: bool = True) -> GroundingResult:
    return GroundingResult(
        check_id="G4",
        status="VERIFIED" if ok else "MISMATCH",
        reason=reason,
        subject=f"{claim_id}/timeline",
    )


def verified_entry(
    claim_id: str,
    commit: str,
    parent: str | None,
    *,
    head: str,
    date: str = "2026-01-02T03:04:05+00:00",
    subject: str = "add pymongo",
    path: str = "requirements.txt",
    line: int = 2,
    quote: str = "pymongo==4.6.0",
) -> TimelineEntry:
    a = (
        f"(a) {commit[:12]} is the root commit"
        if parent is None
        else f"(a) {parent[:12]} is the first parent of {commit[:12]}"
    )
    ev = Evidence(
        id="e1",
        kind="code",
        ref=Provenance(path=path, line_start=line, line_end=line, commit=commit, quote=quote),
        relation="forbidden",
    )
    return TimelineEntry(
        claim_id=claim_id,
        status="FOUND",
        head=head,
        search="exhaustive",
        first_violating_commit=commit,
        parent=parent,
        author_date=date,
        subject=subject,
        evidence=[ev],
        non_monotonic=False,
        oldest_available=parent or commit,
        commits_in_window=2 if parent else 1,
        commits_judged=2 if parent else 1,
        checks=[
            _g4(claim_id, "window: ok"),
            _g4(claim_id, a),
            _g4(claim_id, f"(d) {commit[:12]}: " + date_subject_text(date, subject)),
        ],
    )


def mismatch_entry(claim_id: str, reason: str = "G4: the entry did not re-verify") -> TimelineEntry:
    return TimelineEntry(
        claim_id=claim_id,
        status="UNKNOWN",
        grounding="MISMATCH",
        reasons=[reason],
        checks=[_g4(claim_id, reason, ok=False)],
    )


def as_json(entry: TimelineEntry) -> dict[str, Any]:
    return entry.model_dump(mode="json")


def resubject(t: dict[str, Any], subject: str) -> dict[str, Any]:
    """A coordinated edit of a saved entry (JSON dict): the subject AND its G4 (d) row
    text, so the report-time check still accepts it (used to test how reporters escape a
    hostile subject that is shown)."""
    old = date_subject_text(t.get("author_date"), t.get("subject"))
    new = date_subject_text(t.get("author_date"), subject)
    t["subject"] = subject
    for c in t.get("checks", []):
        if c["reason"].endswith(old):
            c["reason"] = c["reason"][: -len(old)] + new
    return t
