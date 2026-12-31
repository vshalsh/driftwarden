"""L-042: an undocumented technology that violates an existing ADR names that ADR.

Open item from the 2026-12-18 review (see the L-041 entry in DELIVERY_LOG.md): with
"PostgreSQL is the only datastore." and ``pymongo`` in the code, the scan reported the
claim VIOLATED *and* drafted "Use Mongodb for datastore" as if no decision existed. The
draft never mentioned ADR-0001, so accepting it would leave two contradicting ADRs.

Now the record carries ``violates`` (the claims judged VIOLATED / DRIFTING because of
the technology), every reporter shows it, the draft says it in fixed text and quotes the
ADR line, and the link is verified like any other fact (G1, fail closed).

Offline only: no network, no key.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent))

from conftest import GIT_ENV, git  # noqa: E402
from driftwarden.cli import app  # noqa: E402
from driftwarden.config import Config  # noqa: E402
from driftwarden.discover.adr import parse_adr  # noqa: E402
from driftwarden.grounding.ledger import Ledger  # noqa: E402
from driftwarden.llm.base import BaseProvider, LLMResponse, Usage  # noqa: E402
from driftwarden.models import Evidence, Provenance, Verdict, ViolatedClaim  # noqa: E402
from driftwarden.pipeline import run_scan  # noqa: E402
from driftwarden.report import render_html, render_markdown, render_sarif  # noqa: E402
from driftwarden.report.model import Report  # noqa: E402
from driftwarden.report.view import build_view  # noqa: E402
from driftwarden.undocumented import draft_adr, verify_draft, verify_undocumented  # noqa: E402
from driftwarden.undocumented.detect import violated_claims  # noqa: E402
from driftwarden.undocumented.draft import CONFLICT_HEADING, conflict_paragraph  # noqa: E402

ADR_PATH = "docs/adr/0001-use-postgresql.md"
SENTENCE = "PostgreSQL is the only datastore."
TITLE = "Use PostgreSQL as the only datastore"

# --------------------------------------------------------------------------- helpers


def adr(sentence: str = SENTENCE, title: str = TITLE) -> str:
    return f"# 1. {title}\n\n## Status\n\nAccepted\n\n## Decision\n\n{sentence}\n"


def make(tmp_path: Path, extra: dict[str, str], *, sentence: str = SENTENCE, title: str = TITLE):
    """The reproduction: commit 1 = the ADR and PostgreSQL, commit 2 = ``extra``."""
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "commit.gpgsign", "false")
    first = {
        ADR_PATH: adr(sentence, title),
        "requirements.txt": "psycopg2==2.9.9\n",
        "app/db.py": "import psycopg2\n",
    }
    for step, files in (("initial", first), ("add more", extra)):
        for rel, content in files.items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", step)
    return repo


MONGO = {"requirements.txt": "psycopg2==2.9.9\npymongo==4.6.0\n", "app/docs.py": "import pymongo\n"}
REDIS = {"requirements.txt": "psycopg2==2.9.9\nredis==5.0.0\n", "app/cache.py": "import redis\n"}


def scan(repo: Path, tmp_path: Path, **kw) -> Report:
    kw.setdefault("mode", "offline")
    kw.setdefault("draft_adrs", True)
    return run_scan(repo, config=Config(), ledger=Ledger(tmp_path / "ledger"), **kw)


@pytest.fixture
def mongo(tmp_path):
    repo = make(tmp_path, MONGO)
    return repo, scan(repo, tmp_path)


def record(report: Report, rid: str = "UD-datastore-mongodb"):
    return next(r for r in report.undocumented if r.id == rid)


def claims_of(report: Report):
    return [c.claim for c in report.claims]


# --------------------------------------------------------------------------- reproduction


def test_reproduction_the_record_names_the_violated_decision(mongo):
    _, report = mongo
    verdict = next(c.verdict for c in report.claims if c.claim.id == "ADR-0001.c1")
    assert verdict.status == "VIOLATED" and verdict.grounding == "VERIFIED"
    rec = record(report)
    # Still reported: the choice is in the code and no ADR names MongoDB.
    assert rec.status == "UNDOCUMENTED" and rec.grounding == "VERIFIED"
    assert [(v.claim_id, v.decision_id, v.status) for v in rec.violates] == [
        ("ADR-0001.c1", "ADR-0001", "VIOLATED")
    ]
    link = rec.violates[0]
    assert link.decision_title == TITLE
    assert link.source.path == ADR_PATH and link.source.quote == SENTENCE
    assert link.source.commit == rec.commit
    assert link.evidence_ids and set(link.evidence_ids) <= {e.id for e in verdict.evidence}
    # The link has its own VERIFIED G1 row in the record's checks.
    rows = [c for c in rec.checks if c.subject == f"{rec.id}/ADR-0001.c1"]
    assert [(c.check_id, c.status) for c in rows] == [("G1", "VERIFIED")]
    assert rows[0].provenance == link.source


def test_reproduction_the_draft_refers_to_the_violated_decision(mongo):
    _, report = mongo
    (draft,) = report.drafts
    assert draft.status == "DRAFT" and draft.grounding == "VERIFIED"
    md = draft.markdown
    # Before the fix none of these were in the draft: it did not mention ADR-0001 at all.
    assert "ADR-0001" in md
    assert "**This choice goes against an existing decision:** `ADR-0001`" in md
    assert f"(`{TITLE}`), reported as VIOLATED" in md
    assert "TODO: confirm how this relates to `ADR-0001`: supersede or amend that decision" in md
    assert "or remove Mongodb from the code instead of accepting this draft." in md
    section = md.split(CONFLICT_HEADING, 1)[1].split("### Introducing commits", 1)[0]
    assert f"- [ADR-0001.c1] `{ADR_PATH}` lines 9-9 at `{draft.record.commit}`" in section
    assert f"```text\n{SENTENCE}\n```" in section
    # The quoted ADR line is one of the references the gate verified (G1).
    assert draft.record.violates[0].source in draft.evidence_refs
    assert any(
        c.check_id == "G1" and c.status == "VERIFIED" and c.subject.endswith("/ADR-0001.c1")
        for c in draft.checks
    )
    # Still a valid, proposed MADR with the usual title.
    dec = parse_adr(md, "docs/adr/draft.md", draft.record.commit)
    assert dec.title == "Use Mongodb for datastore" and dec.status == "proposed"


def test_exit_code_and_counts_are_unchanged(mongo):
    _, report = mongo
    assert report.summary.exit_code == 1
    assert report.summary.undocumented == 1 and report.summary.drafts == 1
    assert report.could_not_verify == []


# --------------------------------------------------------------------------- no link


def test_an_undocumented_technology_that_violates_nothing_has_no_link(tmp_path):
    repo = make(tmp_path, REDIS)
    report = scan(repo, tmp_path)
    assert all(c.verdict.status == "HOLDING" for c in report.claims)
    rec = record(report, "UD-cache-redis")
    assert rec.violates == []
    (draft,) = report.drafts
    assert "goes against" not in draft.markdown and "how this relates" not in draft.markdown
    assert "goes against" not in render_markdown(report).lower()


def test_a_technology_the_adr_names_is_documented_not_drafted(tmp_path):
    # "We will not use MongoDB." names MongoDB: the violation is the judge's finding and
    # no undocumented record (so no draft) is made. Unchanged behaviour.
    repo = make(tmp_path, MONGO, sentence="We will not use MongoDB.", title="No MongoDB")
    report = scan(repo, tmp_path)
    assert [c.verdict.status for c in report.claims] == ["VIOLATED"]
    assert all(r.technology != "mongodb" for r in report.undocumented)
    assert all(d.technology != "mongodb" for d in report.drafts)


# --------------------------------------------------------------------------- violated_claims


def _verdict(report: Report) -> Verdict:
    return next(c.verdict for c in report.claims if c.claim.id == "ADR-0001.c1")


def test_only_verified_violated_or_drifting_verdicts_link(mongo):
    _, report = mongo
    rec, v, claims = record(report), _verdict(report), claims_of(report)

    def links(verdict, tech="mongodb", cat="datastore", evidence=rec.evidence, commit=rec.commit):
        return violated_claims(tech, cat, evidence, commit, claims, [verdict])

    assert [x.claim_id for x in links(v)] == ["ADR-0001.c1"]
    holding = Verdict(claim_id=v.claim_id, status="HOLDING", commit=v.commit)
    assert links(holding) == []
    unknown = Verdict(
        claim_id=v.claim_id, status="UNKNOWN", grounding="MISMATCH", reasons=["x"],
        evidence=v.evidence, commit=v.commit,
    )  # fmt: skip
    assert links(unknown) == []
    drifting = v.model_copy(update={"status": "DRIFTING"})
    assert [x.status for x in links(drifting)] == ["DRIFTING"]
    # Another technology, another commit, or a verdict on a claim that is not in the scan.
    assert links(v, tech="redis") == []
    assert links(v, commit="0" * 40) == []
    assert links(v.model_copy(update={"claim_id": "ADR-0009.c1"})) == []


def test_a_supporting_occurrence_is_not_a_violation(mongo):
    _, report = mongo
    rec, v, claims = record(report), _verdict(report), claims_of(report)
    allowed = [e.model_copy(update={"relation": "allowed"}) for e in v.evidence]
    v2 = v.model_copy(update={"evidence": allowed})
    assert violated_claims("mongodb", "datastore", rec.evidence, rec.commit, claims, [v2]) == []


def test_same_technology_in_another_category_links_only_on_its_own_lines(mongo):
    _, report = mongo
    rec, v, claims = record(report), _verdict(report), claims_of(report)
    # A record for the same technology id in a different category (as aws-sdk is both a
    # cloud SDK and a Terraform provider): no link unless the verdict cites its lines.
    elsewhere = [
        Evidence(
            id="e1",
            kind="infra",
            ref=Provenance(
                path="infra/main.tf", line_start=3, line_end=3, commit=rec.commit, quote="x"
            ),
        )
    ]
    args = (rec.commit, claims, [v])
    assert violated_claims("mongodb", "iac-provider", elsewhere, *args) == []
    assert len(violated_claims("mongodb", "iac-provider", rec.evidence, *args)) == 1


def test_a_category_alias_in_the_claim_still_links(mongo):
    # Codex on #49: "PostgreSQL is the only database" gives category "database"; the
    # record's category is the catalog's "datastore". No shared line is needed.
    _, report = mongo
    rec, v = record(report), _verdict(report)
    claim = claims_of(report)[0]
    alias = claim.model_copy(
        update={"subject": "database", "rule": {**claim.rule, "category": "database"}}
    )
    got = violated_claims("mongodb", "datastore", [], rec.commit, [alias], [v])
    assert [x.claim_id for x in got] == ["ADR-0001.c1"]
    # Codex on #49 (second round): a claim that names no category ("We use
    # PostgreSQL." is a require rule with subject "technology") still links, because
    # the record's category is MongoDB's own catalog category.
    bare = claim.model_copy(update={"subject": "technology", "rule": {"only": ["PostgreSQL"]}})
    got = violated_claims("mongodb", "datastore", [], rec.commit, [bare], [v])
    assert [x.claim_id for x in got] == ["ADR-0001.c1"]


def test_claims_may_be_a_generator(tmp_path):
    # Codex on #49: verify_undocumented reads the claims twice (links, coverage).
    repo = make(tmp_path, MONGO)
    report = scan(repo, tmp_path)
    rec = record(report)
    claim = claims_of(report)[0]
    naming = claim.model_copy(update={"rule": {**claim.rule, "only": ["PostgreSQL", "mongodb"]}})
    as_list = verify_undocumented(repo, rec, decisions=[], claims=[naming])
    as_gen = verify_undocumented(repo, rec, decisions=[], claims=(c for c in [naming]))
    assert as_list.could_not_verify and as_gen.could_not_verify
    assert any("documented" in r for r in as_gen.reasons)


def test_without_verdicts_no_record_has_links(tmp_path):
    from driftwarden.undocumented import detect_undocumented

    repo = make(tmp_path, MONGO)
    found = detect_undocumented(repo).findings
    assert [r.id for r in found] == ["UD-datastore-mongodb"] and found[0].violates == []


# --------------------------------------------------------------------------- fail closed


def _forged(rec, **change):
    link = rec.violates[0]
    src = link.source.model_copy(update=change.pop("source", {}))
    return rec.model_copy(update={"violates": [link.model_copy(update={"source": src, **change})]})


@pytest.mark.parametrize(
    "change, why",
    [
        ({"source": {"quote": "MongoDB is the only datastore."}}, "quote"),
        ({"source": {"line_start": 1, "line_end": 1}}, "quote"),
        ({"source": {"commit": "WORKTREE"}}, "not cited at the scanned commit"),
        ({"claim_id": "ADR-0009.c1"}, "not a claim of this scan"),
        ({"decision_id": "ADR-0009"}, "not that claim's"),
    ],
)
def test_a_link_that_does_not_verify_makes_the_record_could_not_verify(mongo, change, why):
    repo, report = mongo
    bad = _forged(record(report), **change)
    out = verify_undocumented(repo, bad, claims=claims_of(report))
    assert out.status == "UNKNOWN" and out.grounding == "MISMATCH"
    assert any("violated claim" in r for r in out.reasons), out.reasons
    assert any(why in r or "not found" in r or "mismatch" in r.lower() for r in out.reasons)
    # ...and yields no draft.
    d = draft_adr(repo, bad, claims=claims_of(report))
    assert d.could_not_verify and d.markdown is None


def test_a_quote_from_another_line_of_the_adr_is_not_that_claims_source(mongo):
    repo, report = mongo
    # A real line of the same ADR (G1 passes) that is not the claim's source.
    bad = _forged(record(report), source={"line_start": 1, "line_end": 1, "quote": f"# 1. {TITLE}"})
    out = verify_undocumented(repo, bad, claims=claims_of(report))
    assert out.could_not_verify and any("not that claim's" in r for r in out.reasons)


def test_a_duplicate_link_is_refused(mongo):
    repo, report = mongo
    rec = record(report)
    out = verify_undocumented(repo, rec.model_copy(update={"violates": rec.violates * 2}))
    assert out.could_not_verify and any("listed twice" in r for r in out.reasons)


def test_the_draft_is_pinned_to_the_record_links(mongo):
    repo, report = mongo
    (draft,) = report.drafts
    claims = claims_of(report)
    assert not verify_draft(repo, draft, claims=claims).could_not_verify
    # Removing the conflict text from the draft, or the links from the record, fails.
    para = conflict_paragraph(draft.record)
    stripped = draft.model_copy(update={"markdown": draft.markdown.replace(para + "\n\n", "")})
    res = verify_draft(repo, stripped, claims=claims)
    assert res.could_not_verify and any("differs from the rendering" in r for r in res.reasons)
    unlinked = draft.model_copy(update={"record": draft.record.model_copy(update={"violates": []})})
    assert verify_draft(repo, unlinked, claims=claims).could_not_verify
    # A forged link in the draft's record: the quoted ADR line fails G1.
    forged = draft.model_copy(
        update={"record": _forged(draft.record, source={"quote": "Any datastore is fine."})}
    )
    res = verify_draft(repo, forged, claims=claims)
    assert res.could_not_verify and res.status == "UNKNOWN"


def test_a_report_whose_link_has_no_g1_record_is_not_shown_as_a_fact(mongo):
    _, report = mongo
    rec = record(report)
    link = ViolatedClaim(
        claim_id="ADR-0001.c1",
        decision_id="ADR-0001",
        status="VIOLATED",
        source=rec.violates[0].source.model_copy(update={"quote": "MongoDB is forbidden."}),
    )
    edited = report.model_copy(
        update={"undocumented": [rec.model_copy(update={"violates": [link]})]}
    )
    view = build_view(edited)
    assert view.undocumented == []
    item = next(u for u in view.could_not_verify if u.id == rec.id)
    assert any("no matching VERIFIED G1" in r for r in item.reasons)
    assert "MongoDB is forbidden." not in render_markdown(edited)


# --------------------------------------------------------------------------- untrusted text


def test_an_adr_title_cannot_add_markdown_to_the_draft(tmp_path):
    title = "Use `PostgreSQL` only <img src=x> [x](http://e.invalid) ## Security"
    repo = make(tmp_path, MONGO, title=title)
    report = scan(repo, tmp_path)
    (draft,) = report.drafts
    assert draft.grounding == "VERIFIED"
    para = conflict_paragraph(draft.record)
    # The title is inside one code span whose fence is longer than any backtick run in it.
    assert f"`` {title} ``" in para
    dec = parse_adr(draft.markdown, "docs/adr/draft.md", draft.record.commit)
    assert dec.title == "Use Mongodb for datastore"
    headings = [ln for ln in draft.markdown.splitlines() if ln.startswith("#")]
    assert not any("Security" in h for h in headings)


class FakeProvider(BaseProvider):
    name = "fake"
    offline = False

    def __init__(self, reply):
        super().__init__("fake-model")
        self.reply = reply

    def _send(self, request):
        return LLMResponse(text=self.reply, model="fake-model", provider="fake", usage=Usage())


def test_the_llm_polish_cannot_remove_the_conflict(mongo):
    repo, report = mongo
    rec = record(report)
    (template,) = report.drafts
    ctx = template.markdown.split("## Context and Problem Statement\n\n", 1)[1].split("\n\n", 1)[0]
    polished = "In short: " + ctx.replace("No ADR in this repository", "No ADR here")
    out = draft_adr(
        repo, rec, provider=FakeProvider(json.dumps({"context": polished})),
        claims=claims_of(report),
    )  # fmt: skip
    assert out.origin == "llm" and out.grounding == "VERIFIED"
    assert polished in out.markdown
    assert conflict_paragraph(rec) in out.markdown and CONFLICT_HEADING in out.markdown


def test_two_decisions_are_both_named(mongo):
    _, report = mongo
    rec = record(report)
    one = rec.violates[0]
    two = one.model_copy(
        update={"claim_id": "ADR-0002.c1", "decision_id": "ADR-0002", "status": "DRIFTING"}
    )
    para = conflict_paragraph(rec.model_copy(update={"violates": [one, two]}))
    assert "goes against existing decisions:**" in para
    assert "`ADR-0001` (`" in para and "reported as VIOLATED; `ADR-0002`" in para
    assert para.count("reported as DRIFTING") == 1


# --------------------------------------------------------------------------- reporters


def test_every_report_format_shows_the_violated_decision(mongo):
    _, report = mongo
    md = render_markdown(report)
    line = next(ln for ln in md.splitlines() if ln.startswith("- Goes against"))
    assert "**ADR-0001.c1**" in line and "reported as VIOLATED" in line and SENTENCE in line
    assert md.index("- Goes against") < md.index("<summary>Draft ADR")

    sarif = json.loads(render_sarif(report))
    res = next(r for r in sarif["runs"][0]["results"] if r["ruleId"] == "undocumented-decision")
    assert "It goes against: ADR-0001.c1 (VIOLATED)." in res["message"]["text"]
    assert res["properties"]["violates"] == [
        {"claimId": "ADR-0001.c1", "decisionId": "ADR-0001", "status": "VIOLATED"}
    ]
    related = [x for x in res["relatedLocations"] if "Goes against" in x["message"]["text"]]
    assert related[0]["physicalLocation"]["artifactLocation"]["uri"] == ADR_PATH

    html = render_html(report)
    card = html.split('id="undocumented"', 1)[1]
    assert "<dt>Goes against</dt>" in card and "ADR-0001.c1" in card and SENTENCE in card

    data = json.loads(report.model_dump_json())
    assert data["undocumented"][0]["violates"][0]["claim_id"] == "ADR-0001.c1"
    assert Report.model_validate(data).undocumented[0].violates == record(report).violates


def test_the_cli_prints_the_violated_decision(tmp_path):
    repo = make(tmp_path, MONGO)
    out = tmp_path / "out"
    res = CliRunner().invoke(
        app,
        ["scan", str(repo), "--mode", "offline", "--draft-adrs", "--out", str(out)],
        env={**GIT_ENV, "COLUMNS": "200"},
    )
    assert res.exit_code == 1, res.output
    text = res.output
    assert "Undocumented UD-datastore-mongodb" in text
    assert "goes against  ADR-0001.c1 (VIOLATED)" in text
    assert "Decisions this choice goes against" in text
