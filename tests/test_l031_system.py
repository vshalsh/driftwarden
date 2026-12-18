"""L-031 system test (Sonnet, system tester) against origin/L-031-recall @ ca4dda8.

Acceptance (ledger L-031): VIOLATED recall >= 0.85 on the corpus AND on a held-out set written by
the tester from the six family descriptions only (not Opus's tests/test_l031_heldout.py), with
precision >= 0.90.

Method. ``l031_sys_data`` holds 276 positive sentences (>= 40 per family, truth label = the claim a
reader would extract) and 173 hard negatives (>= 25 per family: hedges, conditions, rejected
alternatives, history, permission, scope qualifiers, one person decided, reported speech,
examples, quotes). ``l031_sys_eval`` writes each sentence as its own ADR into ONE seeded git repo
(every catalog technology is imported inside and outside the allowed directories, so every
correct claim is VIOLATED), then runs the real offline pipeline: scan_adrs -> structure_decision
(rules + G1) -> judge_claims. "VIOLATED recall" = correct claim produced AND judged VIOLATED.
"VIOLATED precision" = of all VIOLATED verdicts, the share that rest on a correct claim.
A negative that yields a claim with an extra key (scope, for, manner ...) is "scoped" and fine;
a bare claim is a leak.

Results (plain ``## Decision`` placement; same sentences, branch vs main e5aa0c2):

    family                        branch recall / prec     main recall / prec
    inverted only (55)            0.727 / 1.000            0.473 / 1.000
    restricted-to (49)            0.592 / 0.967            0.245 / 0.923
    nothing outside Z (43)        0.535 / 0.852            0.093 / 0.286
    decided against (46)          0.609 / 0.933            0.065 / 1.000
    present tense (40)            0.525 / 0.875            0.175 / 0.875
    dependency nouns (43)         0.349 / 1.000            0.023 / 1.000
    TOTAL (276 / 173 negatives)   0.565 / 0.940            0.192 / 0.815

Mixed placement (decision / bullet / preamble / numbered / Consequences / Context): the
Consequences and Context sections are not read at all (a rule stated only there yields no claim;
by design, recorded as D7); on the four read placements the recall is the same as plain +-0.02.
Corpus (bench.run --predictor library): recall 0.935 (29/31), precision 1.000 vs main 0.839.
So the corpus gate is met (in-sample: those phrasings were tuned on), the held-out gate is NOT:
0.565 vs 0.85. Zero-leak generators: test_l024_system / test_l006_system* / test_l015_bench /
test_l031_rules / test_l031_heldout all pass on the branch (5 documented xfails unchanged).

Defects (each red test says in its docstring: 1 which requirement fails, 2 where in the code,
3 how bad):
D1 Sev-1  team-scoped decision / present tense widened to the whole codebase (REGRESSION vs main
          for "The batch team does not use X").
D2 Sev-1  "Code/Modules/Anything outside Z must not/is forbidden to import Y" is a whole-repo
          forbid: the exclusion is dropped, the judge cites the allowed directory (pre-existing,
          but inside the family L-031 set out to fix).
D3 Sev-2  "either X or Y" / "both X and Y" / "anywhere but Z" / "Depending on X" produce junk
          terms ("either Redis", "gateways/" as the forbidden thing).
D4 Sev-2  recall: held-out 0.565 << 0.85 (see the lists of misses in the failing test).
D5 Sev-3  qualified product names become claims ("hosted Redis", "MongoDB Atlas", "Redis cluster
          mode", "MySQL 5.7", category "broker the vendor supports"): UNKNOWN, noise only.
D6 Sev-3  "We do not use Kafka, but the vendor tooling we bought does." -> bare VIOLATED forbid.
D7 Sev-3  Consequences / Context sections are never read.
"""

# ruff: noqa: E501
from __future__ import annotations

import pytest

import l031_sys_data as D
import l031_sys_eval as E
from driftwarden.claims.rules import match_sentence

FAMILIES = ["inv", "res", "out", "dec", "pres", "dep"]


@pytest.fixture(scope="module")
def plain(tmp_path_factory):
    return E.evaluate(str(tmp_path_factory.mktemp("l031plain")), force="decision")


@pytest.fixture(scope="module")
def mixed(tmp_path_factory):
    return E.evaluate(str(tmp_path_factory.mktemp("l031mixed")))


def _fam(sm, fam):
    return E.ratios(sm["fam"][fam])


# ------------------------------------------------------------------------------ set size


def test_heldout_set_size():
    from collections import Counter

    pos = Counter(f for f, _, _ in D.POS)
    neg = Counter(f for f, _ in D.NEG)
    assert all(pos[f] >= 40 for f in FAMILIES), pos
    assert all(neg[f] >= 25 for f in FAMILIES), neg
    assert len({s for _, s, _ in D.POS}) == len(D.POS)


# ------------------------------------------------------------------------------ acceptance


def test_heldout_violated_recall_overall_ge_085(plain):
    """RED. 1. L-031 acceptance: VIOLATED recall >= 0.85 on a held-out set (measured 0.565; main 0.192).
    2. rules.py pattern coverage: misses are phrasing gaps (see the list in the message).
    3. High for the release (S2 not met on unseen phrasings), but fail-closed: every miss is a
    silent no-claim, not a wrong claim."""
    sm = E.summarise(plain)
    r = E.ratios(sm["tot"])
    misses = [
        x["s"]
        for x in plain["rows"]
        if x["kind"] == "pos"
        and not any(c["match"] and c["status"] == "VIOLATED" for c in x["res"])
    ]
    assert r["recall_viol"] >= 0.85, (round(r["recall_viol"], 3), len(misses), misses[:60])


@pytest.mark.parametrize(
    "fam",
    [
        pytest.param(
            f,
            marks=pytest.mark.xfail(
                strict=False,
                reason="L-031 documented limit (Codex round 6, termination rule): 'None of our X "
                "use Y' / 'No X in the codebase uses Y' are disabled (generic-actor claim was "
                "judged repo-wide)",
            ),
        )
        if f == "pres"
        else f
        for f in FAMILIES
    ],
)
def test_heldout_violated_recall_per_family_ge_085(plain, fam):
    """RED for every family. 1. Per-family VIOLATED recall >= 0.85. 2. The family's patterns in
    rules.py (see the family table in the module docstring). 3. Medium: same as the overall test, but
    names which family to work on first (dependency nouns 0.35, nothing-outside 0.54)."""
    sm = E.summarise(plain)
    assert _fam(sm, fam)["recall_viol"] >= 0.85, (fam, sm["fam"][fam])


def test_heldout_violated_precision_overall_ge_090(plain):
    """GREEN (0.94). 1. Precision >= 0.90. Passes overall; see per-family test for the families that dip."""
    assert E.ratios(E.summarise(plain)["tot"])["prec_viol"] >= 0.90


@pytest.mark.parametrize("fam", FAMILIES)
def test_heldout_violated_precision_per_family_ge_090(plain, fam):
    """RED for out (0.85) and pres (0.875). 1. Precision >= 0.90 per family. 2. D1/D2/D6 (wrong or
    widened claims judged VIOLATED). 3. Sev-1: a VIOLATED verdict on a claim that says more than the ADR."""
    assert _fam(E.summarise(plain), fam)["prec_viol"] >= 0.90, E.summarise(plain)["fam"][fam]


def test_no_wrong_violated_claim_on_positives(plain):
    """RED (5). 1. A claim on a positive sentence must be the claim the ADR states; a different claim
    judged VIOLATED is a confidently wrong verdict. 2. outside-Z sentences with a modal on the subject
    ('Code outside adapters/ must not ...') and 'either/both' lists. 3. Sev-1 (D2) / Sev-2 (D3)."""
    wrong = [
        (x["s"], c["kind"], c["rule"])
        for x in plain["rows"]
        if x["kind"] == "pos"
        for c in x["res"]
        if not c["match"] and c["status"] == "VIOLATED"
    ]
    assert not wrong, wrong


def test_no_violated_leak_on_hard_negatives(plain):
    """RED (1 plain: D6; more with the batch-team case in test_team_scope). 1. A hedge / condition /
    alternative / history / reported sentence must not become a bare VIOLATED claim. 2. forbid pattern
    treats 'X, but ...' as a ban on X. 3. Sev-3: contrastive sentence, arguably a real statement."""
    leaks = [
        (x["s"], c["rule"])
        for x in plain["rows"]
        if x["kind"] == "neg"
        for c in x["res"]
        if not c["extra"] and c["status"] == "VIOLATED"
    ]
    assert not leaks, leaks


@pytest.mark.xfail(
    strict=False,
    reason="D5 documented limit (L-031 round 3): a product named with a qualifier the rules "
    "cannot tell from a name ('MongoDB Atlas', 'Kafka Streams library') yields a claim on that "
    "exact name; the judge resolves nothing from it (UNKNOWN), never a VIOLATED on the base product",
)
def test_hard_negatives_make_no_bare_claim_at_all(plain):
    """RED (informational, 9 sentences). 1. A hard negative should give no bare claim, even an UNKNOWN
    one. 2. D5: qualified product names ('hosted Redis', 'MongoDB Atlas', 'Redis cluster mode',
    'MySQL 5.7', 'Kafka Streams library', category 'broker the vendor supports') and 'The batch team
    does not use Redis'. 3. Sev-3 (UNKNOWN noise) except the batch-team case (Sev-1, D1)."""
    bare = [
        (x["s"], c["rule"])
        for x in plain["rows"]
        if x["kind"] == "neg"
        for c in x["res"]
        if not c["extra"]
    ]
    assert not bare, bare


# ------------------------------------------------------------------------------ mixed placements


def test_mixed_placement_recall_on_read_sections(mixed):
    """RED (same gap as the plain test). 1. Recall >= 0.85 on the placements the parser reads
    (Decision / bullet / preamble / numbered). 2. rules.py. 3. High."""
    sm = E.summarise(mixed, ("context", "consequences"))
    assert E.ratios(sm["tot"])["recall_viol"] >= 0.85, sm["tot"]


@pytest.mark.xfail(strict=True, reason="D7: Consequences/Context sections are not scanned (design)")
def test_rule_in_consequences_section_is_read(mixed):
    """XFAIL D7. 1. A rule stated in '## Consequences' is a decision statement. 2. discover/adr.py
    decision_text excludes it. 3. Sev-3: fail-closed, documented in ADR parsing."""
    rows = [x for x in mixed["rows"] if x["kind"] == "pos" and x["w"] == "consequences"]
    assert rows
    assert sum(1 for x in rows if any(c["match"] for c in x["res"])) / len(rows) >= 0.5


# ------------------------------------------------------------------------------ Sev-1 repros


def _claims(s):
    return [(m.kind, m.subject, m.rule) for m in match_sentence(s)]


@pytest.mark.parametrize(
    "s",
    [
        "The batch team does not use Redis.",
        "The billing team decided not to use Kafka.",
        "The payments team decided against Redis.",
        "The data team chose not to use Celery.",
    ],
)
def test_team_scoped_sentence_is_not_a_codebase_wide_ban(s):
    """XFAIL D1 (Sev-1; 'does not use' is a REGRESSION: main keeps subject 'batch team' -> UNKNOWN).
    1. A sentence about one team must not become a whole-codebase ban. 2. The new present-tense /
    decided-against patterns set subject='codebase' for any '<X> team' (the 'We/The team' rule is too
    wide). 3. Sev-1: the judge returns VIOLATED on the whole repo ('forbidden redis present')."""
    out = _claims(s)
    assert all(subj != "codebase" or "actor" in rule or "scope" in rule for _, subj, rule in out), (
        out
    )


@pytest.mark.parametrize(
    "s",
    [
        "Code outside adapters/ must not import boto3.",
        "Modules outside storage/ must not import MongoDB.",
        "Anything outside gateways/ is forbidden to import Stripe.",
        "Files outside infra/ must not use Redis.",
        "Services outside adapters/ may not import boto3.",
        "Packages outside of storage/ cannot use MongoDB.",
        "Everything outside adapters/ is prohibited from importing boto3.",
    ],
)
def test_outside_z_with_modal_keeps_the_exclusion(s):
    """XFAIL D2 (Sev-1, pre-existing on main but in the family L-031 fixes). 1. 'X outside Z must not
    import Y' means Y is allowed in Z: it is a boundary claim, never a bare forbid. 2. The
    _b_must_not / outside handling: the subject text keeps 'outside Z' but the rule is {forbid: [Y]}.
    3. Sev-1: the judge cites Y imported inside Z as a violation (confidently wrong VIOLATED)."""
    out = _claims(s)
    assert all(kind == "boundary" for kind, _, _ in out), out


@pytest.mark.parametrize(
    "s",
    [
        "We decided not to use either Redis or Memcached.",
        # "We decided against both Flask and Django." moved: Codex round 3 rules "both X and Y"
        # a joint-use ban (no claim), see test_l031_rules.test_r3_quantifier_forms
        "No service uses either MySQL or Cassandra.",
        "Import of requests anywhere but gateways/ is prohibited.",
        "Depending on Cassandra is not allowed.",
        "Reliance on Redis is forbidden.",
        "No service uses MongoDB and no service uses Redis.",
    ],
)
def test_list_and_nominal_forms_give_clean_terms(s):
    """XFAIL D3 (Sev-2). 1. Terms must be technology names. 2. clean_term/split_list: 'either X' /
    'both X' / 'Depending on X' / 'Reliance on X' kept as the term; 'anywhere but gateways/' forbids the
    ALLOWED directory (inverted). 3. Sev-2: one ban silently lost or inverted; status UNKNOWN or the
    other term still VIOLATED, so no wrong VIOLATED on Y but the first term is never checked."""
    out = _claims(s)
    assert out
    for _, _, rule in out:
        terms = [t for k in ("forbid", "only", "target") for t in rule.get(k, [])]
        assert terms and all(
            len(t.split()) == 1 and t[0].isupper() or t.islower() and " " not in t for t in terms
        ), out
        assert "gateways/" not in terms
