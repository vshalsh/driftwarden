"""Offline rule library: decision text -> typed, testable claims. No LLM, no network.

Two sources, both deterministic:

1. **Phrase patterns** (``RULES``). The decision text is split into sentences;
   each sentence is cleaned (Markdown emphasis and code backticks removed,
   whitespace collapsed, curly quotes straightened) and matched against typed
   patterns such as "X is the only datastore", "must not import Y",
   "no Y outside Z/", "all A must go through B", "we will use X",
   "services communicate only via Q"; and (L-031) inverted and nominal forms: "the only
   <category> is X", "Y imports are restricted to Z/", "Y is only allowed in Z/",
   "nothing / no code outside Z/ may import Y", "we decided not to use Y", "we are not
   going to use Y", "we (will) no longer use Y", "no service uses Y", "A has no
   dependency on Y", "dependencies on Y are not allowed". Patterns are tried in priority order
   (boundary, only, forbid, require); once part of a sentence is claimed by a
   pattern, overlapping matches from later patterns are ignored, so one phrase
   yields one claim. Questions (sentences ending in ``?``) never yield claims.

2. **Front-matter hints**: an ADR may state its rules in YAML front-matter::

       ---
       status: accepted
       driftwarden:
         forbid: [requests, urllib3]
         require: [httpx]
         only: {datastore: [postgresql]}
         boundary: [{target: boto3, allowed_in: [adapters/]}]
         free: "Every service exposes /healthz"
       ---

   ``forbid`` / ``require`` take a string, a list, or ``{subject: [items]}``;
   ``only`` takes ``{category: [items]}`` or a list; ``boundary`` takes one or a
   list of ``{target, allowed_in | via[, subject]}``; ``free`` a string or list.

Every claim carries G1 provenance (``Claim.source``): the ADR path, the 1-based
line range, the commit the ADR was read from, and a verbatim quote. For a
pattern claim the quote is the matched sentence as written in the decision
section (or, if the sentence cannot be quoted cleanly, its whole lines). For a
hint claim it is the hint's own front-matter lines: the team's machine-readable
statement of the decision. The dispatcher (``claims.structure``) re-checks every
quote with ``verify_source_quote()``.

Claim ids produced here are provisional (``<ADR>.c<n>``); the dispatcher
renumbers after merging and de-duplicating.

Precision guards (a missed rule costs recall; an invented or inverted one is a false
VIOLATED, so the library errs towards no claim):

* **Clause coverage** (``_covered``, the one place where matches become claims): a
  match must account for its whole clause. Text it did not capture -- a leading actor
  or location ("In adapters/, ..."), a list member ("PostgreSQL and | Redis are the
  only ..."), a trailing purpose / location / time ("... for analytics", "... in
  production", "(for analytics)"), a relative clause ("... that is not allowed") --
  drops the clause's claims. Only a documented whitelist may be left over: articles,
  linking words ("therefore", "from today"), universal phrases ("for all services",
  "in the codebase", "anywhere", "across the organisation", "as a team", "as a rule"),
  rationale ("because ...", "since ...", "as described by ...") and ADR boilerplate
  ("without a new ADR"). A trailing manner adverb ("directly", "synchronously") is
  captured as ``manner``.
* **Harmless decorations** (L-024) are whitelisted so that the claim survives:
  a leading label or discourse marker is removed before matching (``_LEAD_DECOR``:
  "Decision:", "Outcome:", "Chosen option:" before a full clause, "In summary,",
  "Given the above,", "As a result,", "After a long discussion,", "Note that",
  "Importantly,", "Per ADR-0003,", "The team agreed that", "We decided that"), and so is
  a parenthetical reference (``_ref_paren``: "(see ADR-0007)", "(see the security
  review)", "(approved by Jane Doe)", "(cf. RFC-12, 2024-05-01)") -- only a recognised
  head followed by ids, dates, names after "by" and the closed rationale vocabulary;
  the guards below still see the brackets, and any other bracket ("(see ADR-7, scope:
  payments)", "(see ADR-7, production only)") stays in the text and drops the claim.
  Mid-sentence discourse markers (", as a rule,", ", in summary,", ", therefore,")
  and labels such as "Status: Accepted.", "Final decision:", "Decision (2024-05-01):"
  are removed too.
* **Rationale is a whitelist of closed shapes** (``_strip_rationale``, L-024 D1-D9),
  checked on the whole sentence BEFORE clause splitting, from the marker to the next
  clause punctuation. Vocabulary shapes: every word after the marker must be in a
  closed list of generic goals and reasons (``_RATIONALE_VOCAB``: cost, ops cost,
  complexity, risk, vendor lock-in, consistency, reliability, our expertise, the
  benchmark results, ...) -- "to <goal verb> ..." (reduce, avoid, simplify, keep ...
  simple, ensure, ...), "in order to / so as to <goal verb> ...", "due to / owing to /
  because of / thanks to / based on / given ...", "for <purpose noun> ...", ", which
  <goal verb>s ..."; references ("as discussed in / as per / per / in line with /
  consistent with ...") take ADR / RFC ids and the same vocabulary (names after "by":
  "as described by Michael Nygard"). Reason clauses ("because ...", "since ...", "so
  that ...") may say anything except a place, scope, condition or time ("in", "for",
  "to", "as", "per", "across", "only", "staging", "Q3", "by default", "with the
  legacy system", ...). A whitelisted phrase is removed; any other phrase after a
  marker ("to reduce ops cost for payments", "due to licensing concerns in the EU",
  "to simplify payments", "in order to store sessions", "given the staging
  environment", "given that the flag is on", ", which only runs in production") makes
  the whole sentence yield no claim. A purpose 'to <verb>' with an operational verb
  ("to store sessions") is not a marker at all, so clause coverage drops it, and an
  unmatched region whose only verb is an infinitive ("..., as a rule to access the
  database") is a fragment, not a clause. A contrast ("instead of Kafka", "rather than
  MongoDB or Cassandra") consumes only the contrasted term; a scope after it ("instead
  of Kafka in staging", "instead of Kafka between services") still drops the claim.
  Rationale is never captured as a category ("We will use Kafka for consistency" has
  no ``for``) or a scope ("in order to", "in line with"), and a comma + rationale ends
  a term list ("Do not use Redis, given our expertise" forbids Redis only); a later
  list member that is not name-like ("Redis, as a rule") refuses the whole list.
* Scope qualifiers are never whitelisted: "for <workload>" ("for analytics", "for
  audit logging", "for sessions"), "in <place>", "only in ...", "except", "until",
  "when", "if", "outside", "per service", "as a cache", "between services", "by
  default", "with the legacy system" drop the claim (or are captured, e.g. ``scope``),
  and never end up inside a term (a term stops at "only", "with", "by", "which",
  "that", "between", "everywhere"; "Chosen option: Redis only in staging" is no claim).
* Decision (L-024 D5): a ban directly followed, in its clause, by a comma-less "for
  <abstract noun>" ("Do not use Redis for performance / for security / for cost") is
  read as a workload ("for performance-critical paths"), so that forbid claim is
  dropped (another clause's claims are not touched); with a comma
  (", for security reasons") or leading ("For security reasons, ...") it is rationale.
* Permission and aspiration (L-024) never yield an obligation: "can", "could", "may",
  "might", "is allowed / free / permitted / encouraged / welcome to", "ought to",
  "would like to", "may choose to" inside a require match drop it, and an aspirational
  word drops an only match; a quantified subject ("All services", "Every team") never
  takes a modal into the subject ("Every team can use Django" yields nothing). 'may'
  as a restriction is only meaningful in the boundary patterns ("Only adapters/ may
  import boto3", "Y may be imported only from Z").
* A sentence that reports, hedges, conditions or time-limits a statement yields no
  claim: rejected/dropped proposals and draft labels ("Rejected:", "Proposal:",
  "Option A:", "TODO:", "(draft)", "(TBD)"), reported speech in any tense ("says",
  "said that", "stated that", "suggested", "Nobody thinks ..."), hedges and frequency
  adverbs ("maybe", "generally", "typically", "currently"), conditions and exceptions
  ("if", "unless", "except", "other than", and -- leading or not -- "when",
  "whenever", "wherever", "as long as", a leading "Where ...", and a temporal "while":
  "While migrating, ...", "... while running in CI") and time limits
  ("until", "before", "after", "once", "during", "pending", "this quarter", "for six
  months", "for now"); "After a long discussion," is a discourse marker, not a time
  limit, and is removed first.
* A negator before a match in its clause, or inside a require/only match ("Services
  don't have to use X", "need not", "rarely"), drops it.
* A require/only/boundary term that is one of several alternatives or a bound ("Redis
  or Memcached", "Python 3.11 or later"), no choice ("Chosen option: none"), a
  negative noun phrase ("no external database") or a fragment ("Redis not Memcached",
  "more than one", "[Redis]", "Redis / Memcached") yields no claim. Conjunctive
  members are kept whole ("Only Redis and Memcached may be used" -> both; "outside
  repo/ and db/" -> both allowed).
* Fenced code (CommonMark fence rules), indented code (also inside list items) and
  sections headed "Alternatives considered" / "Rejected" / "Options" are not prose.

Known limits (recall gaps, documented rather than guessed at):

* Clause coverage is lexical and fail-closed: any uncaptured content word outside the
  whitelist drops the claim, so decorations it does not list ("We will use Kafka, our
  long-time favourite", "We will use Kafka; it gives us replay"), a
  purpose with an operational verb ("to share state"), a reference bracket with a
  scope-like word, and mid-sentence markers it does not list ("We will, in summary,
  use X") cost the claim. Conjunctive
  subjects ("PostgreSQL and Redis are the only datastores", "Services and handlers must
  not use X") yield no claim.
* "when" anywhere in a sentence drops it. "while" is kept only as a concession ("While
  Redis is fast, services must not use Redis": the concession is removed) or as a
  contrast that joins two full rules ("Services must use Kafka, while batch jobs must
  use RabbitMQ": both are claimed, L-024 D8); every other "while" is a condition.
* The rationale vocabulary is closed on purpose: a reason it does not list ("to
  reduce remote code execution risk", ", which leaks memory", "to ensure sessions are
  fast") costs the claim. Measured with Sonnet's L-024 generator (231,205 sentences):
  3.2 % of harmless decorations drop the claim (main 70.7 %), 0 scope / condition
  sentences leak a bare claim (main 12,616).
* The guards are lexical: "before", "after", "once", "during", "says", "claims",
  "states", "proposed", "currently", "generally", ... anywhere in a sentence drop it,
  including real rules that merely mention them; exceptions ("except in tests") are
  not modelled.
* Curly-/guillemet-quoted terms ("We will use “Postgres”", "«Zürich-DB»") end the
  term at the quote mark and usually yield no claim.
* L-031 families stay fail-closed: "restricted / limited / confined to Z" and "only
  allowed / used in Z" need Z to be a place (a path, or a phrase ending in package /
  module / layer / directory / folder / namespace / crate): "restricted to caching / admins /
  2 GB / staging / the billing service" yields no claim. "The only <category> is X" refuses
  a category with a clause word or a participle ("The only broker we evaluated / used in
  staging is X") and meta nouns ("The only exception / option / thing ..."). "decided
  not to" / "decided against" / "not going to" need the deciding team as subject ("We",
  "The (architecture) team / board / guild"); "Alice decided not to use X" yields no claim.
  "No <actor> uses Y" refuses an anaphoric object ("this format"). A nominal ban whose
  head has a modifier the pattern does not know ("New dependencies on X", "Direct
  database access from controllers") yields no claim. "today" alone (not "from today" /
  "as of today") is a time limit. An "or" list as the subject of "... are not allowed"
  ("Dependencies on X or Y are banned") yields no claim. A time phrase after "in" on a
  ban ("We decided not to use X in the first release") is captured as ``scope``, as for
  every forbid pattern; the judge resolves no directory from it.
* Remaining inverted / descriptive phrasings: "Services do not communicate via REST",
  "Every service is deployed on Kubernetes", "All HTTP traffic goes through the gateway"
  (no modal; a 'go through' boundary is UNKNOWN for the offline judge anyway).
* A second verbal clause without its own subject ("Services must not use Redis and
  must use PostgreSQL") ends the first claim but yields no claim of its own.
* An allowed channel or route given as alternatives ("only via Kafka or RabbitMQ",
  "through X or Y"), and an "any of" choice ("We will use Redis or Memcached"), yield
  no claim rather than a stricter one.
* Hint keys that differ only in case inside one block (``forbid`` / ``Forbid``) are
  reported as unverified; root ``driftwarden:`` blocks are each cited from their own
  lines (an exact duplicate is reported and the kept one cited).
* A subject with a restrictive determiner ("Some services", "No other service",
  "Only some modules", "Most ...") yields no claim; partial quantifiers are not
  modelled.
* HTML comments are blanked before matching (multi-line, inline, unclosed). The
  masking does not know about code fences: an unclosed ``<!--`` inside a fenced
  example hides the rest of the decision text (fail closed).
* An actor of an active-voice boundary ("Services must not import boto3 outside
  adapters/") is kept as ``actor``; the judge decides how to scope it.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import yaml

from driftwarden.grounding.verify import normalise
from driftwarden.models import Claim, ClaimKind, Decision, Provenance, rule_errors
from driftwarden.text import split_lines

# --------------------------------------------------------------------------- regex parts

# One term: any run of characters except clause punctuation. A dot is allowed only
# inside a token ("Node.js", "v1.2"), never as a sentence end.
_C = r"(?:[^,;:!?()—–\".]|\.(?=\S))"
# A list of terms ("a, b or c"): commas allowed.
_LC = r"(?:[^;:!?()—–\".]|\.(?=\S))"
# A subject in front of a verb: 1-6 word tokens, none of them a verb, modal or
# conjunction (so "X is the only datastore and services must not use Y" gives the
# subject "services", not "is the only datastore and services").
_SUBJ_STOP = (
    r"and|or|but|nor|is|are|was|were|be|been|being|must|may|shall|should|can|could|will|"
    r"would|not|never|do|does|did|that|which|because|so|then|if|when|while|use|uses|"
    # negators and hedges never belong to a subject ("Services don't have to use X")
    r"don't|doesn't|won't|isn't|aren't|can't|cannot|need|needs|no|hardly|rarely|seldom|"
    r"scarcely|generally|usually|typically|normally|currently|presently"
)
_W = rf"(?!(?:{_SUBJ_STOP})\b)[\w.+#/@'-]+"


# Permission / aspiration words (N2): "can", "may", "is allowed to", "is free to", "ought
# to", "would like to", "may choose to" grant an option or state a wish, never an
# obligation, so they must not end up inside a require/only claim (nor in its subject).
# 'may' is only meaningful as a restriction in the boundary patterns ("Only adapters/
# may import boto3", "Y may be imported only from Z").
_PERMISSIVE_WORDS = (
    r"can|could|may|might|ought|would|allowed|permitted|free|encouraged|welcome|able|want|"
    r"wants|wish|wishes|hope|hopes|like|likes|aim|aims|try|tries|strive|strives|prefer|"
    r"prefers|optionally|optional|recommended|suggested|invited"
)
_PERMISSIVE = re.compile(rf"\b(?:{_PERMISSIVE_WORDS})\b", re.IGNORECASE)
# The aspirational subset: "Only X may be used" is a restriction, "Only X ought to" is not.
_ASPIRATIONAL = re.compile(
    r"\b(?:ought|would|might|could|free|encouraged|welcome|want|wants|wish|wishes|hope|hopes|"
    r"like|likes|aim|aims|try|tries|strive|strives|prefer|prefers|optionally|optional|"
    r"recommended|suggested|invited)\b",
    re.IGNORECASE,
)
# A quantified subject ("All services", "Every team") never contains a modal or a
# permission word: "Every team can use Django" has no subject "team can".
_WQ = rf"(?!(?:{_SUBJ_STOP}|{_PERMISSIVE_WORDS}|to)\b)[\w.+#/@'-]+"

# Rationale that may follow "for" / "as" without naming a category or a scope (N4):
# "for consistency", "for security reasons", "as discussed in ADR-3", "as a rule".
_PURPOSE_NOUNS = (
    r"consistency|simplicity|maintainability|security|performance|reliability|portability|"
    r"observability|resilience|scalability|testability|readability|uniformity|"
    r"standardi[sz]ation|safety|stability|clarity|auditability|traceability|operability|"
    r"efficiency|predictability|interoperability|cost|costs|(?:[\w-]+\s+){0,2}reasons"
)
_PURPOSE_FOR = (
    rf"for\s+(?:the\s+sake\s+of\s+)?(?:{_PURPOSE_NOUNS})"
    r"(?=\s*(?:[,.;:!)]|$)|\s+(?:because|since|as|and)\b)"
)
_AS_RATIONALE = (
    r"(?:described|defined|documented|proposed|recommended|outlined|explained|discussed|"
    r"agreed|decided|noted|mentioned|required|per|a\s+rule|a\s+team|a\s+company|"
    r"an\s+organi[sz]ation|standard|such|usual|always)\b"
)


def _term(name: str) -> str:
    return rf"(?P<{name}>{_C}{{1,120}}?)"


def _list(name: str) -> str:
    return rf"(?P<{name}>{_LC}{{1,240}}?)"


def _subj(name: str) -> str:
    return rf"(?<![\w.+#/@'-])(?P<{name}>{_W}(?:\s+{_W}){{0,5}}?)"


# Manner adverbs that qualify a ban/requirement ("must not call X directly"): they end
# a term and are kept on the claim as ``manner``.
_MANNER_WORDS = (
    "directly|indirectly|synchronously|asynchronously|transitively|explicitly|implicitly|"
    "manually|automatically|locally|remotely|globally|dynamically|statically"
)
_STOP_WORDS = (
    "and|or|nor|but|because|so|when|unless|except|without|instead|rather|for|as|in|from|within|"
    "inside|outside|via|through|to|which|that|if|is|are|was|were|will|would|must|may|"
    "should|shall|can|by|on|at|with|using|since|until|where|while|we|only|"
    # rationale starters ("... due to licensing", "... given our expertise", "... per ADR-3")
    "due|owing|given|based|per|thanks|across|throughout|everywhere|between|whose|who|"
    + _MANNER_WORDS
)
# One word of a category noun phrase ("message broker", "HTTP client"): never a clause
# word, so "The only broker we evaluated is X" has no category "broker we evaluated".
_CW = rf"(?!(?:{_STOP_WORDS}|{_SUBJ_STOP}|allowed|permitted|approved|supported)\b)[\w.+#/@'-]+"
# "in order to", "in line with": a rationale, never a location captured as ``scope``
_NOT_SCOPE = (
    r"(?!(?:order|line|keeping|summary|short|practice|general|particular|addition|turn|"
    r"fact|effect|total|principle|future)\b)"
)
# A comma followed by a rationale / purpose phrase ends a term list: "Do not use Redis,
# given our expertise" lists one term, not two (N3); the tail is left to clause coverage.
_RATIONALE_COMMA = (
    r"\s*,\s*(?:given|due|owing|based|as|per|thanks|following|to|for|in\s+order|so\s+as|"
    r"since|because|which|so)\b"
)
# End of a single term: a clause word, clause punctuation, a sentence end or the end.
_STOP = rf"(?=\s+(?:{_STOP_WORDS})\b|\s*(?:[,;:!?()—–\"]|\.(?:\s|$))|\s*$)"
# End of a term list: commas and and/or are part of the list.
_LSTOP = (
    r"(?=\s+(?:without|unless|except|outside|because|in|from|within|inside|for|to|"
    r"when|if|so|since|until|unless|instead|rather|on|at|under|across|throughout|via|"
    r"through|over|during|due|owing|given|based|per|thanks|as|with|by|only|everywhere|"
    r"between|which|that|who|whose|" + _MANNER_WORDS + r")\b|"
    r"\s*(?:[;:!?()—–\"]|\.(?:\s|$))|\s*$|" + _RATIONALE_COMMA + r"|"
    # a new clause after a comma ("Don't use MongoDB, use PostgreSQL"): not a list item
    r"\s*,\s*(?:but|instead|rather|use|prefer|we|they|which|so|and\s+(?:use|prefer))\b|"
    # "(,) and PostgreSQL is the only datastore", "and must use X", "but never Y":
    # a new clause with its own verb, with or without a comma (a plain "X and Y" stays a list)
    r"\s*,?\s+(?:and|but|then)\s+(?:(?:must|shall|should|may|can|cannot|will|won't|do|does|"
    r"don't|never|always|is|are)\b|"
    r"(?:[\w.+#/@'-]+\s+){1,4}?(?:is|are|must|shall|should|will|may|can|cannot)\b))"
)

_VERBS = (
    r"us(?:e|es|ing)|import(?:s|ing)?|depend(?:s|ing)? on|call(?:s|ing)?|access(?:es|ing)?|"
    r"referenc(?:e|es|ing)|includ(?:e|es|ing)|add(?:s|ing)?|introduc(?:e|es|ing)|"
    r"bundl(?:e|es|ing)|install(?:s|ing)?|vendor(?:s|ing)?|adopt(?:s|ing)?|"
    r"run(?:s|ning)?|deploy(?:s|ing)?|instantiat(?:e|es|ing)"
)
_PASSIVE = (
    r"used|imported|added|introduced|called|accessed|deployed|installed|referenced|instantiated"
)
_NEG_MODAL = (
    r"must not|mustn't|shall not|shan't|should not|shouldn't|may not|cannot|can not|can't|"
    r"must never|shall never|should never|may never|will not|won't|will never|do not|don't|"
    r"does not|doesn't|are not to|is not to|are not allowed to|is not allowed to|"
    r"are not permitted to|is not permitted to|are forbidden to|is forbidden to|"
    r"are prohibited from|is prohibited from|are never to|is never to"
)

_I = re.IGNORECASE

# --------------------------------------------------------------------------- term clean-up

_DET = re.compile(
    r"^(?:the|a|an|another|any|our|other|all|some|each|every|this|these|those|its|their|"
    r"additional|extra)\s+",  # not "new": "new services" is narrower than "services"
    _I,
)
_TRAIL = re.compile(r"\s+(?:directly|anymore|any more|at all|again|either|too|also)$", _I)
_PRONOUNS = {
    "it", "this", "that", "these", "those", "they", "them", "we", "you", "which", "there",
    "he", "she", "one", "i", "us", "what", "who", "nothing", "anything", "everything",
    "something", "here", "everyone", "anyone", "nobody", "other", "others", "each other",
    "one another",
}  # fmt: skip
# Not a technology name: a contrast, comparison, coordination or markup fragment
# ("Redis not Memcached", "more than one datastore", "Redis / Memcached", "[Redis]").
_JUNK_TERM = re.compile(
    r"\b(?:not|over|plus|than|versus|vs|must|will|may|shall|should)\b|[\[\]{}<>|\\]|\s/\s|^/$",
    re.IGNORECASE,
)
_LEAD = {
    "we", "have", "has", "had", "decided", "decide", "agreed", "agree", "that", "so", "then",
    "now", "therefore", "thus", "hence", "going", "forward", "from", "today", "on", "in",
    "at", "and", "but", "also", "the", "a", "an", "our", "currently", "henceforth",
    "consequently", "accordingly", "finally", "instead", "all", "every", "each", "any",
}  # fmt: skip


def clean_term(raw: str | None) -> str | None:
    """Trim a captured term: quotes, determiners, trailing adverbs. None if empty or a
    bare pronoun ("this is not allowed" names nothing testable)."""
    if raw is None:
        return None
    t = " ".join(raw.split()).strip(" '\"`.")
    prev = None
    while prev != t:
        prev = t
        t = _DET.sub("", t)
        t = _TRAIL.sub("", t).strip(" '\"`.")
    if not t or t.lower() in _PRONOUNS or not re.search(r"\w", t) or _JUNK_TERM.search(t):
        return None
    return t


_OF_HEAD = re.compile(
    r"^(?:(?:use|usage|uses|import|imports|importing|adoption|introduction|addition|"
    r"inclusion)\s+)?of\s+",
    _I,
)


# A determiner that restricts a subject to part of a group ("Some services", "No other
# service", "Only some modules"): dropping it would broaden the claim, so the subject
# is refused (no claim) instead.
_RESTRICTIVE = frozenset(
    "some most many certain few several both other others another only select specific "
    "particular various one two three a-few".split()
)


def _restricted(words: list[str]) -> bool:
    head = [w.lower() for w in words[:2]]
    return bool(head) and (head[0] in _RESTRICTIVE or head[:2] == ["a", "few"])


def _strip_lead(raw: str | None) -> str | None:
    """Drop filler words in front of a subject ("We decided that PostgreSQL" -> "PostgreSQL",
    "Use of MongoDB" -> "MongoDB"). None for a restricted subject ("Some services")."""
    if raw is None:
        return None
    words = raw.split()
    while len(words) > 1 and words[0].lower() in _LEAD:
        words.pop(0)
    if _restricted(words):
        return None
    return clean_term(_OF_HEAD.sub("", " ".join(words)))


# A positive term that is really an alternative, a bound or the absence of a choice:
# "Redis or Memcached", "Python 3.11 or later", "neither X nor Y", "none". Turning it
# into require/only [X] would be stricter than (or the opposite of) the text.
_NOT_ONE_TERM = re.compile(
    r"\b(?:or|nor|and/or|either|neither|rather than|versus|vs|at least|at most)\b|\+$", _I
)
_NEGATIVE_NP = re.compile(r"(?:no|none|neither|nothing|never|nobody|not)\b", _I)
_NO_CHOICE = {
    "none", "nothing", "n/a", "na", "tbd", "tba", "undecided", "no option", "nothing yet",
    "not decided", "not yet decided", "to be decided", "pending", "unknown", "-",
}  # fmt: skip


def _single_term(x: str | None) -> str | None:
    """``x`` when it names one technology; None for alternatives, bounds and 'none'."""
    x = clean_term(x)
    if not x or _NOT_ONE_TERM.search(x) or x.lower().strip(" .!") in _NO_CHOICE:
        return None
    if _NEGATIVE_NP.match(x):
        return None  # "We use no external database": a prohibition, not a require
    return x


# A word that never occurs inside a technology name: a later list member containing one
# is a clause or a rationale ("Redis, given our expertise", "eval, as a rule"), so the
# whole list is refused rather than half-read.
_NOT_A_NAME = re.compile(
    r"(?<![\w-])(?:given|due|owing|based|since|so|which|because|as|per|thanks|following|to|"
    r"for|in|on|at|of|by|with|from|into|that|this|is|are|was|were|be|been|being|has|have|"
    r"had|do|does|did|we|they|it|our|their|its|us|keeps?|makes?|gives?|means?|lets?|"
    r"allows?|only|everywhere|between)(?![\w-])",
    _I,
)


def split_list(raw: str | None) -> list[str]:
    """``"another database, cache-as-database or document store"`` -> three terms."""
    if raw is None:
        return []
    parts = re.split(r"\s*,\s*(?:(?:and|or|nor)\s+)?|\s+(?:and|or|nor|and/or)\s+", raw)
    out: list[str] = []
    for k, p in enumerate(parts):
        t = clean_term(p)
        if t is None and _JUNK_TERM.search(p):
            return []  # one junk member: the list is not a list of names (fail closed)
        if k and _NOT_A_NAME.search(p):
            return []  # "Redis, given our expertise": a clause, not a second name (N3)
        if t and t not in out:
            out.append(t)
    return out


def _paths(raw: str | None) -> list[str]:
    """Location terms; a token with a ``/`` is taken as the path ("the adapters/ package")."""
    out: list[str] = []
    for t in split_list(raw):
        slashed = [w for w in t.split() if "/" in w]
        for v in slashed or [t]:
            if v not in out:
                out.append(v)
    return out


_VERB_BASE = (
    ("depend", "depend on"),
    ("import", "import"),
    ("us", "use"),
    ("call", "call"),
    ("access", "access"),
    ("referenc", "reference"),
    ("includ", "include"),
    ("add", "add"),
    ("introduc", "introduce"),
    ("bundl", "bundle"),
    ("install", "install"),
    ("vendor", "vendor"),
    ("adopt", "adopt"),
    ("run", "run"),
    ("deploy", "deploy"),
    ("instantiat", "instantiate"),
)


def _base_verb(v: str) -> str:
    low = v.lower()
    for prefix, base in _VERB_BASE:
        if low.startswith(prefix):
            return base
    return low


# --------------------------------------------------------------------------- patterns

Built = tuple[str, dict[str, Any]] | None  # (subject, rule) or None to reject the match


@dataclass(frozen=True)
class RulePattern:
    """One typed phrase pattern of the rule library.

    ``examples`` must each yield a claim from this pattern; ``non_examples`` are
    near misses that must yield none from it. Both are exercised by the tests.
    """

    id: str
    kind: ClaimKind
    description: str
    regexes: tuple[re.Pattern[str], ...]
    build: Callable[[dict[str, str | None]], Built]
    examples: tuple[str, ...] = ()
    non_examples: tuple[str, ...] = ()


def _rx(*sources: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(s, _I) for s in sources)


def _only(x: str | None, cat: str | None, *, default_cat: str | None = None) -> Built:
    raw, cat = clean_term(x), clean_term(cat) or default_cat
    if not raw or not cat:
        return None
    if re.search(r",|&|\band\b", raw, _I):  # "Redis and Memcached": every member
        items = [_single_term(t) for t in split_list(raw)] if not _NOT_ONE_TERM.search(raw) else []
        if not items or not all(items):
            return None
    else:
        one = _single_term(raw)
        items = [one] if one else []
    if not items:
        return None
    return cat.lower(), {"only": items, "category": cat}


def _b_only_category(g: dict) -> Built:
    return _only(_strip_lead(g["x"]), g["cat"])


# Nouns that name a property of the decision, not a technology category: "The only
# exception is ...", "The only option is to ...", "The only thing that matters is ...".
_META_CATEGORY = frozenset(
    """exception exceptions option options thing things way ways requirement requirements
    difference differences change changes rule rules reason reasons problem problems issue
    issues concern concerns constraint constraints question questions alternative
    alternatives candidate candidates choice choices downside downsides drawback drawbacks
    risk risks goal goals concession concessions caveat caveats case cases time person
    people one ones remaining""".split()
)


def _b_only_inverted(g: dict) -> Built:
    """ "The only <category> is X" (L-031)."""
    cat, x = g["cat"] or "", g["x"] or ""
    words = cat.lower().split()
    if not words or words[-1] in _META_CATEGORY or any(w.endswith("ed") for w in words):
        return None  # "The only option is ...", "The only broker evaluated is ..."
    if _CHOICE_CLAUSE.search(x) or _NOT_A_NAME.search(x):
        return None  # "The only option is to use X": a clause, not a name
    return _only(x, cat)


def _b_only_use_for(g: dict) -> Built:
    return _only(g["x"], g["cat"])


def _b_only_via(g: dict) -> Built:
    if not (g.get("o1") or g.get("o2")):
        return None
    who, q = _strip_lead(g["who"]), clean_term(g["q"])
    if not who or not q:
        return None
    return "communication", {"only": [q], "between": who}


_WHOLE_CODEBASE = frozenset(
    {"we", "the team", "our team", "everything", "everyone", "all teams", "engineering",
     "the company", "the organisation", "the organization", "all code"}
)  # fmt: skip


def _b_standardise(g: dict) -> Built:
    who = " ".join((g.get("who") or "we").split()).lower()
    if who not in _WHOLE_CODEBASE:
        return None  # "Services standardise on X": an actor the only-claim cannot carry
    return _only(g["x"], g.get("cat"), default_cat="technology")


_MODAL_IN_TERM = re.compile(r"\b(?:may|must|shall|can|cannot|should|will|is|are)\b", _I)


def _verb_outside_paths(text: str) -> bool:
    """A clause verb in ``text`` outside its path tokens: "storage/ was reviewed" has one;
    "vendor/", "src/access/", "lib/run/" do not (a path segment is not a verb; Codex P2)."""
    return bool(_CLAUSE_VERB.search(re.sub(r"\S*/\S*", " ", text)))


def _b_no_outside(g: dict) -> Built:
    y, z = clean_term(g["y"]), _paths(g["z"])
    if not y or not z or _MODAL_IN_TERM.search(y):
        return None  # "No module may import boto3 outside ...": a clause, not a term
    if _verb_outside_paths(g["z"] or ""):
        # "No code outside storage/ was reviewed", "No module outside infra/ can import X":
        # the location list runs into a verb, so the sentence is not "No Y outside Z"
        return None
    return y.lower(), {"target": [y], "allowed_in": z}


# L-031: a container noun of the codebase ("No code / module / file outside Z may import
# Y"): the restriction is on everything outside Z, not on an actor.
_CODE_NOUNS = (
    r"code|modules?|packages?|files?|components?|class(?:es)?|libraries|library|sources?|"
    r"source\s+files?|directories|directory|folders?|layers?"
)
# A location an allowed_in list may name without a slash: "the persistence package".
_LOCATION_NOUN = re.compile(
    r"\b(?:package|packages|module|modules|layer|layers|directory|directories|folder|"
    r"folders|dir|dirs|namespace|namespaces|crate|crates|subproject|subprojects|tree)$",
    _I,
)


def _located(items: list[str]) -> bool:
    """Every item names a place in the repository: a path ("internal/cache/") or a phrase
    ending in a location noun ("the persistence package"). "caching", "admins", "2 GB",
    "staging", "read-only queries" are not places (L-031: "restricted to" is also used
    for purposes, people, sizes and environments)."""
    return bool(items) and all("/" in t or _LOCATION_NOUN.search(t) for t in items)


_NOMINAL_ACTION = (
    ("import", "import"),
    ("depend", "depend on"),
    ("call", "call"),
    ("referenc", "reference"),
    ("access", "access"),
)


def _nominal_action(noun: str | None) -> str | None:
    """The verb behind a nominal head ("imports of", "dependencies on", "calls to")."""
    low = (noun or "").lower()
    return next((v for p, v in _NOMINAL_ACTION if low.startswith(p)), None)


def _b_nothing_outside(g: dict) -> Built:
    """ "Nothing / No code outside Z may import Y": Y is allowed only inside Z. ``Z`` is an
    exclusion, so "outside A or B" and "outside A and B" both allow A and B."""
    y, raw_z = clean_term(g["y"]), g["out"] or ""
    if not y or _MODAL_IN_TERM.search(y) or _verb_outside_paths(raw_z):
        return None
    if _NOT_ONE_TERM.search(y):
        return None  # "may import X or Y": the forbidden side is a list, not one target
    z = _paths(raw_z)
    if not z:
        return None
    rule: dict[str, Any] = {"target": [y], "allowed_in": z, "action": _base_verb(g["v"])}
    if g.get("manner"):
        rule["manner"] = g["manner"].lower()
    return y.lower(), rule


def _b_restricted_to(g: dict) -> Built:
    """ "Y imports are restricted to Z", "Use of Y is confined to Z", "Y is only allowed in
    Z": a boundary, provided Z names places in the repository."""
    y, z = _strip_lead(g["y"]), _paths(g["z"])
    if not y or not _located(z) or _NOT_ONE_TERM.search(y) or _CLAUSE_VERB.search(y):
        return None
    action = _nominal_action(g.get("head") or g.get("noun"))
    pv = g.get("pv") or g.get("pv2")
    if not action and pv:
        action = _base_verb(pv)
    rule: dict[str, Any] = {"target": [y], "allowed_in": z}
    if action:
        rule["action"] = action
    return y.lower(), rule


def _b_not_outside(g: dict) -> Built:
    """ "(A) must not import Y outside Z": Y allowed only in Z; a named actor A is kept
    as ``actor`` (the restriction is on A's code)."""
    built = _b_no_outside(g)
    if built is None:
        return None
    subject, rule = built
    if g.get("manner"):
        rule = {**rule, "manner": g["manner"].lower()}
    raw_who = g.get("who") or g.get("anyone")  # "Handlers must not" / "No handler may"
    if not raw_who or raw_who.strip().lower() in ("we", "they"):
        return subject, rule
    who = _strip_lead(raw_who)
    if who is None:
        return None
    return subject, {**rule, "actor": [who]}


def _b_only_from(g: dict) -> Built:
    y, z = _strip_lead(g["y"]), _paths(g["z"])
    if not y or not z:
        return None
    return y.lower(), {"target": [y], "allowed_in": z}


def _b_only_actor(g: dict) -> Built:
    y, z = clean_term(g["y"]), _paths(g["z"])
    if not y or not z or _restricted((g["z"] or "").split()):
        return None
    return y.lower(), {"target": [y], "allowed_in": z, "action": _base_verb(g["v"])}


def _b_through(g: dict) -> Built:
    a, b = _strip_lead(g["a"]), clean_term(g["b"])
    if not a or not b:
        return None
    return a.lower(), {"target": [a], "via": [b]}


def _forbid(who: str | None, items: list[str], **extra: Any) -> Built:
    if not items or any(_NOMINAL_IN_TERM.search(t) for t in items):
        return None  # "may add a dependency on X": a nominal phrase, not a name (L-031)
    rule: dict[str, Any] = {"forbid": items}
    rule.update({k: v for k, v in extra.items() if v})
    return (who.lower() if who else "codebase"), rule


# Subjects that name the whole codebase (or a generic group the judge already scopes,
# L-026), never a part of the repository to restrict a present-tense ban to.
_GENERIC_ACTORS = frozenset(
    """code codebase module modules package packages file files component components
    project repository repo application applications app apps system systems service
    services microservice microservices team teams developer developers engineer
    engineers""".split()
)


def _b_no_actor_may(g: dict) -> Built:
    present = g.get("pwho")
    who = _strip_lead(present if present is not None else g.get("who"))
    if not who:
        return None
    if _ANAPHORIC.match(g["y"] or ""):
        return None  # "No decision uses this format": names nothing testable
    extra: dict[str, Any] = {}
    if present is not None and who.lower() not in _GENERIC_ACTORS:
        # "No handler imports boto3" (L-031, Codex P1): the ban is on the handlers' code.
        # The actor is carried explicitly, so the judge restricts the evidence to it, or
        # answers UNKNOWN when no directory / module is named like it -- never repo-wide.
        extra["actor"] = [who]
    return _forbid(who, split_list(g["y"]), action=_base_verb(g["v"]), **extra)


# "this format", "that library", "such tools": a reference back, not a technology name
_ANAPHORIC = re.compile(r"\s*(?:this|that|these|those|such)\b", _I)
# The people who decide, not code: "The architecture team decided not to use X".
_SPEAKER = re.compile(
    r"^(?:we|i|(?:the|our)\s+(?:[\w-]+\s+){0,2}(?:team|teams|board|group|council|committee|"
    r"guild|engineers|architects|organi[sz]ation|company))$",
    _I,
)


def _b_must_not(g: dict) -> Built:
    speaker = g.get("speaker")
    if speaker is not None:
        # "We / The team decided not to use X": only the deciding team speaks for the
        # codebase; "Alice decided not to use X" reports one person's choice (L-031)
        speaker = re.sub(r"'(?:re|m)$", "", " ".join(speaker.split()), flags=_I)
        if not _SPEAKER.match(speaker):
            return None
    raw_who = g.get("who")
    if raw_who and _SPEAKER.match(" ".join(raw_who.split())):
        raw_who = None  # "We will not use X": the team speaking for the whole codebase
    who = _strip_lead(raw_who)
    if raw_who and who is None:
        return None  # "It must not use ..." names no subject we can test
    scope = _paths(g.get("scope"))
    v = g.get("v")
    manner = (g.get("manner") or "").lower()
    return _forbid(
        who, split_list(g["y"]), action=_base_verb(v) if v else None, scope=scope, manner=manner
    )


# A nominal head left inside a term ("New dependencies on X", "Direct database access from
# controllers"): the head was not one the pattern knows, so its modifier ("new", "from
# controllers") would be lost -- no claim (L-031).
_NOMINAL_IN_TERM = re.compile(
    r"\b(?:dependenc(?:y|ies)\s+on|imports?\s+of|calls?\s+to|references?\s+to|"
    r"(?:use|usage)\s+of|access\s+(?:from|to|of))\b",
    _I,
)


def _b_not_allowed(g: dict) -> Built:
    y = _strip_lead(g["y"])
    if not y or _NOMINAL_IN_TERM.search(y):
        return None
    action = _nominal_action(g.get("head"))
    manner = "directly" if g.get("direct") else None
    return _forbid(None, [y], scope=_paths(g.get("scope")), action=action, manner=manner)


def _b_no_dependency(g: dict) -> Built:
    """ "A has no dependency on Y", "A must not take a dependency on Y"."""
    built = _b_must_not({"who": g.get("who"), "y": g["y"], "v": "depend", "manner": None})
    if built is None:
        return None
    subject, rule = built
    if g.get("direct"):
        rule = {**rule, "manner": "directly"}
    return subject, rule


def _b_not_be_used(g: dict) -> Built:
    y = _strip_lead(g["y"])
    if not y:
        return None
    return _forbid(None, [y], action=_base_verb(g["v"]), scope=_paths(g.get("scope")))


def _b_never(g: dict) -> Built:
    raw_who = g.get("who")
    if raw_who and raw_who.strip().lower() in ("we", "they"):
        raw_who = None  # the team speaking for the whole codebase
    who = _strip_lead(raw_who)
    if raw_who and who is None:
        return None  # "It never ..." names no subject we can test
    scope = _paths(g.get("scope"))
    return _forbid(who, split_list(g["y"]), action=_base_verb(g["v"]), scope=scope)


def _require(subject: str | None, x: str | None, cat: str | None) -> Built:
    x = _single_term(x)
    if not x or x.lower().startswith(("only ", "not ")):
        return None
    cat = clean_term(cat)
    rule: dict[str, Any] = {"require": [x]}
    if cat:
        rule["for"] = cat
    return (subject or (cat.lower() if cat else "technology")), rule


# A clause inside a MADR choice: a modal / auxiliary, or a lower-case verb form
_CHOICE_CLAUSE = re.compile(
    r"(?i:\b(?:must|shall|should|will|would|can|cannot|may|might|could|is|are|was|were|be|"
    r"been|has|have|had|do|does|did|need|needs)\b|n't\b)"
    rf"|(?<![\w.+#/@'-])(?:{_VERBS}|{_PASSIVE}|decided|agreed|chose|choose|prefer)"
    r"(?![\w.+#/@'-])"
)


def _b_chosen(g: dict) -> Built:
    x = g["x"] or ""
    if _CHOICE_CLAUSE.search(x) or _NOT_A_NAME.search(x):
        # "Chosen option: some services have to use Redis", "Chosen option: Redis only in
        # staging": a clause or a scoped choice, not a name ("Google Cloud Run", "Microsoft
        # Access", "Octopus Deploy" are names: a capitalised verb-like word is not a verb)
        return None
    return _require("chosen option", g["x"], None)


def _b_must_use(g: dict) -> Built:
    who = _strip_lead(g["who"])
    if not who:
        return None
    return _require(who.lower(), g["x"], g.get("cat"))


def _b_all_use(g: dict) -> Built:
    who = _strip_lead(g["who"])
    if not who:
        return None
    return _require(who.lower(), g["x"], None)


def _b_we_use(g: dict) -> Built:
    return _require(None, g["x"], g.get("cat"))


RULES: tuple[RulePattern, ...] = (
    # ---- boundary -------------------------------------------------------------
    RulePattern(
        "boundary-nothing-outside",
        "boundary",
        '"Nothing / No code outside Z may import Y" (L-031): Y is allowed only inside Z.',
        _rx(
            rf"\b(?:nothing|no\s+(?:{_CODE_NOUNS}))\s+outside\s+(?:of\s+)?"
            rf"(?P<out>{_LC}{{1,240}}?)\s+"
            rf"(?:(?:may|can|shall|must|should|is allowed to|are allowed to|is permitted to|"
            rf"are permitted to)\s+|ever\s+)?"
            rf"(?:(?P<manner>{_MANNER_WORDS})\s+)?(?P<v>{_VERBS})\s+{_term('y')}{_STOP}"
        ),
        _b_nothing_outside,
        examples=(
            "Nothing outside adapters/ may import boto3.",
            "No code outside the db/ package may use psycopg.",
            "No module outside of infra/ imports the AWS SDK.",
            "Nothing outside cache/ or store/ may import Redis.",
        ),
        non_examples=(
            "No code outside storage/ was reviewed.",
            "Nothing outside adapters/ needs boto3.",
            "No other code outside adapters/ may import boto3.",
        ),
    ),
    RulePattern(
        "boundary-no-outside",
        "boundary",
        '"No Y outside Z/": Y is allowed only inside Z.',
        _rx(
            rf"\bno\s+{_term('y')}\s+(?:(?:is|are)\s+(?:allowed|permitted|used)\s+|"
            rf"may\s+be\s+used\s+|(?:imports?|usages?|uses|calls?|access)\s+)?"
            rf"outside\s+(?:of\s+)?{_list('z')}{_LSTOP}"
        ),
        _b_no_outside,
        examples=(
            "No cloud SDK outside adapters/.",
            "No SQL is allowed outside the repository layer.",
            "No boto3 imports outside of `infra/aws/`.",
        ),
        non_examples=("No cloud SDK is used today.", "There is no outside contractor."),
    ),
    RulePattern(
        "boundary-not-outside",
        "boundary",
        '"Y must not be used/imported outside Z".',
        _rx(
            rf"{_subj('y')}\s+(?:must|shall|may|should|can)\s*(?:not|never|n't)\s+be\s+"
            rf"(?:{_PASSIVE})\s+outside\s+(?:of\s+)?{_list('z')}{_LSTOP}",
            # active voice: "(A) must not import Y outside Z", "Never use Y outside Z"
            rf"(?:{_subj('who')}\s+)?"
            rf"(?:(?:{_NEG_MODAL})|\bnever|\bno\s+{_term('anyone')}\s+(?:may|shall|can|must|"
            rf"should|is allowed to|are allowed to))\s+(?:(?P<manner>{_MANNER_WORDS})\s+)?"
            rf"(?:{_VERBS})\s+"
            rf"{_term('y')}\s+outside\s+(?:of\s+)?{_list('z')}{_LSTOP}",
        ),
        _b_not_outside,
        examples=(
            "Cloud SDKs must not be used outside adapters/.",
            "The ORM may not be imported outside of the persistence package.",
            "Services must not import boto3 outside adapters/.",
            "Never import boto3 outside of `adapters/`.",
            "No module may use the ORM outside the persistence package.",
        ),
        non_examples=("Cloud SDKs must not be used.", "Cloud SDKs must be used outside tests."),
    ),
    RulePattern(
        "boundary-only-from",
        "boundary",
        '"Y may be imported only from Z" / "Y may only be used in Z".',
        _rx(
            rf"{_subj('y')}\s+(?:may|can|must|shall|should|will|are to|is to)\s+"
            rf"(?:only\s+be\s+(?:{_PASSIVE})|be\s+(?:{_PASSIVE})\s+(?:only|exclusively|solely))"
            rf"\s+(?:from|in|within|inside|by|through)\s+{_list('z')}{_LSTOP}"
        ),
        _b_only_from,
        examples=(
            "Cloud provider SDKs may be imported only from the `adapters/` package.",
            "Database drivers may only be imported from the persistence layer.",
            "The payments API must be called only by the billing service.",
        ),
        non_examples=(
            "Cloud provider SDKs may be imported from anywhere.",
            "Cloud SDKs may only be discussed in meetings.",
        ),
    ),
    RulePattern(
        "boundary-restricted-to",
        "boundary",
        '"Y imports are restricted to Z", "Use of Y is confined to Z", "Y is only allowed in '
        'Z" (L-031); Z must name a place (a path or "the X package / layer / module").',
        _rx(
            rf"(?:\b(?:the\s+)?(?P<head>use|usage|imports?|access|calls?|dependenc(?:y|ies))"
            rf"\s+(?:of|to|on)\s+)?{_subj('y')}"
            rf"(?:\s+(?P<noun>imports?|usage|use|access|calls?|dependenc(?:y|ies)))?\s+"
            rf"(?:is|are|must\s+be|shall\s+be|will\s+be|should\s+be|has\s+to\s+be|"
            rf"have\s+to\s+be|remains?)\s+(?:strictly\s+)?(?:restricted|limited|confined)\s+"
            rf"to\s+{_list('z')}{_LSTOP}",
            rf"(?:\b(?:the\s+)?(?P<head>use|usage|imports?|access|calls?|dependenc(?:y|ies))"
            rf"\s+(?:of|to|on)\s+)?{_subj('y')}"
            rf"(?:\s+(?P<noun>imports?|usage|use|access|calls?|dependenc(?:y|ies)))?\s+"
            rf"(?:is|are)\s+(?:(?:only|exclusively|solely)\s+(?:allowed|permitted|(?P<pv>{_PASSIVE}))"
            rf"|(?:allowed|permitted|(?P<pv2>{_PASSIVE}))\s+(?:only|exclusively|solely))\s+"
            rf"(?:in|within|inside|from)\s+{_list('z')}{_LSTOP}",
        ),
        _b_restricted_to,
        examples=(
            "Redis imports are restricted to internal/cache/.",
            "Use of boto3 is confined to the adapters package.",
            "psycopg is only allowed in db/.",
            "The ORM is used exclusively in persistence/.",
        ),
        non_examples=(
            "Redis is restricted to caching.",
            "Access is restricted to admins.",
            "Redis is only allowed in staging.",
            "Redis imports are not restricted to cache/.",
        ),
    ),
    RulePattern(
        "boundary-only-actor-may",
        "boundary",
        '"Only Z may access/import Y".',
        _rx(
            rf"(?<!not\s)\bonly\s+{_term('z')}\s+(?:may|can|is allowed to|are allowed to|"
            rf"shall|should|must)\s+(?P<v>import|use|access|call|talk to|write to|read from|"
            rf"depend on|reference|query)\s+{_term('y')}{_STOP}"
        ),
        _b_only_actor,
        examples=(
            "Only the billing service may access the payments database.",
            "Only adapters/ may import boto3.",
        ),
        non_examples=(
            "Only the billing service was migrated.",
            "The billing service may access the payments database.",
        ),
    ),
    RulePattern(
        "boundary-go-through",
        "boundary",
        '"All A must go through B": A is allowed only via B.',
        _rx(
            rf"{_subj('a')}\s+(?:must|shall|should|will|has to|have to|is to|are to)\s+"
            rf"(?:always\s+)?(?:go|pass|be routed|be sent|flow|be made|be proxied)\s+"
            rf"(?:through|via)\s+{_term('b')}{_STOP}"
        ),
        _b_through,
        examples=(
            "All database access must go through the repository layer.",
            "External HTTP calls must be routed through the API gateway.",
        ),
        non_examples=("All tests must pass.", "All requests go through review."),
    ),
    # ---- only -----------------------------------------------------------------
    RulePattern(
        "only-communicate-via",
        "only",
        '"Services communicate only via Q".',
        _rx(
            rf"{_subj('who')}\s+(?:must\s+|shall\s+|should\s+|will\s+|may\s+|can\s+)?"
            rf"(?P<o1>only\s+|exclusively\s+|solely\s+)?"
            rf"(?:communicate|talk|interact|integrate|exchange (?:data|messages))"
            rf"(?:\s+(?:with|to)\s+(?:each other|one another))?\s+"
            rf"(?P<o2>only\s+|exclusively\s+|solely\s+)?"
            rf"(?:via|through|over|using|by way of)\s+{_term('q')}{_STOP}"
        ),
        _b_only_via,
        examples=(
            "Services talk to each other only through the event bus.",
            "Microservices must communicate exclusively via Kafka topics.",
            "Services only communicate over gRPC.",
        ),
        non_examples=(
            "Services communicate via the event bus.",
            "Teams talk to each other only on Slack.",
        ),
    ),
    RulePattern(
        "only-use-for",
        "only",
        '"Use only X for Y" / "Only X may be used for Y".',
        _rx(
            rf"(?<!not\s)\b(?:use|uses|using)\s+only\s+{_term('x')}\s+(?!{_PURPOSE_FOR})"
            rf"(?:for|as\s+(?!{_AS_RATIONALE}))\s*{_term('cat')}{_STOP}",
            rf"(?<!not\s)\bonly\s+{_term('x')}\s+(?:may|can|shall|must|should|will)\s+be\s+"
            rf"used\s+(?!{_PURPOSE_FOR})(?:for|as\s+(?!{_AS_RATIONALE}))\s*{_term('cat')}{_STOP}",
        ),
        _b_only_use_for,
        examples=("We use only Redis for caching.", "Only structlog may be used for logging."),
        non_examples=(
            "We use Redis for caching.",
            "Not only Redis but also Memcached are used for caching.",
        ),
    ),
    RulePattern(
        "only-category",
        "only",
        '"X is the only <category>".',
        _rx(
            rf"{_subj('x')}\s+(?:is|are|will be|shall be|remains|remain|stays|becomes)\s+"
            rf"(?:the|our)\s+(?:only|sole|single|one and only|exclusive)\s+"
            rf"{_term('cat')}{_STOP}"
        ),
        _b_only_category,
        examples=(
            "PostgreSQL is the only datastore.",
            "Kafka will be the sole message broker for all services.",
            "React is our only frontend framework.",
        ),
        non_examples=(
            "PostgreSQL is not the only datastore we evaluated.",
            "Is PostgreSQL the only datastore?",
            "PostgreSQL is the primary datastore.",
        ),
    ),
    RulePattern(
        "only-category-inverted",
        "only",
        '"The only <category> is X" (L-031).',
        _rx(
            rf"(?<!not\s)\b(?:the|our)\s+(?:only|sole|single|one and only|exclusive)\s+"
            rf"(?:(?:allowed|permitted|approved|supported|sanctioned)\s+)?"
            rf"(?P<cat>{_CW}(?:\s+{_CW}){{0,3}}?)"
            rf"(?:\s+(?:allowed|permitted|approved|supported)|\s+(?:that\s+)?we\s+"
            rf"(?:will\s+|shall\s+)?(?:use|allow|permit|support|run))?"
            rf"\s+(?:is|are|will be|shall be|remains|remain|stays)\s+{_list('x')}{_LSTOP}"
        ),
        _b_only_inverted,
        examples=(
            "The only datastore is PostgreSQL.",
            "Our sole message broker will be Kafka.",
            "The only HTTP client we use is httpx.",
            "The only datastores are PostgreSQL and Redis.",
        ),
        non_examples=(
            "The only datastore is not PostgreSQL.",
            "The only datastore in production is PostgreSQL.",
            "The only broker we evaluated is Kafka.",
            "The only option is to use Kafka.",
            "The only exception is the reporting service.",
        ),
    ),
    RulePattern(
        "only-standardise-on",
        "only",
        '"We standardise on X (for Y)".',
        _rx(
            rf"(?:{_subj('who')}\s+)?(?:(?:have|has)\s+)?standardi[sz](?:e|es|ed)\s+on\s+"
            rf"{_term('x')}"
            rf"(?:\s+(?!{_PURPOSE_FOR})(?:for|as\s+(?!{_AS_RATIONALE}))\s*{_term('cat')})?{_STOP}"
        ),
        _b_standardise,
        examples=(
            "We standardise on structlog for logging.",
            "The team standardized on Terraform.",
        ),
        non_examples=(
            "We did not standardise anything.",
            "Standards on logging are TBD.",
            "We do not standardise on PostgreSQL.",
            "We won't standardise on PostgreSQL.",
        ),
    ),
    # ---- forbid ---------------------------------------------------------------
    RulePattern(
        "forbid-no-dependency",
        "forbid",
        '"A has no dependency on Y", "A must not take a dependency on Y" (L-031).',
        _rx(
            rf"(?:{_subj('who')}\s+)?(?:(?:{_NEG_MODAL})\s+(?:have|take|introduce|add|create)\s+"
            rf"(?:a|any)\s+|(?:(?:must|shall|should|will)\s+)?(?:have|has)\s+no\s+)"
            rf"(?:(?P<direct>direct)\s+)?(?:dependency|dependencies)\s+on\s+{_list('y')}{_LSTOP}"
        ),
        _b_no_dependency,
        examples=(
            "The domain layer has no dependency on Django.",
            "Controllers must not take a dependency on the ORM.",
            "The core module must have no dependencies on Flask.",
        ),
        non_examples=(
            "The domain layer has a dependency on Django.",
            "The domain layer has hardly any dependency on Django.",
        ),
    ),
    RulePattern(
        "forbid-no-actor-may",
        "forbid",
        '"No <actor> may add/use Y".',
        _rx(
            rf"\bno\s+{_term('who')}\s+(?:may|shall|can|must|should|will|is allowed to|"
            rf"are allowed to|is permitted to)\s+(?P<v>{_VERBS})\s+{_list('y')}{_LSTOP}",
            # present tense (L-031): "No service uses MongoDB", "No module imports boto3"
            rf"\bno\s+(?!(?:longer|one|more|matter|doubt|other)\b)"
            rf"(?P<pwho>{_CW}(?:\s+{_CW}){{0,3}}?)\s+(?:ever\s+)?"
            rf"(?P<v>{_VERBS})\s+{_list('y')}{_LSTOP}",
        ),
        _b_no_actor_may,
        examples=(
            "No service may add another database, cache-as-database or document store "
            "without a new ADR that supersedes this one.",
            "No module may import boto3 directly.",
            "No service uses MongoDB.",
        ),
        non_examples=(
            "No decision was made on caching.",
            "No service has been migrated yet.",
            "No decision uses this format.",
            "No one uses MongoDB.",
        ),
    ),
    RulePattern(
        "forbid-must-not",
        "forbid",
        '"(A) must not use/import Y", "Do not use Y", "We will not use Y", "A must use '
        'neither X nor Y", "(We will) avoid Y".',
        _rx(
            rf"(?:{_subj('who')}\s+)?(?:{_NEG_MODAL})\s+"
            rf"(?:(?P<manner>{_MANNER_WORDS})\s+|ever\s+)?"
            rf"(?P<v>{_VERBS})\s+{_list('y')}"
            rf"(?:\s+(?:in|from|within|inside)\s+{_NOT_SCOPE}{_term('scope')})?{_LSTOP}",
            rf"{_subj('who')}\s+(?:must|shall|should|may|can|will|are to|is to)\s+"
            rf"(?P<v>{_VERBS})\s+neither\s+{_list('y')}"
            rf"(?:\s+(?:in|from|within|inside)\s+{_NOT_SCOPE}{_term('scope')})?{_LSTOP}",
            rf"(?:^|\bwe\s+(?:will|shall|must|should)\s+)avoid\s+"
            rf"(?:(?P<v>using|importing|depending on|calling|adding|introducing)\s+)?"
            rf"{_list('y')}(?:\s+(?:in|from|within|inside)\s+{_NOT_SCOPE}{_term('scope')})?{_LSTOP}",
            # decided against (L-031): "We decided not to use X", "The team chose not to
            # adopt X", "We decided against (using) X", "We are not going to use X",
            # "We (will) no longer use X"
            rf"(?:{_subj('speaker')}\s+)?(?:(?:have|has|had)\s+)?(?:decided|agreed|chosen|chose|"
            rf"opted|resolved|elected|voted)\s+not\s+to\s+(?:(?P<manner>{_MANNER_WORDS})\s+)?"
            rf"(?P<v>{_VERBS})\s+{_list('y')}"
            rf"(?:\s+(?:in|from|within|inside)\s+{_NOT_SCOPE}{_term('scope')})?{_LSTOP}",
            rf"(?:{_subj('speaker')}\s+)?(?:(?:have|has|had)\s+)?(?:decided|ruled|voted)\s+against\s+"
            rf"(?:(?P<v>using|importing|adopting|adding|introducing|depending on|calling|"
            rf"running|deploying|installing|bundling|vendoring|including|referencing)\s+)?"
            rf"{_list('y')}(?:\s+(?:in|from|within|inside)\s+{_NOT_SCOPE}{_term('scope')})?{_LSTOP}",
            rf"(?:{_subj('speaker')}\s+)?(?:(?:am|is|are)\s+)?not\s+going\s+to\s+(?P<v>{_VERBS})\s+"
            rf"{_list('y')}(?:\s+(?:in|from|within|inside)\s+{_NOT_SCOPE}{_term('scope')})?{_LSTOP}",
            rf"(?:{_subj('speaker')}\s+)?(?:(?:will|shall|must|should|do|does)\s+)?no\s+longer\s+"
            rf"(?P<v>{_VERBS})\s+{_list('y')}"
            rf"(?:\s+(?:in|from|within|inside)\s+{_NOT_SCOPE}{_term('scope')})?{_LSTOP}",
        ),
        _b_must_not,
        examples=(
            "Services must not import the requests library.",
            "Do not use MongoDB.",
            "The domain layer must never depend on Django or Flask.",
            "Handlers are not allowed to call the database directly.",
            "We will not use MongoDB.",
            "We do not use Redis.",
            "Services must use neither MongoDB nor Redis.",
            "We will avoid MongoDB.",
            "Avoid importing pandas in request handlers.",
            "We decided not to use Cassandra.",
            "The team decided against MongoDB.",
            "We are not going to use Redux.",
            "We're not going to adopt Redux.",
            "We will no longer use jQuery.",
        ),
        non_examples=(
            "Services must use the event bus.",
            "We must not forget the migration plan.",
            "We will not delay the release.",
            "We do not use Redis yet.",
            "Where possible, avoid MongoDB.",
            "We should try to avoid MongoDB.",
            "If we can, we will avoid Redis.",
            "We decided not to delay the launch.",
            "We have not decided whether to use Cassandra.",
            "We decided against the proposal to use MongoDB.",
            "Alice decided not to use MongoDB.",
        ),
    ),
    RulePattern(
        "forbid-must-not-be-used",
        "forbid",
        '"Y must not be used/imported".',
        _rx(
            rf"{_subj('y')}\s+(?:must|shall|may|should|can|will)\s*(?:not|never|n't)\s+be\s+"
            rf"(?P<v>{_PASSIVE})(?:\s+(?:in|within|inside|by|from)\s+{_NOT_SCOPE}{_term('scope')})?{_STOP}"
        ),
        _b_not_be_used,
        examples=(
            "MongoDB must not be used.",
            "The legacy client should never be imported by new services.",
        ),
        non_examples=("MongoDB must be used.", "MongoDB must not be forgotten."),
    ),
    RulePattern(
        "forbid-not-allowed",
        "forbid",
        '"Y is not allowed / forbidden / prohibited".',
        _rx(
            rf"(?:\b(?:(?:the|any|a)\s+)?(?:(?P<direct>direct)\s+)?"
            rf"(?P<head>use|usage|imports?|adoption|introduction|dependenc(?:y|ies)|calls?|"
            rf"references?)\s+(?:of|on|to)\s+)?"
            rf"{_subj('y')}\s+(?:is|are|will be|shall be|remain|remains)\s+"
            rf"(?:not\s+(?:allowed|permitted)|forbidden|prohibited|banned|disallowed)"
            rf"(?:\s+(?:in|within|inside|from)\s+{_NOT_SCOPE}{_term('scope')})?{_STOP}"
        ),
        _b_not_allowed,
        examples=(
            "Synchronous service-to-service HTTP calls are not allowed.",
            "Global mutable singletons are forbidden.",
            "Raw SQL is prohibited in controllers.",
            "Use of MongoDB is prohibited.",
            "Dependencies on Django are not allowed.",
            "Any dependency on Flask is prohibited.",
        ),
        non_examples=(
            "Exceptions are allowed with approval.",
            "This is not allowed.",
            "It is forbidden.",
            "New dependencies on Django are not allowed.",
        ),
    ),
    RulePattern(
        "forbid-never",
        "forbid",
        '"Never import Y" / "We never use Y".',
        _rx(
            rf"(?:{_subj('who')}\s+)?never\s+(?P<v>{_VERBS})\s+{_list('y')}"
            rf"(?:\s+(?:in|from|within|inside)\s+{_NOT_SCOPE}{_term('scope')})?{_LSTOP}"
        ),
        _b_never,
        examples=(
            "Never import pandas in request handlers.",
            "We never use ORMs.",
            "Request handlers never import pandas.",
        ),
        non_examples=("We never expected this growth.", "It never rains."),
    ),
    # ---- require --------------------------------------------------------------
    RulePattern(
        "require-chosen-option",
        "require",
        'MADR "Chosen option: X".',
        _rx(r"^chosen\s+option\s*:\s*\"?(?P<x>[^\",]+?)\"?(?=\s*,|\s+because\b|\.?\s*$)"),
        _b_chosen,
        examples=(
            'Chosen option: "FastAPI", because it gives typed request models.',
            "Chosen option: structlog.",
            'Chosen option: "in-process LRU cache", because it needs no new datastore.',
        ),
        non_examples=(
            "We have not chosen an option yet.",
            "Considered option: Flask.",
            "Chosen option: none.",
            "Chosen option: Redis or Memcached.",
        ),
    ),
    RulePattern(
        "require-must-use",
        "require",
        '"A must use X (for Y)".',
        _rx(
            rf"{_subj('who')}\s+(?:must|shall|should|are required to|is required to|"
            rf"have to|has to|need to|needs to)\s+(?:always\s+)?(?:use|be built (?:with|on)|"
            rf"be written in|run on)\s+{_term('x')}"
            rf"(?:\s+(?!{_PURPOSE_FOR})for\s+{_term('cat')})?{_STOP}"
        ),
        _b_must_use,
        examples=(
            "All services must use structlog for logging.",
            "Every service must be written in Go.",
            "Frontends shall be built with React.",
        ),
        non_examples=(
            "Services must not use structlog.",
            "You must use your judgement.",
            "Services must use neither MongoDB nor Redis.",
            "Services must use Python 3.11 or later.",
        ),
    ),
    RulePattern(
        "require-all-use",
        "require",
        '"All A use X".',
        _rx(
            rf"\b(?:all|every|each)\s+(?P<who>{_WQ}(?:\s+{_WQ}){{0,5}}?)\s+"
            rf"(?:use|uses|run on|runs on|is built with|are built with|is written in|"
            rf"are written in)\s+{_term('x')}{_STOP}"
        ),
        _b_all_use,
        examples=(
            "All text columns use UTF-8 and names are stored exactly as entered.",
            "Every service runs on Kubernetes.",
        ),
        non_examples=("All services were reviewed.", "Some services use Redis."),
    ),
    RulePattern(
        "require-we-will-use",
        "require",
        '"We will use X (as/for Y)"; "Don\'t use Y, use X".',
        _rx(
            rf"\bwe\s+(?:will\s+|shall\s+|have decided to\s+|decided to\s+|are going to\s+|"
            rf"agreed to\s+|have agreed to\s+|choose to\s+|chose to\s+)?"
            rf"(?:use|adopt|go with|build on|rely on)\s+{_term('x')}"
            rf"(?:\s+(?!{_PURPOSE_FOR})(?:as\s+(?!{_AS_RATIONALE})|for\s+)"
            rf"(?:our\s+|the\s+|a\s+|an\s+)?{_term('cat')})?{_STOP}",
            # the alternative named after a ban; only the "use X" clause is claimed
            rf"^(?:do not|don't|never)\s+use\s+[^,;]{{1,120}}?[,;]\s+"
            rf"(?P<claim>(?:but\s+|instead\s+)?use\s+{_term('x')}(?:\s+instead)?){_STOP}",
        ),
        _b_we_use,
        examples=(
            "We will use RabbitMQ as the message broker.",
            "We will use Architecture Decision Records, as described by Michael Nygard.",
            "We have decided to adopt Terraform for infrastructure.",
            "Don't use MongoDB, use PostgreSQL.",
        ),
        non_examples=(
            "We will not use MongoDB.",
            "We will revisit this decision in a year.",
            "Should we use MongoDB?",
            "We will use Redis or Memcached.",
            "Maybe we will use Redis.",
            "If we need a cache, we will use Redis.",
            "Rejected: we will use MongoDB.",
        ),
    ),
)

PATTERNS: dict[str, RulePattern] = {p.id: p for p in RULES}

# --------------------------------------------------------------------------- sentences

_BULLET = re.compile(r"^\s*(?:[*+-]|\d+[.)])\s+")
# Any indentation (fences nested in list items); skipping too much only costs recall.
_FENCE_LINE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")
_HEADING = re.compile(r"^\s*#{1,6}(\s|$)")
_SENT_END = re.compile(r"[.!?]+[\"')\]]*(?=\s|$)")
# Sub-headings inside a decision section whose content was NOT decided.
_NOT_CHOSEN_HEADING = re.compile(
    r"(?:(?:other|considered|rejected|discarded|alternative)\s+)?"
    r"(?:alternatives?|options?)(?:\s+(?:considered|rejected|not\s+chosen))?\s*$"
    r"|(?:rejected|discarded|not\s+chosen|pros\s+and\s+cons|pros|cons|"
    r"rejected\s+(?:options?|alternatives?|proposals?))\s*$",
    re.IGNORECASE,
)
_ABBREV = {"e.g", "i.e", "etc", "vs", "cf", "approx", "incl", "esp", "resp", "fig", "no"}


_HTML_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)


def mask_comments(text: str) -> str:
    """``text`` with every HTML comment (inline, multi-line or unclosed) blanked out:
    each character becomes a space, newlines are kept, so positions do not move."""
    return _HTML_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def sentence_spans(text: str) -> list[tuple[int, int]]:
    """Character spans ``[start, end)`` of the prose sentences of ``text``.

    Blank lines, headings, table rows and list items start a new block; HTML comments,
    fenced code and indented code (4+ columns beyond the enclosing indentation after a
    blank line: column 4 outside a list, the list item's content column + 4 inside one)
    are skipped; a list marker is not part of the sentence.
    """
    text = mask_comments(text)
    blocks: list[tuple[int, int]] = []
    cur: list[int] | None = None
    fence: str | None = None  # the opening fence run ("```", "~~~~") while inside one
    code_col: int | None = None  # inside an indented code block starting at this column
    in_list = False  # inside a list item (indented lines are its continuation)
    list_col = 0  # content column of the current list item
    skip_level: int | None = None  # inside a rejected/alternatives section of this level
    offset = 0
    for line in text.split("\n"):
        start, end = offset, offset + len(line)
        offset = end + 1
        fm = _FENCE_LINE.match(line.rstrip("\r"))
        if fence is not None:
            # CommonMark: closed only by the same character, at least as long, no info
            if fm and fm.group(1)[0] == fence[0] and len(fm.group(1)) >= len(fence):
                if not fm.group(2).strip():
                    fence = None
            continue
        if fm and not (fm.group(1)[0] == "`" and "`" in fm.group(2)):
            fence = fm.group(1)
            cur = _flush(blocks, cur)
            continue
        stripped = line.strip()
        if not stripped:
            cur = _flush(blocks, cur)
            continue
        col = _columns(line)
        if code_col is not None and col >= code_col:
            continue
        code_col = None
        m = _BULLET.match(line)
        if in_list and cur is None and not m and col < list_col:
            in_list = False  # a new paragraph outside the item
        base = list_col if in_list else 0
        if cur is None and col >= base + 4:
            code_col = base + 4
            continue
        h = _HEADING.match(line)
        if h:
            level = len(stripped) - len(stripped.lstrip("#"))
            if skip_level is not None and level <= skip_level:
                skip_level = None  # the rejected/alternatives section has ended
            if _NOT_CHOSEN_HEADING.match(stripped.lstrip("#").strip()):
                skip_level = level
        if skip_level is not None:
            cur = _flush(blocks, cur)
            continue  # under "### Alternatives considered", "## Rejected", ...
        if h or stripped.startswith("|"):
            cur = _flush(blocks, cur)
            in_list = False
            continue
        if m:
            in_list = True
            list_col = len(line[: m.end()].expandtabs(4))
        if m:
            cur = _flush(blocks, cur)
            s = start + m.end()
        else:
            s = start + (len(line) - len(line.lstrip()))
        if cur is None:
            cur = [s, end]
        else:
            cur[1] = end
    _flush(blocks, cur)

    spans: list[tuple[int, int]] = []
    for bs, be in blocks:
        s = bs
        for m in _SENT_END.finditer(text, bs, be):
            # bounded look-back: an abbreviation-dense block stays linear
            word = re.search(r"([\w.]+)[.!?]*$", text[max(s, m.start() - 64) : m.start() + 1])
            tail = word.group(1).rstrip(".").lower() if word else ""
            if m.group(0).startswith(".") and (tail in _ABBREV or len(tail) == 1):
                continue
            spans.append((s, m.end()))
            s = m.end()
            while s < be and text[s].isspace():
                s += 1
        if s < be and text[s:be].strip():
            spans.append((s, be))
    return [(a, b) for a, b in spans if text[a:b].strip()]


def _columns(line: str) -> int:
    """Leading indentation in columns (a tab counts as 4)."""
    n = 0
    for ch in line:
        if ch == " ":
            n += 1
        elif ch == "\t":
            n += 4 - n % 4
        else:
            break
    return n


def _flush(blocks: list[tuple[int, int]], cur: list[int] | None) -> None:
    if cur is not None and cur[1] > cur[0]:
        blocks.append((cur[0], cur[1]))
    return None


def clean_sentence(raw: str) -> str:
    """The text the patterns see: G1-normalised (paired emphasis removed, curly quotes
    straightened, whitespace collapsed) with code backticks dropped."""
    return normalise(raw).replace("`", "").strip()


# --------------------------------------------------------------------------- matching


@dataclass(frozen=True)
class Match:
    pattern: str
    kind: ClaimKind
    subject: str
    rule: dict[str, Any]
    span: tuple[int, int]  # in the cleaned sentence


# Sentences that report, hedge, condition or time-box a statement instead of deciding
# it. They yield no claim at all (precision first: a missed rule costs recall, an
# invented or inverted one costs a false VIOLATED).
_NOT_A_DECISION = re.compile(
    # labels of drafts, proposals and alternatives
    r"^(?:rejected|dropped|discarded|abandoned|withdrawn|superseded|deprecated|"
    r"proposed|proposal|considered|alternatives?(?:\s+[a-z0-9])?|option\s+[a-z0-9]+|pros?|cons?|"
    r"draft|todo|to\s*do|tbd|tba|wip|idea|question|open\s+question)\s*:"
    r"|\((?:proposed|proposal|draft|tbd|tba|wip|tentative|pending|under\s+discussion|"
    r"to\s+be\s+(?:confirmed|decided|discussed|agreed))\)"
    r"|\b(?:rejected|dropped|discarded|abandoned|withdrawn|overruled|vetoed|"
    r"(?:was|were) not (?:adopted|accepted|chosen|pursued))\b"
    # reported speech, in any tense, with or without "that"
    r"|\b(?:says?|said|states|stated|suggests?|suggested|argues?|argued|claims|claimed|"
    r"thinks?|thought|believes?|believed|feels?|felt|proposes?|proposed|wrote|writes|"
    r"insists?|insisted|contends?|contended|speculated?|wondered|asked|nobody|no one)\b"
    # hedges and frequency / degree / descriptive-present adverbs
    r"|\b(?:maybe|perhaps|possibly|probably|potentially|hopefully|ideally|tentatively|"
    r"likely|might|generally|usually|typically|normally|mostly|largely|mainly|often|"
    r"sometimes|occasionally|frequently|rarely|seldom|hardly|scarcely|currently|presently|"
    r"in general|in most cases|for the most part)\b"
    # conditions and exceptions
    r"|\b(?:if|unless|in case|provided that|assuming|whether|should we)\b"
    r"|\b(?:except|excepting|excluding|other than|apart from|aside from|save for|"
    r"with the exception of|barring)\b"
    r"|\b(?:where|when|if|as) (?:possible|feasible|practical|appropriate|needed|necessary)\b"
    # time limits: a temporary statement is not a standing rule
    r"|\b(?:yet|for now|for the time being|at the moment|at present|temporarily|initially|"
    r"until|till|before|after|once|pending|during|meanwhile|in the (?:short|interim|meantime)|"
    r"short[- ]term)\b"
    r"|\b(?:this|next|the coming) (?:week|sprint|month|quarter|year|release)\b"
    # "today" on its own describes the present ("No service uses X today"); "from today" /
    # "as of today" are standing-rule fillers (L-031)
    r"|(?<!\bfrom )(?<!\bof )\b(?:today|nowadays)\b"
    r"|\bfor (?:\w+ )?(?:days?|weeks?|sprints?|months?|quarters?|years?)\b"
    # temporal / conditional subordinate clauses, leading or not (N1): "When running
    # locally, ...", "Whenever ...", "While ...", "... when running in CI", "Where
    # latency matters, ..."
    r"|\b(?:when|whenever|wherever|as long as|so long as|as soon as|"
    r"in the event (?:of|that)|on condition that)\b"
    r"|^where\b",
    _I,
)

# Semantically harmless material that is removed before matching (N4). It never narrows
# or widens a rule: a leading label or discourse marker ("Decision:", "In summary,",
# "Given the above,", "After a long discussion,", "Note that", "The team agreed that",
# "Per ADR-0003,"), and a parenthetical reference ("(see ADR-0007)", "(approved by the
# architecture board)"). Anything else in front of a rule, or in brackets, is still
# subject to clause coverage (fail closed).
_REF = r"(?:ADR|RFC)[- ]?\d+[a-z]?"
_REF_PLACE = (
    rf"(?:{_REF}|(?:the|our)\s+(?:[\w-]+\s+){{0,2}}(?:review|meeting|discussion|workshop|"
    r"retro|retrospective|sync|session|board|council|guild|committee|rfc|adr|"
    r"guidelines?|policy|standards?))"
)
_LEAD_DECOR = re.compile(
    r"^(?:"
    # labels: "Decision:", "Outcome:", "Chosen option:" (only before a full clause; a
    # bare "Chosen option: X" is the MADR require pattern itself)
    r"(?:(?:final|agreed)\s+decision|decision|decision\s+outcome|outcome|resolution|"
    r"conclusion|summary|ruling|agreement|update|note|nb|n\.b\.|important|tl;?dr|"
    r"in\s+short)(?:\s*\(\s*\d{4}-\d{2}-\d{2}\s*\))?\s*:\s*"
    r"|status\s*:\s*(?:accepted|approved|agreed|decided|final)\s*[.;]\s+"
    r"|chosen\s+option\s*:\s*(?=(?:we|the\s+team|our\s+team)\b|(?:do\s+not|don't|never|"
    r"use|only|no)\b|[\w.+#/@'-]+(?:\s+[\w.+#/@'-]+){0,5}\s+(?:must|shall|should|will|"
    r"may|can|cannot|is|are)\b)"
    # discourse markers followed by a comma
    r"|(?:in\s+summary|in\s+short|in\s+conclusion|to\s+summari[sz]e|to\s+conclude|"
    r"overall|as\s+a\s+result|as\s+such|consequently|therefore|thus|hence|accordingly|"
    r"importantly|notably|to\s+be\s+clear|for\s+clarity|to\s+clarify|in\s+other\s+words|"
    r"simply\s+put|put\s+simply|for\s+the\s+record|for\s+this\s+reason|"
    r"for\s+these\s+reasons|to\s+that\s+end|to\s+this\s+end|on\s+balance|"
    r"all\s+things\s+considered|having\s+considered\s+the\s+(?:options|alternatives)|"
    r"going\s+forward|from\s+now\s+on|henceforth|effective\s+immediately|"
    r"with\s+immediate\s+effect|as\s+of\s+today|finally|ultimately|"
    r"given\s+(?:the\s+above|this|that|all\s+(?:of\s+)?this|"
    r"(?:the|these)\s+(?:above\s+)?(?:constraints|trade-?offs|considerations|findings|"
    r"results|facts|requirements|drivers|forces)(?:\s+above)?)|"
    r"after\s+(?:(?:a|much|some|long|lengthy|careful|extensive|thorough|detailed|"
    r"further)\s+)*(?:discussion|deliberation|consideration|review|evaluation|debate|"
    r"analysis)(?:\s+(?:with|among|within|in)\s+(?:the|our)\s+(?:team|group|guild|board|"
    r"council))?|"
    r"following\s+(?:the|a|our)\s+(?:discussion|review|evaluation|analysis|spike)|"
    rf"(?:as\s+)?per\s+{_REF}|in\s+line\s+with\s+{_REF}|following\s+{_REF}|"
    rf"as\s+(?:discussed|agreed|decided|noted)(?:\s+(?:in|at)\s+{_REF_PLACE})?"
    r")\s*,\s*"
    # clause introducers
    r"|(?:(?:please\s+)?note\s+that|it\s+is\s+important\s+to\s+note\s+that|"
    r"importantly\s+|"
    r"(?:the|our)\s+(?:team|architecture\s+team|engineering\s+team|"
    r"(?:architecture\s+)?(?:board|group|council|committee|guild))\s+"
    # not before "not to" / "against": that is the decision itself (L-031)
    r"(?:has\s+|have\s+)?(?:agreed|decided|concluded)\s+(?:that\s+|(?!not\s+to\b|against\b))|"
    r"we\s+(?:have\s+)?(?:agreed|decided|concluded)\s+that\s+|"
    r"it\s+(?:was|has\s+been|is)\s+(?:agreed|decided)\s+that\s+|"
    r"this\s+(?:adr|decision)\s+(?:records|establishes)\s+that\s+)"
    r")+",
    _I,
)
# A parenthesis is removed only when it is a recognised reference (``_ref_paren``): a
# head ("see", "cf.", "ref:", "per", "details in", "approved by", ...) followed only by
# ADR / RFC / PR / issue ids, dates, names after "by" and the closed rationale vocabulary,
# or a bare id / date. Anything else ("(see ADR-7, scope: payments)") stays in the text,
# where clause coverage rejects the claim.
_PAREN = re.compile(r"\s*\(([^()]{0,160})\)")
_REF_HEAD = re.compile(
    r"^\s*(?:(?P<see>see(?:\s+also)?|cf\.?|ref\.?:?|refs?\.?:?|reference:?|per|as\s+per|"
    r"details\s+in|discussed\s+in|tracked\s+in|recorded\s+in|documented\s+in|"
    r"decided\s+in|agreed\s+in)"
    r"|(?P<by>(?:approved|agreed|reviewed|signed\s+off|ratified|decided|owned)\s+by))\s+",
    _I,
)
_REF_TOKEN = re.compile(
    r"^(?:(?:ADR|RFC|PR|MR)[- ]?#?\d+[a-z]?|#\d+|\d{4}(?:-\d{2}(?:-\d{2})?)?|\d{1,2}|"
    r"january|february|march|april|may|june|july|august|september|october|november|"
    r"december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec|pr|mr|issue|ticket|adr|rfc)$",
    _I,
)
_REF_FOR = frozenset("details more background context rationale".split())


def _ref_paren(m: re.Match[str]) -> str:
    body = m.group(1).strip()
    if re.fullmatch(r"(?:(?:ADR|RFC|PR|MR)[- ]?#?\d+[a-z]?|#\d+|\d{4}-\d{2}-\d{2})", body, _I):
        return ""
    h = _REF_HEAD.match(body)
    if not h or re.search(r"[^\w\s,.:#/'-]", body):
        return m.group(0)
    words = _WORD.findall(body[h.end() :])
    if not words:
        return m.group(0)
    for i, w in enumerate(words):
        lw = w.strip(".:'").lower()
        if _REF_TOKEN.match(w.strip(".:,")) or _in_vocab(lw) or lw in _REF_FOR:
            continue
        if lw == "for" and i + 1 < len(words) and words[i + 1].lower() in _REF_FOR:
            continue
        if h.group("by") and w[:1].isupper() and w.replace("-", "").isalpha():
            continue  # a name after "approved by"
        return m.group(0)
    return ""


_TOK = r"[\w.+#/@'-]+"
# "While Redis is fast, ...": a concession (subject + is/are + adjective), not a time limit
_WHILE_CONCESSION = re.compile(
    rf"^(?:while|whilst|although|though)\s+(?:{_TOK}\s+){{1,4}}?(?:is|are)\s+"
    r"(?!(?:\w+ing|in|on|at|under|being|still|not|during|behind|within|inside|outside|"
    r"only|used|deployed|run|running)\b)[\w-]+\s*,\s*",
    _I,
)
# "..., while batch jobs must use RabbitMQ": a second, independent rule
_WHILE_CONTRAST = re.compile(
    rf",\s*(?:while|whilst|whereas)\s+(?=(?:{_TOK}\s+){{1,4}}?(?:must|shall|should|will|"
    r"cannot|can't|may|need\s+to|needs\s+to|have\s+to|has\s+to|are\s+to|is\s+to|do\s+not|"
    r"does\s+not|don't|doesn't)\b)",
    _I,
)
_WHILE = re.compile(r"\b(?:while|whilst)\b", _I)


def _strip_while(clean: str) -> str | None:
    """``clean`` without a leading concession; None when a 'while' is a condition."""
    m = _WHILE_CONCESSION.match(clean)
    if m:
        clean = clean[m.end() :]
    rest = _WHILE_CONTRAST.sub(", ", clean)
    return None if _WHILE.search(rest) else clean


# A discourse marker between commas inside the sentence ("Services, as a rule, must ...")
_MID_DECOR = re.compile(
    r",\s*(?:in\s+summary|in\s+short|in\s+conclusion|as\s+a\s+(?:general\s+)?rule|"
    r"therefore|thus|hence|consequently|accordingly|importantly|overall|as\s+such|"
    r"for\s+(?:consistency|simplicity|maintainability|security\s+reasons|cost\s+reasons))"
    r"\s*,\s*",
    _I,
)


def _strip_lead_decor(clean: str) -> str:
    """``clean`` without a harmless leading label / discourse marker (``_LEAD_DECOR``) and
    without mid-sentence discourse markers (``_MID_DECOR``)."""
    m = _LEAD_DECOR.match(clean)
    if m and m.end() < len(clean):
        clean = clean[m.end() :]
    return _MID_DECOR.sub(" ", clean)


# A negator in front of a match, in the same clause: "We do not standardise on X".
_NEGATOR = re.compile(
    r"\b(?:not|never|no longer|neither|nor|without|nobody|no one|none|rarely|hardly|"
    r"seldom|scarcely)\b|n't\b|\bneed not\b",
    _I,
)
_NEG_BOUNDARY = re.compile(r"[,;:()—–.!?]|\b(?:and|but|while|whereas|so|then)\b", _I)
_NEG_WINDOW = 300  # a negator further back than this in one clause is not looked for
# A term that is one of several alternatives: "Redis or Memcached", "3.11 or later".
_ALT_AFTER = re.compile(r"\s*(?:\bor\b|\bnor\b|\band/or\b|\+)", _I)
_ALT_BEFORE = re.compile(r"\b(?:or|nor|either|neither)\s*$", _I)


class _Clauses:
    """Clause starts of one sentence, computed once (keeps match_sentence linear)."""

    def __init__(self, clean: str) -> None:
        self.clean = clean
        self.starts = [0] + [m.end() for m in _NEG_BOUNDARY.finditer(clean)]

    def negated(self, start: int) -> bool:
        k = bisect.bisect_right(self.starts, start) - 1
        a = max(self.starts[k], start - _NEG_WINDOW)
        return bool(_NEGATOR.search(self.clean, a, start))


def _negated(clean: str, start: int) -> bool:
    return _Clauses(clean).negated(start)


# Capture groups that name what is allowed / required / the way through: a list cut
# short at "or" ("only via Kafka or RabbitMQ", "only in adapters/ or infra/") is
# stricter than the text. (Targets and forbid lists are split on "or" instead.)
_POSITIVE_GROUPS = ("x", "q", "z", "b")


def _alternative(clean: str, m: re.Match[str]) -> bool:
    """A positive term of ``m`` is one alternative or a bound, not a single choice."""
    for g in _POSITIVE_GROUPS:
        if g not in m.re.groupindex or m.group(g) is None:
            continue
        a, b = m.span(g)
        if _ALT_AFTER.match(clean, b) or _ALT_BEFORE.search(clean[max(0, a - 20) : a]):
            return True
    return False


# --------------------------------------------------------------------------- clause coverage
#
# The one place where a match becomes a claim checks that the match accounts for its
# whole clause. Text in the clause that no match captured (a leading actor, a trailing
# "for analytics" / "in production", a list member "PostgreSQL and | Redis are ...")
# would make the claim broader or narrower than the sentence, so the clause's matches
# are dropped (fail closed). Only fillers on a short whitelist may be left over.

_CLAUSE_VERB = re.compile(
    rf"\b(?:is|are|was|were|be|been|am|must|shall|should|may|can|cannot|will|would|could|"
    rf"do|does|did|has|have|had|need|needs|decided|agreed|chose|choose|prefer|"
    rf"{_VERBS}|{_PASSIVE})\b|n't\b",
    _I,
)
# Hard clause boundaries, and soft ones: a comma or conjunction that starts a new verbal
# clause ("..., use PostgreSQL", "... and services must not ...", "PostgreSQL and | Redis
# are ..."). A plain list ("X, Y and Z") is not split.
_HARD_BOUNDARY = re.compile(r"[;:!?()\[\]{}—–]|\s-\s")
_SOFT_BOUNDARY = re.compile(
    r"(?:,|\s(?=(?:and|but|then|while|whereas|so|or|nor)\s))\s*"
    rf"(?=(?:and\s+|but\s+|then\s+|while\s+|whereas\s+|so\s+|or\s+|nor\s+)?"
    rf"(?:[\w.+#/@'-]+\s+){{0,4}}?(?:{_CLAUSE_VERB.pattern}))",
    _I,
)
# Leftover text that never changes what a claim means.
_FILLER_WORDS = frozenset(
    """a an the this that these those we our us it its they their there here
    and but then so while whereas also too now thus hence therefore however moreover
    furthermore additionally consequently accordingly finally henceforth hereby overall
    will shall should have has had decided agreed really strictly absolutely explicitly
    always ever""".split()
)
_FILLER_PHRASES = re.compile(
    r"\b(?:(?:in|across|throughout)\s+(?:the|this|our)\s+(?:whole\s+|entire\s+)?"
    r"(?:codebase|code\s+base|repository|repo|project|system)"
    r"|(?:for|in|across|by|to|throughout)\s+(?:all|every|each|any)(?:\s+of\s+(?:the|our))?"
    r"\s+[\w-]+"  # one noun: "for all services" (not "for all new services")
    r"|anywhere|everywhere|at\s+all(?:\s+times)?|going\s+forward|from\s+(?:now\s+on|today)"
    r"|as\s+of\s+today|with\s+immediate\s+effect|effective\s+immediately|in\s+this\s+adr"
    # who agreed, not where it applies (N4): "across the organisation", "as a team"
    r"|across\s+(?:the|our)\s+(?:whole\s+|entire\s+)?(?:organi[sz]ation|company|org|"
    r"engineering\s+organi[sz]ation|engineering\s+org)"
    r"|(?:organi[sz]ation|company|org)[- ]wide"
    r"|as\s+(?:a|one)\s+(?:team|company|organi[sz]ation)|as\s+a\s+(?:general\s+)?rule"
    r"|as\s+(?:a\s+)?standard(?:\s+practice)?|as\s+(?:a\s+)?matter\s+of\s+policy"
    r"|at\s+all\s+times|without\s+exception|(?:for|in)\s+the\s+long\s+(?:term|run)"
    r"|throughout\s+the\s+(?:whole\s+|entire\s+)?(?:company|organi[sz]ation|org))\b",
    _I,
)
# From here to the end of the gap is rationale or ADR boilerplate, not a qualifier.
_RATIONALE = re.compile(
    r"\bwithout\s+(?:a|an)\s+(?:new\s+|separate\s+|superseding\s+)?ADR\b",
    _I,
)
# A contrast names what was NOT chosen ("instead of Kafka"): the contrasted term is
# consumed, but whatever follows it is still checked, so "X instead of Y in staging"
# keeps its scope qualifier and the claim is dropped (N5).
_CONTRAST = re.compile(
    r"\b(?:rather\s+than|instead\s+of|in\s+place\s+of|in\s+preference\s+to)\s+"
    r"(?:(?:using|adopting|building|running|writing|keeping|maintaining|introducing|adding|"
    r"importing|calling|operating|hosting|self-hosting)\s+)?"
    r"(?:(?:the|a|an|our|any)\s+)?"
    rf"(?:(?!(?:{_STOP_WORDS})\b)[\w.+#/@'-]+)(?:\s+(?!(?:{_STOP_WORDS})\b)[\w.+#/@'-]+){{0,3}}"
    r"(?:\s*(?:,|\bor\b|\band\b|\bnor\b)\s*(?:(?:the|a|an)\s+)?"
    rf"(?!(?:{_STOP_WORDS})\b)[\w.+#/@'-]+(?:\s+(?!(?:{_STOP_WORDS})\b)[\w.+#/@'-]+){{0,3}})*",
    _I,
)
_TOKEN = re.compile(r"[\w'/.+#@-]+")
# "to access the database": an infinitive is not a clause of its own (L-024 D9 family)
_INFINITIVE = re.compile(rf"\bto\s+(?:{_VERBS}|{_PASSIVE})\b", _I)
_MANNER = re.compile(rf"^\s*(?:{_MANNER_WORDS})\s*[.!]?\s*$", _I)


# --------------------------------------------------------------------------- rationale whitelist
#
# Purpose and rationale phrases (N4, L-024 D1-D9) are a WHITELIST of closed shapes, checked
# on the whole sentence BEFORE it is split into clauses (so a word that doubles as a verb,
# "vendor lock-in", "call volume", cannot hide a scope behind a clause cut). A phrase runs
# from its marker to the next clause punctuation (, ; : ( ) — or the sentence end):
#
# * vocabulary shapes -- every word after the marker must be in ``_RATIONALE_VOCAB`` (generic
#   goals and reasons: cost, ops cost, complexity, risk, vendor lock-in, consistency, our
#   expertise, the benchmark results, ... -- never a domain, an environment or a workload):
#   "to <goal verb> ..." (reduce, avoid, simplify, keep ... simple, ensure, ...), "in order
#   to / so as to <goal verb> ...", "due to / owing to / because of / thanks to / based on /
#   given ...", "for <purpose noun> ..." (consistency, security reasons, ...), ", which
#   <goal verb>s ..." ("which keeps deployment simple");
# * reference / reason shapes -- no word of ``_RATIONALE_SCOPE`` (prepositions that place
#   a rule, scope / condition words, environments, time words) may follow the marker:
#   "as discussed in / as agreed in / as described by / as per / per <ADR|the|our> / in
#   line with / consistent with ...", "because ...", "since ...", "so that ...".
#
# A whitelisted phrase is removed before matching. A marker whose phrase does not fit its
# shape ("to reduce ops cost for payments", "due to licensing concerns in the EU", "given
# the staging environment", "given that the flag is on", "in order to store sessions",
# ", which only runs in production") makes the sentence yield no claim (fail closed).
# "for <purpose noun>" without a comma after a ban ("Do not use Redis for performance")
# reads as a workload, so a forbid claim is dropped then (D5).

_GOAL_VERBS = (
    r"reduce|lower|cut|minimi[sz]e|maximi[sz]e|limit|avoid|prevent|eliminate|remove|improve|"
    r"increase|simplify|ensure|guarantee|keep|make|speed\s+up|standardi[sz]e|unify|"
    r"harmoni[sz]e|future-proof|de-?risk|lessen|ease|mitigate|preserve|retain|protect|stay|"
    r"remain|save|contain|consolidate|streamline|decouple"
)
_WHICH_VERBS = (
    r"keeps|gives|makes|reduces|avoids|simplifies|improves|lowers|minimi[sz]es|cuts|limits|"
    r"ensures|removes|eliminates|prevents|saves|lessens|eases|mitigates|preserves|retains|"
    r"streamlines|consolidates|guarantees|helps|lets|means"
)
_RATIONALE_PURPOSE_NOUNS = (
    r"consistency|simplicity|maintainability|security|performance|reliability|portability|"
    r"observability|resilience|scalability|testability|compliance|cost|costs|safety|stability|"
    r"clarity|auditability|traceability|efficiency|uniformity|predictability|"
    r"interoperability|the\s+sake|(?:[\w-]+\s+){0,2}reasons"
)
_RATIONALE_VOCAB = frozenset(
    """the a an our its their this these those it things everything us and or of any all
    unnecessary further overall long-term future more less one
    cost costs ops operational operating operations overhead complexity risk risks lock-in
    vendor duplication maintenance burden toil debt technical consistency simplicity
    reliability maintainability security performance latency availability resilience
    portability observability scalability testability compliance licensing licence license
    licences licenses concerns concern issues issue reasons reason constraints requirements
    budget history team size expertise experience skills familiarity knowledge architecture
    stack system systems codebase platform deployment deployments infrastructure dependencies
    dependency footprint onboarding coupling sprawl fragmentation drift bugs errors outages
    downtime incidents surprises confusion effort work friction support upgrades tooling
    toolchain build builds time times benchmark benchmarks results findings privacy auth
    authentication spend money resources attack surface exposure vulnerabilities legal
    regulatory quality velocity productivity developer developers engineering above sake
    simple simpler small smaller low lower lean leaner consistent manageable maintainable
    portable secure safer safe cheap cheaper boring stable predictable uniform clean cleaner
    easy easier reliable fast faster down minimal tidy standard known proven mature high
    higher good better strong stronger central centralised centralized single common
    efficient efficiency safety stability clarity auditability traceability uniformity
    predictability interoperability review analysis evaluation recommendation recommendations
    guidelines guideline policy policies standards decision discussion wiki rfc adr
    throughput durability ordering guarantees guarantee scale isolation
    platform board meeting council guild committee rfcs adrs
    """.split()
)
_RATIONALE_SCOPE = re.compile(
    r"(?<![\w-])(?:in|on|at|for|to|as|per|across|within|between|outside|inside|only|except|"
    r"excluding|unless|until|till|when|whenever|while|whilst|if|throughout|during|"
    r"before|after|once|staging|production|prod|tests?|ci|locally|local|dev|development|"
    r"mobile|edge|regions?|tenants?|environments?|default|q[1-4]|now|today|version|release|"
    r"launch|given|with\s+(?:the|our|a|an|legacy|existing|new|older)|"
    r"\d{4}|january|february|march|april|may|june|july|august|september|october|november|"
    r"december)(?![\w-])",
    re.IGNORECASE,
)
_RATIONALE_MARK = re.compile(
    r"(?P<pre>,\s*|^|\s+)(?:"
    rf"(?P<purpose>(?:in\s+order\s+|so\s+as\s+)?to\s+(?=(?:{_GOAL_VERBS})\b))"
    r"|(?P<order>in\s+order\s+to|so\s+as\s+to)\b"
    r"|(?P<cause>due\s+to|owing\s+to|because\s+of|thanks\s+to|based\s+on|given)\b"
    rf"|(?P<for>for\s+(?=(?:{_RATIONALE_PURPOSE_NOUNS})(?![\w-])))"
    r"|(?P<which>which)\b"
    r"|(?P<ref>as\s+(?:discussed|agreed|decided|noted|described|documented|defined|outlined|"
    r"explained|recommended|proposed|required|mentioned|captured|recorded|summari[sz]ed)"
    r"(?:\s+(?:in|by|at|with|during|on))?|as\s+per|per\s+(?=(?:ADR|RFC|the|our)\b)|"
    r"in\s+line\s+with|consistent\s+with|in\s+keeping\s+with|aligned\s+with)\b"
    r"|(?P<clause>because|since|so\s+that)\b"
    r")",
    re.IGNORECASE,
)
_RATIONALE_END = re.compile(r"[,;:!?()\[\]{}—–\"]|\s-\s|\.(?=\s|$)")
_WORD = re.compile(r"[\w'/.+#@-]+")
_REF_ID = re.compile(r"^(?:(?:ADR|RFC)[- ]?\d+[a-z]?|#\d+)$", re.IGNORECASE)
_WHICH_RX = re.compile(rf"^\s*(?:{_WHICH_VERBS})\b", re.IGNORECASE)
_GOAL_RX = re.compile(rf"^\s*(?:{_GOAL_VERBS})\b", re.IGNORECASE)
_GOAL_WORDS = re.compile(rf"^(?:{_GOAL_VERBS}|up)$", re.IGNORECASE)


def _vocab_only(text: str, *, goal_first: bool = False) -> bool:
    words = [w.strip(".'").lower() for w in _WORD.findall(text)]
    if not words:
        return False
    if goal_first and not _GOAL_RX.match(text):
        return False
    return all(_in_vocab(w) for w in words)


def _in_vocab(w: str) -> bool:
    return (
        w in _RATIONALE_VOCAB
        or bool(_GOAL_WORDS.match(w))
        or (w.endswith("s") and w[:-1] in _RATIONALE_VOCAB)
    )


_CLAUSE_GAP = re.compile(r"[,;:!?()\[\]{}—–]|\s-\s|\b(?:and|but|while|whereas|so|then)\b", _I)


def _bare_for_qualifies(clean: str, span: tuple[int, int], bare_at: list[int]) -> bool:
    """A bare "for <purpose noun>" was removed right after this match, in its clause."""
    return any(p >= span[0] and not _CLAUSE_GAP.search(clean, min(span[1], p), p) for p in bare_at)


def _strip_rationale(clean: str) -> tuple[str, list[int]] | None:
    """``clean`` without its whitelisted rationale phrases, and the positions (in the
    returned text) where a bare (comma-less) "for <purpose noun>" was removed; None when a
    marker's phrase is not a rationale."""
    ends = [m.start() for m in _RATIONALE_END.finditer(clean)]
    cut: list[tuple[int, int]] = []
    bare: set[int] = set()  # indexes into ``cut`` of bare "for <purpose>" phrases
    pos = 0
    while True:
        m = _RATIONALE_MARK.search(clean, pos)
        if not m:
            break
        k = bisect.bisect_left(ends, m.end())
        end = ends[k] if k < len(ends) else len(clean)
        phrase = clean[m.end() : end]
        kind = m.lastgroup
        if kind == "which" and "," not in m.group("pre"):
            pos = m.end()  # a restrictive "X which ..." is not a rationale (clause coverage)
            continue
        if kind == "which":
            ok = bool(_WHICH_RX.match(phrase)) and _vocab_only(_WHICH_RX.sub("", phrase, 1))
        elif kind == "purpose":
            ok = _vocab_only(phrase, goal_first=True)
        elif kind == "order":
            ok = _vocab_only(phrase, goal_first=True)
        elif kind in ("cause", "for"):
            words = [w.lower() for w in _WORD.findall(phrase)]
            ok = bool(words) and words[0] != "that" and _vocab_only(phrase)
            if kind == "for" and ok and "," not in m.group("pre") and m.start() > 0:
                bare.add(len(cut))
        elif kind == "ref":  # a reference: ADR / RFC ids, reviews, the wiki; names after "by"
            by = m.group("ref").lower().endswith(" by")
            words = _WORD.findall(phrase)
            ok = bool(words) and all(
                _in_vocab(w.strip(".'").lower())
                or _REF_ID.match(w)
                or (by and w[:1].isupper() and w.isalpha())
                for w in words
            )
        else:  # clause: "because ...", "since ...", "so that ...": never a place or a time
            ok = bool(phrase.strip()) and not _RATIONALE_SCOPE.search(phrase)
        if not ok:
            return None
        cut.append((m.start(), end))
        pos = max(end, m.end())
    if not cut:
        return clean, []
    out, at, size, bare_at = [], 0, 0, []
    for i, (a, b) in enumerate(cut):
        out.append(clean[at:a])
        size += a - at
        if i in bare:
            bare_at.append(size)
        at = b
    out.append(clean[at:])
    return "".join(out), bare_at


def _clauses(clean: str) -> list[tuple[int, int]]:
    """A partition of ``clean`` into clause segments (see the section comment)."""
    cuts = {0, len(clean)}
    for m in _HARD_BOUNDARY.finditer(clean):
        cuts.update((m.start(), m.end()))
    for m in _SOFT_BOUNDARY.finditer(clean):
        cuts.add(m.start())
    pts = sorted(cuts)
    return [(a, b) for a, b in zip(pts, pts[1:], strict=False) if b > a]


def _content(gap: str) -> list[str]:
    """Words of ``gap`` that are not fillers (empty: nothing was left uncaptured)."""
    gap = _CONTRAST.sub(" ", gap)  # the contrasted term only; the rest is still checked
    r = _RATIONALE.search(gap)
    if r:
        gap = gap[: r.start()]
    gap = _FILLER_PHRASES.sub(" ", gap)
    words = (t.strip(".'-").lower() for t in _TOKEN.findall(gap))
    return [w for w in words if w and w not in _FILLER_WORDS]


def _covered(clean: str, matches: list[Match]) -> list[Match]:
    """``matches`` that fully account for their clauses (see the section comment)."""
    if not matches:
        return []
    clauses = _clauses(clean)
    starts = [a for a, _ in clauses]
    label = list(range(len(clauses)))
    order = sorted(range(len(matches)), key=lambda i: matches[i].span)
    first: dict[int, int] = {}  # match index -> its first clause
    for i in order:
        s, e = matches[i].span
        k0 = bisect.bisect_right(starts, s) - 1
        k1 = bisect.bisect_right(starts, max(s, e - 1)) - 1
        first[i] = k0
        for k in range(k0 + 1, k1 + 1):  # a match spanning clauses joins them
            label[k] = label[k0]
    # contiguous runs of one label are the regions
    regions: list[tuple[int, int, int]] = []  # (label, first clause, last clause)
    for k, lab in enumerate(label):
        if regions and regions[-1][0] == lab:
            regions[-1] = (lab, regions[-1][1], k)
        else:
            regions.append((lab, k, k))
    region_of = {}
    for r, (_, k0, k1) in enumerate(regions):
        for k in range(k0, k1 + 1):
            region_of[k] = r
    mine: dict[int, list[int]] = {}
    for i in order:
        mine.setdefault(region_of[first[i]], []).append(i)

    # nearest claim-bearing region on each side, in two linear passes
    prev_with: list[int | None] = []
    last: int | None = None
    for r in range(len(regions)):
        prev_with.append(last)
        if mine.get(r):
            last = r
    next_with: list[int | None] = [None] * len(regions)
    last = None
    for r in range(len(regions) - 1, -1, -1):
        next_with[r] = last
        if mine.get(r):
            last = r

    drop: set[int] = set()  # regions whose matches are dropped
    manner: dict[int, str] = {}
    for r, (_, k0, k1) in enumerate(regions):
        a, b = clauses[k0][0], clauses[k1][1]
        ms = mine.get(r)
        if not ms:
            # an orphan fragment with no verb qualifies a neighbouring clause
            # ("In adapters/, ...", "PostgreSQL and | Redis are ...", "... (for analytics)")
            text = clean[a:b]
            if _content(text) and (
                not _CLAUSE_VERB.search(text) or not _CLAUSE_VERB.search(_INFINITIVE.sub(" ", text))
            ):
                # fail closed: the nearest claim-bearing region on each side
                drop.update(q for q in (prev_with[r], next_with[r]) if q is not None)
            continue
        gaps, at = [], a
        for i in ms:
            gaps.append(clean[at : matches[i].span[0]])
            at = max(at, matches[i].span[1])
        gaps.append(clean[at:b])
        for g, gap in enumerate(gaps):
            if not _content(gap):
                continue
            if g == len(gaps) - 1 and _MANNER.match(gap):  # "... directly", "synchronously"
                manner[ms[-1]] = " ".join(gap.split()).strip(" .!").lower()
                continue
            drop.add(r)
            break
    out = []
    for i, m in enumerate(matches):
        if region_of[first[i]] in drop:
            continue
        if i in manner:
            m = Match(m.pattern, m.kind, m.subject, {**m.rule, "manner": manner[i]}, m.span)
        out.append(m)
    return out


def match_sentence(sentence: str, patterns: Iterable[RulePattern] = RULES) -> list[Match]:
    """Typed matches for one sentence, in priority order, without overlaps, each
    accounting for its whole clause (``_covered``)."""
    clean = _strip_lead_decor(clean_sentence(mask_comments(sentence)))
    if not clean or clean.endswith("?") or _NOT_A_DECISION.search(clean):
        return []
    clean = _strip_while(clean)
    if clean is None:
        return []  # a temporal / conditional 'while' (N1)
    clean = _PAREN.sub(_ref_paren, clean).strip()  # after the guards: they see the brackets
    stripped = _strip_rationale(clean)
    if stripped is None:
        return []  # a 'rationale' that carries a scope or a condition (L-024 D1-D4, D9)
    clean, bare_at = stripped
    neg = _Clauses(clean)
    taken: list[tuple[int, int]] = []  # sorted, non-overlapping
    out: list[Match] = []
    for pat in patterns:
        for rx in pat.regexes:
            for m in rx.finditer(clean):
                span = m.span("claim") if "claim" in rx.groupindex else m.span()
                if span[0] == span[1]:
                    continue
                k = bisect.bisect_left(taken, span)
                if (k > 0 and taken[k - 1][1] > span[0]) or (
                    k < len(taken) and taken[k][0] < span[1]
                ):
                    continue  # overlaps a higher-priority match
                if neg.negated(span[0]):
                    continue  # "We do not standardise on X", "must not NOT use X"
                if pat.kind in ("require", "only") and _NEGATOR.search(clean, *span):
                    continue  # "Services don't have to use X", "need not use X"
                # the modal part of the match: up to the technology term, so a term
                # such as "Kafka-like broker" or "lock-free queue" is not a permission
                lead_end = next(
                    (m.start(g) for g in ("x", "q") if g in rx.groupindex and m.group(g)),
                    span[1],
                )
                if (pat.kind == "require" and _PERMISSIVE.search(clean, span[0], lead_end)) or (
                    pat.kind == "only" and _ASPIRATIONAL.search(clean, span[0], lead_end)
                ):
                    continue  # a permission or a wish is not an obligation (N2)
                if pat.kind in ("require", "only", "boundary") and _alternative(clean, m):
                    continue
                built = pat.build(m.groupdict())
                if built is None:
                    continue
                subject, rule = built
                if rule_errors(pat.kind, rule):
                    continue
                if pat.kind == "forbid" and _bare_for_qualifies(clean, span, bare_at):
                    continue  # "Do not use Redis for performance": a workload, not a reason
                taken.insert(k, span)
                out.append(Match(pat.id, pat.kind, subject, rule, span))
    return _covered(clean, out)


# --------------------------------------------------------------------------- claims


@dataclass
class RejectedHint:
    """A front-matter hint that could not be turned into a claim (reported, not dropped)."""

    kind: str
    subject: str
    rule: Any
    source: Provenance | None
    reason: str


@dataclass
class RuleResult:
    claims: list[Claim] = field(default_factory=list)
    rejected: list[RejectedHint] = field(default_factory=list)


def _quote_for(lines: list[str], first: int, last: int, raw: str) -> str:
    """``raw`` when it normalises into lines ``first..last`` (0-based), else the lines."""
    block = "\n".join(lines[first : last + 1])
    needle = normalise(raw)
    if needle and needle in normalise(block):
        return raw
    return block


def extract_rule_claims(decision: Decision, text: str | None = None) -> RuleResult:
    """Offline claims for ``decision``: phrase patterns over its decision text, plus
    front-matter hints when the ADR's full ``text`` (at ``decision.source.commit``) is
    given. Never raises on odd content."""
    result = RuleResult()
    src = decision.source
    body = decision.decision_text
    body_lines = body.split("\n")
    n = 0
    masked = mask_comments(body)  # same positions; comments never reach the patterns
    for s, e in sentence_spans(body):
        raw = body[s:e]  # quoted as written (G1); matched without its comments
        matches = match_sentence(masked[s:e])
        if not matches:
            continue
        first = body.count("\n", 0, s)
        last = body.count("\n", 0, e)
        prov = Provenance(
            path=src.path,
            line_start=src.line_start + first,
            line_end=src.line_start + last,
            commit=src.commit,
            quote=_quote_for(body_lines, first, last, raw),
        )
        for m in matches:
            n += 1
            result.claims.append(
                Claim(
                    id=f"{decision.id}.c{n}",
                    kind=m.kind,
                    subject=m.subject,
                    rule=m.rule,
                    source=prov,
                    decision_id=decision.id,
                    origin="rule",
                    pattern=m.pattern,
                )
            )
    if text is not None:
        try:
            hints = extract_hint_claims(decision, text, start=n)
        except Exception as exc:  # last line of defence: one odd ADR never aborts a scan
            reason = f"front-matter hints could not be read ({type(exc).__name__}: {exc})"
            hints = RuleResult(rejected=[RejectedHint("hint", HINT_KEY, None, None, reason)])
        result.claims.extend(hints.claims)
        result.rejected.extend(hints.rejected)
    return result


# --------------------------------------------------------------------------- hints

HINT_KEY = "driftwarden"
_HINT_KINDS = ("forbid", "require", "only", "boundary", "free")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _hint_key_lines(lines: list[str], fm_end: int) -> list[tuple[int, str]]:
    """(0-based index, key text) of root-level ``driftwarden:`` keys, quoted or not, any
    case, in file order."""
    rx = re.compile(rf"^([\"']?)({HINT_KEY})\1\s*:", _I)
    out = []
    for i in range(1, fm_end):
        m = rx.match(lines[i].lstrip("﻿"))
        if m:
            out.append((i, m.group(2)))
    return out


def _hint_ranges(
    lines: list[str], fm_end: int, key_idx: int
) -> tuple[tuple[int, int], dict[str, list[tuple[str, tuple[int, int]]]]]:
    """0-based inclusive line ranges of the block whose root key is on ``key_idx``: the
    whole block, and per sub-key (lower-cased name -> [(key as written, range)])."""
    end = fm_end
    for j in range(key_idx + 1, fm_end):
        if lines[j].strip() and not lines[j][0].isspace() and not lines[j].lstrip().startswith("#"):
            end = j
            break

    def trim(a: int, b: int) -> tuple[int, int]:  # [a, b) -> inclusive, no trailing blanks
        while b - 1 > a and (not lines[b - 1].strip() or lines[b - 1].lstrip().startswith("#")):
            b -= 1
        return a, b - 1

    whole = trim(key_idx, end)
    children = [j for j in range(key_idx + 1, end) if lines[j].strip()]
    subs: dict[str, list[tuple[str, tuple[int, int]]]] = {}
    if children:
        child_indent = min(_indent(lines[j]) for j in children)
        keys = [
            (j, m.group(2))
            for j in children
            if _indent(lines[j]) == child_indent
            and (m := re.match(r"^\s*([\"']?)([A-Za-z_-]+)\1\s*:", lines[j]))
        ]
        for k, (j, name) in enumerate(keys):
            nxt = keys[k + 1][0] if k + 1 < len(keys) else end
            subs.setdefault(name.lower(), []).append((name, trim(j, nxt)))
    return whole, subs


def _as_list(value: Any) -> list[str] | None:
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        items = [str(value)]
    elif isinstance(value, list) and all(
        isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in value
    ):
        items = [str(v) for v in value]
    else:
        return None
    items = [i.strip() for i in items if i.strip()]
    return items or None


def _hint_specs(kind: str, value: Any) -> list[tuple[str, Any, str | None]]:
    """(subject, rule, error) triples for one hint key."""
    if kind in ("forbid", "require"):
        if isinstance(value, dict):
            out = []
            for subj, items in value.items():
                lst = _as_list(items)
                name = str(subj).strip() or "codebase"
                out.append((name, {kind: lst or items}, None if lst else "expected a list"))
            return out or [("codebase", value, "empty mapping")]
        lst = _as_list(value)
        return [("codebase", {kind: lst or value}, None if lst else "expected a list of names")]
    if kind == "only":
        if isinstance(value, dict):
            out = []
            for cat, items in value.items():
                lst = _as_list(items)
                name = str(cat).strip()
                rule = {"only": lst or items, "category": name}
                error = None if lst else "expected a list"
                if not name:
                    error = "empty category name"
                out.append((name or "technology", rule, error))
            return out or [("technology", value, "empty mapping")]
        lst = _as_list(value)
        return [("technology", {"only": lst or value}, None if lst else "expected a list")]
    if kind == "boundary":
        entries = value if isinstance(value, list) else [value]
        out = []
        for entry in entries:
            if not isinstance(entry, dict):
                out.append(("boundary", entry, "expected {target, allowed_in | via}"))
                continue
            rule: dict[str, Any] = {}
            for key in ("target", "allowed_in", "via"):
                if key in entry:
                    rule[key] = _as_list(entry[key]) or entry[key]
            target = rule.get("target")
            first = target[0] if isinstance(target, list) and target else ""
            subj = str(entry.get("subject") or first).strip()
            out.append((subj.lower() or "boundary", rule, None))
        return out
    # free
    lst = _as_list(value)
    if lst is None:
        return [("free", value, "expected a string or a list of strings")]
    return [("free", {"text": t}, None) for t in lst]


class _HintLoader(yaml.SafeLoader):
    """SafeLoader that records duplicate mapping keys (PyYAML silently keeps the last)."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        # (key, first key line, duplicate key line, first value, first value end line)
        self.duplicates: list[tuple[Any, int, int, Any, int]] = []

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            self.flatten_mapping(node)
            first: dict[Any, tuple[Any, Any]] = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=True)
                try:
                    hash(key)
                except TypeError:
                    continue  # the base constructor reports unhashable keys
                if key in first:
                    k0, v0 = first[key]
                    end = v0.end_mark.line - (1 if v0.end_mark.column == 0 else 0)
                    value = self.construct_object(v0, deep=True)
                    self.duplicates.append(
                        (key, k0.start_mark.line, key_node.start_mark.line, value, end)
                    )
                else:
                    first[key] = (key_node, value_node)
        return super().construct_mapping(node, deep=deep)


def _load_front_matter(source: str) -> tuple[Any, list[tuple[Any, int, int, Any, int]]]:
    loader = _HintLoader(source)
    try:
        return loader.get_single_data(), loader.duplicates
    finally:
        loader.dispose()


def extract_hint_claims(decision: Decision, text: str, *, start: int = 0) -> RuleResult:
    """Claims from ``driftwarden:`` blocks in the ADR's YAML front-matter. Every claim
    cites the lines of the block YAML actually kept. Never raises: a block that cannot be
    read or located is returned in ``rejected`` with the reason."""
    result = RuleResult()
    lines = split_lines(text)
    if lines:
        lines[0] = lines[0].removeprefix("﻿")  # BOM (Windows editors)
    if not lines or lines[0].strip() != "---":
        return result
    fm_end = next((i for i in range(1, len(lines)) if lines[i].strip() in ("---", "...")), None)
    if fm_end is None:
        return result
    src = decision.source
    roots = _hint_key_lines(lines, fm_end)
    ranges = {i: _hint_ranges(lines, fm_end, i) for i, _ in roots}

    def prov(rng: tuple[int, int]) -> Provenance:
        a, b = rng
        return Provenance(
            path=src.path,
            line_start=a + 1,
            line_end=b + 1,
            commit=src.commit,
            quote="\n".join(lines[a : b + 1]),
        )

    where = prov(ranges[roots[0][0]][0] if len(roots) == 1 else (0, fm_end))
    try:
        data, duplicates = _load_front_matter("\n".join(lines[1:fm_end]))
    except yaml.YAMLError as exc:
        if roots:
            msg = (str(exc).splitlines() or [type(exc).__name__])[0]
            reason = f"front-matter is not valid YAML: {msg}"
            result.rejected.append(RejectedHint("hint", "front-matter", None, where, reason))
        return result
    except Exception as exc:  # RecursionError on deep nesting etc.: report, never raise
        if roots:
            reason = f"front-matter could not be read ({type(exc).__name__}): too deeply nested?"
            result.rejected.append(RejectedHint("hint", "front-matter", None, where, reason))
        return result
    if not isinstance(data, dict):
        return result
    blocks = [rng for rng, _ in ranges.values()]
    for key, first, dup, value, end in duplicates:
        # yaml lines are 0-based from the line after the opening '---'
        a, b, e = first + 1, dup + 1, max(first, end) + 1
        if not any(w[0] <= a <= w[1] for w in blocks) and str(key).lower() != HINT_KEY:
            continue  # a duplicate elsewhere in the front-matter is not a hint
        reason = (
            f"duplicate key {key!r} in front-matter (lines {a + 1} and {b + 1}): YAML keeps "
            "only the last one, so this earlier value is not used; merge the two entries"
        )
        result.rejected.append(RejectedHint("hint", str(key), value, prov((a, e)), reason))

    n = start
    for root_key, hints in data.items():
        if str(root_key).lower() != HINT_KEY:
            continue
        # YAML keeps the LAST of exact duplicates: cite that block's own lines
        idx = [i for i, written in roots if written == str(root_key)]
        if not idx:
            reason = f"cannot locate the '{root_key}:' block lines in the front-matter"
            result.rejected.append(RejectedHint("hint", HINT_KEY, hints, prov((0, fm_end)), reason))
            continue
        whole, subs = ranges[idx[-1]]
        if not isinstance(hints, dict):
            reason = f"'{HINT_KEY}' must be a mapping of kinds"
            result.rejected.append(RejectedHint("hint", HINT_KEY, hints, prov(whole), reason))
            continue
        n = _block_claims(decision, hints, whole, subs, prov, result, n)
    return result


def _block_claims(decision, hints, whole, subs, prov, result: RuleResult, n: int) -> int:
    folded: dict[str, list[str]] = {}
    for raw_kind in hints:
        folded.setdefault(str(raw_kind).lower(), []).append(str(raw_kind))
    for raw_kind, value in hints.items():
        kind = str(raw_kind).lower()
        written = [rng for name, rng in subs.get(kind, []) if name == str(raw_kind)]
        p = prov(written[-1] if written else whole)
        if len(folded[kind]) > 1:
            reason = (
                f"hint keys differing only in case ({', '.join(map(repr, folded[kind]))}): "
                "merge them into one key"
            )
            result.rejected.append(RejectedHint(kind, kind, value, p, reason))
            continue
        if kind not in _HINT_KINDS:
            reason = f"unknown hint kind {raw_kind!r} (expected one of {', '.join(_HINT_KINDS)})"
            result.rejected.append(RejectedHint(kind, kind, value, p, reason))
            continue
        try:
            specs = _hint_specs(kind, value)
        except Exception as exc:  # odd shapes: report, never raise
            reason = f"invalid front-matter hint: cannot read ({type(exc).__name__}: {exc})"
            result.rejected.append(RejectedHint(kind, kind, value, p, reason))
            continue
        for subject, rule, error in specs:
            errors = [error] if error else rule_errors(kind, rule)
            if errors:
                reason = "invalid front-matter hint: " + "; ".join(errors)
                result.rejected.append(RejectedHint(kind, subject, rule, p, reason))
                continue
            try:
                claim = Claim(
                    id=f"{decision.id}.c{n + 1}",
                    kind=kind,  # type: ignore[arg-type]
                    subject=subject,
                    rule=rule,
                    source=p,
                    decision_id=decision.id,
                    origin="hint",
                    pattern=f"hint:{kind}",
                )
            except ValueError as exc:  # pydantic ValidationError is a ValueError
                msg = (str(exc).splitlines() or [""])[-1].strip()
                reason = f"invalid front-matter hint: {msg or type(exc).__name__}"
                result.rejected.append(RejectedHint(kind, subject, rule, p, reason))
                continue
            n += 1
            result.claims.append(claim)
    return n
