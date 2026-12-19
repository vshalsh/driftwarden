"""Best-effort redaction of secret-like text in evidence (L-038).

Evidence carries the source line it cites (``Provenance.quote``), and that text
is copied into every output: the JSON report, Markdown, HTML, SARIF, the PR
comment, the job summary, the terminal and the grounding ledger. A source line
that holds a credential (``TOKEN = "ghp_..."``) would publish it. So every
quote, and every dependency version spec, passes through :func:`redact_secrets`
when the model is built (``driftwarden.models``), and the G1/G2 verifier applies
the same function to the file text it re-reads before comparing. The redacted
form is therefore the form that is stored, rendered *and* verified.

What is replaced (each with a visible ``[REDACTED:<kind>]`` marker):

* GitHub tokens: ``ghp_ gho_ ghu_ ghs_ ghr_`` and ``github_pat_``.
* AWS access key ids (``AKIA``/``ASIA``/... + 16) and a 40-character secret
  after an ``aws_secret...`` key.
* Slack tokens (``xoxb-``, ``xoxp-``, ...) and Slack webhook URLs.
* Stripe secret and restricted keys (``sk_live_``, ``rk_live_``, ``sk_test_``...).
* Google API keys (``AIza`` + 35).
* JWT-shaped tokens (``eyJ...``.``eyJ...``.``...``).
* PEM private key blocks (``-----BEGIN ... PRIVATE KEY-----`` to its END line).
* Credentials in URLs (``scheme://user:password@host``).
* The value of an assignment whose name says it is a secret (``password``,
  ``secret``, ``token``, ``api_key``, ...) when the value is long enough
  (8+ characters quoted, 12+ unquoted).

This is **best effort**, not a secret scanner: anything that does not match one
of these shapes is shown as written. Keep secrets out of source control.

Properties the tests pin down:

* Idempotent: ``redact_secrets(redact_secrets(s)) == redact_secrets(s)``. The
  verifier relies on this (a stored, already-redacted quote compares equal to
  the redacted file text).
* Line structure is kept: no ``\\n`` is added or removed, so line numbers hold.
* Linear time: every pattern is bounded and anchored on a boundary lookbehind,
  so a 100 KB single line cannot trigger catastrophic backtracking.
* Bounded growth: a match is replaced by a marker at most a small constant
  longer than the shortest text it can match.
"""

from __future__ import annotations

import re

MARKER_PREFIX = "[REDACTED:"


def marker(kind: str) -> str:
    """The visible replacement for a secret of ``kind``."""
    return f"{MARKER_PREFIX}{kind}]"


# Token characters: a match may not start in the middle of a run of these, so a
# long run is tried once, not once per position (keeps scans linear).
_TOK = r"A-Za-z0-9_\-"

# Fixed-shape tokens: (kind, compiled pattern). The whole match is replaced.
_SHAPES: list[tuple[str, re.Pattern[str]]] = [
    (
        "github-token",
        re.compile(rf"(?<![{_TOK}])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{20,255}}(?![{_TOK}])"),
    ),
    ("github-token", re.compile(rf"(?<![{_TOK}])github_pat_[A-Za-z0-9_]{{20,255}}(?![{_TOK}])")),
    (
        "aws-access-key-id",
        re.compile(
            r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}(?![A-Za-z0-9])"
        ),
    ),
    ("slack-token", re.compile(rf"(?<![{_TOK}])xox[abposr]-[A-Za-z0-9\-]{{10,255}}(?![{_TOK}])")),
    (
        "slack-webhook",
        re.compile(r"hooks\.slack\.com/services/[A-Za-z0-9_/]{20,255}(?![A-Za-z0-9_/])"),
    ),
    (
        "stripe-key",
        re.compile(rf"(?<![{_TOK}])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{{16,255}}(?![{_TOK}])"),
    ),
    ("google-api-key", re.compile(rf"(?<![{_TOK}])AIza[A-Za-z0-9_\-]{{35}}(?![{_TOK}])")),
    (
        "jwt",
        re.compile(
            rf"(?<![{_TOK}.])eyJ[A-Za-z0-9_\-]{{8,4096}}\.eyJ[A-Za-z0-9_\-]{{8,4096}}"
            rf"\.[A-Za-z0-9_\-]{{8,4096}}(?![{_TOK}])"
        ),
    ),
]

# aws_secret_access_key = "<40 chars>": only the value is replaced.
_AWS_SECRET = re.compile(
    r"(?<![A-Za-z0-9_])(aws_?secret[A-Za-z0-9_]{0,24}[\"']?[ \t]{0,5}(?:=>|:=|[:=])[ \t]{0,5}"
    r"[\"']?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
    re.IGNORECASE,
)

# scheme://user:password@ -> scheme://[REDACTED:url-credentials]@
_URL_CREDS = re.compile(
    r"(?<![A-Za-z0-9+.\-])([A-Za-z][A-Za-z0-9+.\-]{0,20}://)"
    r"[^\s/@:\"'<>]{1,256}:[^\s/@:\"'<>]{1,256}@"
)

# name = "value" / name: 'value' / name => "value" / NAME=value, when the name
# says it is a secret. The name is a whole identifier (no match mid-identifier),
# split into words (on _ . - and camelCase) and checked word by word, so
# DB_PASSWORD, clientSecret and api-key count but next-auth and jsonwebtoken do not.
_SECRET_WORDS = frozenset(
    "password passwd pwd pass passphrase secret secrets token tokens apikey "
    "credential credentials".split()
)
_SECRET_PAIRS = frozenset(
    {("api", "key"), ("access", "key"), ("private", "key"), ("secret", "key")}
)
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


def _secret_name(name: str) -> bool:
    words = [w.lower() for w in _WORD.findall(name)]
    if any(w in _SECRET_WORDS for w in words):
        return True
    return any(pair in _SECRET_PAIRS for pair in zip(words, words[1:], strict=False))


_ASSIGN_QUOTED = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64}[\"']?[ \t]{0,5}(?:=>|:=|[:=])[ \t]{0,5})"
    r"([\"'])([^\"'\s]{8,512})\2"
)
_ASSIGN_BARE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64}[ \t]{0,5}[:=][ \t]{0,5})"
    r"([A-Za-z0-9+/=_\-!@#%^&*~]{12,512})(?![^\s,;])"
)

_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM = marker("private-key")


def _redact_pem(text: str) -> str:
    """Replace PEM private key blocks, line by line so line numbers survive.

    The BEGIN line keeps what precedes the marker; lines inside the block become
    the marker; the END line keeps what follows it. A block with no END runs to
    the end of ``text``.
    """
    if "PRIVATE KEY" not in text:
        return text
    out: list[str] = []
    inside = False
    for line in text.split("\n"):
        if not inside:
            b = _PEM_BEGIN.search(line)
            if b is None:
                out.append(line)
                continue
            head = line[: b.start()]
            e = _PEM_END.search(line, b.end())
            if e is not None:  # one-line block (e.g. "\n"-escaped inside a string)
                out.append(_redact_pem(head + _PEM + line[e.end() :]))
                continue
            out.append(head + _PEM)
            inside = True
            continue
        e = _PEM_END.search(line)
        if e is not None:
            inside = False
            out.append(_redact_pem(_PEM + line[e.end() :]))
        else:
            out.append(_PEM if line.strip() else line)
    return "\n".join(out)


def _assign_quoted(m: re.Match[str]) -> str:
    name, q, value = m.group(1), m.group(2), m.group(3)
    if value.startswith(MARKER_PREFIX) or not _secret_name(name):
        return m.group(0)
    return f"{name}{q}{marker('secret')}{q}"


def _assign_bare(m: re.Match[str]) -> str:
    name = m.group(1)
    if not _secret_name(name):
        return m.group(0)
    return f"{name}{marker('secret')}"


def redact_secrets(text: str) -> str:
    """``text`` with secret-like substrings replaced by ``[REDACTED:<kind>]``.

    Best effort; idempotent; keeps every line break; linear in ``len(text)``.
    """
    if not text:
        return text
    out = _redact_pem(text)
    for kind, rx in _SHAPES:
        out = rx.sub(marker(kind), out)
    out = _AWS_SECRET.sub(lambda m: m.group(1) + marker("aws-secret-key"), out)
    out = _URL_CREDS.sub(lambda m: m.group(1) + marker("url-credentials") + "@", out)
    out = _ASSIGN_QUOTED.sub(_assign_quoted, out)
    out = _ASSIGN_BARE.sub(_assign_bare, out)
    return out


def redact_optional(text: str | None) -> str | None:
    """:func:`redact_secrets` that passes ``None`` through."""
    return None if text is None else redact_secrets(text)


__all__ = ["MARKER_PREFIX", "marker", "redact_optional", "redact_secrets"]
