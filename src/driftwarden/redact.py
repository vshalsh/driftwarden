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
* A line that is only a long base64 run (the shape of a key body), so a window
  that starts inside a PEM block whose BEGIN line it does not include is safe.
* Credentials in URLs (``scheme://user:password@host``).
* The value of an assignment whose name says it is a secret (``password``,
  ``secret``, ``token``, ``api_key``, ...) when the value is long enough:
  a quoted value of 8+ characters is replaced through its closing quote (same
  quote character, backslash escapes honoured), so a passphrase with spaces or
  punctuation (``password = "correct horse battery staple"``) is covered (L-039
  N1); an unquoted single token of 12+ characters; and an unquoted YAML/INI
  style value of 8+ characters up to the end of the line
  (``password: correct horse``, ``secret = two words``). The end-of-line rule
  needs a blank after the operator and the key first on its line, comment or
  list item (``# password: x``, ``- token: x``), and skips a Titlecase prose
  label (``Token: ...`` in an ADR), prose (``customer secrets: ...``), a path
  (``/etc/passwd: ...``), a value that holds a call ``(`` and a bare
  ``scheme://`` URL, so ADR prose and code are not blanked out.

This is **best effort**, not a secret scanner: anything that does not match one
of these shapes is shown as written. Keep secrets out of source control.

Properties the tests pin down:

* Idempotent: ``redact_secrets(redact_secrets(s)) == redact_secrets(s)``. The
  verifier relies on this (a stored, already-redacted quote compares equal to
  the redacted file text).
* Line structure is kept: no ``\\n`` is added or removed, so line numbers hold.
* Linear time: every pattern is bounded and anchored on a boundary lookbehind,
  so a 100 KB single line cannot trigger catastrophic backtracking.
* Never raises: an unexpected failure replaces every non-empty line with
  ``[REDACTED:unredactable]`` (fail closed) instead of aborting the scan.
* No recursion: PEM blocks are handled in one forward pass per line.
* No length caps on values: a token, assignment value, query value or URL
  userinfo is consumed whole up to its delimiter in one replacement (a capped
  match used to leave the tail of a long secret in clear). Linear because every
  unbounded run starts at a boundary that cannot occur inside another run of
  the same pattern; the repeat-to-fixpoint loop is only a safety net.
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
        re.compile(rf"(?<![{_TOK}])(?:ghp|gho|ghu|ghs|ghr)_[{_TOK}]{{20,}}"),
    ),
    ("github-token", re.compile(rf"(?<![{_TOK}])github_pat_[{_TOK}]{{20,}}")),
    (
        "aws-access-key-id",
        re.compile(
            r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}(?![A-Za-z0-9])"
        ),
    ),
    ("slack-token", re.compile(rf"(?<![{_TOK}])xox[abposr]-[{_TOK}]{{10,}}")),
    (
        "slack-webhook",
        re.compile(r"hooks\.slack\.com/services/[A-Za-z0-9_/\-]+"),
    ),
    (
        "stripe-key",
        re.compile(rf"(?<![{_TOK}])(?:sk|rk)_(?:live|test)_[{_TOK}]{{16,}}"),
    ),
    ("google-api-key", re.compile(rf"(?<![{_TOK}])AIza[{_TOK}]{{35,}}")),
    (
        "jwt",
        re.compile(
            rf"(?<![{_TOK}.])eyJ[{_TOK}]{{8,}}\.eyJ[{_TOK}]{{8,}}"
            rf"\.[{_TOK}]{{8,}}"
        ),
    ),
]

# aws_secret_access_key = "<40 chars>": only the value is replaced.
_AWS_SECRET = re.compile(
    r"(?<![A-Za-z0-9_])(aws_?secret[A-Za-z0-9_]{0,24}[\"']?[ \t]{0,5}(?:=>|:=|[:=])[ \t]{0,5}"
    r"[\"']?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
    re.IGNORECASE,
)

# URL credentials are found by parsing, not by one greedy regex (three greedy
# variants each swallowed part of the host or query). Find ``scheme://``; the
# authority runs to the first / ? # whitespace quote or angle bracket; the
# userinfo is the authority up to its LAST '@'. Only the userinfo is replaced;
# host, port, path, query and fragment are never touched.
_SCHEME = re.compile(r"(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]{0,20}://")
_AUTHORITY_END = re.compile(r"[/?#\s\"'<>]")
_MIXED_ALNUM = re.compile(r"[A-Za-z0-9_\-.~%]+")
_URL_CRED = marker("url-credentials")


def _secret_userinfo(userinfo: str) -> bool:
    """A userinfo is secret when it holds a password (``user:pass``), or, with no
    ':', when it is token-shaped or a long mixed letters-and-digits run. Short
    plain user names (``git``, ``deploy``) are kept."""
    if not userinfo or userinfo == _URL_CRED:
        return False
    if ":" in userinfo:
        return True
    if any(rx.fullmatch(userinfo) for _, rx in _SHAPES):
        return True
    return (
        len(userinfo) >= 20
        and _MIXED_ALNUM.fullmatch(userinfo) is not None
        and any(c.isalpha() for c in userinfo)
        and any(c.isdigit() for c in userinfo)
    )


def _redact_url_credentials(text: str) -> str:
    """Replace the userinfo of every ``scheme://userinfo@host`` in ``text``.
    One forward pass: each authority is scanned once, and an authority ends at
    the first '/', so the next ``scheme://`` always starts after it (linear)."""
    if "://" not in text:
        return text
    out: list[str] = []
    pos = 0
    for m in _SCHEME.finditer(text):
        start = m.end()
        if start < pos:
            continue
        end_m = _AUTHORITY_END.search(text, start)
        end = end_m.start() if end_m else len(text)
        at = text.rfind("@", start, end)
        if at <= start:
            continue
        userinfo = text[start:at]
        if not _secret_userinfo(userinfo):
            continue
        out.append(text[pos:start])
        out.append(_URL_CRED)
        pos = at
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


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


# The ``name op`` prefix of an assignment. Only the short, bounded prefix is
# matched by a regex; the value is scanned by hand (see _redact_assignments).
_ASSIGN_PREFIX = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64})([\"']?[ \t]{0,5}(?:=>|:=|={1,3}|:)[ \t]{0,5})"
)  # '==' / '===' too: comparing a secret name with a literal discloses the literal
_QUOTED_MIN = 8
_LINE_VALUE_MIN = 8
_KEY_BEFORE = frozenset("\r\n#;,{(-*`\"'")  # what may precede a key (end-of-line rule)
_TITLE_LABEL = re.compile(r"[A-Z][a-z]+")
_URL_HEAD = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,20}://")
_ASSIGN_BARE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64}[ \t]{0,5}[:=][ \t]{0,5})"
    r"([A-Za-z0-9+/_\-!@%^*~]{12,}={0,2})(?![^\s,;&#])"
)  # stops at URL delimiters (& #) so other query parameters survive

# ?token=VALUE / &access_token=VALUE / #sig=VALUE: only VALUE is replaced, and it
# stops at the next & ; # quote or whitespace, so ref=V1 vs ref=V2 stay distinct.
_QUERY_SECRET = re.compile(
    r"([?&;#](?:access_token|refresh_token|private_token|auth_token|client_secret|"
    r"token|password|passwd|pwd|secret|api_key|apikey|key|sig|signature)=)"
    r"([^&;#\s\"'<>]+)",
    re.IGNORECASE,
)


def _query_secret(m: re.Match[str]) -> str:
    if _ONE_MARKER.fullmatch(m.group(2)):
        return m.group(0)
    return m.group(1) + marker("url-secret")


_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM = marker("private-key")
_ONE_MARKER = re.compile(r"\[REDACTED:[a-z\-]{1,40}\]")


# A line that is nothing but a long base64 run (optionally indented, quoted or
# followed by , ; or a quote) looks like the body of a key whose BEGIN line is
# outside the text being redacted (a snippet or prompt window that starts inside
# a PEM block). Conservative: such a line is replaced too. The character classes
# after the run are disjoint from it, so matching stays linear.
_B64_LINE = re.compile(r"([ \t]*)[\"']?[A-Za-z0-9+/]{40,}={0,2}[\"']?(?:\\n)?[\"']?[ \t,;)]*")
_BLOB = marker("key-material")


def _looks_like_key_body(line: str) -> bool:
    m = _B64_LINE.fullmatch(line)
    if m is None:
        return False
    core = line.strip().strip("\"',;) \t")
    has = (any(c.isupper() for c in core), any(c.islower() for c in core))
    return all(has) and any(c.isdigit() for c in core)


def _pem_line(line: str, inside: bool) -> tuple[str, bool]:
    """Redact one line given whether a PEM block is open before it; return the
    line and whether a block is still open after it. Iterative (no recursion),
    one forward pass over the line."""
    out: list[str] = []
    pos = 0
    if inside:
        e = _PEM_END.search(line)
        if e is None:
            return (_PEM if line.strip() else line), True
        out.append(_PEM)
        pos = e.end()
    while True:
        b = _PEM_BEGIN.search(line, pos)
        if b is None:
            out.append(line[pos:])
            return "".join(out), False
        out.append(line[pos : b.start()])
        out.append(_PEM)
        e = _PEM_END.search(line, b.end())
        if e is None:
            return "".join(out), True
        pos = e.end()


def _redact_pem(text: str) -> str:
    """Replace PEM private key blocks, line by line so line numbers survive.

    The BEGIN line keeps what precedes the marker; lines inside the block become
    the marker; the END line keeps what follows it. A block with no END runs to
    the end of ``text``. A line that looks like key body outside any visible
    block (the BEGIN line is outside ``text``) is replaced as well.
    """
    has_pem = "PRIVATE KEY" in text
    out: list[str] = []
    inside = False
    for line in text.split("\n"):
        if has_pem:
            red, inside_after = _pem_line(line, inside)
            if red != line or inside:
                out.append(red)
                inside = inside_after
                continue
            inside = inside_after
        out.append(_leading_ws(line) + _BLOB if _looks_like_key_body(line) else line)
    return "\n".join(out)


def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _quoted_end(text: str, start: int, q: str) -> int:
    """Index of the closing ``q`` for a value opened just before ``start``, or of
    the end of the line (``\\n`` or end of text) when it is never closed. A
    backslash escapes the next character but never a line break, so the scan
    stays on one line. One forward pass (linear)."""
    n = len(text)
    k = start
    while k < n:
        c = text[k]
        if c == "\n" or c == q:
            return k
        k += 2 if c == "\\" and k + 1 < n and text[k + 1] != "\n" else 1
    return n


class _LineFacts:
    """Per-line facts for the end-of-line rule, cached so that many assignment
    prefixes on one long line never rescan it (keeps the pass linear). Queries
    come with non-decreasing ``j``, so each cached "next index" is reused until
    the scan passes it."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.eol = -1  # end of the line holding the last query
        self.vend = -1  # eol minus trailing blanks
        self.ws = -1  # next blank at/after the last query, or vend
        self.paren = -1  # next '(' at/after the last query, or vend

    def line_end(self, j: int) -> int:
        if j > self.eol:
            t = self.text
            e = t.find("\n", j)
            self.eol = len(t) if e < 0 else e
            v = self.eol
            while v > j and t[v - 1] in " \t\r":
                v -= 1
            self.vend = v
            self.ws = self.paren = -1
        return self.eol

    def _next(self, cached: int, j: int, chars: str) -> int:
        if cached >= j:
            return cached
        t, k, end = self.text, j, self.vend
        while k < end and t[k] not in chars:
            k += 1
        return k

    def _key_position(self, start: int) -> bool:
        """The key at ``start`` is the first token of its line, comment, list item or
        mapping entry: only blanks separate it from the start of the line or from one
        of ``# // - { ( , ; * ` " '``. The blanks walked back over end at the previous
        token, so no character is walked twice across keys (linear)."""
        t = self.text
        k = start - 1
        while k >= 0 and t[k] in " \t":
            k -= 1
        if k < 0 or t[k] in _KEY_BEFORE:
            return True
        return t[k] == "/" and k > 0 and t[k - 1] == "/"

    def value_secret(self, name: str, sep: str, start: int, j: int) -> tuple[bool, int]:
        """Whether the unquoted value text[j:vend] of the key at ``start`` is
        redacted; and vend."""
        self.line_end(j)
        vend = self.vend
        if vend - j < _LINE_VALUE_MIN:
            return False, vend
        if sep[-1:] not in (" ", "\t"):
            return False, vend  # "key: value" / "key = value" style only, not "etc/passwd:3"
        if not self._key_position(start):
            return False, vend  # "customer secrets: ..." is prose; "/etc/passwd: x" a path
        if _TITLE_LABEL.fullmatch(name):
            return False, vend  # "Token: we use JWTs" is an ADR prose label, not config
        t = self.text
        if t.startswith(MARKER_PREFIX, j) and _ONE_MARKER.fullmatch(t, j, vend):
            return False, vend
        self.paren = self._next(self.paren, j, "(")
        if self.paren < vend:
            return False, vend  # a call is code, not a literal
        self.ws = self._next(self.ws, j, " \t")
        if _URL_HEAD.match(t, j, vend) and self.ws >= vend:
            return False, vend  # a bare URL: URL credentials have their own pass
        if ":" not in sep and self.ws >= vend:
            return False, vend  # one bare token after '=': the 12+ char bare rule decides
        return True, vend


def _redact_assignments(text: str) -> str:
    """Replace the value of every secret-named assignment (see module doc).

    A forward scan: the bounded ``name op`` prefix is found by regex, the value
    is scanned by hand to its closing quote or the end of the line, and the scan
    resumes after it. A prefix whose name is not secret resumes right after the
    prefix, so a secret assignment nested in a non-secret string
    (``msg = "password = 'two words'"``) is still found. Every character is
    consumed by at most one value scan, so the whole pass is linear.
    """
    if "=" not in text and ":" not in text:
        return text
    out: list[str] = []
    pos = 0  # text[:pos] is already emitted
    scan = 0
    n = len(text)
    facts = _LineFacts(text)
    while True:
        m = _ASSIGN_PREFIX.search(text, scan)
        if m is None:
            break
        name, sep = m.group(1), m.group(2)
        j = m.end()
        if not _secret_name(name):
            scan = j
            continue
        if j < n and text[j] in "\"'":
            q = text[j]
            if text.startswith(q * 3, j):  # Python triple quote: close on q*3
                eol = facts.line_end(j)
                k = text.find(q * 3, j + 3, eol)
                k, width, opened = (eol, 0, j + 3) if k < 0 else (k, 3, j + 3)
            else:
                k = _quoted_end(text, j + 1, q)
                width = 1 if k < n and text[k] == q else 0
                opened = j + 1
            value = text[opened:k]
            if len(value) >= _QUOTED_MIN and not _ONE_MARKER.fullmatch(value):
                out.append(text[pos:opened])
                out.append(marker("secret"))
                pos = k
            scan = k + width
            continue
        secret, vend = facts.value_secret(name, sep, m.start(), j)
        if secret:
            out.append(text[pos:j])
            out.append(marker("secret"))
            pos = scan = vend
        else:
            scan = j
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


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
    try:
        return _redact(text)
    except Exception:  # never raise (a scan must not abort): fail closed instead
        return "\n".join(marker("unredactable") if ln.strip() else ln for ln in text.split("\n"))


# Pass order matters: a marker holds ':' and brackets, which the URL and
# assignment matchers do not accept inside a user, password or bare value. So
# patterns that *contain* other secrets (PEM blocks, URL credentials, the AWS
# secret value) run before the token shapes that could sit inside them; the
# assignment matchers run last and treat any value that is not exactly one marker
# as still secret. The whole sequence is then repeated until nothing changes
# (bounded), which makes redaction idempotent even where one pass shortens a
# value enough for another pattern to apply.
_MAX_ROUNDS = 4


def _redact_url_secrets(text: str) -> str:
    out = _redact_url_credentials(text)
    return _QUERY_SECRET.sub(_query_secret, out)


def _redact_once(text: str) -> str:
    out = _redact_pem(text)
    out = _redact_url_secrets(out)
    out = _AWS_SECRET.sub(lambda m: m.group(1) + marker("aws-secret-key"), out)
    for kind, rx in _SHAPES:
        out = rx.sub(marker(kind), out)
    out = _redact_assignments(out)
    out = _ASSIGN_BARE.sub(_assign_bare, out)
    return out


def _redact(text: str) -> str:
    out = text
    for _ in range(_MAX_ROUNDS):
        new = _redact_once(out)
        if new == out:
            return out
        out = new
    return out


def redact_optional(text: str | None) -> str | None:
    """:func:`redact_secrets` that passes ``None`` through."""
    return None if text is None else redact_secrets(text)


def redact_identity(text: str | None) -> str | None:
    """The NARROW redactor for identity fields (dependency package names and
    version specs, L-038 round 3): only URL userinfo credentials
    (``user:pass@``) and secret-valued URL query/fragment parameters (``token=``,
    ``access_token=``, ``password=``, ``key=``, ``secret=``, ``sig=``...).

    Never the token shapes, the key-body heuristic or the assignment rules: a
    package name such as ``AcmeInfrastructureModules2026/mongodb/mongodbatlas``
    must stay intact so catalog matching and G3 comparisons keep working. Same
    guarantees as :func:`redact_secrets`: idempotent, linear, never raises.
    """
    if not text:
        return text
    try:
        out = text
        for _ in range(_MAX_ROUNDS):
            new = _redact_url_secrets(out)
            if new == out:
                return out
            out = new
        return out
    except Exception:  # never raise: fail closed
        return marker("unredactable")


__all__ = ["MARKER_PREFIX", "marker", "redact_identity", "redact_optional", "redact_secrets"]
