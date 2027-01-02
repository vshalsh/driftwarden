"""Evidence collection per claim (pipeline step 5). Deterministic: no LLM, no network.

``load_snapshot(repo, commit)`` reads the repository *as it is at one commit*
(``git ls-tree`` + ``git cat-file --batch``, the same bytes ``git show`` gives
the verifiers) and builds its import graph and manifest list. Passing
``WORKTREE`` reads the working tree instead. ``collect_evidence(claim, snap)``
then gathers candidate :class:`~driftwarden.models.Evidence` for one claim.
Every item carries G2 provenance (path, line range, the verbatim source lines
as ``quote``, commit); dependency and infra items also carry the G3
``DependencyRef`` produced by the non-LLM manifest parsers.

Evidence kinds: ``import`` (an import statement), ``dependency`` (a manifest
declaration), ``infra`` (a container image or Terraform provider/module:
compose, Dockerfile, Kubernetes, Terraform), ``code`` (a source line that
mentions a claim term; context for the model only, never used by the rules).
``commit`` evidence is reserved for the drift timeline (L-011) and is not
produced here.

What is collected per rule kind (terms are resolved by ``judge.catalog``):

``forbid``
    Every dependency, infra image and import of a forbidden technology
    (relation ``forbidden``), restricted to ``scope`` paths when the rule has one.
``require``
    The required technology (``required``) and, when the category is known
    (``for`` or the technology's own category), every *other* member of that
    category (``alternative``).
``only``
    The allowed technology (``allowed``) and every other member of the
    category (``alternative``). The category comes from the rule's ``category``
    or, when the rule has none, from the allowed technology itself. A
    ``category`` (or a require's ``for``) phrase that is not a catalog category
    ("session storage", "service-to-service communication") is never widened to
    the technology's own category: the claim is UNKNOWN (fail closed, L-026).
``boundary``
    Imports of the target (a technology, a category such as "cloud SDK", or a
    repository directory such as ``payments/``) inside the ``allowed_in`` paths
    (``inside_boundary``) and outside them (``outside_boundary``). Manifests are
    repository-wide and are not boundary evidence.
``free`` and anything the rules cannot map
    No rule evidence; ``EvidenceSet.undecidable`` says why. Keyword (``code``)
    candidates are added so the model has something to cite.

Each item is flagged ``production=False`` when it sits in a test file
(``tests/``, ``test_*.py``, ``*.spec.ts``...), is a dev/test/build-scoped
dependency, or comes from a manifest whose name or directory marks it as
non-shipping (``requirements-dev.txt``, ``requirements/test.txt``,
``docker-compose.ci.yml``, ``docs/requirements.txt``; see
``is_nonproduction_manifest``); the rules then call the claim DRIFTING rather
than VIOLATED.

Vendored third-party code (``vendor/``, ``third_party/``, ``third-party/``,
``node_modules/``, ``external/`` ...; ``driftwarden.index.vendored.is_vendored``,
the predicate the undocumented detector uses too) is **not evidence at all**
(L-030). Semantics decision: a forbidden or alternative technology found *only*
in vendored code leaves the claim HOLDING, with a note, not DRIFTING. DRIFTING
means "the team's own code bends the decision outside production" (its tests,
its dev tooling); vendored code is somebody else's code that the team did not
write and does not maintain, the detector already treats it as "not this
repository's choice", and the benchmark labels such decisions HOLDING. So no
``forbidden`` / ``alternative`` / ``required`` / ``allowed`` / boundary / keyword
candidate is taken from a vendored file, an import edge whose source *or*
target is vendored is never a boundary crossing, and a VIOLATED verdict can
never cite a vendored file. What was set aside is not silent: every ignored
vendored occurrence of a claim technology is listed in ``EvidenceSet.notes``
and counted in ``searched`` (which a HOLDING rationale quotes). ``Config.exclude``
globs are honoured earlier still: excluded files never enter the snapshot.

A claim with an ``actor`` ("Handlers must not import boto3 outside adapters/")
counts only occurrences in the actor's code: directories or modules named like
it (``handlers/``, ``handler.py``; see ``resolve_actor``). Whole-codebase actors
("code", "modules") need no filter; an actor that names nothing in the
repository makes the claim UNKNOWN ("actor scope not resolvable"), never
VIOLATED. "Alternative" evidence never includes an occurrence that also matches
the allowed/required technology (``ioredis`` is not a second cache next to
itself). The per-claim cap keeps up to ``max_per_relation`` items per
(relation, kind, production, technology) group, so a flood of one package can
never hide another technology the verdict depends on; truncation is noted.

Python ``from mysql import connector`` is matched as ``mysql`` *and*
``mysql.connector``, so dotted catalog patterns apply. A bare boundary target
("payments") that names an existing repository directory is that directory,
unless a package of that name is actually used, in which case both are
evaluated. Directory names are matched ignoring case when the exact spelling
does not exist and exactly one other spelling does ("Payments" -> payments/);
with no directory, a module file that local imports target (payments.py) is the
target (L-026).

Commit and WORKTREE snapshots select files the same way (by name, symlinks never
followed) and decode them like the verifiers (``text.decode_text``), so UTF-16
manifests are citable and both modes see the same evidence.

Files that could hold evidence but were not read are listed in ``Snapshot.skipped``
with the reason: a source file over ``MAX_PARSE_BYTES`` (2 MiB), a manifest that
matched but could not be parsed (over its own size limit, malformed), or a
working-tree file that could not be read. Every claim then carries an
"incomplete evidence" note and ``EvidenceSet.skipped``, and the judge turns every
would-be HOLDING into UNKNOWN "evidence incomplete" (L-037, fail closed; this
replaces the earlier "HOLDING with a note" policy, which let a violation in an
oversized file pass a CI gate). VIOLATED / DRIFTING found in the files that were
read stand. A file selected by name as source or manifest (``.py``,
``requirements.txt``, ...) whose content holds a NUL byte is listed too (L-039 N2):
it is not parsed, but it is not silently treated as binary either. Known limit: an
extensionless file over the limit is not classified (its shebang is not read), so
it is not listed; nor are files with a binary extension (png, so, jar, zip, ...) or
extensionless binaries, which no interpreter loads as source.

Scope (L-040, F-1): the import graph parses Python, JavaScript/TypeScript, Java and
Go (``index.imports.IMPORT_LANGUAGES``); manifests are parsed per ecosystem
(``index.manifests``). Source files in other programming languages (Kotlin, C#, Ruby,
Rust, PHP, notebooks ``.ipynb``, ...; :data:`UNSCANNED_SOURCE_EXTENSIONS`) are not
import-scanned. They are not an evidence gap (nothing about them failed), but a
HOLDING by absence (forbid / only / boundary) quotes ``EvidenceSet.scope_note`` in its
rationale so the reader sees what the absence covers. Status and exit code are not
changed by it. Technologies are matched per ecosystem: the catalog's ``requests`` is
the Python package, so ``require('requests')`` in JavaScript (an npm package of the
same name) is not it.

Known limits: Python imports are matched by module name, so a distribution
whose import name differs from every catalog/literal pattern is found only
through its manifest entry. Dynamic imports with computed names, and
technologies reached through generic clients or connection URLs, are not seen.
"""

from __future__ import annotations

import posixpath
import re
import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, Field

from driftwarden import git
from driftwarden.config import Config
from driftwarden.index.files import (
    MAX_PARSE_BYTES,
    SNIFF_BYTES,
    FileEntry,
    FileIndex,
    _Excludes,
    detect_language,
    index_files,
    is_binary,
)
from driftwarden.index.imports import IMPORT_LANGUAGES, ImportEdge, ImportGraph, build_import_graph
from driftwarden.index.manifests import (
    ManifestError,
    ManifestResult,
    _prepare,
    detect,
    is_manifest_candidate,
    parse_manifest,
    scan_manifest_files,
    unread_dependency_file,
)
from driftwarden.index.manifests import python as python_manifest
from driftwarden.index.manifests import terraform as terraform_manifest
from driftwarden.index.manifests.npm import is_repository_spec
from driftwarden.index.vendored import is_vendored
from driftwarden.judge import catalog
from driftwarden.judge.catalog import Resolution, Technology
from driftwarden.models import (
    WORKTREE,
    Claim,
    DependencyRef,
    Evidence,
    EvidenceKind,
    EvidenceRelation,
    Provenance,
)
from driftwarden.text import decode_text, split_lines

# Languages whose text is kept for snippets and keyword search. Prose (markdown,
# rst, html) is left out: ADRs and docs are not evidence about the code.
TEXT_LANGUAGES = frozenset(
    {
        *IMPORT_LANGUAGES,
        "kotlin", "scala", "groovy", "csharp", "ruby", "rust", "php", "swift", "c", "cpp",
        "shell", "powershell", "sql", "terraform", "hcl", "yaml", "json", "toml", "xml", "ini",
        "dockerfile", "go-mod", "make", "protobuf", "vue", "svelte",
    }
)  # fmt: skip

INFRA_ECOSYSTEMS = frozenset({"docker", "terraform", "terraform-provider", "terraform-module"})

# L-040 (F-1): what an absence verdict could not have seen. The import graph
# (``index.imports``) parses these languages only; source files in other
# programming languages are listed by name but their imports are never read, so a
# HOLDING by absence says so in its rationale (status and exit code unchanged).
IMPORT_SCANNED_LABEL = "Python, JavaScript/TypeScript, Java and Go"
UNSCANNED_SOURCE_EXTENSIONS = frozenset(
    {
        ".kt", ".kts", ".scala", ".groovy", ".cs", ".fs", ".fsx", ".vb", ".rb", ".rs",
        ".php", ".swift", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm",
        ".vue", ".svelte", ".ipynb", ".r", ".jl", ".lua", ".dart", ".ex", ".exs", ".erl",
        ".clj", ".cljs", ".pl", ".pm", ".hs", ".zig", ".nim", ".elm", ".cr",
    }
)  # fmt: skip
SCOPE_NOTE_SHOWN = 6
UNCLASSIFIED_SHOWN = 8

DEFAULT_MAX_PER_RELATION = 50
DEFAULT_MAX_KEYWORDS = 10


# --------------------------------------------------------------------------- snapshot


# --------------------------------------------------------------------------- mentions
#
# L-050 (black-box round 6, R6-4 and R6-8). The rules read dependencies from manifests
# they can parse, and infrastructure from image names and Terraform provider sources.
# A technology can also be named where neither looks: a Terraform resource
# (``aws_dynamodb_table``), a Helm chart, a Kubernetes custom resource, an install
# command in a Makefile, a manifest of an ecosystem without a parser. Such a line does
# not show a violation, and it is not nothing either: a forbid claim that found no
# evidence and whose technology is named in one of these places is UNKNOWN.

_WORD = re.compile(r"[a-z0-9]+")
_INSTALLERS = frozenset(
    "pip pip3 pipx uv poetry pdm conda mamba micromamba pixi npm pnpm yarn bun gem cargo "
    "apt apk brew dnf yum go".split()
)  # "apt-get install" reads as apt, get, install
_INSTALL_VERBS = frozenset({"install", "add", "get", "i"})
INFRA_LANGUAGES = frozenset({"terraform", "hcl", "yaml", "json"})
INSTALL_LANGUAGES = frozenset({"make", "shell", "yaml", "dockerfile", "json", "powershell"})
_INSTALL_SCRIPTS = frozenset({"noxfile.py", "tasks.py", "fabfile.py", "dodo.py"})
MENTION_FILES_PER_WORD = 2000


def words(text: str) -> list[str]:
    """Lower-case runs of letters and digits: ``aws_dynamodb_table`` -> aws, dynamodb,
    table; ``django-redis`` -> django, redis."""
    return _WORD.findall(text.lower())


_SYSTEM_INSTALLERS = frozenset("apt apk brew dnf yum".split())
_INSTALL_CMD = re.compile(
    r"\b(?P<tool>pip3?|pipx|uv(?:\s+pip)?|poetry|pdm|conda|mamba|micromamba|pixi|npm|pnpm"
    r"|yarn|bun|gem|cargo|go)[\s\"',]+(?:install|add|get|i)\b(?P<args>[^&|;#]*)"
    r"|\bsession\.(?:install|conda_install)\((?P<call>[^)]*)"
)
_ARG_TAKING = frozenset(
    "-i --index-url --extra-index-url -f --find-links -t --target --prefix --python "
    "-c --constraint -e --editable --root --cache-dir --platform --registry -g".split()
)


def _names_a_package(line: str) -> bool:
    """True when an install command on ``line`` names something to install that no
    parser reads: a package, or a requirements file under a name the scan does not
    take. ``pip install -r requirements.txt``, ``pip install -e .`` and a bare
    ``npm install`` name nothing new."""
    for m in _INSTALL_CMD.finditer(line):
        args = re.split(r"[\s\"',\[\]]+", (m.group("args") or m.group("call") or "").strip())
        skip = False
        for a in args:
            if not a:
                continue
            if skip:
                skip = False
                continue
            if a in ("-r", "--requirement"):
                skip = True
                i = args.index(a)
                target = args[i + 1] if i + 1 < len(args) else ""
                if target and not python_manifest.matches_requirements(target):
                    return True
                continue
            if a.startswith("-"):
                skip = a in _ARG_TAKING
                continue
            if a.startswith((".", "/", "$", "\\")) or not re.search(r"[A-Za-z]", a):
                continue
            return True
    return False


_LINE_COMMENT = re.compile(r"(?:^|\s)(?:#|//)(?![!{])")


def _is_install_line(toks: list[str]) -> bool:
    for i, t in enumerate(toks):
        if t in _INSTALLERS and any(v in _INSTALL_VERBS for v in toks[i + 1 : i + 4]):
            return True
        if t == "session" and toks[i + 1 : i + 2] in (["install"], ["conda"]):
            return True  # nox: session.install("requests")
    return False


@dataclass
class Mentions:
    """Where words occur in files the rules do not read for evidence: ``declared``
    (dependency files without a parser, and lines that run an installer) and ``infra``
    (Terraform, YAML and JSON files). ``word -> [(path, line number)]``, the first line
    of each file."""

    declared: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    infra: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    install_files: list[str] = field(default_factory=list)


def _index_words(index: dict[str, list[tuple[str, int]]], toks: list[str], at: tuple[str, int]):
    """One line per file and word (the first), so files outside a claim's scope cannot
    crowd out the one inside it."""
    for t in dict.fromkeys(toks):
        seen = index.setdefault(t, [])
        if (not seen or seen[-1][0] != at[0]) and len(seen) < MENTION_FILES_PER_WORD:
            seen.append(at)


def _from_repository(d: DependencyRef) -> bool:
    return d.ecosystem == "npm" and is_repository_spec(d.version_spec)


def build_mentions(snap: Snapshot) -> Mentions:
    out = Mentions()
    # a manifest read only in part: the lines the parser did read are judged as
    # dependencies of their own ecosystem, so only the other lines are mentions
    # (an npm dependency taken from a repository was not read for what it is: its
    # line stays)
    partly_read = {
        m.path: {d.line for d in m.refs if d.line and not _from_repository(d)}
        - {d.line for d in m.refs if _from_repository(d)}  # a line can hold both kinds
        for m in snap.manifests
        if m.unread
    }
    for f in snap.files:
        if f.is_symlink or is_vendored(f.path) or "node_modules/" in f"/{f.path}":
            continue
        text = snap.texts.get(f.path)
        if text is None:
            continue
        name = f.path.rsplit("/", 1)[-1].lower()
        kind = unread_dependency_file(f.path, text)
        lock = kind == "lock file"
        # a file that declares dependencies and is not read, or is read only in part
        declares = (kind is not None and not lock) or f.path in partly_read
        infra = f.language in INFRA_LANGUAGES and not lock and not declares
        installs = f.language in INSTALL_LANGUAGES or name in _INSTALL_SCRIPTS
        if not (declares or infra or installs):
            continue
        named = False
        for n, raw in enumerate(snap.lines(f.path) or [], 1):
            # a comment names nothing that is declared or deployed ("# mysql image removed")
            line = raw if f.language == "json" else _LINE_COMMENT.split(raw, maxsplit=1)[0]
            toks = words(line)
            if not toks:
                continue
            if declares:
                if n not in partly_read.get(f.path, ()):
                    _index_words(out.declared, toks, (f.path, n))
            elif installs and _is_install_line(toks):
                named = named or _names_a_package(line)
                _index_words(out.declared, toks, (f.path, n))
            if infra:
                _index_words(out.infra, toks, (f.path, n))
        if named:
            out.install_files.append(f.path)
    return out


def mentions(snap: Snapshot) -> Mentions:
    """``build_mentions`` once per snapshot."""
    if not snap._mentions:
        snap._mentions.append(build_mentions(snap))
    return snap._mentions[0]


def find_mention(
    snap: Snapshot, index: dict[str, list[tuple[str, int]]], phrase: str, ok=None
) -> tuple[str, int] | None:
    """The first indexed line that holds the words of ``phrase`` next to each other
    (``sql server`` matches ``SQL_Server`` and ``sql-server``), or None. ``ok(path)``
    restricts the files."""
    want = words(phrase)
    if not want or len("".join(want)) < 2:
        return None
    for path, n in index.get(want[0], ()):
        if ok is not None and not ok(path):
            continue
        if len(want) == 1:
            return path, n
        # the index holds the first line of the file with the first word: look on
        lines = snap.lines(path) or []
        json_file = path.lower().endswith(".json")
        for k in range(n, len(lines) + 1):
            raw = lines[k - 1]
            toks = words(raw if json_file else _LINE_COMMENT.split(raw, maxsplit=1)[0])
            if any(toks[i : i + len(want)] == want for i in range(len(toks))):
                return path, k
    return None


@dataclass
class Snapshot:
    """The repository at one commit: files, imports, manifests and source texts."""

    root: Path
    commit: str
    files: FileIndex
    imports: ImportGraph
    manifests: list[ManifestResult]
    texts: dict[str, str] = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    """``(path, reason)`` for files that could hold evidence but were not read (source
    over ``MAX_PARSE_BYTES``, unparsed manifests, unreadable files). Any of them makes a
    would-be HOLDING UNKNOWN (L-037)."""
    submodules: list[str] = field(default_factory=list)
    """Paths of git submodules. Their code lives in another repository and is not read;
    an absence verdict says so in its scope note (L-049, black-box round 5 N-3)."""
    excluded: list[str] = field(default_factory=list)
    """What ``Config.exclude`` left out although it is source the import graph reads or
    a dependency manifest: the excluded directory (``src/app/build/``) or file. An
    absence verdict names it in its scope note (L-049, round 5 N-2)."""
    _lines: dict[str, list[str]] = field(default_factory=dict, repr=False)
    _scope: list[str | None] = field(default_factory=list, repr=False)  # scope_note cache
    _mentions: list[Mentions] = field(default_factory=list, repr=False)  # mentions() cache

    def lines(self, path: str) -> list[str] | None:
        if path not in self._lines:
            text = self.texts.get(path)
            if text is None:
                return None
            self._lines[path] = split_lines(text)
        return self._lines[path]

    def gaps(self) -> list[tuple[str, str]]:
        """``skipped`` with one entry per path (reasons joined), sorted by path."""
        merged: dict[str, list[str]] = {}
        for path, why in self.skipped:
            reasons = merged.setdefault(path, [])
            if why not in reasons:
                reasons.append(why)
        return [(p, "; ".join(merged[p])) for p in sorted(merged)]

    def directories(self) -> set[str]:
        out: set[str] = set()
        for f in self.files:
            d = posixpath.dirname(f.path)
            while d and d not in out:
                out.add(d)
                d = posixpath.dirname(d)
        return out

    def dependency_refs(self) -> Iterator[DependencyRef]:
        for m in self.manifests:
            yield from m.refs


def unscanned_sources(snap: Snapshot) -> dict[str, int]:
    """``extension -> file count`` for the snapshot's source files whose language the
    import graph does not parse (:data:`UNSCANNED_SOURCE_EXTENSIONS`). Vendored files,
    symlinks and dependency manifests (``build.gradle.kts``, ``*.csproj``) are not
    counted: vendored code is never evidence and manifests are parsed."""
    counts: dict[str, int] = {}
    for f in snap.files:
        if f.is_symlink or is_vendored(f.path) or detect(f.path) is not None:
            continue
        name = f.path.rsplit("/", 1)[-1]
        dot = name.rfind(".")
        if dot <= 0:
            continue
        ext = name[dot:].lower()
        if ext in UNSCANNED_SOURCE_EXTENSIONS:
            counts[ext] = counts.get(ext, 0) + 1
    return counts


def scope_note(snap: Snapshot) -> str | None:
    """The scope note an absence verdict carries when the snapshot holds source files
    the import graph does not read (L-040, F-1), or None. Computed once per snapshot."""
    if not snap._scope:
        snap._scope.append(_scope_note(snap))
    return snap._scope[0]


_PEP723 = re.compile(r"^# /// script[ \t]*\r?$", re.M)


def unread_dependency_sources(snap: Snapshot) -> list[tuple[str, str]]:
    """``(path, what)`` for places that declare dependencies and are not read (L-047,
    black-box round 4 F-6): lock files and manifests without a parser, a ``setup.py`` /
    ``setup.cfg`` whose requirement list is computed, and Python scripts with inline
    script metadata (PEP 723). Vendored files and symlinks are not counted."""
    out: list[tuple[str, str]] = []
    for f in snap.files:
        if f.is_symlink or is_vendored(f.path):
            continue
        what = unread_dependency_file(f.path, snap.texts.get(f.path))
        if what is not None:
            out.append((f.path, what))
        elif f.path.endswith(".py") and _PEP723.search(snap.texts.get(f.path, "")):
            out.append((f.path, "inline script metadata"))
    tracked = {f.path for f in snap.files}
    for m in snap.manifests:
        if is_vendored(m.path):
            continue
        if m.unread:
            out.append((m.path, "; ".join(m.unread)))
        if m.kind == "requirements":
            # "-r base.txt" with no base.txt in the commit: what it lists is not known
            # (L-050, black-box round 6 R6-8)
            gone = [
                p
                for p in python_manifest.included_files(snap.texts.get(m.path, ""), m.path)
                if p not in tracked
            ]
            gone = [p for p in gone if python_manifest.matches_requirements(p)]
            if gone:
                out.append((m.path, "includes missing " + ", ".join(gone)))
    return sorted(set(out))


def _scope_note(snap: Snapshot) -> str | None:
    parts: list[str] = []
    counts = unscanned_sources(snap)
    if counts:
        order = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        shown = ", ".join(
            f"{ext} ({n} file{'' if n == 1 else 's'})" for ext, n in order[:SCOPE_NOTE_SHOWN]
        )
        if len(order) > SCOPE_NOTE_SHOWN:
            shown += f" (+{len(order) - SCOPE_NOTE_SHOWN} more file type(s))"
        parts.append(
            f"import graph covers {IMPORT_SCANNED_LABEL}; not import-scanned: {shown}; "
            "dependency manifests were checked"
        )
    unread = unread_dependency_sources(snap)
    if unread:
        shown = ", ".join(f"{path} ({what})" for path, what in unread[:SCOPE_NOTE_SHOWN])
        if len(unread) > SCOPE_NOTE_SHOWN:
            shown += f" (+{len(unread) - SCOPE_NOTE_SHOWN} more)"
        parts.append(f"dependency declarations not read: {shown}")
    noted = {path for path, _ in unread}
    installers = [p for p in mentions(snap).install_files if p not in noted]
    if installers:
        parts.append("install commands not read as dependencies: " + _shown(installers))
    if snap.excluded:
        parts.append(
            "excluded by the `exclude` setting and not read: "
            + _shown(snap.excluded)
            + " (source or manifest files)"
        )
    if snap.submodules:
        parts.append("git submodule(s) not scanned: " + _shown(snap.submodules))
    return ("scope: " + "; ".join(parts)) if parts else None


def _shown(items: list[str]) -> str:
    out = ", ".join(items[:SCOPE_NOTE_SHOWN])
    if len(items) > SCOPE_NOTE_SHOWN:
        out += f" (+{len(items) - SCOPE_NOTE_SHOWN} more)"
    return out


def _excluded_evidence(paths: Iterable[str], excludes: _Excludes) -> list[str]:
    """Of the excluded ``paths``, what could have held evidence: files of a language the
    import graph reads, and dependency manifests. One entry per excluded directory, so
    a committed ``dist/`` or ``node_modules/`` is one item, not a thousand."""
    out: dict[str, None] = {}
    for path in paths:
        if excludes.own_output(path) or is_binary(b"", path):
            continue
        if detect_language(path) in IMPORT_LANGUAGES or detect(path) is not None:
            out.setdefault(excludes.excluded_root(path))
    return sorted(out)


def _safe(path: str) -> bool:
    p = path.split("/")
    return bool(path) and not path.startswith("/") and ".." not in p and "" not in p


def _wanted(path: str) -> bool:
    return (
        detect_language(path) in TEXT_LANGUAGES
        or detect(path) is not None
        or unread_dependency_file(path) not in (None, "lock file")
    )


def _as_text(data: bytes, path: str) -> str | None:
    """Decoded text of a file, or None if it is binary. Decoding follows
    ``text.decode_text`` (the verifiers' rule), so UTF-16/32 files (BOM or NUL
    pattern) are text too, and their lines are the lines G2 checks."""
    if is_binary(b"", path):  # binary extension
        return None
    text = decode_text(data)
    return None if "\x00" in text else text


_NUL_REASON = "contains NUL bytes (binary content in a source or manifest file); not read"


def _source_like(path: str, head: bytes | None = None) -> bool:
    """The snapshot loaders' own rule for "could hold evidence": a source or manifest
    file name, or an extensionless file whose shebang (in ``head``) the indexer
    recognises (``bin/worker`` with ``#!/usr/bin/env python3``). A binary extension
    (png, so, jar, zip, ...) never is."""
    if is_binary(b"", path):
        return False
    return _wanted(path) or detect_language(path, head or None) in TEXT_LANGUAGES


def _unread_text(path: str, head: bytes | None = None) -> tuple[str, str] | None:
    """A source-like file (:func:`_source_like`) whose content is binary (a NUL byte
    after decoding): it could hold evidence but is not read, so it is an evidence gap
    (L-039 N2), never a silent skip. Binary-extension files and extensionless files
    without a recognised shebang (compiled executables) stay ignored."""
    if _source_like(path, head):
        return path, _NUL_REASON
    return None


def _maybe_script(path: str) -> bool:
    """An extensionless file the name alone cannot classify (``bin/worker``)."""
    name = path.rsplit("/", 1)[-1]
    return "." not in name and detect_language(path) is None


def _unparsed(manifests: list[ManifestResult]) -> list[tuple[str, str]]:
    """Manifests that matched but yielded nothing (too large, malformed): evidence gap."""
    return [
        (m.path, f"manifest not read: {'; '.join(m.errors)[:200]}")
        for m in manifests
        if m.errors and not m.refs
    ]


def _too_large(path: str, size: int) -> tuple[str, str] | None:
    if size > MAX_PARSE_BYTES and detect_language(path) in TEXT_LANGUAGES:
        return path, f"{size} bytes, over the {MAX_PARSE_BYTES} byte parse limit; not read"
    return None


def _manifest_at(path: str, text: str, commit: str) -> ManifestResult | None:
    """Parse ``path`` the way ``scan_manifests`` does (same detection and sniffing),
    so commit and WORKTREE snapshots see the same manifests."""
    if "node_modules/" in f"/{path}":
        return None
    parser = detect(path)
    if parser is None:
        return None
    if parser.sniff is not None:
        try:
            sniffed = _prepare(text)
        except ManifestError:
            return None
        if not parser.sniff(path, sniffed):
            return None
    res = parse_manifest(path, text)
    res.commit = commit
    res.refs = [r.model_copy(update={"commit": commit}) for r in res.refs]
    return res


def load_snapshot(repo: str | Path, commit: str = "HEAD", config: Config | None = None) -> Snapshot:
    """The repository at ``commit`` (resolved to a full SHA), or the working tree
    when ``commit`` is WORKTREE. ``config.exclude`` is honoured.

    Raises git.GitError if ``commit`` does not name a commit.
    """
    cfg = config or Config()
    root = git.repo_root(repo)
    if commit == WORKTREE:
        return _worktree_snapshot(root, cfg)
    sha = git.resolve_commit(root, commit)
    return _commit_snapshot(root, sha, cfg, git.tree_records(root, sha))


_FULL_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def load_snapshot_at(
    root: Path, commit: str, config: Config | None, records: list[git.TreeRecord]
) -> Snapshot:
    """``load_snapshot`` for a caller that already holds the repository root and the
    tree listing of ``commit`` (``git.tree_records``): the drift timeline, which judges
    every commit of a window and would otherwise repeat four git calls per commit.

    ``commit`` is taken as the commit's own full SHA when it is one; that is confirmed
    for free by reading the commit object in the same ``cat-file`` call as the files.
    Anything else (a ref, an abbreviation, a tag object) is resolved first."""
    cfg = config or Config()
    if not _FULL_SHA.fullmatch(commit):
        return _commit_snapshot(root, git.resolve_commit(root, commit), cfg, records)
    return _commit_snapshot(root, commit, cfg, records, confirm=True)


def _commit_snapshot(
    root: Path, sha: str, cfg: Config, records: list[git.TreeRecord], *, confirm: bool = False
) -> Snapshot:
    """The snapshot of commit ``sha`` from its tree listing: one ``git cat-file --batch``
    call reads every file the index and the manifest parsers need. With ``confirm``,
    ``sha`` is also read as an object and must be a commit; otherwise it is resolved."""
    excludes = _Excludes(list(cfg.exclude))
    skipped: list[tuple[str, str]] = []

    blobs_all = [e for e in git.blobs_of(records) if _safe(e.path)]
    entries = [e for e in blobs_all if not excludes(e.path)]
    excluded = _excluded_evidence((e.path for e in blobs_all if excludes(e.path)), excludes)
    submodules = sorted(
        r.path for r in records if r.kind == "commit" and not excludes.own_output(r.path)
    )
    want = [e for e in entries if e.mode != "120000" and e.size <= MAX_PARSE_BYTES]
    # Extensionless files may be scripts with a shebang (bin/worker): read them too and
    # keep the ones the indexer's shebang detection recognises.
    want = [e for e in want if _wanted(e.path) or _maybe_script(e.path)]
    # Manifests are read whatever their size, mode or exclusion (as ``git show`` did when
    # they were fetched one by one); a name git could not decode is left to ``git show``.
    by_path = {r.path: r for r in records}
    manifest_blobs = [
        r.sha
        for r in records
        if r.kind == "blob" and "\ufffd" not in r.path and is_manifest_candidate(r.path)
    ]
    objects = git.read_objects(
        root, [*([sha] if confirm else []), *(e.sha for e in want), *manifest_blobs]
    )
    if confirm and objects[sha][0] != "commit":
        sha = git.resolve_commit(root, sha)  # a tag object: name the commit it points at
    blobs = {k: data for k, (_kind, data) in objects.items()}
    wanted = {e.path for e in want}

    texts: dict[str, str] = {}
    skipped += [s for s in (_too_large(e.path, e.size) for e in entries if e.mode != "120000") if s]
    file_entries: list[FileEntry] = []
    with tempfile.TemporaryDirectory(prefix="driftwarden-snap-") as tmp:
        base = Path(tmp)
        for e in entries:
            if e.mode == "120000":
                file_entries.append(
                    FileEntry(
                        e.path, e.size, detect_language(e.path), is_symlink=True, tracked=True
                    )
                )
                continue
            if e.path not in wanted:
                binary = is_binary(b"", e.path)
                lang = None if binary else detect_language(e.path)
                file_entries.append(FileEntry(e.path, e.size, lang, binary, tracked=True))
                continue
            data = blobs[e.sha]
            text = _as_text(data, e.path)
            binary = text is None
            lang = None if binary else detect_language(e.path, data[:SNIFF_BYTES])
            file_entries.append(FileEntry(e.path, e.size, lang, binary, tracked=True))
            if text is None and (gap := _unread_text(e.path, data[:SNIFF_BYTES])):
                skipped.append(gap)
            if text is None or (not _wanted(e.path) and lang not in TEXT_LANGUAGES):
                continue
            dest = base / e.path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            texts[e.path] = text
        file_entries.sort(key=lambda f: f.path)
        graph = build_import_graph(FileIndex(root=base, files=file_entries, source="git"))

    def manifest_text(path: str) -> str:
        r = by_path[path]
        if r.kind == "blob" and "\ufffd" not in path:
            return decode_text(blobs[r.sha])  # the bytes ``git show <sha>:<path>`` prints
        return git.show_file(root, sha, path)  # a submodule, an undecodable name: as before

    found = scan_manifest_files([r.path for r in records], manifest_text, sha)
    manifests = [m for m in found if not excludes(m.path)]
    skipped.extend(_unparsed(manifests))
    files = FileIndex(root=root, files=file_entries, source=f"git:{sha}")
    return Snapshot(
        root=root,
        commit=sha,
        files=files,
        imports=graph,
        manifests=manifests,
        texts=texts,
        skipped=skipped,
        submodules=submodules,
        excluded=excluded,
    )


def _file_head(root: Path, f: FileEntry) -> Callable[[], bytes | None]:
    """Lazily read the first ``SNIFF_BYTES`` of a working-tree file (never a symlink)."""

    def read() -> bytes | None:
        if f.is_symlink:
            return None
        try:
            with open(root / f.path, "rb") as fh:
                return fh.read(SNIFF_BYTES)
        except OSError:
            return b"#!/bin/sh\n"  # unreadable: fail closed (counted as source)

    return read


def _worktree_snapshot(root: Path, cfg: Config) -> Snapshot:
    skipped: list[tuple[str, str]] = []
    files = index_files(root, cfg.exclude)
    graph = build_import_graph(files)
    texts: dict[str, str] = {}
    manifests: list[ManifestResult] = []
    # Same selection as the commit snapshot: by file name, not by the index's language
    # (requirements*.txt has none), symlinks never followed.
    for f in files:
        if f.is_symlink:
            continue
        is_manifest = detect(f.path) is not None
        if f.size > MAX_PARSE_BYTES and not is_manifest:
            big = _too_large(f.path, f.size)
            if big:
                skipped.append(big)
            continue
        if f.is_binary and _maybe_script(f.path):
            # An extensionless file the index saw as binary (NUL bytes): a shebang
            # script with a NUL is an evidence gap, a compiled executable is not.
            if gap := _unread_text(f.path, _file_head(root, f)()):
                skipped.append(gap)
            continue
        if not (_wanted(f.path) or f.language in TEXT_LANGUAGES):  # shebang scripts too
            continue
        try:
            data = (root / f.path).read_bytes()
        except OSError as exc:
            skipped.append((f.path, f"could not be read ({type(exc).__name__}); not read"))
            continue
        text = _as_text(data, f.path)
        if text is None and (gap := _unread_text(f.path, data[:SNIFF_BYTES])):
            skipped.append(gap)
        if text is not None and f.size <= MAX_PARSE_BYTES:
            texts[f.path] = text
        res = _manifest_at(f.path, decode_text(data), WORKTREE)
        if res is not None:
            manifests.append(res)
    skipped.extend(_unparsed(manifests))
    return Snapshot(
        root=root,
        commit=WORKTREE,
        files=files,
        imports=graph,
        manifests=manifests,
        texts=texts,
        skipped=skipped,
        submodules=sorted(p for p, why in files.skipped if why.startswith("directory (submodule")),
        excluded=_excluded_evidence(files.excluded, _Excludes(list(cfg.exclude))),
    )


# --------------------------------------------------------------------------- helpers

# Directory names that mean "test code" in every ecosystem we read. ``testing``,
# ``spec``, ``specs``, ``e2e`` and ``fixtures`` were on this list until L-047 (black-box
# round 4, F-5): ``src/specs/model.py`` and ``src/testing/client.py`` are shipped code
# in real projects, and counting them as tests turned a VIOLATED into a DRIFTING with
# exit 0. A wrong "production" costs a visible finding; a wrong "test" hides one.
_TEST_DIRS = frozenset({"test", "tests", "__tests__", "testdata"})
_TEST_FILE = re.compile(
    r"(?:^test_.*\.py|.*_test\.py|^conftest\.py|.*_test\.go|.*\.(?:test|spec)\.[cm]?[jt]sx?|"
    r".*Tests?\.(?:java|kt|cs))$"
)
_WEAK_SCOPES = frozenset({"dev", "test", "build", "plugin", "parent", "indirect", "peer"})


def is_test_path(path: str) -> bool:
    """True for files that are tests (by directory or file-name convention).

    The rule, as docs/configuration.md states it: a directory named ``test``, ``tests``,
    ``__tests__`` or ``testdata`` anywhere in the path, or a file named ``test_*.py``,
    ``*_test.py``, ``conftest.py``, ``*_test.go``, ``*.test.*`` / ``*.spec.*`` (JS/TS),
    ``*Test.java`` / ``*Tests.java`` (also ``.kt``, ``.cs``)."""
    parts = path.split("/")
    if any(p.lower() in _TEST_DIRS for p in parts[:-1]):
        return True
    return bool(_TEST_FILE.match(parts[-1]))


# Words in a manifest's file name (or a requirements/ file's stem) that mark it as
# not shipping: requirements-dev.txt, dev-requirements.txt, requirements/test.txt,
# requirements-docs.txt, docker-compose.ci.yml, Dockerfile.test.
_NONPROD_NAME_WORDS = frozenset(
    {"dev", "devel", "develop", "development", "test", "tests", "testing", "ci", "docs", "doc",
     "lint", "linting", "typing", "bench", "benchmark", "benchmarks"}
)  # fmt: skip
# Directories whose manifests do not ship (test directories are covered by is_test_path).
# A bare "dev/" directory is deliberately NOT in the list: it often holds real
# service code ("dev/requirements.txt" of a service called dev).
_NONPROD_DIRS = frozenset({"ci", ".ci", "docs", "doc", "lint", ".github", "benchmarks"})


def is_nonproduction_manifest(path: str) -> bool:
    """True for manifests that by name or directory are dev/test/CI/docs/lint only."""
    parts = path.lower().split("/")
    if any(p in _NONPROD_DIRS for p in parts[:-1]):
        return True
    words = re.split(r"[-_.]+", parts[-1])
    return any(w in _NONPROD_NAME_WORDS for w in words)


# Whole words in a scope's name that mark it as non-shipping. "staging" is NOT in the
# list: a staging deployment still runs the technology, so a claim about it applies.
_NONPROD_SCOPE_WORDS = frozenset(
    {"dev", "devel", "development", "test", "tests", "testing", "e2e", "ci", "docs", "doc",
     "lint", "linting", "mock", "mocks", "fixture", "fixtures", "bench", "benchmark"}
)  # fmt: skip


def _words(name: str) -> list[str]:
    """``testImplementation`` -> [test, implementation]; ``test-db`` -> [test, db]."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


def is_weak_scope(scope: str | None) -> bool:
    """True for dependency scopes that do not ship.

    The scope is read structurally, never by substring:

    * a bare scope (``dev``, ``test``, ``build``, ``plugin``, ``parent``,
      ``indirect``, ``peer``) is weak when it is one of those words or its words
      include a non-shipping word (``testImplementation``, ``androidTestApi``);
    * ``optional:<extra>`` and ``group:<name>`` (Python extras and dependency
      groups) are always weak;
    * ``<kind>:<name>`` / ``<Kind>/<name>`` (``service:web``, ``Deployment/api``,
      ``module:vpc``) is weak only if a whole word of the *name* is a
      non-shipping word: ``service:test-db`` and ``Deployment/e2e-runner`` are,
      ``service:contest``, ``Deployment/attestation``, ``service:latest`` and
      ``CronJob/protest`` are not. ``staging`` counts as shipping.
    """
    if not scope:
        return False
    s = scope.strip()
    low = s.lower()
    if low.startswith(("optional:", "group:")):
        return True
    m = re.match(r"^([A-Za-z][\w.-]*)[:/](.+)$", s)
    if m:
        return any(w in _NONPROD_SCOPE_WORDS for w in _words(m.group(2)))
    if low in _WEAK_SCOPES:
        return True
    return any(w in _NONPROD_SCOPE_WORDS for w in _words(s))


def in_dir(path: str, directory: str) -> bool:
    """``path`` is ``directory`` itself or inside it (at the root, or as a nested path
    segment: ``adapters`` contains ``src/app/adapters/s3.py``). Equality matters for
    Go, whose local import edges target the package directory itself."""
    if directory in ("", "."):
        return True
    if path == directory or path.endswith("/" + directory):
        return True
    return path.startswith(directory + "/") or f"/{directory}/" in f"/{path}"


def _str_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str) and v.strip()]
    return []


def dir_exists(directory: str, snap: Snapshot) -> bool:
    """A directory ``directory`` exists in ``snap`` (at the root or nested)."""
    return any(k == directory or k.endswith("/" + directory) for k in snap.directories())


def _dirs_ci(directory: str, snap: Snapshot) -> list[str]:
    """The spellings in ``snap`` of directories named ``directory`` ignoring case
    (as the trailing segments of an existing directory path)."""
    want = directory.lower().split("/")
    n = len(want)
    out: set[str] = set()
    for k in snap.directories():
        parts = k.split("/")
        if len(parts) >= n and [p.lower() for p in parts[-n:]] == want:
            out.add("/".join(parts[-n:]))
    return sorted(out)


_DIR_PHRASE = re.compile(
    r"^(?:(?:the|our)\s+)?(?:(?:code|modules?|files?|packages?)\s+(?:in|under|inside|within)\s+"
    r"(?:the\s+|our\s+)?)?(?P<head>[\w.@-]+(?:/[\w.@-]*)*)"
    r"(?:\s+(?:packages?|modules?|layers?|director(?:y|ies)|folders?|tree|namespace))?$",
    re.IGNORECASE,
)


_WILDCARD = re.compile(r"[*?\[\]{}]|<[^>]*>")


def has_wildcard(path: str) -> bool:
    """``path`` is a pattern (``src/*/adapters/``, ``services/<name>/db``,
    ``pkg/{a,b}/``), not the name of one directory. The rules do not expand patterns:
    taken as a literal name, ``src/*/adapters`` contains no file, so every use would
    look like a use outside it."""
    return bool(_WILDCARD.search(path))


def _not_a_directory(field_name: str, raw: list[str]) -> str:
    patterns = [r for r in raw if has_wildcard(r.strip().strip("`'\""))]
    if patterns:
        return (
            f"{field_name} {patterns} is a path pattern; the rules check named directories "
            "only and do not expand wildcards"
        )
    return f"{field_name} {raw} does not name a repository directory"


def resolve_dir(raw: str, snap: Snapshot) -> str | None:
    """A repository directory named by ``raw``, or None.

    Explicit directory spellings ("adapters/", "`infra/aws/`", "./src/db") are
    taken as written. Anything else ("persistence", "internal/cloud") counts only
    if such a directory exists in the snapshot, so package names with a slash
    (``@aws-sdk/client-s3``, ``github.com/x/y``) are never mistaken for paths.

    Prose capitalises ("Payments may be imported only from billing/."): when no
    directory has the exact spelling, a directory whose name differs only in case
    is used, provided exactly one such spelling exists (L-026, D-L025-1). Two
    spellings (``Payments/`` and ``payments/``) are ambiguous: the explicit form
    is then kept as written and a bare name resolves to nothing."""
    t = raw.strip().strip("`'\"")
    if has_wildcard(t):
        return None  # "src/*/adapters/": a pattern, not a directory (L-049, round 5 N-7)
    if " " in t:
        # "the storage module", "code in the infra layer" (L-031 V3): the directory head
        # of a phrase with a generic location noun -- resolved like a bare name, so only
        # an existing directory (one spelling) counts; otherwise None (fail closed)
        m = _DIR_PHRASE.match(" ".join(t.split()))
        if m is None:
            return None
        return resolve_dir(m.group("head").rstrip("/"), snap)
    explicit = t.endswith("/") or t.startswith("./")
    while t.startswith("./"):
        t = t[2:]
    t = t.strip("/")
    if not t or " " in t or ".." in t.split("/"):
        return None
    if dir_exists(t, snap):
        return t
    folded = _dirs_ci(t, snap)
    if len(folded) == 1:
        return folded[0]
    if explicit:
        return t
    return None


def module_files(name: str, snap: Snapshot) -> list[str]:
    """Local module files named ``name`` (``payments`` -> ``payments.py``,
    ``src/payments.ts``) that some local import edge actually targets, ignoring
    case (L-026, D-L025-10)."""
    low = name.lower()
    out: set[str] = set()
    for e in snap.imports:
        if e.category != "local" or not e.target or is_vendored(e.target):
            continue
        if posixpath.splitext(posixpath.basename(e.target))[0].lower() == low:
            out.add(e.target)
    return sorted(out)


# --------------------------------------------------------------------------- occurrences


@dataclass(frozen=True)
class _Occurrence:
    kind: EvidenceKind
    namespace: str
    names: tuple[str, ...]
    path: str
    edge: ImportEdge | None = None
    dep: DependencyRef | None = None
    shadow: bool = False
    """A local import that may really be the external package of that name."""


def _declared_provider_locals(snap: Snapshot) -> dict[str, set[str] | None]:
    """Terraform module directory -> the ``required_providers`` local names declared
    in it (any source), or None when a Terraform file there could not be read (then
    nothing is inferred for that directory: fail closed)."""
    out: dict[str, set[str] | None] = {}
    for m in snap.manifests:
        if m.kind != "terraform":
            continue
        d = posixpath.dirname(m.path)
        text = snap.texts.get(m.path)
        names: set[str] | None
        if text is None or m.errors:
            names = None
        else:
            try:
                # Same normalisation as parse_manifest (BOM, mis-decoded UTF-16), so a
                # file the manifest layer reads is never "unreadable" here.
                clean = _prepare(text)
                names = {
                    n.lower() for n in terraform_manifest.required_provider_locals(clean, m.path)
                }
            except Exception:  # noqa: BLE001 - any parse failure means "unknown"
                names = None
        prev = out.get(d, set())
        out[d] = None if prev is None or names is None else prev | names
    return out


def _implicit_source(local: str, declared: set[str] | None) -> bool:
    return declared is not None and local.lower() not in declared


def _occurrences(snap: Snapshot) -> list[_Occurrence]:
    out: list[_Occurrence] = []
    declared = _declared_provider_locals(snap)
    for ref in snap.dependency_refs():
        ns = catalog.ECOSYSTEM_NAMESPACE.get(ref.ecosystem or "")
        if ns is None:
            continue
        kind: EvidenceKind = "infra" if ref.ecosystem in INFRA_ECOSYSTEMS else "dependency"
        names: tuple[str, ...] = (ref.package,)
        if (
            ref.ecosystem == "terraform-provider"
            and ref.scope == "provider-block"
            and "/" not in ref.package
            and _implicit_source(ref.package, declared.get(posixpath.dirname(ref.manifest_path)))
        ):
            # provider "random" {} whose local name no required_providers entry of the
            # module declares is hashicorp/random, Terraform's implicit default
            # (L-026, D-L025-3). A declared "random" (whatever its source, e.g.
            # hashicorp/null) is that declaration, matched through its own record.
            names = (ref.package, f"hashicorp/{ref.package.lower()}")
        out.append(_Occurrence(kind, ns, names, ref.manifest_path, dep=ref))
    for e in snap.imports:
        # A local edge with a package name was resolved through a source root that does
        # not contain the importing file (RC4 F-2): it still counts as an occurrence.
        shadow = e.category in ("local", "unresolved") and bool(e.package)
        if e.category not in ("external", "stdlib") and not shadow:
            continue
        ns = catalog.LANGUAGE_NAMESPACE.get(e.language)
        if ns is None:
            continue
        module = e.module.lstrip(".")
        # "from mysql import connector" is mysql.connector: pass module + "." + name
        # too, so dotted catalog patterns (py:mysql.connector*, py:google.cloud*) match.
        qualified = tuple(f"{module}.{n}" for n in e.names if module and n and n != "*")
        names = tuple(dict.fromkeys(n for n in (e.package, module, *qualified) if n))
        out.append(_Occurrence("import", ns, names, e.source, edge=e, shadow=shadow))
    return out


def _snippet(snap: Snapshot, path: str, start: int, end: int) -> str | None:
    lines = snap.lines(path)
    if lines is None or start < 1 or end < start or end > len(lines):
        return None
    text = "\n".join(lines[start - 1 : end])
    return text if text.strip() else None


def group_key(relation: str, kind: str, production: bool) -> str:
    """The (relation, kind, production) group an evidence item counts in, as one string."""
    return f"{relation}|{kind}|{'production' if production else 'non-production'}"


class EvidenceSet(BaseModel):
    """Candidate evidence for one claim at one commit."""

    claim_id: str
    commit: str
    candidates: list[Evidence] = Field(default_factory=list)
    resolved: list[str] = Field(default_factory=list, description='E.g. "MongoDB -> mongodb".')
    unresolved: list[str] = Field(default_factory=list, description="Terms the rules cannot map.")
    undecidable: str | None = Field(
        default=None, description="Why the rules cannot decide this claim (-> UNKNOWN)."
    )
    fail_closed: str | None = Field(
        default=None,
        description="Set when the rules refused to guess a qualifier (communication scope, "
        "an unresolvable actor, a purpose that is not a catalog category). The resulting "
        "UNKNOWN is final: the model may not decide it either (L-026, D-L025-4).",
    )
    unlocated: str | None = Field(
        default=None,
        description="Set when the rules could not find, in the repository, the place or the "
        "set of things a restriction allows (``allowed_in`` / ``scope`` names no directory, "
        "``only`` members map to no technology). A cited line can still show a violation, "
        "but not that nothing exists outside something nobody located: a model HOLDING on "
        "such a claim stays UNKNOWN (L-046).",
    )
    category: str | None = None
    unclassified: list[str] = Field(
        default_factory=list,
        description="only: external packages no catalog technology matches, so they were "
        "not compared with the allowed one (L-049).",
    )
    adjacent: list[str] = Field(
        default_factory=list,
        description="only: catalog technologies of a neighbouring category that are "
        "present and were not compared (a cache or a search engine next to 'only X as a "
        "datastore'; L-050).",
    )
    searched: str = Field(default="", description="What was searched, for absence verdicts.")
    scope_note: str | None = Field(
        default=None,
        description="Source files whose imports were not read (language not import-scanned); "
        "an absence verdict's rationale quotes it (L-040).",
    )
    skipped: list[str] = Field(
        default_factory=list,
        description="Files that could hold evidence but were not read (L-037: no HOLDING).",
    )
    dropped: dict[str, int] = Field(
        default_factory=dict,
        description="``group_key(relation, kind, production)`` -> evidence items found but "
        "not listed (per-group cap).",
    )
    uncitable: list[tuple[str, str]] = Field(
        default_factory=list,
        description="``(relation, where)`` of occurrences that matched the claim but have "
        "no source text to cite (L-041: no HOLDING, and no VIOLATED that rests on absence).",
    )
    cap: int = Field(default=DEFAULT_MAX_PER_RELATION, description="The per-group cap.")
    required_terms: dict[str, list[str]] = Field(
        default_factory=dict, description="require: each required term -> its technology ids."
    )
    notes: list[str] = Field(default_factory=list)

    def get(self, evidence_id: str) -> Evidence | None:
        return next((e for e in self.candidates if e.id == evidence_id), None)

    def with_relation(self, *relations: EvidenceRelation) -> list[Evidence]:
        return [e for e in self.candidates if e.relation in relations]


class _Collector:
    def __init__(self, claim: Claim, snap: Snapshot, max_per_relation: int) -> None:
        self.claim = claim
        self.snap = snap
        self.max = max_per_relation
        occ = _occurrences(snap)
        # Vendored third-party code is not evidence (L-030); kept aside for the notes.
        self.occ = [o for o in occ if not is_vendored(o.path)]
        self.vendored_occ = [o for o in occ if is_vendored(o.path)]
        self.vendored: dict[tuple[str, int], str] = {}
        """``(path, line) -> name`` of vendored occurrences that matched a claim term."""
        self.items: list[tuple[tuple, dict]] = []
        self.dropped: dict[str, int] = {}
        """``group_key`` -> items found but not kept (per-group cap)."""
        self.seen: set[tuple] = set()
        self.counts: dict[str, int] = {}
        self.notes: list[str] = []
        self.uncitable: list[tuple[str, str]] = []
        """``(relation, where)`` of matching occurrences that could not be cited (L-041)."""
        self.actor: Callable[[str], bool] | None = None
        """Only occurrences in files of the claim's actor count (None: whole repo)."""

    def add_occurrence(self, o: _Occurrence, relation: EvidenceRelation, tech: Technology) -> None:
        if o.shadow and o.edge is not None:
            e = o.edge
            where = (
                f"{e.source}:{e.line} imports {e.module}, which may be the external package "
                f"and not the same-named in-repo {e.target or 'directory'}"
            )
            if (relation, where) not in self.uncitable:
                self.notes.append(f"{where}; not decided")
                self.uncitable.append((relation, where))
            return
        if o.edge is not None:
            e = o.edge
            start, end, path = e.line, max(e.end_line, e.line), e.source
            detail = f"{path}:{start} imports {e.module}"
            production = not is_test_path(path)
            dep = None
        else:
            d = o.dep
            assert d is not None
            if d.line is None:
                self.notes.append(f"{d.manifest_path}: {d.package} has no line; not citable")
                self.uncitable.append((relation, f"{d.manifest_path}: {d.package}"))
                return
            start = end = d.line
            path = d.manifest_path
            ver = f" {d.version_spec}" if d.version_spec else ""
            scope = f" [{d.scope}]" if d.scope else ""
            detail = f"{path}:{start} declares {d.package}{ver}{scope}"
            production = not (
                is_weak_scope(d.scope) or is_test_path(path) or is_nonproduction_manifest(path)
            )
            dep = d
        key = (relation, o.kind, path, start, end, dep.package if dep else o.names)
        if key in self.seen:
            return
        self.seen.add(key)
        snippet = _snippet(self.snap, path, start, end)
        if snippet is None:
            self.notes.append(f"{path}:{start}-{end}: no source text; not citable")
            self.uncitable.append((relation, f"{path}:{start}-{end}"))
            return
        self.counts[relation] = self.counts.get(relation, 0) + 1
        ref = Provenance(
            path=path, line_start=start, line_end=end, commit=self.snap.commit, quote=snippet
        )
        self.items.append(
            (
                (_RELATION_ORDER[relation], not production, o.kind, path, start, detail),
                {
                    "kind": o.kind,
                    "ref": ref,
                    "dependency": dep,
                    "relation": relation,
                    "technology": tech.id,
                    "production": production,
                    "detail": detail,
                },
            )
        )

    def scan(
        self,
        techs: Iterable[Technology],
        relation: EvidenceRelation,
        *,
        where=None,
        imports_only: bool = False,
    ) -> int:
        n = 0
        techs = list(techs)
        for tech in techs:
            for o in self.vendored_occ:
                if imports_only and o.kind != "import":
                    continue
                if where is not None and not where(o):
                    continue
                if catalog.name_matches(tech, o.namespace, o.names):
                    self.note_vendored(o, tech.id)
            for o in self.occ:
                if imports_only and o.kind != "import":
                    continue
                if where is not None and not where(o):
                    continue
                if self.actor is not None and not self.actor(o.path):
                    continue
                if catalog.name_matches(tech, o.namespace, o.names):
                    rel = relation(o) if callable(relation) else relation
                    if rel is None:
                        continue
                    self.add_occurrence(o, rel, tech)
                    n += 1
        return n

    def note_vendored(self, o: _Occurrence, name: str) -> None:
        line = o.edge.line if o.edge is not None else (o.dep.line if o.dep else None)
        self.vendored.setdefault((o.path, line or 0), name)

    def vendored_note(self) -> str | None:
        if not self.vendored:
            return None
        items = sorted(self.vendored.items())
        shown = ", ".join(
            f"{p}:{ln} ({name})" if ln else f"{p} ({name})" for (p, ln), name in items[:5]
        )
        more = f" (+{len(items) - 5} more)" if len(items) > 5 else ""
        return (
            f"not counted: {len(items)} occurrence(s) in vendored third-party code: "
            f"{shown}{more}; vendored code is not this repository's code"
        )

    def keywords(self, terms: list[str], limit: int) -> None:
        words = _keywords(terms)
        if not words or limit <= 0:
            return
        rx = re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, words)) + r")(?![\w-])", re.I)
        covered = {(d["ref"].path, d["ref"].line_start) for _, d in self.items}
        found = 0
        for path in sorted(self.snap.texts):
            if is_vendored(path):
                continue  # vendored third-party code is not evidence (L-030)
            lines = self.snap.lines(path) or []
            for i, line in enumerate(lines, 1):
                if (path, i) in covered or not line.strip() or not rx.search(line):
                    continue
                ref = Provenance(
                    path=path, line_start=i, line_end=i, commit=self.snap.commit, quote=line
                )
                self.items.append(
                    (
                        (_RELATION_ORDER["keyword"], False, "code", path, i, ""),
                        {
                            "kind": "code",
                            "ref": ref,
                            "relation": "keyword",
                            "production": not is_test_path(path),
                            "detail": f"{path}:{i} mentions {rx.search(line).group(0)}",
                        },
                    )
                )
                found += 1
                if found >= limit:
                    return

    def build(self) -> list[Evidence]:
        ordered = sorted(self.items, key=lambda it: it[0])
        kept: list[dict] = []
        per: dict[tuple, int] = {}
        dropped = 0
        for _, d in ordered:
            # The cap is per (relation, kind, production) group, so many manifest
            # declarations can never crowd out the one decisive production import:
            # every group the verdict depends on keeps at least its first items.
            g = (d["relation"], d["kind"], d["production"], d.get("technology"))
            if d["relation"] != "keyword" and per.get(g, 0) >= self.max:
                dropped += 1
                key = group_key(d["relation"], d["kind"], d["production"])
                self.dropped[key] = self.dropped.get(key, 0) + 1
                continue
            per[g] = per.get(g, 0) + 1
            kept.append(d)
        if dropped:
            self.notes.append(f"{dropped} further evidence item(s) not listed (cap {self.max})")
        return [Evidence(id=f"e{i}", **d) for i, d in enumerate(kept, 1)]


_RELATION_ORDER: dict[str, int] = {
    "forbidden": 0,
    "outside_boundary": 0,
    "alternative": 1,
    "required": 2,
    "allowed": 2,
    "inside_boundary": 3,
    "keyword": 9,
}

_KW_STOP = frozenset(
    """the and for with from into only must not never use uses used using all any each every
    may can will shall should outside inside within through via between other another new
    service services module modules package packages library libraries layer code app
    calls call access direct directly is are be text""".split()
)


def _keywords(terms: list[str]) -> list[str]:
    out: list[str] = []
    for t in terms:
        for w in re.findall(r"[A-Za-z][\w.+-]{2,}", t):
            w = w.strip(".-+")
            if len(w) >= 3 and w.lower() not in _KW_STOP and w.lower() not in out:
                out.append(w.lower())
    return out[:12]


def _rule_terms(rule: dict) -> list[str]:
    out: list[str] = []
    for v in rule.values():
        out.extend(_str_list(v))
    return out


_ANOTHER = re.compile(r"\b(?:another|additional|other|new|second|extra|more|further)\b", re.I)


def _hint_named(c: _Collector | None, term: str) -> Resolution | None:
    """A hint term that is also a language, protocol or product name (``graphql``,
    ``docker``), as the package of that name, when a dependency or an external import of
    the repository is called exactly that; None otherwise (L-053). With nothing of
    that name the term stays unmapped: the hint may mean the technology, which can be
    in use through a package with another name."""
    if c is None or c.claim.origin != "hint":
        return None
    lit = catalog.hint_literal(term)
    if lit is None:
        return None
    r = Resolution(term, "literal", (lit,), None)
    return r if _known_literal(r, c.occ) else None


def _resolve_all(
    terms: list[str],
    es: EvidenceSet,
    *,
    allow_category: bool = True,
    quote: str = "",
    hint: _Collector | None = None,
) -> list[Resolution]:
    out: list[Resolution] = []
    for t in terms:
        r = catalog.resolve(t) or _hint_named(hint, t)
        if r is None and hint is not None and hint.claim.origin == "hint":
            if catalog.hint_literal(t) is not None:
                es.notes.append(
                    f"{t!r} is also the name of a language, protocol or product, and no "
                    "dependency or import is called exactly that: it may be in use through "
                    "a package with another name"
                )
        if r is None:
            es.unresolved.append(t)
            continue
        if r.kind == "category" and not allow_category:
            es.unresolved.append(t)
            es.notes.append(f"{t!r} names a category, not one technology")
            continue
        if r.kind == "category" and _ANOTHER.search(quote):
            es.unresolved.append(t)
            es.notes.append(
                f"{t!r} names a category and the decision says 'another/other/new': which "
                "members are exempt is a judgement call"
            )
            continue
        es.resolved.append(f"{t} -> {r.label}")
        out.append(r)
    return out


def _techs(resolutions: Iterable[Resolution]) -> list[Technology]:
    seen: dict[str, Technology] = {}
    for r in resolutions:
        for t in r.technologies:
            seen.setdefault(t.id, t)
    return list(seen.values())


def _not_matching(techs: list[Technology]):
    """Occurrence filter: drop occurrences that match any of ``techs``, so one package
    (``ioredis``) is never both the allowed technology and an "alternative" (redis).
    A client that reaches an allowed technology without being its own (``psycopg2`` for
    TimescaleDB, ``Technology.via``) is dropped too: it does not show another one."""
    shared = [g for g in (t.generic_clients() for t in techs) if g is not None]

    def where(o: _Occurrence) -> bool:
        return not any(catalog.name_matches(t, o.namespace, o.names) for t in (*techs, *shared))

    return where


# Actors that name the whole codebase rather than a part of it.
_WHOLE_REPO_ACTORS = frozenset(
    """code codebase module modules package packages file files component components
    anyone anything nobody everyone project repository repo application app we they
    everything projects repositories repos applications apps""".split()
)


# Product nouns that never name a directory on their own when qualified ("the mobile
# app", "our CLI tool", "the admin site"): the bare noun is a different part of the repo.
_PRODUCT_NOUNS = frozenset(
    """app apps application applications tool tools cli system systems project projects
    product products platform site sites server servers client clients ui frontend backend
    api apis""".split()
)
_ACTOR_TAILS = frozenset(
    """layer layers module modules package packages code service services component
    components""".split()
)


def _actor_variants(actor: str) -> set[str]:
    """Directory / module names an actor may go by. The full name is always kept in
    every spelling (as-is, snake, kebab, joined, camel split), and the tail-stripped
    form is added ("billing_service" -> billing_service, billing-service,
    billingservice, billing; "domain layer" -> domain_layer, ..., domain), each with
    its plural/singular twin. ``resolve_actor`` takes the union of all matches."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", actor.strip())
    words = [w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w]
    words = [w for w in words if w not in ("the", "a", "an", "all", "any", "every", "each", "our")]
    if not words:
        return set()

    def forms(ws: list[str]) -> set[str]:
        return {"_".join(ws), "-".join(ws), "".join(ws)}

    out = forms(words) | {actor.strip().lower()}
    if len(words) > 1 and words[-1] in _ACTOR_TAILS:
        out |= forms(words[:-1])  # "billing service" -> billing as well
    last = words[-1] if words[-1] not in _ACTOR_TAILS else words[0]
    if not (len(words) > 1 and last in _PRODUCT_NOUNS):
        # "request handlers" -> handlers; but "the mobile app" is not app/ (L-031 V1)
        out.add(last)
    for v in list(out):
        if v.endswith("s") and len(v) > 3:
            out.add(v[:-1])
        else:
            out.add(v + "s")
    return {v for v in out if v}


_GENERIC_SUBJECTS = frozenset(
    """codebase technology chosen option communication service services microservice
    microservices system systems team teams developer developers engineer engineers""".split()
) | {"chosen option"}


_WHOLE_REPO_QUALIFIERS = frozenset(
    "application production python java go typescript javascript kotlin source".split()
)


# L-051: scopes and actors that name everything the decision's repository holds rather
# than a part of it: "our services", "production services", "the platform", "the
# product", "any service in this repository", "application code". An ADR is written in
# the repository it governs, so these add no restriction. One word that narrows ("new
# services", "the checkout service", "client libraries") and the phrase is not one.
_WHOLE_REPO_NOUNS = frozenset(
    """service services microservice microservices system systems platform product
    production codebase repository repo project projects application applications app apps
    code component components module modules package packages stack""".split()
)
_WHOLE_REPO_WORDS = frozenset(
    """the this these our all any every each whole entire production application product
    source shipped deployed running anywhere everywhere in of within across""".split()
)
_WHOLE_REPO_TAIL = re.compile(
    r"\s+(?:in|within|across|of)\s+(?:the|this|our)\s+(?:repository|repo|codebase|project|"
    r"platform|product|system|company|organisation|organization)$|\s+(?:here|today)$"
)


def _whole_core(raw: str) -> str:
    """``raw`` without the words that only say "in this repository" / "here"."""
    t = " ".join(re.sub(r"[`'\".,;:()]", " ", raw.lower()).split())
    t = re.sub(r"^(?:anywhere|everywhere)\s+(?:in|within|across)\s+", "", t)
    prev = None
    while prev != t:
        prev = t
        t = _WHOLE_REPO_TAIL.sub("", t)
    return t


def whole_repo_phrase(raw: str) -> bool:
    """True when ``raw`` names the whole codebase the decision is written in (L-051)."""
    words = _whole_core(raw).split()
    if not words or words[-1] not in _WHOLE_REPO_NOUNS:
        return False
    return all(w in _WHOLE_REPO_WORDS or w in _WHOLE_REPO_NOUNS for w in words[:-1])


def subject_actor(claim: Claim, snap: Snapshot | None = None) -> list[str]:
    """The actor a claim's ``subject`` names, when it certainly names one.

    ``subject`` is descriptive ("what the claim is about"), so it is never an
    actor for boundary/only/free claims, and never when it carries a descriptive
    prefix (``module:payments``) -- only the explicit ``actor`` field scopes those.
    For rule-library forbid/require claims the subject is the sentence's subject;
    it is taken as the actor only when the sentence uses it as the acting subject
    ("Handlers must not ...", "No handler may ...") and it is not the claim's own
    target, term or category. In every other case: whole-repo scope.
    """
    if claim.origin != "rule" or claim.kind not in ("forbid", "require"):
        return []
    subj = " ".join(claim.subject.lower().split())
    if re.match(r"^[a-z]+:", subj):
        return []  # module:/package:/service:... is a label, not an actor
    bare = re.sub(r"^(?:the|all|every|each|any|our|no)\s+", "", subj)
    words = bare.split()
    if (
        len(words) > 1
        and words[-1] in _WHOLE_REPO_ACTORS
        and all(w in _WHOLE_REPO_QUALIFIERS for w in words[:-1])
    ):
        return []  # "application code", "Python modules": the whole codebase (L-031)
    if (
        not bare
        or bare in _GENERIC_SUBJECTS
        or bare in _WHOLE_REPO_ACTORS
        or catalog.category_for(bare) is not None
        # "Database access must use SQLAlchemy": the subject is what the technology is
        # for, not a part of the repository; _require takes it as the purpose (L-051).
        # Not for forbid: "No full-text search may use PostgreSQL" is a ban for that
        # purpose only, which no evidence scan can apply, so it stays an actor that
        # does not resolve (UNKNOWN).
        # A directory or module of that name (database_access/) is a part after all.
        or (
            claim.kind == "require"
            and catalog.purpose_category(bare) is not None
            and not _names_a_part(bare, snap)
        )
    ):
        return []
    terms = " ".join(t.lower() for t in _rule_terms(claim.rule))
    if bare in terms or any(w in terms.split() for w in bare.split()):
        return []  # the subject is what is restricted, not who acts
    # Only when the decision sentence uses it as the acting subject; otherwise the
    # subject is just a label.
    return [bare] if _is_acting(bare, claim) else []


# Verbs that make the word before them the acting subject: modals, auxiliaries,
# adverbs of frequency and their negated contractions ("Handlers never import",
# "Handlers don't / won't / shouldn't / mustn't / cannot import"; L-026, D-L025-6).
_ACTING_VERBS = (
    r"(?:must|shall|should|may|might|can|could|will|would|are|is|do|does|need|needs|have|has"
    r"|never|cannot|always"
    r"|(?:must|should|ca|wo|do|does|did|sha|may|need|are|is|could|would)n['’]?t)"
)


_PRESENT_VERBS = (
    r"(?:use|uses|import|imports|depend\s+on|depends\s+on|call|calls|access|accesses|"
    r"reference|references|include|includes|add|adds|introduce|introduces|bundle|bundles|"
    r"install|installs|vendor|vendors|adopt|adopts|run|runs|deploy|deploys|instantiate|"
    r"instantiates)"
)


_LEXICAL_VERBS = (
    r"(?:carry|carries|declare|declares|take|takes|contain|contains|make|makes|ship|ships|"
    r"pull\s+in|pulls\s+in|rely\s+on|relies\s+on|talk\s+to|talks\s+to|connect\s+to|connects\s+to)"
)


def _is_acting(bare: str, claim: Claim) -> bool:
    """The decision sentence uses ``bare`` as its acting subject."""
    quote = " ".join(claim.source.quote.lower().split())
    word = re.escape(bare)
    return bool(
        re.search(
            rf"(?<![\w-]){word}s?\s+{_ACTING_VERBS}(?![\w-])"
            rf"|\bno\s+{word}s?\s+(?:may|shall|can|must|should|will)\b"
            # present tense (L-031, Codex P1): "No handler imports boto3"
            rf"|\bno\s+{word}s?\s+(?:ever\s+)?{_PRESENT_VERBS}(?![\w-])"
            # a lexical present-tense verb after the subject (Codex round 3): "Handlers carry
            # no dependencies on boto3", "Handlers use neither X nor Y"
            rf"|(?<![\w-]){word}s?\s+(?:{_PRESENT_VERBS}|{_LEXICAL_VERBS})(?![\w-])",
            quote,
        )
    )


# Generic subjects that may still name a part of the repository: "Services must not
# import requests" in a repository that has a services/ directory.
_AMBIGUOUS_GENERIC = frozenset({"service", "services", "microservice", "microservices"})


def ambiguous_generic_actor(claim: Claim, snap: Snapshot) -> str | None:
    """The generic subject ("services") of a rule-library forbid/require claim when
    the sentence uses it as the acting subject *and* a directory of that name
    exists. The claim then has two honest readings, whole codebase and that
    directory; the judge evaluates both and keeps a verdict only when they agree,
    UNKNOWN otherwise (L-026, D-L025-5). None in every other case."""
    if claim.origin != "rule" or claim.kind not in ("forbid", "require"):
        return None
    if _str_list(claim.rule.get("actor")):
        return None
    subj = " ".join(claim.subject.lower().split())
    bare = re.sub(r"^(?:the|all|every|each|any|our|no)\s+", "", subj)
    if bare not in _AMBIGUOUS_GENERIC or not _is_acting(bare, claim):
        return None
    names = _actor_variants(bare)
    if not any(posixpath.basename(d).lower() in names for d in snap.directories()):
        return None
    return bare


def _names_a_part(name: str, snap: Snapshot | None) -> bool:
    """True when a directory or module of the repository goes by ``name``."""
    return snap is not None and resolve_actor([name], snap)[0] is not None


def resolve_actor(actors: list[str], snap: Snapshot) -> tuple[Callable[[str], bool] | None, str]:
    """A path filter for the claim's actor(s), and a reason when one cannot be built.

    An actor maps to the repository directories (or file stems) named like it:
    "Handlers" -> ``handlers/`` or ``handler.py``, "request handlers" ->
    ``request_handlers/``. Whole-codebase actors ("code", "modules") need no filter.
    Returns ``(None, "")`` for the whole repo, ``(None, reason)`` if unresolvable.
    """
    names: set[str] = set()
    for a in actors:
        clean = " ".join(a.lower().split())
        if clean in _WHOLE_REPO_ACTORS or clean.removeprefix("the ") in _WHOLE_REPO_ACTORS:
            return None, ""
        # "any service in this repository": looked up as "any service" (L-051)
        variants = _actor_variants(_whole_core(a) if whole_repo_phrase(a) else a)
        if not variants:
            return None, f"actor scope not resolvable: {a!r}"
        names |= variants
    dirs = {d for d in snap.directories() if posixpath.basename(d).lower() in names}
    stems = {
        f.path
        for f in snap.files
        if posixpath.splitext(posixpath.basename(f.path))[0].lower() in names
    }
    if not dirs and not stems and all(whole_repo_phrase(a) for a in actors):
        # "the platform", "our services": no part of the repository goes by the name,
        # so it is the repository (L-051). A directory of that name is found above.
        return None, ""
    if not dirs and not stems:
        return None, (
            f"actor scope not resolvable: no directory or module named like "
            f"{', '.join(map(repr, actors))}"
        )

    def where(path: str) -> bool:
        return path in stems or any(path.startswith(d + "/") for d in dirs)

    return where, ""


def _scope_filter(paths: list[str]):
    def where(o: _Occurrence) -> bool:
        return any(in_dir(o.path, d) for d in paths)

    return where


def _path_filter(path_in: Callable[[str], bool]):
    def where(o: _Occurrence) -> bool:
        return path_in(o.path)

    return where


# --------------------------------------------------------------------------- per kind


def _forbid(c: _Collector, es: EvidenceSet) -> None:
    rule = c.claim.rule
    terms: list[str] = []
    for t in _str_list(rule.get("forbid")):
        # "requests/httpx" forbids both (L-050, black-box round 6 R6-1)
        parts = catalog.alternatives(t)
        if parts:
            es.notes.append(f"{t!r} read as {' and '.join(parts)}")
        terms.extend(parts or [t])
    res = _resolve_all(terms, es, quote=c.claim.source.quote, hint=c)
    where = None
    scope_raw = _str_list(rule.get("scope"))
    if scope_raw:
        dirs = [d for d in (resolve_dir(s, c.snap) for s in scope_raw) if d]
        wild = any(has_wildcard(x) for x in scope_raw)
        whole = not dirs and not wild and all(whole_repo_phrase(x) for x in scope_raw)
        named = None
        if whole:
            # "all services", "every service" with a services/ directory: that
            # directory, as for "services" (L-051, Codex on PR #61)
            named, _ = resolve_actor(scope_raw, c.snap)
        if named is not None:
            where = _path_filter(named)
            es.notes.append(
                f"scope {', '.join(map(repr, scope_raw))} read as the directory or module of "
                "that name"
            )
        elif not dirs and not whole:
            es.undecidable = _not_a_directory("scope", scope_raw)
            es.unlocated = es.undecidable
            return
        elif whole:
            # "in our services", "anywhere in the platform": not a directory, and not a
            # restriction either (L-051)
            es.notes.append(f"scope {', '.join(map(repr, scope_raw))} read as the whole repository")
        else:
            where = _scope_filter(dirs)
            es.notes.append(f"restricted to {', '.join(d + '/' for d in dirs)}")
    else:
        wild = False
    hits = c.scan(_techs(res), "forbidden", where=where)
    if wild and not any(it["relation"] == "forbidden" and it["production"] for _, it in c.items):
        # A named directory next to a path pattern ("handlers/" and "plugins/*/"): a
        # violation inside the named one stands; without one, the part of the scope
        # that was not expanded leaves the claim undecided.
        es.undecidable = _not_a_directory("scope", scope_raw)
        es.unlocated = es.undecidable
        return
    if res and not hits:
        # "Code must not use the payments module" where payments/ is the repository's
        # own code: the scan sees manifests and external imports only, so finding
        # nothing proves nothing (L-027).
        for r in res:
            if _known_literal(r, c.occ):
                continue
            name = target_noun_head(r.term) or r.term
            found = local_targets(name, c.snap)
            if found:
                es.undecidable = es.fail_closed = (
                    f"{r.term!r} names the repository's own code ({', '.join(found)}), which "
                    "the forbid rule does not trace"
                )
                return
    if not res:
        es.undecidable = f"cannot map {', '.join(map(repr, es.unresolved))} to a technology"
    elif es.unresolved and not hits:
        es.undecidable = (
            f"no evidence for the mapped terms, and {', '.join(map(repr, es.unresolved))} "
            "cannot be checked by the rules"
        )
    elif not hits and not c.uncitable:
        _absence_not_provable(c, es, res, where)


def _unmapped_literals(c: _Collector, res: Iterable[Resolution]) -> list[str]:
    """The terms of ``res`` that are only a guess at a package name: a literal the
    catalog does not spell out (``catalog.known_package``) and that no dependency or
    import of the repository, vendored code included, carries (L-049, black-box round 5
    N-1: "PyTorch" is imported as ``torch``, so nothing named ``pytorch`` proves nothing).
    Terms of a front-matter hint are exempt: see below."""
    if c.claim.origin == "hint":
        # A front-matter hint (``driftwarden: forbid: [jedis]``) is the team's own
        # machine-readable rule: its terms are written for this tool, as package names.
        return []
    everything = [*c.occ, *c.vendored_occ]
    # "hashicorp/random", "terraform-aws-modules/vpc/aws": a Terraform registry address.
    # It is a coordinate where Terraform is read (its absence among the parsed sources
    # means something); in a repository without Terraform "a/b" is only a word (L-050).
    terraform = any(m.kind == "terraform" for m in c.snap.manifests)
    return [
        r.term
        for r in res
        if r.kind == "literal"
        and not catalog.known_package(r.technologies[0].id)
        and not (terraform and _REGISTRY_ADDRESS.match(r.technologies[0].id))
        and not _known_literal(r, everything)
    ]


_REGISTRY_ADDRESS = re.compile(r"^[a-z0-9][a-z0-9_.-]*(?:/[a-z0-9][a-z0-9_.-]*){1,2}$")


def _cannot_map(es: EvidenceSet, terms: list[str]) -> None:
    names = ", ".join(map(repr, terms))
    es.undecidable = (
        f"cannot map {names} to a technology: the catalog does not know the name, and no "
        "dependency or import in the repository is called that; the package may go by "
        "another name, so finding nothing proves nothing"
    )
    # A cited line can still show a violation; it cannot show absence (L-046).
    es.unlocated = es.undecidable


def _absence_not_provable(
    c: _Collector, es: EvidenceSet, res: list[Resolution], where=None
) -> None:
    """Nothing matched a forbid claim. Say why that is not HOLDING when it is not:
    a name nobody could map to a package, or a technology that a generic client in the
    repository can reach without a package of its own (L-049)."""
    unmapped = _unmapped_literals(c, res)
    if unmapped:
        _cannot_map(es, unmapped)
        return
    for tech in _techs(res):
        generic = tech.generic_clients()
        if generic is None:
            continue
        for o in c.occ:
            # the same actor and scope as the scan: a client outside them is not in
            # the claim's reach
            if where is not None and not where(o):
                continue
            if c.actor is not None and not c.actor(o.path):
                continue
            if catalog.name_matches(generic, o.namespace, o.names):
                line = o.edge.line if o.edge is not None else (o.dep.line if o.dep else None)
                at = f"{o.path}:{line}" if line else o.path
                es.undecidable = es.unlocated = (
                    f"{tech.id} can be used through a generic client that is present "
                    f"({', '.join(o.names[:1])} at {at}); manifests and imports do not "
                    "show which services that client calls"
                )
                return
    helper = _helper_client(c, _techs(res), where)
    if helper is not None:
        tech, name, at = helper
        es.undecidable = es.unlocated = (
            f"{tech.id} may be in use through {name} ({at}): the name says so and the "
            "catalog does not list that package, so its absence is not shown"
        )
        return
    _named_elsewhere(c, es, res, where)


def _occurrence_at(o: _Occurrence) -> str:
    line = o.edge.line if o.edge is not None else (o.dep.line if o.dep else None)
    return f"{o.path}:{line}" if line else o.path


def _helper_client(
    c: _Collector, techs: list[Technology], where=None
) -> tuple[Technology, str, str] | None:
    """A declared or imported external package that no pattern of ``techs`` matches and
    whose name says it belongs to one of them (``django-redis`` for Redis,
    ``python-dateutil`` for a literal ``dateutil``): ``catalog.related_name``
    (L-050, black-box round 6 R6-2 and R6-3)."""
    for o in c.occ:
        if o.edge is not None and o.edge.category != "external":
            continue
        if where is not None and not where(o):
            continue
        if c.actor is not None and not c.actor(o.path):
            continue
        for tech in techs:
            if "/" in tech.id or ":" in tech.id:
                continue  # a coordinate is exact: "hashicorp/rand" is not hashicorp/random
            if not _same_ecosystem(tech, o.namespace):
                continue  # the npm package "requests" is not the Python library (L-040)
            if catalog.name_matches(tech, o.namespace, o.names):
                continue
            for name in o.names[:1] if o.edge is not None else o.names:
                if name and catalog.related_name(tech, name):
                    return tech, name, _occurrence_at(o)
    return None


_ECOSYSTEMS = (("pypi", "py"), ("npm",), ("maven", "java"), ("go",), ("nuget",), ("docker",))


def _same_ecosystem(tech: Technology, namespace: str) -> bool:
    """True when the catalog has a pattern for ``tech`` in the ecosystem of
    ``namespace``: a resembling name only counts where the technology has clients."""
    family = next((f for f in _ECOSYSTEMS if namespace in f), (namespace,))
    return any(p.partition(":")[0] in family for p in tech.patterns)


def _infra_capable(tech: Technology) -> bool:
    """A technology that can be deployed or provisioned, not only imported: a
    datastore, cache, queue, search engine or cloud service (hosted ones such as Google
    Pub/Sub have no image to match), or one with an image or a Terraform pattern, or
    one a generic cloud client reaches."""
    return (
        tech.category in _DEPLOYED_CATEGORIES
        or bool(tech.via)
        or any(p.startswith(("docker:", "terraform:")) for p in tech.patterns)
    )


_DEPLOYED_CATEGORIES = frozenset({"datastore", "cache", "queue", "search", "cloud-sdk"})


def _named_elsewhere(c: _Collector, es: EvidenceSet, res: list[Resolution], where=None) -> None:
    """Nothing matched a forbid claim, and the technology is named where the rules do
    not read evidence: a dependency file without a parser or an install command, or
    (for a technology that can be deployed) a Terraform, YAML or JSON file
    (L-050, black-box round 6 R6-4 and R6-8)."""
    found = mentions(c.snap)

    def ok(path: str) -> bool:
        o = _Occurrence("manifest", "", (), path)
        if where is not None and not where(o):
            return False
        return c.actor is None or c.actor(path)

    for r in res:
        names: list[tuple[str, Technology | None]] = []
        if r.kind == "literal":
            names.append((r.technologies[0].id, None))
        else:
            for tech in r.technologies:
                names += [(a, tech) for a in dict.fromkeys((tech.id, *tech.aliases))]
                names += [
                    (glob.rsplit(":", 1)[-1].rsplit("/", 1)[-1], None)
                    for p in tech.patterns
                    for glob in [p.partition(":")[2]]
                    if not any(ch in glob for ch in "*?[") and len(glob) > 3
                ]
        for name, tech in names:
            hit = find_mention(c.snap, found.declared, name, ok)
            if hit is not None:
                es.undecidable = es.unlocated = (
                    f"{name!r} is named in {hit[0]}:{hit[1]}, which declares or installs "
                    "dependencies in a form the rules do not read; its absence is not shown"
                )
                return
            if tech is not None and _infra_capable(tech):
                hit = find_mention(c.snap, found.infra, name, ok)
                if hit is not None:
                    es.undecidable = es.unlocated = (
                        f"{tech.id} is named in {hit[0]}:{hit[1]}; infrastructure and "
                        "configuration files are matched by container image and Terraform "
                        "provider only, so what that line deploys is not decided"
                    )
                    return


def _purpose_not_in_catalog(es: EvidenceSet, phrase: str) -> None:
    """A 'for X' / category phrase that names no catalog category ("session storage",
    "audit logging", "service-to-service communication") narrows the claim to a
    purpose the evidence cannot show. It is never replaced by the technology's own
    (wider) category: fail closed (L-026, D-L025-7)."""
    es.undecidable = (
        f"purpose {phrase!r} is not a catalog category; which technologies serve it cannot "
        "be established from manifests and imports"
    )
    es.fail_closed = es.undecidable


def _claimed_category(c: _Collector, phrase: str | None) -> str | None:
    """``catalog.claimed_category``, unless the words after the category name are a
    directory or module of this repository ("logging library in our services" with a
    ``services/`` directory): then the claim is about that part only, the scan is not
    restricted to it, and the answer is None (L-051, Codex on PR #61)."""
    cat = catalog.claimed_category(phrase)
    if cat is None or not phrase or catalog.category_for(phrase) is not None:
        return cat
    low = " ".join(phrase.lower().split())
    for m in catalog._FOR_SPLIT.finditer(low):
        where, why = resolve_actor([low[m.end() :]], c.snap)
        if where is not None:
            return None
    return cat


def _require(c: _Collector, es: EvidenceSet) -> None:
    rule = c.claim.rule
    res = _resolve_all(_str_list(rule.get("require")), es, hint=c)
    if es.unresolved or not res:
        es.undecidable = f"cannot map {', '.join(map(repr, es.unresolved))} to a technology"
        return
    raw_for = rule.get("for") if isinstance(rule.get("for"), str) else None
    if raw_for is None and c.claim.origin == "rule":
        # "Full-text search must use PostgreSQL": the subject of a rule claim that is the
        # job of a category is the claim's purpose (subject_actor drops it as an actor).
        # Its category selects the alternatives, not the required technology's own
        # (L-051, Codex on PR #61).
        subj = re.sub(r"^(?:the|all|every|each|any|our|no)\s+", "", c.claim.subject.lower())
        if catalog.purpose_category(subj) is not None and not _names_a_part(subj, c.snap):
            raw_for = subj
    cat = _claimed_category(c, raw_for)
    if raw_for and raw_for.strip() and cat is None:
        _purpose_not_in_catalog(es, raw_for)
        return
    required = _techs(res)
    if cat is not None and catalog.category_for(raw_for) != cat:
        # a job read by L-051 ("database access" -> orm): its category's members are
        # alternatives only to a required technology of that category. "Database
        # access must use PostgreSQL" next to SQLAlchemy: the two work together.
        members = {t.id for t in catalog.members(cat)}
        if any(t.id not in members for t in required):
            _purpose_not_in_catalog(es, raw_for)
            return
    found = c.scan(required, "required")
    es.required_terms = {r.term: [t.id for t in r.technologies] for r in res}
    if not found and not c.uncitable:
        unmapped = _unmapped_literals(c, res)
        if unmapped:
            _cannot_map(es, unmapped)
            return
    if cat is None and len(res) == 1 and res[0].kind == "technology":
        cat = res[0].category
    es.category = cat
    if cat is not None:
        ids = {t.id for t in required}
        c.scan(
            [t for t in catalog.members(cat) if t.id not in ids],
            "alternative",
            where=_not_matching(required),
        )


def _only(c: _Collector, es: EvidenceSet) -> None:
    rule = c.claim.rule
    if _str_list(rule.get("between")):
        # "Services communicate only via Kafka" restricts how the named participants
        # talk to each other. Manifests and imports do not show who talks to whom,
        # so another queue used for internal jobs proves nothing: fail closed.
        es.undecidable = (
            f"communication scope (between {', '.join(_str_list(rule.get('between')))}) cannot "
            "be established: the evidence does not show which participants talk to each other"
        )
        es.fail_closed = es.undecidable
        return
    res = _resolve_all(_str_list(rule.get("only")), es, allow_category=False)
    if es.unresolved or not res:
        es.undecidable = f"cannot map {', '.join(map(repr, es.unresolved))} to a technology"
        # "Kafka is used for order events only" read as only("order events"): the allowed
        # set is not something the evidence can find, so nothing shows what lies outside.
        es.unlocated = es.undecidable
        return
    raw_cat = rule.get("category") if isinstance(rule.get("category"), str) else None
    cat = _claimed_category(c, raw_cat)
    if raw_cat and raw_cat.strip() and cat is None:
        _purpose_not_in_catalog(es, raw_cat)
        return
    if cat is not None and catalog.category_for(raw_cat) != cat:
        # a job read by L-051 ("database access" -> orm): as in _require, its members
        # are alternatives only to allowed technologies of that category
        members = {t.id for t in catalog.members(cat)}
        if any(t.id not in members for t in _techs(res)):
            _purpose_not_in_catalog(es, raw_cat)
            return
    if cat is None:
        own = {r.category for r in res if r.category}
        cat = own.pop() if len(own) == 1 else None
    if cat is None:
        es.undecidable = (
            f"category {raw_cat or rule.get('between')!r} is not in the catalog; cannot tell "
            "which other technologies it excludes"
        )
        return
    es.category = cat
    allowed = _techs(res)
    c.scan(allowed, "allowed")
    ids = {t.id for t in allowed}
    c.scan(
        [t for t in catalog.members(cat) if t.id not in ids],
        "alternative",
        where=_not_matching(allowed),
    )
    es.unclassified = _unclassified(c)
    others = [t for t in catalog.members(cat) if t.id not in ids]
    if not any(it["relation"] == "alternative" for _, it in c.items):
        # the same generic client that keeps "We will not use DynamoDB" at UNKNOWN
        # (L-050, black-box round 6 R6-5): boto3 can reach a datastore of this category
        for tech in others:
            generic = tech.generic_clients()
            if generic is None:
                continue
            for o in c.occ:
                if c.actor is not None and not c.actor(o.path):
                    continue
                if any(catalog.name_matches(t, o.namespace, o.names) for t in allowed):
                    continue  # the allowed technology's own client
                if catalog.name_matches(generic, o.namespace, o.names):
                    es.undecidable = es.unlocated = (
                        f"{tech.id} ({cat}) can be used through a generic client that is "
                        f"present ({', '.join(o.names[:1])} at {_occurrence_at(o)}); manifests "
                        "and imports do not show which services that client calls"
                    )
                    return
    near_cats, near_ids = _ADJACENT.get(cat, (frozenset(), frozenset()))
    near: dict[str, str] = {}
    for tech in catalog.TECHNOLOGIES:
        if tech.id in ids or not (tech.category in near_cats or tech.id in near_ids):
            continue
        for o in c.occ:
            if c.actor is not None and not c.actor(o.path):
                continue
            if catalog.name_matches(tech, o.namespace, o.names):
                near[tech.id] = f"{tech.id} ({tech.category or 'storage'})"
                break
    es.adjacent = sorted(near.values())


# Technologies that hold data and sit in another category: present next to "only X as
# a datastore" they are not compared, and the verdict says so.
_ADJACENT: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "datastore": (frozenset({"cache", "search"}), frozenset({"s3"})),
}


def _unclassified(c: _Collector) -> list[str]:
    """The external packages of the repository (declared or imported, by the actor's
    code when the claim has one) that no catalog technology matches. An ``only`` claim
    compares the members of a category; a package the catalog does not know is in no
    category, so it was not compared. The verdict names them (L-049, round 5 N-1)."""
    known = catalog.TECHNOLOGIES
    out: dict[str, str] = {}
    for o in c.occ:
        if o.edge is not None and o.edge.category != "external":
            continue  # the standard library and the repository's own modules
        if o.dep is not None and o.kind == "infra":
            continue  # images and Terraform sources are not packages of a category
        if c.actor is not None and not c.actor(o.path):
            continue
        if any(catalog.name_matches(t, o.namespace, o.names) for t in known):
            continue
        name = o.dep.package if o.dep is not None else (o.edge.package or o.names[0])
        if name:
            out.setdefault(name.lower(), name)
    return sorted(out.values(), key=str.lower)


# A trailing generic noun on a boundary target ("the payments package", "billing
# module", "payments service"): prose around a name, not part of it (L-027, N1).
_DETERMINERS = frozenset("the our a an this that these those my your its their".split())
_TARGET_NOUN = re.compile(
    r"^(?:(?:the|our|a|an|this|that|these|those|my|your|its|their)\s+)?"
    r"(?P<head>[^\s]+)\s+(?:packages?|modules?|librar(?:y|ies)|libs?"
    r"|components?|folders?|director(?:y|ies)|code|services?)$",
    re.I,
)


def target_noun_head(term: str) -> str | None:
    """``"The payments package"`` -> ``"payments"``; None when ``term`` is not a
    single name followed by a generic noun; ``""`` when the only word before the noun
    is a determiner ("the service", "a module"): no name at all, never the directory
    the determiner happens to spell (L-027 round 1)."""
    m = _TARGET_NOUN.match(" ".join(term.strip().strip("`'\"").split()))
    if m is None:
        return None
    head = m.group("head").strip("`'\"")
    if head.lower() in _DETERMINERS:
        return ""
    return head or None


def local_targets(name: str, snap: Snapshot) -> list[str]:
    """Every distinct directory path (ignoring case, matched on trailing path
    segments) and every locally imported module file named ``name``. Directories
    and files inside vendored trees are not the repository's own code (L-030)."""
    t = name.strip().strip("`'\"")
    while t.startswith("./"):
        t = t[2:]
    want = t.strip("/").lower().split("/")
    if not want or not want[0] or ".." in want:
        return []
    n = len(want)
    out = {
        k
        for k in snap.directories()
        if len(k.split("/")) >= n
        and [p.lower() for p in k.split("/")[-n:]] == want
        and not is_vendored(k)  # a vendored copy is not the repository's own code (L-030)
    }
    if n == 1:
        out.update(module_files(want[0], snap))
    return sorted(out)


def _known_literal(r: Resolution | None, occ: list[_Occurrence]) -> bool:
    """True for a catalog technology / category, or a literal package name that some
    manifest dependency or external import in the repository matches. False for an
    unresolvable term and for a literal nothing in the evidence knows (L-027)."""
    if r is None:
        return False
    if r.kind != "literal":
        return True
    return any(
        catalog.name_matches(tech, o.namespace, o.names) for tech in r.technologies for o in occ
    )


def _target_names_nothing(es: EvidenceSet, t: str) -> None:
    es.undecidable = es.fail_closed = (
        f"target {t!r} names no repository directory or module file, no catalog technology "
        "and no package the manifests or imports know; its absence proves nothing"
    )


def _boundary(c: _Collector, es: EvidenceSet) -> None:
    rule = c.claim.rule
    if "via" in rule and "allowed_in" not in rule:
        es.undecidable = "'go through' boundaries need the model (no deterministic rule)"
        return
    raw_dirs = _str_list(rule.get("allowed_in"))
    dirs = [d for d in (resolve_dir(s, c.snap) for s in raw_dirs) if d]
    if not dirs:
        # "Redis is only used for rate limiting" read as allowed_in "rate limiting": a
        # purpose, not a place. Nothing shows which code is inside and which outside.
        es.undecidable = _not_a_directory("allowed_in", raw_dirs)
        es.unlocated = es.undecidable
        return
    if len(dirs) < len(raw_dirs):
        es.undecidable = (
            _not_a_directory("allowed_in", raw_dirs)
            if any(has_wildcard(x) for x in raw_dirs)
            else f"some of allowed_in {raw_dirs} do not name a repository directory"
        )
        es.unlocated = es.undecidable
        return
    for d in dirs:
        if not dir_exists(d, c.snap):
            es.notes.append(f"allowed path {d}/ does not exist at this commit")

    def side(o: _Occurrence) -> EvidenceRelation:
        inside = any(in_dir(o.path, d) for d in dirs)
        return "inside_boundary" if inside else "outside_boundary"

    targets = _str_list(rule.get("target"))
    res: list[Resolution] = []
    local_dirs: list[str] = []
    module_paths: set[str] = set()
    for t in targets:
        head = target_noun_head(t)
        if head == "":
            es.undecidable = es.fail_closed = (
                f"target {t!r} is a determiner and a generic noun; it names nothing"
            )
            return
        if head is not None:
            # "The payments package": the name without its generic noun is used only
            # when it names exactly one directory or module file of the repository,
            # and the phrase as written has no other meaning (a catalog technology,
            # or a package the manifests / imports know). Several local candidates,
            # or a local candidate and another meaning -> fail closed. No local
            # candidate -> the phrase as written, which must be a catalog technology
            # ("the requests library") or a known package; otherwise fail closed.
            found = local_targets(head, c.snap)
            full = catalog.resolve(t)
            if len(found) > 1:
                es.undecidable = es.fail_closed = (
                    f"target {t!r} may name any of {', '.join(found)}; cannot tell which"
                )
                return
            if len(found) == 1:
                if full is not None and (full.kind != "literal" or _known_literal(full, c.occ)):
                    es.undecidable = es.fail_closed = (
                        f"target {t!r} may name {found[0]} or {full.label}; the readings "
                        "differ, cannot tell which is meant"
                    )
                    return
                p = found[0]
                is_dir = p in set(c.snap.directories())
                if not is_dir:
                    module_paths.add(p)  # a module FILE: scanned as itself, never a dir
                local_dirs.append(p)
                es.resolved.append(
                    f"{t} -> {'directory ' + p + '/' if is_dir else 'module file ' + p}"
                )
                continue
            if not _known_literal(full, c.occ):
                # "The ledger package" with no ledger anywhere: the sentence names a part
                # of the codebase the evidence cannot find. Absence proves nothing.
                _target_names_nothing(es, t)
                return
        # A repo directory only when spelled as one ("payments/") or when it exists;
        # otherwise a technology / package name such as "@aws-sdk/client-s3".
        d = resolve_dir(t, c.snap)
        if "/" in t:
            if d is not None:
                local_dirs.append(d)
                es.resolved.append(f"{t} -> directory {d}/")
            else:
                res.extend(_resolve_all([t], es, hint=c))
            continue
        # A bare name ("payments"): a repo directory wins if it exists and no package
        # of that name is used; if both exist, both are evaluated.
        if d is None and len(_dirs_ci(t, c.snap)) > 1:
            es.undecidable = es.fail_closed = (
                f"target {t!r} names several directories that differ only in case "
                f"({', '.join(_dirs_ci(t, c.snap))})"
            )
            return
        r = catalog.resolve(t)
        used = r is not None and any(
            catalog.name_matches(tech, o.namespace, o.names)
            for tech in r.technologies
            for o in c.occ
        )
        if d is not None:
            local = [d]
            label = f"directory {d}/"
        else:
            # A flat layout: "payments" is payments.py (a module file that local
            # imports target), not a directory (L-026, D-L025-10).
            local = module_files(t, c.snap)
            module_paths.update(local)
            label = "module file(s) " + ", ".join(local)
        if local and (r is None or (r.kind == "literal" and not used)):
            local_dirs.extend(local)
            es.resolved.append(f"{t} -> {label}")
        elif local:
            local_dirs.extend(local)
            es.resolved.append(f"{t} -> {label} and {r.label}")
            res.extend(_resolve_all([t], es, hint=c))
        else:
            res.extend(_resolve_all([t], es, hint=c))
    if es.unresolved or not (res or local_dirs):
        es.undecidable = f"cannot map {', '.join(map(repr, es.unresolved))} to a technology"
        return
    unmapped = _unmapped_literals(c, res)
    c.scan(_techs(res), side, imports_only=True)
    for d in local_dirs:
        for e in c.snap.imports:
            if e.category != "local" or not e.target or not in_dir(e.target, d):
                continue
            if in_dir(e.source, d):
                continue  # a module importing its own package
            if is_vendored(e.source) or is_vendored(e.target):
                # Vendored code importing into (or project code reaching into a vendored
                # copy of) the target is not a crossing by project code (L-030).
                if c.actor is None or c.actor(e.source):
                    c.note_vendored(
                        _Occurrence("import", "local", (e.target,), e.source, edge=e), f"{d}/"
                    )
                continue
            if c.actor is not None and not c.actor(e.source):
                continue
            o = _Occurrence("import", "local", (e.target,), e.source, edge=e)
            tid = d if d in module_paths else f"{d}/"
            c.add_occurrence(o, side(o), Technology(id=tid, category=None))
    if unmapped and not any(
        it["relation"] == "outside_boundary" and it["production"] for _, it in c.items
    ):
        # "PyTorch is only allowed in ml/": nothing is called pytorch, so "not imported
        # anywhere" would be a guess (L-049). A crossing by another, mapped target of
        # the same claim is still a crossing, so this is said only when there is none.
        _cannot_map(es, unmapped)


_KINDS = {"forbid": _forbid, "require": _require, "only": _only, "boundary": _boundary}


def collect_evidence(
    claim: Claim,
    snap: Snapshot,
    *,
    max_per_relation: int = DEFAULT_MAX_PER_RELATION,
    max_keywords: int | None = None,
) -> EvidenceSet:
    """Candidate evidence for ``claim`` in ``snap``. Deterministic; ids are ``e1..eN``
    in a stable order (violations first, then alternatives, support, keywords).

    ``max_keywords`` keyword (``code``) candidates are added for the model; ``None``
    means 10 when the rules cannot decide the claim and 0 otherwise.
    """
    es = EvidenceSet(claim_id=claim.id, commit=snap.commit)
    c = _Collector(claim, snap, max_per_relation)
    handler = _KINDS.get(claim.kind)
    actors = _str_list(claim.rule.get("actor")) or subject_actor(claim, snap)
    if handler is None:
        es.undecidable = "free-form claim: no deterministic rule"
    else:
        if actors:
            c.actor, why = resolve_actor(actors, snap)
            if why:
                es.undecidable = es.fail_closed = why
            elif c.actor is not None:
                es.notes.append(f"restricted to the code of {', '.join(actors)}")
        if not es.undecidable:
            handler(c, es)
    n_manifests = sum(1 for _ in snap.manifests)
    es.searched = (
        f"{n_manifests} manifest(s), {len(snap.imports)} import edge(s) in "
        f"{len(snap.files)} file(s) at {snap.commit[:12]}"
    )
    es.scope_note = scope_note(snap)
    if es.unclassified:
        shown = ", ".join(es.unclassified[:UNCLASSIFIED_SHOWN])
        if len(es.unclassified) > UNCLASSIFIED_SHOWN:
            shown += f" (+{len(es.unclassified) - UNCLASSIFIED_SHOWN} more)"
        part = (
            f"{len(es.unclassified)} package(s) the catalog does not know were not "
            f"classified as {es.category} or not: {shown}"
        )
        es.scope_note = f"{es.scope_note}; {part}" if es.scope_note else f"scope: {part}"
    if es.adjacent:
        part = (
            f"present and not counted as {es.category}: {', '.join(es.adjacent)} "
            "(another category in the catalog)"
        )
        es.scope_note = f"{es.scope_note}; {part}" if es.scope_note else f"scope: {part}"
    vendored = c.vendored_note()
    if vendored:
        es.searched += f"; {len(c.vendored)} vendored occurrence(s) not counted, see notes"
        c.notes.append(vendored)
    limit = max_keywords
    if limit is None:
        limit = DEFAULT_MAX_KEYWORDS if es.undecidable else 0
    if limit:
        c.keywords(_rule_terms(claim.rule), limit)
    es.candidates = c.build()
    es.dropped = dict(c.dropped)
    es.uncitable = list(c.uncitable)
    es.cap = c.max
    es.notes.extend(c.notes)
    gaps = snap.gaps()
    if gaps:
        shown = "; ".join(f"{p} ({why})" for p, why in gaps[:5])
        more = f" (+{len(gaps) - 5} more)" if len(gaps) > 5 else ""
        es.skipped = [p for p, _ in gaps]
        es.notes.append(f"incomplete evidence: {len(gaps)} file(s) skipped: {shown}{more}")
    return es
