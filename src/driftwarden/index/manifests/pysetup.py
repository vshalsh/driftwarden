"""Older Python manifests: ``setup.cfg``, ``setup.py`` and ``Pipfile`` (L-047).

Black-box round 4 (F-6): a dependency declared only in one of these files was not
seen, and a forbid claim was HOLDING with "0 manifest(s)" and no word about it.

* ``setup.cfg``: ``[options]`` ``install_requires`` / ``setup_requires`` /
  ``tests_require`` and ``[options.extras_require]``, read with ``configparser``.
* ``setup.py``: the keyword arguments of the ``setup(...)`` call with the same names,
  read from the syntax tree. **The file is never run.** A value that is written out
  (a list of strings, or a name assigned one list of strings at module level) is read;
  a value that is computed (read from a file, built in a loop) cannot be, and
  :func:`unread_setup_py` names it so the scope note can say so.
* ``Pipfile``: ``[packages]`` and ``[dev-packages]`` (TOML).

Lock files (``uv.lock``, ``poetry.lock``, ``Pipfile.lock``) are not parsed: they list
every transitive package, which is not what the team chose. They are named in the
scope note instead (``judge/evidence.py``).
"""

from __future__ import annotations

import ast
import configparser
import re
from pathlib import PurePosixPath
from typing import Any

from driftwarden.index.manifests._common import (
    LineFinder,
    ManifestError,
    strip_toml_comments,
    tomllib,
)
from driftwarden.index.manifests.python import (
    _header_rx,
    _poetry_spec,
    _ref,
    _section_bounds,
    parse_requirement,
)
from driftwarden.models import DependencyRef
from driftwarden.text import split_lines

# keyword / option name -> dependency scope
_FIELDS: dict[str, str | None] = {
    "install_requires": None,
    "setup_requires": "build",
    "tests_require": "test",
}
_EXTRAS = "extras_require"
# A comment inside a requirement string: "#" at the start or after white space. A URL
# fragment ("pkg @ https://host/x.zip#sha256=...", "#egg=name") has no space before it.
_COMMENT = re.compile(r"(?:^|\s)#.*$")


def _name(path: str) -> str:
    return PurePosixPath(path).name


# --------------------------------------------------------------------------- setup.cfg


def matches_setup_cfg(path: str) -> bool:
    return _name(path) == "setup.cfg"


def _cfg(text: str) -> configparser.RawConfigParser:
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    cp.optionxform = str  # type: ignore[assignment,method-assign]  # extras keep their case
    try:
        cp.read_string(text)
    except (configparser.Error, ValueError) as exc:
        raise ManifestError(f"setup.cfg: {type(exc).__name__}") from None
    return cp


def _extra_scope(key: str) -> str | None:
    """The scope of an ``extras_require`` key. ``name`` and ``name:marker`` are an
    optional extra; ``:marker`` (an empty name) is setuptools' old way to write a base
    dependency with an environment marker, so it ships (Codex)."""
    name = key.split(":", 1)[0].strip()
    return f"optional:{name}" if name else None


def _cfg_items(value: str) -> list[tuple[str, str]]:
    """``(requirement, first line as written)`` with setuptools' own split for these
    options: one per line, or ``;`` on one line. A line ending in a backslash goes on
    in the next one; the requirement is cited where it starts."""
    # Decided on the value as written, as setuptools does: a dangling list starts with
    # a newline, and its one line may hold ";" in a marker or a comment (Codex).
    if "\n" not in value:
        return [(v.strip(), v.strip()) for v in value.split(";") if v.strip()]
    out: list[tuple[str, str]] = []
    pending: tuple[str, str] | None = None
    for raw in value.split("\n"):
        line = raw.strip()
        if not line or (pending is None and line.startswith("#")):
            continue
        # The comment goes first, as in setuptools: a backslash at the end of a comment
        # continues nothing ("requests # see \\" does not swallow the next line).
        body = _COMMENT.sub("", line).strip()
        if not body:
            continue
        logical, first = (pending[0] + " " + body, pending[1]) if pending else (body, line)
        if logical.endswith("\\"):
            pending = (logical[:-1].rstrip(), first)
            continue
        pending = None
        out.append((logical, first))
    if pending is not None:
        out.append(pending)
    return out


def _cfg_get(cp: configparser.RawConfigParser, section: str, option: str) -> str | None:
    if not cp.has_section(section):
        return None
    for key, value in cp.items(section):
        if key.lower().replace("-", "_") == option:
            return value
    return None


def parse_setup_cfg(text: str, path: str) -> list[DependencyRef]:
    cp = _cfg(text)
    lf = LineFinder(text)
    refs: list[DependencyRef] = []

    def option_line(section: str, option: str) -> int:
        # Where the option starts, so a requirement is looked for in its own value and
        # not in a comment or another option above it (Codex).
        header = lf.peek(re.compile(r"^\s*\[\s*" + re.escape(section) + r"\s*\]", re.I)) or 1
        key = re.escape(option).replace("_", "[_-]")
        return lf.peek(re.compile(r"^\s*" + key + r"\s*[=:]", re.I), header) or header

    def add(value: str | None, scope: str | None, start: int) -> None:
        if value is None or value.strip().lower().startswith("file:"):
            return  # ``file:`` is reported by unread_setup_cfg
        for item, first in _cfg_items(value):
            # setuptools drops a comment after the requirement ("pymongo  # driver").
            body = _COMMENT.sub("", item).strip()
            parsed = parse_requirement(body) if body else None
            if parsed is None:
                continue
            rx = r"^(?!\s*[#;])(?:.*[=:;\s])?" + re.escape(first) + r"\s*(?:[;#].*)?$"
            line = lf.find(re.compile(rx), start)
            refs.append(_ref(parsed[0], parsed[1], path, line, scope))

    for option, scope in _FIELDS.items():
        add(_cfg_get(cp, "options", option), scope, option_line("options", option))
    if cp.has_section("options.extras_require"):
        for extra, value in cp.items("options.extras_require"):
            add(value, _extra_scope(extra), option_line("options.extras_require", extra))
    return refs


def unread_setup_cfg(text: str, path: str) -> list[str]:
    """Options that point at another file (``install_requires = file: reqs.txt``)."""
    try:
        cp = _cfg(text)
    except ManifestError:
        return []
    out = [
        option
        for option in _FIELDS
        if (_cfg_get(cp, "options", option) or "").strip().lower().startswith("file:")
    ]
    if cp.has_section("options.extras_require") and any(
        v.strip().lower().startswith("file:") for _k, v in cp.items("options.extras_require")
    ):
        out.append(_EXTRAS)
    return [f"{o} is read from another file" for o in out]


# --------------------------------------------------------------------------- setup.py


def matches_setup_py(path: str) -> bool:
    return _name(path) == "setup.py"


def _tree(text: str) -> ast.Module:
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError) as exc:
        # Python 2 syntax, a NUL byte: the file names dependencies we cannot read.
        raise ManifestError(f"setup.py: not parseable as Python 3 ({type(exc).__name__})") from None


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _setup_calls(tree: ast.Module) -> list[tuple[ast.Call, bool]]:
    """Every ``setup(...)`` call with whether it sits at module level (also inside an
    ``if`` / ``try`` / ``with`` there). Inside a function, class or lambda a name can
    mean something else than the module's, so names are not followed there."""
    calls: list[tuple[ast.Call, bool]] = []
    # ``from setuptools import setup as package_setup`` (Codex).
    setup_names = {"setup"} | {
        a.asname
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for a in node.names
        if a.name == "setup" and a.asname
    }

    def visit(node: ast.AST, top: bool) -> None:
        if isinstance(node, ast.Call):
            f = node.func
            name = (
                f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            )
            if name in setup_names:
                calls.append((node, top))
        inner = top and not isinstance(node, _SCOPES)
        for child in ast.iter_child_nodes(node):
            visit(child, inner)

    visit(tree, True)
    return calls


def _literal_names(tree: ast.Module, calls: list[tuple[ast.Call, bool]]) -> dict[str, ast.expr]:
    """Module-level names whose value can be read off the page: bound exactly once in
    the whole file, by a plain ``NAME = value`` statement at the top level, and used
    only as an argument of ``setup()`` (directly, or as a value of the dict given as
    ``extras_require``). Any other binding (a second assignment anywhere, ``+=``, a
    parameter, a loop or ``with`` target, an import, ``global``) and any other use
    (``REQS.append(...)``, ``REQS[0] = ...``, ``fix(REQS)``) makes the name computed:
    its final value is then not known without running the file (L-047, Codex)."""
    first: dict[str, ast.expr] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target, value = stmt.target, stmt.value
        else:
            continue
        if isinstance(target, ast.Name) and target.id not in first:
            first[target.id] = value

    allowed: set[int] = set()
    for call, top in calls:
        if not top:
            continue
        for kw in call.keywords:
            if kw.arg in _FIELDS or kw.arg == _EXTRAS:
                allowed.add(id(kw.value))
                if kw.arg == _EXTRAS and isinstance(kw.value, ast.Dict):
                    allowed.update(id(v) for v in kw.value.values)

    bound: dict[str, int] = {}
    spoiled: set[str] = set()

    def bind(name: str | None) -> None:
        if name:
            bound[name] = bound.get(name, 0) + 1

    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load):
                if id(node) not in allowed:
                    spoiled.add(node.id)
            else:  # Store or Del
                bind(node.id)
        elif isinstance(node, ast.arg):
            bind(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bind(node.name)
        elif isinstance(node, ast.alias):
            bind((node.asname or node.name).split(".")[0])
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            spoiled.update(node.names)
        elif isinstance(node, ast.ExceptHandler):
            bind(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
            bind(node.name)
        elif isinstance(node, ast.MatchMapping):
            bind(node.rest)
    return {n: v for n, v in first.items() if bound.get(n) == 1 and n not in spoiled}


def _constant(node: ast.Constant) -> list[tuple[str, int]] | None:
    """``(requirement, line)`` for one string literal, one per line of its value. The
    line is the physical source line: every part of a one-line literal (``'a\\nb'``) is
    on that line; a triple-quoted literal has one source line per line of text. Where
    the two do not agree (adjacent literals, a mix of real and escaped newlines) the
    place cannot be named, and the value counts as computed."""
    value = node.value
    assert isinstance(value, str)
    parts = value.split("\n")
    if any(p.rstrip().endswith("\\") for p in parts[:-1]):
        return None  # a requirement continued over lines: not read, and reported so
    last = node.end_lineno if node.end_lineno is not None else node.lineno
    if last == node.lineno:
        return [(p, node.lineno) for p in parts]
    if last - node.lineno == len(parts) - 1:
        return [(p, node.lineno + i) for i, p in enumerate(parts)]
    return None


def _strings(
    node: ast.expr | None, names: dict[str, ast.expr] | None
) -> list[tuple[str, int]] | None:
    """``(requirement, line)`` for a list / tuple of string literals (or one string).
    A name is followed once, and only when ``names`` is given. None when any part is
    computed."""
    if isinstance(node, ast.Name):
        if names is None or node.id not in names:
            return None
        return _strings(names[node.id], None)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _constant(node)
    if isinstance(node, (ast.List, ast.Tuple)):
        out: list[tuple[str, int]] = []
        for el in node.elts:
            if not (isinstance(el, ast.Constant) and isinstance(el.value, str)):
                return None
            items = _constant(el)
            if items is None:
                return None
            out += items
        return out
    return None


def _extras(
    node: ast.expr | None, names: dict[str, ast.expr] | None
) -> list[tuple[str, list[tuple[str, int]]]] | None:
    if isinstance(node, ast.Name):
        if names is None or node.id not in names:
            return None
        node, names = names[node.id], None
    if not isinstance(node, ast.Dict):
        return None
    out = []
    for k, v in zip(node.keys, node.values, strict=True):
        if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
            return None
        items = _strings(v, names)
        if items is None:
            return None
        out.append((k.value, items))
    return out


def _read_setup_py(text: str) -> tuple[list[tuple[str, int, str | None]], list[str]]:
    """``(requirement, line, scope)`` records and the keywords that are computed."""
    tree = _tree(text)
    lines = split_lines(text)

    def located(items: list[tuple[str, int]] | None) -> list[tuple[str, int]] | None:
        # Each requirement must be readable on the line it is cited at; adjacent
        # literals spread over lines can break that, and then nothing is claimed.
        if items is None:
            return None
        for req, line in items:
            if req.strip() and not (0 < line <= len(lines) and req.strip() in lines[line - 1]):
                return None
        return items

    calls = _setup_calls(tree)
    literal = _literal_names(tree, calls)
    found: list[tuple[str, int, str | None]] = []
    computed: list[str] = []
    for call, top in calls:
        names = literal if top else None
        for kw in call.keywords:
            if kw.arg is None:  # setup(**config)
                computed.append("**keywords")
            elif kw.arg in _FIELDS:
                items = located(_strings(kw.value, names))
                if items is None:
                    computed.append(kw.arg)
                else:
                    found += [(req, line, _FIELDS[kw.arg]) for req, line in items]
            elif kw.arg == _EXTRAS:
                extras = _extras(kw.value, names)
                if extras is None or any(located(i) is None for _e, i in extras):
                    computed.append(_EXTRAS)
                else:
                    for extra, items in extras:
                        found += [(req, line, _extra_scope(extra)) for req, line in items]
    return found, sorted(set(computed))


def parse_setup_py(text: str, path: str) -> list[DependencyRef]:
    refs: list[DependencyRef] = []
    for req, line, scope in _read_setup_py(text)[0]:
        body = _COMMENT.sub("", req).strip()
        parsed = parse_requirement(body) if body else None
        if parsed is not None:
            refs.append(_ref(parsed[0], parsed[1], path, line, scope))
    return refs


def unread_setup_py(text: str, path: str) -> list[str]:
    """Keywords of ``setup()`` whose value is computed, so not read."""
    try:
        computed = _read_setup_py(text)[1]
    except (ManifestError, RecursionError):
        return []
    return [f"{c} is computed" for c in computed]


# --------------------------------------------------------------------------- Pipfile


def matches_pipfile(path: str) -> bool:
    return _name(path) == "Pipfile"


def parse_pipfile(text: str, path: str) -> list[DependencyRef]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestError(f"TOML: {exc}") from None
    lf = LineFinder(strip_toml_comments(text))
    refs: list[DependencyRef] = []
    for section, scope in (("packages", None), ("dev-packages", "dev")):
        table: Any = data.get(section)
        if not isinstance(table, dict):
            continue
        lo, hi = _section_bounds(lf, section)
        for name, spec in table.items():
            key = rf"""^\s*(?:{re.escape(name)}|"{re.escape(name)}"|'{re.escape(name)}')\s*="""
            own = lf.peek(_header_rx(f"{section}.{name}"))
            line = own if own is not None else lf.find(key, lo, hi)
            if isinstance(spec, dict) and isinstance(spec.get("ref"), str) and "rev" not in spec:
                spec = {**spec, "rev": spec["ref"]}  # Pipfile's name for the VCS pin
            if isinstance(spec, dict) and isinstance(spec.get("file"), str) and "url" not in spec:
                spec = {**spec, "url": spec["file"]}  # Pipfile's name for an archive URL
            version = _poetry_spec(spec)
            refs.append(_ref(name, None if version == "*" else version, path, line, scope))
    return refs
