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

# keyword / option name -> dependency scope
_FIELDS: dict[str, str | None] = {
    "install_requires": None,
    "setup_requires": "build",
    "tests_require": "test",
}
_EXTRAS = "extras_require"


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


def _cfg_items(value: str) -> list[str]:
    """setuptools' own split for these options: one per line, or ``;`` on one line."""
    raw = value.split("\n") if "\n" in value.strip() else value.split(";")
    return [v.strip() for v in raw if v.strip() and not v.strip().startswith("#")]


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

    def add(value: str | None, scope: str | None) -> None:
        if value is None or value.strip().lower().startswith("file:"):
            return  # ``file:`` is reported by unread_setup_cfg
        for item in _cfg_items(value):
            parsed = parse_requirement(item)
            if parsed is None:
                continue
            line = lf.find(re.compile(r"(?:^|[=:;\s])" + re.escape(item) + r"\s*(?:[;#].*)?$"))
            refs.append(_ref(parsed[0], parsed[1], path, line, scope))

    for option, scope in _FIELDS.items():
        add(_cfg_get(cp, "options", option), scope)
    if cp.has_section("options.extras_require"):
        for extra, value in cp.items("options.extras_require"):
            add(value, f"optional:{extra}")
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


def _setup_calls(tree: ast.Module) -> list[ast.Call]:
    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
        if name == "setup":
            calls.append(node)
    return calls


def _assignments(tree: ast.Module) -> dict[str, ast.expr | None]:
    """Module-level ``NAME = value``; a name assigned more than once (or added to with
    ``+=``) maps to None: its final value is not something to read off the page."""
    seen: dict[str, ast.expr | None] = {}
    for stmt in tree.body:
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign):
            targets, value = stmt.targets, stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            targets, value = [stmt.target], stmt.value
        elif isinstance(stmt, ast.AugAssign):
            targets, value = [stmt.target], None
        for t in targets:
            if isinstance(t, ast.Name):
                seen[t.id] = value if t.id not in seen else None
    # A name changed anywhere else (inside ``if``, by ``.append``) is not literal either.
    top = {id(stmt) for stmt in tree.body}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and id(node) not in top:
            tgts = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in tgts:
                if isinstance(t, ast.Name) and t.id in seen:
                    seen[t.id] = None
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in seen
        ):
            seen[node.func.value.id] = None  # reqs.append(...), reqs.extend(...)
    return seen


def _strings(
    node: ast.expr | None, names: dict[str, ast.expr | None], depth: int = 0
) -> list[tuple[str, int]] | None:
    """``(requirement, line)`` for a list / tuple of string literals (or one string),
    following one module-level name. None when any part is computed."""
    if node is None or depth > 2:
        return None
    if isinstance(node, ast.Name):
        return _strings(names.get(node.id), names, depth + 1) if node.id in names else None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [(node.value, node.lineno)]
    if isinstance(node, (ast.List, ast.Tuple)):
        out: list[tuple[str, int]] = []
        for el in node.elts:
            if not (isinstance(el, ast.Constant) and isinstance(el.value, str)):
                return None
            out.append((el.value, el.lineno))
        return out
    return None


def _extras(
    node: ast.expr | None, names: dict[str, ast.expr | None]
) -> list[tuple[str, list[tuple[str, int]]]] | None:
    if isinstance(node, ast.Name) and node.id in names:
        node = names[node.id]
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
    names = _assignments(tree)
    found: list[tuple[str, int, str | None]] = []
    computed: list[str] = []
    for call in _setup_calls(tree):
        for kw in call.keywords:
            if kw.arg is None:  # setup(**config)
                computed.append("**keywords")
            elif kw.arg in _FIELDS:
                items = _strings(kw.value, names)
                if items is None:
                    computed.append(kw.arg)
                else:
                    found += [(req, line, _FIELDS[kw.arg]) for req, line in items]
            elif kw.arg == _EXTRAS:
                extras = _extras(kw.value, names)
                if extras is None:
                    computed.append(_EXTRAS)
                else:
                    for extra, items in extras:
                        found += [(req, line, f"optional:{extra}") for req, line in items]
    return found, sorted(set(computed))


def parse_setup_py(text: str, path: str) -> list[DependencyRef]:
    refs: list[DependencyRef] = []
    for req, line, scope in _read_setup_py(text)[0]:
        # One string can hold several requirements, one per line (setuptools splits it).
        for offset, part in enumerate(req.split("\n")):
            parsed = None if part.strip().startswith("#") else parse_requirement(part)
            if parsed is not None:
                refs.append(_ref(parsed[0], parsed[1], path, line + offset, scope))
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
            version = _poetry_spec(spec)
            refs.append(_ref(name, None if version == "*" else version, path, line, scope))
    return refs
