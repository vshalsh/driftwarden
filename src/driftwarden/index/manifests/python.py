"""Python manifests: ``requirements*.txt`` / ``*.in`` and ``pyproject.toml``.

pyproject.toml coverage: PEP 621 ``[project] dependencies`` and
``optional-dependencies``, PEP 735 ``[dependency-groups]``, ``[build-system]
requires``, and Poetry's ``[tool.poetry.*dependencies]`` tables.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from driftwarden.index.manifests._common import (
    LineFinder,
    ManifestError,
    quoted,
    strip_toml_comments,
    tomllib,
)
from driftwarden.models import DependencyRef
from driftwarden.redact import redact_secrets
from driftwarden.text import split_lines

ECOSYSTEM = "pypi"

_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_PEP508 = re.compile(
    rf"""^\s*(?P<name>{_NAME})\s*
         (?:\[(?P<extras>[^\]]*)\])?\s*
         (?P<rest>[^;]*?)\s*
         (?:;(?P<marker>.*))?$""",
    re.X,
)
# PEP 508 direct reference: the URL runs to whitespace; a marker needs whitespace
# before its ';' (a ';' inside the URL, e.g. ``?version=1;build=2``, is the URL's).
_URL_REQ = re.compile(
    rf"""^\s*(?P<name>{_NAME})\s*(?:\[[^\]]*\])?\s*@\s*(?P<url>\S+)
         (?:\s+;.*|\s*)$""",
    re.X | re.S,
)
_EGG = re.compile(rf"[#&]egg=(?P<name>{_NAME})")


def canonical_name(name: str) -> str:
    """PEP 503 normalised project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def canonical_spec(spec: str | None) -> str | None:
    """Whitespace-free PEP 440 specifier set with clauses sorted (``<2, >=1`` == ``>=1,<2``)."""
    if spec is None:
        return None
    s = re.sub(r"\s+", "", spec)
    if s.startswith("@"):
        return s
    return ",".join(sorted(p for p in s.split(",") if p)) or None


def parse_requirement(req: str) -> tuple[str, str | None] | None:
    """PEP 508 string -> (name, version_spec). None if it is not a requirement."""
    u = _URL_REQ.match(req)
    if u:
        return u.group("name"), "@ " + u.group("url")
    m = _PEP508.match(req)
    if not m:
        return None
    rest = m.group("rest").strip()
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    if rest.startswith("@"):
        return m.group("name"), "@ " + rest[1:].strip()
    if rest and not re.match(r"^(?:===|~=|==|!=|<=|>=|<|>)", rest):
        return None  # garbage after the name
    return m.group("name"), (re.sub(r"\s+", "", rest) or None)


# --------------------------------------------------------------------------- requirements


_NOT_REQUIREMENTS = frozenset(
    "md rst py json yml yaml toml html htm lock cfg ini adoc pdf docx csv xml sh".split()
)
_REQ_NAME = re.compile(r"^reqs?(?:[-_.].*)?\.(?:txt|in|pip)$")


def matches_requirements(path: str) -> bool:
    """Requirement files by name: ``requirements*.txt`` / ``*.in``, ``constraints.txt``,
    any ``.txt`` / ``.in`` / ``.pip`` under a ``requirements/`` directory, and (L-050,
    black-box round 6 R6-8) ``reqs.txt``, ``requirements.prod``, ``*.pip``."""
    p = PurePosixPath(path)
    name = p.name.lower()
    if name.endswith((".txt", ".in")) and ("requirements" in name or name == "constraints.txt"):
        return True
    if name.endswith(".pip") or _REQ_NAME.match(name):
        return True
    if name.startswith("requirements.") and name.rsplit(".", 1)[-1] not in _NOT_REQUIREMENTS:
        return True
    return name.endswith((".txt", ".in", ".pip")) and "requirements" in (
        part.lower() for part in p.parts[:-1]
    )


# The project a requirement given as a repository or an archive installs: the
# repository name, or the name part of a wheel / sdist file name.
_VCS_NAME = re.compile(
    r"^(?:git|hg|svn|bzr)\+\S*?/(?P<name>[A-Za-z0-9._-]+?)(?:\.git)?/?(?:@[^/#]*)?(?:#.*)?$"
)
_ARCHIVE = re.compile(
    r"(?:^|/)(?P<stem>[A-Za-z0-9][^/#?]*?)(?P<ext>\.whl|\.tar\.gz|\.tar\.bz2|\.zip|\.tgz)"
    r"(?:[#?].*)?$"
)


def _url_name(body: str) -> str | None:
    """The project an archive requirement installs, from its file name. A wheel is
    ``name-version-...`` and its name has no hyphen; an sdist is ``name-version`` and
    the version is what follows the last hyphen (``redis-2fa-1.0.tar.gz`` is
    ``redis-2fa``). A repository URL without ``#egg=`` does not say what it holds: it
    is named as unread (``unread_requirements``), not guessed from the repository's name."""
    m = _ARCHIVE.search(body)
    if not m:
        return None
    stem = m.group("stem")
    name, sep, version = stem.partition("-") if m.group("ext") == ".whl" else stem.rpartition("-")
    if not sep or not name or not version[:1].isdigit() or not re.fullmatch(_NAME, name):
        return None
    return name


def included_files(text: str, path: str) -> list[str]:
    """Repository paths a requirements file pulls in with ``-r`` / ``-c``."""
    base = PurePosixPath(path).parent
    out: list[str] = []
    for raw in split_lines(text):
        m = _INCLUDE.match(re.sub(r"(^|\s)#.*$", "", raw).strip())
        if not m:
            continue
        target = m.group("file").strip("\"'")
        if "://" in target or target.startswith(("/", "$", "~")):
            continue
        parts: list[str] = []
        for seg in (base / target).parts:
            if seg == "..":
                if parts:
                    parts.pop()
            elif seg not in (".", "/"):
                parts.append(seg)
        out.append("/".join(parts))
    return list(dict.fromkeys(out))


def parse_requirements(text: str, path: str) -> list[DependencyRef]:
    lines = split_lines(text)
    refs: list[DependencyRef] = []
    i = 0
    while i < len(lines):
        start = i
        logical = lines[i]
        while logical.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            logical = logical.rstrip()[:-1] + " " + lines[i]
        i += 1
        body = re.sub(r"(^|\s)#.*$", "", logical).strip()
        if not body:
            continue
        if body.startswith("-"):
            # -r/-c includes, --index-url etc. are not dependencies; -e VCS with #egg is.
            opt = re.match(r"^(?:-e|--editable)(?:\s*=\s*|\s+)(?P<url>\S.*)$", body)
            url = opt.group("url").strip() if opt else ""
            m = _EGG.search(url) if opt else None
            name = m.group("name") if m else _url_name(url.split()[0]) if url else None
            if name:
                refs.append(_ref(name, "@ " + redact_secrets(url), path, start + 1, None))
            continue
        body = re.split(r"\s+--?[a-z]", body, maxsplit=1)[0]  # per-line options (--hash=...)
        parsed = parse_requirement(body)
        if parsed is None:
            m = _EGG.search(body)
            # a bare VCS URL with #egg=, else named after the repository or the archive
            name = m.group("name") if m else _url_name(body)
            if name:
                refs.append(_ref(name, "@ " + redact_secrets(body), path, start + 1, None))
            continue
        refs.append(_ref(parsed[0], parsed[1], path, start + 1, None))
    return refs


_INCLUDE = re.compile(
    r"^(?:-r|--requirement|-c|--constraint)(?:\s*=\s*|\s+|(?=\S))(?P<file>\S+)", re.M
)


def unread_requirements(text: str, path: str) -> list[str]:
    """Files a requirements file pulls in with ``-r`` / ``-c`` that are not read: the
    manifest scan takes requirement files by their name (``requirements*.txt``, ``*.in``,
    a ``requirements/`` directory), so ``-r reqs/base.pip`` names a file nobody parses
    (L-049, black-box round 5 N-5). An include the scan reads by name is not listed."""
    base = PurePosixPath(path).parent
    out: list[str] = []
    for n, raw in enumerate(split_lines(text), 1):
        body = re.sub(r"(^|\s)#.*$", "", raw).strip()
        url = re.sub(r"^(?:-e|--editable)(?:\s*=\s*|\s+)", "", body)
        if _VCS_NAME.match(url.split()[0] if url else "") and not _EGG.search(url):
            out.append(f"line {n} installs from a repository without naming the package")
        m = _INCLUDE.match(body)
        if not m:
            continue
        target = m.group("file").strip("\"'")
        if "://" in target:
            # an index or file URL can carry a password (user:pass@host): never repeat it
            out.append(f"includes {redact_secrets(target)}")
            continue
        parts: list[str] = []
        for seg in (base / target).parts:
            if seg == "..":
                if parts:
                    parts.pop()
            elif seg not in (".", "/"):
                parts.append(seg)
        resolved = "/".join(parts)
        if not matches_requirements(resolved):
            out.append(f"includes {resolved}")
    return list(dict.fromkeys(out))


def _ref(name: str, spec: str | None, path: str, line: int, scope: str | None) -> DependencyRef:
    return DependencyRef(
        ecosystem=ECOSYSTEM,
        package=name,
        version_spec=spec,
        manifest_path=path,
        line=line,
        scope=scope,
    )


# --------------------------------------------------------------------------- pyproject


def matches_pyproject(path: str) -> bool:
    return PurePosixPath(path).name == "pyproject.toml"


def _header_rx(dotted: str) -> re.Pattern[str]:
    parts = [re.escape(p) for p in dotted.split(".")]
    sep = r"\s*\.\s*"
    alt = sep.join(rf"""(?:{p}|"{p}"|'{p}')""" for p in parts)
    return re.compile(rf"^\s*\[\s*{alt}\s*\]")


def _section_bounds(lf: LineFinder, dotted: str) -> tuple[int, int | None]:
    start = lf.peek(_header_rx(dotted))
    if start is None:
        return 1, None
    nxt = lf.peek(r"^\s*\[", start + 1)
    return start, (nxt - 1) if nxt else None


def parse_pyproject(text: str, path: str) -> list[DependencyRef]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestError(f"TOML: {exc}") from None
    lf = LineFinder(strip_toml_comments(text))
    refs: list[DependencyRef] = []

    def from_list(reqs: Any, section: str, scope: str | None) -> None:
        if not isinstance(reqs, list):
            return
        lo, hi = _section_bounds(lf, section)
        for req in reqs:
            if not isinstance(req, str):
                continue  # e.g. PEP 735 {include-group = "..."}
            parsed = parse_requirement(req)
            if parsed is None:
                continue
            line = lf.find(quoted(req), lo, hi)
            refs.append(_ref(parsed[0], parsed[1], path, line, scope))

    project = data.get("project")
    if isinstance(project, dict):
        from_list(project.get("dependencies"), "project", None)
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            for extra, reqs in opt.items():
                section = "project.optional-dependencies"
                if _section_bounds(lf, section) == (1, None):
                    section = "project"
                from_list(reqs, section, f"optional:{extra}")

    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group, reqs in groups.items():
            from_list(reqs, "dependency-groups", f"group:{group}")

    build = data.get("build-system")
    if isinstance(build, dict):
        from_list(build.get("requires"), "build-system", "build")

    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        tables: list[tuple[str, Any, str | None]] = [
            ("tool.poetry.dependencies", poetry.get("dependencies"), None),
            ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies"), "dev"),
        ]
        group = poetry.get("group")
        if isinstance(group, dict):
            for g, body in group.items():
                if isinstance(body, dict):
                    tables.append(
                        (f"tool.poetry.group.{g}.dependencies", body.get("dependencies"), g)
                    )
        for section, table, scope in tables:
            if not isinstance(table, dict):
                continue
            lo, hi = _section_bounds(lf, section)
            for name, spec in table.items():
                if name.lower() == "python":
                    continue
                key = rf"""^\s*(?:{re.escape(name)}|"{re.escape(name)}"|'{re.escape(name)}')\s*="""
                own = lf.peek(_header_rx(f"{section}.{name}"))
                line = own if own is not None else lf.find(key, lo, hi)
                refs.append(_ref(name, _poetry_spec(spec), path, line, scope))
    return refs


def _poetry_spec(spec: Any) -> str | None:
    if isinstance(spec, str):
        return spec.strip() or None
    if isinstance(spec, dict):
        if isinstance(spec.get("version"), str):
            return spec["version"].strip() or None
        for k in ("git", "url", "path"):
            if isinstance(spec.get(k), str):
                # Keep the pin (rev/tag/branch) and subdirectory: different pins are
                # different dependencies, and G3 must be able to tell them apart.
                pins = [
                    f"{p}={spec[p]}"
                    for p in ("rev", "tag", "branch", "subdirectory")
                    if isinstance(spec.get(p), str) and spec[p]
                ]
                return f"@ {spec[k]}" + ("#" + "&".join(pins) if pins else "")
    if isinstance(spec, list):  # multiple-constraint form
        parts = [_poetry_spec(s) for s in spec]
        return " || ".join(p for p in parts if p) or None
    return None


def unread_pyproject(text: str, path: str) -> list[str]:
    """Dependency declarations in ``pyproject.toml`` that the parser does not read
    (L-049, black-box round 5 N-5): a ``dynamic`` dependency list (taken from another
    file or computed at build time) and the tables of tools with their own format."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return []
    out: list[str] = []
    project = data.get("project")
    dynamic = project.get("dynamic") if isinstance(project, dict) else None
    if isinstance(dynamic, list):
        for key in ("dependencies", "optional-dependencies"):
            if key in dynamic:
                out.append(f"project.{key} is dynamic (set by the build backend)")
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}

    def table(*keys: str) -> Any:
        cur: Any = tool
        for k in keys:
            cur = cur.get(k) if isinstance(cur, dict) else None
        return cur

    envs = table("hatch", "envs")
    if isinstance(envs, dict) and any(
        isinstance(e, dict) and (e.get("dependencies") or e.get("extra-dependencies"))
        for e in envs.values()
    ):
        out.append("tool.hatch.envs dependencies")
    for keys in (
        ("pdm", "dev-dependencies"),
        ("uv", "dev-dependencies"),
        ("uv", "sources"),
        ("tox",),
    ):
        if table(*keys):
            out.append("tool." + ".".join(keys))
    return out
