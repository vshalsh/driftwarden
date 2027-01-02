"""JavaScript / TypeScript: ``package.json``."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import PurePosixPath

from driftwarden.index.manifests._common import ManifestError
from driftwarden.models import DependencyRef
from driftwarden.text import split_lines

ECOSYSTEM = "npm"

SECTIONS = {
    "dependencies": None,
    "devDependencies": "dev",
    "peerDependencies": "peer",
    "optionalDependencies": "optional",
}
# A JSON object key at the start of a line: "name" :
_KEY = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*:')


# An npm alias: "npm:<package>@<range>" (the package may be scoped: npm:@scope/name@1).
_ALIAS = re.compile(r"^npm:(?P<name>(?:@[^/@\s]+/)?[^/@\s]+)(?:@.*)?$")


# A repository as the version: "github:user/repo#tag", "user/repo", a git URL. The
# package that ships is usually named after the repository (L-050, round 6 R6-8).
_REPO = re.compile(
    r"^(?:(?:github|gitlab|bitbucket):[^/\s]+/|[A-Za-z0-9_.-]+/"
    r"|(?:git\+)?(?:https?|ssh|git)://\S*/|git@[^:\s]+:\S*/)"
    r"(?P<name>[A-Za-z0-9_.-]+?)(?:\.git)?(?:#.*)?$"
)


def matches(path: str) -> bool:
    return PurePosixPath(path).name == "package.json"


def _key_lines(text: str) -> dict[str, list[int]]:
    """Decoded key -> 1-based lines where it starts a line, in file order. One pass.

    Keys are JSON-decoded, so ``"caf\\u00e9"`` and ``"café"`` index the same.
    """
    index: dict[str, list[int]] = defaultdict(list)
    for n, line in enumerate(split_lines(text), 1):
        m = _KEY.match(line)
        if not m:
            continue
        try:
            key = json.loads(f'"{m.group(1)}"')
        except json.JSONDecodeError:
            continue
        index[key].append(n)
    return index


def parse(text: str, path: str) -> list[DependencyRef]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ManifestError(f"JSON: {exc}") from None
    if not isinstance(data, dict):
        raise ManifestError("JSON: top level is not an object")
    index = _key_lines(text)
    used: set[int] = set()

    def take(key: str, lo: int) -> int:
        # Each key occurs on very few lines, so this is O(1) per lookup in practice.
        for n in index.get(key, ()):
            if n >= lo and n not in used:
                used.add(n)
                return n
        return lo  # e.g. minified JSON: fall back to the section's line

    refs: list[DependencyRef] = []
    for section, scope in SECTIONS.items():
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        lo = take(section, 1)
        for name, spec in deps.items():
            if not isinstance(name, str) or not name:
                continue
            version = (spec.strip() or None) if isinstance(spec, str) else None
            line = take(name, lo)
            refs.append(
                DependencyRef(
                    ecosystem=ECOSYSTEM,
                    package=name,
                    version_spec=version,
                    manifest_path=path,
                    line=line,
                    scope=scope,
                )
            )
            real = _ALIAS.match(version or "")
            if real and real.group("name") != name:
                # "underscore": "npm:lodash@^4" installs lodash under another name: the
                # package that ships is lodash (L-049, black-box round 5 N-5)
                refs.append(
                    DependencyRef(
                        ecosystem=ECOSYSTEM,
                        package=real.group("name"),
                        version_spec=version,
                        manifest_path=path,
                        line=line,
                        scope=scope,
                    )
                )
    return refs


def is_repository_spec(spec: str | None) -> bool:
    """``github:lodash/lodash``, a git or an archive URL: not a registry version."""
    return bool(spec and _REPO.match(spec.strip()))


def unread(text: str, path: str) -> list[str]:
    """Dependencies taken from a repository (``"u": "github:lodash/lodash"``): the
    package that ships is whatever that repository holds, which the manifest does not
    say (L-050, black-box round 6 R6-8)."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    names: list[str] = []
    for section in SECTIONS if isinstance(data, dict) else ():
        deps = data.get(section)
        for name, spec in deps.items() if isinstance(deps, dict) else ():
            if isinstance(name, str) and isinstance(spec, str) and _REPO.match(spec.strip()):
                names.append(name)
    if not names:
        return []
    shown = ", ".join(names[:3]) + (" ..." if len(names) > 3 else "")
    return [f"taken from a repository: {shown}"]
