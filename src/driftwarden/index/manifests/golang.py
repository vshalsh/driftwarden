"""Go: ``go.mod`` ``require`` directives (single-line and block form).

``// indirect`` requirements get scope ``indirect``. The target module of a
``replace`` is what ships in place of the replaced one, so it is a dependency too
(scope ``replace``; L-050, black-box round 6 R6-8); a local path target is not.
``exclude``/``retract`` are not dependencies and are ignored.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from driftwarden.index.manifests._common import ManifestError
from driftwarden.models import DependencyRef
from driftwarden.text import split_lines

ECOSYSTEM = "go"
_REQ = re.compile(r'^\s*(?P<mod>"[^"]+"|`[^`]+`|[^\s"`]+)\s+(?P<ver>v[^\s/]+)\s*(?P<rest>.*)$')


def matches(path: str) -> bool:
    return PurePosixPath(path).name == "go.mod"


def parse(text: str, path: str) -> list[DependencyRef]:
    refs: list[DependencyRef] = []
    replaces: list[tuple[tuple[str, str | None], DependencyRef | None]] = []
    block: str | None = None
    saw_module = False
    for n, raw in enumerate(split_lines(text), 1):
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if block:
            if line.startswith(")"):
                block = None
                continue
            if block == "require":
                _add(refs, line, path, n)
            elif block == "replace":
                _add_replace(replaces, line, path, n)
            continue
        m = re.match(r"^(\w+)\s*(.*)$", line)
        if not m:
            raise ManifestError(f"go.mod line {n}: unexpected {line[:40]!r}")
        verb, rest = m.group(1), m.group(2).strip()
        if verb == "module":
            saw_module = True
        if rest.startswith("("):
            block = verb
            continue
        if verb == "require":
            _add(refs, rest, path, n)
        elif verb == "replace":
            _add_replace(replaces, rest, path, n)
    # a replacement only takes effect for a module that is required: on its own it
    # adds nothing to the build. It stands in for that requirement, so it is
    # indirect when every requirement of the replaced module is.
    direct: dict[str, bool] = {}
    for r in refs:
        direct[r.package] = direct.get(r.package, False) or r.scope != "indirect"
    versions: dict[str, set[str | None]] = {}
    for r in refs:
        versions.setdefault(r.package, set()).add(r.version_spec)
    # "replace x v1.1.0 => y" applies to that version of x only, and comes before a
    # replacement of every version of x
    exact = {
        replaced
        for (replaced, version), _ in replaces
        if version is not None and version in versions.get(replaced, ())
    }
    for (replaced, version), ref in replaces:
        if replaced not in direct or ref is None:
            continue
        # go.mod gives the least version required, and another module can raise it,
        # so a replacement the listed version does not select is neither proof that
        # its target is built in nor that it is not: weak scope
        if version is None:
            applies = replaced not in exact
        else:
            applies = version in versions[replaced]
        refs.append(ref if direct[replaced] and applies else _indirect(ref))
    if block:
        raise ManifestError(f"go.mod: unterminated {block} ( block")
    if not saw_module and not refs:
        raise ManifestError("go.mod: no module directive")
    return refs


def _add(refs: list[DependencyRef], spec: str, path: str, line: int) -> None:
    m = _REQ.match(spec)
    if not m:
        return
    mod = m.group("mod").strip('"`')
    rest = m.group("rest")
    refs.append(
        DependencyRef(
            ecosystem=ECOSYSTEM,
            package=mod,
            version_spec=m.group("ver"),
            manifest_path=path,
            line=line,
            scope="indirect" if re.search(r"//\s*indirect\b", rest) else None,
        )
    )


def _indirect(ref: DependencyRef) -> DependencyRef:
    return DependencyRef(
        ecosystem=ref.ecosystem,
        package=ref.package,
        version_spec=ref.version_spec,
        manifest_path=ref.manifest_path,
        line=ref.line,
        scope="indirect",
    )


def _add_replace(
    refs: list[tuple[tuple[str, str | None], DependencyRef | None]],
    spec: str,
    path: str,
    line: int,
) -> None:
    source, arrow, target = spec.partition("=>")
    parts = target.split("//", 1)[0].split()
    if not arrow or not parts or not source.split():
        return
    src = source.split()
    replaced = (src[0].strip('"`'), src[1] if len(src) > 1 else None)
    mod = parts[0].strip('"`')
    if mod.startswith((".", "/")) or re.match(r"^[A-Za-z]:[\\/]", mod):
        # a directory of this machine or repository, not a module: it adds no
        # dependency, but it still decides which replacement applies
        refs.append((replaced, None))
        return
    refs.append(
        (
            replaced,
            DependencyRef(
                ecosystem=ECOSYSTEM,
                package=mod,
                version_spec=parts[1] if len(parts) > 1 else None,
                manifest_path=path,
                line=line,
                scope="replace",
            ),
        )
    )
