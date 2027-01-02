"""Dependency-manifest parsers, one module per ecosystem. Deterministic, no LLM.

Each parser turns manifest text into ``DependencyRef`` records (package,
version_spec, manifest_path, line, ...). These parsers are the ground truth for
grounding check G3: ``verify_dependency()`` re-runs them on the manifest as it
was at the cited commit.

Public entry points never raise on manifest *content*: a malformed manifest
gives a ``ManifestResult`` with ``errors`` set and whatever could be read.

Known limits (accepted for v0.1.0; tracked for a later ticket):

* Lock files (``uv.lock``, ``poetry.lock``, ``Pipfile.lock``, ``package-lock.json``,
  ...) and the manifests of ecosystems without a parser (``Gemfile``, ``Cargo.toml``,
  ``composer.json``) are not parsed. :func:`unread_dependency_file` names them, and
  an absence verdict says so in its scope note (L-047).
* npm line lookup: a package in an inline section object followed by the same
  package in a later multi-line section gets the wrong *line* (package, version
  and scope stay correct). Repro: ``{"dependencies": {"react": "1"},`` on one
  line, then ``"devDependencies": {`` / ``"react": "2"`` on later lines -> the
  dependencies entry reports the devDependencies line. Fix needs object-scoped
  JSON positions.
* Maven profile-local ``<properties>`` do not override root properties for
  dependencies inside that ``<profile>``. Repro: root ``<v>1</v>``, profile
  ``<v>2</v>``, profile dependency ``<version>${v}</version>`` -> reported as
  ``1``. Fix needs profile-aware property resolution.
* go.mod quoted-version form is dropped. Repro: ``require "example.com/m"
  "v0.9.1"`` -> no dependency (the unquoted ``require example.com/m v0.9.1`` works).
* Kubernetes: an image scalar anchored earlier in the document and re-used by
  alias in a container is suppressed by the visited-set. Repro: annotation
  ``img: &image nginx:1.25`` then container ``image: *image`` -> no dependency.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from driftwarden import git
from driftwarden.index.manifests import (
    compose,
    dockerfile,
    dotnet,
    golang,
    gradle,
    kubernetes,
    maven,
    npm,
    pysetup,
    python,
    terraform,
)
from driftwarden.index.manifests._common import ManifestError, canonical_image
from driftwarden.models import WORKTREE, DependencyRef
from driftwarden.text import read_text_file

__all__ = [
    "ManifestError",
    "ManifestResult",
    "Parser",
    "PARSERS",
    "canonical_package",
    "canonical_version",
    "detect",
    "parse_manifest",
    "parse_manifest_at",
    "scan_manifests",
    "unread_dependency_file",
]

MAX_MANIFEST_BYTES = 2_000_000


@dataclass(frozen=True)
class Parser:
    kind: str  # e.g. "requirements", "pyproject", "package.json"
    matches: Callable[[str], bool]
    parse: Callable[[str, str], list[DependencyRef]]
    sniff: Callable[[str, str], bool] | None = None  # content check for generic names
    # What the manifest declares but the parser cannot read (a computed value), as
    # short phrases. It is not an error: the rest of the file is read (L-047).
    unread: Callable[[str, str], list[str]] | None = None


@dataclass
class ManifestResult:
    path: str
    kind: str | None
    refs: list[DependencyRef] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    commit: str | None = None
    unread: list[str] = field(default_factory=list)
    """Parts of the manifest that declare dependencies the parser cannot read
    (``setup.py`` with a computed ``install_requires``). Named in the scope note."""

    @property
    def ok(self) -> bool:
        return not self.errors


# Order matters: the first matching parser wins (compose before generic k8s YAML).
PARSERS: tuple[Parser, ...] = (
    Parser(
        "requirements",
        python.matches_requirements,
        python.parse_requirements,
        unread=python.unread_requirements,
    ),
    Parser(
        "pyproject",
        python.matches_pyproject,
        python.parse_pyproject,
        unread=python.unread_pyproject,
    ),
    Parser(
        "setup.cfg",
        pysetup.matches_setup_cfg,
        pysetup.parse_setup_cfg,
        unread=pysetup.unread_setup_cfg,
    ),
    Parser(
        "setup.py",
        pysetup.matches_setup_py,
        pysetup.parse_setup_py,
        unread=pysetup.unread_setup_py,
    ),
    Parser("pipfile", pysetup.matches_pipfile, pysetup.parse_pipfile),
    Parser("package.json", npm.matches, npm.parse, unread=npm.unread),
    Parser("pom", maven.matches, maven.parse),
    Parser("gradle", gradle.matches, gradle.parse),
    Parser("gradle-catalog", gradle.matches_catalog, gradle.parse_catalog),
    Parser("go.mod", golang.matches, golang.parse),
    Parser("msbuild", dotnet.matches, dotnet.parse),
    Parser("dockerfile", dockerfile.matches, dockerfile.parse, unread=dockerfile.unread),
    Parser("compose", compose.matches, compose.parse),
    Parser("terraform", terraform.matches, terraform.parse),
    Parser(
        "kubernetes",
        lambda p: kubernetes.matches(p),
        kubernetes.parse,
        sniff=lambda p, t: kubernetes.matches(p, t),
    ),
)


def detect(path: str, text: str | None = None) -> Parser | None:
    """The parser for ``path`` (repo-relative POSIX), or None if it is not a manifest.

    Parsers with a ``sniff`` (generic ``*.yaml``) also need ``text`` to decide;
    without it they are reported as candidates.
    """
    for p in PARSERS:
        if p.matches(path):
            if p.sniff is not None and text is not None and not p.sniff(path, text):
                continue
            return p
    return None


def _prepare(text: str) -> str:
    """Strip a BOM; recover mis-decoded UTF-16; reject other text containing NULs."""
    if text.startswith("﻿"):
        text = text[1:]
    if "\x00" not in text:
        return text
    body = text[2:] if text.startswith("��") else text  # UTF-16 BOM as UTF-8
    if body.count("\x00") * 2 >= len(body) - 1:
        recovered = body.replace("\x00", "")
        if "�" not in recovered:
            return recovered.removeprefix("﻿")
    raise ManifestError("undecodable manifest (binary data or an unrecognised encoding)")


def parse_manifest(path: str, text: str) -> ManifestResult:
    """Parse one manifest. Never raises on bad content.

    A leading byte-order mark is removed here, once, for every parser (line
    numbers are unaffected: the BOM sits on line 1). Text that still contains
    NULs is recovered if it is ASCII UTF-16 that was mis-decoded as UTF-8, and
    is otherwise reported as an "undecodable manifest" error, never parsed into
    a silently empty result.
    """
    try:
        clean: str | None = _prepare(text)
        problem = None
    except ManifestError as exc:
        clean, problem = None, str(exc)
    parser = detect(path, clean if clean is not None else text)
    if parser is None:
        return ManifestResult(path=path, kind=None, errors=["not a recognised manifest"])
    res = ManifestResult(path=path, kind=parser.kind)
    if clean is None:
        res.errors.append(problem or "undecodable manifest")
        return res
    text = clean
    if len(text) > MAX_MANIFEST_BYTES:
        res.errors.append(f"manifest larger than {MAX_MANIFEST_BYTES} bytes; skipped")
        return res
    try:
        res.refs = parser.parse(text, path)
        if parser.unread is not None:
            res.unread = parser.unread(text, path)
    except ManifestError as exc:
        res.errors.append(str(exc))
    except RecursionError:
        res.errors.append("manifest nested too deeply")
    except Exception as exc:  # noqa: BLE001 - a parser bug must not abort a scan
        res.errors.append(f"parser error: {type(exc).__name__}: {exc}")
    return res


def parse_manifest_at(repo: str | Path, path: str, commit: str) -> ManifestResult:
    """Parse ``path`` as it is at ``commit`` (``git show``), or in the working tree
    when ``commit`` is WORKTREE. Every returned ref carries ``commit``.

    Raises git.GitError if the file cannot be read at that commit.
    """
    if commit == WORKTREE:
        text = read_text_file(Path(git.repo_root(repo)) / path)
    else:
        text = git.show_file(repo, commit, path)
    res = parse_manifest(path, text)
    res.commit = commit
    res.refs = [r.model_copy(update={"commit": commit}) for r in res.refs]
    return res


def scan_manifests(repo: str | Path, commit: str = "HEAD") -> list[ManifestResult]:
    """Every manifest tracked at ``commit``, parsed. Commit is resolved to a full SHA."""
    root = git.repo_root(repo)
    sha = git.resolve_commit(root, commit)
    return scan_manifest_files(git.ls_tree(root, sha), lambda p: git.show_file(root, sha, p), sha)


# File names that declare or pin dependencies and have no parser here -> what to call
# them. Compared lower-case on the file name only.
_UNREAD_FILES: dict[str, str] = {
    "uv.lock": "lock file",
    "poetry.lock": "lock file",
    "pipfile.lock": "lock file",
    "pdm.lock": "lock file",
    "package-lock.json": "lock file",
    "npm-shrinkwrap.json": "lock file",
    "yarn.lock": "lock file",
    "pnpm-lock.yaml": "lock file",
    "gradle.lockfile": "lock file",
    "packages.lock.json": "lock file",
    "gemfile.lock": "lock file",
    "cargo.lock": "lock file",
    "composer.lock": "lock file",
    "environment.yml": "conda environment",
    "environment.yaml": "conda environment",
    "gemfile": "Ruby manifest",
    "cargo.toml": "Rust manifest",
    "composer.json": "PHP manifest",
    # L-049 (black-box round 5 N-5): more places that declare dependencies
    "tox.ini": "tox environments",
    # L-050 (black-box round 6 R6-8)
    "pixi.toml": "pixi manifest",
    "pixi.lock": "lock file",
    "conda.yaml": "conda environment",
    "conda.yml": "conda environment",
    "pylock.toml": "lock file",
    "deno.json": "Deno manifest",
    "deno.jsonc": "Deno manifest",
    "deno.lock": "lock file",
    "bower.json": "Bower manifest",
    "paket.dependencies": "Paket manifest",
    "paket.lock": "lock file",
    "noxfile.py": "nox sessions",
    "build.sbt": "sbt build",
    "ivy.xml": "Ivy manifest",
    "meta.yaml": "conda recipe",
    "pubspec.yaml": "Dart manifest",
    "mix.exs": "Elixir manifest",
    "package.swift": "Swift manifest",
    "podfile": "CocoaPods manifest",
}

# Generic file names count only when the content declares dependencies (checked where
# the text is at hand; without it the file is listed, fail closed).
_UNREAD_NEEDS = {
    "tox.ini": re.compile(r"^\s*deps\s*=", re.M),
    "noxfile.py": re.compile(r"\.(?:install|conda_install)\s*\("),
    "deno.json": re.compile(r'"imports"\s*:'),
    "deno.jsonc": re.compile(r'"imports"\s*:'),
    "meta.yaml": re.compile(r"^\s*requirements\s*:", re.M),
}


def unread_dependency_file(path: str, text: str | None = None) -> str | None:
    """What kind of dependency file ``path`` is when no parser reads it (a lock file,
    a manifest of an ecosystem without a parser), else None. ``text`` (when the caller
    has it) settles the generic names: a ``tox.ini`` without ``deps`` declares nothing."""
    if "node_modules/" in f"/{path}":
        return None
    name = path.rsplit("/", 1)[-1].lower()
    what = _UNREAD_FILES.get(name)
    needs = _UNREAD_NEEDS.get(name)
    if what is not None and needs is not None and text is not None and not needs.search(text):
        return None
    return what


def is_manifest_candidate(path: str) -> bool:
    """A tracked path ``scan_manifest_files`` reads: a manifest by name, not under
    ``node_modules/``."""
    return "node_modules/" not in f"/{path}" and detect(path) is not None


def scan_manifest_files(
    paths: Iterable[str], read: Callable[[str], str], sha: str
) -> list[ManifestResult]:
    """``scan_manifests`` over ``paths`` (the files tracked at commit ``sha``, in tree
    order), with ``read(path)`` giving a file's decoded text or raising git.GitError.
    A snapshot passes a reader over blobs it already holds, so the manifests cost no
    further git calls."""
    results: list[ManifestResult] = []
    for path in paths:
        if "node_modules/" in f"/{path}":
            continue  # vendored packages' own manifests are not this repo's dependencies
        parser = detect(path)
        if parser is None:
            continue
        try:
            text = read(path)
        except git.GitError as exc:
            results.append(ManifestResult(path=path, kind=parser.kind, errors=[str(exc)]))
            continue
        if parser.sniff is not None:
            # Sniff the same normalised text parse_manifest() will see (BOM etc.).
            try:
                sniffed = _prepare(text)
            except ManifestError:
                continue  # undecodable *.yaml: not identifiable as a manifest
            if not parser.sniff(path, sniffed):
                continue
        res = parse_manifest(path, text)
        res.commit = sha
        res.refs = [r.model_copy(update={"commit": sha}) for r in res.refs]
        results.append(res)
    return results


# --------------------------------------------------------------------------- comparison


def canonical_package(ecosystem: str | None, name: str) -> str:
    """Comparison key for a package name, following each ecosystem's own rules."""
    n = name.strip()
    if ecosystem == "pypi":
        return python.canonical_name(n)
    if ecosystem in ("nuget", "dotnet-sdk"):
        return n.lower()
    if ecosystem == "docker":
        return canonical_image(n)
    if ecosystem in ("terraform-provider", "terraform-module"):
        return terraform.canonical_source(n)
    return n


def canonical_version(ecosystem: str | None, spec: str | None) -> str | None:
    """Comparison key for a version spec; None and blank both mean "unversioned"."""
    if spec is None or not spec.strip():
        return None
    if ecosystem == "pypi":
        return python.canonical_spec(spec)
    if ecosystem in ("npm", "terraform", "terraform-provider", "terraform-module"):
        return re.sub(r"\s+", " ", spec.strip())
    return spec.strip()
