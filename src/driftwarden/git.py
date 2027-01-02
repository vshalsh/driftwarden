"""Thin subprocess wrapper around the ``git`` CLI.

No GitPython: every call is a plain ``git`` invocation so behaviour matches
what a user would see on the command line.

Scanning a repository you did not create (L-041)
------------------------------------------------
``git`` runs programs named in the repository's own ``.git/config``. That file is
never part of a clone, but it does travel inside an unpacked archive, a copied
directory or a shared checkout, and ``driftwarden scan`` used to run whatever it
named (``core.fsmonitor`` ran on the first ``git status``). Every git call here
therefore goes through :func:`git_command` and :func:`git_env`, which

* turn off ``core.fsmonitor``, hooks (``core.hooksPath``), ``log.showSignature``
  (``gpg.program``) and every ``filter.<name>`` clean / smudge / process command the
  repository's configuration defines (found by reading the config, which runs
  nothing);
* never page, never prompt, never take optional locks (so no index rewrite, and so
  no ``post-index-change`` hook);
* end after ``DRIFTWARDEN_GIT_TIMEOUT`` seconds (default 300) with a ``GitError``.

A revision or commit argument that starts with ``-`` is refused before git sees it.

Known limits: your own global and system git configuration is trusted (it is
yours). A partial clone may still fetch a missing object from its configured
remote. Disabling a filter makes a file that the filter rewrites (Git LFS, ``ident``
is unaffected) read as modified, so its ADR is taken from the working tree
(``WORKTREE`` provenance) instead of HEAD; nothing is dropped.
"""

from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from driftwarden.text import decode_text


class GitError(Exception):
    """A git command failed."""


class NotAGitRepoError(GitError):
    """The given path is not inside a git work tree."""


class GitNotFoundError(GitError):
    """The git executable is not available."""


@dataclass(frozen=True)
class LogEntry:
    sha: str
    author: str
    date: str  # ISO-8601 author date
    subject: str


DEFAULT_TIMEOUT = 300.0
"""Seconds one git call may run (``DRIFTWARDEN_GIT_TIMEOUT`` overrides; 0 = no limit)."""

# Settings that make git run a program, pinned off on every call. ``-c`` on the
# command line wins over the repository, global and system files.
_SAFE_CONFIG = (
    "core.fsmonitor=false",
    f"core.hooksPath={os.devnull}",
    "log.showSignature=false",
)
_FILTER_KEY = re.compile(r"^(filter\..+)\.(clean|smudge|process)$", re.I)


MAX_TIMEOUT = 1_000_000.0
"""Largest limit passed to the operating system, in seconds (about 11.5 days). A wait
is handed to ``poll()`` in milliseconds as a C int, so a few million seconds and more
raise OverflowError inside ``subprocess`` (L-047, black-box round 4 F-7)."""


def git_timeout() -> float | None:
    """The per-call limit in seconds, or None for no limit.

    ``DRIFTWARDEN_GIT_TIMEOUT`` read as a number: zero, a negative number, infinity
    and anything above :data:`MAX_TIMEOUT` mean no limit; text that is not a number
    (``abc``, ``nan``) or an empty value means :data:`DEFAULT_TIMEOUT`."""
    raw = os.environ.get("DRIFTWARDEN_GIT_TIMEOUT", "").strip()
    try:
        value = float(raw) if raw else DEFAULT_TIMEOUT
    except (ValueError, OverflowError):
        value = DEFAULT_TIMEOUT
    if math.isnan(value):
        value = DEFAULT_TIMEOUT
    return value if 0 < value <= MAX_TIMEOUT else None


def git_env() -> dict[str, str]:
    """The environment for every git call: no pager, no prompt, no optional locks, and
    no replacement objects.

    ``GIT_NO_REPLACE_OBJECTS`` (L-049, black-box round 5 N-9): a ``refs/replace/<sha>``
    in the scanned repository makes git hand out another object wherever ``<sha>`` is
    read. A replace ref for the HEAD commit made the scan read a clean tree and report
    HOLDING for a HEAD that holds the violation. A clone does not carry replace refs,
    an unpacked archive or a restored CI cache can. With the variable set, git reads
    the objects the commit ids actually name."""
    env = dict(os.environ)
    env.update(
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
        GIT_PAGER="cat",
        PAGER="cat",
        GIT_NO_REPLACE_OBJECTS="1",
    )
    return env


@lru_cache(maxsize=64)
def _filter_overrides(cwd: str) -> tuple[str, ...]:
    """``-c`` values that blank every filter driver command configured for ``cwd``.

    ``git config --get-regexp`` only reads configuration; it runs no filter, hook or
    monitor. Any failure (not a repository, no git) gives no overrides: the call that
    follows reports the real error."""
    try:
        proc = subprocess.run(
            [
                _git_exe(os.environ.get("PATH")),
                "config",
                "-z",
                "--name-only",
                "--get-regexp",
                r"^filter\..*",
            ],
            cwd=cwd,
            capture_output=True,
            check=False,
            env=git_env(),
            timeout=git_timeout(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return ()
    names: list[str] = []
    for key in proc.stdout.decode("utf-8", "replace").split("\0"):
        m = _FILTER_KEY.match(key.strip())
        if m and m.group(1) not in names:
            names.append(m.group(1))
    out: list[str] = []
    for name in names:
        out += [f"{name}.clean=", f"{name}.smudge=", f"{name}.process=", f"{name}.required=false"]
    return tuple(out)


@lru_cache(maxsize=8)
def _git_exe(path: str | None) -> str:
    """Where ``git`` is on ``path``, looked up once per PATH value, not once per call.

    A timeline makes thousands of calls; a search of every PATH entry on each one is
    measurable. Not found gives plain ``git``, so the call itself reports it missing."""
    return shutil.which("git", path=path) or "git"


def git_command(args: list[str], cwd: str | Path) -> list[str]:
    """``git`` with the safe configuration for ``cwd`` in front of ``args`` (module doc)."""
    cmd = [_git_exe(os.environ.get("PATH"))]
    for value in (*_SAFE_CONFIG, *_filter_overrides(str(cwd))):
        cmd += ["-c", value]
    return [*cmd, *args]


def _refuse_option(rev: str, what: str = "revision") -> None:
    """A revision is never an option: ``--output=...`` as a rev would write a file."""
    if not isinstance(rev, str) or not rev or rev.startswith("-"):
        raise GitError(f"not a {what}: {rev!r}")


def _commit_arg(rev: str) -> str:
    """``<rev>^{commit}`` for a git argument, refusing a value git would read as an option."""
    _refuse_option(rev, "commit")
    return f"{rev}^{{commit}}"


def _run(args: list[str], cwd: str | Path) -> str:
    return _run_bytes(args, cwd).decode("utf-8", "replace")


def _run_bytes(args: list[str], cwd: str | Path, stdin: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run(
            git_command(args, cwd),
            cwd=str(cwd),
            input=stdin,
            stdin=subprocess.DEVNULL if stdin is None else None,
            capture_output=True,
            check=False,
            env=git_env(),
            timeout=git_timeout(),
        )
    except FileNotFoundError as exc:
        raise GitNotFoundError("git executable not found on PATH") from exc
    except NotADirectoryError as exc:
        raise NotAGitRepoError(f"not a directory: {cwd}") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitError(
            f"git {' '.join(args[:2])} did not finish in {exc.timeout:g} s "
            "(set DRIFTWARDEN_GIT_TIMEOUT to allow more)"
        ) from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        if "not a git repository" in stderr:
            raise NotAGitRepoError(f"not a git repository: {cwd}")
        raise GitError(f"git {' '.join(args)} failed ({proc.returncode}): {stderr}")
    return proc.stdout


def _dir(path: str | Path) -> Path:
    p = Path(path)
    if not p.exists():
        raise NotAGitRepoError(f"path does not exist: {p}")
    return p if p.is_dir() else p.parent


def is_repo(path: str | Path) -> bool:
    """True if ``path`` is inside a git work tree."""
    try:
        return _run(["rev-parse", "--is-inside-work-tree"], _dir(path)).strip() == "true"
    except GitError:
        return False


def repo_root(path: str | Path) -> Path:
    """Absolute path of the work-tree root containing ``path``."""
    start = _dir(path)
    out = _run(["rev-parse", "--show-toplevel"], start).strip()
    top = Path(out).resolve()
    # ``core.worktree`` in the repository's own configuration can point git at another
    # directory: the scan would then read files that are not this repository's and
    # report on them under its name (L-050, black-box round 6 R6-6). The work tree is
    # the directory that holds ``.git``; anything else is refused.
    here = Path(start).resolve()
    for d in (here, *here.parents):
        if (d / ".git").exists():
            if d != top:
                raise GitError(
                    f"the git configuration of {d} sets another work tree ({top}, "
                    "core.worktree); refusing to scan a directory the repository "
                    "does not contain"
                )
            break
    return top


def head_sha(path: str | Path) -> str:
    """Full SHA of HEAD. Raises GitError if the repo has no commits."""
    try:
        return _run(["rev-parse", "--verify", "HEAD^{commit}"], _dir(path)).strip()
    except NotAGitRepoError:
        raise
    except GitError as exc:
        raise GitError(f"repository at {path} has no commits (HEAD is unborn)") from exc


def commit_exists(repo: str | Path, commit: str) -> bool:
    """True if ``commit`` resolves to a commit object."""
    try:
        _run(["rev-parse", "--verify", "--quiet", _commit_arg(commit)], repo)
        return True
    except NotAGitRepoError:
        raise
    except GitError:
        return False


def show_file(repo: str | Path, commit: str, path: str) -> str:
    """Contents of ``path`` (repo-relative, POSIX) at ``commit``, decoded with
    ``text.decode_text`` (UTF-8 by default; UTF-16/32 recognised)."""
    rel = Path(path).as_posix()
    _refuse_option(commit, "commit")
    return decode_text(_run_bytes(["show", "--no-textconv", f"{commit}:{rel}"], repo))


def resolve_commit(repo: str | Path, rev: str) -> str:
    """Full SHA of the commit ``rev`` names. Raises GitError if it is not a commit."""
    _refuse_option(rev)
    return _run(["rev-parse", "--verify", "--quiet", _commit_arg(rev)], repo).strip()


def ls_tree(repo: str | Path, commit: str) -> list[str]:
    """All file paths (repo-relative, POSIX) tracked at ``commit``."""
    out = _run(["ls-tree", "-r", "-z", "--name-only", _commit_arg(commit)], repo)
    return [p for p in out.split("\0") if p]


_UTC_Z = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def canonical_date(value: str) -> str:
    """The one spelling of a git UTC date: ``git log %aI`` prints UTC as ``...+00:00``
    in some git versions and ``...Z`` in others. Exactly ``YYYY-MM-DDTHH:MM:SSZ`` becomes
    ``YYYY-MM-DDTHH:MM:SS+00:00``; EVERY other value is returned byte for byte (no
    strip, no case change, no reparse), so a tampered date never normalises back to the
    true one."""
    if isinstance(value, str) and _UTC_Z.fullmatch(value):
        return value[:-1] + "+00:00"
    return value


def log(
    repo: str | Path,
    path: str | None = None,
    max_count: int | None = None,
    rev: str = "HEAD",
) -> list[LogEntry]:
    """Commits reachable from ``rev``, newest first, optionally limited to ``path``.

    Fields and records are NUL-separated (``-z``): a commit message cannot contain
    NUL, so no subject or author name can collide with the delimiters."""
    _refuse_option(rev)
    args = ["log", "-z", "--no-show-signature", "--format=%H%x00%an%x00%aI%x00%s"]
    if max_count is not None:
        args.append(f"--max-count={max_count}")
    args.append(rev)
    if path is not None:
        args += ["--", Path(path).as_posix()]
    out = _run(args, repo)
    fields = out.split("\0")
    if fields and fields[-1] in ("", "\n"):
        fields.pop()
    if len(fields) % 4:
        raise GitError(f"git log: unexpected output ({len(fields)} fields)")
    return [
        LogEntry(
            sha=fields[i],
            author=fields[i + 1],
            date=canonical_date(fields[i + 2]),
            subject=fields[i + 3],
        )
        for i in range(0, len(fields), 4)
    ]


def is_tracked_and_clean(repo: str | Path, path: str) -> bool:
    """True if ``path`` is tracked and has no staged or unstaged changes vs HEAD."""
    rel = Path(path).as_posix()
    try:
        _run(["ls-files", "--error-unmatch", "--", rel], repo)
    except NotAGitRepoError:
        raise
    except GitError:
        return False
    status = _run(["status", "--porcelain", "--", rel], repo)
    return status.strip() == ""


@dataclass(frozen=True)
class TreeEntry:
    path: str
    mode: str  # "100644", "100755", "120000" (symlink)
    sha: str
    size: int


@dataclass(frozen=True)
class TreeRecord:
    """One line of ``git ls-tree -r -l``: a blob, or a submodule (``kind`` "commit")."""

    path: str
    mode: str
    kind: str
    sha: str
    size: int | None  # None for a submodule


def tree_records(repo: str | Path, commit: str) -> list[TreeRecord]:
    """Everything tracked at ``commit``, submodules included, in one ``git ls-tree``
    call. A timeline judges thousands of commits, so callers that need the file list,
    one path's blob and the blob ids of the same commit share this listing
    (``blobs_of``, ``blob_in``) instead of asking git once for each."""
    out = _run_bytes(["ls-tree", "-r", "-z", "-l", "--full-tree", _commit_arg(commit)], repo)
    records = []
    for rec in out.decode("utf-8", "replace").split("\0"):
        if not rec:
            continue
        meta, _, path = rec.partition("\t")
        mode, kind, sha, size = meta.split()
        records.append(TreeRecord(path, mode, kind, sha, int(size) if kind == "blob" else None))
    return records


def blobs_of(records: list[TreeRecord]) -> list[TreeEntry]:
    """The blobs of a listing (submodules are not blobs and are skipped)."""
    return [
        TreeEntry(r.path, r.mode, r.sha, r.size)
        for r in records
        if r.kind == "blob" and r.size is not None
    ]


def blob_in(records: list[TreeRecord], path: str) -> str | None:
    """``blob_at`` answered from a listing of the same commit: the blob SHA of ``path``,
    or None when the path is not a file there (a directory, a symlink, a submodule)."""
    rel = Path(path).as_posix()
    for r in records:
        if r.path == rel and r.kind == "blob" and r.mode != "120000":
            return r.sha
    return None


def tree_entries(repo: str | Path, commit: str) -> list[TreeEntry]:
    """Every blob tracked at ``commit`` (submodules are not blobs and are skipped)."""
    return blobs_of(tree_records(repo, commit))


def read_objects(repo: str | Path, shas: list[str]) -> dict[str, tuple[str, bytes]]:
    """``sha -> (type, raw contents)`` of the given objects (one ``git cat-file --batch``
    call). Raises GitError when an object is missing."""
    unique = list(dict.fromkeys(shas))
    if not unique:
        return {}
    stdout = _run_bytes(["cat-file", "--batch"], repo, stdin=("\n".join(unique) + "\n").encode())
    data, pos, objects = stdout, 0, {}
    for _ in unique:
        nl = data.index(b"\n", pos)
        parts = data[pos:nl].decode("utf-8", "replace").split()
        if len(parts) != 3:
            raise GitError(f"git cat-file: unexpected header {parts!r}")
        sha, kind, size = parts
        start = nl + 1
        objects[sha] = (kind, data[start : start + int(size)])
        pos = start + int(size) + 1  # each object is followed by a newline
    return objects


def read_blobs(repo: str | Path, shas: list[str]) -> dict[str, bytes]:
    """Raw contents of the given blob objects (one ``git cat-file --batch`` call).

    The bytes are exactly what ``git show <commit>:<path>`` prints: no filters
    and no ``export-subst`` (unlike ``git archive``).
    """
    return {sha: data for sha, (_kind, data) in read_objects(repo, shas).items()}


def parents(repo: str | Path, commit: str) -> list[str]:
    """Full SHAs of ``commit``'s parents (empty for a root commit)."""
    out = _run(["rev-list", "--parents", "-n", "1", _commit_arg(commit)], repo).split()
    return out[1:]


def last_commit_touching(repo: str | Path, rev: str, path: str) -> str | None:
    """Newest commit reachable from ``rev`` that changed ``path``, or None."""
    _refuse_option(rev)
    out = _run(
        ["log", "-1", "--no-show-signature", "--format=%H", rev, "--", Path(path).as_posix()],
        repo,
    ).strip()
    return out or None


def blob_at(repo: str | Path, commit: str, path: str) -> str | None:
    """Blob SHA of ``path`` at ``commit``, or None when the path is not a file there."""
    rel = Path(path).as_posix()
    out = _run_bytes(["ls-tree", "-z", _commit_arg(commit), "--", rel], repo)
    for rec in out.decode("utf-8", "replace").split("\0"):
        meta, _, name = rec.partition("\t")
        parts = meta.split()
        if name == rel and len(parts) == 3 and parts[1] == "blob" and parts[0] != "120000":
            return parts[2]
    return None


def is_ancestor(repo: str | Path, ancestor: str, descendant: str) -> bool:
    """True if ``ancestor`` is ``descendant`` or one of its ancestors (False on any error)."""
    try:
        _refuse_option(ancestor)
        _refuse_option(descendant)
        _run(["merge-base", "--is-ancestor", ancestor, descendant], repo)
        return True
    except NotAGitRepoError:
        raise
    except GitError:
        return False


def changed_paths(repo: str | Path, base: str, head: str = "HEAD") -> list[str]:
    """Repo-relative POSIX paths a change touches: ``git diff base...head`` (from the
    merge base, as GitHub shows a PR), renames split into a delete and an add, so the old
    name is listed too. NUL-separated output, so no path is quoted or cut. Raises GitError
    when either revision is not a commit or the two share no history."""
    for rev in (base, head):
        if not rev or rev.startswith("-") or not commit_exists(repo, rev):
            raise GitError(f"not a commit in this repository: {rev!r} (fetch it first?)")
    try:
        mb = _run(["merge-base", _commit_arg(base), _commit_arg(head)], repo).strip()
    except NotAGitRepoError:
        raise
    except GitError as exc:
        raise GitError(
            f"{base!r} and {head!r} have no merge base (shallow clone? fetch more history)"
        ) from exc
    out = _run_bytes(
        ["diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", mb, _commit_arg(head)],
        repo,
    )
    paths = [p.decode("utf-8", "replace") for p in out.split(b"\0") if p]
    return sorted(dict.fromkeys(paths))


def rev_list_topo(repo: str | Path, tip: str) -> list[str]:
    """Every commit reachable from ``tip``, in topological order, ancestors first."""
    out = _run(["rev-list", "--topo-order", "--reverse", _commit_arg(tip)], repo)
    return out.split()


def shallow_boundary(repo: str | Path) -> frozenset[str]:
    """Commits whose parents are missing because the clone is shallow (the contents of
    ``.git/shallow``); empty for a complete repository."""
    if _run(["rev-parse", "--is-shallow-repository"], repo).strip() != "true":
        return frozenset()
    rel = _run(["rev-parse", "--git-path", "shallow"], repo).strip()
    p = Path(rel) if Path(rel).is_absolute() else Path(repo) / rel
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return frozenset()
    lines = text.split("\n")  # git's format; not splitlines() (L-028 D2 audit)
    return frozenset(line.strip() for line in lines if line.strip())


def list_dir(repo: str | Path, commit: str, directory: str) -> list[str]:
    """Repo-relative paths of the blobs directly inside ``directory`` ("" = root) at
    ``commit`` (not recursive)."""
    args = ["ls-tree", "-z", _commit_arg(commit)]
    if directory:
        args += ["--", directory.rstrip("/") + "/"]
    out = _run_bytes(args, repo).decode("utf-8", "replace")
    paths = []
    for rec in out.split("\0"):
        meta, _, name = rec.partition("\t")
        parts = meta.split()
        if len(parts) == 3 and parts[1] == "blob":
            paths.append(name)
    return paths


def commit_time(repo: str | Path, commit: str) -> int:
    """Committer timestamp (Unix seconds) of ``commit``."""
    return int(_run(["show", "-s", "--format=%ct", _commit_arg(commit)], repo).strip())


def is_clean(repo: str | Path) -> bool:
    """True if no tracked file has staged or unstaged changes (untracked files ignored)."""
    return _run(["status", "--porcelain", "--untracked-files=no"], repo).strip() == ""
