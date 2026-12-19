"""Safety checks for the directories DriftWarden writes run output into (L-039 N3).

Run output (report files, the grounding ledger, the LLM cost log) goes to
``<repo>/.driftwarden`` by default or to ``--out``. A repository can commit a
symlink named ``.driftwarden`` (or a symlinked parent of ``--out``) that points
into its tracked tree, for example at ``src/``: following it would write report
files and a ``.gitignore`` containing ``*`` into tracked source, which also hides
the written files from ``git status``. So:

* :func:`symlink_problem` refuses an output directory reached through a symlink
  that lives inside the repository (wherever it points), or through any symlink
  that points into the repository (a symlink to the repository root itself, or to
  a directory above it, is only an alias and is allowed);
* :func:`make_self_ignored` writes the ``.gitignore`` only into a directory this
  call itself created, never into one that already existed.
"""

from __future__ import annotations

import os
from pathlib import Path

IGNORE_TEXT = "# Written by driftwarden; run output, not source.\n*\n"


def _inside(path: Path, root: Path) -> bool:
    """``path`` is strictly below ``root`` (both resolved)."""
    return root in path.parents


def symlink_problem(root: Path, target: Path) -> str | None:
    """Why run output must not be written to ``target`` for the repository at
    ``root``, or None when it is safe. Pure inspection: nothing is created."""
    try:
        rootr = Path(root).resolve()
        lexical = Path(os.path.abspath(target))
        parts = lexical.parts
        for i in range(1, len(parts) + 1):
            p = Path(*parts[:i])
            if not p.is_symlink():
                continue
            where = p.parent.resolve() / p.name
            dest = p.resolve()
            if where == rootr:
                continue  # the repository root itself is a link: an alias, not a redirect
            if _inside(where, rootr):
                return (
                    f"{p} is a symlink inside the repository (to {os.readlink(p)!r}); "
                    "run output is never written through a symlink in the repository"
                )
            if dest != rootr and _inside(dest, rootr):
                return (
                    f"{p} is a symlink into the repository ({dest}); run output is never "
                    "written into the repository's tree through a symlink"
                )
    except (OSError, RuntimeError, ValueError) as exc:  # loops, permissions: fail closed
        return f"cannot inspect {target}: {exc}"
    return None


def make_self_ignored(base: Path, *, created: bool) -> OSError | None:
    """Write ``base/.gitignore`` (``*``) when this run ``created`` ``base`` and it
    has none. Never into a directory that already existed (a committed or
    user-made directory keeps its own rules). Returns the write error, if any."""
    ignore = base / ".gitignore"
    if not created or os.path.lexists(ignore):
        return None
    try:
        ignore.write_text(IGNORE_TEXT)
    except OSError as exc:
        return exc
    return None


__all__ = ["IGNORE_TEXT", "make_self_ignored", "symlink_problem"]
