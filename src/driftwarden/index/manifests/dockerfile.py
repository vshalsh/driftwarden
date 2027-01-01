"""Dockerfile / Containerfile base images.

Reports every ``FROM`` image (scope ``base``), plus ``COPY --from=<image>``
(scope ``copy-from``) and ``RUN --mount=...,from=<image>`` (scope
``mount-from``) when they name an image rather than a build stage. Only the
instruction's leading ``--`` options are read, never shell arguments. Each is an
ecosystem ``docker`` dependency: package = image name (registry and path
included), version_spec = tag and/or digest. ``ARG`` defaults declared before
the first ``FROM`` are substituted; references to earlier stages and
``scratch`` are skipped.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from driftwarden.index.manifests._common import split_image
from driftwarden.models import DependencyRef
from driftwarden.text import split_lines

ECOSYSTEM = "docker"
_VAR = re.compile(r"\$(?:\{(?P<b>\w+)(?::?[-+](?P<d>[^}]*))?\}|(?P<n>\w+))")


def matches(path: str) -> bool:
    name = PurePosixPath(path).name
    low = name.lower()
    return (
        low in ("dockerfile", "containerfile")
        or low.startswith(("dockerfile.", "containerfile."))
        or low.endswith((".dockerfile", ".containerfile"))
    )


# BuildKit heredoc marker: <<EOF, <<-EOF, <<"EOF", <<'EOF' (word delimiter only).
_HEREDOC = re.compile(r"""<<(?P<dash>-?)(?P<q>["']?)(?P<word>[A-Za-z_][A-Za-z0-9_]*)(?P=q)""")


def _heredoc_markers(inst: str) -> list[tuple[str, bool]]:
    """(delimiter, strip-tabs) for each real heredoc opened by ``inst``.

    ``<<`` only opens a heredoc outside single/double quotes and outside shell
    arithmetic ``$(( ... ))``; ``RUN echo "<<EOF"`` and ``$((1<<EOF))`` do not.
    """
    found: list[tuple[str, bool]] = []
    quote = ""
    arith = 0
    i, n = 0, len(inst)
    while i < n:
        ch = inst[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if inst.startswith("$((", i):
            arith += 1
            i += 3
            continue
        if arith:
            if inst.startswith("))", i):
                arith -= 1
                i += 2
                continue
            i += 1
            continue
        if inst.startswith("<<", i):
            m = _HEREDOC.match(inst, i)
            if m:
                found.append((m.group("word"), bool(m.group("dash"))))
                i = m.end()
                continue
            i += 2
            continue
        if ch in "\"'":
            quote = ch
        i += 1
    return found


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash continuations; returns (first line number, joined text).

    Heredoc bodies (``COPY <<EOF /x`` ... ``EOF``, ``RUN <<-"END"`` ...) are
    payload of the enclosing instruction and are consumed, never parsed as
    instructions. An unterminated heredoc consumes the rest of the file.
    """
    lines = split_lines(text)
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    start = 0
    i = 0
    while i < len(lines):
        n, stripped = i + 1, lines[i].strip()
        i += 1
        if not buf:
            start = n
            if not stripped or stripped.startswith("#"):
                continue
        elif stripped.startswith("#"):
            continue  # comment lines inside a continuation are dropped
        if stripped.endswith("\\"):
            buf.append(stripped[:-1])
            continue
        buf.append(stripped)
        inst = " ".join(buf)
        out.append((start, inst))
        buf = []
        # Skip the bodies of every heredoc opened by this instruction, in order.
        for word, dash in _heredoc_markers(inst):
            while i < len(lines):
                body = lines[i].lstrip("\t") if dash else lines[i]
                i += 1
                if body.rstrip("\r") == word:
                    break
    if buf:
        out.append((start, " ".join(buf)))
    return out


def _subst(value: str, args: dict[str, str]) -> str:
    def rep(m: re.Match[str]) -> str:
        name = m.group("b") or m.group("n")
        if name in args:
            return args[name]
        if m.group("d") is not None:
            return m.group("d")
        return m.group(0)

    return _VAR.sub(rep, value)


def parse(text: str, path: str) -> list[DependencyRef]:
    refs: list[DependencyRef] = []
    args: dict[str, str] = {}
    stages: set[str] = set()
    seen_from = False
    for line, inst in _logical_lines(text):
        parts = inst.split()
        if not parts:
            continue  # a lone continuation backslash
        verb = parts[0].upper()
        words = parts[1:]
        if verb == "ARG" and not seen_from:
            for w in words:
                k, eq, v = w.partition("=")
                if eq:
                    args[k] = v.strip("\"'")
        elif verb == "FROM":
            seen_from = True
            words = [w for w in words if not w.startswith("--")]
            if not words:
                continue
            _add(refs, _subst(words[0], args), path, line, "base", stages)
            if len(words) >= 3 and words[1].upper() == "AS":
                stages.add(words[2].lower())
        elif verb in ("COPY", "RUN"):
            # Only the instruction's own leading --options; anything after the first
            # non-option word is a path or shell text (``RUN echo --from=x``).
            for w in words:
                if not w.startswith("--"):
                    break
                key, _, value = w[2:].partition("=")
                if verb == "COPY" and key == "from" and value:
                    _add(refs, _subst(value, args), path, line, "copy-from", stages)
                elif verb == "RUN" and key == "mount":
                    src = _mount_from(value)
                    if src:
                        _add(refs, _subst(src, args), path, line, "mount-from", stages)
    return refs


def _mount_from(spec: str) -> str | None:
    """``from=`` of a ``RUN --mount=type=...,from=...,target=...`` spec."""
    for part in spec.split(","):
        k, _, v = part.partition("=")
        if k.strip().lower() == "from" and v.strip():
            return v.strip()
    return None


def _add(
    refs: list[DependencyRef], image: str, path: str, line: int, scope: str, stages: set[str]
) -> None:
    if image.lower() == "scratch" or image.lower() in stages or image.isdigit():
        return
    name, version = split_image(image)
    if not name or "$" in name:
        return  # unresolved build argument: not a concrete image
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


# Package managers a RUN line can call. What they install is declared in shell text,
# which is not parsed into dependencies (quoting, variables, ``&&`` chains): the
# scope note names the lines instead (L-049, black-box round 5 N-5).
_PIP_VALUE_OPTS = frozenset(
    """-r --requirement -c --constraint -e --editable -i --index-url --extra-index-url -f
    --find-links -t --target --prefix --root --python-version --platform --cache-dir
    --trusted-host --src --upgrade-strategy --progress-bar""".split()
)
_PIP = re.compile(
    r"(?:\bpip[\d.]*|\bpipx|\buv\s+pip|\bpython[\d.]*\s+-m\s+pip)\s+install\b(?P<args>[^;&|]*)"
)
_OTHER_INSTALL = re.compile(
    r"\b(?:npm|pnpm)\s+(?:install|i|add)\s+(?:-\S+\s+)*[@\w]"
    r"|\byarn\s+(?:global\s+)?add\s+\S"
    r"|\bgo\s+(?:install|get)\s+(?:-\S+\s+)*[\w.-]+\.[a-z]+/"
    r"|\b(?:gem|cargo)\s+install\s+\S|\bpoetry\s+add\s+\S|\buv\s+add\s+\S"
    r"|\bapt(?:-get)?\s+(?:-\S+\s+)*install\s+\S|\bapk\s+(?:-\S+\s+)*add\s+\S"
    r"|\b(?:yum|dnf|microdnf)\s+(?:-\S+\s+)*install\s+\S"
)


def _pip_installs_named(args: str) -> bool:
    """A ``pip install`` argument list names a package (not only ``-r file``, ``.``, a
    path or a wheel, which the manifests already cover or which are local code)."""
    words = args.split()
    i = 0
    while i < len(words):
        w = words[i].strip("\"'")
        i += 1
        if w.startswith("-"):
            if w in _PIP_VALUE_OPTS:
                i += 1
            continue
        if w in (".", "..") or w.startswith(("./", "../", "/", ".[")) or w.endswith(".whl"):
            continue
        return True
    return False


def unread(text: str, path: str) -> list[str]:
    """Packages installed by ``RUN`` lines (``pip install requests``, ``npm install x``,
    ``apt-get install redis-server``): declared in shell text, not parsed."""
    lines: list[int] = []
    heredoc = False
    for line, inst in _logical_lines(text):
        parts = inst.split(None, 1)
        if len(parts) < 2 or parts[0].upper() != "RUN":
            continue
        body = parts[1]
        if _heredoc_markers(inst):
            heredoc = True
        if _OTHER_INSTALL.search(body) or any(
            _pip_installs_named(m.group("args")) for m in _PIP.finditer(body)
        ):
            lines.append(line)
    out: list[str] = []
    if lines:
        shown = ", ".join(map(str, lines[:5])) + (" ..." if len(lines) > 5 else "")
        out.append(f"packages installed in RUN line(s) {shown}")
    if heredoc:
        out.append("a RUN script (heredoc)")
    return out
