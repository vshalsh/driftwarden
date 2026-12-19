"""L-038 (black-box S1-2): secret-like text in evidence is redacted at capture
(``Provenance.quote`` / ``DependencyRef.version_spec``), every output inherits
it, and the G1/G2 verifier compares the same redacted form.

All "secrets" here are obviously fake shapes (FAKE/EXAMPLE filler), built so the
test file itself does not look like a leaked credential to scanners.
"""

from __future__ import annotations

import json
import random
import socket
import string
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import git
from driftwarden.cli import app
from driftwarden.grounding.verify import verify_dependency, verify_source_quote
from driftwarden.index.manifests import parse_manifest
from driftwarden.models import DependencyRef, Provenance
from driftwarden.redact import MARKER_PREFIX, redact_secrets

runner = CliRunner()

# Fake secrets, assembled from parts.
GH = "ghp_" + "FAKExyz0123456789abcdefghijklmnop"
GH_PAT = "github_pat_" + "FAKE0123456789abcdefghij_klmnop"
AWS_ID = "AKIA" + "FAKEFAKEFAKE1234"
AWS_SECRET = "FAKEfakeFAKEfake/EXAMPLE+EXAMPLEexample0"  # 40 chars
SLACK = "xoxb-" + "000000000000-FAKEfakeFAKE"
STRIPE = "sk_live_" + "FAKEFAKEFAKEFAKE1234"
GOOGLE = "AIza" + "FAKE_FAKE-FAKEFAKEFAKEFAKEFAKEFAKE1"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiJGQUtFIn0" + ".FAKEsignatureFAKEsig"
PEM_BEGIN = "-----BEGIN RSA " + "PRIVATE KEY-----"
PEM_END = "-----END RSA " + "PRIVATE KEY-----"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


# --------------------------------------------------------------------------- shapes


@pytest.mark.parametrize(
    ("text", "secret", "kind"),
    [
        (f'TOKEN = "{GH}"', GH, "github-token"),
        (f"GH={GH_PAT}", GH_PAT, "github-token"),
        (f'AWS_KEY = "{AWS_ID}"', AWS_ID, "aws-access-key-id"),
        (f'aws_secret_access_key = "{AWS_SECRET}"', AWS_SECRET, "aws-secret-key"),
        (f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}", AWS_SECRET, "aws-secret-key"),
        (f'slack = "{SLACK}"', SLACK, "slack-token"),
        (f"stripe.key({STRIPE})", STRIPE, "stripe-key"),
        (f"maps({GOOGLE!r})", GOOGLE, "google-api-key"),
        (f"Authorization: Bearer {JWT}", JWT, "jwt"),
        (f'KEY = "{PEM_BEGIN}\\nMIIEfake\\n{PEM_END}"', "MIIEfake", "private-key"),
        ("pip install git+https://bob:FakePass99@example.invalid/r.git", "FakePass99", "url-cred"),
        ('DB_PASSWORD = "fake-pass-1234"', "fake-pass-1234", "secret"),
        ("clientSecret: 'fakefakefake'", "fakefakefake", "secret"),
        ('"api_key": "fake0123456789"', "fake0123456789", "secret"),
        ("API_KEY=FAKEfake0123456789", "FAKEfake0123456789", "secret"),
    ],
)
def test_shape_is_redacted_with_visible_marker(text, secret, kind):
    out = redact_secrets(text)
    assert secret not in out
    assert f"{MARKER_PREFIX}{kind}" in out


def test_pem_block_over_lines_keeps_line_count():
    text = f"x = 1\n{PEM_BEGIN}\nMIIEfakeFAKEbody\nQUJDfake\n{PEM_END}\nimport os"
    out = redact_secrets(text)
    assert out.count("\n") == text.count("\n")
    assert "MIIEfake" not in out and "QUJDfake" not in out
    assert out.split("\n")[0] == "x = 1" and out.split("\n")[-1] == "import os"


@pytest.mark.parametrize(
    "text",
    [
        "import requests",
        "from google.cloud import storage",
        '"next-auth": "^4.24.11"',
        '"jsonwebtoken": "^9.0.2"',
        "requests==2.31.0",
        'password: "short"',
        'api_key = os.environ.get("API_KEY")',
        "token = get_token()",
        "author = 'Jane Doe'",
        "AKIA is a prefix",
        "",
    ],
)
def test_ordinary_text_is_untouched(text):
    assert redact_secrets(text) == text


# --------------------------------------------------------------------------- properties

_ALPHABET = string.ascii_letters + string.digits + "_-=:\"' \t./+@\n[]"
_SEEDS = [GH, AWS_ID, AWS_SECRET, SLACK, STRIPE, GOOGLE, JWT, PEM_BEGIN, PEM_END, "password"]


def _random_texts(n: int, seed: int = 38):
    rng = random.Random(seed)
    for _ in range(n):
        parts = []
        for _ in range(rng.randint(1, 8)):
            if rng.random() < 0.4:
                parts.append(rng.choice(_SEEDS))
            else:
                parts.append("".join(rng.choice(_ALPHABET) for _ in range(rng.randint(0, 30))))
        yield "".join(parts)


def test_property_idempotent_and_keeps_lines_and_bounded_growth():
    for text in _random_texts(3000):
        once = redact_secrets(text)
        assert redact_secrets(once) == once, text
        assert once.count("\n") == text.count("\n"), text
        # A marker replaces at least a few characters; growth is linear-bounded.
        assert len(once) <= 2 * len(text) + 32 * (text.count("\n") + 1), text


@pytest.mark.parametrize(
    "unit",
    [
        "a",
        "ghp_",
        "eyJ",
        "eyJa.",
        "AKIA",
        "password=",
        'password="',
        "token: ",
        "a://b:",
        "x" * 63 + "=",
        "-----BEGIN RSA PRIVATE KEY-----",
        "hooks.slack.com/services/",
        "Aa1+",  # base64 key-body shape (conservative line rule)
        "Aa1/=",
        "-----BEGIN RSA PRIVATE KEY-----x-----END RSA PRIVATE KEY-----",
        " ",
        "_",
    ],
)
def test_linear_time_on_100kb_single_line(unit):
    """CPU time grows about linearly: 10x the input must not cost ~100x (no ReDoS)."""

    def cost(size: int) -> float:
        text = (unit * (size // len(unit) + 1))[:size]
        best = float("inf")
        for _ in range(3):
            t0 = time.process_time()
            redact_secrets(text)
            best = min(best, time.process_time() - t0)
        return best

    small, big = cost(10_000), cost(100_000)
    # Linear would be ~10x; quadratic ~100x. Allow noise, and ignore sub-ms runs.
    assert big < max(small, 0.002) * 30, (unit, small, big)
    assert big < 2.0, (unit, big)


# --------------------------------------------------------------------------- model choke point


def test_provenance_quote_and_dependency_spec_are_redacted_on_build_and_load():
    p = Provenance(path="a.py", line_start=1, line_end=1, commit="WORKTREE", quote=f'T="{GH}"')
    assert GH not in p.quote and "[REDACTED:github-token]" in p.quote
    raw = json.loads(p.model_dump_json())
    raw["quote"] = f'T="{GH}"'  # a saved report from before L-038 is redacted on load
    assert GH not in Provenance.model_validate(raw).quote
    d = DependencyRef(
        package="x", version_spec="git+https://u:FakePass99@example.invalid/x.git",
        manifest_path="package.json",
    )  # fmt: skip
    assert "FakePass99" not in (d.version_spec or "")


# --------------------------------------------------------------------------- G2 consistency


def _repo(tmp_path: Path, files: dict[str, str]) -> tuple[Path, str]:
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "commit.gpgsign", "false")
    git(repo, "config", "core.autocrlf", "false")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "c")
    return repo, git(repo, "rev-parse", "HEAD").strip()


LINE = f'import requests; TOKEN = "{GH}"; AWS_KEY = "{AWS_ID}"'


def test_redacted_snippet_verifies_and_forgery_does_not(tmp_path):
    repo, sha = _repo(tmp_path, {"src/app.py": f"x = 1\n{LINE}\ny = 2\n"})

    def check(quote: str, a: int = 2, b: int = 2) -> str:
        prov = Provenance(path="src/app.py", line_start=a, line_end=b, commit=sha, quote=quote)
        return verify_source_quote(repo, prov, check_id="G2").status

    redacted = redact_secrets(LINE)
    assert GH not in redacted
    assert check(redacted) == "VERIFIED"  # the stored form verifies
    assert check(LINE) == "VERIFIED"  # the raw line is redacted on build, same result
    assert check("import requests") == "VERIFIED"  # substring of the line
    assert check("x = 1\n" + redacted, 1, 2) == "VERIFIED"  # multi-line range
    # Forgeries stay MISMATCH.
    assert check(redacted.replace("requests", "pymongo")) == "MISMATCH"
    assert check('TOKEN = "[REDACTED:github-token]"', 1, 1) == "MISMATCH"  # wrong line
    assert check('x = "[REDACTED:github-token]"', 2, 2) == "MISMATCH"
    res = verify_source_quote(
        repo,
        Provenance(path="src/app.py", line_start=1, line_end=1, commit=sha, quote=redacted),
        check_id="G2",
    )
    assert res.status == "MISMATCH" and "found at lines 2-2" in res.reason
    assert GH not in res.reason


def test_pem_block_snippet_verifies(tmp_path):
    body = f"{PEM_BEGIN}\nMIIEfakeFAKEbody\n{PEM_END}\n"
    repo, sha = _repo(tmp_path, {"k.py": 'K = """\n' + body + '"""\n'})
    lines = ('K = """\n' + body).split("\n")[:4]
    quote = redact_secrets("\n".join(lines))
    assert "MIIEfake" not in quote
    prov = Provenance(path="k.py", line_start=1, line_end=4, commit=sha, quote=quote)
    assert verify_source_quote(repo, prov, check_id="G2").status == "VERIFIED"


def test_g3_dependency_with_url_credentials_verifies_redacted(tmp_path):
    spec_line = "foo @ git+https://bob:FakePass99@example.invalid/o/r.git\n"
    repo, sha = _repo(tmp_path, {"requirements.txt": spec_line})
    (ref,) = parse_manifest("requirements.txt", spec_line).refs
    assert "FakePass99" not in (ref.version_spec or "")
    dep = ref.model_copy(update={"commit": sha})
    assert verify_dependency(repo, dep).status == "VERIFIED"
    forged = dep.model_copy(update={"version_spec": "@ git+https://example.invalid/other.git"})
    assert verify_dependency(repo, forged).status == "MISMATCH"


# --------------------------------------------------------------------------- end to end


def test_scan_outputs_never_contain_the_secret(tmp_path):
    repo, _ = _repo(
        tmp_path,
        {
            "docs/adr/0001-no-requests.md": (
                "# 1. No requests\n\nStatus: Accepted\n\n## Decision\n\nWe will not use requests.\n"
            ),
            "src/app.py": LINE + "\n",
        },
    )
    out = tmp_path / "out"
    res = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--mode",
            "offline",
            "--format",
            "json,md,html,sarif",
            "--out",
            str(out),
        ],
    )
    assert res.exit_code == 1, res.output  # the violation is still reported
    assert GH not in res.output and AWS_ID not in res.output
    comment = tmp_path / "c.md"
    res2 = runner.invoke(app, ["pr-comment", str(out / "driftwarden.json"), "--out", str(comment)])
    assert res2.exit_code == 0, res2.output
    files = [p for p in out.rglob("*") if p.is_file()] + [comment]
    assert any(p.suffix == ".jsonl" for p in files)  # the ledger is covered
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        assert GH not in text and AWS_ID not in text, p
    report = json.loads((out / "driftwarden.json").read_text(encoding="utf-8"))
    dumped = json.dumps(report)
    assert "[REDACTED:github-token]" in dumped
    # The redacted evidence is VERIFIED in the ledger (G2), not Could-not-verify.
    ledger = "".join(p.read_text() for p in files if p.suffix == ".jsonl")
    g2 = [json.loads(x) for x in ledger.splitlines() if '"G2"' in x]
    assert g2 and all(r["status"] == "VERIFIED" for r in g2)
    # report re-gates the saved JSON: still a violation.
    res3 = runner.invoke(
        app,
        ["report", str(out / "driftwarden.json"), "--format", "md", "--out", str(tmp_path / "o2")],
    )
    assert res3.exit_code == 0, res3.output
    md = (tmp_path / "o2" / "driftwarden.md").read_text(encoding="utf-8")
    assert "REDACTED:github-token" in md and GH not in md


# --------------------------------------------------------------------------- LLM path


def test_model_citation_and_prompt_never_carry_the_secret():
    """A model citation is merged with model_copy (no validation): it is redacted
    explicitly, and the prompt (snippets + context lines) is built from redacted text."""
    from driftwarden.judge.evidence import EvidenceSet
    from driftwarden.judge.judge import build_prompt, llm_verdict
    from driftwarden.models import Claim, Evidence

    sha = "a" * 40
    adr = Provenance(
        path="docs/adr/0001.md", line_start=7, line_end=7, commit=sha,
        quote="We will not use requests.",
    )  # fmt: skip
    claim = Claim(
        id="ADR-0001.c1", kind="forbid", subject="requests", rule={"forbid": ["requests"]},
        source=adr, decision_id="ADR-0001",
    )  # fmt: skip
    ev = Evidence(
        id="e1", kind="import", relation="forbidden",
        ref=Provenance(path="src/app.py", line_start=1, line_end=1, commit=sha, quote=LINE),
    )  # fmt: skip
    es = EvidenceSet(claim_id=claim.id, commit=sha, candidates=[ev])
    prompt = build_prompt(claim, es)
    assert GH not in prompt and "[REDACTED:github-token]" in prompt
    reply = {
        "status": "VIOLATED",
        "rationale": "uses requests",
        "citations": [
            {"evidence_id": "e1", "line_start": 1, "line_end": 1, "quote": LINE},
            {"evidence_id": "e9", "line_start": 1, "line_end": 1, "quote": LINE},
        ],
    }
    pre, problems = llm_verdict(claim, es, reply)
    assert pre.evidence and all(GH not in e.ref.quote for e in pre.evidence)
    assert pre.checks and all(GH not in (r.provenance.quote or "") for r in pre.checks)
    assert all(GH not in p for p in problems)


# --------------------------------------------------------------------------- Codex round 1

PEM_BODY = [
    "MIIEowIBAAKCAQEAfakeFAKEfake0123456789abcdefFAKEfakeFAKE0123456789ab",
    "FAKEfakeFAKE9876543210zyxwvuFAKEfakeFAKE9876543210zyxwvuFAKEfakeAB==",
]


def test_terraform_module_source_credentials_never_reach_any_output(tmp_path):
    """P1: a module source with user:password is stored as DependencyRef.package and
    copied into evidence detail and G3 reasons; it must be redacted everywhere while
    the finding still matches the catalog and stays VERIFIED."""
    repo, _ = _repo(
        tmp_path,
        {
            "docs/adr/0001-no-mongo.md": (
                "# 1. No MongoDB\n\nStatus: Accepted\n\n## Decision\n\nWe will not use MongoDB.\n"
            ),
            "infra/main.tf": (
                'module "atlas" {\n'
                '  source = "git::https://bob:FakePass99@example.invalid/mongodb/mongodbatlas"\n'
                "}\n"
            ),
        },
    )
    out = tmp_path / "out"
    res = runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--format", "json,md,html,sarif",
              "--out", str(out)],
    )  # fmt: skip
    assert res.exit_code == 1, res.output  # still VIOLATED
    assert "FakePass99" not in res.output
    files = [p for p in out.rglob("*") if p.is_file()]
    for p in files:
        assert "FakePass99" not in p.read_text(encoding="utf-8", errors="replace"), p
    report = json.loads((out / "driftwarden.json").read_text(encoding="utf-8"))
    dumped = json.dumps(report)
    assert "[REDACTED:url-credentials]@example.invalid/mongodb/mongodbatlas" in dumped
    ledger = [
        json.loads(x)
        for p in files
        if p.suffix == ".jsonl"
        for x in p.read_text(encoding="utf-8").splitlines()
    ]
    g3 = [r for r in ledger if r.get("check_id") == "G3"]
    assert g3 and all(r["status"] == "VERIFIED" for r in g3)
    assert all(r["status"] == "VERIFIED" for r in ledger if r.get("check_id") in ("G1", "G2"))


def test_g3_package_with_credentials_verifies_redacted_and_forgery_fails(tmp_path):
    tf = 'module "m" {\n  source = "git::https://bob:FakePass99@example.invalid/org/mod"\n}\n'
    repo, sha = _repo(tmp_path, {"main.tf": tf})
    (ref,) = parse_manifest("main.tf", tf).refs
    assert "FakePass99" not in ref.package
    dep = ref.model_copy(update={"commit": sha})
    assert verify_dependency(repo, dep).status == "VERIFIED"
    forged = dep.model_copy(
        update={"package": "git::https://[REDACTED:url-credentials]@example.invalid/org/other"}
    )
    res = verify_dependency(repo, forged)
    assert res.status == "MISMATCH" and "FakePass99" not in res.reason


def test_window_starting_inside_a_pem_body_is_redacted():
    """A snippet or context window with no BEGIN line of its own: base64 key-body
    lines are still replaced (conservative fallback)."""
    window = "\n".join([*PEM_BODY, PEM_END, "import requests"])
    out = redact_secrets(window)
    assert all(b not in out for b in PEM_BODY)
    assert out.split("\n")[-1] == "import requests"
    assert out.count("\n") == window.count("\n")
    assert redact_secrets(out) == out


def test_llm_prompt_context_never_carries_pem_body(tmp_path):
    """P1: the 3-line context window before ``import requests`` starts inside the
    PEM body; the whole file is redacted before the window is cut."""
    from driftwarden.judge.evidence import EvidenceSet, load_snapshot
    from driftwarden.judge.judge import build_prompt
    from driftwarden.models import Claim, Evidence

    body = ["K = '''", PEM_BEGIN, *PEM_BODY, *PEM_BODY, PEM_END, "'''", "import requests"]
    repo, sha = _repo(tmp_path, {"src/app.py": "\n".join(body) + "\n"})
    n = len(body)
    snap = load_snapshot(repo, sha)
    adr = Provenance(path="docs/adr/0001.md", line_start=1, line_end=1, commit=sha, quote="x")
    claim = Claim(
        id="ADR-0001.c1", kind="forbid", subject="requests", rule={"forbid": ["requests"]},
        source=adr, decision_id="ADR-0001",
    )  # fmt: skip
    ev = Evidence(
        id="e1", kind="import", relation="forbidden",
        ref=Provenance(path="src/app.py", line_start=n, line_end=n, commit=sha,
                       quote="import requests"),
    )  # fmt: skip
    prompt = build_prompt(claim, EvidenceSet(claim_id=claim.id, commit=sha, candidates=[ev]), snap)
    assert '"context"' in prompt and "import requests" in prompt
    for b in PEM_BODY:
        assert b not in prompt and b[:20] not in prompt


@pytest.mark.parametrize("blocks", [1000, 5000])
def test_many_inline_pem_blocks_do_not_recurse(blocks):
    """P2: concatenated one-line PEM blocks used to recurse once per block."""
    unit = f'K="{PEM_BEGIN}\\nMIIEfake\\n{PEM_END}"; '
    out = redact_secrets(unit * blocks)
    assert "MIIEfake" not in out and out.count("[REDACTED:private-key]") == blocks
    assert redact_secrets(out) == out


def test_inline_pem_blocks_scale_linearly():
    unit = f'K="{PEM_BEGIN}\\nMIIEfake\\n{PEM_END}"; '

    def cost(n: int) -> float:
        text = unit * n
        best = float("inf")
        for _ in range(3):
            t0 = time.process_time()
            redact_secrets(text)
            best = min(best, time.process_time() - t0)
        return best

    small, big = cost(300), cost(3000)
    assert big < max(small, 0.002) * 30, (small, big)


def test_redaction_never_raises(monkeypatch):
    import driftwarden.redact as r

    def boom(_text):
        raise RecursionError("simulated")

    monkeypatch.setattr(r, "_redact", boom)
    text = f'T = "{GH}"\n\nimport requests'
    out = r.redact_secrets(text)
    assert GH not in out and "import requests" not in out
    assert out.count("\n") == text.count("\n")
    assert out.split("\n")[0] == "[REDACTED:unredactable]"


# --------------------------------------------------------------------------- Codex round 2

_FIXTURE_SECRETS = [
    GH,
    GH_PAT,
    AWS_ID,
    AWS_SECRET,
    SLACK,
    STRIPE,
    GOOGLE,
    JWT,
    "FakeSecretValue0123456789",
    "FakePass99xyz",
]


def _combos():
    """Secrets in every container: URL user and password, quoted and bare
    assignments, PEM bodies, and side by side. (In a URL a raw '/' ends the
    authority, so secrets holding one only go where a URL allows them.)"""
    url_safe = [x for x in _FIXTURE_SECRETS if "/" not in x]
    for a in _FIXTURE_SECRETS:
        if a in url_safe:
            yield f"https://{a}:FakeSecretValue0123456789@example.invalid/foo", [a]
            yield f"https://bob:{a}@example.invalid/foo", [a]
            yield f"https://{a}:{a}@example.invalid/x", [a]
        yield f'password = "{a}"', [a]
        yield f"API_TOKEN={a}", [a]
        yield f'secret: "{a}:FakePass99xyz"', [a, "FakePass99xyz"]
        yield f"{PEM_BEGIN}\\n{a}\\n{PEM_END}", [a]
        yield f"{PEM_BEGIN}\n{a}\n{PEM_END}", [a]
        for b in url_safe:
            if a in url_safe:
                yield f"git::https://{a}:{b}@example.invalid/m", [a, b]
            yield f'token = "{a}"; url = "https://u:{b}@h.invalid/"', [a, b]


def test_property_no_fixture_secret_survives_any_container():
    n = 0
    for text, secrets in _combos():
        once = redact_secrets(text)
        for s in secrets:
            assert s not in once, (text, once)
        assert redact_secrets(once) == once, (text, once)
        n += 1
    assert n > 200


def test_url_credentials_made_of_token_shapes_are_fully_redacted():
    text = f"https://{AWS_ID}:FakeSecretValue0123456789@example.invalid/foo"
    out = redact_secrets(text)
    assert out == "https://[REDACTED:url-credentials]@example.invalid/foo"


def test_timeline_subject_with_secrets_stays_verified_and_redacted(tmp_path):
    """P2: the commit subject is redacted where it is stored (sanitise_subject) and
    in the G4 (d) row; report/regate re-derives the row with the same helper."""
    repo = tmp_path / "r"
    (repo / "docs" / "adr").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "docs" / "adr" / "0001-no-requests.md").write_text(
        "# 1. No requests\n\nStatus: Accepted\n\n## Decision\n\nWe will not use requests.\n",
        encoding="utf-8",
    )
    (repo / "src" / "app.py").write_text("import os\n", encoding="utf-8")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "commit.gpgsign", "false")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "init")
    (repo / "src" / "app.py").write_text("import os\nimport requests\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", f"add client {GH} key {AWS_ID}")
    out = tmp_path / "out"
    res = runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--format", "json,md,html,sarif",
              "--out", str(out)],
    )  # fmt: skip
    assert res.exit_code == 1, res.output
    assert GH not in res.output and AWS_ID not in res.output
    assert "[REDACTED:github-token]" in res.output  # the marker is shown
    report = json.loads((out / "driftwarden.json").read_text(encoding="utf-8"))
    (entry,) = report["timeline"]
    assert entry["status"] == "FOUND"
    assert "[REDACTED:github-token]" in entry["subject"]
    assert not report.get("could_not_verify")
    g4 = [
        json.loads(x)
        for p in out.rglob("*.jsonl")
        for x in p.read_text(encoding="utf-8").splitlines()
        if '"G4"' in x
    ]
    assert g4 and all(r["status"] == "VERIFIED" for r in g4)
    # report re-gates the saved file: the timeline must not be demoted.
    o2 = tmp_path / "o2"
    res2 = runner.invoke(
        app, ["report", str(out / "driftwarden.json"), "--format", "json,md", "--out", str(o2)]
    )
    assert res2.exit_code == 0, res2.output
    regated = json.loads((o2 / "driftwarden.json").read_text(encoding="utf-8"))
    assert regated["timeline"][0]["status"] == "FOUND"
    assert not regated.get("could_not_verify")
    md = (o2 / "driftwarden.md").read_text(encoding="utf-8")
    assert "\\[REDACTED:github-token\\]" in md  # Markdown escapes the brackets
    for p in [*out.rglob("*"), *o2.rglob("*")]:
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="replace")
            assert GH not in text and AWS_ID not in text, p


# --------------------------------------------------------------------------- Codex round 3

_MONGO_ADR = "# 1. No MongoDB\n\nStatus: Accepted\n\n## Decision\n\nWe will not use MongoDB.\n"


def test_identity_redactor_is_narrow():
    from driftwarden.redact import redact_identity

    name = "AcmeInfrastructureModules2026/mongodb/mongodbatlas"
    assert redact_identity(name) == name  # no key-body heuristic on identities
    assert redact_identity(GH) == GH  # no token shapes either (not in a URL)
    assert redact_identity('password = "hunter2hunter2"') == 'password = "hunter2hunter2"'
    cred = redact_identity("git::https://bob:FakePass99@example.invalid/foo")
    assert cred == "git::https://[REDACTED:url-credentials]@example.invalid/foo"
    q = redact_identity("git::https://h.invalid/m?token=FakePass990000&ref=V1#sig=FakeSig123")
    assert (
        q == "git::https://h.invalid/m?token=[REDACTED:url-secret]&ref=V1#sig=[REDACTED:url-secret]"
    )
    assert redact_identity(q) == q
    d = DependencyRef(package=name, manifest_path="main.tf")
    assert d.package == name


def test_module_path_like_base64_still_matches_catalog_and_is_violated(tmp_path):
    """P2 (false HOLDING): a module source that looks like a base64 run must not be
    replaced wholesale, or the MongoDB catalog pattern no longer matches."""
    repo, _ = _repo(
        tmp_path,
        {
            "docs/adr/0001-no-mongo.md": _MONGO_ADR,
            "main.tf": (
                'module "atlas" {\n'
                '  source = "AcmeInfrastructureModules2026/mongodb/mongodbatlas"\n'
                "}\n"
            ),
        },
    )
    out = tmp_path / "out"
    res = runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--format", "json", "--out", str(out)]
    )
    assert res.exit_code == 1, res.output  # VIOLATED, not HOLDING
    report = (out / "driftwarden.json").read_text(encoding="utf-8")
    assert "AcmeInfrastructureModules2026/mongodb/mongodbatlas" in report


def test_credential_module_source_still_redacted_and_matches(tmp_path):
    repo, _ = _repo(
        tmp_path,
        {
            "docs/adr/0001-no-mongo.md": _MONGO_ADR,
            "main.tf": (
                'module "atlas" {\n'
                '  source = "git::https://bob:FakePass99@example.invalid/mongodb/mongodbatlas"\n'
                "}\n"
            ),
        },
    )
    out = tmp_path / "out"
    res = runner.invoke(
        app, ["scan", str(repo), "--mode", "offline", "--format", "json", "--out", str(out)]
    )
    assert res.exit_code == 1, res.output
    for p in out.rglob("*"):
        if p.is_file():
            assert "FakePass99" not in p.read_text(encoding="utf-8", errors="replace"), p


def test_g3_query_token_redacted_but_other_params_still_compared(tmp_path):
    """P2: the secret query value is replaced, the rest of the query is kept, so a
    claim with ref=V2 against a manifest with ref=V1 stays MISMATCH."""
    tf = (
        'module "m" {\n'
        '  source = "git::https://example.invalid/org/mod?token=FakePass990000&ref=V1"\n'
        "}\n"
    )
    repo, sha = _repo(tmp_path, {"main.tf": tf})
    (ref,) = parse_manifest("main.tf", tf).refs
    assert "FakePass990000" not in ref.package and "ref=V1" in ref.package
    dep = ref.model_copy(update={"commit": sha})
    ok = verify_dependency(repo, dep)
    assert ok.status == "VERIFIED" and "FakePass990000" not in ok.reason
    forged = dep.model_copy(update={"package": ref.package.replace("ref=V1", "ref=V2")})
    bad = verify_dependency(repo, forged)
    assert bad.status == "MISMATCH" and "FakePass990000" not in bad.reason
    line = '  source = "git::https://example.invalid/org/mod?token=FakePass990000&ref=V1"'
    red = redact_secrets(line)
    assert "FakePass990000" not in red and "&ref=V1" in red
    assert redact_secrets("TOKEN=FakePass990000&ref=V1") == "TOKEN=[REDACTED:secret]&ref=V1"


# --------------------------------------------------------------------------- Codex round 4


@pytest.mark.parametrize(
    ("text", "want"),
    [
        (
            "git::https://bob:FakePass99@example.invalid?ref=V1@tag",
            "git::https://[REDACTED:url-credentials]@example.invalid?ref=V1@tag",
        ),
        ("git@github.com:org/repo.git", "git@github.com:org/repo.git"),  # scp-style
        ("ssh://git@host.invalid/org/repo", "ssh://git@host.invalid/org/repo"),
        ("https://deploy@host.invalid/x", "https://deploy@host.invalid/x"),
        (f"https://{GH}@github.com/o/r", "https://[REDACTED:url-credentials]@github.com/o/r"),
        (
            "https://bot0123456789abcdefFAKE@host.invalid/x",  # long mixed token-only user
            "https://[REDACTED:url-credentials]@host.invalid/x",
        ),
        (
            "http://admin:pa@ss-word-9@host.invalid/v1",  # '@' in the password
            "http://[REDACTED:url-credentials]@host.invalid/v1",
        ),
        ("https://u:FakePass99@host.invalid", "https://[REDACTED:url-credentials]@host.invalid"),
        (
            "https://u:FakePass99@[::1]:8080/x",
            "https://[REDACTED:url-credentials]@[::1]:8080/x",
        ),
        ("https://host.invalid/a@b?c=d@e#f@g", "https://host.invalid/a@b?c=d@e#f@g"),
    ],
)
def test_url_userinfo_parsing(text, want):
    from driftwarden.redact import redact_identity

    assert redact_identity(text) == want
    assert redact_secrets(text) == want
    assert redact_identity(want) == want and redact_secrets(want) == want


def test_g3_ref_after_credentials_is_still_compared(tmp_path):
    """P2: the greedy matcher used to eat host and query up to the last '@', so
    ref=V1@tag and ref=V2@tag redacted to the same string and G3 verified."""
    tf = 'module "m" {\n  source = "git::https://bob:FakePass99@example.invalid?ref=V1@tag"\n}\n'
    repo, sha = _repo(tmp_path, {"main.tf": tf})
    (ref,) = parse_manifest("main.tf", tf).refs
    assert "FakePass99" not in ref.package and "?ref=V1@tag" in ref.package
    dep = ref.model_copy(update={"commit": sha})
    assert verify_dependency(repo, dep).status == "VERIFIED"
    other = dep.model_copy(update={"package": ref.package.replace("V1@tag", "V2@tag")})
    assert verify_dependency(repo, other).status == "MISMATCH"


_URL_SECRETS = [
    GH,
    AWS_ID,
    SLACK,
    STRIPE,
    "FakePass99xyz",
    "Fake@Pass99",
    "bot0123456789abcdefFAKE",
]


def _random_urls(n: int, seed: int = 4):
    rng = random.Random(seed)
    schemes = ["https://", "http://", "ssh://", "git+https://", "git::https://", "s3://"]
    hosts = ["example.invalid", "h.invalid:8443", "[::1]:8080", "10.0.0.1", "a-b.c.invalid"]
    for _ in range(n):
        secrets: list[str] = []
        user = ""
        r = rng.random()
        if r < 0.3:
            user = rng.choice(["git", "deploy", "bob"]) + "@"
        elif r < 0.6:
            pw = rng.choice(_URL_SECRETS)
            user = f"{rng.choice(['bob', '', 'x'])}:{pw}@"
            secrets.append(pw)
        elif r < 0.8:
            tok = rng.choice([GH, "bot0123456789abcdefFAKE", AWS_ID])
            user = f"{tok}@"
            secrets.append(tok)
        host = rng.choice(hosts)
        path = rng.choice(["", "/", "/org/repo.git", "/a@b/c", "/x/y.tf"])
        query = rng.choice(["", "?ref=V1@tag", "?ref=v2&depth=1", "?a=b@c"])
        frag = rng.choice(["", "#main", "#x@y"])
        tail = host + path + query + frag
        pre = rng.choice(["", 'source = "', "pip install ", "url: "])
        post = rng.choice(["", '"', " # c", "\n"])
        yield pre + rng.choice(schemes) + user + tail + post, tail, secrets


def test_fuzz_urls_keep_identity_and_drop_secrets():
    from driftwarden.redact import redact_identity

    n = 0
    for text, tail, secrets in _random_urls(3000):
        for fn in (redact_identity, redact_secrets):
            out = fn(text)
            assert tail in out, (fn.__name__, text, out)  # host+path+query+fragment kept
            for s in secrets:
                assert s not in out, (fn.__name__, text, out)
            assert fn(out) == out, (fn.__name__, text, out)
        n += 1
    assert n == 3000


@pytest.mark.parametrize(
    "unit", ["a://", "a://b@", "a://b:c@", "@", "a://" + "x" * 50 + ":", "https://u:p@h/"]
)
def test_url_credentials_linear_time(unit):
    from driftwarden.redact import redact_identity

    def cost(size: int) -> float:
        text = (unit * (size // len(unit) + 1))[:size]
        best = float("inf")
        for _ in range(3):
            t0 = time.process_time()
            redact_identity(text)
            redact_secrets(text)
            best = min(best, time.process_time() - t0)
        return best

    small, big = cost(10_000), cost(100_000)
    assert big < max(small, 0.002) * 30, (unit, small, big)


# --------------------------------------------------------------------------- Codex round 5

_OPAQUE = "FakeOpaqueAccessToken0123456789"


def _long_value_lines(size: int) -> dict[str, str]:
    """One line per value-consuming rule, each holding a ``size``-char secret."""
    v = (_OPAQUE * (size // len(_OPAQUE) + 1))[:size]
    return {
        "query": f'url = "https://h.invalid/x?token={v}&ref=V1"',
        "quoted": f'password = "{v}"',
        "bare": f"API_KEY={v}",
        "github": f'T = "ghp_{v}"',
        "github-pat": f"G = github_pat_{v}",
        "slack": f"S = xoxb-{v}",
        "stripe": f"stripe(sk_live_{v})",
        "google": f'g = "AIza{v}"',
        "jwt": f"Authorization: Bearer eyJ{v}.eyJ{v}.{v}",
        "url-password": f"pip install git+https://bob:{v}@h.invalid/r.git",
        "url-token-user": f"clone https://{v}@h.invalid/r.git",
        "slack-webhook": f'hook = "https://hooks.slack.com/services/{v}"',
    }


@pytest.mark.parametrize("size", [1_000, 10_000, 100_000])
def test_long_secret_values_are_consumed_whole(size):
    for rule, line in _long_value_lines(size).items():
        out = redact_secrets(line)
        assert "FakeOpaque" not in out and "0123456789Fake" not in out, (rule, out[:200])
        assert redact_secrets(out) == out, rule
        assert "&ref=V1" in out or rule != "query"


def test_long_secret_values_scale_linearly():
    def cost(size: int) -> float:
        lines = list(_long_value_lines(size).values())
        best = float("inf")
        for _ in range(3):
            t0 = time.process_time()
            for ln in lines:
                redact_secrets(ln)
            best = min(best, time.process_time() - t0)
        return best

    small, big = cost(10_000), cost(100_000)
    assert big < max(small, 0.002) * 30, (small, big)


def test_long_secret_lines_capture_verify_symmetry(tmp_path):
    """Capture and verification agree for every rule with 10 KB and 100 KB values:
    redact(source window) == stored quote, redact(stored) == stored, G2 VERIFIED."""
    lines = [*_long_value_lines(10_000).values(), *_long_value_lines(100_000).values()]
    repo, sha = _repo(tmp_path, {"src/conf.py": "\n".join(lines) + "\n"})
    for i, raw in enumerate(lines, 1):
        stored = Provenance(path="src/conf.py", line_start=i, line_end=i, commit=sha, quote=raw)
        assert stored.quote == redact_secrets(raw)  # capture == redact(source window)
        assert redact_secrets(stored.quote) == stored.quote
        assert "FakeOpaque" not in stored.quote
        res = verify_source_quote(repo, stored, check_id="G2")
        assert res.status == "VERIFIED", (i, res.reason)
        assert "FakeOpaque" not in res.reason


def test_fixture_shapes_capture_verify_symmetry(tmp_path):
    lines = [
        LINE,
        f'aws_secret_access_key = "{AWS_SECRET}"',
        f"Authorization: Bearer {JWT}",
        f'g = "{GOOGLE}"; s = "{SLACK}"; k = "{STRIPE}"; p = "{GH_PAT}"',
        "pip install git+https://bob:FakePass99@example.invalid/r.git",
        'DB_PASSWORD = "fake-pass-1234"',
    ]
    repo, sha = _repo(tmp_path, {"src/c.py": "\n".join(lines) + "\n"})
    for i, raw in enumerate(lines, 1):
        stored = Provenance(path="src/c.py", line_start=i, line_end=i, commit=sha, quote=raw)
        assert stored.quote == redact_secrets(raw) and redact_secrets(stored.quote) == stored.quote
        assert verify_source_quote(repo, stored, check_id="G2").status == "VERIFIED"
