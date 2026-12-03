"""Unit tests for bare-token redaction and hash preservation.

All secrets below are fabricated test strings, never real credentials.
"""
import pytest

from backend.app.data_collection.redact import redact_dsn, redact_obj, redact_text

FAKE_GHP = "ghp_" + "f4k3t0k3n" * 4
FAKE_GITHUB_PAT = "github_pat_" + "Ab3dEf6hIjKlMnOpQrStUv" * 2
FAKE_GLPAT = "glpat-" + "x7y8z9a1b2c3d4e5f6g7"
FAKE_OPENAI = "sk-" + "a1B2c3D4e5F6g7H8i9J0" * 2
FAKE_ANTHROPIC = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0" * 2
FAKE_SLACK = "xoxb-123456789012-abcdefghij"
FAKE_NPM = "npm_" + "n0PmT0k3n" * 4
FAKE_PYPI = "pypi-" + "AgEIcHlwaS5vcmcCJDUy" * 2
FAKE_STRIPE = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0" * 2
FAKE_SENDGRID = "SG." + "a1B2c3D4e5F6g7H8i9J0" * 2
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
FAKE_ASIA = "ASIA" + "A1B2C3D4E5F6G7H8"
FAKE_GOOGLE_API_KEY = "AIza" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R"
FAKE_DIGITALOCEAN = "dop_v1_" + "a" * 64
FAKE_SHOPIFY = "shpat_" + "b" * 32
FAKE_ENCRYPTED_PEM = ("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                      "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h7\n"
                      "-----END ENCRYPTED PRIVATE KEY-----")
FAKE_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
FAKE_PEM = ("-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h7\n"
            "-----END RSA PRIVATE KEY-----")
SHA256_HEX = "a" * 64
SHA1_HEX = "b" * 40
UUID = "123e4567-e89b-12d3-a456-426614174000"


@pytest.mark.parametrize("token", [
    FAKE_GHP, "gho_" + "f4k3t0k3n" * 4, "ghu_" + "f4k3t0k3n" * 4,
    "ghs_" + "f4k3t0k3n" * 4, "ghr_" + "f4k3t0k3n" * 4,
    FAKE_GITHUB_PAT, FAKE_GLPAT, FAKE_OPENAI, FAKE_ANTHROPIC, FAKE_SLACK,
    FAKE_NPM, FAKE_PYPI, FAKE_STRIPE, "rk_live_" + "a1B2c3D4e5F6g7H8i9J0" * 2,
    FAKE_SENDGRID, FAKE_JWT, FAKE_AWS_SECRET, FAKE_ASIA, FAKE_GOOGLE_API_KEY,
    FAKE_DIGITALOCEAN, FAKE_SHOPIFY,
])
def test_bare_tokens_are_redacted(token):
    text = f"deployment failed with credential {token} in the message"
    redacted = redact_text(text)
    assert token not in redacted
    assert "[redacted]" in redacted


def test_encrypted_pem_block_is_redacted_whole():
    redacted = redact_text(f"key material:\n{FAKE_ENCRYPTED_PEM}\nend of key")
    assert "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h7" not in redacted
    assert "PRIVATE KEY" not in redacted
    assert redacted.count("[redacted]") == 1
    assert redacted.startswith("key material:\n[redacted]\nend of key")


def test_encrypted_pem_header_only_is_redacted():
    assert redact_text("-----BEGIN ENCRYPTED PRIVATE KEY-----") == "[redacted]"


def test_new_token_patterns_do_not_eat_hashes_or_uuids():
    text = (f"key {FAKE_DIGITALOCEAN} file {SHA256_HEX} commit {SHA1_HEX} run {UUID} done")
    redacted = redact_text(text)
    assert FAKE_DIGITALOCEAN not in redacted
    assert SHA256_HEX in redacted and SHA1_HEX in redacted and UUID in redacted


def test_multiline_pem_block_is_redacted_whole():
    redacted = redact_text(f"key material:\n{FAKE_PEM}\nend of key")
    assert "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h7" not in redacted
    assert "PRIVATE KEY" not in redacted
    assert redacted.count("[redacted]") == 1
    assert redacted.startswith("key material:\n[redacted]\nend of key")


def test_dsn_password_redacted_for_any_scheme():
    assert redact_text("redis://user:hunter2secret@127.0.0.1:6379/0") == \
        "redis://user:[redacted]@127.0.0.1:6379/0"
    assert redact_text("amqp://guest:guest-pass@127.0.0.1:5672/") == \
        "amqp://guest:[redacted]@127.0.0.1:5672/"
    assert redact_text("postgresql://pguser:super-secret-9@127.0.0.1:5432/nodb") == \
        "postgresql://pguser:[redacted]@127.0.0.1:5432/nodb"
    assert "super-secret-9" not in redact_text(
        "postgres://pguser:super-secret-9@127.0.0.1:5432/nodb")


def test_keyword_patterns_still_work():
    assert redact_text("login failed password=hunter2") == "login failed password[redacted]"
    assert redact_text("AWS access key AKIAIOSFODNN7EXAMPLE denied") == \
        "AWS access key [redacted] denied"
    assert redact_text("Authorization: Bearer abcdef123456") == "Authorization: Bearer [redacted]"


def test_content_hash_git_sha_and_uuid_survive():
    text = f"file {SHA256_HEX} commit {SHA1_HEX} run {UUID} done"
    assert redact_text(text) == text
    assert redact_obj({"sha256": SHA256_HEX, "sha": SHA1_HEX, "run_id": UUID}) == \
        {"sha256": SHA256_HEX, "sha": SHA1_HEX, "run_id": UUID}


def test_redact_obj_handles_nested_objects_and_multiline_strings():
    value = {"outer": {"inner": [f"token {FAKE_GHP}", {"hash": SHA256_HEX}]},
             "notes": f"line one\n{FAKE_PEM}\nline three"}
    redacted = redact_obj(value)
    assert FAKE_GHP not in str(redacted)
    assert "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h7" not in str(redacted)
    assert redacted["outer"]["inner"][1] == {"hash": SHA256_HEX}
    assert redacted["notes"].startswith("line one\n[redacted]\nline three")


def test_redact_dsn_keeps_parsed_fields_without_password():
    parsed = redact_dsn("postgresql://pguser:super-secret-9@127.0.0.1:5432/nodb")
    assert parsed == {"scheme": "postgresql", "host": "127.0.0.1", "port": 5432,
                      "database": "nodb", "username": "pguser"}


def test_hex_run_before_dsn_scheme_does_not_mask_password():
    """N1: a 40/64-hex run immediately before "://" must not be
    sentinel-protected into masking the scheme — the DSN password in
    the URI must still be redacted, while a bare hash still survives."""
    for hex_run in (SHA1_HEX, SHA256_HEX):
        redacted = redact_text(
            f"{hex_run}://user:hunter2secret@db.example.com:5432/mydb")
        assert "hunter2secret" not in redacted
        assert "[redacted]" in redacted
        assert hex_run in redacted
    # Controls: a bare hash still survives, and a hex run used AS the
    # DSN password is still redacted.
    assert redact_text(f"file {SHA256_HEX} done") == f"file {SHA256_HEX} done"
    assert SHA1_HEX not in redact_text(f"postgresql://user:{SHA1_HEX}@db.example.com/db")


# --- R-F4a: bare redact_text is line-unsafe for PEM -------------------------
# Choice (Step 1, documented): the safe path is NOT made the only path —
# redact_text must stay a pure whole-value function (it is called on
# single values everywhere: DSNs, tokens, paths, messages) and
# PemLineRedactor is stateful by design, so it cannot replace it. The
# hole is closed instead by a contract (the R-F4a GUARD docstring on
# redact_text) plus a static test below that fails the suite the moment
# a line-by-line redact_text/redact_prefix caller is introduced without
# the PEM-safe path. The first test pins the hazard itself so the guard
# can never be deleted as "unnecessary": per-line redact_text DOES leak
# PEM body lines today, by construction.
FAKE_PEM_BODY = "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h7"
FAKE_PEM_LINES = ["-----BEGIN RSA PRIVATE KEY-----", FAKE_PEM_BODY,
                  "-----END RSA PRIVATE KEY-----"]


def test_rf4a_per_line_redact_text_leaks_pem_body_lines():
    """Pin the hazard: redact_text applied to one line at a time lets a
    PEM body line through verbatim (no BEGIN on that line, so neither
    the DOTALL pattern nor _redact_unterminated_pem fires). This test
    asserts the leak exists — it is the reason the guard below exists,
    not a test of a fix. If it ever fails, redact_text grew line-state
    and the guard contract should be re-examined, not the test deleted.
    """
    leaked = [redact_text(line) for line in FAKE_PEM_LINES]
    assert FAKE_PEM_BODY in leaked[1]


def test_rf4a_redact_lines_closes_the_hole():
    """The PEM-safe path: redact_lines (one shared PemLineRedactor)
    redacts the whole block as a unit — 0 occurrences of the body."""
    from backend.app.data_collection.redact import redact_lines

    redacted = redact_lines(FAKE_PEM_LINES)
    assert not any(FAKE_PEM_BODY in line for line in redacted)
    assert "PRIVATE KEY" not in " ".join(redacted)


# (relpath under backend/app, enclosing function) allowlist for the static
# guard. Exactly one site is allowlisted:
#   adapters._git_repo redacts parts[1] — a git remote URL token taken
#   from line.split(). It contains no whitespace at all (let alone a
#   newline), so no PEM block can span it: a single-line BEGIN..END is
#   caught by redact_text's DOTALL pattern and a lone BEGIN by
#   _redact_unterminated_pem. It is a field extraction, not free-text
#   line redaction. Any other site must use PemLineRedactor/redact_lines.
_RF4A_ALLOWLIST = {("data_collection/adapters.py", "_git_repo")}


def test_rf4a_no_bare_per_line_redact_text_callers():
    """Static guard: no redact_text/redact_prefix call may sit inside a
    `for ... in ....splitlines()` loop in backend/app (outside
    redact.py itself, where PemLineRedactor legitimately calls them).
    A new line-by-line caller fails this test until it is routed
    through PemLineRedactor/redact_lines or added to the allowlist
    above with a written justification."""
    import ast
    from pathlib import Path

    app_root = Path(__file__).resolve().parents[1] / "app"
    violations = []
    for path in sorted(app_root.rglob("*.py")):
        if path.name == "redact.py":
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for sub in ast.walk(node):
                if not isinstance(sub, ast.For):
                    continue
                it = sub.iter
                if not (isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute)
                        and it.func.attr == "splitlines"):
                    continue
                for call in ast.walk(sub):
                    if (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                            and call.func.id in ("redact_text", "redact_prefix")):
                        rel = str(path.relative_to(app_root))
                        if (rel, node.name) not in _RF4A_ALLOWLIST:
                            violations.append(
                                f"{rel}:{call.lineno} in {node.name}() calls "
                                f"{call.func.id} inside a splitlines() loop")
    assert not violations, (
        "bare per-line redact_text/redact_prefix caller(s) — route through "
        "PemLineRedactor/redact_lines or justify in _RF4A_ALLOWLIST: "
        + "; ".join(violations))
