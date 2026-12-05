"""Redact credentials, secrets and sensitive application data before storage."""
from __future__ import annotations

import re

_REDACTED = "[redacted]"

# Patterns are applied in order. Keyword-anchored patterns keep their label
# and replace only the secret value; bare-token patterns replace the whole
# match. The AWS 40-character pattern runs after the JWT pattern so a JWT is
# consumed whole first, and content hashes / git SHAs are protected with
# sentinels before any pattern runs (see redact_text).
#
# PERFORMANCE (D2): every pattern below was reviewed for pathological
# runtime on long single-token inputs; the review table lives in
# acceptance/d2-fix-report.md. Two rules came out of it:
#   * No pattern may contain an unbounded quantified class followed by a
#     token that can force backtracking over a long run. The old DSN
#     pattern `(?i)([a-z][a-z0-9+.\-]*://[^:/?#\s]*:)([^@/?#\s]+)@`
#     did exactly that: on a 100 KB token with no "://" it rescanned to
#     the end of the string from every start position (~100 s). DSN
#     redaction is now a manual bounded scan (_redact_dsns), linear in
#     the input, applied at the same position in the order below.
#   * The JWT segments are bounded to {1,512} each: a real JWT segment
#     is tens to low hundreds of characters, and an unbounded `+` before
#     a literal "." backtracks over the whole remainder for every "eyJ"
#     occurrence in a hostile input.
# F1: the bare 40-character token pattern is named so redact_text can
# give it its own substitution function (_redact_bare40). The pattern
# itself is unchanged — only how its matches are replaced. A bare
# 40-char [A-Za-z0-9/+] run is an AWS-style secret access key, but the
# same shape occurs inside macOS temp paths: /var/folders/sb/<31-char
# hash>/T/pytest-of-<user>/... forms exactly hash + "/T/pytest" = 40
# chars, and the old whole-match replacement mangled the path to
# "[redacted]", which then sealed a useless target at scan creation.
# The guard in _redact_bare40 keeps a run that touches "/" at either
# edge (the run starts/ends with "/" or sits directly against one) and
# still redacts every other 40-char run, including slash-containing
# secrets in free text. D2: the guard is O(1) per match (a few
# character comparisons); the pattern is untouched, so no new
# backtracking.
_BARE40_RE = re.compile(r"\b(?![0-9a-f]{40}\b)[A-Za-z0-9/+]{40}\b")

_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*['\"]?[^'\"\s,}]+"),
    re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s'\"]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"dop_v1_[0-9a-f]{64}"),
    re.compile(r"shpat_[0-9a-f]{32}"),
    re.compile(r"(?i)(?:aws_secret_access_key|client_secret)\s*[:=]\s*['\"]?[^'\"\s,}]+"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"gho_[A-Za-z0-9]{20,}"),
    re.compile(r"ghu_[A-Za-z0-9]{20,}"),
    re.compile(r"ghs_[A-Za-z0-9]{20,}"),
    re.compile(r"ghr_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"npm_[A-Za-z0-9]{30,}"),
    re.compile(r"pypi-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{20,}"),
    re.compile(r"rk_live_[A-Za-z0-9]{20,}"),
    re.compile(r"SG\.[A-Za-z0-9_\-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{1,512}\.eyJ[A-Za-z0-9_\-]{1,512}(\.[A-Za-z0-9_\-]{1,512})?"),
    _BARE40_RE,
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----", re.DOTALL),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    # NOTE: the DSN pattern used to sit here. It is now _redact_dsns(),
    # applied at this same position in redact_text (see _DSN_POSITION).
    re.compile(r"(?i)(x-api-key\s*[:=]\s*)['\"]?[^'\"\s,}]+"),
]

# Index in _PATTERNS at which DSN redaction runs (just before x-api-key,
# where the old DSN regex sat).
_DSN_POSITION = len(_PATTERNS) - 1

# A scheme is 1-32 characters: a letter followed by letters, digits, "+",
# "." or "-". Longer than that it is not a URI scheme, it is a long token,
# and must never be scanned as one.
_MAX_SCHEME_CHARS = 32
_SCHEME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")

# redact_text never truncates: callers that only keep a prefix pass it in
# explicitly (see redact_prefix), so a secret is never half-redacted by an
# unrelated length cut. Inputs to redact_text arrive through already-capped
# paths (log lines are pre-sliced, files are byte-capped); the patterns
# above are linear-time, measured at 1 MB in the D2 report.


def _redact_dsns(text: str) -> str:
    """Redact passwords in `scheme://user:password@host/...` URIs.

    Manual bounded scan, O(len(text)): find each "://", walk back at most
    32 scheme characters, then parse the authority up to the next "/",
    "?", "#" or whitespace and redact the password part of the userinfo.
    No regex, no backtracking — the old regex rescanned a long token from
    every position. Behaviour matches the old pattern: only a userinfo
    containing ":" is redacted, the username and host survive, and a URI
    without a password is left untouched.
    """
    parts = []
    cursor = 0  # everything before cursor has been emitted
    pos = 0     # where the next "://" search starts
    while True:
        idx = text.find("://", pos)
        if idx == -1:
            break
        start = idx
        while start > pos and (idx - start) < _MAX_SCHEME_CHARS \
                and text[start - 1] in _SCHEME_CHARS:
            start -= 1
        # A scheme must start with a letter; strip any leading digits /
        # "+" / "." / "-" the walk-back collected (e.g. "1http://...").
        # If the candidate scheme ran past the 32-char cap the last 32
        # characters are taken as the scheme: over-redaction is the safe
        # direction, and a real scheme is never that long.
        while start < idx and not text[start].isalpha():
            start += 1
        if start == idx:
            # No plausible scheme here: skip this occurrence.
            pos = idx + 3
            continue
        end = idx + 3
        while end < len(text) and text[end] not in "/?# \t\r\n":
            end += 1
        authority = text[idx + 3:end]
        at = authority.rfind("@")
        if at == -1:
            pos = end
            continue
        userinfo = authority[:at]
        colon = userinfo.find(":")
        if colon == -1:
            # URI with a username but no password: leave it untouched.
            pos = end
            continue
        parts.append(text[cursor:start])
        parts.append(text[start:idx + 3])
        parts.append(userinfo[:colon])
        parts.append(f":{_REDACTED}@")
        parts.append(authority[at + 1:])
        cursor = end
        pos = end
    parts.append(text[cursor:])
    return "".join(parts)


# F4 (D1): PEM blocks are redacted as a unit. The DOTALL BEGIN..END
# pattern below only matches when the whole block is in one string, but
# log lines are redacted one at a time, so a BEGIN header was redacted
# while its base64 body lines and the END line survived verbatim.
# Two layers fix it (see _redact_unterminated_pem and PemLineRedactor):
#   * redact_text redacts from any BEGIN header with no matching END
#     through the end of the input — an unterminated block never leaks
#     its body, whatever follows the header in the same string.
#   * PemLineRedactor carries "inside a PEM block" state across lines,
#     so callers that process a stream line by line (app_logs) redact
#     body and END lines too. The state is per-instance, never global:
#     one redactor per file/stream, so lines from different sources can
#     never confuse each other.
# Trade-off, stated plainly: a stray BEGIN header with no END redacts
# everything after it in that string / stream. That is fail-closed by
# design — a lone header is far more likely to be the start of key
# material than prose — but it means a log file that merely mentions a
# BEGIN header loses the lines after it in telemetry.
_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")


def _redact_unterminated_pem(text: str) -> str:
    """Redact from the first BEGIN header that has no matching END after
    it through the end of ``text``. Complete blocks are untouched (the
    DOTALL pattern handles them); an unterminated block is key material
    with no known end, so the safe end is the end of the input. Linear:
    one finditer pass plus one search per BEGIN header."""
    for match in _PEM_BEGIN_RE.finditer(text):
        if _PEM_END_RE.search(text, match.end()) is None:
            return text[:match.start()] + _REDACTED
    return text


class PemLineRedactor:
    """Stateful per-line redactor for PEM blocks split across lines.

    One instance per stream (e.g. one per log file). ``redact(line)``
    returns the redacted line; lines inside a PEM block come back as a
    single ``[redacted]`` (body lines) or ``[redacted]`` plus the
    normally-redacted remainder after the END marker (END lines). The
    non-PEM path is exactly redact_text on a bounded prefix (see
    redact_prefix), so all other token rules are unchanged.
    """

    def __init__(self, max_chars: int = 2000):
        self._in_pem = False
        self._max_chars = max_chars

    @property
    def in_pem_block(self) -> bool:
        return self._in_pem

    def _close_block(self, line: str, end_pos: int) -> str:
        """Redact an END line: everything through the END marker is one
        unit; the remainder (if any) is redacted normally, and a new
        unterminated block opening in the remainder re-arms the state."""
        self._in_pem = False
        tail = line[end_pos:]
        begin = _PEM_BEGIN_RE.search(tail)
        if begin is not None and _PEM_END_RE.search(tail, begin.end()) is None:
            self._in_pem = True
            tail = tail[:begin.start()]
        if not tail:
            return _REDACTED
        return _REDACTED + redact_text(tail)

    def redact(self, line: str) -> str:
        if not isinstance(line, str):
            return line
        if self._in_pem:
            end = _PEM_END_RE.search(line)
            if end is None:
                return _REDACTED
            return self._close_block(line, end.end())
        begin = _PEM_BEGIN_RE.search(line)
        if begin is None:
            return redact_prefix(line, self._max_chars)
        end = _PEM_END_RE.search(line, begin.end())
        if end is None:
            # Unterminated BEGIN on this line: redact from the header to
            # end of line and arm the state for the following lines.
            self._in_pem = True
            return redact_text(line[:begin.start()]) + _REDACTED
        # Complete block on this line; redact_text handles it whole. A
        # trailing unterminated BEGIN after the END re-arms the state.
        redacted = redact_text(line)
        trailing = _PEM_BEGIN_RE.search(line, end.end())
        if trailing is not None and _PEM_END_RE.search(line, trailing.end()) is None:
            self._in_pem = True
            return redact_text(line[:trailing.start()]) + _REDACTED
        return redacted


def redact_lines(lines, max_chars: int = 2000) -> list[str]:
    """Redact an iterable of lines with one shared PEM state, returning
    a list of the same length. Convenience wrapper over PemLineRedactor
    for callers that hold all lines at once."""
    redactor = PemLineRedactor(max_chars=max_chars)
    return [redactor.redact(line) for line in lines]
_HASH64 = re.compile(r"\b[0-9a-f]{64}\b")
_HASH40 = re.compile(r"\b[0-9a-f]{40}\b")


def _protect_hashes(text: str):
    saved: list[str] = []

    def keep(match):
        # N1: a 40/64-hex run immediately before "://" is the scheme side
        # of a URI, not a standalone hash — sentinel-protecting it masks
        # the scheme so _redact_dsns skips the URI and a password in it
        # survives. Leave such a run in place: _redact_dsns walks back
        # over it as the scheme, and no other pattern redacts a bare
        # 40/64-hex run (the 40-char token pattern excludes hex runs),
        # so the hash itself is still preserved when there is no password.
        if match.string[match.end():match.end() + 3] == "://":
            return match.group(0)
        saved.append(match.group(0))
        return f"\x01HASH{len(saved) - 1}\x01"

    text = _HASH64.sub(keep, text)
    text = _HASH40.sub(keep, text)
    return text, saved


def _restore_hashes(text: str, saved: list[str]) -> str:
    for index, value in enumerate(saved):
        text = text.replace(f"\x01HASH{index}\x01", value)
    return text


def redact_text(value: str) -> str:
    """Redact secrets in one whole value.

    R-F4a GUARD (Step 1) — read before calling this on lines: this
    function is safe ONLY on a whole value. A PEM block split across
    lines defeats it: the DOTALL BEGIN..END pattern needs the whole
    block in one string, and _redact_unterminated_pem can only redact
    from a BEGIN header to the end of *this* string — so a body line
    redacted on its own (no BEGIN on that line) passes through
    verbatim. NEVER call redact_text / redact_prefix on one line of a
    multi-line value. Callers that process a stream line by line MUST
    use PemLineRedactor (one instance per stream, carries the
    inside-a-PEM-block state across lines) or the redact_lines()
    wrapper. This contract is enforced by
    test_rf4a_no_bare_per_line_redact_text_callers in
    test_data_collection_redaction.py, which statically scans
    backend/app for redact_text/redact_prefix calls inside a
    splitlines() loop; the single allowlisted site is documented there.
    """
    if not isinstance(value, str):
        return value
    out, saved = _protect_hashes(value)
    # F4: an unterminated PEM block is redacted from its BEGIN header to
    # the end of the input before any pattern runs (otherwise the
    # BEGIN-only pattern would redact just the header and leave the body
    # lines verbatim). Complete blocks are untouched here.
    out = _redact_unterminated_pem(out)
    for index, pattern in enumerate(_PATTERNS):
        if index == _DSN_POSITION:
            out = _redact_dsns(out)
        # F1: the bare-40 pattern gets its own substitution function — a
        # 40-char run that is a path segment must survive (see
        # _redact_bare40). Every other pattern uses _redact_value.
        sub = _redact_bare40 if pattern is _BARE40_RE else _redact_value
        out = pattern.sub(sub, out)
    return _restore_hashes(out, saved)


def redact_prefix(value: str, limit: int) -> str:
    """Redact only the first ``limit`` characters of a long line.

    For log lines and other long inputs where callers keep only a short
    prefix: redacting the whole line first is wasted work (and, before
    the D2 fix, unbounded work). The surviving window is at most a few
    hundred characters, so a 2,000-character lookahead is ample margin
    for a secret that starts inside the window.
    """
    if not isinstance(value, str):
        return value
    return redact_text(value[:limit])


def _redact_bare40(match):
    """Substitution for the bare 40-char token pattern (F1).

    A 40-char [A-Za-z0-9/+] run is redacted — unless it is a segment of
    a filesystem path. A path segment is recognised by the run touching
    a "/" at either edge: the run itself starts or ends with "/", or
    the character directly before or after it is "/". The macOS temp
    path /var/folders/sb/<31-char hash>/T/pytest-of-<user>/... forms
    exactly hash + "/T/pytest" = 40 chars, preceded by "/" (after "sb/")
    — and with a longer hash the 40-char window the regex finds starts
    with the "/" before the hash. Both shapes touch "/" at an edge and
    survive. A slash-containing 40-char secret in free text — bounded
    by whitespace or quotes, not "/" — is still redacted, so real
    secret detection keeps working (FAKE_AWS_SECRET in the redaction
    tests is exactly this case). Trade-off, stated plainly: a genuine
    secret that happens to touch "/" at an edge (e.g. as a URL path
    segment) is now missed by this one pattern; keyword-anchored
    patterns (secret=/password=/api_key=) still catch it when a label
    is present.
    """
    text = match.group(0)
    if "/" in text:
        start, end = match.start(), match.end()
        source = match.string
        touches_slash = (
            text.startswith("/")
            or text.endswith("/")
            or (start > 0 and source[start - 1] == "/")
            or (end < len(source) and source[end] == "/")
        )
        if touches_slash:
            return text
    return _REDACTED


def _redact_value(match):
    text = match.group(0)
    if "://" in text and "@" in text:
        scheme, rest = text.split("://", 1)
        user, _password = rest.split(":", 1)
        host = rest.split("@", 1)[1]
        return f"{scheme}://{user}:{_REDACTED}@{host}"
    key_match = re.match(r"(?i)^(.*?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization\s*:\s*(?:bearer|basic)\s+|x-api-key\s*[:=]\s*))", text)
    if key_match:
        return key_match.group(1) + _REDACTED
    return _REDACTED


# Maximum nesting depth redact_obj will walk. Deeper structures come only
# from hostile documents (ingestion already rejects depth > 32); below the
# cap the value is replaced, never persisted unsanitized.
_MAX_REDACT_DEPTH = 32


def redact_obj(value, _depth: int = 0):
    if isinstance(value, str):
        return redact_text(value)
    if _depth >= _MAX_REDACT_DEPTH:
        return _REDACTED
    if isinstance(value, dict):
        return {key: _REDACTED if _sensitive_key(key) else redact_obj(item, _depth + 1)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(item, _depth + 1) for item in value]
    return value


def _sensitive_key(key) -> bool:
    if not isinstance(key, str):
        return False
    lowered = key.lower()
    return any(token in lowered for token in ("password", "passwd", "secret", "token", "api_key", "apikey",
                                              "access_key", "private_key", "authorization", "dsn", "connection_string"))


def redact_dsn(dsn: str) -> dict:
    from urllib.parse import urlparse
    try:
        parsed = urlparse(dsn)
        return {"scheme": parsed.scheme or None, "host": parsed.hostname or None,
                "port": parsed.port, "database": parsed.path.lstrip("/") or None,
                "username": parsed.username or None}
    except ValueError:
        return {"scheme": None, "host": None, "port": None, "database": None, "username": None}
