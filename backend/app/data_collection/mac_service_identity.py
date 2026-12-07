"""Bounded read-only observations of launchd service records (system domain).

Sources, all read-only ``launchctl`` calls (no sudo needed to *read* the
system domain; ``man launchctl`` reserves changes to root):

* Enumeration: one ``launchctl print system`` call. Its output carries a
  ``services = {`` block, one job per line (PID, last exit status, label).
  ``launchctl list`` is NOT used: without sudo it reads the caller's own
  domain, not the system domain, so it cannot enumerate system daemons.
* One record per job: ``launchctl print system/<label>``. Real samples:
  Sumo Logic's daemon record
  (https://www.sumologic.com/help/docs/send-data/opentelemetry-collector/install-collector/macos/)
  and the LaunchMon field guide for macOS 26
  (https://getlaunchmon.com/guides/launchctl-print-output-explained).

Kept, exactly what the record states (nothing is invented, nothing is
defaulted): ``label``, ``program``, ``program_inferred``,
``state``, ``type``, ``path`` (the plist launchd loaded, or the
``(submitted by ...)`` marker for a runtime-submitted job),
``domain``, ``username``, ``group``. ``username`` / ``group`` are the
name strings ``launchctl print`` itself reports (``username = _name``,
``group = _name``); they are present only when the job runs as a named
account and are omitted otherwise — never defaulted to root. No name
is ever resolved to an id or an id to a name.

Dropped, always: the three environment blocks (they can carry secrets),
``arguments`` beyond the first item (only used, when there is no
``program`` line, as the program launchd itself inferred — matching the
``inferred program`` property), ``pid``, ``runs``, ``last exit code``,
sockets, and every memory/scheduling bookkeeping block. ``program`` is
reported exactly as returned, even when it is a bare name rather than a
full path — that is itself an observation, not a defect to paper over.

``launchctl print`` output is not an API and may change between
releases, so the parsers are fail-closed: the record structure must
match (header, balanced braces, exactly one record, required fields
present); unknown scalar keys are skipped rather than failed on, but
any malformed line, duplicate key, or missing program raises
``ServiceIdentityError`` and the whole collection fails. A job that is
unloaded between the enumeration call and its own ``print`` call makes
that call fail, which fails the collection — the two calls cannot be
told apart from a broken launchd without matching a non-API message,
so the collector does not try.
"""

import re

MAX_SERVICES = 512
MAX_LABEL_LEN = 256
MAX_PROGRAM_LEN = 1024
MAX_VALUE_LEN = 1024
MAX_ACCOUNT_LEN = 128
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_ACCOUNT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_PID = re.compile(r"-?[0-9]+")
# Status tokens observed in a real macOS 15 system dump: a number, "-",
# and the parenthesised tokens (pe) (126 of 429 lines) and (jt) (1 of
# 429). Only the label is retained; the token shape is validated, not kept.
_STATUS = re.compile(r"-?[0-9]+|-|\(pe\)|\(jt\)")
_KEPT_SCALARS = ("state", "type", "path", "domain", "username", "group")


class ServiceIdentityError(ValueError):
    """The launchd service records could not be read within bounds."""


def _label(value):
    if (not isinstance(value, str) or not 0 < len(value) <= MAX_LABEL_LEN
            or not _LABEL.fullmatch(value)):
        raise ServiceIdentityError("Launchd service label is invalid")
    return value


def _printable(value, limit, what):
    if (not isinstance(value, str) or not 0 < len(value) <= limit
            or not value.isprintable()):
        raise ServiceIdentityError(f"Launchd service {what} is invalid")
    return value


def _program(value):
    return _printable(value, MAX_PROGRAM_LEN, "program")


def _account(value, what):
    if (not isinstance(value, str) or not 0 < len(value) <= MAX_ACCOUNT_LEN
            or not _ACCOUNT.fullmatch(value)):
        raise ServiceIdentityError(f"Launchd service {what} is invalid")
    return value


def parse_service_list(output):
    """Return the sorted labels in the ``services`` block of a domain dump.

    One job per line inside the block: PID, last exit status, label.
    Only the label is retained; PID and status are process observations
    and are dropped. Raises ``ServiceIdentityError`` when the block is
    missing, duplicated, empty, over the service cap, or malformed.
    """
    if not isinstance(output, str) or not output.strip():
        raise ServiceIdentityError("Launchd domain output is empty")
    labels = set()
    in_services = False
    seen_services = False
    depth = 0
    for raw in output.splitlines():
        line = raw.strip()
        if not in_services:
            if line == "services = {":
                if depth != 1:
                    raise ServiceIdentityError(
                        "Launchd services block is not at the expected depth")
                if seen_services:
                    raise ServiceIdentityError(
                        "Launchd domain lists services twice")
                seen_services = True
                in_services = True
                depth += 1
                continue
            depth += line.count("{") - line.count("}")
            if depth < 0:
                raise ServiceIdentityError(
                    "Launchd domain output has unbalanced braces")
            continue
        if not line:
            continue
        if line == "}":
            depth -= 1
            if depth != 1:
                raise ServiceIdentityError(
                    "Launchd services block does not close at its own depth")
            in_services = False
            continue
        if "{" in line or "}" in line:
            raise ServiceIdentityError(
                "Launchd services block contains an unexpected block")
        parts = line.split()
        if len(parts) != 3:
            raise ServiceIdentityError(
                "Launchd services line does not carry PID, status and label")
        pid, status, label = parts
        if not _PID.fullmatch(pid) or not _STATUS.fullmatch(status):
            raise ServiceIdentityError(
                "Launchd services line has an invalid PID or status")
        label = _label(label)
        if label in labels:
            raise ServiceIdentityError("Launchd services list a label twice")
        if len(labels) >= MAX_SERVICES:
            raise ServiceIdentityError(
                "Launchd service count exceeds its limit")
        labels.add(label)
    if in_services:
        raise ServiceIdentityError("Launchd services block is not closed")
    if depth != 0:
        raise ServiceIdentityError("Launchd domain output has unbalanced braces")
    if not seen_services:
        raise ServiceIdentityError("Launchd domain has no services block")
    if not labels:
        raise ServiceIdentityError("No launchd service observations are available")
    return sorted(labels)


def parse_service_record(output):
    """Parse one ``launchctl print system/<label>`` record.

    Returns only the kept fields (see the module docstring). ``program``
    comes from the ``program =`` line when present, else from the first
    ``arguments`` item, in which case ``program_inferred`` is True (or
    when the record's own ``properties`` line says so). Raises
    ``ServiceIdentityError`` on any malformed record.
    """
    if not isinstance(output, str) or not output.strip():
        raise ServiceIdentityError("Launchd service record is empty")
    lines = output.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip())
    header = re.fullmatch(r"system/(\S+) = \{", lines[start].strip())
    if header is None:
        raise ServiceIdentityError("Launchd service record has no header")
    record = {"label": _label(header.group(1))}
    program_from_line = None
    program_from_args = None
    inferred = None
    seen = set()
    depth = 1
    in_arguments = False
    closed = False
    for raw in lines[start + 1:]:
        stripped = raw.strip()
        if closed:
            if stripped:
                raise ServiceIdentityError(
                    "Launchd service record has content after its close")
            continue
        if stripped == "}":
            depth -= 1
            if depth < 0:
                raise ServiceIdentityError(
                    "Launchd service record closes a block it never opened")
            if depth == 0:
                closed = True
            if depth < 2:
                in_arguments = False
            continue
        if not stripped:
            continue
        if depth == 2 and in_arguments:
            if "{" in stripped or "}" in stripped:
                raise ServiceIdentityError(
                    "Launchd service record has a malformed argument")
            if program_from_args is None:
                program_from_args = _program(stripped)
            continue
        match = re.fullmatch(r"([^={}]+?) = (.*)", stripped)
        if match is None:
            # Lines without "key = " carry no fields; their only structural
            # content is braces (event-trigger "label => {" opens, a
            # descriptor '"key" => }' closes). Count them or the record's
            # depth drifts and the close lands on the wrong line.
            depth += stripped.count("{") - stripped.count("}")
            if depth < 0:
                raise ServiceIdentityError(
                    "Launchd service record closes a block it never opened")
            if depth == 0:
                closed = True
            elif (stripped.count("{") == stripped.count("}") and depth == 1
                    and "=" in stripped):
                raise ServiceIdentityError(
                    "Launchd service record has a malformed line")
            continue  # bare flag line, or a line inside a nested block
        key, value = match.group(1).strip(), match.group(2).strip()
        if value == "{":
            if depth == 1 and key == "arguments":
                in_arguments = True
            depth += 1
            continue
        if "{" in value or "}" in value:
            raise ServiceIdentityError(
                "Launchd service record has a malformed value")
        if depth >= 2:
            continue  # inside a nested block: skip anything
        if key == "program":
            if program_from_line is not None:
                raise ServiceIdentityError(
                    "Launchd service record repeats its program")
            program_from_line = _program(value)
        elif key == "properties":
            if inferred is not None:
                raise ServiceIdentityError(
                    "Launchd service record repeats its properties")
            _printable(value, MAX_VALUE_LEN, "properties")
            inferred = "inferred program" in {
                token.strip() for token in value.split("|")}
        elif key in _KEPT_SCALARS:
            if key in seen:
                raise ServiceIdentityError(
                    f"Launchd service record repeats {key}")
            seen.add(key)
            if key in ("username", "group"):
                record[key] = _account(value, key)
            elif key == "domain":
                if value != "system":
                    raise ServiceIdentityError(
                        "Launchd service record is not in the system domain")
                record[key] = value
            elif key == "path":
                _printable(value, MAX_VALUE_LEN, "path")
                if not (value.startswith("/") or value.startswith("(")):
                    raise ServiceIdentityError(
                        "Launchd service record has an invalid plist path")
                record[key] = value
            else:
                record[key] = _printable(value, MAX_VALUE_LEN, key)
        # Any other scalar key is skipped: the print format is not an
        # API, new keys appear between releases, and only the kept
        # fields are observations this collector reports.
    if not closed:
        raise ServiceIdentityError("Launchd service record is not closed")
    if depth != 0:
        raise ServiceIdentityError(
            "Launchd service record has unbalanced braces")
    if program_from_line is not None:
        record["program"] = program_from_line
        record["program_inferred"] = bool(inferred)
    elif program_from_args is not None:
        record["program"] = program_from_args
        record["program_inferred"] = True
    else:
        raise ServiceIdentityError(
            "Launchd service record has no program")
    return record
