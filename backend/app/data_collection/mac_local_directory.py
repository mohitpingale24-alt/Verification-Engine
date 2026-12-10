"""Parse selected attributes from the local macOS directory node."""

from collections import defaultdict
import plistlib
import re
from xml.parsers.expat import ExpatError

MAX_RECORDS = 512
MAX_MEMBERSHIPS = 4096
_ATTR = "dsAttrTypeStandard:"
_NUMBER = re.compile(r"-?[0-9]{1,10}")


class DirectoryEvidenceError(ValueError):
    """The local directory records could not be attributed within bounds."""


def _names(record, key, *, required):
    values = record.get(_ATTR + key, [])
    if (not isinstance(values, list) or (required and not values) or len(values) > MAX_RECORDS
            or any(not isinstance(value, str) or not 0 < len(value) <= 128
                   or not value.isprintable() for value in values)):
        raise DirectoryEvidenceError("Local directory contains invalid name or membership attributes")
    return values


def _number(record, key):
    values = record.get(_ATTR + key)
    if (not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], str)
            or not _NUMBER.fullmatch(values[0])):
        raise DirectoryEvidenceError("Local directory contains an invalid numeric identifier")
    value = int(values[0])
    if not -(2**31) <= value < 2**32:
        raise DirectoryEvidenceError("Local directory numeric identifier exceeds its limit")
    return value


def _read_records(output):
    try:
        records = plistlib.loads(output.encode("utf-8"))
    except (ValueError, TypeError, OverflowError, RecursionError, plistlib.InvalidFileException, ExpatError):
        raise DirectoryEvidenceError("Local directory returned unreadable metadata") from None
    if (not isinstance(records, list) or not 0 < len(records) <= MAX_RECORDS
            or any(not isinstance(item, dict) for item in records)):
        raise DirectoryEvidenceError("Local directory records exceed their limits or are missing")
    return records


def parse_local_directory(users, groups):
    users_by_id = {}
    aliases = defaultdict(set)
    for row in _read_records(users):
        uid = _number(row, "UniqueID")
        if uid in users_by_id:
            raise DirectoryEvidenceError("Local users have ambiguous numeric identities")
        names = _names(row, "RecordName", required=True)
        users_by_id[uid] = {"uid": uid, "name": names[0], "primary_gid": _number(row, "PrimaryGroupID"),
                           "listed_group_ids": set()}
        for name in names:
            aliases[name].add(uid)

    groups_by_id = {}
    entries = 0
    unresolved = 0
    for row in _read_records(groups):
        gid = _number(row, "PrimaryGroupID")
        if gid in groups_by_id:
            raise DirectoryEvidenceError("Local groups have ambiguous numeric identities")
        groups_by_id[gid] = {"gid": gid, "name": _names(row, "RecordName", required=True)[0]}
        members = _names(row, "GroupMembership", required=False)
        entries += len(members)
        if entries > MAX_MEMBERSHIPS:
            raise DirectoryEvidenceError("Local directory membership limit exceeded")
        for name in set(members):
            uid_set = aliases.get(name, set())
            if len(uid_set) != 1:
                unresolved += 1
                continue
            users_by_id[next(iter(uid_set))]["listed_group_ids"].add(gid)
    for user in users_by_id.values():
        user["listed_group_ids"] = sorted(user["listed_group_ids"])
        if user["primary_gid"] not in groups_by_id:
            unresolved += 1

    return (
        [users_by_id[uid] for uid in sorted(users_by_id)],
        [groups_by_id[gid] for gid in sorted(groups_by_id)],
        unresolved,
    )
