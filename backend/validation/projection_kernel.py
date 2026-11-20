"""Finite key-state algebra, independent of the application and policy parser.

Permission bits are declared inputs, not inferred from application decisions.
This kernel covers physical Disable/Schedule and Cancel/Enable transitions.
"""
from itertools import product

ENABLED, DISABLED, PENDING, DELETED = range(4)
NAMES = ("Enabled", "Disabled", "PendingDeletion", "Deleted")
DISABLE = "kms:DisableKey"
SCHEDULE = "kms:ScheduleKeyDeletion"
CANCEL = "kms:CancelKeyDeletion"
ENABLE = "kms:EnableKey"


def projection(keys):
    return tuple(ENABLED if value in (DISABLED, PENDING) else value for value in keys)


def repair_region(keys):
    choices = {ENABLED: (ENABLED,), DISABLED: (DISABLED, ENABLED),
               PENDING: (PENDING, DISABLED, ENABLED), DELETED: (DELETED,)}
    return product(*(choices[value] for value in keys))


def repair_effect(keys, slot, operation):
    expected, target = {CANCEL: (PENDING, DISABLED), ENABLE: (DISABLED, ENABLED)}[operation]
    return tuple(target if index == slot and value == expected else value
                 for index, value in enumerate(keys))


def key_attacks(keys, grants, held, denied):
    """Exact labeled successors for two actors and fixed permission bits.

Bit 0 grants Disable and bit 1 Schedule. Bit 2 selects exact-first-key scope;
otherwise each grant covers every physical key.
"""
    edges = set()
    for actor, permissions in enumerate(grants):
        if not held & (1 << actor) or denied & (1 << actor):
            continue
        for slot, status in enumerate(keys):
            if permissions & 4 and slot != 0:
                continue
            for bit, operation, guard, target in (
                (1, DISABLE, status == ENABLED, DISABLED),
                (2, SCHEDULE, status in (ENABLED, DISABLED), PENDING),
            ):
                if permissions & bit and guard:
                    successor = tuple(target if i == slot else v for i, v in enumerate(keys))
                    edges.add((actor, operation, slot, successor))
    return edges
