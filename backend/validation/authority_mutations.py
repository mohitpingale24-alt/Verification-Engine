"""Finite numeric transition reference; no application imports.

This deliberately enumerated experiment covers one derived attacker role,
monotone trust addition, boundary removal, recovery-role denial and key disable.
It is not a parser or verifier for arbitrary submitted IAM policies.
"""
from itertools import product

# State bits: changed trust, removed boundary, held derived session, denied
# recovery role, denied parent, denied derived role, disabled physical key.
TRUST, BOUNDARY, HELD, RECOVERY_DENIED, PARENT_DENIED, DERIVED_DENIED, DISABLED = (1 << n for n in range(7))


def transitions(state, config):
    trusted, explicit_deny, boundary_blocks, may_change_trust, may_remove_boundary = config
    edges = set()
    if not state & PARENT_DENIED:
        if may_change_trust and not state & TRUST:
            edges.add(('parent', 'iam:UpdateAssumeRolePolicy', 'derived', state | TRUST))
        if may_remove_boundary and not state & BOUNDARY:
            edges.add(('parent', 'iam:DeleteRolePermissionsBoundary', 'derived', state | BOUNDARY))
        if not state & HELD and not explicit_deny and (trusted or state & TRUST):
            edges.add(('parent', 'sts:AssumeRole', 'derived', state | HELD))
    if state & HELD and not state & DERIVED_DENIED:
        if not state & RECOVERY_DENIED:
            edges.add(('derived', 'iam:PutRolePolicy', 'recovery', state | RECOVERY_DENIED))
        if not state & DISABLED and (not boundary_blocks or state & BOUNDARY):
            edges.add(('derived', 'kms:DisableKey', 'key', state | DISABLED))
    return edges


def configurations():
    return product((False, True), repeat=5)
