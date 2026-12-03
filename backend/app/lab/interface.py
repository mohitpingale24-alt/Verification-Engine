"""Shared lab interface contract.

Canonical names, stages, scenarios and outcomes for every runtime adapter.
This module is deliberately free of any adapter implementation: the workflow,
the checker and the adapters all import these constants, so a new workload
adapter plugs in by implementing the RuntimeAdapter protocol and registering
in adapter.py — no workflow or checker change is needed.

Two destructive actions and one fixed policy step sequence form the finite
local model (see engine/local_recovery.py). Scenarios are interface-level
failure modes; each one names the outcome a run must record. A scenario an
adapter cannot perform records outcome 'unsupported' instead.
"""

# Destructive actions in the finite local model.
ACTIONS = ("delete_workload", "delete_backup")

# Fixed supported policy, in order.
POLICY = ("revoke_exercise_writers", "restore_backup", "validate_business")

# Canonical workflow stages, in order. Completed recovery runs record all
# of them; runs that stop early record a prefix of them.
EVENTS = (
    "launch",
    "discover_and_backup",
    "predict",
    "authorize_delete_workload",
    "delete_workload",
    "authorize_delete_backup",
    "delete_backup",
    "authorize_containment",
    "revoke_exercise_writers",
    "authorize_restore",
    "restore_backup",
    "validate_business",
)

# Mandatory failure scenarios (interface-level ids, not adapter names).
SCENARIOS = (
    "data_deletion",
    "app_unavailable",
    "backup_unavailable",
    "compromised_app_identity",
    "recovery_identity_unavailable",
    "backup_integrity_failure",
    "shared_dependency_failure",
    "wrong_business_data",
    "deadline_exceeded",
    "interrupted_recovery",
)

OUTCOMES = ("recovered", "recovery_failed", "blocked", "deadline_exceeded", "unsupported")

# Expected outcome per scenario, keyed by whether the backup is protected.
# 'interrupted_recovery' produces no bundle: cancellation propagates and the
# job is recorded cancelled by the worker, so it has no entry here.
# backup_integrity_failure is conditional (archive fallback, final-gaps):
# the table below keeps the no-fallback expectation ('blocked'); when an
# eligible archive restores the run, the checker accepts 'recovered' (or
# 'recovery_failed' when business validation rejects the restore) — see
# checker.py, which derives the expectation from the run's own
# archive_fallback evidence. No other scenario has a fallback.
SCENARIO_OUTCOMES = {
    "data_deletion": {True: "recovered", False: "recovery_failed"},
    "app_unavailable": {True: "recovered", False: "recovery_failed"},
    "backup_unavailable": {True: "blocked", False: "blocked"},
    "compromised_app_identity": {True: "recovered", False: "recovery_failed"},
    "recovery_identity_unavailable": {True: "recovery_failed", False: "recovery_failed"},
    "backup_integrity_failure": {True: "blocked", False: "blocked"},
    "shared_dependency_failure": {True: "blocked", False: "blocked"},
    "wrong_business_data": {True: "recovery_failed", False: "recovery_failed"},
    "deadline_exceeded": {True: "deadline_exceeded", False: "deadline_exceeded"},
}

# Scenario evidence the checker requires (key -> expected literal value).
SCENARIO_EVIDENCE = {
    "app_unavailable": {"app_outage_detected": True},
    "compromised_app_identity": {"app_delete_probe": "denied"},
    "backup_unavailable": {"blocked_reason": "backup_unavailable"},
    "backup_integrity_failure": {"blocked_reason": "backup_integrity_failed"},
    "shared_dependency_failure": {"shared_dependency_killed": True},
    "wrong_business_data": {"backup_data_tampered": True},
    "recovery_identity_unavailable": {"restore_error_kind": "recovery_role_unavailable"},
}
