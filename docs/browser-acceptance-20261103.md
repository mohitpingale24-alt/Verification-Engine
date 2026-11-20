# Browser acceptance — 3 November 2026

An isolated generated workspace at port 18030 was used; normal runtime data was
not touched. Sign-in succeeded. The generated assessment detail and containment
strategy view rendered. Its selected-policy explorer displayed eight nodes and
nine branches. Following the first branch changed the selected node from
containment to recovery and displayed backup:StartRestoreJob plus two successor
branches. Back navigation was invoked, then the recheck panel loaded the original
snapshot, contract and bounds into its editable field.

The recheck button was invoked, but the captured snapshot was not scoped to its
result. The subsequent attempt to confirm the result returned `Local browser use
is disabled in Work settings`. Therefore successful result display, edit-driven
invalidation, download behavior, contract readiness, keyboard/mobile acceptance
and full visual QA are not marked passed. Application integration tests establish
server behavior separately; they do not substitute for these browser checks.

This supersedes only the previously unobserved forward branch-navigation and
original-input-loading checks. No screenshot was retained in this pass. The
isolated service should be stopped after checkpointing; its generated data is
retained under /private/tmp/csx-ui-final-20261103 for reproducible follow-up.
