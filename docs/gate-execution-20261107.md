# Six-gate execution checklist — 7 November 2026

Authority: original checklist positions 10, 11, 12, 16, 17 and 18 in
`workflow.md` section 12, interpreted with sections 7.1 and 9. The original
count is 12/18. The user reconfirmed this session that no AWS account, real
workload or hosting environment is available. No paid resources are authorized.
Generated local evidence must not be labeled provider or hosted evidence.

## Execution checklist

| Gate and original criterion | Existing evidence | Work to execute / outstanding requirement |
| --- | --- | --- |
| 17. Formal composition proof and closest-work novelty assessment | Conditional reuse/composition arguments; known-key projection closure; eight full-policy and 338 selected-state comparisons; counterexamples | Refresh primary-source novelty assessment; distinguish finite evidence from general refinement; broaden/reproduce model comparisons and keep unresolved proof premises explicit |
| 16. Wider independent model coverage, timing-branch experiments and production capacity qualification | Numeric references, PRISM comparisons, branch dependency benchmark | Reproduce independent suites; measure sequential updates including preparation, memory and slower edits; sustained local capacity/failure tests; browser checks; representative production workload remains external |
| 10. Live user-selected AWS inventory and independent provider semantic conformance | Restricted IAM/STS collector, offline SDK conformance and encryption parsers | Verify collector safeguards; implement a reviewable qualification evidence package and refusal checks; real collection and positive/negative provider experiments blocked by no AWS account |
| 11. Reviewed real application recovery contract and isolated restore evidence | Contract/review APIs, modeled restore/validation, workspace recovery | Prepare owner review, isolated restore protocol and independently checkable evidence integrity; real application restore blocked by no workload/account |
| 12. AWS-conformant timed Mode B, session/propagation uncertainty and partial observation | Local timed/hidden-state models and committed-time comparisons | Prepare measured event/session/observation recording and validate declared assumptions; real provider timing/session observations blocked by no account |
| 18. Hosted deployment, team access and capacity qualification | Compose, PostgreSQL migrations, durable worker, permissions, backups | Recheck deployment configuration; fresh isolated PostgreSQL integration, restart/recovery and sustained local experiments; container runtime if available; hosted qualification blocked by no target |

## Required final verification

- [ ] Complete backend suite with retained log and machine-readable results.
- [ ] Complete frontend tests and production build.
- [ ] Explicit isolated PostgreSQL integration; container runtime where available.
- [ ] Independent research reproduction and matched performance experiments.
- [ ] Browser acceptance on available supported browser surfaces.
- [ ] Evidence manifests, source hashes and reproduction commands.
- [ ] Per-gate final assessment against the unchanged original criteria.

## Environment observations

Docker CLI exists but cannot reach its daemon socket. Launch by application name
fails because Docker is not registered as an installed app; investigate available
local alternatives before treating container execution as blocked. Native
PostgreSQL commands and Chrome are installed. Existing normal runtime databases
are user-owned and must not be used for qualification fixtures.
