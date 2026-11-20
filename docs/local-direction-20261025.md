# Local workbench and research release — 25 October 2026

The active target is the [local research program](local-research-program.md): a
free local workbench with falsifiable research claims and a usable evidence
pipeline. The older 12/18 count belongs to the combined cloud/research checklist;
it does not imply six unavailable cloud tasks are prerequisites for local use.

## Delivered

- Fresh Settings/environment/Compose configurations disable cloud access. Explicit
  opt-in retains the existing restricted collector; normal local use requires no
  cloud account or paid API.
- The inventory dialog downloads the authoritative JSON schema, validates before
  saving, shows field-level errors and record counts, and requires fresh validation
  after every name/JSON edit. Old asynchronous responses cannot approve a newer
  draft. An accepted structure does not claim complete facts or safe recovery.
- Authenticated preflight uses the exact import model and has no persistence
  side effects. Saving independently validates again. Diagnostics omit values
  and cap displayed errors at 100 while disclosing the total.
- A selected-policy explorer now follows retained observation branches with Back/root navigation, node search, and complete paged lists. It displays the recorded verification status separately and does not perform or imply a new proof.
- Contract details now load the full selected inventory and check workload,
  backup, key and principal references, including additional-operation and
  validation-action principals. Missing references, recorded gaps, incident and
  collection times, and declared/measured validation are visible before running.
  This informational panel permits assessment of incomplete evidence and never
  labels input readiness as safe containment or successful recovery.
- One command now reproduces nine existing research suites into a new evidence directory with retained reports, logs, source hashes and explicit failures.
- Architecture, workflow and research documentation now separate local acceptance
  from provider/real-restore/hosted qualification. The research review adds RRE and
  proof-reuse prior art and proposes a concrete, testable next contribution.

## Verified

| Check | Result |
| --- | --- |
| Complete backend suite | 3,975 passed; 11 opt-in PostgreSQL cases skipped |
| Frontend checks | 65 passed, including six import-state/render, ten policy-explorer and ten contract-readiness checks |
| TypeScript and production build | Passed |
| Isolated local HTTP | Invalid/valid preflight, schema availability, cloud-disabled mode and unchanged workspace counts passed |
| Served frontend | Normal app HTML and assets match the new build |
| Normal workspace | Backed up, restarted, still at first-account setup; table counts unchanged |
| Unified research run | All nine suites passed with unchanged sources; 99 policies checked and 2,791 corruptions rejected |
| Retained-policy presentation | All 99 actual certificates parsed and rendered through the integrated assessment component: 5,950 nodes and 11,865 branches; this is not browser interaction or visual QA |
| Research runner failure controls | Eight tests passed |
| Independent code review | Backend/import and integrated inventory loader reviewed; additional-operation principal omission fixed and regression checked |
| Browser QA | Existing overview/sign-in observed in isolated workspace; browser use became disabled before the new import, explorer and readiness interfaces could be visually verified |

The normal app remains at http://127.0.0.1:8020 with cloud access disabled.
The disposable test service on port 18025 was stopped. No generated inventory
or test account was saved in the normal workspace. The private local backup is
under runtime/backups/before-local-direction-20261025.

The retained report is `artifacts/validation/local-direction-20261025.json`.
The nine-suite manifest is `artifacts/validation/research-run-20261025/manifest.json`;
the certificate presentation check is `artifacts/validation/policy-explorer-20261025.json`.
The eight new runner tests were executed separately after the full backend run;
they are not included in the 3,975 count.
The PostgreSQL integration evidence from 23 October was not rerun: this release
adds no database migration or database-specific query. The installed test-client
deprecation warning remains; it is not a test failure.

## Outstanding local work

The proposed incremental policy requalification algorithm is not implemented or
proved. Its held-out matched research experiment and new-interface visual QA
remain substantive work. Do not represent this release as completing those tasks
or establishing greater novelty. The local pipeline is implemented and its
established validation suites are reproducible; the proposed research extension
and interface usability require their separate acceptance checks.
