# Local delivery guide

CloudSentinel-X runs locally with Python 3.12, Node.js 24 and the pinned
open-source dependencies. Cloud access defaults to disabled. No cloud account
or paid model API is required for analysis.

## Start and use

Follow README.md installation steps, build the frontend, then run:

```sh
.venv/bin/python scripts/start.py
```

Open http://127.0.0.1:8020 and create the owner account. Import an inventory using
the downloadable schema and preflight validator. Create a recovery contract,
select its inventory, review missing references, and queue an assessment. Inspect
its assumptions, counterexamples and retained policy branches. Export the
assessment and strategy bundle for independent replay. A verified finite model
is not evidence of a completed real restore.

## Recheck exported policies

Provide a separate updated-input JSON containing exactly snapshot, contract and
bounds. Preserve the original bundle and use a new output path:

```sh
.venv/bin/python scripts/requalify_strategy.py --bundle original.json --updated-inputs updated.json --output recheck.json
```

The optional `--dependency-mode physical_predicates` permits reuse across
specific timing/outcome changes while replaying every transition. It is
experimental and slower on the measured small workloads. The default remains
the conservative complete-dependency mode. For the local research CLI, choose
`--dependency-mode branch_dependencies` to reuse checked node obligations
when the recorded model facts and incoming belief still match. The output
reports reused and recomputed nodes and branches. Each CLI invocation prepares
the baseline anew. A Python caller can retain a `ModelRequalificationSession`
for multiple updates to the same original policy. See the
[scope and equivalence argument](branch-recheck-soundness.md).

## Reproduce research

```sh
.venv/bin/python scripts/run_local_research.py --output-dir artifacts/validation/new-run
.venv/bin/python scripts/validate_requalification.py --case-set extended --dependency-mode physical_predicates --repetitions 5 --output extended-new.json
```

Use new paths: retained evidence is never overwritten. The extended set combines
observation lag, containment delay, validation delay and optional restore failure
across five existing structural families. Its 60 cases were frozen before this
measurement. All old policies fail these interventions; this set measures
rejection correctness, not successful-update accuracy or external generality.

## Delivery limits

The working application, CLI, generated experiments and reproducibility tools
are available locally. The [browser acceptance follow-up](browser-acceptance-followup-20261104.md)
records the observed import, readiness, policy navigation, model recheck,
download, keyboard and mobile-width checks, along with the scope still open.

The [branch rechecking benchmark](branch-recheck-benchmark-20261104.md) measures
a benefit for repeated unchanged or descriptive updates on larger generated
policies. Single updates including baseline preparation and the measured timing
edits still favor complete replay. The [matched PRISM comparison](external-recovery-prism-20261104.md)
records 42 agreeing external verdicts and 30 agreeing selective update checks
for a narrow fixed recovery policy. General formal refinement, broader external
comparisons, real provider behavior, actual restores and hosted operation
remain separate acceptance items.

## Source release archive

Create a new ZIP with the maintained packager:

```sh
.venv/bin/python scripts/package_local_release.py --output CloudSentinel-X-local.zip
```

The archive includes application source, tests, documentation, scripts, pinned
requirements and the built frontend. It excludes normal runtime databases,
session secrets, dependency installations, generated caches and unrelated
coursework. RELEASE_MANIFEST.json records every included file hash; the packager
reopens and verifies all archived contents. Install dependencies following the
README on the destination machine. This is not a self-contained Python runtime.
Research reports are retained separately in artifacts/validation; packaging does
not turn incomplete UI acceptance or research hypotheses into completed claims.

## Recheck within the dashboard

Open a saved assessment with a complete strategy certificate. In its timed
strategy view, use **Recheck a changed model**, then **Load original inputs**.
Edit the hypothetical JSON and select the checking method. **Recheck policy**
returns the model verdict and a downloadable report. Editing the draft or
switching methods clears the previous result; loading another assessment starts
a new draft. Requests use the signed-in session and normal CSRF/role controls.
Reviewers retain read-only access and cannot run this POST action.

The server obtains the original certificate and baseline facts from the saved
assessment, not from uploaded claims. It verifies that baseline again, then
checks the hypothetical inputs. Each replay has a two-second work limit and a
20,000-state limit. Results do not update the stored inventory, contract,
assessment or evidence qualification; only a status-only audit event is saved.
The downloadable result is not automatically stored as a new assessment.

The recheck panel also supports **Open updated model file**, **Reset to original**
and **Save input draft**. Its guided editor exposes existing contract names,
collection timestamps, recovery deadlines, validation-failure outcomes and KMS
key states. It does not invent missing model fields. A searchable, paged change
preview shows the original and edited values; arrays are compared by position.
The full JSON editor remains available for other declarations. These controls
edit a hypothetical draft, not saved inventory or cloud resources.

A passing dashboard recheck now offers **Download complete verification bundle**.
The server builds this bundle from the accepted candidate and the exact submitted
inputs. Run `scripts/verify_strategy_certificate.py --bundle <downloaded-file>`
to check it independently offline. Failed or unresolved rechecks do not emit a
bundle. The saved original assessment is unchanged.
