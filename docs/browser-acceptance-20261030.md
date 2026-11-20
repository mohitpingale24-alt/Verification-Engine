# Browser acceptance checkpoint — 30 October 2026

## Scope and isolation

A representative desktop browser check used the in-app browser and an isolated
service at `http://127.0.0.1:18030`. All accounts, inventories, contracts and
assessment inputs were generated test data under
`/private/tmp/csx-ui-qa-20261030-b`. Cloud access and the embedded worker were
disabled. The normal application's database was not used or modified.

`scripts/prepare_ui_qa.py` creates a new isolated directory, validates the generated
inventory and contracts through the application API, computes a real assessment
from generated inputs, and saves that assessment only in the test database. Its
retained policy had eight nodes and nine branches. No canned positive result was
substituted for computation.

## Observed browser results

| Check | Result |
| --- | --- |
| Existing test account sign-in | Passed; workspace navigation became visible |
| Cloud-disabled presentation | Passed; collection button disabled and local-mode explanation visible |
| Inventory import dialog | Passed; schema-download control, name/JSON fields and validation controls visible |
| Invalid input preflight | Passed; `{}` produced five precise required-field errors and import remained disabled |
| Structurally valid input preflight | Passed; generated empty inventory accepted with zero record counts and explicit “Nothing has been saved yet” wording |
| Draft edit invalidates prior approval | Not completed; browser access was disabled at the edit action |
| Complete/missing-reference contract readiness | Not completed in browser |
| Policy branch navigation, back and search | Not completed in browser |

The invalid-input screenshot was visually inspected at a 1280×720 viewport. The
modal and error summary were legible without overlapping content. The dialog
body scrolls; this single viewport does not establish usability of every field
or bottom control. No responsive/mobile, keyboard-only, screen-reader, visual
regression or exhaustive interaction acceptance is claimed.

## Blocker and cleanup

Browser tools initially worked. The subsequent attempt to edit the accepted
draft returned `Local browser use is disabled in Work settings`. No alternate
automation mechanism was used to bypass that setting. The remaining interactions
are unverified. The isolated test service was stopped after the partial check.

The screenshot is retained as
`artifacts/validation/browser-20261030/import-errors.jpg`; the machine-readable
checkpoint is `artifacts/validation/browser-acceptance-20261030.json`.

![Generated invalid-input preflight](../artifacts/validation/browser-20261030/import-errors.jpg)
