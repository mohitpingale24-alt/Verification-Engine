# Browser acceptance follow-up — 3–4 November 2026

The in-app browser exercised the built application at `127.0.0.1:18030` using
the generated workspace from `scripts/prepare_ui_qa.py`. The service used the
isolated database under `/private/tmp/csx-ui-final-20261103` with cloud access
and the embedded worker disabled. This follows the [partial browser checkpoint](browser-acceptance-20261103.md).

| Check | Observed result |
| --- | --- |
| Sign-in | The generated account opened the inventory workspace. |
| Inventory preflight | `{}` produced five field errors. Valid generated input enabled import. Changing the name cleared the approval and disabled import again. |
| Contract readiness | A complete contract showed reference readiness. The incomplete contract identified the missing required-operation principal and displayed next steps. |
| Saved policy explorer | Followed a branch from containment to recovery, used Back, searched for `application:Validate`, opened a match and returned to the root. |
| Recheck and edit invalidation | Loaded original inputs, replayed successfully, then confirmed that renaming the contract removed the old result and exports. Both checking methods verified the renamed draft. Switching methods cleared the previous result. |
| Refusals and error recovery | A possible application validation failure invalidated the policy and removed certificate export. Changing the deadline required a new assessment. Malformed JSON showed an error. Reset restored the original draft. |
| Evidence downloads | Downloaded a recheck report and a complete bundle. The offline verifier accepted the downloaded bundle with eight policy nodes, nine observation branches and three validated terminal states. |
| Desktop keyboard | Activating Skip to workspace kept the saved assessment route and focused its main content. Escape closed the import dialog and returned focus to its trigger. |
| Mobile keyboard | Tab skipped the closed menu. Enter opened it and moved focus inside. The next Tab reached the first destination. Escape closed the menu and restored focus to the opener. |
| Mobile width | At 390 CSS pixels, the page fit the viewport and the wide inventory table remained scrollable inside its panel. |

The browser serializes a tick duration of `1.0` as `1`. The recheck had treated
that as a different schedule. The clock comparison now accepts the equivalent
numeric representation and still refuses an actual change in tick duration.
The skip link now moves focus without changing the route. The mobile menu is
hidden from keyboard focus while closed and moves focus inside on open.
Visually hidden table labels stay inside the table's scroll container.

The backend suite passed 4,086 tests with 11 optional PostgreSQL checks skipped.
All 72 frontend tests and the production build passed. The isolated service
was stopped after testing.

[Recheck report](../artifacts/validation/browser-acceptance-followup-20261103/policy-recheck.json),
[downloaded bundle](../artifacts/validation/browser-acceptance-followup-20261103/rechecked-verification-bundle.json),
[offline verifier result](../artifacts/validation/browser-acceptance-followup-20261103/offline-verification.json),
[recheck screenshot](../artifacts/validation/browser-acceptance-followup-20261103/verified-recheck.jpg),
and [mobile inventory screenshot](../artifacts/validation/browser-acceptance-followup-20261103/mobile-inventories.jpg).

The check covered a representative generated workflow in one browser. Other
browser engines, physical mobile devices, screen-reader use, and creating a
new contract and running its assessment from scratch are outside this record.

The later branch rechecking pass also exercised the dashboard at 320 CSS
pixels. Malformed JSON produced a field error, a possible validation failure
removed the bundle export, and resetting to the original inputs restored a
verified result and export control. The page fit the viewport throughout
these checks. Safari automation approval was declined, so this run adds
narrow-screen coverage in the existing browser. [Recovery screenshot](../artifacts/validation/browser-acceptance-followup-20261103/narrow-failure-recovery-20261104.jpg)
