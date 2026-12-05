# December 5 acceptance resumption

The closure report identifies the interrupted merged working copy, prepared 7e/7f scripts, Addendum 275 and Item 16 drafts as inputs to the next acceptance steps. Those inputs were absent from the connected Mac filesystem and available chat records. The private remote exposed only main at `4de7463ec3cbbfe9cc4bb2a7499f0581f7cb3ee5`.

The Mac source reproduced all 465 hashes in the earlier 8f84e4ac candidate manifest. This verifies the state of that checkout. The closure report describes a later, unplaced merge with corrections absent on the Mac. In a fresh disposable database, the Mac refused a PostgreSQL DSN with a forbidden option with HTTP 422 and no denial-audit row. A validly shaped but unallowlisted DSN returned HTTP 422 and added one denial row. This comparison identifies the source gap without running a database connection or changing the user workspace.

The live Mac database and workspace backup both reported migration 0022, integrity ok and zero foreign-key violations. The existing code, frozen archives and user data were preserved. No deployment or GitHub push occurred.

## Mac Validate-success evidence

The actual pinned image was scanned using Syft and the Grype database built on December 5 at 06:20:24 UTC. Grype returned one Medium, one Low and one Negligible match. The temporary test copy bound the new report hashes to the existing image identity. Its owner approved the matching manifest through the browser.

The browser ran the SQLite lab to obtain a genuine release and backup pair. In Recovery Selection it chose and approved 2.0@backup, evaluated and approved its execution, restored it, clicked Validate and exported the results. The execution succeeded, recorded 0.282 seconds and zero lost orders, and validated three payments totaling 4,125 cents after an authenticated write. The independent replay verified the exported bundle.

The disposable Validate run is evidence for the earlier Mac baseline with refreshed trust inputs. The same control must be checked on the reconciled merge before final acceptance. Physical VoiceOver verification is pending.

## Commands and retained evidence

- Advisory refresh and scan used `grype db update`, `syft docker:<pinned-id> -o syft-json` and `GRYPE_DB_AUTO_UPDATE=false grype sbom:<sbom-file> -o json`.
- The Playwright run used `node -r <absolute-path>/validate-browser.cjs scripts/qualify_payments_browser.cjs operations` from the disposable copy, with `CSX_PAYMENTS_IMAGE_EVIDENCE` set to this evidence directory.
- Replay used `.venv/bin/python -O scripts/verify_local_lab.py <absolute-path>/validate-run/validated-lab-bundle.json` from that disposable copy.
- The source comparison is in `mac-reconciliation.json`. The protected validation evidence is in `validate-run/`. The no-contact PostgreSQL denial comparison is in `r4-l1-mac.json`.
