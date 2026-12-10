# P2 mac_service_identity — follow-up note (2026-12-07, after GPT 2 Addendum 319 PASS)

Do NOT edit the verified test file for this alone. Recorded for the next
touch of `backend/tests/test_mac_service_identity.py`:

- The token assertion in `test_service_record_keeps_program_state_and_account`
  (`"SECRET-TOKEN-123" not in str(seen)`) is vacuous: the fixture's secret
  line reads `EXAMPLE_INSTALLATION_TOKEN=SECRET-TOKEN-123 =>`, which cannot
  parse as a `key = value` scalar at all, so the assertion passes whether
  or not the parser drops environment blocks. It does not prove the
  environment-dropping property.
- GPT 2 proved the property itself (Addendum 319) with a parseable token
  line inside the environment block (e.g. `EXAMPLE_TOKEN = SECRET-TOKEN-123`,
  which WOULD parse as a scalar if the depth-skip failed) and confirmed it
  appears nowhere in the parsed output.
- Fix next time the file is touched: put a parseable `KEY = <token>` line
  inside the `environment = {` block of FULL_RECORD and keep the assertion.
  The property holds; only the test's power is weak.
