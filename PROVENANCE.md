# PROVENANCE — integrated/ (Task I03, foundation of the I-series)

**Created:** 2026-12-01 ~17:12 UTC (22:42 IST), by GPT 4. (The
integrated/ directory itself carries dev/'s preserved mtime
13:59:21 UTC — that is the source timestamp, not the copy time.)
**Base:** `~/workspace/eri_data_collection/dev/` (head 0018, post-freeze
tasks 1–4D.4, 5, 5B, 6, 7, 7B, 7C, 8B, 9, 10, R03/R03B/R05 ports,
allowlist at 0014) — full tree copy so every verified dev/
correction survives.
**Method:** `rsync -a --exclude=.git --exclude=node_modules
--exclude=runtime --exclude=.venv --exclude=__pycache__
--exclude=.pytest_cache --exclude=.tmp-test
--exclude=acceptance/step4-work dev/ integrated/`
(dev/ has no .git; frontend/node_modules/ was excluded as
regenerable.)
**Byte-identity check (before any edit):** `diff -rq` with the same
exclusions reports dev/ and integrated/ IDENTICAL.
**Exclusions (per I01 §6/§9):** `runtime/`, `.venv/`,
`__pycache__/`, `.pytest_cache/`, `.tmp-test/`,
`frontend/node_modules/`, and explicitly
`dev/acceptance/step4-work/` (scratch DB + session.key — preserved
in dev/, never copied here; fresh disposable DBs for merged work).
**Chain overlay source:** `~/workspace/eri_data_collection/mseries/`
(the verified 0022 chain — M01 report, M02 build, M03–M07 verified
no defect on any path): versions 0019–0022, env.py, the five
`index=True` lines in database.py, the five gaps_*.py modules
(byte-identical, content owned by I05/I06/I07), test_m02.
**Hold:** GPT 2 confirmed the I03 hold before any edit
(Addendum 68). Pin decision (GPT 2, Addendum 68): I03 does NOT
retarget any revision-string pin — I09 owns every pin (I01
§4.5/§10.9); test_9's six head-pin failures in this tree are the
known-stale state for I09. The brief's retarget instruction is
superseded by the confirmed plan on this point.
**Scope (integrated/ only):** I03 owns database.py (union),
migrations/env.py, versions/* (the 0022 chain), test_m02 and the
I03-owned test files (§10.3). Never write to dev/, app-gaps/ or
mseries/; never modify a frozen candidate. This target is owned by
the I-series until freeze.
