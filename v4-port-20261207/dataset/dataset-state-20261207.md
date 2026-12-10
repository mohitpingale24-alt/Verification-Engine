# Dataset state check — CSX-SRB (Alpha), 2026-12-07 ~19:25 IST

**Purpose:** final self-audit of the whole dataset work dir
before the Mac returns — every number re-run from scratch,
not trusted from earlier runs. **All 6 checks PASS.** No
check failed; nothing was fixed, re-fetched, or rebuilt for
this audit (read-only commands only). VM only, no Mac touch.

Work dir: `~/workspace/v4-work/csx-srb-dataset/`.

## Check 1 — shipped manifest hash + SHA256SUMS 13/13

Commands (from the dataset root):

```sh
sha256sum manifests/dataset-manifest.json
sha256sum -c manifests/SHA256SUMS
```

Result: **PASS.**

- `c11808f0e6a04658a7b57de2f49d4352e9d5a6b9c31a72656230540d8b3839f8  manifests/dataset-manifest.json`
- All 13 lines OK: 12 artifacts + the manifest
  (`raw/kev.json`, `raw/epss_scores-current.csv.gz`,
  `raw/enterprise-attack.json`, both OSV, both NVD, both
  CVE.org, all 3 Zoo, `manifests/dataset-manifest.json`).

## Check 2 — normalised record counts

Command (from the dataset root):

```sh
wc -l normalized/kev.jsonl normalized/epss.jsonl normalized/attack.jsonl \
     normalized/osv.jsonl normalized/nvd.jsonl normalized/cveorg.jsonl \
     normalized/zoo.jsonl
```

Result: **PASS** — KEV **1,814**; EPSS **3**; ATT&CK **706**;
OSV **2**; NVD **2**; CVE.org **2**; Zoo **3**; **total 2,532**.

## Check 3 — NVD `record_sha256` against the stored files

Command (canonical-JSON hash of
`vulnerabilities[0].cve`, recomputed from the stored raw
files):

```sh
python3 - <<'EOF'
import json, hashlib
for cve in ('CVE-2020-14343', 'CVE-2023-32681'):
    d = json.loads(open(f'raw/nvd-{cve}.json').read())
    rec = d["vulnerabilities"][0]["cve"]
    can = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    print(cve, '->', hashlib.sha256(can.encode()).hexdigest())
EOF
```

Result: **PASS** — both MATCH the expected values:

| CVE | `record_sha256` |
|---|---|
| CVE-2020-14343 | `ba2ef0e72c1491652cd5791b74616510fa4dbfc993444f135d19324ae1284af7` |
| CVE-2023-32681 | `e950643b533c11ae5c52ac4413ca5893cba75a4f77448a10345309214d3eee3a` |

## Check 4 — P11 verification pack

Commands:

```sh
ls p11-verification-pack/ | wc -l
(cd p11-verification-pack && sha256sum -c pack-SHA256SUMS)
```

Result: **PASS** — **11 files**; `pack-SHA256SUMS` verifies
**10/10** (README, dataset-manifest.json, SHA256SUMS,
manifest-change-note, reproduction, independence-statement,
beta-contract, refetch-evidence, mac-refresh-package-note,
datasets-README).

## Check 5 — Mac refresh package

Commands:

```sh
find mac-refresh-package -type f | wc -l
(cd mac-refresh-package && sha256sum -c package-SHA256SUMS)
```

Result: **PASS** — **7 files**; `package-SHA256SUMS`
verifies **6/6** (build_manifest.py, acquire_records.py,
manifest + SHA256SUMS, evidence manifest copy, landing note).

## Check 6 — shipped manifest was not rebuilt

Commands:

```sh
stat -c '%y %n' manifests/dataset-manifest.json
sha256sum manifests/dataset-manifest.json
```

Result: **PASS** — mtime `2026-12-07 13:09:33 UTC` (the
SNAP-review rebuild; untouched since — the `record_sha256`
test build ran in a disposable dir, not here), hash still
`c11808f0e6a04658a7b57de2f49d4352e9d5a6b9c31a72656230540d8b3839f8`.

## What is still pending (not a failure — recorded as pending)

- **Mac re-landing:** the Mac still carries manifest
  `a488dacc…` and the old scripts; the refresh package is
  assembled (`mac-refresh-package/`, 7 files, 6/6) and waits
  for the Mac to return + MacBook verification. Recorded in
  `p11-verification-pack/mac-refresh-package-note.md`.
- **Next manifest build:** the shipped manifest does not yet
  carry `record_sha256` (built before the field existed).
  The next build — sequenced in
  `mac-refresh-package/mac-refresh-landing-note.md` — will
  produce a new hash, recorded then.
- **EPSS `--cve-file` gate:** not opened (Beta has designed
  no EPSS use). `--all` stays DO NOT RUN (~334 MB).
