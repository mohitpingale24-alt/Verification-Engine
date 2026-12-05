# Mac scanner / Docker evidence — copied 2026-11-30 (macmerge)

**Source:** Mohit's MacBook Air, `/Users/mohit/College/ERI/artifacts/validation/`
**Produced on the Mac:** 2026-11-30 (candidate-20261130 run ~16:18–16:33 UTC;
qualification-20261130 run ~02:40–02:57 UTC). **Copied to this VM by
`files.upload` on 2026-11-30 ~22:40 IST; every file below was SHA-256-verified
against the Mac's own candidate manifest
(`artifacts/validation/candidate-20261130/manifest.json`, overall
`863c7bb9a4e0270630fa7f024ab9a962a6b45f511335e47356f081087fd5a312`) where it is
in manifest scope. Files outside manifest scope list their observed hash
instead — no manifest cross-check exists for those three.**

**Honesty label:** these are genuine scanner/tool outputs produced on the Mac.
They were NOT produced in this VM, and nothing here proves Docker or scanner
behaviour in this VM — Docker is absent here (`which docker` → nothing), so
all Docker-dependent functionality stays explicitly unqualified in-VM. Do not
present these files as VM evidence. They exist here so the Mac-side acceptance
tests (see `../MAC_MERGE_PLAN.md` §6) can be re-run against the same inputs,
and so `image_runtime.assessment()` can be exercised against real pinned
evidence with `CSX_PAYMENTS_IMAGE_EVIDENCE=<this dir>/payments-image`.

## Files

### `payments-image/` — Syft SBOM + Grype report for the pinned payments image
| File | SHA-256 | Notes |
|---|---|---|
| `payments-image.sbom.json` (1,460,295 B) | `382aa2bedf00e74389a47407380d764030eaa4b39b45d577b75e24b29484321e` | Syft SBOM, 30 artifacts incl. `sqlite-libs`, `python-3.15-runtime`. Matches the Mac trust pin `sbom_sha256`; `source.metadata.imageID` and `userInput` match the pin's `image_id` / `docker_id`. |
| `payments-image.grype.json` (42,127 B) | `5467c9c589ba446d55d20c118430a7ec579d4fd1a5a67601027f2fd759feedf4` | Grype report, 6 matches, no `ignoredMatches`, DB `valid: true`, built `2026-11-30T06:29:54Z`. Matches the Mac trust pin `grype_sha256`. |

### `native-scans/` — per-release offline Syft (CycloneDX) + Grype, 3 release digests
| File | SHA-256 |
|---|---|
| `0a466f1ce6788ddeb55d77afb54736c02a56356848aecdb8ce4e00b58a748e6c.cdx.json` (1,056 B) | `d08de73c43c2c3a0a3694625bb3c639ef55294934eb9c16cf75a12b617422e61` |
| `0a466f1ce6788ddeb55d77afb54736c02a56356848aecdb8ce4e00b58a748e6c.grype.json` (259,751 B) | `feea4741e1acd575d9352f671a5a05a3e824c57e4323e1fe28b82e4149f99154` |
| `8cbeb3c47503f1f7311f54add1aea1555f26b57745db3dc49e2a978254cecdfb.cdx.json` (1,056 B) | `fefaa72ca6d839a03561da7b7cd36a4ad3ed82a1ef947021a64c222422df1b42` |
| `8cbeb3c47503f1f7311f54add1aea1555f26b57745db3dc49e2a978254cecdfb.grype.json` (259,751 B) | `d057e7ee41667ac93be19bb1eb65d5b22707ecb42809fc712cef1ba348cb47aa` |
| `99b88cd76e640e2f1960a0faa6a14147a4bf3f2ee4e90a2cd3f5cb18b706a554.cdx.json` (1,056 B) | `0d5bad714169c94947d4dfc014b61681dbd5530b7cd2eb6bc605fd95fdf03db5` |
| `99b88cd76e640e2f1960a0faa6a14147a4bf3f2ee4e90a2cd3f5cb18b706a554.grype.json` (259,750 B) | `02dc6164dfdd2fc9128183d825b1c1e53ba417681cfe115fc14d607a7f5f38cc` |
| `index.json` (1,697 B) | `dfd4285263d104b724ab2273e0576e558a9d102d79563c12bc8a006548479e3a` |

Built by the Mac-only `scripts/scan_payments_releases.py` (offline Syft + Grype,
dated Grype DB, CPE matching required). The three digests are the payments
release SHAs (2.0 = `0a466f1c…`, 1.0 = `99b88cd7…`).

### Other Mac-produced evidence (outside the candidate manifest — hashes observed at copy time, no manifest cross-check)
| File | SHA-256 | Notes |
|---|---|---|
| `osv-requests.json` (1,455 B) | `1806b80dae6bb3551c368c7869c6bf905adf4063271c530fd585dae4cfd23e4a` | Recorded live OSV requests, `qualification-20261130` morning run. Keys: `fetched_at`, `findings`. The only `*osv*` file on the Mac. |
| `postgres-docker.log` (1,070 B) | `fa4644809085364a797ea5e248d89c43a250a71a69a376ac7eb81db4f799b430` | Docker Postgres lifecycle log, `candidate-20261130`. First line: `[PASS] lifecycle (protected backup) -- protected lifecycle + app healthy after restore`. Proves Docker Postgres ran on the Mac; does not prove it runs here. |
| `postgres-discovery.json` (2,423 B) | `6e461270467ebf35cf23150dc1a276902484e6cb8426cca3a4cb920d15be94b7` | Live Postgres discovery result, `qualification-20261130` morning run. Keys: `status`, `detail`, `resources`, `gaps`, `telemetry`, `latency_ms`. |

## Not copied (referenced by Mac path only)
- `artifacts/validation/candidate-20261130/final/native-advisory-impact.json` (166,204 B) — advisory-impact analysis; generated analysis output, not a raw scanner report.
- `artifacts/validation/candidate-20261130/` (283 files) and `qualification-20261130/` (59 files) in full — qualification runs incl. browser screenshots, logs; too large and Mac-side by nature.
- `artifacts/validation/payments-grype-20261129/` and `payments-python314-assessment/` — superseded 2026-11-29 scan sets.
- `runtime/cloudsentinel.db` — live SQLite workspace DB; never copied blindly.
- No Trivy evidence exists anywhere on the Mac (name search: 0 matches). Scanners are Syft + Grype + OSV only.
