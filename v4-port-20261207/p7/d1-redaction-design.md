# D-1 fix design — redact the snapshot detail endpoint

**Status:** Design only. No code, no endpoint changes, no Mac touch.
**Finding:** D-1 (Low, pre-existing, widened by one page) in Red
Panda's fresh security review `security-review-20261207b.md` (§1):
`GET /api/inventories/{record_id}` returns the full unredacted
stored payload to any signed-in user.
**Verifies:** MacBook verifies this design before any implementation.
The implementation needs its own MacBook verification before landing.

## §0 The premise correction — read this first

D-1 says "the graph redacts, the snapshot doesn't", and the fix
says "redact principals in `inventory_view(detail=True)` (the same
redaction the graph applies)". That premise is inaccurate as a
statement about ARN strings, and the design below is built on the
corrected premise. Verified by running the code, not by reading the
review:

- The graph's redaction is `_redacted_id` → `redact_text`
  (`security_graph.py:201-208`, "every id the projection returns
  goes through redact_text — node ids, edge endpoint ids, principal
  ARNs, source_record_id"). `redact_text`
  (`data_collection/redact.py`) matches AKIA-style keys, 40-char
  secrets, tokens, DSNs, PEM blocks — it does **not** match a plain
  ARN. Run against the P7 fixture's principal:
  `arn:aws:iam::123456789012:user/deployer` → unchanged.
- The P7 graph response proves it: the PRINCIPAL node id **is** the
  full ARN (`arn:aws:iam::123456789012:user/deployer`), label
  `deployer`. The graph exposes full ARNs to any signed-in user
  today.

What the graph actually provides is a **minimal shape**, not ARN
redaction: for principals, only the ARN + name (no
`identity_policies`, no `trust_policy`, no `permissions_boundary`,
no `session_policies`, no `coverage`); for resources, only ids and
labels (no `properties`, no `tags`, no `evidence`). The first
review's line "Node ids, labels and ARNs are already redacted
server-side" is true of the shape and of `redact_text`'s secret
patterns, but not of ARN strings.

Two consequences follow, and they decide the whole fix:

1. **"Apply the same redaction the graph applies" can only mean the
   shape reduction** — reduce the detail payload's principals to
   what the graph exposes (ARN + name), and its resources to what
   the pages need (§2). Running `redact_text` over the payload
   changes nothing for ARNs (proven above); it is still applied as
   a second layer (§2), because it catches real secrets if one ever
   appears in a kept field.
2. **A test asserting "the detail payload contains no full ARN"
   cannot pass under any fix that keeps the five consumers working**
   (§4, §6). Full ARNs are load-bearing identifiers: the Twin
   uses them as node ids and join keys, Assessments filters role
   choices through `roleArnPattern` (which requires `\d{12}` — a
   masked account fails it), Contracts submits them as contract
   values (the backend validates ARN shape), Inventory searches
   and displays them, and the graph's own node ids are full ARNs,
   so a masked detail ARN would no longer join to its graph node.
   The right test is defined in §6; the "no full ARN" test is
   recorded there as explicitly rejected, with the reason. If
   MacBook wants no ARN anywhere, that is the account-masking
   decision (H2) — a programme-level identity change, not a D-1
   fix — and it is costed in §5.

Nothing in this design hides account IDs from signed-in users. The
graph already exposes them. What this fix hides is the policy
documents and the full resource properties — the marginal exposure
the detail endpoint adds over the graph. That matches the Low
rating.

## §1 The endpoint and the leak, precisely

- **Route:** `GET /api/inventories/{record_id}`
  (`backend/app/main.py:592-598`, `require_user` — any signed-in
  user, including reviewer and collaborator).
- **View:** `inventory_view(record, True)` (`main.py:118-126`):
  the list shape (`id`, `name`, `account_id`, `regions`, `source`,
  `created_at`, `resource_count`, `gap_count`) plus, when
  `detail=True`, `result["payload"] = record.payload` — the full
  stored payload, verbatim, no redaction.
- **What the payload carries** (`schemas.py`, `InventoryPayload`):
  top-level `account_id`, `regions`, `collected_at`, `source`;
  `resources[]` (each: `id`, `type`, `name`, `account_id`,
  `region`, `properties`, `tags`, `evidence` — free-form collector
  records); `principals[]` (each: `arn`, `account_id`, `name`,
  `identity_policies`, `permissions_boundary`, `trust_policy`,
  `session_policies`, `coverage`); `relationships[]`
  (`source`, `target`, `kind`); `gaps[]` (`service`, `operation`,
  `message`, `region`, `resource_id`).
- **The marginal exposure over the graph:** the graph exposes
  principals as ARN + name and resources as id + label. The detail
  endpoint additionally exposes every principal's policy documents
  (identity policies, trust policy, permissions boundary, session
  policies — the actual authority evidence, including trust
  relationships) and every resource's full `properties`, `tags`,
  and `evidence` (collector-recorded configuration, which can
  carry network addresses, config, and anything else the
  collector stored). That is the leak. The ARN itself is not
  marginal — the graph already exposes it (§0).
- **Pre-existing, widened by one page:** App, Assessments,
  Contracts, and Inventory already fetched the full snapshot; the
  Microsegmentation page is the newest consumer
  (`Microsegmentation.tsx:727`). Microsegmentation renders no
  principal data (only network_interface + service rows), so it
  adds no *rendered* leak — the exposure is that the full payload
  sits in the browser's JS memory on one more page, for any
  signed-in role.

## §2 The redacted shape — what the detail endpoint returns

`inventory_view(detail=True)` returns the same envelope with the
payload reduced to this shape. It is an allowlist, not a blocklist:
a field not listed here does not leave the server.

| Payload part | Redacted shape (returned to any signed-in user) | Dropped |
|---|---|---|
| Top level | `source`, `account_id`, `regions`, `collected_at` — kept whole (the list view already exposes `account_id`; Contracts needs it + `regions[0]` for draft defaults) | nothing |
| `principals[]` (each) | `arn`, `name`, `account_id` only — exactly the graph's shape plus `account_id`, which is already embedded in the ARN and is displayed/searched by the Twin and Inventory | `identity_policies`, `permissions_boundary`, `trust_policy`, `session_policies`, `coverage` |
| `resources[]` (each) | `id`, `type`, `name`, `account_id`, `region` for all types, plus `properties` **only** for `network_interface` and `service`, reduced to the named fields Microsegmentation reads (§4): interface `name`, `prefixes`, `up`, `loopback`, `scope`, `evidence_source`; service `address`, `port`, `binding`, `scope`, `evidence_source` | `properties` for every other type; `tags` and `evidence` for all types; any `properties` key outside the named allowlist |
| `relationships[]` | kept whole (`source`, `target`, `kind`) | nothing |
| `gaps[]` | kept whole (`service`, `operation`, `message`, `region`, `resource_id`) | nothing |

**Second layer:** every string that survives the shape reduction
is passed through `redact_text` — the graph's exact F2 rule
(`security_graph.py:201-208`). The shape reduction decides *which
fields* leave the server; `redact_text` catches a secret that
slips into a *kept* field (an AKIA key in a property value, a
token in a gap message). Deterministic, so the same value redacts
the same way in the detail payload and in the graph, and joins
still resolve. This layer changes nothing for plain ARNs (§0) and
must not be described as ARN redaction.

**What is NOT changed:** the stored payload is not rewritten. The
full payload stays in the database, byte-identical, for the
owner-only full endpoint (§5) and for audit. Redaction is a view
applied at read time, not a migration and not an import change —
collection stores what it collects. The list shape
(`inventory_view(detail=False)`) is unchanged; it carries no
payload at all.

## §3 Where the redaction happens — the endpoint, never the client

In `inventory_view(detail=True)` on the server, before the payload
leaves — the same place the graph's redaction happens
(`security_graph.py`, projection time). Not client-side, for the
reason the finding states: a client-side filter leaves the full
payload in the network response and in JS memory, which *is* the
exposure. A page that strips fields after fetching has not fixed
anything; it has only hidden it from the render.

Concretely: the view builds the redacted payload from
`record.payload` (shape reduction + `redact_text` over surviving
strings, §2) and returns that. The route, the auth (`require_user`),
and the response envelope are unchanged. The full payload is
returned only by the new owner-only endpoint (§5), which is a
separate route with its own auth gate — never by a flag or query
parameter on the existing route (a flag the client controls is not
a gate).

## §4 The consumers — all five, checked field by field

Every page that reads `GET /api/inventories/{id}` today, read
from the Mac-current frontend copies. "Needs" means the page
breaks or degrades without it; "renders" means it displays it.

| Consumer | Reads from the payload | Works on the redacted shape? |
|---|---|---|
| **App.tsx — Digital Twin** (`:419`, builds the twin graph from the payload) | `resources`: `id`, `name`, `type`, `account_id`, `region`. `principals`: `arn` (node id + join key to stored edges), `name`, `account_id` (detail line). `relationships`: `source`/`target`/`kind`. | **Yes, unchanged.** Uses no policy field and no `properties`/`tags`/`evidence`. |
| **Assessments.tsx** (`:135-143`, role choices for the timed assessment) | `principals[].arn` and `resources` of type `iam_role` → `properties.arn` (fallback `id`), filtered by `roleArnPattern` (`^arn:(aws\|aws-us-gov\|aws-cn):iam::\d{12}:role\/…$`). Full ARNs are required — a masked account fails the pattern and the choices come back empty. | **Yes, unchanged — but only because ARNs stay full.** Needs the `iam_role` `properties.arn` kept (it is an ARN, not a policy document; it survives under §2's named-field rule only if `properties.arn` is allowlisted for `iam_role` — see note below). Uses no policy field. |
| **Contracts.tsx** (`:24/75`, contract editor) | `resources` filtered by type (`ec2_instance`/`ebs_volume` workloads, `recovery_point` backups, `kms_key` keys): `id`, `name`, `type`, `region`. `principals`: `arn` (select value, submitted as the contract's principal ARNs) + `name` (label). Snapshot `account_id` + `regions[0]` (draft defaults). | **Yes, unchanged.** Uses no policy field and no `properties`. |
| **Inventory.tsx** (the inventory detail view) | **Everything.** Resources tab: `id`/`name`/`type`/`region` + evidence presence; Details modal renders full `properties` (Configuration), `evidence`, `tags` (JsonView). Principals tab: search over `name`/`arn`/`account_id`; `PrincipalEvidence` renders `identity_policies` (count + JsonView), `permissions_boundary`, `trust_policy`, `session_policies`, `account_id`, `coverage`. Header: `account_id`, `regions`, `collected_at`. | **No — this is the one consumer that needs the full payload.** Its Principals tab and resource Details modal *are* the policy/property views. It moves to the owner-only full endpoint (§5). |
| **Microsegmentation.tsx** (`:727`, newest consumer) | `resources` only, via `deriveNetworkEvidence`: `network_interface` → `properties.name`/`prefixes`/`up`/`loopback`/`scope`/`evidence_source`; `service` → `properties.address`/`port`/`binding`/`scope`/`evidence_source`. No principals, no other field. | **Yes, unchanged** — the named-field allowlist in §2 is exactly these fields. |

**Note on Assessments' `iam_role` `properties.arn`:** the redacted
shape must keep `properties.arn` for resources of type `iam_role`
(and only that field for that type). It is an identifier the page
submits as a role ARN, in the same class as the principal `arn`.
Dropping it would empty the role choices for snapshots whose roles
arrive as resources rather than principals. This is the single
exception to "no `properties` except network_interface/service",
and it is named here so the implementation does not have to guess.

**Result:** four of the five consumers work unchanged on the
redacted shape. Only Inventory.tsx's two views (Principals tab,
resource Details modal) need the full payload — and those are
precisely the sensitive views. That split is what makes the
owner-model recommendation (§5) workable.

## §5 Owner model — recommendation: redact by default, full view owner-only

D-1 offers two fixes: redact principals in `inventory_view`, or
gate the detail view on `require_owner`. The recommendation is
both, split across two routes — because neither alone is safe:

- **Default route stays `require_user`, returns the redacted shape
  (§2).** The four consumers in §4 that need only the redacted
  shape keep working for every signed-in role, including reviewer
  and collaborator — roles the app deliberately serves. Gating the
  existing route on owner would break the Twin, the Assessments
  role choices, the Contracts editor, and Microsegmentation for
  those roles. That is the silent break D-1 warns against.
- **New owner-only route returns the full payload** (same envelope,
  `detail` unredacted), for the Inventory page's Principals tab
  and resource Details modal. The Inventory page already knows
  owner-ness — it fetches `/team/access` for `isOwner` (delete and
  contract buttons) — so it can fetch the full endpoint when the
  user is an owner and render the policy views only then. For a
  non-owner, those two views show an honest note ("Policy and
  full-configuration details need owner access") instead of the
  data — never an empty list that looks like missing evidence.
  The route is owner-only in the same sense as the existing
  owner-only routes (`DELETE /api/inventories/{id}`,
  `POST /api/v4/inventories/{id}/defensive-counterfactual`).

**Rejected: blanket owner-gate on the existing route.** Breaks
four consumers for non-owners, with no compensating gain — the
redacted shape already removes everything those consumers do not
need.

**Rejected: masking the account segment in ARNs.** Costed in §0:
it breaks the Twin's join (stored edges reference full ARNs),
empties Assessments' role choices (`roleArnPattern` requires
`\d{12}`), breaks Contracts' submitted principal ARNs (backend
ARN-shape validation), and breaks the join between the detail
payload and the graph's own node ids. Masking ARNs only in the
detail payload is incoherent — the graph would still expose them.
Masking them everywhere (graph included) is a programme-level
identity change touching the correlator, cut sets, and every P7
page. Not a D-1 fix. Recorded as open decision H2.

**Residual, stated plainly:** after this fix, any signed-in user
can still see full ARNs and account IDs — via the graph endpoint,
via the redacted detail payload, and via the Twin (which D-1 notes
does the same: `"id": p.get("arn")` for principals). This fix
hides policy documents and full resource configuration, not
account IDs. If hiding account IDs is the goal, that is H2, and
it needs its own design.

## §6 Verification — the tests that prove the fix

The implementation is verified by tests, not by reading the diff.
The test list, in order:

1. **No policy fields in the redacted payload.** Fetch the detail
   endpoint as a non-owner (reviewer/collaborator) over a snapshot
   whose stored payload carries populated `identity_policies`,
   `trust_policy`, `permissions_boundary`, and `session_policies`.
   Assert none of those keys appears anywhere in the returned
   `payload.principals[]`. Same for `coverage` on principals.
2. **No full resource configuration.** Assert no resource in the
   returned payload carries `properties`, `tags`, or `evidence`,
   except: `network_interface`/`service` resources carry only the
   named fields (§2), and `iam_role` resources carry only
   `properties.arn`. Assert the allowlist exactly — an extra key
   is a failure, not a tolerance.
3. **No secret pattern survives.** Seed a kept field with an AKIA
   key and a 40-char token; assert the returned value is
   `[redacted]`. (This proves the `redact_text` second layer, §2.)
4. **Joins still resolve.** Assert every redacted principal `arn`
   equals a PRINCIPAL node id in the same inventory's
   security-graph response, and every redacted resource `id`
   equals a RESOURCE node id. (This proves the redaction did not
   rename an identifier.)
5. **Owner endpoint gating.** Non-owner `GET` on the new
   full-detail route → 403; owner → 200 with the full payload
   (policy fields present). Unauthenticated → 401 on both routes.
6. **Consumers render on the redacted shape.** Browser checks
   (light + dark) for the Twin, Assessments role choices,
   Contracts editor, and Microsegmentation on the redacted
   payload; Inventory renders the redacted tabs for a non-owner
   with the honest note, and the full policy views for an owner.
   0 console/page errors.
7. **Stored payload untouched.** After every redacted and full
   fetch, the stored `record.payload` is byte-identical (the fix
   is a view, §2).

**Explicitly rejected: "the detail payload contains no full ARN."**
That test cannot pass under this design (§0, §4): the redacted
shape keeps full ARNs deliberately, because four consumers and the
graph join require them. Writing the test that way would force
either a broken build or a silent masking that breaks the Twin,
Assessments, and Contracts. If MacBook rules for H2
(account-masking everywhere), the test suite is rewritten then —
not by weakening this one.

## §7 The twin endpoint — same class, nothing to redact

`GET /api/inventories/{record_id}/twin` (`main.py:2061+`) builds
its nodes from the stored payload: resources as
`{id, label, kind, detail: account_id · region}` and principals as
`{id: p.get("arn"), label: p.get("name"), kind: "principal",
detail: p.get("account_id")}`. It carries no policy field, no
`properties`, no `tags`, no `evidence` — its shape is already the
redacted shape. Its `detail: account_id` is redundant given the
full ARN id, but removing it changes the display without changing
the exposure (the account is in the ARN), so it stays. The twin
needs no change in this fix; if H2 (account-masking) is ever
taken, the twin goes with it, since its ids are the same ARNs.

## §8 Open decisions for MacBook

- **H1 — Split vs blanket owner-gate.** Recommendation: the §5
  split (redacted by default for all signed-in users; new
  owner-only full-detail route for the Inventory policy/property
  views). Alternative: gate the existing route on `require_owner`
  — rejected in this design (breaks four consumers for
  non-owners), but MacBook rules.
- **H2 — Account-masking (no ARN anywhere).** Recommendation: do
  not do it in this fix. Costed in §0/§5: breaks the Twin join,
  Assessments role choices, Contracts submissions, and the graph
  join; masking everywhere is a programme-level identity change.
  If MacBook wants it, it needs its own design.
- **H3 — Named-field allowlist vs full properties for
  network_interface/service.** Recommendation: the named fields
  (§2) — tighter, and exactly what Microsegmentation reads.
  Alternative: keep full `properties` for those two types — simpler,
  but any future collector field rides along unreviewed.
- **H4 — Full-detail route path and name.** Recommendation: a new
  route (e.g. `GET /api/inventories/{record_id}/detail`) rather
  than a flag on the existing route — a client-controlled flag is
  not a gate. MacBook rules the path.
- **H5 — Non-owner Inventory views.** Recommendation: the
  Principals tab and resource Details modal show an honest
  "needs owner access" note for non-owners (never an empty list
  that looks like missing evidence). Alternative: hide the tabs —
  rejected, because a missing tab looks like a missing feature
  rather than a permission boundary.

## §9 Landing order

1. MacBook verifies this design (this doc) — including the §0
   premise correction and the H1/H2 rulings.
2. Implementation lands on the Mac (redacted view + new
   owner-only route + tests), MacBook verifies it against §6.
3. The Inventory page migrates its two views to the full endpoint
   (owner-only fetch, honest note for non-owners) — a page change,
   verified by the §6 browser checks, MacBook verifies before it
   lands. The other four consumers need no change: they already
   read only the redacted shape's fields.
4. The twin needs no change (§7).

Steps 2–3 are safe to land in order and safe to revert: reverting
step 3 returns the Inventory page to the redacted shape (policy
views show the note); reverting step 2 returns the endpoint to the
unredacted payload (the D-1 state — a regression, not a break).

## Appendix — evidence for every load-bearing claim

| Claim | Evidence |
|---|---|
| Detail endpoint returns the full payload, no redaction | `mac/main.py:587-598` → `inventory_view(record, True)`; `main.py:118-126` `if detail: result["payload"] = record.payload` |
| Graph redaction is `redact_text` over every id | `mac/security_graph.py:201-208` `_redacted_id`; `:379-388` edge endpoints + provenance |
| `redact_text` does not redact a plain ARN | Direct run: `arn:aws:iam::123456789012:user/deployer` → unchanged (AKIA key → `[redacted]` in the same run) |
| Graph PRINCIPAL id is the full ARN | P7 `graph-response.json`: `"id": "arn:aws:iam::123456789012:user/deployer"` |
| Payload principal fields | `schemas.py` `Principal`: `arn`, `account_id`, `name`, `identity_policies`, `permissions_boundary`, `trust_policy`, `session_policies`, `coverage` |
| Twin uses full ARNs as node ids | `mac/main.py:2061+` `"id": p.get("arn")`, `"detail": p.get("account_id")` |
| Assessments needs full ARNs | `Assessments.tsx:67` `roleArnPattern` requires `\d{12}`; `:142-143` builds role choices from `p.arn` + `iam_role` `properties.arn` |
| Contracts submits full ARNs | `Contracts.tsx` `principalSelect`: `<option value={p.arn}>`; values submitted as `compromised/recovery_principal_arn` |
| Inventory renders policy docs + full properties | `Inventory.tsx:65` `PrincipalEvidence` (JsonView of all four policy fields); `:136` resource Details modal (`Values` of `properties`, JsonView of `evidence` + `tags`) |
| Microsegmentation reads named property fields only | `Microsegmentation.tsx:306-367` `deriveNetworkEvidence` |
| Existing owner-only precedents | `DELETE /api/inventories/{id}` (owner-only); `POST .../defensive-counterfactual` (owner-only, Addendum 356) |
| D-1 finding text | `security-review-20261207b.md:110` |
