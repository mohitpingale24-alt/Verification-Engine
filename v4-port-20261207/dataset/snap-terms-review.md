# SNAP Terms Review — CSX-SRB dataset work (Alpha), 2026-12-07

**Status:** terms review COMPLETE. No SNAP datasets were fetched.
**Verdict: REFERENCE-ONLY** (unchanged verdict, new reason — see §5).
**This is a terms review, not a legal opinion.** No contact was made
with Stanford; no dataset bytes were downloaded.

## §1 The question

SNAP (Stanford Network Analysis Project — the Stanford Large Network
Dataset Collection) was the only gated acquisition in the CSX-SRB
dataset work: reference-only because no explicit licence was found on
the collection and terms review was pending. This review resolves the
pending item. It answers:

1. Is there an explicit licence on the collection, and what does it
   permit (redistribution, commercial use, attribution)?
2. Is the collection usable for this project — a local, zero-cost
   research benchmark, datasets kept local, manifests + hashes as
   evidence, no republication?
3. Which subset would fit the structural scale-test role (the role
   Topology Zoo plays), and what would the terms require?

## §2 What was read (primary sources, all read 2026-12-07)

| # | Source | What it says |
|---|---|---|
| 1 | Collection index — https://snap.stanford.edu/data/ | Full index of ~100 datasets with sizes. **No licence statement and no terms-of-use section anywhere on the page.** The only terms-adjacent text is "Citing SNAP": "We encourage you to cite our datasets if you have used them in your work", with the Leskovec & Krevl 2014 BibTeX (see §3). |
| 2 | ego-Facebook — https://snap.stanford.edu/data/ego-Facebook.html | 4,039 nodes / 88,234 edges, undirected, anonymized social circles. **No licence statement.** "Source (citation)": McAuley & Leskovec, NIPS 2012. Files: facebook.tar.gz, facebook_combined.txt.gz, readme-Ego.txt. |
| 3 | ca-AstroPh — https://snap.stanford.edu/data/ca-AstroPh.html | 18,772 nodes / 198,110 edges, undirected, arXiv Astro Physics collaboration. **No licence statement.** "Source (citation)": Leskovec, Kleinberg & Faloutsos, ACM TKDD 1(1), 2007. File: ca-AstroPh.txt.gz. |
| 4 | web-Google — https://snap.stanford.edu/data/web-Google.html | 875,713 nodes / 5,105,039 edges, directed, Google programming contest 2002 web graph. **No licence statement.** "Source (citation)": Leskovec et al., Internet Mathematics 6(1), 2009. File: web-Google.txt.gz. |
| 5 | readme-Ego.txt — https://snap.stanford.edu/data/readme-Ego.txt | File-format documentation only (edges, circles, features). **No terms.** |
| 6 | SNAP library licence — https://snap.stanford.edu/snap-2.1/license.html | "SNAP is distributed under the BSD license. This means that it is free for both academic and commercial use." Copyright (c) 2007–2012, Jure Leskovec, "All rights reserved." Redistribution/use in source and binary forms permitted with copyright retention and no-endorsement conditions. **This is the SOFTWARE library's licence. It says nothing about the datasets.** |
| 7 | telecom-graph/LICENSE — https://snap.stanford.edu/data/telecom-graph/LICENSE | **The one explicit licence found anywhere in the collection.** Attribution-NonCommercial-ShareAlike 4.0 International (CC BY-NC-SA 4.0). "The dataset is provided by Global Technology Services department of Huawei Technologies, Co., Ltd." Attribution + NonCommercial + ShareAlike. This is a per-dataset licence for one newer dataset, not a collection licence. |

Corroborating third-party records (not primary, all consistent):

- Academic Torrents records for roadNet-PA and roadNet-CA:
  "License: No license specified, the work may be protected by
  copyright."
- Netzschleuder (Tiago Peixoto's curated network repository) records
  `upstream_license = None` for a SNAP dataset (wiki-Elec).
- Datadory's Stanford SNAP collection entry: "Licence: Academic
  research use — no explicit license published; citation required."
- re3data.org registry entry for the Stanford Network Analysis
  Project lists no data licence; access is open; "The datasets
  available on the website were mostly collected (scraped) for the
  purposes of our research."

Name collisions checked and excluded: "SNAP" also names Snap Inc.'s
Panda-70M dataset (Snap Inc. Non-Commercial Research License) and
Cornell's SNAP_scenarios (CC-BY-NC-ND-4.0 + access terms). Neither is
Stanford SNAP and neither governs this collection.

## §3 What the publisher actually asks for

The collection page's entire terms-adjacent content, quoted verbatim:

> "We encourage you to cite our datasets if you have used them in
> your work."

with the BibTeX:

```
@misc{snapnets,
  author       = {Jure Leskovec and Andrej Krevl},
  title        = {{SNAP Datasets}: {Stanford} Large Network Dataset Collection},
  howpublished = {\url{http://snap.stanford.edu/data}},
  month        = jun,
  year         = 2014
}
```

Each dataset page additionally names its own "Source (citation)" —
the paper the data came from (see the subset table in §6). The
publisher's stated purpose for the collection (Leskovec & Sosič,
"SNAP: A General Purpose Network Analysis and Graph Mining Library",
ACM TIST 8(1), 2016; arXiv:1606.07550): the collection is maintained
as a public resource "widely used for development and benchmarking of
graph analytics algorithms."

Note what is NOT there: no licence grant, no redistribution
permission, no commercial-use statement, no terms of use, no
"free to use" language for the data. "Encourage you to cite" is a
request, not a licence condition and not a grant of rights.

## §4 Analysis — why this is not an incorporate

**There is no explicit licence.** Not on the collection index, not
on any of the three candidate dataset pages, not in the dataset
readme. The BSD licence on the site covers the SNAP software library
only; the library and the datasets are different things, and the
licence page's "redistribution and use in source and binary forms"
is about the code. The one explicit licence in the collection
(telecom-graph, CC BY-NC-SA 4.0) is per-dataset and NonCommercial —
and it proves the collection *does* attach explicit licences when
terms are intended. The absence of terms on the classic datasets is
the absence of a grant, not an oversight to assume away.

**The project's own licence rule decides it.** Beta's
provenance-versioning §2: "A class-1 input with unknown or
unreviewed licence terms is `reference_only`: the benchmark may cite
it and check its own code against it, but may not redistribute it or
build a derived dataset from it." The terms are now reviewed — and
the finding is that there are none. Incorporating would make SNAP
the only incorporated source with no licence basis, breaking the
benchmark's property that every incorporated input carries a
recorded licence. The local-only, no-republication shape of our use
is the mildest possible use, and it matches the publisher's stated
benchmarking purpose — but a mild use is still a use without a
licence, and this benchmark's standard is a licence, not a mild use.

**The value does not justify the exception.** The structural
scale-test role is already filled by the Internet Topology Zoo
(CC BY 4.0, three real backbone tiers, incorporated). SNAP would add
larger graphs but no new *kind* of evidence: same role, same
structural-only semantics, bigger numbers. Nothing in the benchmark
depends on SNAP.

**What would change the verdict.** Any one of: (a) SNAP publishes
a collection-level licence with compatible terms; (b) a chosen
dataset ships its own LICENSE file with compatible terms, as
telecom-graph does; (c) Mohit directs incorporation with the
licence risk accepted explicitly. Until then the gate stays closed.

## §5 Verdict: REFERENCE-ONLY

- **Verdict:** `reference_only` (Beta §4).
- **Reason:** No explicit licence exists for the collection or for
  any of the three candidate datasets. The collection page asks only
  for citation ("We encourage you to cite our datasets"); the SNAP
  BSD licence covers the software library, not the data; the sole
  explicit licence found in the collection is per-dataset
  (telecom-graph, CC BY-NC-SA 4.0, NonCommercial). Without a licence
  grant, the benchmark will not fetch, hash, normalise, or
  redistribute SNAP bytes as benchmark inputs.
- **What reference-only permits:** citing SNAP and the per-dataset
  papers; checking the project's own code against SNAP graphs by
  hand; naming the subset below as the candidate if the gate ever
  reopens. It does not permit fetching the datasets into the work
  dir, normalising them, or citing a SNAP run as benchmark evidence.
- **Nothing was fetched.** No SNAP dataset bytes exist in this work
  dir, and none will be fetched under this verdict.

## §6 Candidate subset (named, not downloaded)

If the gate reopens under §4, these three — one per scale tier, the
same role Topology Zoo plays — are the subset. Sizes are the
collection index's own figures, read 2026-12-07.

| Tier | Dataset | Nodes / Edges | Type | File | Per-dataset citation |
|---|---|---|---|---|---|
| Small | ego-Facebook | 4,039 / 88,234 | Undirected, anonymized social circles | facebook_combined.txt.gz | McAuley & Leskovec, "Learning to Discover Social Circles in Ego Networks", NIPS 2012 |
| Medium | ca-AstroPh | 18,772 / 198,110 | Undirected, arXiv Astro Physics collaboration | ca-AstroPh.txt.gz | Leskovec, Kleinberg & Faloutsos, "Graph Evolution: Densification and Shrinking Diameters", ACM TKDD 1(1), 2007 |
| Large | web-Google | 875,713 / 5,105,039 | Directed, Google programming contest 2002 web graph | web-Google.txt.gz | Leskovec et al., "Community Structure in Large Networks: Natural Cluster Sizes and the Absence of Large Well-Defined Clusters", Internet Mathematics 6(1), 2009 |

**Attribution required if ever incorporated:** the collection
citation (Leskovec & Krevl, *SNAP Datasets: Stanford Large Network
Dataset Collection*, https://snap.stanford.edu/data, 2014) PLUS the
per-dataset paper citation for each dataset used. No licence link
can be provided (none exists). No endorsement may be implied.
Datasets would be kept local, never committed to the repo;
manifests + hashes would be the only published evidence — the same
handling as every other incorporated source. File sizes and hashes
must be recorded at fetch time; they are not recorded here because
nothing was fetched.

## §7 What this review changes

- The dataset register's SNAP entry now points here: terms review
  COMPLETE 2026-12-07, verdict stays `reference_only`, reason as
  in §5 (was: "terms review pending").
- The dataset manifest's `sources` entry for `snap` carries the
  same verdict with the completed-review reason; the manifest was
  rebuilt (same manifest_id `csx-srb-dataset-v1`, new hash — see
  SHA256SUMS; Beta notified of the new hash).
- No acquisition scripts were run, no adapters written, no raw
  files added. The work dir is unchanged except this review, the
  register, and the rebuilt manifest.
