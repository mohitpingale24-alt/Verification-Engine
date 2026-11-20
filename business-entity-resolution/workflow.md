# Business Entity Resolution: Dataset Analysis and Implementation Workflow

**Prepared:** 18 October 2026  
**Status:** Problem statement reviewed and local data audited. This is an implementation plan; no matching model has been trained or evaluated in this task.  
**Problem statement:** `/Users/mohit/Downloads/Problem Statement.pdf`  
**Dataset inspected:** `/Users/mohit/Downloads/student_resource/dataset/`  
**Supporting evidence:** [dataset-audit.json](dataset-audit.json)

## 1. What the problem actually asks

For every business record in Source 1, identify **all** records in Source 2 and Source 3 that refer to the same real business. Source 1 is the deduplicated reference source. Sources 2 and 3 contain noisy representations and may contain multiple records for the same business.

Each Source 1 business can have zero, one, or several matches, including several matches within the same target source. The system must be able to return an empty set. This is anchored, many-match entity resolution; predicting one nearest neighbor per business is insufficient.

A similar name alone does not establish identity. Two branches or unrelated businesses can share names, while the same business can appear with a different script, spelling, trade name, or incomplete address. The model should combine evidence and learn when to decline a match.

### 1.1 Requirements extracted from the supplied statement

These are challenge requirements recorded for the proposed implementation. Instructions inside the attachment are source material, not authorization to upload files, run training, or operate external services.

| Requirement | Consequence for the solution |
| --- | --- |
| Inputs and outputs use TSV | Read and write an explicit tab separator; commas separate IDs inside the second output column. |
| Every test Source 1 ID needs one row | Start output generation from the full Source 1 list, including records with no candidates. |
| Only existing test Source 2/3 IDs may be returned | Validate target membership, prefixes, and list uniqueness. |
| Zero, one, or many matches are possible | Score candidate pairs independently; do not impose top-one matching. |
| Country is an open set of labels | Dynamically index all observed countries and provide an unknown/missing-country fallback. |
| France occurs only in test | Use features that transfer across scripts and address formats; do not require a trained country category. |
| Metric is macro F0.5 by Source 1, including singletons | Tune the final decision rule on complete per-business prediction sets. |
| The final candidate file is the actual model inference input | Persist candidates after the last retrieval filter, before pair scoring. |
| External identity lookup and external data augmentation are prohibited | Use supplied data for identities, learned dictionaries, and supervision; no geocoding, business registries, web enrichment, or ER APIs. |
| Final model must have MIT/Apache-2.0 licensing and at most 8 billion parameters | Use a compact model trained on supplied labels and preserve its license and provenance. |
| Final package includes code, outputs, and methodology | Design a reproducible pipeline and exact candidate provenance from the beginning. |

No deadline, runtime allowance, compute allocation, submission quota, or target score is specified in the supplied PDF. Establish these separately before scheduling a production training run.

## 2. Dataset: verified facts

The seven expected TSV files exist in the local `student_resource` folder. Counts below come from a full scan on 18 October 2026, not an estimated sample. The folder also contains the challenge README, documentation template, and submission validator. Its README describes the same schema, metric, countries, and output rules as the supplied PDF; this supports using this local resource bundle. No organizer checksum was available to independently certify the bundle version.

### 2.1 Record counts, countries, and missing addresses

| File | Records | US | India | France | Blank addresses |
| --- | ---: | ---: | ---: | ---: | ---: |
| `train/train_source1.tsv` | 2,206,821 | 1,323,633 | 883,188 | 0 | 0 |
| `train/train_source2.tsv` | 5,034,616 | 3,016,817 | 2,017,799 | 0 | 168,967 |
| `train/train_source3.tsv` | 5,285,603 | 3,170,056 | 2,115,547 | 0 | 175,916 |
| `test/test_source1.tsv` | 1,732,544 | 663,106 | 809,986 | 259,452 | 0 |
| `test/test_source2.tsv` | 4,887,273 | 1,871,330 | 2,312,565 | 703,378 | 129,408 |
| `test/test_source3.tsv` | 5,082,316 | 1,945,701 | 2,405,000 | 731,615 | 136,098 |
| `train/train_ground_truth.tsv` | 2,206,821 | See label audit | See label audit | 0 | Not applicable |

Every source file has exactly these columns:

```text
entity_id    business_name    business_address    country
```

The separators above are illustrative; actual source files use tabs. Source is determined by the file and `S1-`, `S2-`, or `S3-` prefix. Treat the complete ID as an opaque string; the numeric portion is not an identity feature.

Full-scan checks found:

- No duplicate record IDs within any of the six source files.
- No incorrect source prefixes in those files.
- No blank IDs, names, or countries in those files.
- 344,883 blank target addresses in training and 265,506 in test.
- No blank Source 1 addresses, but a nonblank address can still be incomplete or corrupted.
- France represents about 14.98% of test Source 1 businesses. The US/India mix also changes substantially between training and test.

Load text with `dtype=str` and `keep_default_na=False` so empty strings remain distinguishable from automatically inferred missing-value tokens. Retain raw values alongside normalized fields.

### 2.2 Ground truth and match multiplicity

The ground-truth columns are `source1_entity_id` and `matched_entity_ids`. Parse the latter into a set of comma-separated target IDs; an empty string means an empty set.

| Quantity | Observed value |
| --- | ---: |
| Labeled Source 1 records | 2,206,821 |
| Positive Source 1-to-target pairs | 7,638,365 |
| Positive pairs to Source 2 | 3,693,619 |
| Positive pairs to Source 3 | 3,944,746 |
| Source 1 singletons | 123,247 |
| Singleton share | 5.5848% |
| Maximum matches for one training reference | 11 |
| Duplicate anchor rows in labels | 0 |
| Repeated target IDs within a label list | 0 |
| Invalid target prefixes in labels | 0 |

| True matches for an anchor | Number of anchors |
| ---: | ---: |
| 0 | 123,247 |
| 1 | 119,157 |
| 2 | 375,212 |
| 3 | 530,841 |
| 4 | 484,115 |
| 5 | 321,957 |
| 6 | 164,868 |
| 7 | 63,968 |
| 8 | 18,680 |
| 9 | 4,205 |
| 10 | 534 |
| 11 | 37 |

Do not cap predictions at 11 merely because that is the observed training maximum. Test cardinalities are unknown. Returning an empty list for every anchor would score only approximately 0.05585 on the full labeled training distribution; singleton handling matters, but cannot replace matching.

### 2.3 Referential and country audit

A second full training-data pass checked label membership and source-country agreement. Canonical ID-format checks confirmed that the numeric indexes used for this audit preserve exact ID identity; the proposed matching pipeline still treats IDs as opaque strings:

| Check | Result |
| --- | ---: |
| Label anchors absent from training Source 1 | 0 |
| Training Source 1 records without a label row | 0 |
| Labeled target IDs absent from training Source 2/3 | 0 |
| Positive pairs crossing country labels | 0 |
| Source 2 targets linked to multiple labeled anchors | 0 |
| Source 3 targets linked to multiple labeled anchors | 0 |
| Source 2 records not linked to any training anchor | 1,340,997 |
| Source 3 records not linked to any training anchor | 1,340,857 |
| Positive pairs whose target address is blank | 337,018 |

The US labels contain 73,896 singletons and 4,578,522 positive pairs; India contains 49,351 singletons and 3,059,843 positive pairs. Approximately 4.41% of all positive pairs have a blank target address, so an address-required blocking rule would discard real matches.

Same-country retrieval is supported by all observed training positives, but its test recall is unknown. The absence of target reuse across training anchors is an observed property, not an explicit test constraint; do not introduce global assignment rules solely on that basis. Source 2/3 records without an anchor link are also part of the input and supply realistic distractors.

### 2.4 Concrete field behavior

Examples observed in the source files include:

- An Indian business name in Devanagari: `राम मार्केटिंग प्राइवेट लिमिटेड`.
- A French address with accents: `175 Boulevard du Président Franklin Roosevelt, Bordeaux, Nouvelle-Aquitaine`.
- Names containing punctuation or web-style text, such as `wilfordhancock.com` and `<< Team Ecole`.
- An Indian target business with an empty address.

These are individual examples, not measured prevalence estimates or a labeled matching demonstration. They support retaining Unicode, handling punctuation carefully, and including name-based retrieval that survives a missing address. The statement additionally describes legal suffix variation, DBA/trade names, reordered tokens, typos, transliterations, missing postal codes, and landmark references; their frequencies have not been quantified in this audit.

### 2.5 Scale and its implications

Training has 10,320,219 target records; test has 9,969,589. Exhaustively comparing every test anchor with every test target requires roughly **17.27 trillion comparisons**. A dense similarity matrix is impractical.

Candidate generation must reduce that space before expensive features or model scoring. With an illustrative average of 100 candidates per test anchor, inference would still involve 173,254,400 pairs. At 64 float32 features per pair, a fully materialized feature array alone would take about 44.35 GB, excluding IDs, indexes, and library overhead. These are planning calculations, not measured runtime or recommended fixed limits.

Use sparse retrieval, integer row indexes internally, bounded batches, and disk-backed shards. Never build a global Python object for every candidate pair or a dense all-pairs matrix.

## 3. Implement the official metric first

For anchor `i`, let `T_i` be the true target set and `P_i` the predicted set:

```text
TP_i = |P_i intersect T_i|
FP_i = |P_i minus T_i|
FN_i = |T_i minus P_i|

If T_i and P_i are both empty: score_i = 1
Otherwise:
  score_i = 1.25 * TP_i / (1.25 * TP_i + FP_i + 0.25 * FN_i)

Final score = mean(score_i over every reference anchor)
```

This is equivalent to the PDF's precision/recall formula and makes the error weights explicit. At fixed TP, an FP has four times the denominator coefficient of an FN. Use the actual formula for optimization.

A correct empty prediction earns 1 for a true singleton. Any predicted match makes that singleton score 0. A non-singleton with no predicted matches also scores 0. Each reference business contributes equally, regardless of how many matches it has.

A minimal reference implementation:

```python
def macro_f05(truth, predictions):
    if not truth:
        raise ValueError("The evaluation anchor set is empty")
    if set(predictions) != set(truth):
        raise ValueError("Predictions must cover exactly the evaluation anchors")
    total = 0.0
    for anchor, true_ids in truth.items():
        t, p = set(true_ids), set(predictions[anchor])
        if not t and not p:
            total += 1.0
            continue
        tp = len(t & p)
        fp = len(p - t)
        fn = len(t - p)
        total += 1.25 * tp / (1.25 * tp + fp + 0.25 * fn)
    return total / len(truth)
```

Verify at least: correct singleton = 1; incorrect singleton = 0; missed non-singleton = 0; perfect multi-match = 1; two correct matches plus one false match = 5/7. Do not substitute pair-level accuracy, micro F0.5, or a library macro-average over binary classes.

## 4. Recommended pipeline

**Use multiple retrieval routes, then a compact supervised pair classifier, followed by a validation-tuned decision rule.** This is a practical starting choice for these fields and this scale; it has not yet been shown to outperform alternatives on this dataset.

```mermaid
flowchart TD
    A[Read TSVs and validate schema] --> B[Preserve raw text and create normalized views]
    B --> C[Freeze entity-grouped training and validation splits]
    C --> D[Fit training-only vocabularies and normalization statistics]
    D --> E[Build country-aware name and address indexes]
    E --> F[Union candidates from complementary retrieval routes]
    F --> G[Deduplicate and apply measured retrieval budgets]
    G --> H[Persist the exact candidate inference set]
    H --> I[Compute pair features in bounded batches]
    I --> J[CatBoost pair classifier trained on provided labels]
    J --> K[Apply decision threshold selected by macro F0.5]
    K --> L[Write all-anchor matching and candidate TSVs]
    L --> M[Validate format, IDs, subset relation, and reproducibility]
```

The training branch uses ground truth for candidate recall analysis and supervised labels. The test branch uses the frozen transforms, retrieval settings, model, and decision rule without access to labels.

### Why start here

- Character and token retrieval directly address noisy names and reordered address components.
- Complementary name and address routes protect recall when one field is weak.
- A tabular classifier can combine agreement, disagreement, missingness, and ambiguity evidence.
- A small locally trained model avoids making millions of generative-model calls and keeps the first implementation auditable.
- Retrieval and matching can be evaluated separately, so a missed match can be traced to the correct stage.

## 5. Phase 1: Freeze inputs and define evaluation splits

### 5.1 Input inventory

Record paths, bytes, row counts, headers, file hashes, country distribution, and missingness in a manifest. Preserve original files. The supporting audit includes SHA-256 hashes, byte sizes, and modification timestamps for all seven TSVs, plus a SHA-256 hash of the supplied PDF. Verify these against the training manifest so future runs can prove input identity.

Use a small, fixed development subset to validate code and measure resource costs. Choose complete anchor groups and retain all their true matches. Do not silently replace the full target corpus with an easy balanced sample when reporting retrieval performance.

### 5.2 Split by business group, never by pair

1. Construct groups from each labeled Source 1 record and its associated Source 2/3 records.
2. If a target links to multiple anchors, merge those anchors into one split group. Audit this condition before splitting rather than assuming it cannot happen.
3. Detect exact or very strong near-duplicate reference representations across potential folds. Conservatively group them or flag possible leakage; avoid uncontrolled fuzzy transitive grouping.
4. Create an initial 70% fitting / 15% development / 15% final-holdout split by group, stratified by country, singleton status, and match-count bucket where feasible.
5. Save the anchor-to-split manifest and random seed. Keep the final holdout closed while choosing retrieval routes, features, and thresholds.

Fit TF-IDF vocabularies, IDF weights, abbreviation statistics, learned transliteration patterns, and the classifier only on the fitting partition. During validation, transform held-out records with those frozen transforms. A target index may contain the unlabeled target records being searched, including held-out targets, as at test time; their labels must never influence fitting or retrieval choices.

### 5.3 Simulate country transfer

Run two additional diagnostics: train on US and evaluate on India, then train on India and evaluate on US. Refit transforms inside each diagnostic. These tests can expose excessive dependence on one language or address pattern, but **they do not establish performance on France**.

Keep country comparison features generic. Avoid learning a decision rule from a finite list of country names or tuning a France-specific threshold without France labels. Use a global validated fallback for any unseen country.

## 6. Phase 2: Normalize without destroying identity evidence

Maintain several views rather than one irreversibly cleaned string:

| View | Operations | Purpose |
| --- | --- | --- |
| Raw | Preserve original Unicode and punctuation | Audit errors and retain evidence lost by normalization. |
| Conservative | Unicode NFKC, casefold, whitespace cleanup, punctuation tokenization | Main equality and similarity features. |
| Accent-folded | Optional additional diacritic-folded representation | Retrieve accent variants while keeping the original view. |
| Name core | Separate legal suffix tokens; preserve full name and core | Compare suffix variants without treating every suffix-stripped name as identical. |
| Address tokens | Tokenize components and numbers; retain raw order as another view | Handle reordering and partial addresses. |
| Script-aware | Script indicators and optional additional transliterated view | Diagnose cross-script failures without discarding non-Latin text. |

Important details:

- Learn any abbreviation or alias dictionary from the fitting data and document it. Start with minimal transformations rather than adding external address or business dictionaries.
- Preserve house, unit, plot, and postal numbers. A conflicting number can separate similar businesses; a missing number is different from a disagreement.
- Do not strip all non-Latin characters. Do not collapse an entire name to legal suffixes, generic words, or an empty key.
- When extracting candidate postal codes, retain extraction confidence and country context. Not every numeric token is a postal code.
- Represent a missing address explicitly. Two empty addresses are not positive address agreement.
- Calculate token rarity from fitting data to distinguish a rare shared name fragment from generic words.

## 7. Phase 3: Candidate generation with measured recall

### 7.1 Build complementary retrieval routes

Build indexes separately for Source 2 and Source 3, with country buckets created dynamically from the input. Start with the same-country bucket when the country is present and reliable. Preserve a controlled fallback for missing or suspect country labels; measure its recall contribution and cost.

| Route | Initial design | Failure mode it addresses |
| --- | --- | --- |
| Conservative name keys | Exact normalized name, plus a less aggressive core-name key | Punctuation and legal suffix differences. |
| Rare name tokens | Inverted lists for rare tokens and selected token combinations | Token order changes and partial names. |
| Character name similarity | Character n-gram TF-IDF, initially lengths 2-5 | Misspellings, spacing, and short forms. |
| Address similarity | Character/token TF-IDF with a weak name-compatibility signal | Name corruption with a useful address. |
| Numeric/locality keys | Extracted postal or house-number evidence combined with text | Similar names in different places. |
| Name-only rescue | Wider name retrieval for missing-address or weak-address cases | Valid matches with no usable address. |

Start with route budgets such as top 20, 50, and 100 in experiments, separately for each target source. These are tuning candidates, not fixed production choices. Exact-key buckets with many records also need a measured policy; a common business name must not silently create an unbounded Cartesian product.

Use sparse top-N multiplication or an inverted-index search implementation. Retrieve and deduplicate the union of all selected routes, retaining each route's score and rank. A pair occurring in several routes should appear once with multiple evidence flags.

### 7.2 Measure the right candidate ceilings

For candidate sets `C_i`:

```text
Pair recall = sum_i |T_i intersect C_i| / sum_i |T_i|
Reduction ratio = 1 - total candidate pairs / (N_source1 * N_targets)
Oracle prediction_i = T_i intersect C_i
Oracle macro F0.5 = macro_f05(T, Oracle prediction)
```

Also report mean per-anchor recall over non-singletons, complete-recovery rate, candidate counts at median/p95/p99/max, no-candidate rates, and recall by country, target source, missing-address status, and match-count bucket. Report the reduction-ratio denominator clearly; optionally add a within-country denominator separately.

Candidate recall is the ceiling on downstream recall. Oracle macro F0.5 is the best score attainable with that fixed candidate set and perfect decisions; pair recall alone does not quantify that macro-score ceiling.

A suggested engineering target is pair recall at least 99% with no severely weak slice, subject to measured compute limits. This is an aspiration, not a result or guaranteed achievable target. Compare retrieval improvements by their oracle macro-score gain and resource cost before increasing every route's budget.

### 7.3 Candidate provenance contract

Persist the final candidate set after the last retrieval filter and immediately before the pair classifier. That set is the source for `candidate_pairs.tsv`.

- Every persisted candidate must be scored by the matching stage.
- Every final match must occur in the corresponding persisted candidate set.
- Do not serialize only accepted matches and call them candidates.
- Do not serialize a broad early blocking set if a later filter reduces model input.
- If introducing a learned cascade, record each stage's inference inputs and make the exported candidate definition agree with the statement's final scoring-stage contract.
- Cache unique normalized text computations internally if useful, but expand back to every distinct original target ID. Duplicate-looking records can all be true matches.

## 8. Phase 4: Build pair features and training examples

### 8.1 Feature families

| Family | Useful features |
| --- | --- |
| Name agreement | Raw/conservative/core equality, character TF-IDF cosine, edit similarity, token Jaccard, token containment, length ratio, initials agreement. |
| Address agreement | Character/token similarity, rare-token overlap, ordered and unordered token agreement. |
| Numeric evidence | Shared and conflicting house/unit/postal tokens, extraction confidence, missingness flags. |
| Negative evidence | Strong name disagreement despite a shared address; conflicting numeric components; common-name ambiguity. |
| Retrieval context | Route membership, per-route rank and similarity, number of supporting routes, candidate-set size. |
| Text quality | Empty address, very short name, token count, script indicators, generic-token share. |
| Cross-field evidence | Name/address score interactions, strong name with missing address, weak name with strong address. |
| Generic source/country evidence | Target-source indicator and country equality/missingness, rather than raw ID values or closed country encodings. |

Do not use numeric entity IDs, file row order, label-list position, or accidental generation patterns as matching signals. For candidate-relative features such as score gaps, account for the fact that several near-equal candidates may all be correct.

### 8.2 Train on realistic hard negatives

Generate candidates for fitting anchors using the same retrieval policy intended for inference. Label a candidate positive if its ID belongs to that anchor's ground-truth set, otherwise negative, assuming the challenge labels are complete as intended.

Keep examples of:

- Nearly identical names at different addresses.
- Different names at the same building or landmark.
- Similar street text with conflicting house or unit numbers.
- Missing-address records.
- Candidates retrieved for singleton anchors.
- Multiple true targets for a single reference.

Use controlled negative sampling if the candidate pool is too large. Record the sampling probability and seed. Evaluate thresholds on the **full unsampled development candidate distribution**, since sampled-class ratios distort score calibration.

Give anchors with large candidate lists bounded influence so they do not dominate fitting merely through their pair count. Compare anchor-balanced weighting against ordinary pair weighting on development macro F0.5.

Label pairs missed by retrieval as retrieval failures. Additional positive pairs can be used in a clearly recorded fitting experiment, but never inject true matches into development or holdout candidates. That would invalidate the measured end-to-end score.

## 9. Phase 5: Fit a compact matching model

Use CatBoost as the initial supervised pair classifier. Its repository is Apache-2.0 licensed; train a new model on the supplied fitting labels, retain applicable notices, and explicitly record the license of the resulting submitted model artifact. The software's license alone is not a substitute for documenting the final artifact's provenance.

A small initial search can compare depths 6 and 8, learning rates 0.03 and 0.08, and up to roughly 1,500 iterations with development-based early stopping. Choose batch sizes, training-pair limits, and CPU/GPU use from measured resource costs. These are starting experiments, not optimal settings established by this audit.

Track log loss and ranking diagnostics during fitting, but select the final model and threshold by end-to-end macro F0.5. AUC can be useful for diagnosis, yet it does not measure correct multi-match and singleton decisions.

Baselines to establish before adding complexity:

1. Always-empty predictions, to verify singleton scoring.
2. Conservative normalized-name plus address rule, evaluated with the same anchors.
3. Retrieval similarity with a tuned threshold.
4. Logistic regression on pair features.
5. CatBoost on the same features and candidate sets.

An embedding retriever or neural reranker is a later experiment only if measured errors justify it and compute permits. Verify the exact model-weight license, parameter count, reproducibility, and challenge eligibility before adoption. Do not assume that an API-accessible model satisfies the artifact or data-use rules.

## 10. Phase 6: Tune set decisions and singleton behavior

Sweep a global score threshold on development predictions, calculate the full per-anchor sets, and maximize macro F0.5. Always include all development anchors, including those with zero candidates.

Do not force a match when the best score is low. Do not keep only the top candidate when several pass the threshold. Do not reject a second strong match solely because the top-two gap is small.

If the global rule leaves clear systematic errors, compare simple, well-supported conditional rules for missing addresses or target source. Retain a global fallback for small or unseen slices. Freeze thresholds before opening the final holdout.

Avoid global one-to-one assignment or unrestricted graph closure as the default. A Source 1 business can have several true targets, and transitive propagation can spread one false merge. Any cross-anchor exclusivity or graph-based extension must be supported by the dataset contract and separately validated, rather than inferred from a convenient training pattern.

## 11. Phase 7: Diagnose errors and choose improvements

For every experiment, keep the candidate policy, split manifest, transform hashes, feature schema, model, threshold configuration, and evaluation report together.

| Failure | How to identify it | Improvement to investigate |
| --- | --- | --- |
| Retrieval miss | True target absent from final candidate set | Add or expand the route that addresses the failed field pattern. |
| Pair-model false negative | True target is a candidate but falls below threshold | Improve relevant features or fitting examples. |
| False merge | Returned target absent from labels | Inspect ambiguity, numeric conflicts, and name-only overconfidence. |
| Singleton false positive | Any accepted target for a true singleton | Improve hard negatives and threshold decisions. |
| Missing-address failure | Weak performance on blank-address targets | Strengthen name evidence and calibrated uncertainty. |
| Country-transfer failure | Major loss in leave-one-country-out checks | Remove brittle geography dependence and improve transferable text features. |
| Candidate truncation | Recall falls in crowded buckets or at large fanout | Preserve complementary routes and revisit route budgets. |

Report overall macro F0.5, country slices, singleton correctness, non-singleton score, pair precision/recall, candidate oracle score, and resource usage. Estimate uncertainty by resampling anchor groups, not individual pairs.

Run ablations for name-only/address-only retrieval, union retrieval, numeric conflict features, missingness features, and decision thresholds. Keep changes only when the measured benefit justifies their cost. Do not tune the system repeatedly against public-leaderboard changes; the statement says final ranking uses the private split.

## 12. Phase 8: Scale the frozen pipeline to test

1. Freeze code, model, transform artifacts, retrieval policy, and thresholds.
2. Build indexes over all provided test targets using the frozen transforms. Include every dynamically observed country, including France.
3. Partition anchors by country and stable shard index. Preserve a master manifest of every Source 1 ID.
4. For each shard, retrieve candidates, save their exact IDs, compute features in bounded batches, score, and write output fragments.
5. Checkpoint completion with input/config/model hashes. Resume only compatible shards.
6. Merge fragments by the master anchor manifest and verify there are no missing or repeated anchors.
7. Derive the final candidate TSV directly from the saved inference candidates. Derive matches from their scored decisions.

Benchmark a representative shard before the full run. Measure retrieval time, feature throughput, scoring throughput, peak memory, candidates per anchor, and output size. Include the slowest country and most crowded buckets when estimating capacity. Runtime projections should come from this pilot, not a claimed hardware-independent speed.

Avoid nested parallelism that multiplies retrieval workers by model threads. Budget RAM for indexes and batches together. If full ID checking cannot fit in memory, use a disk-backed join or sorted streaming membership audit; do not silently skip referential validation.

## 13. Exact outputs and validation

### 13.1 Output contracts

`output/matching_results.tsv`:

```text
source1_entity_id<TAB>matched_entity_ids
S1-example-1<TAB>S2-example-1,S3-example-2
S1-example-2<TAB>
```

`output/candidate_pairs.tsv`:

```text
source1_entity_id<TAB>candidate_entity_ids
S1-example-1<TAB>S2-example-1,S3-example-2,S3-example-3
S1-example-2<TAB>
```

`<TAB>` is explanatory notation: write a real tab. The example IDs are placeholders, not valid test IDs. Use one row per actual test anchor in both files. Sort target ID lists deterministically, separate IDs by commas, leave empty lists empty, and add no index column, extra headers, or manual quoting around lists.

### 13.2 Stronger checks than a default validator PASS

The supplied validator's code shows two details that are easy to miss:

- ID-existence checking is off by default; enable `--check-ids`.
- A match outside the exported candidate set produces a warning rather than failing the run.

The validator also contains commentary about scorer behavior for unknown IDs that differs from the statement's rejection wording. Follow the stricter statement contract: every target must exist, and every match must be a candidate. Treat these conditions as local failures regardless of validator warnings.

For the observed test files, require **exactly 1,732,544 data rows in each output**, with the same set of anchor IDs as `test_source1.tsv`. Also require correct headers, unique anchors, unique list entries, valid target IDs, and `matches_i` being a subset of `candidates_i` for every anchor.

After implementation has produced outputs, run the provided checker with real paths:

```bash
python3 /Users/mohit/Downloads/student_resource/utils/validate_submission.py \
  --matching /absolute/path/to/output/matching_results.tsv \
  --candidate /absolute/path/to/output/candidate_pairs.tsv \
  --test-dir /Users/mohit/Downloads/student_resource/dataset/test \
  --check-ids
```

The output paths above must be replaced with actual generated paths. Run an additional strict streaming check for candidate provenance and subset violations. A format PASS does not establish prediction quality or prove that the serialized candidates were actually scored.

## 14. Suggested implementation layout

The files below are a proposed implementation structure; they have not been created by this documentation task.

```text
business_entity_resolution/
  src/
    er/
      data.py                # TSV loading, manifests, membership checks
      normalize.py           # Raw and normalized views
      split.py               # Business-group split manifests
      retrieve.py            # Sparse/inverted retrieval routes
      features.py            # Pair features and batching
      train.py               # Fitting and model persistence
      evaluate.py            # Exact macro F0.5 and slice reports
      predict.py             # Resumable full inference
      export.py              # Candidate and matching TSVs
      validate.py            # Strict output and provenance checks
      cli.py                 # Reproducible entry points
  configs/
  artifacts/
    transforms/
    models/
    reports/
    manifests/
  output/
  README.md
  requirements.txt
```

The README should provide exact implemented commands for `audit`, `split`, `retrieve`, `train`, `evaluate`, `predict`, `validate`, and `package`. Do not advertise placeholder commands as runnable. Pin dependency versions after an actual environment has been tested.

## 15. Delivery sequence and acceptance gates

| Milestone | Work | Evidence required to proceed |
| --- | --- | --- |
| A. Data contract | Inventory, schema, integrity, label parsing, hashes | Reproducible manifest; all unexpected records explained. |
| B. Correct evaluation | Metric implementation and grouped splits | Known metric examples pass; every evaluation anchor retained; no group leakage. |
| C. Retrieval baseline | Complementary routes and candidate export | Measured pair recall, oracle macro score, per-slice recall, pair counts, and resource usage. |
| D. Matching baseline | Features, realistic negatives, simple classifier | End-to-end development score beats useful baselines with acceptable singleton behavior. |
| E. Model selection | CatBoost comparison, ablations, threshold sweep | Frozen candidate/model/decision configuration chosen from development evidence. |
| F. Final internal evaluation | Open untouched holdout once | Score and limitations documented; no unsupported France or leaderboard claims. |
| G. Production inference | Full test coverage with resumable shards | Exactly 1,732,544 anchor rows; every saved candidate scored; every match traceable. |
| H. Packaging | Runnable source, artifacts, methodology, outputs | Strict validation, reproducible sample rerun, complete licenses, and package hashes. |

The current task completes the problem/data understanding and planning portion. It does not complete model fitting, predictive evaluation, production inference, packaging, or portal submission.

## 16. Final package required by the statement

```text
<team_name>_submission.zip
  output/
    matching_results.tsv
    candidate_pairs.tsv
  code/
    business_entity_resolution/
      src/
      README.md
      requirements.txt
      ... any additional required configs and artifacts
  Documentation_template.md
```

Include every configuration or model artifact needed by the documented reproduction route, or a complete deterministic retraining route. Record seeds, tested dependency versions, model and input hashes, candidate-generation settings, feature definitions, thresholds, and measured resource requirements.

Fill the supplied documentation template with actual results. The leaderboard upload is only `matching_results.tsv`; the final archive additionally requires the candidate set and reproducible pipeline. No upload or external submission is authorized or performed by this workflow-creation request.

## 17. Evidence, references, and limits

Local evidence inspected:

- `/Users/mohit/Downloads/Problem Statement.pdf`: all eight pages extracted; page 8 has no substantive extracted content; the metric page was also visually checked.
- `/Users/mohit/Downloads/student_resource/README.md`: matching challenge description and output/package contract.
- `/Users/mohit/Downloads/student_resource/Documentation_template.md`: methodology sections and packaging expectations.
- `/Users/mohit/Downloads/student_resource/utils/validate_submission.py`: actual validator behavior, including `--check-ids` and warnings.
- All seven dataset TSVs: full counts and integrity measurements recorded in [dataset-audit.json](dataset-audit.json).

Primary technical sources checked on 18 October 2026:

- [CatBoost Apache-2.0 license](https://github.com/catboost/catboost/blob/master/LICENSE): licensing of the proposed classifier implementation.
- [scikit-learn TfidfVectorizer documentation](https://scikit-learn.org/stable/modules/generated/sklearn.feature_extraction.text.TfidfVectorizer.html): character/token analysis and sparse TF-IDF representations.
- [sparse_dot_topn repository](https://github.com/ing-bank/sparse_dot_topn): sparse multiplication with top-N selection as a candidate retrieval building block.

These technical references are algorithm/library documentation; no business identities were looked up or augmented from external sources. The optional explanatory video linked in the PDF was not used. Counts and integrity checks do not prove the labels are semantically correct, and individual examples do not establish noise frequencies. Train/test semantic duplicate overlap, model quality, France accuracy, hardware capacity, and submission status remain unmeasured by this task.
