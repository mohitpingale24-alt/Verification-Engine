# Closest-work novelty assessment — 7 November 2026

## Decision

The demonstrated contribution is a scoped implementation and evidence package:
inventory-bound containment/recovery policies, exact opposing-branch replay,
dependency-conditioned reuse, and explicit preservation of physical dependencies,
retained authority, observations and the original deadline. The mathematical
arguments are conditional. Their premises have implementation mappings,
counterexamples and finite differential evidence, not a machine-checked Python
refinement proof.

Neither generic response/recovery games, partial observation, timed planning,
change-impact analysis, proof-carrying plans nor incremental verification is new.
The current evidence supports a useful integration and a narrowly measured reuse
method. It does **not establish first-of-kind originality or superiority over
the closest research systems**. Gate 17 cannot be closed by relabeling this
engineering distinction as a general novelty proof.

## Primary-source comparison and access record

This refresh used targeted searches for the named systems, incremental summary
repair and timed attacker/defender planning. It is not a systematic review.
Primary sources were preferred; inaccessible full text is distinguished from
retrieved text. No journal ranking or article indexing claim is made.

| Work | Confirmed overlap from the cited source | Assessment of the proposed distinction |
| --- | --- | --- |
| [RRE, DSN 2009](https://tcipg.org/sites/default/files/papers/08ZON01.pdf), full author PDF retrieved | Response/recovery decisions use stochastic games and partially observable attack-response trees, minimizing discounted damage under uncertain alerts. | Response plus recovery under uncertainty is prior art. CloudSentinel's universal finite recovery contract is a different objective, not evidence that RRE could not encode related requirements. |
| [PANACEA, Computers & Security 164 (2026), 104834](https://www.sciencedirect.com/science/article/abs/pii/S0167404826000106), publisher-indexed model/proof/experiment sections retrieved; direct PDF requests returned 403 | Augmented attack-defense trees generate timed competitive stochastic games; defense costs and timing-sensitive strategies are formal and empirical subjects. | Timing and adversarial planning are established. Compare objectives before numbers: expected reward optimization and universal deadline/safety obligations are not interchangeable. |
| [Multi-Step IAM Attacks, USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/shevrin), official proceedings record retrieved | Finite IAM models and model checking find multi-step privilege-escalation traces involving permission changes. | IAM-changing attack analysis is a foundation, not a standalone contribution. Our reference fragments do not yet establish arbitrary IAM semantic correspondence. |
| [Weatherman, ACSAC 2015](https://research.ibm.com/publications/proactive-security-analysis-of-changes-in-virtualized-infrastructures), institutional abstract retrieved; [author manuscript](https://bleikertz.com/research/bleikertz_vogel_gross_moedersheim-acsac2015.pdf) located | Graph transformations model management changes for security/operational policy analysis and what-if planning. | Rechecking management changes is prior art. Abstract-level absence of recovery obligations cannot establish an inability to express them. |
| [SMT-based verification through summary repair](https://nenya.ms.mff.cuni.cz/publications/asadi_smtbased_2023/), institutional indexed abstract retrieved; direct publisher retrieval failed | Incremental verification reuses function summaries and repairs them after program changes. | Generic proof reuse is prior art. Our cached local obligations retain exact belief tokens and model reads, but this is a domain-specific design distinction, not a general algorithmic priority claim. |
| [Proof-Carrying Plans, PPDP 2020](https://arxiv.org/abs/2008.04165), author record retrieved | A resource logic verifies plans; the work reports Agda formalization and a soundness proof. | Attaching verification evidence to plans is established. CloudSentinel's conditional mathematical notes must not be equated with that machine-checked assurance level. |

The earlier CIPHER-A entry remains a literature lead from the retained review.
This refresh did not independently retrieve enough publisher evidence to
strengthen that comparison. Its empirical claims are not used as a baseline
or a basis for ranking CloudSentinel. The PANACEA artifact and official
[PRISM-games tool](https://www.prismmodelchecker.org/games/) are separately
accessible; executing an artifact is distinct from reproducing the whole paper.

## What is actually distinguished by the current experiments

1. **Recovery capability versus safe continuation.** The conditional
   [composition argument](containment-recovery-composition-theorem.md) separates
   recoverability during containment from quiescence through selected recovery
   effects. Existing counterexamples show why key repair can reopen retained
   attacker authority. This distinguishes our predicate from a current-state-only
   or final-configuration-only ablation; it does not establish another research
   system is inherently unable to represent that predicate.
2. **Observed universal completion versus an optimistic path.** The independent
   policy interpreter rejects omitted timing/observation branches, failures and
   retained sessions. The [source/state experiment](policy-state-correspondence-20261107.md)
   compares all 338 selected beliefs for its eight cases. It demonstrates a
   specific implementation property in that grammar, not general AWS assurance.
3. **Reuse versus full replay under identical changed facts.** The
   [reuse theorem](dependency-reuse-theorem.md) identifies dependency completeness,
   exact incoming belief, stable evidence and evaluator purity as premises.
   The new cumulative-update run compares 216 pairs with zero false approvals;
   109 selective timings are slower. End-to-end ratios include preparation.
   This is evidence about the tested reuse policy, not a universal speedup.

The measured 2.68x historical warm metadata benefit remains restricted to its
original widest cases. Preparation, semantic edits, cold runs and cumulative
sequences must not be omitted when describing practical usefulness.

## Matching contract for external comparisons

A numerical comparison requires the same initial state, attacker action library,
trusted actors, information available to the controller, time/response bounds,
completion outcomes and objective. A transformation from an attack-defense tree
to an inventory-bound recovery contract needs its own semantic argument. Dropping
stale observations or changing expected reward into universal reachability changes
the problem. Translation success and agreeing verdicts cannot establish solver
speed superiority or novelty.

The PRISM recovery comparison supplies an executed independent check on its
declared fragment. It does not reproduce PANACEA's cost-optimal response objective.
Likewise, complete replay of an old policy and full resynthesis answer different
questions; replacement success after an old policy fails is not a discrepancy.

## Remaining assessment obligations

- Discharge the implementation-refinement premises beyond the narrow decoded
  family, including evolving trust/boundaries, unselected transitions and relevant
  intermediate effect orderings.
- Independently review the exact proposed contribution against wider incremental
  verification and response/recovery literature; obtain additional full texts
  where access failed rather than infer omissions from abstracts.
- Produce a semantics-preserving matched external model if claiming comparative
  solver performance, strategy quality or broader capability.
- Validate representative workload and provider behavior before claiming cloud
  usefulness or production qualification.

The assessment can legitimately conclude that broad novelty is unestablished.
It cannot legitimately turn that conclusion into closure of the full formal-
assurance gate while the original refinement obligations remain unresolved.
