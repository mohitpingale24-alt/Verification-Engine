# Research positioning and falsifiable next contribution — 25 October 2026

## Assessment

The strongest existing idea is not generic cloud automation or a dashboard. It
is an inventory-bound strategy that contains an attacker without losing executable
recovery, checks the actual recovery prefixes, and exports every opposing branch
for independent replay. Shared encryption dependencies, retained role authority,
delayed effects and partial observations make that question concrete.

The implementation and generated experiments support a bounded candidate
contribution. They do not establish a first-ever result, a publication-quality
novelty claim, or superiority over other systems. A targeted literature search
cannot establish that no related work exists. The following comparison corrects
an important omission in the earlier review.

## Closest work and what cannot be claimed as new

| Primary source and access | Confirmed overlap | Consequence |
| --- | --- | --- |
| [RRE: A Game-Theoretic Intrusion Response and Recovery Engine](https://tcipg.org/sites/default/files/papers/08ZON01.pdf), full author PDF retrieved; [institutional record](https://smartgrid.illinois.edu/publications/rre-game-theoretic-intrusion-response-and-recovery-engine.html) identifies DSN 2009 | Two-player stochastic response/recovery, uncertain intrusion alerts and partially observable decisions | Combining response, recovery, games and uncertainty is established prior art. The earlier working note naming IEEE S&P was incorrect; the venue is DSN. |
| [Multi-Step IAM Attacks, USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/shevrin), official record and paper | Model checking of evolving AWS IAM attack paths | Multi-step IAM reasoning is not a standalone novelty claim. |
| [Weatherman, ACSAC 2015](https://research.ibm.com/publications/proactive-security-analysis-of-changes-in-virtualized-infrastructures), institutional abstract | Security analysis of management changes using graph transformations | Checking changes before execution is already established; abstract-level omissions are not demonstrated limitations. |
| [PANACEA public artifact](https://github.com/ValerioMarini/PANACEA), repository retrieved; [local reproduction](closest-work-artifact-20261023.md) | Timed attacker/defender models translated from attack-defense trees into PRISM-games | Timed adversarial planning is prior art. Six successful translations are not solver reproduction or a fair runtime comparison. |
| [CIPHER-A publisher article](https://link.springer.com/article/10.1007/s44163-026-02058-6), accessible full text in the retained 23 October review | Counterfactual response assessment and adversarial lookahead | Predicting response consequences is not new alone. No matched implementation benchmark is established. |
| [SMT-based verification of program changes through summary repair](https://doi.org/10.1007/s10703-023-00423-0), publisher full-text search material | Incremental correctness certificates and summary repair after changes | Generic proof reuse and incremental rechecking are established techniques. A new contribution must specify the cloud recovery obligations and soundness conditions. |
| [Proof-Carrying Plans](https://arxiv.org/abs/2008.04165), author paper record | Verifying plans produced by a planner through a resource logic | A plan accompanied by verification evidence is also an established idea. |

Searches included incremental verification/proof reuse and cloud incident response
recovery-preserving containment/evidence drift. These are targeted searches, not a
systematic review. Indexing, acceptance prospects and journal ranking were not
verified. No empirical ranking is inferred from the table.

## Candidate extension: requalify a policy after evidence changes

**Research question:** Can the workbench safely retain parts of a previously
checked containment/recovery policy after inventory drift, while rechecking every
obligation affected through shared dependencies, attacker authority, observation
semantics or elapsed time?

This extension is proposed, not implemented. Current freshness/drift review can
withdraw qualification and require reanalysis; it does not already provide a
proved incremental certificate algorithm.

The proposed unit of reuse is a checked obligation, not an arbitrary graph node
or raw input hash. Each obligation must include the facts and semantic version
that determine action authority, physical transition, recovery capability,
observation partition, pending completion, remaining budget and deadline.
Dependencies must include facts whose absence mattered. A newly added role or
policy can create an attack even if the old selected action never referenced it.

A safe first implementation should be deliberately restrictive: reuse only
where invariance of the obligation follows from an explicit complete dependency
rule. Recheck the transitive affected set. Changes to global authority, resource
identity, coverage, observation fields, model version or unmodeled semantics
trigger full replay or unknown. The original absolute deadline never restarts.
Do not merely rewrite certificate input hashes to accept a different inventory.

## Conditional proof obligation

For an old input I, new input I', policy P, and a reused obligation o, establish:
if all semantic dependencies of o are unchanged and the dependency relation is
complete for the supported fragment, the truth and successor-obligation structure
of o are identical under I and I'. All changed obligations and newly possible
branches must be reconstructed and checked against I'. A reference to the old
verified result is insufficient if the new state can expose another branch.

A complete new replay certificate must bind to I' and record which obligations
were reconstructed and which were reused with their premises. The checker must
reject absent premises, unknown coverage and changed semantics. A finite
exhaustive comparison can test this claim on declared instances; it is not a
general proof of dependency completeness.

## Evaluation design, fixed before implementation tuning

Compare the same inputs, policy objective, action/time bounds and original
deadline under these methods:

1. Full replay of the selected policy under the updated input, reconstructing all
   expected branches and without accepting an input-hash mismatch.
2. Full resynthesis plus replay under the updated input.
3. Proposed dependency-scoped requalification, falling back where unsupported.
4. A deliberately unsound negative control that reuses results based only on
   selected-action IDs or unchanged resource names.

Full replay asks whether the old policy remains valid. Full resynthesis asks
whether any supported policy exists. Report those as different questions; a
failed old policy with a successful replacement is not a disagreement between
correctness oracles.

Freeze a development split and a held-out composition split before tuning.
Partition by structural family, not just random seed. Include at least the
following families in both an explicit manifest and the evidence report:

| Change family | Required outcome to inspect |
| --- | --- |
| Irrelevant display label or isolated metadata | Reuse may be possible, with unchanged verdict |
| Shared key used by two alternatives | All dependent obligations invalidated together |
| Parent-role denial with retained child session | Child authority is not incorrectly removed |
| Added trust, policy, boundary removal or new role | New transitions discovered or conservative fallback |
| Backup deleted or validation outcome changed | Old recovery terminal cannot remain approved |
| Observation fields or propagation bounds changed | Rebuild affected beliefs and pending-event branches |
| Evidence age advances with unchanged inventory | Deadline/freshness re-evaluated, never reset |
| Missing coverage or unsupported policy condition | Unknown/fallback, not accepted reuse |
| Tampered dependency manifest or missing branch | Rejected independently |

Correctness acceptance is zero false approvals against complete full replay in
the supported cases, exact verdict agreement where both methods complete,
explicit unknown/fallback counts, and rejection of every predeclared corruption.
Report unsupported cases in the denominator. A fallback is not a correctness
failure, but excessive fallback can refute the usefulness hypothesis.

Measure paired wall time, peak memory, reconstructed/reused obligations,
certificate size and timeout counts. Fix hardware, process isolation, source
versions and warm/cold conditions; alternate method order across repeated runs.
Publish individual cases and distributions. Claim a performance benefit only if
paired measurements support it on held-out cases without weakening correctness.
No target percentage or speedup is asserted before measurement.

## UI and research presentation

Expose a policy's input version, model scope, independent replay status, freshness
status and remaining original deadline separately. The retained-policy explorer now shows the selected action, actor/target details,
timing and every recorded observation branch. Prerequisite and hidden-world
explanations require separate evidence; the certificate viewer must not invent them. A future drift view should identify changed facts, affected obligations,
reused obligations, fallback reasons and the final qualification decision.
These are product requirements for making the proof evidence reviewable; the
screens themselves are not research novelty.

The [local research program](local-research-program.md) lists implemented stages,
remaining UI work and the no-paid-runtime-service constraint. This proposal is a
stronger, testable direction; its novelty and empirical advantage remain to be
established.
