# Original workflow gate reconciliation — 5 November 2026

The historical checklist remains **12 of 18 complete**. None of its six open
items meets its entire original description on the retained evidence. This is
a criterion-level assessment, rather than a decision to freeze the count
regardless of future progress.

## Source and decision rule

The authoritative checklist is [workflow section 12](../workflow.md#12-full-application-implementation-progress).
It contains 18 checkboxes, 12 checked and six unchecked. The numbers below are
their positions in that list. They are distinct from workflow section numbers
and from the six recommended milestones in section 9.

Each item combines requirements. Closure requires evidence for the whole item,
using sections 7.1 and 9 to interpret its evaluation and research obligations.
Where those descriptions lack a numerical threshold, this review identifies
the missing evidence without inventing a threshold. It does not reopen the
12 checked items or certify them beyond their documented scope.

Browser acceptance and an external solver comparison are not individual
checkboxes in this original list. They contribute evidence to local acceptance
and broader research requirements. Completing either cannot independently add
one to the historical count.

## The six open items

| Original position and exact title | Evidence now available | Why the full item remains open |
| --- | --- | --- |
| 10. Live user-selected AWS inventory and independent provider semantic conformance. | Imported inventory, SDK integration, collector controls and modeled operation checks. | No retained live user-selected AWS collection or independent provider conformance experiment. Local model agreement cannot establish actual provider behavior. |
| 11. Reviewed real application recovery contract and isolated restore evidence. | Contract validation, generated recovery policies, asynchronous outcome modeling and offline verification. | No reviewed real-workload contract paired with an actual isolated restore and declared application success test. |
| 12. AWS-conformant timed Mode B, session/propagation uncertainty and partial observation. | Timed local containment/recovery, hidden-state references, the conditional composition argument and the new PRISM recovery comparison. | AWS correspondence remains unvalidated. The PRISM fragment has a harmless attacker and fresh observations. It does not establish timed adversarial containment, provider propagation or partial-observation correspondence. |
| 16. Wider independent model coverage, timing-branch experiments and production capacity qualification. | Wider local references, 480 paired branch-recheck attempts, 42 external verdict comparisons, 30 external update comparisons and 7,196 local obligation comparisons. | Coverage and timing evidence have expanded. The new external fragment excludes active attackers, stale observations and shared dependencies. Generated local measurements do not supply production capacity qualification or establish all broader supported semantics. |
| 17. Formal composition proof and closest-work novelty assessment. | A conditional containment/recovery composition lemma, a conditional dependency-reuse argument, finite audits, a prior-work review, six PANACEA translations and the scoped PRISM experiment. | Dependency reuse is a different theorem from containment/recovery composition. Neither finite agreement nor PRISM acceptance proves implementation refinement. The closest-work assessment still treats originality as provisional and lacks a distinguishing matched empirical or formal result for the broader claim. |
| 18. Hosted deployment, team access and capacity qualification. | Local authentication, deployment configuration, earlier local PostgreSQL migration/concurrency checks and local application measurements. | No retained hosted deployment and team-access acceptance with sustained capacity qualification. The latest backend run skipped 11 optional PostgreSQL tests, so it supplies no new PostgreSQL qualification. |

The original descriptions themselves preserve the unresolved qualifications.
In particular, gate 17 points to the conditional lemma and explicitly says
that implementation refinement and provider correspondence are not thereby
proved. Treating a stronger reuse proof as completion of that entire item
would change its meaning.

## What the new evidence completes within those items

The [PRISM report](external-recovery-prism-20261104.md) completes an executed,
reproducible external verdict comparison for its defined fixed-policy recovery
fragment. It records 42 of 42 agreeing verdicts, including 12 successes and
30 failures, plus 30 of 30 agreeing updates. Ten separate certificate controls
reject missing opposing branches. This is a completed sub-result relevant to
gates 12, 16 and 17. It does not compare synthesis quality or establish a speed
advantage against an external system.

The [dependency audit and argument](branch-recheck-soundness.md) establish
agreement for 7,196 locally eligible cached obligations. Their negative controls
expose the importance of complete dependencies and full hidden-state tokens.
This supports the proof premises on finite cases. It does not prove those
premises for every input or future implementation.

The [branch benchmark](branch-recheck-benchmark-20261104.md) completes a frozen,
repeated, paired experiment within its declared matrix. Warm metadata reuse is
beneficial on larger tested graphs. Preparation plus one update and the measured
timing edits still favor complete replay. The experiment is not a complete
held-out evaluation of every change family required by the
[research positioning plan](research-positioning-20261025.md).

The [browser report](browser-acceptance-followup-20261104.md) completes observed
checks for a representative generated workflow in the in-app browser, including
downloads, keyboard interaction, responsive widths and failure/reset behavior.
Safari access was declined and Firefox checks are outstanding. Creating a new
contract and running its assessment from scratch, physical mobile devices and
screen-reader use are also outside that record. Closing Safari and Firefox
alone would not establish those additional checks.

## Research comparison decision

The original gate asks for a closest-work novelty assessment. It does not name
PANACEA as a mandatory benchmark or require superiority over it. The existing
[PANACEA artifact report](closest-work-artifact-20261023.md) establishes six
translations, with solver reproduction still separate. PRISM 4.11 checking the
new recovery graph is not a reproduction of PANACEA's supplied experiments.

A defensible closure must connect a precisely scoped contribution to the
closest relevant prior work and a distinguishing formal or empirical result.
For the dependency-reuse contribution, incremental verification and proof reuse
are relevant comparators as well as response/recovery systems. Any quantitative
comparison must match the objective, inputs, information, bounds and accounted
costs, or explain the unmatched dimensions. External verdict equivalence is
correctness evidence. It does not by itself establish originality.

No fresh literature search was needed for this checklist reconciliation. This
decision uses the retained comparison reports and their stated limitations,
and makes no new claim about another system's capabilities.

## Next local acceptance work

Formal assurance should first turn the reuse argument into an explicit theorem
for the supported verifier model. Define the full node token, local proof
result, complete dependency trace, cache eligibility and unchanged global graph
checks. Prove local substitution under equal dependencies, then lift it through
the reachable worklist to equality with complete replay. State separately the
assumptions about deterministic execution, hidden mutable state, implementation
identity and resource limits. Different work-limit outcomes must remain allowed.

Map every premise to the implementation and identify which premises are proved,
enforced by construction, tested only or still assumed. Keep this result distinct
from the containment/recovery composition theorem and its implementation
refinement obligations. A mathematical proof under explicit assumptions can be
a useful completed local result without closing the entire historical gate.

Then extend browser acceptance across Safari and Firefox when those browsers
are available for testing, preserving the existing download, keyboard and error
recovery checks. Complete the missing from-scratch assessment workflow as a
separate local interaction check.

The [local research program](local-research-program.md) remains the active
delivery plan. It has no substitute completion fraction in this review. Live
AWS and hosted qualification stay separate future tracks, as already specified
there. This reconciliation adds no requirement to acquire an AWS account or
deploy the application before completing the local work.

## Review evidence

This review read workflow sections 7.1, 9 and 12, the local research program,
the research positioning plan, composition and reuse notes, the PANACEA artifact
report, scalability and implementation-status records, and the new PRISM and
browser reports. The latest backend result is 4,140 passed and 11 optional
PostgreSQL checks skipped. No software behavior or checkbox was changed by this
review, and no new test run was necessary for the documentation changes.
