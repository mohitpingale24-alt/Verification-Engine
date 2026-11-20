# Closest-work comparison — 20 October 2026

This is a targeted primary-source review, not a systematic review or a proof of
originality. Search terms included cloud containment/recovery formal verification,
CIPHER-A, Weatherman and the exact timed-game paper title. No paid database,
subscription or model API was used. Article-level Scopus indexing was not checked.

| Work and retrieved evidence | Confirmed overlap | Comparison needed for our claim |
| --- | --- | --- |
| [Shevrin and Margalit, USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/shevrin), official abstract and linked paper | Finite AWS IAM models find multi-step privilege-escalation traces with IAM-changing actions. | Compare authority-transition scope. Multi-step IAM verification is prior art, not our contribution. |
| [Weatherman, ACSAC 2015](https://research.ibm.com/publications/proactive-security-analysis-of-changes-in-virtualized-infrastructures), IBM abstract | Graph transformations model management changes; policies are checked for planning and runtime enforcement. | Compare recovery-triggered authority reopening and universal recovery objectives; abstract-level absence is not a demonstrated limitation. |
| [CIPHER-A, 2026](https://link.springer.com/article/10.1007/s44163-026-02058-6), accessible publisher article | Counterfactual plan scoring and adversarial lookahead adapt incident response. The article describes probabilistic forecasts, confidence thresholds and future formal causal models. | Our finite universal branch replay is a different assurance target from scored forecasts. Do not claim superiority on their datasets: no matched implementation run was done. |
| [Panacea, Computers & Security 164, 104834](https://www.sciencedirect.com/science/article/pii/S0167404826000106), publisher indexed abstract/sections and [institutional record](https://iris.uniroma3.it/handle/11590/533477) | Augmented attack-defense trees generate timed competitive stochastic games; the work compares response cost with static mappings and measures scalability. | Timed adversarial planning is already established. Full publisher PDF retrieval failed; inspect the complete model/artifact before claiming a missing recovery invariant. |

## Defensible candidate contribution

An inventory-bound containment/recovery policy whose selected repair and restore
prefixes preserve containment, with complete opposing observation branches replayed
against retained facts, shared physical dependencies, held role sessions and an
unchanged deadline. This is narrower than “AI cloud security,” “attack graph
verification,” “safe response,” or “timed game planning.” Those broad ideas have
clear precedents.

The current evidence is bounded and generated. It does not establish authentic
cloud observations, general policy-mutation semantics, live restores or superiority
to the cited systems. CIPHER-A's data section lists public source datasets; that
alone does not establish access to a runnable response system or reproduce its
reported results. Panacea says code/data are public, but a runnable artifact was
not obtained in this review. Do not invent baseline measurements or claim an
algorithmic win from differences in paper descriptions.

## Required matched experiments

Use the same declared fragment, inputs, time/action budgets and deadline for:
current-state-only containment, conservative all-key containment, selected-policy
recovery closure, and closure plus independent replay. Keep losing and unknown
cases separate. Report false wins, unnecessary refusals, supported-input coverage,
state/time use and certificate size. Existing retained ablations cover part of
this matrix; broad authority mutation requires an independent semantic reference.

Closest-work implementations should be compared only where their input/objective
semantics can be mapped faithfully. Otherwise report the incompatibility rather
than force an apparently quantitative comparison. A novelty assessment remains
provisional until that mapping, full-text review and broader search are complete.

Update: [23 October artifact follow-up](closest-work-artifact-20261023.md) supersedes the earlier PANACEA retrieval status.


The [25 October positioning review](research-positioning-20261025.md) adds the previously omitted RRE and incremental proof-reuse prior art and defines a falsifiable next research hypothesis. It supersedes broad novelty interpretations, not the retained local measurements.
