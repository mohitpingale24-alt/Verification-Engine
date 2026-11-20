# Research direction: containment that remains safe through recovery

Literature reviewed 13 October 2026; implementation status updated 17 October
2026. This is a candidate contribution and implementation plan, not a claim of
established originality or a completed systematic review.

## Central question

Can a defender synthesize an executable, observation-dependent containment and
recovery strategy that keeps the attacker contained **while recovery itself
changes permissions and re-enables dependencies**, despite delayed effects,
retained attacker sessions and incomplete observations?

The compelling failure is concrete: a disabled key hides an attacker operation;
the team calls the situation contained; restoring the key reopens that operation.
Two backups can fail together because they share that key. Denying the original
identity may leave a previously acquired role usable. A final policy comparison
or a backup count does not establish safe intermediate execution.

## Prior art that constrains the claim

The descriptions below report what the retrieved primary sources establish.
An absent feature in an abstract is not evidence that the full work lacks it.

| Primary source | Established overlap | Consequence for our claim |
| --- | --- | --- |
| [Shevrin and Margalit, USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/shevrin) | Finite IAM models detect multi-step privilege escalation and IAM-changing attack traces. | IAM model checking and evolving attacker authority are not new alone. |
| [Weatherman, ACSAC 2015, IBM publication](https://research.ibm.com/publications/proactive-security-analysis-of-changes-in-virtualized-infrastructures) | Models cloud management changes, verifies policies and supports what-if planning/runtime enforcement. | Cloud transition analysis and checking changes before execution are not new alone. |
| [From attack trees to timed stochastic games, 2026 publisher record](https://www.sciencedirect.com/science/article/abs/pii/S0167404826000106) | Indexed publisher material describes timed attacker/defender response planning and action preconditions. Direct page retrieval returned 403 during this review. | Timed games, adversarial planning and executable preconditions are not new alone. Full-text comparison remains required. |
| [CIPHER-A, Discover Artificial Intelligence, 2026](https://link.springer.com/article/10.1007/s44163-026-02058-6) | Publisher material presents counterfactual validation and adversarial lookahead for automated incident response. | Do not claim novelty merely from predicting side effects of defense actions or adversarial lookahead. |
| [PQReach-OT, Electronics 2026](https://www.mdpi.com/2079-9292/15/18/4338) | Indexed publisher material relates recovery reachability, retained assurance and renewed authority to post-quantum OT recovery/failover. Direct page access was unavailable. | Broad claims about preserving security across recovery or fresh evidence before restoring authority overlap adjacent work. |
| [AWS Security Incident Response containment](https://docs.aws.amazon.com/security-ir/latest/userguide/contain.html) | Reversible IAM, EC2 and S3 containment, operational-impact considerations and staged response already exist. | A dashboard, deny-all automation or reversible containment is product engineering, not research novelty. |

This targeted search is insufficient for a “first ever” claim. Journal indexing,
article-level Scopus status and a complete literature search were not verified.
The candidate distinction below is an inference and must survive full-text and
artifact-level comparison with these and additional closest works.

## Proposed contribution, preserving the core idea

**Synthesize and independently check recovery strategies that remain executable
under evolving cloud authority and cannot restore attacker control.**

The first implemented advance, added in engine 1.4.0 on 17 October 2026, is strategy-specific safety:
check within the finite model that key repairs and credentials actually used
by the chosen recovery workflow preserve containment, rather than demanding that enabling every modeled key,
including unused alternatives, would be safe. That should reduce unnecessary
rejection while retaining universal safety over declared adversarial choices.
The finite implementation now has 148 agreeing objective comparisons: 13 deliberately constructed safe admissions and 18 unsafe current-only ablation positives rejected. These are bounded model results, not proof of provider correspondence or originality. [Implementation and experiment scope](recovery-safety.md).

The second implemented advance, added in engine 1.5.0 on 17 October 2026, is an
optional complete selected-policy certificate and independent replay. Capture
retains every selected action and opposing observation branch, including the
containment/recovery handoff and observed validated terminals. The verifier
reconstructs the initial belief and transitions from externally supplied
snapshot, contract and bounds, checks input hashes, authority, observations and
time/action budgets, and checks every supplied branch without synthesizing a
replacement strategy. A hash alone cannot establish that a strategy is valid.

The retained experiment verifies all 25 selected policies across seven fixture
families and rejects all 559 deliberate corruptions across 23 mutation families;
nine policies have genuine opposing observation branches. The verifier's strict
fragment covers one or two distinct-key, same-account EBS alternatives, one
attacker and an optional responder helper, complete unconditional policies and
declared finite timing/outcomes. It reuses the earlier independent numeric
reference's validation, policy matching and transitions; this is not a second
independent implementation of that reference. Delayed application validation is
explicitly unsupported in verifier v1. These results establish neither producer
authenticity, general formal correctness, actual cloud behavior nor operational
recovery. [Certificate behavior and scope](strategy-certificates.md) and the
[retained replay/mutation experiment](../artifacts/validation/strategy-certificates-20261017.json)
record the evidence.

Continuous evidence freshness and drift qualification remain a further
milestone: establish when an old recommendation must be withdrawn after changed
authority, evidence expiry or a newly discovered dependency. Current input
binding detects a changed expected input; it does not establish that a collected
snapshot is complete, fresh or authentic.

## Formal obligations

Given finite model M, initial belief B, action bound D and deadline T, find an
observation-based policy pi such that every modeled attacker/scheduling/outcome
choice preserves executable recovery through intermediate states, reaches the
specified containment goal, and reaches observed validated recovery by T.
After containment, every transition selected by the recovery strategy must
preserve containment. Submission permission, eventual effectiveness and job
runtime requirements are separate predicates. Observationally identical worlds
must receive the same action. Unknown coverage or exhausted search cannot prove
success. Any optimality claim is only over the declared finite control library.

The implementation must refine this specification. A conditional mathematical
lemma or agreement on generated cases does not prove that refinement, and a
correct finite model does not establish provider correspondence.

## Experiments that would make the gap convincing

Use identical inputs, action libraries and budgets for all local baselines.
Label our reimplementations as baselines inspired by ideas, never as exact
reproductions of a published system without its artifact and validated setup.

| Comparison | Decisive cases | Measurements |
| --- | --- | --- |
| Final-state policy checking vs transition strategy | Same final configuration, different order; responder lockout | False safety approvals; executable strategy rate |
| Atomic vs uncertain-delay model | Role propagation races, hidden acquired sessions, stale observations | False approvals and deadline failures |
| Backup count vs physical dependency model | Multiple backups sharing a key or authority | False redundancy claims |
| Current conservative handoff vs strategy-specific condition | Unused dangerous key vs safe selected alternative | Unnecessary rejection without extra false approvals |
| Pointwise recovery vs one common belief policy | Every hidden world recoverable separately, no uniform action | Incorrect positive conclusions |
| Solver output vs independent certificate checking | Remove one branch; change a guard, key mapping or evidence timestamp | Mutation rejection and verification cost |

Generate families systematically and hold out combinations of dependencies,
role/trust mutations and timing intervals. Include negative and unknown cases;
report denominators and distinguish solver unknown from oracle refusal. Compare
precision, unnecessary rejection, runtime, memory and certificate size. Keep
provider evidence separate from generated-model correctness tests. No universal
percentage target should be invented before those measurements exist.

## What exists and what remains

The application already has bounded Mode A, atomic/delayed Mode B, shared-state
recovery, acquired-role/shared-key checks and a conservative durable handoff.
The 11 October reports retain 105 authority cases and 151 supported shared-key
comparisons. Their reference extensions share the earlier independent graph;
they are not another wholly independent solver.

Strategy-specific recovery closure and complete selected-policy capture now have
explicit implemented options and retained independent finite experiments. The
certificate verifier replays every selected opposing branch within its documented
closed fragment. Reviewer 1.0.0 now adds on-demand persisted freshness/drift checks:
full input and contract binding, explicit collection-age policy and an unchanged
original deadline. Its 48 predeclared rule cases all agree; this is an engineering
qualification layer, not another independent transition model or a novelty claim.
[Behavior and limitations](evidence-reviews.md) distinguish saved declarations
from live observations and execution approval. Continuous evidence acquisition,
observation authenticity, selective dependency-based reuse and broader independent
authority-mutation coverage, verifier coverage beyond that fragment, provider
replay, formal refinement and production qualification remain work. Those are the
next concrete research milestones. Adding an LLM, blockchain or another cloud
provider would not by itself establish this contribution.


On 17 October, verifier 1.1.0 extended that closed fragment to delayed application
validation using completion-only observations, with pending queues and every
adversarial outcome retained. This closes a known implementation/reference
observation mismatch; it is not an independent novelty claim. The retained
experiment checks 77 policies and 1747 corruptions, with eight negative cases
reported separately. [Semantics and evidence](delayed-validation.md).


Verifier 1.2.0 subsequently composes shared physical-key identity with selected
recovery-prefix safety and completion-only delayed validation. This extends
independent replay to a common-dependency failure mode already modeled by the
application. It is an extension of the existing numeric reference, not another
independent transition implementation or proof of originality. [Scope and
falsifiable cases](shared-key-certificates.md) distinguish shared-key failure,
backup-deletion redundancy, hidden common choice and altered-input binding.


Verifier 1.3.0 then extends selected-policy replay to the existing acquired-role
fragment. Held-session persistence, hidden/chained acquisition and uncertain
trusted-role overlap are checked together with recovery-prefix safety. This
extends the evidence for the candidate contribution without establishing a new
transition implementation, provider correspondence or originality. General
policy/trust/boundary mutation remains open.
[Exact authority scope and experiments](authority-certificates.md).


Verifier 1.4.0 checks the bounded combination of shared physical-key state and
held attacker-role authority. This catches a dependency error that separate
checks can miss: deleting one backup leaves another backup, while destroying
the common key defeats both; blocking a parent role does not revoke an acquired
session. Each backup deletion bit and every role session therefore remain
separate while key state is shared. Complete opposing branches and recovery
prefixes must pass replay together. This adds falsifiable composition coverage,
not a new independent transition implementation, general composition theorem,
provider evidence or proof of research originality.
[Combined semantics and retained evidence](combined-certificates.md).


Scheduled local review now freezes explicitly submitted inventory updates and
checks them at actual worker execution time without resetting the original
recovery window. It addresses persistence and reassessment workflow, not the
research question of obtaining authentic, sufficiently complete cloud
observations or proving provider correspondence. These application features
are not claimed as original monitoring research.
[Submitted-evidence monitoring and limits](evidence-monitoring.md).

The [20 October closest-work review](closest-work-review-20261020.md) refreshes
primary-source access, identifies Panacea by name and separates forecast-based
response scoring from finite universal policy replay. A new finite composition
experiment supports the conditional algebraic argument in
[joint composition](joint-composition.md), without proving implementation
refinement or originality. [Remaining gate evidence](remaining-gates.md) records
external dependencies and substantial uncompleted local research work.


The [25 October positioning review](research-positioning-20261025.md) adds the previously omitted RRE and incremental proof-reuse prior art and defines a falsifiable next research hypothesis. It supersedes broad novelty interpretations, not the retained local measurements.
