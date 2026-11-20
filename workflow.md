# CloudSentinel-X 2.0: Research Workflow

**Working title:** Synthesizing Cloud Containment Strategies That Preserve Recoverability  
**Document status:** Full application build revised on 11 October 2026; local recovery-safety and certificate milestones updated on 17 October 2026. The earlier synthetic CLI was removed. Current implementation uses persistent accounts, permitted live AWS role metadata or imported inventory, reviewed recovery contracts, and resource-aware analysis; see [implementation status](docs/implementation-status.md). No normal workspace is seeded with test data.  
**Sources:** The supplied proposal and critical flaw analysis, supplemented by the primary sources linked below. Selected AWS semantics and the 2023 IAM paper were checked for this revision; the earlier 2026 paper shortlist and article-level indexing remain unverified.

**Core idea retained:** Preserve an executable recovery capability when containing a partially compromised cloud administrator. The revision separates a tractable recovery-verification foundation from the stronger containment-strategy result; it does not treat the first as proof of the second.

## Current local delivery scope — 25 October 2026

The user's active requirement is a fully local, free research pipeline with a
usable interface. [Local research program](docs/local-research-program.md) is the
current delivery/acceptance plan, and [research positioning](docs/research-positioning-20261025.md)
records the revised novelty hypothesis. The historical 18-gate checklist below
includes separate live-cloud and hosted qualification obligations; its 12/18
count is not the completion score for the local deliverable. Keep those claims
unverified while completing local work.

## 1. Topic in simple language

When an attacker steals cloud administrator access, the response team must stop the attacker. However, removing access can also disable the legitimate people, encryption keys, or permissions needed to restore the system.

CloudSentinel-X 2.0 would examine a proposed response before it is executed. It would determine whether the response team can carry out each step and whether recovery remains possible while the attacker takes the actions allowed by the model.

The output is a **conditional response strategy**: which action to take, when it is allowed, what evidence must be checked first, and what to do if the required condition is absent.

**Research question:** Can we synthesize an executable containment strategy that preserves recovery capability through intermediate states, even as attacker and defender permissions change?

## 2. What the project must distinguish

| Concept | Meaning in this project |
|---|---|
| A backup exists | A stored recovery point is present. This alone does not establish usability. |
| Recovery is possible | The trusted team can execute a complete restore workflow with the necessary data, keys, permissions, infrastructure, and time. |
| Redundancy is sufficient | The required number of independent recovery alternatives remains available. This is a separate requirement. |
| Containment is executable | The responder has the authority and prerequisites to perform every selected response action when needed. |
| A strategy is winning | It meets the specified objective against every modeled attacker and timing choice, under the stated bounds and assumptions. |

Losing one of two required recovery alternatives breaches a two-alternative redundancy requirement, but does not necessarily make recovery impossible. A temporarily unavailable key and a permanently destroyed key must also be different states.

## 3. Revised architecture: two explicit verification modes

The critique correctly identifies scope and semantic risks. Repair actions, adversarial quantification, and rechecking candidate fixes were already present in the earlier workflow; this revision makes their contracts and evidence requirements concrete.

| Mode | Question | Permitted conclusion |
|---|---|---|
| A — Recovery after containment | After each modeled attack prefix, can the trusted team repair dependencies and restore, assuming containment has completed? | Recovery feasibility under an explicit containment assumption. |
| B — Recovery-preserving containment | Can the responder execute containment while the attacker may still act, preserving recovery at every intermediate step? | A conditional winning containment strategy within the game model. |

Mode A is the first implementation milestone and supplies a separately specified recovery oracle for Mode B. Mode B remains necessary for the project's central containment claim. Completion of Mode A must not be advertised as successful containment synthesis.

### 3.1 Initial scope and assumptions

Start with a finite AWS model for one EC2/EBS workload family and selected AWS Backup, IAM, and KMS operations. Use Azure and Google Cloud as later portability studies, rather than claiming an initial multi-cloud implementation.

Use one compromised production role, one independent trusted recovery authority, and a finite set of derived sessions or assumable roles. Start with approximately 8–12 selected attacker operation templates, a small repair/restore library, single-region customer-managed symmetric KMS keys, and one declared application recovery contract. Parameters must range over finite identified resources, not arbitrary new policies or identities.

Focus on **partial compromise with overlapping authority**: the attacker cannot modify every recovery resource, but can influence some required trust, key, or response dependency. Fully isolated recovery is a positive control; total attacker control is a negative control. Neither is the primary novelty case.

Before analysis, explicitly record:

- The compromised identity, its existing sessions, and any authority it can acquire.
- The trusted response and recovery identities, including their authentication and approval dependencies.
- The protected workload, acceptable recovery point, and destination.
- The permitted attacker and defender actions.
- The action-count horizon, time horizon, and scheduling rules.
- The permitted timing uncertainty and the source of each timing assumption.
- The point at which containment is considered complete.
- Which observations the defender can obtain and how fresh they are.

The first formal model may assume fully observable abstract states. Such results apply only to that assumption. If actual permission effectiveness cannot be observed reliably, represent the uncertainty conservatively or report that the proposed execution guard cannot be established.

Do not treat a provider's typical propagation time as a guaranteed maximum. Do not assume that an attacker politely waits while the defender completes a sequence.

### 3.2 Authority and coverage contract

For every identity and dependency, declare who can read, use, modify, delete, delegate, revoke, and restore it, and who controls those permissions. A trusted identity is uncompromised; it is not assumed immune to changes made by other identities.

Support a documented subset of identity/resource policies, explicit denies, role trust, selected conditions, session rules, KMS policies/grants, and applicable boundaries. Classify every relevant feature as supported, absent with evidence, or unsupported. A relevant SCP, RCP, session policy, condition, or resource-policy principal form cannot simply be ignored. AWS policy evaluation depends on policy type and request context; do not replace it with one universal allow/deny formula. [AWS policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)

Root recovery, organization-wide administration, account closure, provider-assisted recovery, external identity recovery, multi-region keys, and arbitrary application dependencies are outside the initial action set. Excluding them limits both protection and impossibility claims. If they matter to the scenario, extend the contract or return unknown for the broader question.

## 4. End-to-end workflow

```mermaid
flowchart TD
    A[Configuration facts and declared application recovery contract] --> B[Evidence and supported-semantics gate]
    B -->|Incomplete relevant evidence| U[Unknown with missing evidence]
    B -->|Covered| C[Dependencies, authority, executable actions, and time]
    C --> D[Mode A: attack exploration and repair-aware recovery oracle]
    D --> E[Recovery result under explicit containment assumption]
    E --> F[Mode B: containment game with attacker interleavings]
    F --> G[Winning strategy, counterstrategy, or unknown]
    G -->|Conclusive result and optimization requested| H[Optional CEGIS control optimization]
    G -->|Incomplete analysis| U
    G -->|Strategy ready for validation| J[Independent model checks and sandbox evidence]
    H --> I[Recheck the entire selected bounded property]
    I -->|New violation| H
    I -->|Completed verification| J
    I -->|Timeout or missing evidence| U
    J --> K[Strategy, assumptions, coverage, and evidence report]
```

### Stage 1: Define success before selecting algorithms

**Inputs:** Workload requirements and incident assumptions.

Specify:

- **Recovery Time Objective (RTO):** The maximum permitted time from a defined incident reference point to validated restoration.
- **Recovery Point Objective (RPO):** The maximum acceptable age of the recovered data relative to a defined reference point.
- **Containment objective:** The modeled attacker capabilities that must be removed or blocked.
- **Operational requirements:** Legitimate backup, response, and recovery workflows that must remain possible.
- **Optional redundancy requirement:** The number of independent alternatives required, including how shared controlling authorities are treated.

**Output:** A precise objective and assumption sheet. “Safe” is not an adequate specification.

### Stage 2: Collect configuration and evidence

Collect the selected identities, roles, policies, trust relationships, sessions, backup metadata, retention settings, encryption-key states, destination requirements, and approval dependencies.

Attach provenance and collection time to each fact. Distinguish documented behavior, measured behavior, and a research assumption. Track unsupported conditions instead of silently assuming that they are harmless.

For each modeled cloud operation, create a semantics record containing its authorization rules, prerequisites, immediate effects, delayed effects, cancellation rules, and evidence source. Verify these records against current primary documentation before implementing the model.

Use **hybrid model construction**: extract supported resource and policy facts, and require a reviewed application recovery contract for facts that configuration cannot establish.

The contract must name the workload, data-consistency point, recovery roles, repair methods, acceptable recovery points, destination template, network/secrets/authentication dependencies, external services, and an application-level success test. A completed VM restore is not automatically application recovery.

Each dependency records its source, observation time, owner, validation status, and consequence if unknown. Missing required dependencies block a complete-workload claim. A snapshot is also not atomic by default: inconsistent collection times require reconciliation or an explicit snapshot assumption.

**Output:** A normalized configuration snapshot, reviewed recovery contract, and coverage report.

### Stage 3: Represent recovery dependencies

**Method:** A typed AND/OR dependency model.

- **AND** means all listed prerequisites are needed together.
- **OR** means any one complete alternative can satisfy the requirement.
- **Typed** means identities, recovery points, keys, destinations, and operations remain distinct kinds of objects.

Example:

```text
Restore workload
  OR
    Restore using recovery point A
      AND: A is usable and meets RPO
           required key operations are available
           trusted recovery identity is authorized
           compatible destination and required resources are available
           restore and validation can finish within RTO
    Restore using recovery point B
      AND: the equivalent prerequisites for B
```

Record shared authorities explicitly. Different accounts or storage locations do not automatically imply independent protection.

**Why:** Ordinary paths and backup counts can miss prerequisites that must hold together. This dependency model describes requirements; executable transitions are still needed to establish that the team can satisfy them.

**Output:** Recovery alternatives with their complete dependencies.

### Stage 4: Model actions, authority, and time

**Method:** A finite state-transition model with an authorization evaluator and bounded clocks.

A state includes resource status, policies, trust relationships, session status, effective and pending permissions, relevant timers, and the current workload condition.

Each attacker or defender action has:

1. An actor and authorization requirements.
2. Operational prerequisites.
3. Immediate and delayed effects.
4. A modeled duration or bounded uncertainty interval.
5. Its effect on both parties' future capabilities.

Recompute authorization after relevant transitions. A defender action is not executable merely because the planner chose it.

**Why:** The same final policy can be reached through different orders, and some orders leave the responder unable to finish. Timing also creates opportunities for the attacker between response steps.

**Three separate checks per operation:** Can the actor submit the request? Does the full supported authorization model allow it? Do service state and operational conditions permit successful completion? A request or accepted asynchronous job is not a successful state change.

Each action contract records the concrete API or declared macro steps, actor/account, target, policy decision, service-state guard, failure outcomes, pending/completed states, evidence source, and a positive and negative validation case. A macro cannot hide attacker interleavings in Mode B.

Important initial semantics:

| Case | Required model behavior |
|---|---|
| Locked recovery point | Reject deletion while protection applies; distinguish removing a governance lock, removing a compliance lock during grace time, and an immutable compliance lock after grace time. |
| Scheduled key deletion | Distinguish disabled, pending deletion, and deleted; cryptographic use is unavailable in pending deletion, but authorized cancellation may still be possible. |
| Cancellation | Cancellation leads to disabled, not enabled; require a separate authorized enable action. |
| Cross-account repair | Identify an authorized principal in the key-owning account where required; do not assume an external recovery role can directly perform every key administration action. |
| Restore job | Model request, job completion, and application validation separately. |

Vault protection must follow the documented lock mode and lifecycle; lock protection is not a universal guarantee against account loss. [AWS Vault Lock](https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html)

For the selected key type, use documented deletion states and timing. Do not infer that every running application immediately stops when a KMS key becomes unavailable; model whether the selected restore step requires a fresh key operation. [AWS key deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)

`CancelKeyDeletion` leaves the key disabled and does not support direct cross-account use. Recovery may therefore require assuming an authorized role in the key's account before cancellation and enabling. [AWS CancelKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html)

**Output:** A finite transition system with operation contracts and explicit coverage limits.

### Stage 5: Mode A — attack exploration and recovery after containment

**Method:** Backward reachability from a validated recovery goal.

Start with states in which the workload is restored and the modeled validation requirements hold. Work backward through authorized recovery actions to identify states from which the trusted team can reach that goal before the deadline.

Include permissible repair actions, such as restoring a dependency, when their semantics and timing are modeled. With nondeterministic durations or outcomes, use a robust predecessor condition that succeeds for every permitted outcome; an optimistic path is insufficient for a guarantee.

**Why:** This checks whether a complete workflow can actually finish, rather than whether its resources merely exist.

**Output:** A post-containment recovery set, parameterized by remaining time and recovery requirements.

Classify successful recovery witnesses as **direct restoration** or **restoration after dependency repair**. For example: assume an independently authorized role, cancel pending deletion, enable the key, provision a destination, restore, and validate. Each step needs its own guard; a missing current permission is not sufficient evidence of failure.

Let `ReachA(s0,dA,TA)` contain every modeled attack-prefix state reachable within attack depth `dA` and time `TA`, including zero actions. Let `C(s)` be the explicitly specified containment transition or relation: it removes the modeled attacker capabilities but does not repair resources for free. If containment has duration, side effects, or multiple outcomes, include them. Mode A assumes this transition is externally available; it does not establish that availability.

Let `Rec(s,dR,TR)` mean a permitted repair-and-restore plan succeeds within recovery depth `dR` and recovery horizon `TR`, meeting the declared freshness and validation requirements. For the deterministic baseline:

```text
ModeA_Holds := for every s in ReachA, for every sc in C(s): Rec(sc,dR,TR)
ModeA_Violation := there exists s in ReachA and sc in C(s): not Rec(sc,dR,TR)
```

With uncertain outcomes, replace a single recovery plan with an observation-compatible strategy that succeeds against every permitted environment outcome. A possible completion is not a guaranteed completion.

**Two-level solving:** Explore attack states, invoke the complete bounded recovery oracle for each relevant state, and cache equivalent state/budget queries. Z3 can encode bounded attack exploration and deterministic repair plans; no recovery plan exists within the declared bound only when the recovery query completes as unsatisfiable under the correct encoding. Timeout is unknown. Checking one failed recovery plan proves neither bounded nor permanent impossibility.

An outer search may stop on one confirmed violating endpoint. A holds result requires covering all endpoints in the selected bounds or an equivalent completed symbolic proof. Keep depth, elapsed time, containment effects, and remaining recovery budget in the cache key.

This set alone does not prove recovery during an ongoing attack. Stage 6 must account for continued interference.

### Stage 6: Mode B — synthesize the recovery-preserving containment strategy

**Primary method:** Finite timed safety/reachability game solving using controllable-predecessor computation and fixed-point iteration, or its finite-horizon equivalent.

In plain language, retain a defender choice only if all modeled attacker responses and timing outcomes still allow success. Repeat this reasoning backward until the winning states and conditional actions are identified.

The objective combines:

- Preserving an executable recovery capability at intermediate states.
- Reaching the defined containment condition within the response bound.
- Completing recovery within the overall recovery deadline.

One formulation is:

```text
There exists a defender strategy such that,
for every modeled attacker strategy and permitted timing outcome,
each selected defender action is executable,
recovery capability is preserved through intermediate states,
and containment followed by validated recovery finishes within the deadlines.
```

Use the Mode A recovery oracle as an intermediate-state predicate: from each reached state, recovery would remain feasible if the stated containment condition held then. This predicate is necessary but insufficient. The game must additionally force actual containment and eventual recovery. Otherwise a planner could remain forever in apparently repairable states.

Declare the scheduler, turns, permitted attacker moves between defender actions, wait transitions, pending effects, and progress assumptions. Do not grant the defender repeated uninterrupted moves by default. Model continuing delayed effects after containment. The defender strategy may depend only on its permitted observations; hidden permission effectiveness requires a conservative belief state or an unknown result, not an omniscient action choice.

The ordering of “there exists” and “for every” matters. One successful response trace does not establish a winning strategy.

**Supporting method:** Incremental bounded model checking with an SMT solver such as Z3 for finding counterexamples, checking candidate strategies, and debugging small bounded scenarios. Standard satisfiability of a single action sequence must not substitute for adversarial strategy synthesis.

**Output:** A winning conditional strategy, a losing-region explanation or attacker counterstrategy, or an unknown result. A single failure trace demonstrates a weakness in a particular plan; it does not by itself prove that every possible plan fails.

### Stage 7: Optimize only valid strategies

**Method:** Counterexample-Guided Inductive Synthesis (CEGIS), using weighted MaxSMT for a finite candidate-control set and a separate full-property verifier.

Define costs such as disruption, response latency, number of changes, and approval effort. Keep executability, recovery, and required operational workflows as hard constraints. Minimize cost only among strategies that satisfy those constraints.

The loop is:

```text
Propose candidate controls or strategy
  -> check against the adversarial model
  -> obtain a counterexample if it fails
  -> refine the candidate constraints
  -> repeat until verified, infeasible, or analysis budget is exhausted
```

Re-run the game check after changes. A cheapest final configuration is not necessarily reachable safely. Pre-incident protections must be labeled separately from controls that can still be applied during the incident.

Rechecking means the complete selected property: all attack endpoints in Mode A or all modeled opposing choices in Mode B. Blocking the latest trace is only a candidate refinement. If the next counterexample uses a different trust relationship, add it and solve again. Stop with unknown if the verifier or optimization times out.

Use an explicit cost vector: service interruption, approval burden, response delay, and deployment effort. Obtain weights from a declared scenario owner or present them as illustrative preferences. Report sensitivity to multiple weight settings and the trade-offs between nondominated candidates. Hard safety constraints cannot be traded for a cheaper cost.

In-incident controls require an executable transition sequence and Mode B verification. Pre-incident controls alter the starting configuration and must be labeled as prerequisites for future incidents, not available rescue steps in the current incident.

**Output:** A costed winning strategy within the candidate set, or an explicit limitation. Claim global minimum cost only when optimality has actually been established for the specified model and cost function.

### Stage 8: Independently validate and report

Use a small explicit-state checker to cross-check transition enumeration and reachability; breadth-first search (BFS) is useful here. Use an independent game check for claims involving all attacker responses. BFS alone is not a strategy-synthesis algorithm.

Later, validate selected service behaviors and restoration outcomes in an isolated test environment. Keep formal-model results, service-semantics checks, and actual restore tests as separate evidence categories.

Produce a report containing the scenario, assumptions, modeled coverage, strategy guards, counterexamples, time bounds, costs, missing evidence, and validation results.

Engine 1.5.0 optionally captures the complete selected joint control graph and
checks it with independent replay over a documented closed fragment. Replay
recomputes the external input-bound belief and every opposing successor; it
does not search for a replacement strategy. Complete capture and successful
replay are distinct outcomes. Capture exhaustion, an unsupported reference fact
or verifier exhaustion cannot establish verification. See
[strategy certificate scope](docs/strategy-certificates.md). Evidence freshness,
provider correspondence and a general implementation proof remain separate
obligations.

**Current execution route:** The account owner has no AWS account. Continue independent small-model checks, finite-cost enumeration and measured local scalability without requiring an account or purchase. The connection feature permits only documented-free IAM role reads and STS identity/explicit role requests through a fixed allowlist. EC2, Backup and KMS live reads are skipped with evidence gaps because zero request cost was not established; no production bypass enables full collection. Imports retain supported offline coverage. Existing account resources and separately configured logging can still incur charges. No actual AWS connection, resource creation or restore was performed. Generated validation configurations remain outside the normal application workspace. Live inventory, reviewed real-workload contracts, provider correspondence, restore outcomes and propagation measurements remain pending. See [connection policy](docs/aws-connection.md) and [account-free validation](docs/account-free-validation.md).

### Stage 9: Handle time and evidence without overstating RTO

Keep three distinct bounds: attack exploration depth/time, recovery exploration depth/time, and the operational recovery deadline. Reaching a search cutoff is not evidence of permanent loss.

- Record backup consistency time, completion time, expiration, and whether future jobs can still run. A requested backup is not a usable completed recovery point.
- Define the RPO reference explicitly: for an incident at `t_incident`, a consistent recovery point at `t_data` meets the chosen age requirement when `0 <= t_incident - t_data <= RPO`. Do not silently switch the reference to the end of restoration. For rolling readiness, evaluate freshness separately at each assessment time.
- Model stopping future backups: existing copies can remain present while the rolling freshness requirement becomes violated.
- Begin with repair/restore feasibility and freshness. Report **RTO unverified** when restore/provision/approval duration evidence is absent.
- Later attach measured duration ranges, workload size, region, test conditions, sample count, and uncertainty. Empirical observations support estimates; a measured maximum is not a guaranteed worst case.
- Report conditional RTO satisfaction only under explicit duration bounds. Missing delay bounds may prevent a finite-time guarantee while leaving feasibility established.

## 5. Algorithm-purpose summary

| Method | Purpose | Why it belongs |
|---|---|---|
| Typed AND/OR model | Represent recovery prerequisites and alternatives | Recovery requires combinations of resources and authority. |
| Authorization-aware transitions | Model changes to both parties' available actions | Permissions evolve during response and attack. |
| Backward reachability | Find states allowing timely post-containment recovery | Establishes executable recovery rather than backup presence. |
| Timed game solving, Mode B | Synthesize a response robust to modeled adversarial choices | Required for the containment claim; separate from the first recovery-verification milestone. |
| SMT bounded model checking | Find bounded counterexamples and check candidates | Supports precise constraints and diagnostic traces. |
| Weighted MaxSMT with verification loop | Choose lower-cost valid controls | Cost reduction must preserve the recovery objective. |
| Explicit-state checking and BFS | Independently check small models and shortest traces | Provides a separate correctness check for the main encoding. |

Deep learning, reinforcement learning, ordinary maximum flow, and unrestricted path enumeration are not required by the core question. Add a method only if it solves a defined modeling or evaluation need.

## 6. Illustrative strategy

Assume a compromised production role is also used by responders, and an independent recovery identity exists but is not yet usable.

An unsafe candidate order is to revoke the shared access first and then attempt to establish recovery access. The first step may remove the authority needed for the second.

A candidate conditional strategy is:

1. Check whether an independent identity can establish the required recovery permissions.
2. Establish those permissions using an authorized action.
3. Obtain modeled evidence that the permissions are effective and the recovery dependencies are usable.
4. Confirm that the modeled attacker cannot defeat the handover within the allowed interleavings.
5. Apply the relevant containment actions, accounting for existing sessions and possible new access.
6. Execute and validate recovery within the remaining deadline.

This is an example to analyze, not a universally safe runbook. If the attacker can always undo the handover, or the needed independent authority is already unavailable, the model may find no winning response from the current state.

## 7. Evaluation design

| Scenario | What it tests |
|---|---|
| Same final configuration, different action orders | Whether intermediate failures are detected. |
| Revocation also disables a responder | Whether defender authorization is modeled. |
| Recovery grant is not yet effective | Whether timing uncertainty changes strategy validity. |
| Attacker can undo a repair | Whether adversarial interleavings are considered. |
| Approval, retention, or deletion deadline is reached | Whether remaining recovery time is respected. |
| Backups share a controlling authority | Whether apparent independence is misleading. |
| No winning strategy exists | Whether the system avoids inventing a safe response. |
| Correctly isolated recovery design | Whether valid protection is accepted. |
| Missing or unsupported service semantics | Whether the system reports uncertainty. |

Compare against static backup-posture checks, final-configuration-only checks, a planner with fixed defender permissions, and a planner with instantaneous permission changes. Treat these as explicit experimental baselines, not claims about the capabilities of particular commercial products.

Measure false safety approvals, rejection of valid strategies, strategy success against the modeled adversary, legitimate-workflow preservation, runtime, memory use, state-space size, and agreement with independently checked semantics. Report restore success separately when actual restore experiments exist.

### 7.1 Concrete benchmark and acceptance plan

Create at least twelve small, reviewed reference scenarios spanning the table above and these additional cases: repairable disabled key, cancellation followed by enabling, active lock denying deletion, unsupported authorization feature, stale-but-present backup, and a second attack that survives the first proposed fix. Cross each relevant case with a safe or repaired counterpart.

For every reference scenario retain: configuration, action contracts, independently assigned expected result, attack trace or recovery witness, search bounds, and evidence provenance. A solver's own output cannot supply its independent ground truth.

| Evaluation layer | Evidence and acceptance rule |
|---|---|
| Semantic conformance | Positive and negative cases for every included operation; unexplained AWS/model disagreement blocks that operation's supported status. |
| Small-model correctness | Exhaustively enumerate bounded attack and repair states and independently check game strategies; no unexplained disagreement with the main solver. |
| Recovery outcome | Replay safe repair/restore examples in an isolated sandbox and run declared application validation. A failed replay of one plan is not proof all plans fail. |
| Hardening | Include at least two distinct violating sequences; complete re-verification must eliminate both and any additional bounded violations while preserving required workflows. |
| Optimality | Exhaustively enumerate small control sets to check claimed minimum cost; otherwise report a feasible costed candidate. |
| Scalability | Vary resources, identities, action depth, recovery depth, and timing branches; report runtime, memory, timeout rate, and unsupported-case rate. |

Report false positive/negative rates only against the independently labeled suite, with counts and denominators. Include unknowns separately rather than dropping them to inflate accuracy. Sandbox observations validate selected semantics, not all possible AWS behavior.

### 7.2 Relationship to native AWS capabilities

AWS Backup restore testing provides periodic restore-viability testing and duration monitoring. Use these results as operational evidence rather than presenting routine restore testing as a new feature. [AWS restore testing](https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing.html)

Include AWS Resilience Hub assessments and IAM Access Analyzer findings where applicable, recording their scope and actual observed outputs. Their documentation describes resilience assessment and access analysis; it does not establish the absence of every overlapping capability. [Resilience Hub](https://docs.aws.amazon.com/resilience-hub/latest/userguide/applications.html), [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-concepts.html)

The comparison experiment is: first validate a restore in an initial configuration, then examine whether a permitted administrative sequence or response ordering invalidates the recovery contract. Claim an additional finding only if that sequence and its outcome are independently validated. Also test a protected native design that correctly remains recoverable.

## 8. Result labels

Report mode, model version, supported action set, attack/recovery bounds, timing assumptions, and evidence level alongside every label. Feasibility, RPO, and RTO receive separate outcomes.

- **Mode A holds within bounds:** Every considered post-containment state admits the required repair/restore plan or robust recovery strategy under the stated containment assumption.
- **Mode A bounded recovery violation:** A reachable post-containment state has no successful recovery within the stated recovery bounds, established by completed analysis. This does not mean permanent real-world irrecoverability.
- **Winning within modeled bounds:** A strategy satisfies the stated objective for all modeled adversarial and timing choices within the declared scope.
- **Candidate strategy violated:** A trace or counterstrategy defeats the supplied strategy.
- **No winning strategy in the modeled scope:** A complete game analysis establishes that no available defender strategy meets the objective under the stated assumptions.
- **Unknown:** Missing evidence, unsupported behavior, timeout, or incomplete analysis prevents a conclusion.

None of these labels establishes that backup contents are clean, that unmodeled attacks are impossible, or that a real restore meets RTO without supporting operational evidence.

## 9. Candidate research contribution and milestones

The proposed contribution is the combination of **changing defender authority, executable response steps, recovery dependencies, and intermediate-state preservation under adversarial timing**. Novelty remains a hypothesis to test against prior work.

A stronger optional contribution is a sound reduction of the game to recovery-relevant resources and controlling authorities. Such a reduction must retain indirect permission-changing actions and establish that a winning reduced strategy transfers to the full modeled system. Treat this as a separate proof obligation, not an automatic benefit of graph pruning.

Multi-step AWS IAM model checking is established prior work: Shevrin and Margalit's 2023 paper models IAM-manipulating attacks and generates violating traces. Reusing this capability is a foundation, not a novelty claim. [USENIX paper record and abstract](https://www.usenix.org/conference/usenixsecurity23/presentation/shevrin)

The technical result to pursue is a precise composition between a repair-aware recovery oracle and an executable containment game. State and prove its conditions: correct finite transition semantics, complete bounded recovery analysis, observation-compatible choices, and a scheduler/time model. A completed proof would concern this model; correspondence to AWS still needs semantic validation. CEGIS and MaxSMT themselves are established techniques.

Recommended milestones and completion gates:

1. **Contracts:** Freeze scope, authority boundaries, application success criteria, unsupported features, and exact operation semantics.
2. **Mode A:** Establish attack exploration plus repair-aware recovery; independently cross-check small cases. Claim only recovery under assumed containment.
3. **Mode B:** Add actual containment transitions, attacker interleavings, and strategy checking. This gate is required before claiming the core containment contribution is demonstrated.
4. **Evidence:** Validate representative operations and restoration, and add conditional RTO analysis only when timing evidence is available.
5. **Optimization:** Add a finite control set and CEGIS with complete re-verification and cost sensitivity.
6. **Research assessment:** Compare the formal property and experiments with closest prior work. Defer multi-cloud support, unrestricted IAM, general application discovery, and global optimization.

The supplied transcript identifies timed stochastic intrusion-response games, CIPHER-A, formal security-pattern enforcement, operational recovery requirements, and automated disaster recovery as literature leads. Verify their exact metadata and substantive overlap before citing them in a paper. Journal-level Scopus coverage must not be reported as verified article-level indexing.

## 10. Glossary

| Term | Plain-language meaning |
|---|---|
| Containment | Limiting or stopping the attacker's ability to act. |
| Recoverability | The ability to complete an acceptable restoration workflow. |
| Authority | The access and permissions an actor can actually use. |
| IAM | Identity and Access Management: rules governing identities and permissions. |
| KMS | Key Management Service: the AWS service for managing cryptographic keys and their use. |
| EC2 / EBS | AWS virtual machines / block storage used with them. |
| State | A snapshot of relevant resources, access, and time. |
| Transition | A modeled action or event that changes a state. |
| Prerequisite | A condition that must hold before an action can run. |
| Intermediate state | A state reached before the whole response has finished. |
| Propagation delay | The time between requesting a change and that change becoming effective. |
| Interleaving | An ordering of attacker, defender, and environmental steps. |
| Strategy | A rule selecting the next action based on the observed situation. |
| Synthesis | Automatically constructing a strategy that meets a specification. |
| Counterexample | An allowed execution that violates a claimed property. |
| Counterstrategy | Attacker choices showing how defender choices can be defeated. |
| Reachability | Whether an allowed sequence of actions can reach a target state. |
| Controllable predecessor | A state from which the defender can force entry into a chosen set despite allowed opposing choices. |
| Fixed point | A computed set that stops changing when the same update rule is applied again. |
| SMT / Z3 | Constraint reasoning over logical and mathematical rules / a solver that supports it. |
| MaxSMT | Constraint optimization that keeps required rules true while favoring weighted preferences. |
| CEGIS | Repeatedly propose a candidate, search for a counterexample, and refine until verified or stopped. |
| Recovery oracle | A separate procedure answering whether the modeled team can repair and restore from a state within specified bounds. |
| Recovery contract | The declared workload dependencies, acceptable data freshness, recovery methods, and application success criteria. |
| SCP / RCP | AWS Organizations service control policies / resource control policies, which can constrain applicable permissions. |
| Semantic conformance | Agreement between an operation's modeled behavior and independently checked service behavior. |
| Belief state | The set of possible current states consistent with what the defender has observed. |
| BFS | Breadth-first search: exploring states in increasing number of transitions. |
| Bounded verification | Checking only within explicitly stated action, time, and model limits. |
| Sound reduction | A smaller model with a justified transfer of the relevant successful result to the original model. |
| Baseline / ablation | A comparison method / a version with one feature removed to measure its contribution. |


## 11. Flaw-to-fix record

| Supplied flaw | Design change | Evidence still required |
|---|---|---|
| 1. Current missing prerequisites mistaken for impossibility | Repair-aware recovery oracle; direct vs repaired recovery; bounded failure wording | Independent recovery witnesses and complete bounded negative checks. |
| 2. AWS would reject modeled attacks | Authorization plus service-state operation contracts; lock-aware transitions | Positive/negative semantic conformance cases. |
| 3. Incorrect quantification | Separate Mode A attack/recovery quantifiers from Mode B strategy quantifiers | Correctness argument and independent small-model checks. |
| 4. Oversimplified IAM | Explicit supported fragment and coverage gate | Policy-type and principal-form fixtures; unknown for unsupported relevant features. |
| 5. Unclear authority separation | Partial overlapping compromise with an authority matrix | Nontrivial cases plus fully isolated and total-control controls. |
| 6. Incorrect temporal claims | Explicit key states, freshness reference, search bounds, and separate RTO evidence | Restore measurements and validated transition timing assumptions. |
| 7. Fixing only one attack | CEGIS with complete bounded re-verification and cost sensitivity | Multiple independent attacks and small-set optimality checks. |
| 8. Novelty overlap | Narrow contribution to executable recovery and containment composition | Closest-work comparison and a substantive formal or empirical result. |
| 9. Native service overlap | Use native tools as evidence/comparators | An independently validated additional finding, not an asserted product gap. |
| 10. Incomplete automatic extraction | Extracted facts plus a reviewed application recovery contract | Dependency provenance and application validation. |
| 11. Weak evaluation | Layered benchmark, independent oracle, conformance, sandbox, and scaling plan | Closed-fragment local model/cost checks and local scaling measurements; provider conformance and restore experiments remain pending. |
| Excessive architecture scope | Mode A foundation, Mode B core demonstration, optimization afterward | Each milestone must meet its gate before stronger claims. |

These revisions address the flaws at the proposal level. They do not establish implementation correctness, originality, or practical recovery guarantees before the specified proofs and experiments exist.

## 12. Full application implementation progress

[Gate reconciliation, 5 November 2026](docs/gate-reconciliation-20261105.md)
maps the new PRISM, reuse and browser evidence to the six original open items.
Each retains an unmet requirement, so the historical count remains 12 of 18.

- [x] Persistent API, account sessions, strict inventory/recovery contracts, audit and evidence exports; engine 1.5.0 adds optional complete selected-policy capture, certificate/input bundle export and independent closed-fragment replay; migration 0003 adds explicit source submissions and durable scheduled evidence reviews.
- [x] AWS SDK inventory integration with pagination, retained collection gaps and offline encryption-association parsers; live access restricted to the exact documented-free IAM/STS allowlist, with EC2/Backup/KMS blocked.
- [x] Database-backed scan/analysis jobs with input version freezing, cancellation, leases and isolated solver processes.
- [x] Resource-aware EBS Backup Mode A attack exploration and repair/restore planning.
- [x] Supported IAM/KMS/Backup policy and service-state rules with semantic unit checks and explicit coverage gates.
- [x] Finite weighted hardening proposals with full bounded re-verification and operational-permission checks.
- [x] Computed Mode B containment policies within a fully observable alternating atomic model, with every modeled opposing branch and intermediate recovery check.
- [x] React dashboard connected to actual API data; no sample cloud resources or canned findings.
- [x] Database migrations, local SQLite storage and PostgreSQL/container deployment configuration.
- [ ] Live user-selected AWS inventory and independent provider semantic conformance.
- [ ] Reviewed real application recovery contract and isolated restore evidence.
- [ ] AWS-conformant timed Mode B, session/propagation uncertainty and partial observation. Engine 1.3.2 computes local delayed containment and optional common hidden-state recovery with asynchronous completion, observed application validation and an absolute deadline. Durable handoff prevents key repair from reopening attacker authority under a conservative all-repairable-keys condition. Independent checkers agree on 83 containment cases, 60 recovery cases and 194 joint cases across 17 families. Actual provider correspondence, initial in-flight operations, credential renewal/expiry beyond declared availability, broader authority mutations and live restore evidence remain pending.
- [x] Independent closed-fragment oracle: 42 generated configurations across 14 families agree for Mode A and atomic Mode B, with separate hand-checked obligations and unsupported-input refusals.
- [x] Exhaustive finite-cost checks: eight weighted cases and all 40 subsets, with unknowns blocking unproven minimum claims.
- [x] Measured local scalability and optimized engine 1.1.3: 33 fresh-process runs varying recovery alternatives, unrelated resources/roles and small attack-depth bounds. All three 1,000-alternative runs complete within the unchanged three-second/20,000-state bound; all 1,001 attack prefixes and 1,000 initial plans remain covered. Paired baseline measurements and preservation checks are retained; state/time exhaustion remains unknown.
- [ ] Wider independent model coverage, timing-branch experiments and production capacity qualification. Extensions of the independent joint graph now cover 105 acquired-attacker-role cases and 151 supported shared-key comparisons, all agreeing; four shared-key structural refusals remain separate. Thirty-seven implementation regressions cover additional authority/dependency edges. The 1.3.2 cache fix completes 24 local joint scaling runs with unchanged limits, including 1,000-backup solver inputs beyond the app's 100-backup admission limit. Arbitrary policy/trust/boundary mutation, wider concurrency, provider timing and production capacity remain pending.
- [ ] Formal composition proof and closest-work novelty assessment. [A conditional finite-model composition lemma](docs/joint-composition.md) now states durable handoff, unchanged information/time/budgets and an induction argument; implementation refinement and provider correspondence are not thereby proved.
- [ ] Hosted deployment, team access and capacity qualification. Local PostgreSQL migration, concurrent queue admission and evidence-worker completion are checked; hosted/container runtime and sustained-load qualification remain open.

The prototype source, scenario library and saved synthetic results were deleted. Test fixtures in the new project exist solely for software checks and are never loaded as normal application data. Containment and recovery output are computed from inventory, responder authority and explicit timing/outcome assumptions. They distinguish success in the finite atomic or declared timed model from unverified live AWS behavior. The checklist remains 12 of 18 completed gates. Acquired attacker roles, shared physical keys, local joint scaling, strategy-specific recovery safety and complete selected-policy replay now have retained checks; the extended references reuse the prior independent graph, so they are not a second independent graph implementation. Durable local intake and scheduled review of explicitly submitted evidence now complement expanded certificate replay and evidence/drift qualification. The next account-free steps include broader independent policy/trust/boundary-mutation coverage and refinement; authenticated live cloud acquisition remains open. Provider correspondence, implementation refinement and production capacity remain open. See [joint evidence](artifacts/validation/joint-recovery-20261011.json), [extended validation](docs/account-free-validation.md), [certificate scope](docs/strategy-certificates.md), [scaling scope](docs/scalability.md), [README.md](README.md) and [verification scope](docs/verification.md).


## 13. Audit and research direction — 13 October 2026

The [project audit](docs/project-audit-20261013.md) found and fixed silent list
cutoffs using authenticated cursor pagination. Production inputs remain actual
imports or permitted collection; generated fixtures remain verification-only.
Code-defined supported semantics and disclosed search budgets are retained.
Shared backend/UI capability metadata, complete strategy replay and large-workspace
query performance remain work items. The gate count stays 12/18.

The [research gap and comparison plan](docs/research-gap.md) narrows the candidate
contribution to executable containment that stays safe as recovery restores keys
and changes authority. Next research milestones are strategy-specific recovery
safety and independently checked complete strategy certificates, backed by
broader authority-mutation and uncertain-timing tests. Existing timed games,
IAM checking, cloud change analysis and counterfactual response planning must
be treated as prior art. Originality is provisional until closest-work comparison
and distinguishing experiments are complete.


### Section 13 implementation update — 20 October 2026

Started the outstanding shared-capability work. Authenticated
`GET /api/capabilities` derives its catalog from the actual validation schemas,
including resource types, input schemas and numeric analysis bounds. The analysis
dialog loads the four exploration defaults/minima/maxima from that catalog and
waits for valid metadata before enabling submission. It has no duplicated fallback
for those fields. Supported engine semantics remain code-defined.

The authenticated API/schema parity check, 30 existing frontend tests and the
TypeScript/production build pass. The refreshed normal workspace remains empty.
This is the first section-13 capability slice: operation selectors, timing fields,
contract limits and large-workspace query performance still require integration.
Existing later sections record completed bounded strategy-replay work; broader
research claims and workflow gates remain unchanged.

### Section 13 timing capability update — 23 October 2026

The assessment dialog now derives containment and recovery numeric timing limits
from the authenticated schema catalog, including the exported DelayInterval
schema. Displayed bounds and submission checks use the same metadata. Tick
duration retains its exclusive positive lower bound, integer fields reject
fractions, and missing or malformed timing metadata blocks submission. Timing
assumptions remain blank until supplied by the user; no defaults are invented.

Two focused backend capability tests, all 33 frontend checks (including three
new boundary/metadata checks), and the TypeScript/production build pass. This
increment was validated locally without a live-service restart or browser visual
QA. No AWS requests or normal-workspace data changes were made. Operation
selectors, contract limits and large-workspace query performance remain pending;
workflow completion stays at 12/18 gates.

### Section 13 operation capability update — 23 October 2026

Completed the assessment's containment/recovery operation-selector integration.
The operation delay fields and request construction now use the authenticated
ContainmentTiming and RecoveryTiming schema enums, preserving server order and
initializing each delay to blank. The form has no embedded operation-list fallback.
Missing, empty, duplicate or malformed operation metadata blocks submission;
metadata is fully checked before analysis capabilities become ready. The engine's
supported action semantics and the API's accepted input types are unchanged.

Three focused backend capability checks, all 35 frontend checks and the
TypeScript/production build pass. New checks cover server additions/removals,
ordering, independent blank delay entries, invalid metadata, and parity between
published operation keys and backend validation. Browser visual QA and live
service restart were not performed. No cloud request or normal-workspace data
change was made. Contract limits and large-workspace query performance are the
next section-13 tasks; observation/outcome choice lists remain client-defined.
Completion remains 12/18 workflow gates.

## 14. Selected recovery safety — 17 October 2026

Engine 1.4.0 implements explicit strategy-specific containment through actual
recovery effects while retaining the conservative default. The solver checks
each possible recovery prefix, can leave dangerous unused keys untouched, and
can continue containment search when an early recovery handoff fails. It shares
the original time/action/state budgets and never treats an exhausted attack
counter as containment evidence. The API, saved jobs, exports and dashboard
record the selected rule.

The independent finite extension agrees on all 148 supported objective comparisons
from 74 inputs; four unsupported source refusals remain separate. Thirteen
constructed cases isolate safe avoidance of hypothetical unused-key repair;
18 unsafe current-only ablation positives are rejected. The reference shares
the earlier independent graph. [Full behavior and evidence](docs/recovery-safety.md)
and [retained experiment](artifacts/validation/recovery-closure-20261017.json)
record the scope. The workflow remains 12/18 gates complete. Complete strategy
certificates were the next milestone at this stage; section 15 records their
subsequent bounded implementation. Broader independent authority-mutation
coverage, formal refinement, provider/restore evidence and production
qualification remain pending.


## 15. Complete selected-policy certificates — 17 October 2026

Engine 1.5.0 adds optional capture of the entire selected joint containment and
recovery control graph, separately from truncated display traces. It retains
the chosen operation at each node, every opposing observation successor,
time/action budgets, the recovery handoff and observed validated terminal
conditions. A partial capture is never exported as a complete certificate.
The application can export the certificate with its frozen expected inputs and
request independent replay.

The verifier binds the externally supplied snapshot, recovery contract and
bounds, reconstructs the actual belief and uniformly executable operations, and
checks every branch of exactly the supplied strategy. It never synthesizes a
replacement. Its closed fragment covers one or two distinct-key, same-account
EBS alternatives, one attacker and an optional responder helper, unconditional
complete policies and declared finite timing/observations/outcomes. Delayed
application validation is explicitly unsupported in verifier v1. Reference
limitations and exhausted verifier budgets remain explicit refusals or unknowns.

The retained experiment verifies all 25 selected policies across seven fixture
families, including nine policies with opposing observation branches. All 559
deliberate corruptions across 23 mutation families are rejected. Inputs remain
unchanged, retained hashes reproduce, and cloud/provider/authenticity verification
flags remain false. The verifier shares the previous independent numeric
reference's structural validation, policy matcher and transitions; it does not
constitute another independently implemented transition system.

See [certificate behavior and limitations](docs/strategy-certificates.md), the
[replay/mutation report](artifacts/validation/strategy-certificates-20261017.json),
[build record](artifacts/validation/strategy-certificates-build-20261017.json)
and [browser record](artifacts/validation/strategy-certificates-ui-20261017.json).
This milestone uses generated local validation inputs and makes no AWS calls.
The workflow remains **12/18 gates**: this extends local model evidence without
completing the formal refinement, broader authority, evidence/drift, provider
conformance, real restore or production qualification gates. The literature
assessment remains dated 13 October 2026; this implementation does not establish
originality.


## 16. Persisted evidence freshness and drift reviews — 17 October 2026

Reviewer 1.0.0 adds on-demand checks of saved certificate assessments against a
selected saved comparison inventory, the contract body/version read for the
review and an explicitly declared age limit. The server pins its clock once and
freezes the review subject. Each review independently replays the original
certificate, hashes every inventory/contract field and preserves the original
collection-based deadline and credential window. Changed inputs require a new
assessment; a new timestamp never rebases the old policy. Malformed, future,
unsupported or exhausted evidence cannot establish a match.

Reviews persist separately, retain bounded change summaries with full counts,
protect referenced inventories and export complete inputs with content hashes.
The API, dashboard history and immutable exports are checked, including a
contract edit during replay. Migration 0002 is tested for preserving every prior
row, repeated upgrade, schema agreement and referential protection. Generated
validation inputs remain outside the normal workspace.

The retained rules experiment agrees on all 48 predeclared classifications:
four matching, 35 reanalysis and nine unknown cases across 13 families.
Independent replay statuses and state-limit unknowns are reported separately.
This is validation of declared evidence rules, not another independent model
oracle, provider verification or an originality proof. See [behavior](docs/evidence-reviews.md),
[experiment](artifacts/validation/evidence-reviews-20261017.json),
[browser record](artifacts/validation/evidence-reviews-ui-20261017.json)
and [build/migration record](artifacts/validation/evidence-reviews-build-20261017.json).
The workflow remains **12/18 gates**. Continuous acquisition, evidence authenticity,
selective dependency-based reuse, broader authority coverage, formal refinement,
provider/restore evidence and production qualification remain open. No AWS call,
cloud resource creation, paid API or purchase was used.


## 17. Delayed-validation certificate coverage — 17 October 2026

Certificate verifier 1.1.0 now checks nonzero/uncertain application-validation
delays using the application's completion-only observations. A certificate-specific
numeric reference variant removes its internal submission marker before enqueue;
all pending events, outcome/timing branches, observations, safety, time/action
budgets and terminal requirements remain checked independently. No supplied
certificate observations or opposing branches are normalized away. Production
engine 1.5.0 and the historical numeric transition sources remain unchanged.

All 132 new verifier tests and eight public application checks pass. The retained
experiment verifies 52 delayed policies plus 25 zero-delay baselines and rejects
all 1747 corruptions across 23 mutation families. Eight negative inputs remain
six losing and two unknown outcomes with no winning certificates. The current
48-case evidence-rule report also agrees, using nonempty request contexts as
unsupported examples. These are bounded model/rule checks, not provider evidence,
a general refinement proof or originality verification.

[Semantics](docs/delayed-validation.md),
[experiment](artifacts/validation/delayed-validation-20261017.json),
[saved integration](artifacts/validation/delayed-validation-integration-20261017.json)
and [build record](artifacts/validation/delayed-validation-build-20261017.json)
retain sources, input hashes and boundaries. Browser access was disabled, so the
new integration was checked through the saved job, API and offline CLI without
claiming new visual validation. No cloud call, paid API or normal-workspace fixture
was used. The workflow remains **12/18 gates**. Broader authority mutation,
continuous evidence acquisition, provider/restore correspondence, formal
refinement and production qualification remain open.


## 18. Shared physical-key certificates — 17 October 2026

Certificate verifier 1.2.0 extends replay to two backups sharing one physical
KMS key. The independent reference validates original facts and keeps one key
slot while retaining separate backup-deletion bits, restore targets and runtime
checks. Strict explicit encryption mappings select the reference; missing,
ambiguous, duplicate or unreferenced facts are refused rather than omitted.
Existing prefix-safety and completion-only validation checks compose with that
physical topology. Production engine 1.5.0 and all earlier numeric references
remain unchanged.

All 224 new verifier checks and 11 public application checks pass; the complete
backend suite passes 3356 tests. The retained experiment attempts 99 policies
(74 shared, 25 prior baselines), with separate negative, structural-refusal,
mutation and alternate-input denominators. A legitimately valid policy may
verify under separately supplied changed facts; server API rechecks remain
pinned to original facts, while evidence reviews require reanalysis for any
change. No result authenticates infrastructure or authorizes execution.

[Semantics](docs/shared-key-certificates.md),
[retained experiment](artifacts/validation/shared-key-certificates-20261017.json),
[saved integration](artifacts/validation/shared-key-certificates-integration-20261017.json)
and [build record](artifacts/validation/shared-key-certificates-build-20261017.json)
retain exact counts and limits. A full isolated assessment/API/export/CLI flow
checks one shared key and two backup slots, rejects an invented key and retains
an out-of-fragment timing refusal. Browser access remained disabled, so no new
visual check is claimed. The normal workspace remains empty; no AWS call or paid
service was used. The workflow remains **12/18 gates**. Broader authority mutation,
continuous evidence acquisition, provider/restore evidence, formal refinement
and production qualification remain open.


The final shared-key experiment verifies all **99/99 policies**, rejects
**2527/2527 corruptions** across 28 families and preserves eight negative outcomes
(seven losing, one unknown) plus six unsupported structural/authority refusals.
All 74 explicitly rebound same-state topologies are retained separately: 72
fail and two remain valid policies under their changed expected facts.


## 19. Acquired attacker-role certificates — 17 October 2026

Certificate verifier 1.3.0 extends selected-policy replay to the existing bounded
acquired-role model. It keeps every held session after its parent role is denied,
checks exact target denials, hidden/chained acquisition and recovery-prefix
safety, and never treats an exhausted attack counter as containment evidence.
Protected-role overlap and unresolved acquisition routes cannot disappear from
opposing branches. Immediate effective denial can close a route before the
attacker acts; uncertain later acquisition remains a refusal.

The strict existing and authority constructors validate unchanged original
facts under one remaining local deadline. No partial projection success,
post-timeout fallback, invented caller permission or supplied session-history
normalization is allowed. Existing shared-key/helper cases retain their
validators; combined shared-key/acquired-role replay was unsupported in 1.3.0
and is extended in section 20.
Production engine 1.5.0 and earlier numeric references remain unchanged.

[Behavior and limits](docs/authority-certificates.md),
[retained experiment](artifacts/validation/authority-certificates-20261017.json),
[isolated integration](artifacts/validation/authority-certificates-integration-20261017.json)
and [build record](artifacts/validation/authority-certificates-build-20261017.json)
retain exact counts and hashes. A real saved local assessment tracks five roles
and three held attacker sessions; worker/API/CLI replay verifies its complete
27-node/40-edge policy and rejects erased derived sessions. The original deadline
still governs evidence reviews. Browser access remained disabled; no new visual
check is claimed. No AWS call or paid service is used, and the normal workspace
stays empty. The workflow remains **12/18 gates**; broader policy/trust/boundary
mutation, continuous evidence acquisition, formal refinement, provider/restore
evidence and production qualification remain open.


Authority validation retains **155/155 verified policies** (124 authority,
25 distinct-key and six shared-key), **4001/4001 rejected corruptions** across
29 families, twelve negative outcomes (eight losing/four unknown) and six
unsupported source/guard probes. All 124 separate trust rebindings are retained:
100 policies remain valid under supplied facts and 24 fail; 22 do not change the
empty original trust facts. There are 320 new verifier and 15 new application
checks. These extend local verification evidence without closing provider,
restore, general refinement or production qualification gates.


Final regression verification passes **3691 backend tests** and **20 frontend
checks** at that milestone. The normal app was restarted with verifier 1.3.0, unchanged free-request
restrictions and zero users/inventories/contracts/analyses/jobs/reviews. The
isolated test service is stopped. Engine and earlier reference sources are
unchanged; new checking behavior is confined to certificate verification.


## 20. Combined shared-key and acquired-role certificates — 17 October 2026

Verifier 1.4.0 checks two backups sharing one physical key together with bounded
held, hidden and chained attacker-role sessions. The shared key is stored once;
each backup keeps its own deletion bit and restore target. Parent-role denial
never clears held sessions. Complete original role/policy/trust facts and the
original resource/relationship union are validated before replay. Only an
unsupported shared constructor may try the complete combined validator, using
the remaining deadline; timeouts do not permit fallback.

All **99/99 policies** verify: 60 combined cases, 25 distinct-key, six shared-key
and eight acquired-role baselines. All **2791/2791 corruptions** across 34
families are rejected. Twelve negatives remain nine losing/three unknown, and
six source probes are unsupported. The 120 separate alternate-input rebindings
retain 56 verified/64 invalid results: 116 change raw facts and four leave empty
trust unchanged. Such valid changed-fact policies do not bypass original saved
API inputs or the evidence-review requirement to reassess any changed facts.
All 48 current evidence-rule cases agree.

[Combined behavior and limits](docs/combined-certificates.md),
[retained experiment](artifacts/validation/combined-certificates-20261017.json),
[isolated integration](artifacts/validation/combined-certificates-integration-20261017.json)
and [build record](artifacts/validation/combined-certificates-build-20261017.json)
retain exact inputs, counts and hashes. Actual worker/API/export/CLI checks
verify a 29-node/44-edge policy with one physical key, two backup slots, five
tracked roles and three held attacker sessions; altered held-session observations
fail. The original elapsed deadline still requires reanalysis.

Production engine 1.5.0, all nine engine files and five earlier numeric references
remain unchanged. New checking is confined to certificate verification. The
normal service runs verifier 1.4.0 with its existing free-request restrictions;
all six workspace collections are empty and the temporary test service is
stopped. Dashboard source/assets are unchanged, and disabled browser access
was not retried. No AWS call, paid service or normal-workspace fixture was used.
The workflow remains **12/18 gates**; general authority mutation, continuous
evidence acquisition, formal refinement, provider/restore evidence, novelty
assessment and production qualification remain open.


Final combined-milestone checks pass **3813 backend tests** and **20 frontend
checks**, with **106 new verifier tests** and **16 new application tests**.
All source/input/policy hashes and corruption/rebinding reproductions pass.
The restarted normal workspace is empty, and the isolated QA service is stopped.


## 21. Submitted evidence and scheduled local reviews — 20 October 2026

Named evidence sources now retain explicit account/region scope, immutable
inventory submissions, monotonic acceptance sequences and idempotency keys.
An optional monitor follows one selected source for one saved assessment. Source,
review interval and maximum age are explicit declarations; no example input or
AWS connection is chosen automatically. Empty sources wait without inventing
reviews. Replaying an old submission cannot roll a source head back.

The durable worker reserves each due slot and allows one queued/running review
per monitor. It freezes the source submission, original policy/inputs, current
contract version and monitor policy, then uses actual execution time to review
them. Missed intervals coalesce without a backfill storm. Pause prevents future
scheduling; pending work retains its frozen policy and remains cancellable.
Review insertion, owned job completion and run linkage share a transaction;
cancellation, expired leases and lost ownership cannot publish partial reviews.
Original conclusions and deadlines never change.

Migration 0003 adds source/submission/monitor/run tables and preserves previous
records. The assessment dashboard exposes source submission, monitor settings,
complete history and full review downloads. Actual isolated background-worker
checks follow two accepted source updates, reproduce both exports, retain stable
retry identity, pause the monitor and preserve the original expired deadline.
No AWS call, paid service or normal-workspace fixture is used. Browser access
remains disabled, so no new visual validation is claimed.

[Semantics and limits](docs/evidence-monitoring.md),
[retained integration](artifacts/validation/evidence-monitoring-integration-20261020.json)
and [final build evidence](artifacts/validation/evidence-monitoring-build-20261020.json)
record exact validation and source/runtime fingerprints. This completes durable
local intake and periodic review of submitted evidence. It does not authenticate
cloud observations or complete live acquisition, provider/restore correspondence,
formal refinement, novelty assessment or production qualification. SQLite
scheduling is tested; PostgreSQL runtime and strict global capacity reservation
across PostgreSQL workers remain open. The workflow remains **12/18 gates**.


Final monitoring verification passes **3933 backend tests** and **30 frontend
checks**, including 120 new backend cases and ten new frontend checks. The
production dashboard build passes. Migration 0003 is active in the normal
service; all ten workspace collections remain empty, and the isolated QA service
is stopped. The SQLite manual-producer queue race is fixed and tested, including
a negative control that detects removal of the reservation. Engine/reference
and original reviewer/verifier hashes are unchanged.


## 22. Shared PostgreSQL queue admission — 20 October 2026

Manual analysis/hardening/scan producers and scheduled evidence reviews now
reserve the same transaction before checking queue capacity. SQLite reserves
write access; PostgreSQL takes a jobs-table lock through commit or rollback,
before any scheduler monitor-row updates. Connections explicitly use READ
COMMITTED so a request that read its input before waiting does not retain a
stale capacity snapshot under a stronger server default.

An isolated local PostgreSQL 16.15 database checks migration 0003, manual/manual
and manual/scheduler competition at 49 and 50 active jobs, distinct-monitor
competition, same-monitor deduplication, rollback release and an actual evidence
worker completing a verified local review. Generated test facts stay in random
temporary schemas. All **11 PostgreSQL cases** and the existing **3933 backend
tests** pass. No cloud request or paid service is used.

[Admission semantics and reproduction](docs/postgres-job-admission.md) explain
the scope. This is bounded local database evidence; the table lock also delays
worker writes during admission. Hosted deployment, containers, team access,
sustained load/soak behavior, provider observations and real restores remain
open. The workflow remains **12/18 gates**.

## 23. Owner-managed collaborator accounts — 20 October 2026

Workspace settings now supports creating collaborators and revoking access.
Collaborators share workspace read/write permissions; only the original owner
can manage accounts. Session revocation preserves saved work and audit attribution.
Inputs are entered by the owner; no example accounts, invitation email, paid
identity service or cloud connection is created. [Team access](docs/team-access.md)
records permissions, routes and lifecycle limits.

All 21 focused application/team tests, 30 existing frontend checks and the
TypeScript/production build pass. The local app is refreshed and its normal data
remains empty. Basic team access is delivered; hosted deployment, account recovery,
fine-grained roles and sustained-load qualification remain open. The combined
workflow therefore remains **12/18 gates**, with new functionality within gate 18.


## 24. Team password lifecycle — 20 October 2026

Continuing the team-access portion of gate 18, members can change their own
password with current-password verification; the owner can reset a collaborator
password and restore revoked access while preserving account identity and work.
Both operations end sessions and retain audit events. No email or paid identity
provider is used. [Account lifecycle](docs/team-access.md) records the behavior.

23 focused backend checks, 30 existing frontend checks and the production build
pass. The local app is refreshed and normal data remains empty. Forgotten-owner
recovery, owner transfer, finer permissions, hosted deployment and sustained-load
qualification remain open. Overall workflow gates remain **12/18**.


## 25. Read-only evidence reviewers — 20 October 2026

The team-access milestone now supports an explicit Reviewer choice when the
owner creates an account. Reviewers can inspect shared records and download saved
evidence, but cannot create jobs or change shared data. Personal password changes
and sign-out remain available. Migration 0004 preserves existing accounts with
collaborator access; no generated users are loaded into the normal workspace.
See [role boundaries](docs/team-access.md).

The remaining deployment/team/capacity gate is still open: owner transfer,
forgotten-owner recovery, hosted deployment and sustained load remain incomplete.
The workflow remains **12/18 gates**.


Reviewer milestone validation: the backend regression run passes **3939 tests**
with **11 opt-in PostgreSQL cases skipped**; one additional role-constraint and
restoration case added after collection also passes (the focused role file has
three passing cases). All **30 existing frontend checks** and the production
build pass. Migration **0004** is active in the refreshed local application and
all ten normal data collections remain empty. PostgreSQL migration 0004 and
browser visual QA were not exercised in this increment.

## 26. Workspace backup and recovery — 20 October 2026

The local deployment milestone now includes consistent SQLite online backups,
checksum/integrity verification and restore into a new, non-overwriting directory.
Saved assessments and evidence survive; restored sessions are cleared, pending
jobs cancelled and monitors paused. No cloud operation is triggered by restoring.
[Backup instructions and limits](docs/workspace-backup.md) describe secret handling,
permissions and how to open a restored copy.

Six dedicated tests and a command-line backup/restore round trip pass. The normal
workspace remains empty and unchanged; the trial restore is in a temporary
directory. PostgreSQL backup/restore, hosted recovery, capacity qualification and
actual AWS/application restore evidence remain open. The workflow remains 12/18
gates, with operational backup functionality added within the deployment gate.

## 27. Composition experiment and closest-work review — 20 October 2026

An independent-from-application finite graph experiment compares composed
containment/recovery with the joint game: **2064/2064 agreements**, including all
64 one-world combinations and 2000 seeded larger games. Two weakened-assumption
controls produce false wins; four regression tests pass. Both comparisons share
an attractor routine, so this is algebraic composition evidence, not implementation
refinement or a second independent solver. [Formal scope](docs/joint-composition.md).

The [updated primary-source comparison](docs/closest-work-review-20261020.md)
identifies overlap with IAM model checking, Weatherman, CIPHER-A and Panacea and
keeps the recovery-preservation contribution provisional. The local Docker engine
is unavailable, and the user has no AWS account or actual restore environment.
[Remaining gate evidence](docs/remaining-gates.md) records what must still be
obtained. Completion remains **12/18**, not a production or live-cloud claim.

## 28. Local application release and bounded validation — 23 October 2026

At the user's request, continued across the remaining local engineering work
without stopping at each UI subfeature. Finished schema-driven contract limits,
assessment observation/outcome choices, bounded server-search lists, indexed
pagination, local owner recovery and a working Linux ARM64 container build.

Verification passes 3,960 backend tests, all 11 separately enabled PostgreSQL
cases, 39 frontend tests and the production build. A real local container flow
migrates PostgreSQL, runs a separate worker, saves and independently replays a
combined certificate, preserves the exact assessment export across restart, and
restores six data tables exactly into a new database. Generated 60-second/four-
client load completes 7,583 requests with zero errors and p95 24.32 ms. All
10,001 inventory rows remain reachable. New numeric authority-transition checks
agree on 4,096 states; independent composition algorithms agree on 2,064 games.

The normal application is backed up, migrated to 0005 and running at port 8020
with cloud access disabled and all ten normal collections unchanged and empty.
[Release scope and reproduction](docs/local-release-20261023.md) distinguish
these local results from external evidence and broader research obligations.
Browser visual QA remains blocked by disabled local browser use. The user
confirmed no AWS account, real restore environment or hosting destination.
The complete research/production gate count remains 12/18; broader refinement,
closest-work artifact comparison and external qualification are not claimed.


## 29. Timed refinement and artifact follow-up — 23 October 2026

The [finite transition-refinement check](docs/timed-refinement-20261023.md) now agrees
on 79 complete generated cases, 499 reachable states and 284 actions. Four
regression tests include deliberate missing-action, missing-successor and false-
loss corruptions. This strengthens the local implementation evidence without
claiming a general proof.

The [closest-work artifact follow-up](docs/closest-work-artifact-20261023.md) retrieves
PANACEA at a pinned commit and reproduces all six supplied tree translations.
PRISM-games solver execution and full-paper retrieval remain unverified, so no
matched performance or novelty claim is made. The earlier statement that no
PANACEA artifact was obtained is superseded. The broader gates remain 12/18.


## 30. Local workbench and reproducible research — 25 October 2026

The active [local program](docs/local-research-program.md) separates local research
and UI acceptance from optional future cloud qualification. Fresh configurations
now disable cloud access. Schema download and read-only import preflight guide
users before saving, with precise errors and revision-bound validation.
[Release evidence](docs/local-direction-20261025.md): 3,975 backend tests,
65 frontend checks, eight separately executed runner tests, production build and
isolated/local HTTP verification pass. The policy explorer renders all 99 retained
certificates, and contract readiness checks selected references before assessment.
The unified runner reproduces all nine established research suites with immutable
output directories, source/report hashes and explicit failure records.
The normal workspace is backed up, unchanged and refreshed. New-interface visual
QA remains unverified because browser access became disabled.
[Revised research positioning](docs/research-positioning-20261025.md) adds omitted
prior art and distinguishes the implemented core from a proposed, falsifiable
policy-requalification extension. No novelty or speedup is asserted prematurely.

### Pause checkpoint — 25 October 2026

Work paused at the user's request. No further implementation or experiments are
scheduled. The local app remains running at http://127.0.0.1:8020; its normal
workspace is unchanged and still awaits first-account setup. The isolated test
service has been stopped.

| Completed work | Why it was done |
| --- | --- |
| Cloud access disabled by default in local settings and Compose | Make the user's local-only, no-paid-runtime requirement the default behavior |
| Authoritative import schema, read-only preflight, field errors and revision-bound validation | Catch malformed input before saving and prevent late responses from approving an edited draft |
| Full selected-inventory readiness in contract details, including additional-operation principals | Expose missing references and evidence declarations before an assessment without claiming recovery safety or blocking diagnostic runs |
| Navigable certificate policy explorer with branch navigation, search and complete pagination | Make retained policies understandable while separating browsing from independent verification |
| Unified nine-suite research runner with new output directories, source/report hashes, logs and explicit failures | Make the existing research evidence reproducible locally without cloud services or overwriting earlier evidence |
| Revised architecture, local acceptance and closest-work research positioning | Explain the full pipeline, separate local delivery from cloud qualification, and avoid treating established game/proof techniques as proven novelty |

Final verified checkpoint: 3,975 backend tests passed (11 optional PostgreSQL
tests skipped), eight additional runner tests passed separately, all 65 frontend
checks and the production build passed, and all nine research suites passed.
Independent replay verified 99 policies and rejected 2,791 deliberate corruptions.
The integrated policy display parsed/rendered all 99 retained certificates
(5,950 nodes, 11,865 branches); this was a server-render check, not browser QA.
The final local HTTP check confirmed healthy service, disabled cloud access,
served assets matching the latest build, unchanged workspace counts, and intact
hashes for all nine research reports.

Still open: visual/interaction QA for the new interfaces (browser access became
disabled), the proposed dependency-scoped policy requalification algorithm and
its held-out matched experiment. That extension is a research hypothesis, not an
implemented or proved novelty claim. Real provider behavior, actual restores and
hosted qualification remain outside this local validation evidence. Resume from
this checkpoint only when the user asks to continue; do not rerun completed checks
without a relevant change or unresolved concern.


## 31. Local policy rechecking and measured baseline — 30 October 2026

Work resumed at the user's request to continue the full local build. Implemented
the [conservative policy-rechecking prototype](docs/policy-requalification-20261030.md),
its strict offline command and a fixed generated comparison. A session first
independently verifies its original certificate. It reuses only internally
computed physical-state predicates when the entire compiled dependency signature
and verifier implementation match, while reconstructing every selected node
and opposing branch. Semantic changes fall back to uncached replay; changed
collection/incident origins or clock windows require reanalysis. No saved
verified flag or imported cache can approve a policy, refresh freshness or
authorize cloud execution.

Why this was built: establish a measured, conservative baseline for the stronger
dependency-scoped research hypothesis before claiming useful reuse or novelty.
The new method is deliberately narrower than that hypothesis. It is available
as a local Python session and CLI; existing application evidence-review rules
continue to require their existing checks.

### Completed and verified

| Deliverable | Evidence and purpose |
| --- | --- |
| Independently initialized, private predicate reuse with complete branch replay | Tests cover semantic drift, global authority, new outcomes, corruption, immutable sources/results, clock changes, runtime method replacement and work limits |
| Strict original-bundle plus updated-input CLI | Real subprocess checks cover JSON validity, verification outcomes, unrelated working directories and preservation of existing files/symlinks/hardlinks |
| Fixed 60-case comparison across five structural families | 36 development and 24 structural held-out cases; all attempts, inputs, certificates, unsupported outcomes and timing samples retained |
| Ten-suite one-command runner | New comparison integrated; progress log retains partial runs; explicit failed/running reports cannot pass merely through a zero process exit |
| Partial real-browser acceptance | Test account sign-in, disabled cloud presentation and invalid/valid import preflight observed; isolated service stopped and normal workspace untouched |

The full backend suite passes **4,062 tests**; **11 optional PostgreSQL tests**
are skipped without a disposable test database. There are 77 new prototype,
CLI and experiment tests plus two additional runner checks. The ten-suite
[research manifest](artifacts/validation/research-run-20261030/manifest.json)
passes with unchanged source fingerprints and socket access blocked. The
established independent certificate suite verifies **99 policies** and rejects
**2,791/2,791 corruptions** again. Frontend source was unchanged; this entry does
not claim a new frontend build or complete browser acceptance.

The new comparison records **50/50 comparable verdict agreements**, **zero false
approvals**, **five original-clock refusals**, and **five damaged-policy
rejections**. Actual reuse occurs in 15 cases. An unsafe identifier-only control
incorrectly approves 17 invalid policies. Of replacement certificates, 27 verify
and five remain unsupported; 23 comparisons emit none.

### Result that changes the next research decision

Reuse is correct on the retained finite comparisons but **not faster** on these
small cases. For unchanged/descriptive inputs, per-case median times aggregate
to 1.61 ms for full replay versus 8.21 ms for the prototype, or 22.44 ms including
baseline preparation. The median paired ratio is 5.14. Keep it as a conservative
research baseline, not a faster default or a demonstrated novel contribution.

The first experiment report is retained unchanged with failed status. Its
reporting rule treated five unsupported replacement certificates as failures;
the corrected replication separates unsupported from invalid. The
[evaluation plan](docs/requalification-evaluation-plan-20261030.md) documents
this change. No cases or method decisions were tuned from those outcomes; the
replication is not described as a newly unseen held-out experiment.

### Remaining work and limits

Browser access became disabled after the initial import checks; draft-edit
invalidation, readiness and policy navigation remain unverified in a browser.
See the [partial browser report](docs/browser-acceptance-20261030.md) and retained
screenshot. No alternative automation bypass was used.

A stronger dependency-scoped proof-update algorithm, general soundness argument,
new frozen validation after result-driven tuning, useful performance at larger
scale and closest-work comparison remain research work. Patentability is not
established by implementation or test counts. Real provider correspondence,
actual restores and hosted qualification remain outside the user's local-only
scope. The historical broad gate count remains 12/18; it is not a percentage of
local implementation completion.

The normal local app was restarted and verified healthy at
http://127.0.0.1:8020 with cloud access disabled. It serves the built dashboard.
All 14 database table counts match the pre-start checkpoint; normal user
collections remain empty and await the owner's first-account setup. Generated
research inputs and test accounts were not inserted into that workspace.

## 32. Selective physical-predicate dependencies — 30 October 2026

Added an explicit opt-in `physical_predicates` session mode. Its dependency
signature excludes only containment/recovery delay tables and asynchronous
restore/validation outcomes. The physical repair, attack-safety and durable
containment predicates do not consult those transition settings. Authority,
resources, physical frames, repair budgets and all other/new attributes remain
included. The original complete-signature mode remains the default.

Every transition and opposing branch is still reconstructed. Targeted tests
change restore outcomes, validation outcomes and validation delay: predicate
reuse occurs, but invalid old policies are still rejected exactly as by fresh
verification. Authority changes still invalidate reuse. The old baseline remains
usable after failed updates. The focused prototype/CLI/evaluation regression
run passes 81 tests.

This is a narrow implementation step toward selective dependencies, not general
proof-node reuse. The previous 60-case reports remain unchanged and describe the
previous source revision. New fixed evaluation families, a broader dependency
argument and repeated performance measurement are still required before claiming
an improvement. No new speedup, browser acceptance or cloud evidence is claimed.

## 33. Selective-mode measured replication — 30 October 2026

The comparison runner now accepts `--dependency-mode physical_predicates` and
records that choice in its report; the default remains `complete`. Replayed all
60 retained cases with five alternating timing repetitions, preserving the
report at `artifacts/validation/selective-reuse-20261030.json` and its progress
log. This is replication on previously seen cases, not new held-out evidence.

All 50 comparable verdicts agree with uncached replay, with zero false approvals,
five changed-clock refusals and five conclusively rejected damaged baselines.
Actual predicate reuse rises from 15 to 20 cases: five changed-validation-outcome
cases reuse physical checks while correctly rejecting the old selected policy.
Source fingerprints remained unchanged during measurement. Metadata cases still
cost 7.77 ms for updates versus 1.39 ms for full replay, so no speedup is claimed.

Reviewed the four excluded attributes: current reference implementations consume
them in effect/outcome/transition enumeration, which still runs completely;
physical predicate routines retain their authority/resource/frame/budget inputs.
This source-level argument is bounded to the pinned implementation, not a general
proof. Added six delay-change comparisons spanning direct, alternative-backup
and helper-role recovery. The focused suite now passes 87 tests.

Next: freeze genuinely new larger compositions before measurement, quantify
fingerprinting overhead separately, and retain complete replay as the correctness
oracle. Browser acceptance remains separately open. Existing full-suite results
are historical; this step reports its focused tests and measured replication.

## 34. Local delivery consolidation — 30 October 2026

Continued across evaluation, usability documentation and release preparation at
the user's request to stop ending after small steps. Browser inventory was
checked again and explicitly returned `Local browser use is disabled in Work
settings`; no alternate control route was used.

Added a frozen 60-case transition-composition experiment covering five existing
structural families, two observation lags, three delay bounds and optional restore
failure. Its manifest was saved before execution. Five alternating repetitions
produce 60/60 agreements with full replay, zero false approvals and predicate
hits in 30 cases. All 60 old policies are invalid: this is rejection evidence,
not a balanced successful-update benchmark. Thirty replacement certificates
verify independently; the other thirty cases emit no replacement certificate.
The result remains slower (median paired update/full ratio 5.70), and is retained
at `artifacts/validation/extended-requalification-20261030.json`.

The offline command now exposes the explicit dependency-mode selector. Added
`docs/local-delivery-guide.md` with the complete normal-workspace procedure,
rechecking commands, research reproduction and delivery limits. Normal user
records remain separate from research fixtures.

A fresh frontend run passes all 65 tests and its production build. Remaining
browser interactions and the stronger research contribution remain open; no
claim of full project completion, general soundness, speedup or patentability
is made by packaging the local software.

## 35. Resumed release packaging — 3 November 2026

The interrupted October full-test log had no completion summary and is not
counted as a passing run. Started fresh backend and ten-suite research runs,
retaining their logs. Frontend verification completes with 65 passing tests and
a successful production build. A new release-packager test passes separately.

Implemented `scripts/package_local_release.py`: explicit source/document/build
selection, exclusion of runtime credentials/databases, symlinks and caches,
exclusive output creation, per-file SHA-256 manifest and complete ZIP reread
verification. Updated the delivery guide with reproduction instructions. The
package is a local source release, not proof that remaining research or browser
acceptance is complete. The offline 120-case evidence viewer is also retained.

Release verification completed: 4,072 backend tests pass, 11 optional PostgreSQL
checks skip, and the separately added packager test passes. All 65 frontend
tests and production build pass. All ten research suites pass with unchanged
source fingerprints. Logs and validation summary are retained in
`artifacts/delivery-20261103`. The verified 230-file source archive and separate
research-evidence archive are available there. The source archive includes the
workflow checkpoint before this final verification note; the adjacent validation
summary records the completed results. Remaining browser and research limits
are unchanged; this delivers the local software package, not the whole research
objective.

## 36. Measured fingerprint overhead reduction — 3 November 2026

Profiled 100 verified updates across the five existing structural bases. Repeated
implementation fingerprinting consumed substantial time. Added a bounded
2,048-entry cache of immutable Python code-object digests only. Source bytes,
function identities and module constants remain freshly checked; model
signatures and all transitions remain revalidated. An added test replaces an
existing method's code object and confirms reuse is invalidated despite caching.

The focused regression suite passes 88 tests. A five-repetition established-case
replication passes all 60 cases with zero false approvals. Metadata-case update
median is now 2.75 ms versus 1.40 ms full replay (paired median ratio 1.94), down
from roughly 7.77 ms in the earlier separate run. Cross-run timing is diagnostic;
this still does not establish a speed advantage over full replay. Reports:
`artifacts/validation/requalification-profile-before-20261103.json` and
`artifacts/validation/selective-optimized-20261103.json`.

The earlier release ZIP is a preserved source snapshot and does not contain this
optimization. The broader selective proof-update algorithm, integrated recheck UI
and complete browser acceptance remain unfinished. No full-project completion
claim is made.

## 37. Integrated hypothetical policy rechecking — 3 November 2026

Implemented authenticated `/api/analyses/{id}/certificate/recheck` and a
rechecking panel within the timed assessment view. The server anchors the
baseline to its saved certificate and original facts, accepts only the three
hypothetical input objects plus a declared method, and applies existing request
size, session, CSRF and role restrictions. Each baseline/update replay receives
a two-second, 20,000-state bound. Original stored evidence is not overwritten;
a status-only audit event records the check.

The interface loads original inputs, permits hypothetical edits, invalidates
old results on edits/method changes, guards stale async responses, shows failure
reasons and downloads a complete result. It explicitly separates model validity
from freshness/execution authority and reports no established speed advantage.

Application integration tests verify unchanged stored assessments, passing
metadata edits, rejection of failed validation outcomes, changed-clock refusal,
forged-field rejection and authentication. Frontend parser/render checks cover
strict input shape and nonmisleading initial presentation. Browser interaction
acceptance remains a separate unmet requirement; automated render tests are not
claimed as browser verification.

### Integrated validation and acceptance checkpoint — 3 November 2026

Full integrated backend verification completes with **4,076 passed**, **11
optional PostgreSQL skipped**, and one dependency deprecation warning. All
**67 frontend tests** pass and the production build succeeds. All **ten research
suites** pass with unchanged source fingerprints in
`artifacts/validation/research-integrated-20261103`.

Browser access temporarily returned. Observed generated-account sign-in,
assessment/containment view, forward policy branch navigation with the expected
recovery action and successor branches, and loading original inputs into the
new panel. Browser access was disabled again before recheck-result display could
be confirmed. See `docs/browser-acceptance-20261103.md`; remaining acceptance is
not falsely closed.

The local implementation now includes dashboard rechecking, authenticated API,
offline CLI, complete replay, selective predicate experiment, downloadable
reports, reproduction and source packaging. Remaining workflow obligations:
complete browser acceptance; a general dependency-scoped proof-update method
and soundness argument; useful performance on appropriately frozen larger
workloads; and closest-work novelty comparison. These research goals remain
unmet, not blocked by missing cloud accounts. External cloud qualification stays
outside the authorized local-only deliverable.

## 38. Conditional soundness argument and dependency guards — 3 November 2026

Added `docs/predicate-reuse-soundness.md`: explicit trusted-baseline assumptions,
predicate dependency conditions, the substitution argument for complete replay,
resource-limit caveat, implementation-change obligations and unproved boundaries.
This addresses the missing written rationale for the implemented narrow method;
it does not claim a general or mechanically checked proof-update theorem.

Added executed access guards across all five structural families and four key
states each. The three physical predicates fail the test if they read any of the
four excluded transition tables. Additional tests demonstrate that unknown new
compiled dependencies invalidate reuse and unrepresentable attributes safely
fall back to complete replay without inventing a new clock. The focused suite
passes 67 tests. No application or verifier semantics changed in this step.

Browser availability was checked again and remains disabled in Work settings.
Remaining browser acceptance is still blocked. General selective proof-node
reuse, useful performance, larger balanced workloads and closest-work novelty
comparison remain unfinished research, not completed checklist items.

## 39. Usable model-change review — 3 November 2026

Focused on building the product flow: rechecking now accepts an updated-input
JSON file, loads its saved baseline automatically, supports reset-to-original
and draft download, and presents searchable/paged field differences with
original and updated values. All produced differences remain reachable; arrays
are explicitly compared by position. This is a field preview, not a safety
classification. Result headings explain validity, unsupported inputs, unresolved
checks and changed-clock reanalysis in plain language. Edits reset old results;
file reads retain the existing revision guard and 25 MB input limit.

The normal workspace is not populated or modified by this implementation.
Targeted parser/difference/render tests and the production build validate the
change; browser acceptance remains separate. Research objectives are unchanged.

## 40. Guided hypothetical model editor — 3 November 2026

Added form-based editing of existing contract names, collection times, recovery
deadlines, application-failure outcomes and encryption-key states. Controls
preserve unrelated fields and never fabricate missing fields. Every edit clears
the old recheck result and updates the searchable before/after comparison. The
raw JSON editor remains available for advanced edits. Explicit labels explain
why clock changes need reanalysis and why the edits do not change saved/cloud
state. This builds on the file-load/reset/draft-download flow from section 39.

The result view now presents baseline status, replayed node/branch counts,
validated terminals and reused/new physical-calculation counts. Passing results
can export the rebound candidate certificate, with explicit instructions to keep
its exact updated inputs. Invalid/unresolved results expose no candidate export.
The production build and four focused input/edit/render tests pass. Browser
interaction verification remains unclaimed.

## 41. Portable recheck evidence — 3 November 2026

Passing application rechecks now emit a complete offline-verifier bundle with
the candidate certificate and exact checked inputs. Added its download control
to the result panel. Failed checks emit neither candidate bundle nor misleading
export control. An integration test exercises a real edited-model API request,
saves its returned bundle, runs the independent verifier in a separate process,
and confirms verification succeeds; a failing-outcome update emits no bundle.
This closes the manual file-assembly gap between dashboard review and offline
verification while preserving the original assessment.

The guided editor is now primary; complete JSON editing is an expandable
advanced section. Change previews warn on the exact locked clock fields and
explain authority-change implications. These messages guide the user without
substituting for the authoritative server check. Production build, four focused
frontend tests and three application recheck tests pass for this update.

## 42. Section 13 engineering acceptance follow-up — 3 November 2026

Reconciled this chat with the existing local release: timing operations, contract
limits, observation choices, paged search and complete replay already exist.
Finished schema-derived session-count/reference-length constraints and recovery
safety choices/defaults in the assessment form. Summary queries now defer large
assessment input/coverage documents and saved job parameters; evidence-review
job navigation projects only the linked assessment ID.

All **4,085 backend tests** pass, with **11 optional PostgreSQL cases skipped**.
All **70 frontend tests** and the production build pass. An isolated generated
SQLite experiment compares equal summaries over 1,001 assessments and 1,001 jobs;
all rows remain reachable. Peak Python memory for 50-row assessment summaries is
135 KB versus 19.8 MB with eager inputs, and for jobs 165 KB versus 6.64 MB.
These are five-run local microbenchmarks, not production capacity measurements.

The normal application is running locally with cloud access disabled, matching
built assets and unchanged empty data. No cloud or paid service was used.
[Engineering acceptance and remaining scope](docs/section13-acceptance-20261103.md)
records the result. This completes this engineering follow-up, not the section's
open originality, broader refinement or browser-acceptance obligations.

## 43. Browser acceptance follow-up — 4 November 2026

The isolated browser run verified preflight invalidation, contract readiness,
policy navigation, recheck outcomes, report and bundle downloads, and keyboard
and mobile-width interactions. The downloaded bundle passed offline replay
with eight nodes and nine branches. Fixed the false clock-change refusal for
browser-serialized whole-number tick durations and corrected skip navigation,
mobile menu focus, and horizontal overflow in the inventory list.

4,086 backend tests and 72 frontend tests passed, with 11 optional PostgreSQL
checks skipped. The production build succeeded. The [browser record](docs/browser-acceptance-followup-20261104.md)
describes the tested workflow and remaining browser coverage. The historical
combined checklist stays at 12 of 18 gates.

## 44. Dependency-based policy rechecking — 4 November 2026

The opt-in CLI and Python session can reuse independently checked local
node and successor obligations under identical incoming beliefs and matching
compiled dependencies. Updated source validation and the global graph checks
still run. The [soundness note](docs/branch-recheck-soundness.md) records the
assumptions and compares the method with prior work.

The [frozen benchmark](docs/branch-recheck-benchmark-20261104.md) agrees on
480 paired attempts with zero false approvals. At the widest delay tier,
warm contract renames took 21.58 ms versus 57.93 ms for complete replay.
Preparation plus one update took 98.47 ms. The measured timing edits still
favored complete replay. The full backend suite passed 4,096 tests, with
11 optional PostgreSQL checks skipped. The 320-pixel browser follow-up passed
malformed-input, failure and reset checks. Safari approval was declined.
The historical combined checklist remains 12 of 18.

## 45. Matched external recovery comparison — 5 November 2026

Executed PRISM 4.11 on an independently constructed finite recovery model.
The [comparison report](docs/external-recovery-prism-20261104.md) defines the
common controller, timing, outcomes and deadline semantics, and links the
frozen inputs, models, solver logs and source hashes. All 42 cases agree with
complete replay, including 12 accepted and 30 rejected policies. All 30 update
comparisons agree between selective rechecking, complete replay and PRISM.
Ten separate removed-branch controls reject incomplete certificates.

The full backend suite passes 4,140 tests, with 11 optional PostgreSQL tests
skipped because no disposable PostgreSQL test database is configured.

The [local dependency audit](docs/branch-recheck-soundness.md) checks 7,196
eligible cached obligations against fresh computation across 132 rows. All
agree. Two negative controls demonstrate failures caused by omitting an outcome
dependency or substituting a different hidden belief with the same observation.
This strengthens the finite evidence for the conditional reuse argument.

The external comparison covers a fixed controller with an already harmless
attacker, fresh observations and one eligible backup. Active attackers, stale
observations, shared dependencies and a general formal refinement remain open.
It establishes no external solver speed advantage. Earlier preparation costs
and slower timing edits remain in the performance results. Safari and Firefox
acceptance and real AWS qualification remain separate obligations.
The historical combined checklist remains 12 of 18.

## 46. Conditional dependency-reuse theorem — 5 November 2026

The [theorem](docs/dependency-reuse-theorem.md) defines the exact incoming token,
local result, dependency equivalence, cache eligibility and unchanged global
checks. A local execution-trace induction proves substitution under complete
dependencies. A coupled worklist induction then proves the same semantic verdict
as full replay for admitted updates when both runs complete without work limits.
The result distinguishes semantic equality from timing and work counters.

Each premise is mapped to its enforcing function or remaining code-review
obligation. Complete tracing, deterministic enumeration, semantic irrelevance
of excluded state and faithful value comparison remain explicit premises.
The note does not claim a machine-checked implementation refinement.

Fourteen new tests exercise token mismatch, evidence ownership, graph failures,
reference changes, unrepresentable values and dependency recording boundaries.
A deliberate recorder bypass demonstrates why an untracked semantic read cannot
be assumed detectable. All 219 focused tests pass. Production verifier behavior
is unchanged. The broader containment/recovery composition and refinement proof
remains a separate next deliverable. This supports gate 17 and leaves the
historical checklist at 12 of 18.

## 47. Containment/recovery composition argument — 5 November 2026

The [composition theorem](docs/containment-recovery-composition-theorem.md)
defines the joint belief transition system, pointwise recovery guard during
containment, attacker-quiescence guard through recovery, observed goal and
information/time/budget-preserving handoff. Least-fixed-point reasoning proves
that staged and joint winning sets agree for the stated model. A separate
conditional transfer argument identifies implementation obligations R1–R7.

The scope includes physical shared-key identity, retained attacker roles,
declared delayed effects and timestamped incomplete observations. It explicitly
separates strategy-specific prefix checks from the conservative mode's remaining
projection-closure premise. All 1,282 focused tests pass, including ten new
handoff, selected-effect and counterfactual guard checks. Production code is
unchanged. General implementation refinement, provider correspondence and the
closest-work novelty assessment remain open. This is separate from dependency
reuse and leaves the historical checklist at 12 of 18.

## 48. Conservative projection closure and local key refinement — 5 November 2026

The [projection/refinement result](docs/conservative-projection-refinement.md)
defines the recovery-reachable key region, the attacker-availability upper
projection and a separate exact numeric state mapping. Source-level case
analysis establishes closure for the current known-key repair/attack library
under fixed authority and context. It does not replace the actual restore
state with the all-enabled projection or claim full joint-model refinement.

The audit exposed an unknown-key boundary violation in conservative handoff.
An unused unknown key could hide an attacker operation while another alternative
supplied recovery. The handoff now remains unknown unless effective containment
is established. Regression tests also verify that an available deny can still
permit a subsequent safe handoff.

The frozen corrected experiment passes 2,560 state mappings, 7,168 projection
coverage pairs and 9,216 local repair-effect comparisons. An initial failed
fixture run remains retained and documented separately. The full backend suite
passes 4,427 tests, with 11 optional PostgreSQL tests skipped. General initial-
state/authorization/timing/observation refinement, novelty and provider evidence
remain open. The historical combined checklist remains 12 of 18.

## 49. Delayed delivery and observation correspondence — 7 November 2026

The [refinement report](docs/delivery-observation-refinement-20261107.md) defines
a committed-time concretization of interval events and maps full timestamped
observation groups, hidden physical states, histories and action budgets.
All 540 supported cases agree with production transitions, comprising 264
observable cases, 78 known failures and 198 unresolved observation cases.

The independent kernel imports no application or prior transition-reference
code. Tenets are tested by deliberately dropping stale branches, removing
failure outcomes and forcing early arrivals. A corrected pending-window fixture
matrix and its earlier run are both retained with explicit scope. All 653
focused tests pass, including 547 new tests. Production code is unchanged.
This addresses one bounded part of composition R3, not whole-policy or provider
refinement. The original checklist remains 12 of 18.

## 50. Complete selected policies with active containment — 7 November 2026

The [full-policy refinement report](docs/full-policy-refinement-20261107.md)
defines a separate committed-time interpreter, a concrete state mapping and
a conditional policy-lifting argument for a generated two-role/two-backup
family. It preserves retained attacker sessions, physical shared-key identity,
delayed effects, stale observation branches, handoff information and the
original time/action limits. Recovery prefixes must preserve quiescence.

All eight production policies agree with the new interpreter and the existing
numeric replay, covering 338 nodes, 538 observation branches and 78 validated
terminals. Both checkers reject 32 damaged policies. Five complete policies
accepted under deliberately weakened semantics are rejected by the new
interpreter under the actual declared semantics. The existing checker rejects
four; the shared-key control with an unused key is explicitly unsupported and
is not counted as agreement. The initial overbroad-permission fixture run and
the corrected frozen evidence are retained separately.

All 1,386 focused tests pass, including 57 new tests. Production code and normal
application records are unchanged. The source-to-Spec compiler remains a
trusted scoped adapter, and verdict agreement is not exhaustive intermediate-
state correspondence or a machine-checked implementation proof. General
refinement, novelty, provider correspondence and the other open qualification
requirements remain outstanding. The historical checklist remains 12 of 18.

## 51. Source grammar and selected hidden-state correspondence — 7 November 2026

The [source/state correspondence report](docs/policy-state-correspondence-20261107.md)
adds an independent fail-closed source decoder and a read-only observer of real
production solver arguments. The decoder validates the complete closed source
grammar before deriving physical dependencies, held sessions, timing and outcome
parameters; it does not rely on the fixture's supplied reference specification.

All 338 selected beliefs across the existing eight policies match the independent
kernel after interval-to-committed-time expansion: 60 containment and 278 recovery
nodes, comprising 430 committed-world memberships. Twenty-eight nodes contain
pending effects and 60 contain multiple current frames behind one observation.
All 27 unsupported source mutations are refused and five deliberately faulty
state projections are detected. The frozen report retains full expected and
actual mapped states, certificates, counterexamples and source fingerprints.

All 1,453 focused tests pass, including 67 new tests. Production semantics and
previous frozen evidence remain unchanged. The result addresses a closed input
grammar and selected observation nodes, not arbitrary source policies, all
unselected transitions or every microstep. General refinement, novelty, provider
correspondence and remaining qualification requirements stay open. The original
workflow remains 12 of 18.
