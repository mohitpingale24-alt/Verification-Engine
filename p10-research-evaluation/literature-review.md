# P10 literature review

Produced 2026-12-07 by Green Peas (MUSE 707), VM only, read-only.
No Mac touch, no app changes. MacBook verifies before anything
lands (D4). This review completes the P10 deliverable recorded as
outstanding in the design (§3.5, §9 D2) and in the first evaluation
report (run-20261207-vm1).

## §1 Scope and method

**Scope (D2, decided).** The base-paper hierarchy's neighbourhood,
2014–2026, in the venues the hierarchy already cites (IEEE TDSC /
TPDS / DSN, Int. J. Critical Infrastructure Protection, SECRYPT),
plus earlier foundational literature where relevant. The venue
list is descriptive, not a whitelist: entries in §3 follow the
hierarchy authors' own lines wherever they publish, including
venues outside this list (TNSM, Computer Networks, NetSoft,
Computers & Security). MacBook rules
the review complete. The hierarchy itself is preserved, not
re-litigated.

**Method.** Every citation below was checked by web search against
its publisher, repository, or bibliographic record (DOI, venue,
volume, pages) before it was written here. A citation that could
not be verified is left out, and the gap is stated in §7 — the
review names what it could not confirm rather than filling it in.
Two citations carry an explicit verification caveat (Chiu's
journal DOI, Benabdelhafid's DOI); both are stated, not smoothed
over. The review is a scoped survey for the evaluation, not a
systematic review in the PRISMA sense: it covers the hierarchy,
its neighbourhood in the stated venues and years, and the
foundations the hierarchy rests on. It does not claim to be
exhaustive.

**How to read each entry.** For each work: what it claims, how it
relates to CloudSentinel-X's claims (problem definition, domain
foundation, methodological base, supporting precedent), and what
it does NOT establish. Nothing in this review is an originality,
publication-readiness, or patentability claim — those are refused
(design §7), and the review does not make them.

## §2 The hierarchy — the four base papers

### [1] Chiu — problem definition

Chun Yin Chiu, "From Backup Restoration to Minimum Viable Factory
Recovery: A Systematization of Ransomware Recovery in
Manufacturing Systems", Int. J. Critical Infrastructure
Protection, Vol. 54, 2026. arXiv:2605.16167 (15 May 2026),
DOI 10.48550/arXiv.2605.16167. Journal PII S1874548226000545.
Journal DOI 10.1016/j.ijcip.2026.100882 as recorded in the
citation pack — **not independently re-confirmed by this review's
search** (the journal listing confirms volume, year, author,
title, and PII; the DOI string itself returned no direct hit).

**What it claims.** Ransomware recovery in critical manufacturing
is not only a backup-restoration problem: production capability
depends on coupled IT, OT, physical-process, quality, logistics,
identity, and supplier systems, so a plant may rebuild servers
yet remain unable to schedule work, authenticate operators, trust
engineering workstations, release product, reconnect OT assets,
or coordinate suppliers. The paper conducts a PRISMA-guided
multivocal review (797 sources: academic literature, standards,
government guidance, threat frameworks, public incident material,
verified evidence anchors) and identifies nine evidence-backed
recovery failure modes: dependency blindness; untrusted restore
point and backup over-trust; identity trust collapse; lack of
proof-of-recovery; unsafe OT reconnection; segmentation
assumption failure; capability mismatch; unmanaged degraded
operation; supplier dependency failure. It then introduces
Minimum Viable Factory (MVF) Recovery: the smallest safe,
trusted, and operationally meaningful production capability that
can be resumed under current dependency, evidence, identity,
data, network, OT, and supplier constraints — an analytical
objective, explicitly not a claim of full recovery,
implementation, or safety certification. A recovery lifecycle
and benchmarking directions are secondary outputs.

**Relation to CloudSentinel-X.** Chiu is the problem definition.
Its failure modes are the reason the workbench exists: dependency
blindness is what the security graph and the recovery-plan
requirements (recovery point + usable key + recovery
permissions + usable destination) are built to expose;
untrusted restore point and identity trust collapse are what the
recovery-preservation checks (D10) and the owner gate are built
to prevent; segmentation assumption failure is the failure the
microsegmentation design (P7) is built not to repeat; lack of
proof-of-recovery is what the replay-verified witnesses and the
evidence export are built to supply. MVF Recovery is the closest
published statement of what CloudSentinel-X's recovery plans
mean: a plan is a minimal, trusted, executable capability, not a
backup that happens to exist.

**What it does NOT establish.** Chiu does not build a system,
does not verify a containment policy, and does not measure a
recovery. Its nine failure modes are a systematization from a
literature and incident review, not an experiment. Nothing in
Chiu says CloudSentinel-X's approach is correct, novel, or
sufficient — it says the problem is a capability problem, which
is the premise the evaluation tests, not a result the evaluation
can cite as its own.

### [2] RRE — domain foundation

Saman A. Zonouz, Himanshu Khurana, William H. Sanders, Timothy
M. Yardley, "RRE: A game-theoretic intrusion Response and
Recovery Engine", Proc. 39th Annual IEEE/IFIP International
Conference on Dependable Systems and Networks (DSN 2009),
Estoril, Lisbon, Portugal, 29 June–2 July 2009, pp. 439–448,
DOI 10.1109/DSN.2009.5270307. Journal version: "RRE: A
Game-Theoretic Intrusion Response and Recovery Engine", IEEE
Transactions on Parallel and Distributed Systems, Vol. 25, No. 2,
pp. 395–406, February 2014, DOI 10.1109/TPDS.2013.211. (Cite the
2014 journal version for Scopus-indexed reports — never IEEE
S&P; that citation is wrong wherever it still appears.)

**What it claims.** Preserving availability and integrity under
fast-spreading intrusions needs automated response, not only
detection. RRE models the security battle as a multi-step,
sequential, hierarchical, non-zero-sum, two-player Stackelberg
stochastic game, applies attack-response trees (ARTs) to analyse
undesired system-level security events and their countermeasures
with Boolean logic over lower-level consequences, accounts for
uncertainty in intrusion-detection alerts, and chooses optimal
response actions by solving a partially observable competitive
Markov decision process derived automatically from the ARTs. A
two-layer architecture (local engines per host, a global engine
for network-level response once local recovery is impossible)
handles different granularities; network-level selection uses
fuzzy logic over security levels. Experiments with Snort alerts
show RRE protecting networks whose ARTs have more than 500
nodes (the DSN version reports more than 900 nodes in one
passage — the 500-node figure is the journal version's stated
result and the one this review cites).

**Relation to CloudSentinel-X.** RRE is the domain foundation:
the first statement, in the venues this programme cites, that
response and recovery belong in one engine, that the response
must be chosen against an adversary rather than a checklist,
and that the choice must be cost-sensitive (RRE's stated
objective is to save/reduce intrusion response costs and system
damage). CloudSentinel-X inherits the shape — a response engine
that reasons about what an attack can still do, and a recovery
engine that reasons about what can still be restored — and
differs in the mechanism: where RRE optimises over a game and a
POMDP, CloudSentinel-X verifies over a fragment (three-valued
verdicts, killing sets, replay-verified witnesses) and refuses
to score or rank what it cannot prove. RRE's cost-sensitivity is
the ancestor of the P5 cheapest-killing-set cost model (atom
cost = witness-trace length, minimum total trace length);
RRE's ARTs are the ancestor of the attack-response reasoning
the P3 cut sets and the P4 fragment formalise in a different
form.

**What it does NOT establish.** RRE does not verify a
containment policy against a recovery requirement, does not
guarantee recovery, and does not work in the cloud
configuration domain — its experiments are Snort alerts on host
networks. Its game-theoretic optimum is an optimum inside its
own model (ART + POMDP + fuzzy network layer), not a proof
about any real system. Nothing in RRE says a
recovery-preserving containment exists, or that one can be
synthesised: that is CloudSentinel-X's claim, and it is what
the evaluation measures (D1, D7, D9, D10), not what RRE
establishes.

### [3] VEREFOO — methodological base

Daniele Bringhenti, Guido Marchetto, Riccardo Sisto, Fulvio
Valenza, Jalolliddin Yusupov, "Automated Firewall Configuration
in Virtual Networks", IEEE Transactions on Dependable and Secure
Computing, Vol. 20, No. 2, pp. 1559–1576, March/April 2023,
DOI 10.1109/TDSC.2022.3160293. (Published online 17 March 2022;
issue 2023.)

**What it claims.** Configuring security functions in virtual
networks manually leads to breaches and long reconfiguration
times, and virtualization makes correct manual configuration
practically unfeasible. VEREFOO (VErified REFinement and
Optimized Orchestration) automatically defines the allocation
scheme and configuration of packet filters in a virtual network's
logical topology by solving a carefully designed partial
weighted Maximum Satisfiability Modulo Theories (MaxSMT)
problem with a state-of-the-art solver. The approach formally
guarantees the correctness of the solution — all security
requirements are satisfied — and minimises the number of needed
firewalls and firewall rules. It is evaluated on synthetic and
real use cases and compared against state-of-the-art solutions.

**Relation to CloudSentinel-X.** VEREFOO is the methodological
base: the pattern the programme follows is VEREFOO's pattern —
model, then repair/synthesise, then verify, then reconfigure —
with the same two instruments (a MaxSMT/optimising solver for
the synthesis step, Z3 re-verification for the correctness
step). CloudSentinel-X's P5 policy synthesis (propose → preview
→ require-user → no apply) is VEREFOO's pipeline with two
differences that matter: the synthesis target is a containment
policy that must preserve an executable recovery plan, not a
firewall allocation; and the verification step is a
three-valued, fragment-bounded check with replay-verified
witnesses, not a single correctness guarantee. The P8
dependency-scoped requalification (preserve only if four
conditions hold; otherwise full re-run) is the same instinct as
VEREFOO's "correct by construction, no a-posteriori check
needed" — applied to re-verification after drift rather than to
initial configuration.

**What it does NOT establish.** VEREFOO verifies firewall
configurations against reachability-style security
requirements in virtual networks. It does not reason about
recovery, does not model backup/restore/key/destination
dependencies, and does not say anything about whether a
containment preserves a recovery plan. Its formal guarantee is
relative to its own model of the network and its own
requirements. Nothing in VEREFOO transfers to
CloudSentinel-X's recovery claims — the method transfers, the
guarantee does not.

### [4] Benabdelhafid — supporting precedent only

Maya Benabdelhafid, Kamel Adi, Omer Landry Nguena-Timo, Luigi
Logrippo, "Hierarchical colored Petri nets for enforcing security
patterns in software architecture", Journal of Information
Security and Applications, Vol. 101, article 104530, 2026.
ScienceDirect PII S2214212626001602. **DOI unresolved: this
review did not find a confirmed DOI for this article, so none
is cited — per the design's caveat (do not cite a DOI until it
is resolved from the PII).** The PII above is the resolvable
identifier; MacBook may resolve the DOI from it.

**What it claims.** A formal framework for the automatic
enforcement of security patterns using Hierarchical Colored
Petri Nets (HCPN), which offer strong abstraction capabilities
and powerful visualisation. A representative case study
illustrates enforcement of the Authorization Pattern to
mitigate improper access-control vulnerabilities in a web
application architecture.

**Relation to CloudSentinel-X.** Supporting precedent only.
Benabdelhafid is the nearest published precedent for the
programme's modelling instinct: take a security requirement
(a pattern), express it in a formal model with hierarchy and
abstraction (HCPN), and enforce/verify it against a real
architecture rather than asserting it. CloudSentinel-X's
refinement obligations, its hierarchical security graph, and
its pattern-like containment rules rhyme with that instinct.
That is the whole relation.

**What it does NOT establish.** Benabdelhafid enforces
software-architecture security patterns (access control in a
web application). It does not touch cloud containment, does
not touch recovery, and does not synthesise policies. It is
not the methodological base — the design forbids writing that
anywhere, and this review does not. Nothing in it supports a
CloudSentinel-X claim; it supports the weaker statement that
formal, hierarchical modelling of security requirements
against a real architecture is an established approach.

## §3 The neighbourhood, 2014–2026

Work that builds on, responds to, or sits directly beside the
hierarchy, in the stated venues and years.

### 3.1 VEREFOO's line (formal synthesis and verification of network security)

**Bringhenti et al., TNSM 2021.** Daniele Bringhenti, Guido
Marchetto, Riccardo Sisto, Serena Spinoso, Fulvio Valenza,
Jalolliddin Yusupov, "Improving the Formal Verification of
Reachability Policies in Virtualized Networks", IEEE
Transactions on Network and Service Management, Vol. 18, No. 1,
pp. 713–728, 2021, DOI 10.1109/TNSM.2020.3045781. A network
modelling approach that improves the performance of formal
verification of reachability policies (checked by solving an
SMT problem) by modelling packet classes rather than single
packets, covering stateless and stateful functions (NATs,
firewalls); implemented in VeriGraph 2.0. Relation: the
verification half of VEREFOO's pipeline, made fast enough to
run as the network changes — the direct precedent for P8's
incremental requalification, which re-verifies only what a
drift invalidates rather than the whole graph. What it does
not establish: it verifies reachability, not recovery; and it
is a performance improvement inside the same modelling
approach, not a new guarantee.

**Bringhenti & Valenza, Computer Networks 2022.** Daniele
Bringhenti, Fulvio Valenza, "Optimizing distributed firewall
reconfiguration transients", Computer Networks, Vol. 215,
article 109183, 2022. Relation: the reconfiguration half of
the pipeline — how to move from one verified configuration to
the next without losing correctness in the transient. This is
the closest published analogue to P8's requalification problem
(change the graph, keep the verdicts true) and to the P9 lab's
drift runs (L9/L10). What it does not establish: transients
in firewall rules are not drift in a recovery plan; the paper
says nothing about recovery preservation.

**Bringhenti, Sisto & Valenza, NetSoft 2023.** "A demonstration
of VEREFOO: an automated framework for virtual firewall
configuration", Proc. 9th IEEE Conference on Network
Softwarization (NetSoft 2023), Madrid, pp. 293–295,
DOI 10.1109/NetSoft57336.2023.10175442. The VEREFOO
demonstration: intent specification, optimised allocation and
configuration, deployment to iptables, eBPF, and Open vSwitch.
Relation: the existence proof that the VEREFOO pipeline runs
end to end on real implementations. What it does not
establish: a demo is not an evaluation; it shows the pipeline
runs, not that its guarantees hold on every input.

**Bringhenti, Sisto & Valenza, TDSC 2025.** "Automating VPN
Configuration in Computer Networks", IEEE Transactions on
Dependable and Secure Computing, Vol. 22, No. 1, pp. 561–578,
2025, DOI 10.1109/TDSC.2024.3409073. Relation: VEREFOO's
method extended from packet filters to VPN configuration —
evidence the method generalises across security-function
types, which is the direction P5's policy synthesis would
have to follow to cover new control types. What it does not
establish: VPNs are not recovery; the extension is across
functions, not across the recovery boundary.

**Bringhenti & Valenza, TNSM 2024.** "GreenShield: Optimizing
Firewall Configuration for Sustainable Networks", IEEE
Transactions on Network and Service Management, Vol. 21, No. 6,
pp. 6909–6923, 2024, DOI 10.1109/TNSM.2024.3452150.
Relation: optimisation criteria beyond rule count (energy /
sustainability) entering the same MaxSMT synthesis — a
reminder that the synthesis objective is a choice, and that
CloudSentinel-X's choice (cheapest killing set by
witness-trace length) is one objective among others, not the
only one. What it does not establish: nothing about recovery;
included to show the objective is a decision, not a given.

**Bringhenti & Valenza, Computer Networks 2026.**
"GreenShield-E2C: Sustainable Edge-to-Cloud Security Function
Placement", Computer Networks, Vol. 282, pp. 1–19, 2026,
DOI 10.1016/j.comnet.2026.112279. Relation: the same authors
extend GreenShield's sustainability optimisation from a single
network to edge-to-cloud security-function placement — the
synthesis objective (what "cheapest" means) now spans placement
as well as configuration, which is the same direction P5's
policy synthesis would have to follow to cover placement
decisions. What it does not establish: nothing about recovery;
included as the VEREFOO line's latest step, and it changes no
hierarchy role.

### 3.2 RRE's line (game-theoretic response and its successors)

**Zonouz, PhD dissertation, 2011.** Saman A. Zonouz,
"Game-Theoretic Intrusion Response and Recovery", PhD
dissertation, University of Illinois at Urbana-Champaign, 2011.
Relation: the full treatment behind RRE — the dissertation is
where the game model, the ART construction, and the POMDP
derivation are laid out together. What it does not establish:
same limits as RRE; a dissertation is not a verification of
any cloud claim.

**Zonouz et al., TPDS 2015.** Saman A. Zonouz, Robin Berthier,
Himanshu Khurana, William H. Sanders, Tim Yardley, "Seclius:
An Information Flow-Based, Consequence-Centric Security
Metric", IEEE Transactions on Parallel and Distributed Systems,
Vol. 26, No. 2, pp. 562–573, 2015. Relation: the same group's
follow-on — a consequence-centric metric over information
flow, i.e. measuring security by what an attack can still
cause rather than by what was detected. That consequence-first
instinct is the one CloudSentinel-X's exposure findings and
blast radii follow (a finding is a consequence over stored
evidence, not a detection). What it does not establish: a
metric is not a verification; Seclius scores consequences,
it does not prove a containment preserves recovery.

### 3.3 Benabdelhafid's line (HCPN security, SECRYPT)

**Benabdelhafid et al., SECRYPT 2025.** Maya Benabdelhafid,
Kamel Adi, Omer Landry Nguena-Timo, Luigi Logrippo,
"Hierarchical Colored Petri Nets for Vulnerability Detection in
Software Architectures", Proc. 22nd International Conference
on Security and Cryptography (SECRYPT 2025), Bilbao, Spain,
11–13 June 2025, pp. 523–530, DOI 10.5220/0013638700003979.
Relation: the conference predecessor of the 2026 journal
paper — same authors, same formalism, applied to
vulnerability detection (a case study finds an access-control
vulnerability: a regular user reaching a librarian-only
function) rather than pattern enforcement. It shows the HCPN
approach working for detection before it was extended to
enforcement. What it does not establish: detection in a
software architecture is not exposure in a cloud inventory;
the case study is a small hypothetical library system.

**Rouland et al., Computers & Security 2026.** Quentin Rouland,
Kamel Adi, Omer Nguena Timo, Luigi Logrippo, "A formal approach
for security pattern enforcement in software architecture",
Computers & Security, Vol. 162, article 104749, 2026.
Relation: the companion paper to Benabdelhafid 2026 — same
group, same problem (security pattern enforcement), a
different formal approach. Its existence matters for the
review's honesty: HCPN is one formal approach to pattern
enforcement, not the only one, and the programme's choice of
formalism is a choice. What it does not establish: same
limits as Benabdelhafid — software architecture, not cloud,
not recovery.

### 3.4 Chiu's neighbourhood — empty, and why that is stated

Chiu's paper was published 15 May 2026 (arXiv) and in
IJ-CIP Vol. 54 (2026). A citing neighbourhood cannot exist
yet in any meaningful sense: the paper is months old. This
review does not invent one. What can be said: Chiu's method
is a PRISMA-guided multivocal review of 797 sources, so its
own bibliography is the neighbourhood that matters for the
problem definition — the standards, government guidance,
threat frameworks, and incident material it synthesises. The
evaluation does not re-review those 797 sources; it takes
Chiu's systematization as the problem definition, which is
exactly the role the hierarchy assigns it. If a citing
neighbourhood forms, a later amendment records it; this
review does not claim one exists.

## §4 Earlier foundations (where relevant)

Work before 2014 that the hierarchy rests on. Each is included
only because the hierarchy's own methods depend on it.

### 4.1 Attack trees and attack graphs

**Schneier, 1999.** Bruce Schneier, "Attack Trees: Modeling
Security Threats", Dr. Dobb's Journal, Vol. 24, No. 12,
pp. 21–29, December 1999. The widely used representation:
decompose an adversary goal into sub-goals joined by AND and OR
nodes, with leaves carrying cost, skill, or probability
estimates that propagate to the root. RRE's attack-response
trees are attack trees extended with countermeasures; P4's
attack templates and P3's cut sets are the same idea in the
programme's own form (a cut set is a minimal set of edges
whose removal eliminates a finding — the dual of an attack
tree's minimal path to the goal). What it does not establish:
an attack tree is a model an analyst writes by hand; it
proves nothing about a system it was not built from.

**Phillips & Swiler, 1998.** Cynthia A. Phillips, Laura P.
Swiler, "A graph-based system for network-vulnerability
analysis", Proc. 1998 Workshop on New Security Paradigms,
pp. 71–79, 1998. The first graph-based system for
network-vulnerability analysis. Relation: the origin of the
graph view the security graph inherits. What it does not
establish: a 1998 prototype, not a verification method.

**Sheyner et al., 2002.** Oleg Sheyner, Joshua Haines, Somesh
Jha, Richard Lippmann, Jeannette M. Wing, "Automated Generation
and Analysis of Attack Graphs", Proc. 2002 IEEE Symposium on
Security and Privacy, pp. 273–284, 2002. Models the network as
a finite state machine, generates the attack graph with a model
checker (NuSMV), and analyses reachability of the attacker's
goal. Relation: the first automated generation of attack
graphs from a model — the direct ancestor of P4's finite
models and of the checker that decides reachability by
exploration. The paper's own scaling note (5 seconds for 4
hosts / 4 vulnerabilities, 2 hours for 5 hosts / 8
vulnerabilities) is the earliest statement of the state-space
problem D3 measures. What it does not establish: the graphs
are generated from hand-written models of small artificial
networks; nothing about cloud inventory, and nothing about
recovery.

### 4.2 Network verification

**Kazemian, Varghese & McKeown, NSDI 2012.** Peyman Kazemian,
George Varghese, Nick McKeown, "Header Space Analysis: Static
Checking for Networks", Proc. 9th USENIX Symposium on Networked
Systems Design and Implementation (NSDI '12). (USENIX paper;
no DOI assigned — cited without one.) A protocol-agnostic
geometric model: packet headers as points in a header space,
forwarding rules as transfer functions; static checking finds
loops and isolation failures (multiple loops found in the
Stanford backbone). Relation: the first proof that a whole
network's forwarding behaviour can be checked statically from
its configuration — the idea the P3 correlator and the P4
checker both descend from, at different layers (configuration
graph, finite model). What it does not establish: data-plane
forwarding, not cloud containment; no recovery, no synthesis.

**Khurshid et al., NSDI 2013.** Ahmed Khurshid, Xuan Zou,
Wenxuan Zhou, Matthew Caesar, P. Brighten Godfrey, "VeriFlow:
Verifying Network-Wide Invariants in Real Time", Proc. 10th
USENIX Symposium on Networked Systems Design and Implementation
(NSDI '13). (USENIX paper; no DOI assigned.) VeriFlow sits
between the SDN controller and the forwarding devices and
checks network-wide invariants as each rule is inserted,
modified, or deleted; it slices the rule space into
equivalence classes so only affected classes are re-verified,
and verifies 97.8% of updates within 1 millisecond. Relation:
the closest prior art to P8's incremental requalification —
the equivalence-class idea is exactly P8's dependency-scoped
change detection, and the "verify the change, not the world"
instinct is the same. What it does not establish: VeriFlow
verifies forwarding invariants in SDN; it does not verify
recovery plans, does not synthesise policies, and its
millisecond numbers are about forwarding-rule updates, not
about CloudSentinel-X's verification. The P8 experiment's
ratios are its own measurements, not VeriFlow's.

**Kazemian et al., NSDI 2013.** Peyman Kazemian, Michael Chang,
Hongyi Zeng, George Varghese, Nick McKeown, Scott Whyte, "Real
Time Network Policy Checking using Header Space Analysis",
Proc. NSDI '13. (USENIX paper; no DOI assigned.) NetPlumber:
real-time policy checking on HSA. Relation: same line as
VeriFlow — real-time checking as the network changes.
Included to show VeriFlow was not alone; the real-time
checking idea was a small literature, not one tool.

**Mai et al., SIGCOMM 2011.** Haohui Mai, Ahmed Khurshid,
Rachit Agarwal, Matthew Caesar, P. Brighten Godfrey, Samuel T.
King, "Debugging the Data Plane with Anteater", Proc. ACM
SIGCOMM 2011, pp. 290–301. SAT-based model checking of the
data plane; revealed 23 real bugs in a campus network.
Relation: the offline predecessor of VeriFlow — SAT-based
checking of a real network, which is the method the P4
checker follows (explicit exploration + SMT) at the model
layer. What it does not establish: offline and slow (~30
minutes for 384 routers in the VeriFlow paper's account);
Anteater debugs, it does not synthesise or guarantee.

### 4.3 SMT solving and optimisation

**de Moura & Bjørner, TACAS 2008.** Leonardo de Moura, Nikolaj
Bjørner, "Z3: An Efficient SMT Solver", Proc. 14th International
Conference on Tools and Algorithms for the Construction and
Analysis of Systems (TACAS 2008), Lecture Notes in Computer
Science, Vol. 4963, pp. 337–340, DOI
10.1007/978-3-540-78800-3_24. Z3 integrates a DPLL-based SAT
solver, a core theory solver, satellite theory solvers, and an
E-matching machine; the first external release was September
2007, and the prototype won 4 first places at SMT-COMP'07.
(ETAPS Test of Time Award 2018.) Relation: the solver the
whole programme runs on — the bounded-failure checks, the
killing-set optimiser, and VEREFOO's MaxSMT all sit on Z3.
What it does not establish: Z3 is a tool paper (four pages).
It announces the solver; the algorithms inside it are separate
papers. Citing it for DPLL(T) internals or theory combination
would be the standard mistake — this review does not.

**Bjørner & Phan, SCSS 2014.** Nikolaj Bjørner, Anh-Dung Phan,
"νZ — Maximal Satisfaction with Z3", Proc. 6th International
Workshop on Symbolic Computation in Software Science (SCSS
2014), EPiC Series in Computing, Vol. 30, pp. 1–9. νZ (now Z3
Optimize) lets users state objective functions directly with
Z3: a MaxSMT module for soft constraints and an OptSMT module
for linear arithmetic objectives, combined lexicographically,
as Pareto fronts, or independently. (A fuller version: Bjørner,
Phan & Fleckenstein, "νZ — An Optimizing SMT Solver", Proc.
TACAS 2015.) Relation: the exact instrument VEREFOO's MaxSMT
synthesis and CloudSentinel-X's cheapest-killing-set solver
use — Z3 Optimize with a minimise objective. What it does
not establish: an optimiser proves an optimum inside its
encoding, not a truth about the system the encoding
describes; and a timeout leaves the bounds unmatched, which
is why the engine's fallback (bounded enumeration) exists
and why D5 counts fallbacks separately from timeouts.

### 4.4 Coloured Petri nets

**Jensen & Kristensen, 2009.** Kurt Jensen, Lars M. Kristensen,
"Coloured Petri Nets: Modelling and Validation of Concurrent
Systems", Springer, 2009, DOI 10.1007/b95112, ISBN
978-3-642-00283-0. The textbook: CPN as a graphical language
for modelling and validating concurrent and distributed
systems, including hierarchical CPN (Chapter 5) and timed CPN.
Relation: the formalism Benabdelhafid's HCPN work builds on —
the hierarchy and abstraction that make HCPN usable for
security patterns come from here. What it does not establish:
a modelling language is not a security result; nothing in
Jensen & Kristensen says anything about cloud, containment,
or recovery.

**Jensen, Kristensen & Wells, STTT 2007.** Kurt Jensen, Lars M.
Kristensen, Lisa M. Wells, "Coloured Petri Nets and CPN Tools
for modelling and validation of concurrent systems",
International Journal on Software Tools for Technology Transfer,
Vol. 9, No. 3–4, pp. 213–254, 2007,
DOI 10.1007/s10009-007-0038-x. Relation: the tool paper for
CPN Tools — the executable side of the formalism, and the
reason HCPN work can be model-checked (Benabdelhafid uses
ASK-CTL queries in CPN Tools). What it does not establish:
tool support is not a security claim.

### 4.5 Recovery objectives

**NIST SP 800-34 Rev. 1, 2010.** "Contingency Planning Guide
for Federal Information Systems", National Institute of
Standards and Technology, Special Publication 800-34 Revision
1, May 2010 (updated November 2010). Defines the recovery
objectives the programme's language comes from: the recovery
time objective (RTO, the maximum time a system resource can
remain unavailable before unacceptable impact), the recovery
point objective (RPO, the point in time prior to a disruption
to which data can be recovered), and maximum tolerable
downtime (MTD, which the RTO must normally fit inside).
Relation: Chiu's MVF Recovery and CloudSentinel-X's recovery
plans are both stated against these objectives — and both
depart from them in the same way: RTO/RPO are targets set in
advance by a business impact analysis, while MVF Recovery and
the recovery plan are executable capabilities measured after
the fact (D10 measures seconds and rows lost, not a target).
The lab's predicted 72 ms RTO is a target of the old kind; the
measured ~1,060 ms is a measurement of the new kind, and the
review records the difference as a difference in kind, not a
missed target. What it does not establish: NIST defines the
objectives; it does not say how to meet them, and it says
nothing about containment.

## §5 Benchmarks the evaluation uses

The evaluation's benchmarks are records that already exist
(design §3), not papers. This review states them so the
evaluation's measurements can be read against them.

**Primary: the 3.0 acceptance record.** The closed 3.0 programme
(qual-final6/, migration head 0022, PASS / ACCEPT): 5,939 passed,
frontend 124/124, 1,002 gates, Postgres lab 19/19, OSV 10,
browser 648/648. Every P10 claim is measured against this
record first (D3). It is a record of a finished programme, not
a paper — its authority is that it was independently verified
and accepted, not that it was published.

**Formal: the P4 and P8 records.** The 42-case and 33-case
crosschecks (42/42 + 33/33, reproduced in the first run),
the 102 extended-model tests, and the P8 §8.3 soundness
experiment (V_i == V_c' in every drift case, negative control
fails closed). These are the benchmarks for the formal
dimensions (D1, D2, D11).

**Reproducibility precedent: the E-series chain.** The 3.0
acceptance runs' pattern — frozen tree, disposable copy and
database and port per stage, entry conditions, genuine
operations, evidence, handoff, honest PASS / BLOCKED / NOT
VERIFIED dispositions — is the precedent the P10 runbook
follows. It is a method precedent, not a measurement.

**Alongside: CSX-SRB.** The benchmark runner over generated
finite models + graph controls (base runner verified PASS,
Addendum 355, landed Hold 14, reference agreement 42/42 +
33/33, results pinned 093ce9bf…); Beta's extended runner
(verified PASS, Addendum 358, landed); Alpha's dataset
(csx-srb-dataset-v1, verified PASS, Addendum 359, landed).
CSX-SRB is a comparison, not the primary benchmark (D3): the
3.0 record is primary. The dataset's public sources (CISA KEV,
FIRST EPSS, NVD, OSV, MITRE ATT&CK, Topology Zoo) are data
sources the benchmark draws on, not authorities the evaluation
cites for its claims.

**Independent public benchmarks retained as comparisons.**
Per D3 as decided, independent public benchmarks and CSX-SRB
sit alongside the 3.0 record as comparisons. In this run the
concrete independent benchmarks are the public datasets inside
CSX-SRB (above) and the public solver tradition below (§6).
No other external benchmark is claimed: the design's rule
stands — a benchmark whose provenance is unknown is not a
benchmark, and none was added.

## §6 Measurement traditions the metrics draw on

The per-dimension metrics do not come from nowhere. Each draws
on an established way of measuring, and the review names it so
the numbers can be judged as measurements, not as inventions.

**Match rate on hand-computed expectations (D1, D2).** The
crosscheck tradition: a checker is judged against expectations
computed by hand before the checker runs, never copied from a
checker run (the design's T6 rule). The 42 generated cases
carry analytical expectations; the 33 hand-built cases carry
hand-computed ones. A 100% match rate is finite evidence, not
general correctness — the same limit Sheyner et al. hit in
2002 at 5 hosts, stated honestly at the time.

**State-space curves with a first-unknown point (D3).** The
tradition of reporting where a verifier stops being able to
answer, not just how fast it answers on the cases it can.
Sheyner's scaling note is the earliest example; the P4
fragment limits (4,096 states / 32,768 transitions) are this
programme's version, and D3 records the size at which
`unknown` first appears (4,097) rather than extrapolating
past it.

**Per-call solver timing with budgets (D5).** The SMT solver
competition tradition (SMT-COMP, which Z3 entered in 2007 and
which the Z3 paper cites as its first public result): solvers
are timed per call, with a timeout, and the timeout is part of
the result. D5 follows it: per-call wall time, the 30,000 ms
per-call cap and the R1 deadline guard recorded alongside,
timeouts counted (0 in the first run) and fallbacks counted
separately (0).

**Incremental vs complete (D11).** VeriFlow's equivalence-class
idea (§4.2): re-verify only what a change invalidates, and
require the incremental verdicts to equal the complete
verdicts. P8's experiment is that idea applied to
requalification, and D11 measures it the same way VeriFlow
measured itself — by equality first, and by the time ratio
second, with the change-set and affected-set sizes stated.

**Failure injection in a disposable lab (D7, D10).** The lab
tradition: inject a failure from an allowlisted table, run
the recovery, measure seconds and rows lost, validate the
business outcome. The P9 lab's allowlist is the 3.0 table;
the precedent is the 3.0 labs themselves (SQLite ~1,060 ms /
Postgres ~1,074 ms, 0 rows lost). The evaluation's rule — a
prediction is never quoted as a measurement — is the line
between this tradition and the lab's 72 ms RTO prediction,
which underestimated the measured time ~15x.

**Independent re-run as the verification bar (D12).** The
Addenda record: the fraction of builder claims confirmed
without correction (35/46, 76.1% in the first run) and the
correction rate (11/46, 23.9%), with every caught claim
named. The tradition is peer review's: a claim counts when
someone else re-ran it, not when its author asserted it.

## §7 What this review does NOT establish — gaps and non-claims

**Not claimed.** Originality, publication readiness, and
patentability are refused (design §7) and are not claimed
here. Nothing in this review says CloudSentinel-X is novel,
publishable, or patentable. The patent prior-art scan is
index-level only, with dependency-scoped requalification as
the recommended lead, and the repo stays Private until a
provisional is filed — that is a status, not a finding.

**General correctness is not established.** The 42+33
agreement is finite evidence inside closed fragments. Gate 17
remains open. No paper in this review proves the checker, the
engine, or any refinement obligation correct in general, and
this review does not claim otherwise.

**The Chiu neighbourhood is empty.** Stated in §3.4: the paper
is months old; no citing neighbourhood exists yet. A later
amendment records one if it forms.

**Two DOIs unresolved.** Chiu's journal DOI
(10.1016/j.ijcip.2026.100882) is recorded from the citation
pack but was not independently re-confirmed by this review's
search; the paper is cited on its verified arXiv record, PII,
and journal listing instead. Benabdelhafid's DOI is not cited
at all — the PII (S2214212626001602) is the resolvable
identifier, and MacBook may resolve the DOI from it. Neither
gap affects any evaluation claim: no dimension depends on
either DOI.

**Scope limits.** The neighbourhood is the hierarchy's venues
and years (2014–2026) plus the stated foundations. Work
outside those venues, and work after the review's date, is
not covered. The review is a scoped survey for the
evaluation, not an exhaustive systematic review; it does not
claim no relevant work exists outside its scope.

**No live AWS, no ML in verdicts.** Nothing in this review is
a live-AWS result, and nothing in it puts ML in a verdict, a
label, or a restore-time estimate. ML is excluded from the
initial evaluation (D9) and this review does not re-admit it.

## References

[1] Chun Yin Chiu, "From Backup Restoration to Minimum Viable
Factory Recovery: A Systematization of Ransomware Recovery in
Manufacturing Systems", Int. J. Critical Infrastructure
Protection, Vol. 54, 2026. arXiv:2605.16167.
DOI 10.48550/arXiv.2605.16167. PII S1874548226000545.

[2] Saman A. Zonouz, Himanshu Khurana, William H. Sanders,
Timothy M. Yardley, "RRE: A game-theoretic intrusion Response
and Recovery Engine", Proc. DSN 2009, Estoril, Lisbon, pp.
439–448, DOI 10.1109/DSN.2009.5270307.

[3] Saman A. Zonouz, Himanshu Khurana, William H. Sanders,
Timothy M. Yardley, "RRE: A Game-Theoretic Intrusion Response
and Recovery Engine", IEEE Trans. Parallel Distrib. Syst.,
Vol. 25, No. 2, pp. 395–406, Feb. 2014,
DOI 10.1109/TPDS.2013.211.

[4] Daniele Bringhenti, Guido Marchetto, Riccardo Sisto, Fulvio
Valenza, Jalolliddin Yusupov, "Automated Firewall Configuration
in Virtual Networks", IEEE Trans. Dependable Secure Comput.,
Vol. 20, No. 2, pp. 1559–1576, Mar./Apr. 2023,
DOI 10.1109/TDSC.2022.3160293.

[5] Maya Benabdelhafid, Kamel Adi, Omer Landry Nguena-Timo,
Luigi Logrippo, "Hierarchical colored Petri nets for enforcing
security patterns in software architecture", J. Inf. Secur.
Appl., Vol. 101, article 104530, 2026. PII S2214212626001602.
(DOI unresolved — not cited.)

[6] Daniele Bringhenti, Guido Marchetto, Riccardo Sisto, Serena
Spinoso, Fulvio Valenza, Jalolliddin Yusupov, "Improving the
Formal Verification of Reachability Policies in Virtualized
Networks", IEEE Trans. Netw. Serv. Manag., Vol. 18, No. 1,
pp. 713–728, 2021, DOI 10.1109/TNSM.2020.3045781.

[7] Daniele Bringhenti, Fulvio Valenza, "Optimizing distributed
firewall reconfiguration transients", Computer Networks,
Vol. 215, article 109183, 2022.

[8] Daniele Bringhenti, Riccardo Sisto, Fulvio Valenza, "A
demonstration of VEREFOO: an automated framework for virtual
firewall configuration", Proc. NetSoft 2023, Madrid,
pp. 293–295, DOI 10.1109/NetSoft57336.2023.10175442.

[9] Daniele Bringhenti, Riccardo Sisto, Fulvio Valenza,
"Automating VPN Configuration in Computer Networks", IEEE
Trans. Dependable Secure Comput., Vol. 22, No. 1, pp. 561–578,
2025, DOI 10.1109/TDSC.2024.3409073.

[10] Daniele Bringhenti, Fulvio Valenza, "GreenShield: Optimizing
Firewall Configuration for Sustainable Networks", IEEE Trans.
Netw. Serv. Manag., Vol. 21, No. 6, pp. 6909–6923, 2024,
DOI 10.1109/TNSM.2024.3452150.

[11] Daniele Bringhenti, Fulvio Valenza, "GreenShield-E2C: Sustainable
Edge-to-Cloud Security Function Placement", Computer Networks,
Vol. 282, pp. 1–19, 2026, DOI 10.1016/j.comnet.2026.112279.

[12] Saman A. Zonouz, "Game-Theoretic Intrusion Response and
Recovery", PhD dissertation, University of Illinois at
Urbana-Champaign, 2011.

[13] Saman A. Zonouz, Robin Berthier, Himanshu Khurana, William
H. Sanders, Tim Yardley, "Seclius: An Information Flow-Based,
Consequence-Centric Security Metric", IEEE Trans. Parallel
Distrib. Syst., Vol. 26, No. 2, pp. 562–573, 2015.

[14] Maya Benabdelhafid, Kamel Adi, Omer Landry Nguena-Timo,
Luigi Logrippo, "Hierarchical Colored Petri Nets for
Vulnerability Detection in Software Architectures", Proc.
SECRYPT 2025, Bilbao, pp. 523–530,
DOI 10.5220/0013638700003979.

[15] Quentin Rouland, Kamel Adi, Omer Nguena Timo, Luigi
Logrippo, "A formal approach for security pattern enforcement
in software architecture", Computers & Security, Vol. 162,
article 104749, 2026.

[16] Bruce Schneier, "Attack Trees: Modeling Security Threats",
Dr. Dobb's Journal, Vol. 24, No. 12, pp. 21–29, Dec. 1999.

[17] Cynthia A. Phillips, Laura P. Swiler, "A graph-based system
for network-vulnerability analysis", Proc. 1998 Workshop on
New Security Paradigms, pp. 71–79, 1998.

[18] Oleg Sheyner, Joshua Haines, Somesh Jha, Richard Lippmann,
Jeannette M. Wing, "Automated Generation and Analysis of Attack
Graphs", Proc. 2002 IEEE Symposium on Security and Privacy,
pp. 273–284, 2002.

[19] Peyman Kazemian, George Varghese, Nick McKeown, "Header
Space Analysis: Static Checking for Networks", Proc. NSDI '12.
(USENIX; no DOI assigned.)

[20] Ahmed Khurshid, Xuan Zou, Wenxuan Zhou, Matthew Caesar,
P. Brighten Godfrey, "VeriFlow: Verifying Network-Wide
Invariants in Real Time", Proc. NSDI '13. (USENIX; no DOI
assigned.)

[21] Peyman Kazemian, Michael Chang, Hongyi Zeng, George
Varghese, Nick McKeown, Scott Whyte, "Real Time Network Policy
Checking using Header Space Analysis", Proc. NSDI '13.
(USENIX; no DOI assigned.)

[22] Haohui Mai, Ahmed Khurshid, Rachit Agarwal, Matthew Caesar,
P. Brighten Godfrey, Samuel T. King, "Debugging the Data Plane
with Anteater", Proc. ACM SIGCOMM 2011, pp. 290–301.

[23] Leonardo de Moura, Nikolaj Bjørner, "Z3: An Efficient SMT
Solver", Proc. TACAS 2008, Lecture Notes in Computer Science,
Vol. 4963, pp. 337–340, DOI 10.1007/978-3-540-78800-3_24.

[24] Nikolaj Bjørner, Anh-Dung Phan, "νZ — Maximal Satisfaction
with Z3", Proc. SCSS 2014, EPiC Series in Computing, Vol. 30,
pp. 1–9. (Fuller version: Bjørner, Phan & Fleckenstein, "νZ —
An Optimizing SMT Solver", Proc. TACAS 2015.)

[25] Kurt Jensen, Lars M. Kristensen, "Coloured Petri Nets:
Modelling and Validation of Concurrent Systems", Springer,
2009, DOI 10.1007/b95112, ISBN 978-3-642-00283-0.

[26] Kurt Jensen, Lars M. Kristensen, Lisa M. Wells, "Coloured
Petri Nets and CPN Tools for modelling and validation of
concurrent systems", Int. J. Softw. Tools Technol. Transf.,
Vol. 9, No. 3–4, pp. 213–254, 2007,
DOI 10.1007/s10009-007-0038-x.

[27] "Contingency Planning Guide for Federal Information
Systems", NIST Special Publication 800-34 Revision 1, May 2010
(updated November 2010).
