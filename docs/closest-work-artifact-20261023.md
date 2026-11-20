# Closest-work artifact follow-up — 23 October 2026

This supplements the [earlier targeted review](closest-work-review-20261020.md).
It is an artifact inspection and translator reproduction, not a solver benchmark
or systematic novelty review.

## PANACEA: retrieved and executed

The public [PANACEA repository](https://github.com/ValerioMarini/PANACEA) was
retrieved at commit `fdb0308be14c13d833013ffa2f4036aa37fbae2f`.
After inspecting the translator, it ran in an isolated temporary environment.
All three supplied XML trees translated in both timed and untimed modes: six
successful translations. The manifest retains input/source/output hashes and
installed dependency versions. Generated models and manifest are under
`artifacts/validation/panacea-20261023/`.

The inspected `tree_to_prism.py` represents attacker/defender turns and action
durations, and emits reward structures. Its supplied properties ask for minimum
expected rewards to termination/deadlock. The inspected translator and properties
do not directly express our inventory-bound, pointwise recovery predicate or
stale-observation belief construction. That observation is about this artifact
version; it is not proof that its framework cannot encode related objectives.

PRISM-games is not installed here, so solver results were not reproduced. The
institutional full-paper endpoint rejected retrieval. The six translations do
not constitute validation of generated-model semantics or reported paper results.
Do not compare their runtime with our solver or describe this as superiority.

## Other primary-source evidence

The [USENIX 2023 paper](https://www.usenix.org/system/files/usenixsecurity23-shevrin.pdf)
models multi-step AWS IAM attacks and states simplifying assumptions, including
nonexpiring held credentials during an attack. This supports treating IAM-changing
attack traces as established prior work. It does not establish our implementation's
provider correctness or identify an original contribution by itself.

[CIPHER-A's publisher article](https://link.springer.com/article/10.1007/s44163-026-02058-6)
lists public input datasets and discusses future formal causal modeling. Those
statements do not supply a runnable implementation or a matched finite-game
baseline. We retain the distinction between forecast-based plan assessment and
universal branch replay, without an empirical quality ranking.

The [Weatherman institutional abstract](https://research.ibm.com/publications/proactive-security-analysis-of-changes-in-virtualized-infrastructures)
remains abstract-level evidence for graph-transformational change analysis.
A full implementation comparison is not established.

## Matching rule for future external baselines

A quantitative comparison needs the same initial facts, attacker authority,
response actions, timing convention, observation information, recovery predicate
and deadline. Record unsupported dimensions explicitly. If an adapter removes
partial observations or changes expected reward into universal safety, it compares
a restricted or modified objective and must be labeled accordingly. Translation
success alone is insufficient to claim such an adapter is semantics preserving.

The defensible candidate contribution remains the inventory-bound combined
containment/recovery policy and independent replay of its opposing branches.
Originality remains provisional. The local artifact retrieval and execution task
is complete; full-text coverage, a matched solver comparison and a broad novelty
assessment remain open research work.

## Reproduce the translator check

Use a separately obtained checkout at the exact commit above and an isolated
Python 3.12 environment. The retained manifest lists the actual installed
packages. Only `networkx==3.2.1`, `pandas==2.2.2`, `numpy==1.26.4` and their
transitive dependencies were needed for this CLI path; GUI/plot dependencies
were not installed. For each of `34.xml`, `adt_nuovo.xml` and `attacker_wins.xml`:

```sh
python /path/to/PANACEA/main.py --input /path/to/PANACEA/trees/34.xml --output /tmp/34-untimed.prism
python /path/to/PANACEA/main.py --input /path/to/PANACEA/trees/34.xml --output /tmp/34-timed.prism --time --props
```

Replace the input/output basename for the other two trees. Compare output hashes
with the manifest. The repository is an external research artifact; its source
was kept in a temporary checkout and was not incorporated into the application.
