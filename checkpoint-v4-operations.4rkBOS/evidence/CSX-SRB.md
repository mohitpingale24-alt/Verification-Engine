# CSX-SRB benchmark starter

Run from the development checkout with the installed backend dependencies.

```sh
.venv/bin/python -m scripts.benchmark_csx_srb > csx-srb-results.json
```

The runner compares 42 generated analytical recovery cases and 33 hand-built finite reference models with expected verdicts. It measures bounded SMT and explicit checks on generated transition systems and correlation over generated graphs. The graph control exercises input scaling with an empty finding set. Its timings do not measure populated exposure chains. Memory figures are Python allocations captured by `tracemalloc`; they exclude native Z3 allocations. Timing and memory measurements use separate runs.

| Input class | Evidence |
|---|---|
| Public advisory and context observations | Operational source processing and live TLS verification recorded under [P6](../cloudsentinel-v4-p6) |
| Locally collected observations | Disposable Mac and Docker collection and graph evidence recorded in the operations qualification log |
| Generated benchmark models | Inputs in `scripts/benchmark_csx_srb.py` and `backend/validation` |
| Independent expected results | Analytical conditions and hand-built expected outcomes in the two reference drivers |
| Historical PRISM control | Existing [independent PRISM artifacts](../../../artifacts/validation/external-recovery-prism-20261104) |

## External inputs

OSV supplies package advisories and records licensing by upstream. NVD provides CVE enrichment. CISA KEV records catalog membership. FIRST publishes historical and current EPSS scores with attribution requested. MITRE ATT&CK® provides technique context and publishes reproduction terms. The benchmark package keeps source references and qualification evidence without bulk mirroring the feeds. [OSV data sources](https://google.github.io/osv.dev/data/) · [NIST NVD](https://www.nist.gov/itl/nvd) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [FIRST EPSS](https://www.first.org/epss/faq) · [MITRE terms](https://attack.mitre.org/resources/terms-of-use/)

SNAP and Internet Topology Zoo are candidates for structural scale tests. Neither establishes application reachability, permissions or recovery. The Topology Zoo catalog identifies a CC BY 4.0 license. SNAP dataset terms need review for the selected input. [Stanford SNAP datasets](https://snap.stanford.edu/data/) · [Topology Zoo data and licensing](https://researchdata.edu.au/internet-topology-zoo-data-set/4045587)

The PRISM benchmark suite and QComp provide reference models under CC BY 4.0. Direct comparison requires matching model semantics and bounds. BEEM is a historical explicit-state suite whose DVE models require a compatible toolchain. No new third-party models are included in this starter. [PRISM benchmarks](https://prismmodelchecker.org/benchmarks/) · [QComp](https://qcomp.org/benchmarks/about.html) · [BEEM](https://paradise.fi.muni.cz/beem/)

Recovery-preservation comparisons, remediation cost, full-versus-incremental comparisons, and a common workload comparison against external libraries remain open.
