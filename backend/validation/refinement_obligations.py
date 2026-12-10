"""Machine-checkable R2 refinement obligations (Mac rebase).

Design: p4-r2-r3-design.md section A (R2). This file is the Mac
version of the obligations checker: it is written against the
Mac's landed refinement file (``backend/validation/refinement_scope.py``,
516 lines: original five-file table + P8 extended table, 127
declarations, reviewed pin ``a951bc8f...``, plus the app pin as
REVIEWED ``c7c727d1...`` (re-pinned from ``657eec52...`` after the
``validate_graph`` docstring fix moved the pin; PROPOSED
``3c2308da...`` recorded (Package 3 ``_tie_information``),
promotion owed) and the Mac's manifest checker
(``backend/validation/qualification_manifest.py``). It replaces the
VM-only draft in ``p4-extend/r2-obligations/``, which was verified
against the VM's R2 tree and is superseded by this file: the Mac's
tables, pins, caller inventory, and manifest files all differ from
the VM's, and this checker is the one that runs against the Mac
files.

What it does. Each of the three undischarged refinement obligations
is a check the suite can run: the obligation is stated, its premises
are named, and the report gives each premise's result plus an
explicit OPEN status. The report's vocabulary is ``open`` / ``stale``
only -- there is no ``discharged`` anywhere in it. ``open`` is the
passing state and still means OPEN: the checks prove the premises
hold, never the obligation itself. Anything that fails -- a premise,
the template library, the statements disagreeing with the
fingerprint's own list -- goes ``stale``, fail closed. A premise
check that raises counts as a failed premise.

What it uses (nothing re-implemented): the Mac's own call-closure
checker (``check_call_closure`` -- O1-P2 calls it and requires zero
violations, zero unresolvable, zero exclusions used; T2 closed in
Package 3 (2026-12-09): the oracle-calling effect
``synthesize_containment`` and its helpers ``node_id`` and
``state_evidence`` are pinned -- the extended table is 127
declarations, candidate PROPOSED pin ``70bc8a53...``, promotion
the owner's decision. Addendum 411 (2026-12-08) had recorded T2
open on the 120-declaration table; this file keeps that
correction's history and updates the ruling to closed)
and the Mac's
own manifest checker (``qualification_manifest.check_manifest`` --
O2-P3 calls it on the two rebased crosscheck manifests). The
obligations module only wires those existing checks into the
obligation premises and records the expectations they are checked
against (pins, template fingerprint, caller inventory, import lists).

The template library (design section A.4): ``OPERATION_SCOPE`` +
``Model.attacks`` in ``app/engine/analysis.py``. Recorded
fingerprint ``17582ed0...``, computed over the Mac's file (byte
identical to the VM copy, md5 ``fa43f1dc...``). Any change to either
declaration -- a template added, removed, or renamed -- makes the
library stale and reopens all three obligations, because the library
is the closed case basis all three are stated over. The counting is
resolved (Lemma 3 re-analysis, 2026-12-07): ``Model.attacks`` emits
exactly 10 attack templates (Lemma 3's case table covers all ten in
9 rows — DeleteRecoveryPoint and DeleteSnapshot share a row) while
``OPERATION_SCOPE`` lists 14 entries (the 10 attack templates + 4
defender-side repair operations: cancel/enable key, start restore,
pass-role). Wait is attacker stuttering in the composition theorem,
not a template. The checker pins the library as it stands and
trips on any change.
to the Lemma 3 re-analysis the tripwire forces.

Limits, stated in the code so no reader has to guess: AST analysis
cannot see higher-order use except where listed (``world_order`` is
passed as a sort key); there is no type inference; the caller
inventory covers production files only (test files are not handoff
paths; validator scripts ARE included -- they produce the evidence
records); the manifest premise checks currency, not validator
re-runs (the records themselves were re-run over the Mac files at
delivery time: 42/42 and 33/33, and the rebased manifests record
that); the app pin is PROPOSED, not reviewed -- O1-P3 checks the
fragment matches the recorded proposed value, not that it is
reviewed.
"""

import ast
import hashlib
import json
from pathlib import Path

from backend.validation.qualification_manifest import check_manifest, read_manifest
from backend.validation.refinement_scope import (
    APP_REVIEWED_FINGERPRINT,
    APP_SEMANTICS,
    EXTENDED_SEMANTICS,
    OPEN_OBLIGATIONS,
    REVIEWED_EXTENDED_FINGERPRINT,
    REVIEWED_FINGERPRINT,
    SEMANTICS,
    app_refinement_fingerprint,
    check_call_closure,
    extended_refinement_fingerprint,
    refinement_fingerprint,
)

# ---------------------------------------------------------------------------
# Vocabulary and recorded expectations. A change to any of these is a
# change to the obligations, and the suite must be re-run before it
# can be claimed to pass again.
# ---------------------------------------------------------------------------

# The template library: the two declarations the closed case analysis
# is stated over. Computed over the Mac's app/engine/analysis.py.
TEMPLATE_LIBRARY = ("OPERATION_SCOPE", "Model.attacks")
TEMPLATE_LIBRARY_FINGERPRINT = (
    "17582ed07112dacd85561c325fed2e833a330c22b4aa7c1132fb771c439478cd"
)

# The oracle call sites (design section A.4, R2): the repair oracle is
# invoked at these sites, and the transfer premise is that the oracle's
# output implies the declared predicate. All five are pinned in the
# Mac's extended table; O2-P1 checks that, not the implication.
ORACLE_SITES = (
    ("app/engine/analysis.py", "Model.plan_recovery"),
    ("app/engine/recoverability.py", "_minimum_cost_killing_set"),
    ("app/engine/recoverability.py", "_replay"),
    ("app/engine/recoverability.py", "_compose_witness"),
    ("app/engine/recoverability.py", "verify_recoverability"),
)

# The entry points whose production callers O3 covers.
ENTRY_POINTS = (
    "verify_recoverability", "harden_recoverability", "plan_status",
    "recovery_status", "plan_recovery", "analyze_inventory",
    "synthesize_timed_containment", "recovery_containment_status",
    "defender_candidates", "synthesize_containment",
    "candidate_controls", "synthesize_hardening", "apply_controls",
    "check_recovery_properties", "build_transition_system",
    "generated_scenarios", "compute_approval_fingerprint",
    "check_selection_stale",
)

# Public top-level names in the pinned files that no pin covers, with
# the reason each is excluded. A name added to a pinned file that is
# neither pinned nor listed here fails O1-P1 -- the enumeration must
# stay complete. The most significant gap is listed, not closed:
# ``synthesize_containment`` is a live oracle-calling effect outside
# every pin (called by pinned ``Model._strategy``; a cross-file callee,
# so the Mac's same-file closure check never required it -- T2 open).
# Adding it to a table would move a pin; that is MacBook's decision.
O1_PUBLIC_EXCLUSIONS = {
    "app/engine/analysis.py": {
        "VERSION": "module metadata (engine version string)",
        "REFERENCES": "module metadata (base-paper references)",
        "Model": "class instantiation; its methods are pinned individually",
    },
    "app/engine/common_recovery.py": {
        "world_order": "higher-order use only (passed as a sort key); "
                       "AST call analysis cannot see it",
    },
    "app/engine/containment.py": {
        # No exclusions left: synthesize_containment, node_id and
        # state_evidence are pinned (T2 closed, Package 3).
    },
    "app/engine/recoverability.py": {
        "SATISFIED": "verdict status constant, asserted by verdict tests",
        "FALSIFIED": "verdict status constant, asserted by verdict tests",
        "UNKNOWN": "verdict status constant, asserted by verdict tests",
        "RecoverabilityModel": "class instantiation; its methods are pinned individually",
    },
    "app/gaps_recovery.py": {
        "EXECUTION_ADAPTERS": "recovery-execution config constant",
        "EXECUTION_STATUSES": "recovery-execution config constant",
        "RecoveryExecution": "recovery-execution record class",
        "approve_execution": "recovery-execution API (route); outside the pinned fragment",
        "cancel_execution": "recovery-execution API (route); outside the pinned fragment",
        "evaluate_execution": "recovery-execution API; outside the pinned fragment",
        "execution_view": "recovery-execution API; outside the pinned fragment",
        "export_execution": "recovery-execution API; outside the pinned fragment",
        "get_execution": "recovery-execution API; outside the pinned fragment",
        "list_executions": "recovery-execution API; outside the pinned fragment",
        "logger": "module logger",
        "reconcile_interrupted_executions": "recovery-execution API; outside the pinned fragment",
        "restore_execution": "recovery-execution API; outside the pinned fragment",
        "router": "FastAPI router for the recovery-execution API",
        "validate_execution": "recovery-execution API; outside the pinned fragment",
    },
    "app/schemas.py": {
        # Every public name in schemas.py is a pydantic request/response
        # model (a data shape), not a refinement declaration. Listed
        # per name so a new semantic declaration added here fails
        # O1-P1 until it is pinned or listed with a reason.
        "CertificateVerification": "pydantic request/response schema: a data shape, not a refinement declaration",
        "ChangePassword": "pydantic request/response schema: a data shape, not a refinement declaration",
        "CollectionRootCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "ContainmentOperation": "pydantic request/response schema: a data shape, not a refinement declaration",
        "ContainmentPolicyCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "ContractBody": "pydantic request/response schema: a data shape, not a refinement declaration",
        "DataSourceCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "DataSourceKind": "pydantic request/response schema: a data shape, not a refinement declaration",
        "DataSourceUpdate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "DefensiveCounterfactual": "pydantic request/response schema: a data shape, not a refinement declaration",
        "DelayInterval": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Destination": "pydantic request/response schema: a data shape, not a refinement declaration",
        "EvidenceMonitorCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "EvidenceMonitorPolicy": "pydantic request/response schema: a data shape, not a refinement declaration",
        "EvidenceReviewRequest": "pydantic request/response schema: a data shape, not a refinement declaration",
        "EvidenceSourceCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "EvidenceSubmissionRequest": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Gap": "pydantic request/response schema: a data shape, not a refinement declaration",
        "ImportInventory": "pydantic request/response schema: a data shape, not a refinement declaration",
        "IncidentCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "IncidentEvidenceAttach": "pydantic request/response schema: a data shape, not a refinement declaration",
        "IncidentRecoveryDecision": "pydantic request/response schema: a data shape, not a refinement declaration",
        "IncidentStatusUpdate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "InventoryPayload": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Login": "pydantic request/response schema: a data shape, not a refinement declaration",
        "ObservationField": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Operation": "pydantic request/response schema: a data shape, not a refinement declaration",
        "OperationalLabJob": "pydantic request/response schema: a data shape, not a refinement declaration",
        "PgDestinationCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "PolicyRecheck": "pydantic request/response schema: a data shape, not a refinement declaration",
        "PolicySynthesisPreview": "pydantic request/response schema: a data shape, not a refinement declaration",
        "PolicySynthesisProposal": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Principal": "pydantic request/response schema: a data shape, not a refinement declaration",
        "RecoveryObservationField": "pydantic request/response schema: a data shape, not a refinement declaration",
        "RecoveryOperation": "pydantic request/response schema: a data shape, not a refinement declaration",
        "RecoverySelectionApprove": "pydantic request/response schema: a data shape, not a refinement declaration",
        "RecoverySelectionCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "RecoveryTiming": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Relationship": "pydantic request/response schema: a data shape, not a refinement declaration",
        "ReleaseReject": "pydantic request/response schema: a data shape, not a refinement declaration",
        "ResetMemberPassword": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Resource": "pydantic request/response schema: a data shape, not a refinement declaration",
        "SbomScanCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Scan": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Setup": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Strict": "pydantic base class for the request/response schemas",
        "TeamMemberCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "Validation": "pydantic request/response schema: a data shape, not a refinement declaration",
        "VulnerabilityIncidentCreate": "pydantic request/response schema: a data shape, not a refinement declaration",
        "VulnerabilityReview": "pydantic request/response schema: a data shape, not a refinement declaration",
    },
    "validation/external_recovery_model.py": {
        "ENTER": "reference-model transition-label constant",
        "RESPONSE_BUDGET": "reference-model budget constant",
        "START": "reference-model transition-label constant",
        "SUCCESS": "reference-model transition-label constant",
        "VALIDATE": "reference-model transition-label constant",
        "WAIT": "reference-model transition-label constant (the wait move)",
    },
}

# The production caller inventory, enumerated over the Mac's backend
# tree (2026-12-07), plus app/operational_lab.py (2026-12-09): the
# P9 lab runner was on the Mac but missing from the inventory and
# from the VM replica; the native Mac run caught it (O3-P1 extra).
# Kinds: engine-internal, app, validation,
# validator (a validator script -- it produces an evidence record,
# so it is a handoff caller, not a test). Test files are excluded by
# design: a test caller is not a handoff path. A caller file added,
# removed, or changing its call set fails O3-P1.
KNOWN_CALLERS = {
    "app/engine/analysis.py": ("plan_recovery", "synthesize_containment",
                                "synthesize_timed_containment"),
    "app/engine/common_recovery.py": ("recovery_containment_status",),
    "app/engine/containment.py": ("defender_candidates", "plan_recovery"),
    "app/engine/hardening.py": ("analyze_inventory", "apply_controls",
                                "candidate_controls"),
    "app/engine/recoverability.py": ("analyze_inventory", "apply_controls",
                                     "candidate_controls", "harden_recoverability",
                                     "plan_status", "recovery_status",
                                     "verify_recoverability"),
    "app/engine/timed.py": ("defender_candidates", "plan_recovery"),
    "app/formal_verification.py": ("build_transition_system",
                                   "check_recovery_properties",
                                   "generated_scenarios"),
    "app/gaps_recovery.py": ("check_selection_stale",
                             "compute_approval_fingerprint"),
    "app/main.py": ("compute_approval_fingerprint",),
    "app/operational_lab.py": ("check_recovery_properties",
                               "verify_recoverability"),
    "app/requalification.py": ("build_transition_system",
                               "check_recovery_properties",
                               "generated_scenarios", "verify_recoverability"),
    "app/worker.py": ("analyze_inventory", "apply_controls",
                      "candidate_controls", "synthesize_hardening",
                      "verify_recoverability"),
    "validation/compare.py": ("build_transition_system",
                              "check_recovery_properties",
                              "generated_scenarios", "plan_status",
                              "verify_recoverability"),
    "validation/hardening.py": ("analyze_inventory", "apply_controls",
                                "candidate_controls", "synthesize_hardening"),
    "validation/performance.py": ("analyze_inventory", "plan_recovery"),
    "validation/policy_correspondence.py": ("analyze_inventory",),
    "validation/reference_checker.py": ("plan_status",),
    "validation/validate_extended_recovery_models.py": ("check_recovery_properties",),
    "validation/validate_recovery_properties.py": ("build_transition_system",
                                                   "check_recovery_properties",
                                                   "generated_scenarios"),
}

# The imports of the pinned files, as they stand on the Mac. A new
# import is a new provider behavior the obligations are stated over,
# so any change (added or removed import) fails O3-P2. "(relative)"
# marks a relative import (gaps_recovery imports from its own package).
IMPORTS = {
    "app/engine/analysis.py": ("__future__", "collections", "containment",
                               "copy", "dataclasses", "datetime", "hashlib",
                               "inventory", "json", "policy", "time",
                               "timed", "typing"),
    "app/engine/common_recovery.py": ("analysis", "collections",
                                      "containment", "dataclasses", "hashlib",
                                      "itertools", "json"),
    "app/engine/containment.py": ("__future__", "analysis", "collections",
                                  "dataclasses", "hashlib", "inventory",
                                  "json", "time"),
    "app/engine/hardening.py": ("__future__", "analysis", "copy",
                                "inventory", "itertools", "math", "policy",
                                "time", "z3"),
    "app/engine/policy.py": ("__future__", "dataclasses", "fnmatch",
                             "json", "typing"),
    "app/engine/recoverability.py": ("__future__", "analysis", "collections",
                                     "hardening", "inventory", "itertools",
                                     "math", "policy", "time", "typing", "z3"),
    "app/engine/timed.py": ("__future__", "analysis", "certificates",
                            "collections", "common_recovery", "containment",
                            "dataclasses", "hashlib", "itertools", "json",
                            "schemas", "time"),
    "app/gaps_recovery.py": ("(relative)", "__future__", "database",
                             "datetime", "engine", "fastapi", "hashlib",
                             "json", "lab", "logging", "pathlib",
                             "sqlalchemy", "sqlite3", "tempfile", "time"),
    "app/policy_synthesis.py": ("__future__", "hashlib", "json", "time", "z3"),
    "app/schemas.py": ("__future__", "datetime", "math", "pydantic", "re",
                       "typing"),
    "validation/external_recovery_model.py": ("__future__", "collections",
                                              "dataclasses"),
    "validation/recovery_properties.py": ("collections", "time", "z3"),
}

# The two crosscheck manifests, rebased onto the Mac (see the note):
# backend-relative dependency paths, the Mac's pins, and the current
# validator hash. The landed files they replace were stale: they
# recorded the VM R2 pins (761418ac... / c2365767...) and v4-work
# relative paths that do not exist on the Mac, and one dependency hash
# (validate_extended_recovery_models.py) had changed on the Mac.
MANIFEST_NAMES = ("property-crosscheck.manifest.json",
                  "extended-crosscheck.manifest.json")

# The three obligations, stated exactly as the fingerprint lists them.
OBLIGATIONS = (
    {
        "id": "O1",
        "statement": OPEN_OBLIGATIONS[0],
        "premises": (
            ("O1-P1", "every public name in the pinned files is pinned or listed"),
            ("O1-P2", "the pinned fragment is closed under calls (Mac closure check)"),
            ("O1-P3", "the engine, extended, and app pins match the recorded values"),
        ),
        "template_library_dependent": True,
        "status": "open",
    },
    {
        "id": "O2",
        "statement": OPEN_OBLIGATIONS[1],
        "premises": (
            ("O2-P1", "the oracle call sites are pinned"),
            ("O2-P2", "production advisory enumeration bypasses native optimization"),
            ("O2-P3", "both crosscheck manifests check current"),
        ),
        "template_library_dependent": True,
        "status": "open",
    },
    {
        "id": "O3",
        "statement": OPEN_OBLIGATIONS[2],
        "premises": (
            ("O3-P1", "the production caller inventory is complete and current"),
            ("O3-P2", "every import of every pinned file is a recorded provider"),
        ),
        "template_library_dependent": True,
        "status": "open",
    },
)


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------

def _declaration(tree, qualified_name):
    """One declaration, by the same dotted form the fingerprint uses."""
    statement = tree
    for name in qualified_name.split("."):
        matches = [
            node for node in statement.body
            if (isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name)
            or (isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == name for target in node.targets))
        ]
        if len(matches) != 1:
            raise ValueError(f"Expected one declaration for {qualified_name}")
        statement = matches[0]
    return statement


def _top_level_names(path):
    """Public top-level names of one module: name -> node."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    names = {}
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                names[node.name] = node
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    names[target.id] = node
    return names


def _pinned_names():
    """rel_path -> pinned names, over all three tables. The original
    five-file table's names are all in the extended table too, so the
    union is the pinned set."""
    pinned = {}
    for rel, names in EXTENDED_SEMANTICS.items():
        pinned.setdefault(rel, set()).update(names)
    for rel, names in APP_SEMANTICS.items():
        pinned.setdefault(rel, set()).update(names)
    for bare, names in SEMANTICS.items():
        pinned.setdefault(f"app/engine/{bare}", set()).update(names)
    return pinned


def template_library_fingerprint(engine_dir):
    """Hash the two template-library declarations, without comments
    or source coordinates -- the same rule as the fingerprint."""
    tree = ast.parse((Path(engine_dir) / "analysis.py").read_text(encoding="utf-8"))
    fragment = {
        name: ast.dump(_declaration(tree, name), include_attributes=False)
        for name in TEMPLATE_LIBRARY
    }
    canonical = json.dumps(fragment, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _scan_callers(backend_root):
    """rel_path -> sorted entry-point names called, over production
    files only (no tests/ dir, no test_*.py file)."""
    root = Path(backend_root)
    inventory = {}
    for path in sorted(root.rglob("*.py")):
        rel = str(path.relative_to(root))
        if "/tests/" in rel or rel.startswith("tests/"):
            continue
        if Path(rel).name.startswith("test_"):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeError):
            continue
        calls = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in ENTRY_POINTS:
                calls.add(func.id)
            elif isinstance(func, ast.Attribute) and func.attr in ENTRY_POINTS:
                calls.add(func.attr)
        if calls:
            inventory[rel] = sorted(calls)
    return inventory


def _scan_imports(backend_dir):
    """rel_path -> sorted top-level modules imported by each pinned file."""
    result = {}
    for rel in sorted(set(EXTENDED_SEMANTICS) | set(APP_SEMANTICS)):
        tree = ast.parse((Path(backend_dir) / rel).read_text(encoding="utf-8"))
        modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    modules.add(node.module.split(".")[0])
                elif node.level:
                    modules.add("(relative)")
        result[rel] = sorted(modules)
    return result


# ---------------------------------------------------------------------------
# Premise checks. Each returns (passed, detail). A check that raises
# is a failed premise, never a pass.
# ---------------------------------------------------------------------------

def _check_o1_p1(engine_dir, backend_dir):
    pinned = _pinned_names()
    unlisted = []
    for rel in sorted(pinned):
        path = Path(backend_dir) / rel
        for name in sorted(_top_level_names(path)):
            if name in pinned[rel]:
                continue
            if name in O1_PUBLIC_EXCLUSIONS.get(rel, {}):
                continue
            unlisted.append(f"{rel}:{name}")
    if unlisted:
        return False, f"unpinned and unlisted public names: {', '.join(unlisted)}"
    return True, "every public name is pinned or listed with a reason"


def _check_o1_p2(backend_dir):
    report = check_call_closure(Path(backend_dir))
    if report["violations"] or report["unresolvable"] or report["exclusions_used"]:
        return False, (f"closure violations={report['violations']!r} "
                       f"unresolvable={report['unresolvable']!r} "
                       f"exclusions={report['exclusions_used']!r}")
    return True, "closure clean: no violations, no unresolvable, no exclusions used"


def _check_o1_p3(engine_dir, backend_dir):
    try:
        engine = refinement_fingerprint(Path(engine_dir))
    except (OSError, SyntaxError, ValueError, UnicodeError):
        engine = None
    try:
        extended = extended_refinement_fingerprint(Path(backend_dir))
    except (OSError, SyntaxError, ValueError, UnicodeError):
        extended = None
    try:
        app = app_refinement_fingerprint(Path(backend_dir))
    except (OSError, SyntaxError, ValueError, UnicodeError):
        app = None
    if engine != REVIEWED_FINGERPRINT:
        return False, f"engine pin moved: {engine}"
    if extended != REVIEWED_EXTENDED_FINGERPRINT:
        return False, f"extended pin moved: {extended}"
    if app != APP_REVIEWED_FINGERPRINT:
        return False, f"app pin moved: {app}"
    return True, "engine, extended, and application semantic fingerprints match their reviewed pins"


def _check_o2_p1():
    missing = [(rel, name) for rel, name in ORACLE_SITES
               if name not in EXTENDED_SEMANTICS.get(rel, ())]
    if missing:
        return False, f"oracle sites not pinned: {missing!r}"
    return True, "all five oracle call sites are pinned in the extended table"


def _check_o2_p2(backend_dir):
    path = Path(backend_dir) / "app" / "engine" / "recoverability.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    callers = [node for node in ast.walk(functions["verify_recoverability"])
               if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
               and node.func.id == "_minimum_cost_killing_set"]
    if len(callers) != 1 or not any(
            kw.arg == "allow_soft_optimizer" and isinstance(kw.value, ast.Constant)
            and kw.value.value is False for kw in callers[0].keywords):
        return False, "production verification does not explicitly bypass native optimization"
    helper = functions["_minimum_cost_killing_set"]
    def excludes_optimizer(test):
        choices = test.values if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) else [test]
        return any(isinstance(choice, ast.UnaryOp) and isinstance(choice.op, ast.Not)
                   and isinstance(choice.operand, ast.Name) and choice.operand.id == "allow_soft_optimizer"
                   for choice in choices)

    bypass = [node for node in helper.body if isinstance(node, ast.If)
              and excludes_optimizer(node.test) and len(node.body) == 1
              and isinstance(node.body[0], ast.Return)
              and isinstance(node.body[0].value, ast.Name) and node.body[0].value.id == "fallback"]
    native = [node for node in helper.body if any(
        isinstance(child, ast.Attribute) and child.attr == "Optimize"
        for child in ast.walk(node))]
    if len(bypass) != 1 or len(native) != 1 or bypass[0].lineno >= native[0].lineno:
        return False, "advisory enumeration does not return before native optimization"
    return True, "production advisory path bypasses native Optimize; watchdog behavior is tested separately"


def _check_o2_p3(engine_dir, backend_dir, manifest_base, manifest_paths):
    if manifest_paths is None:
        return False, "no manifest paths supplied"
    for name in MANIFEST_NAMES:
        path = next((p for p in manifest_paths if Path(p).name == name), None)
        if path is None:
            return False, f"manifest {name} not supplied"
        try:
            entry = read_manifest(Path(path))
        except (OSError, ValueError, UnicodeError) as exc:
            return False, f"manifest {name} unreadable: {exc}"
        result = check_manifest(entry, Path(manifest_base),
                                engine_dir=Path(engine_dir),
                                backend_dir=Path(backend_dir))
        if result["state"] != "current":
            return False, f"manifest {name} is {result['state']}: {result}"
    return True, "both crosscheck manifests check current (rebased onto the Mac)"


def _check_o3_p1(backend_root):
    actual = _scan_callers(backend_root)
    expected = {rel: sorted(calls) for rel, calls in KNOWN_CALLERS.items()}
    if actual != expected:
        extra = sorted(set(actual) - set(expected))
        missing = sorted(set(expected) - set(actual))
        changed = sorted(rel for rel in set(actual) & set(expected)
                         if actual[rel] != expected[rel])
        return False, (f"caller inventory differs: extra={extra} "
                       f"missing={missing} changed={changed}")
    return True, f"caller inventory complete: {len(expected)} production files"


def _check_o3_p2(backend_dir):
    actual = _scan_imports(backend_dir)
    expected = {rel: sorted(mods) for rel, mods in IMPORTS.items()}
    if actual != expected:
        changed = sorted(rel for rel in set(actual) | set(expected)
                         if actual.get(rel) != expected.get(rel))
        return False, f"imports changed in: {changed}"
    return True, "every import of every pinned file is a recorded provider"


# ---------------------------------------------------------------------------
# The report.
# ---------------------------------------------------------------------------

def obligation_status(engine_dir, backend_dir, backend_root,
                      manifest_base, manifest_paths=None):
    """Check all three obligations against the Mac files.

    Returns {"overall": "open" | "stale", "statements_match": bool,
    "template_library": {...}, "obligations": [...]}. "open" means every
    premise holds and the template library is current -- and the
    obligation is still OPEN. "stale" means something changed and the
    obligations must be re-examined. There is no "discharged".
    """
    engine_dir, backend_dir = Path(engine_dir), Path(backend_dir)
    try:
        actual_library = template_library_fingerprint(engine_dir)
    except (OSError, SyntaxError, ValueError, UnicodeError):
        actual_library = None
    library_current = actual_library == TEMPLATE_LIBRARY_FINGERPRINT
    statements_match = [ob["statement"] for ob in OBLIGATIONS] == list(OPEN_OBLIGATIONS)

    def run(check):
        try:
            return check()
        except Exception as exc:  # noqa: BLE001 -- fail closed
            return False, f"premise check raised {type(exc).__name__}: {exc}"

    premise_results = {
        "O1-P1": run(lambda: _check_o1_p1(engine_dir, backend_dir)),
        "O1-P2": run(lambda: _check_o1_p2(backend_dir)),
        "O1-P3": run(lambda: _check_o1_p3(engine_dir, backend_dir)),
        "O2-P1": run(_check_o2_p1),
        "O2-P2": run(lambda: _check_o2_p2(backend_dir)),
        "O2-P3": run(lambda: _check_o2_p3(engine_dir, backend_dir,
                                           manifest_base, manifest_paths)),
        "O3-P1": run(lambda: _check_o3_p1(backend_root)),
        "O3-P2": run(lambda: _check_o3_p2(backend_dir)),
    }

    obligations = []
    overall_open = statements_match and library_current
    for ob in OBLIGATIONS:
        premises = []
        passed_all = True
        for premise_id, premise_name in ob["premises"]:
            passed, detail = premise_results[premise_id]
            passed_all = passed_all and passed
            premises.append({"id": premise_id, "name": premise_name,
                             "passed": passed, "detail": detail})
        status = "open" if (passed_all and library_current) else "stale"
        overall_open = overall_open and passed_all
        obligations.append({"id": ob["id"], "statement": ob["statement"],
                            "status": status, "premises": premises})
    return {
        "overall": "open" if overall_open else "stale",
        "statements_match": statements_match,
        "template_library": {
            "recorded": TEMPLATE_LIBRARY_FINGERPRINT,
            "actual": actual_library,
            "state": "current" if library_current else "stale",
        },
        "obligations": obligations,
    }
