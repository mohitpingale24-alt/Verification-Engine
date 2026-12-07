"""Fingerprint the source fragment used by the recovery refinement argument.

P8 extends the original five-file table (SEMANTICS) with EXTENDED_SEMANTICS
(P4 design §A.1): the declarations the 2.0 engine, the hardening solver,
the selection checks, the schemas bounds and the validation checkers
actually depend on. The original table and its reviewed pin are untouched
-- the extended table is a second fingerprint over a second, larger
fragment, so the existing test contract (engine-dir root, SEMANTICS keys
as bare filenames) keeps passing unchanged.
"""

import ast
import hashlib
import json
from pathlib import Path

SEMANTICS = {
    "analysis.py": ("OPERATION_SCOPE", "State", "Model.__init__", "Model.key_states",
                    "Model.authorize", "Model.assume", "Model.attacks"),
    "containment.py": ("recovery_containment_status", "defender_candidates"),
    "policy.py": ("conditions", "evaluate_document", "Authorizer"),
    "timed.py": ("synthesize_timed_containment",),
    "common_recovery.py": ("RecoveryGame",),
}
REVIEWED_FINGERPRINT = "a8e60c157154312c10af8d7e9d154db23225df99aad25852c2b4fe3d4e5e605c"
OPEN_OBLIGATIONS = (
    "coverage of implementation effects and observations",
    "sound transfer from the repair oracle to the declared predicate",
    "coverage of all handoff callers and provider behaviors",
)


def _declaration(tree, qualified_name):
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


def refinement_fingerprint(engine_dir: Path) -> str:
    """Hash selected semantic declarations without comments or source coordinates."""
    fragment = {}
    for filename, declarations in SEMANTICS.items():
        tree = ast.parse((engine_dir / filename).read_text(encoding="utf-8"))
        fragment[filename] = {
            name: ast.dump(_declaration(tree, name), include_attributes=False)
            for name in declarations
        }
    canonical = json.dumps(fragment, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def refinement_review_scope(engine_dir: Path) -> dict:
    """Mark changed or unavailable semantics as requiring review."""
    try:
        actual = refinement_fingerprint(engine_dir)
    except (OSError, SyntaxError, ValueError, UnicodeError):
        actual = None
    return {
        "fingerprint": actual,
        "reviewed_fingerprint": REVIEWED_FINGERPRINT,
        "state": "conditional_review" if actual == REVIEWED_FINGERPRINT else "requalification_required",
        "open_obligations": list(OPEN_OBLIGATIONS),
    }


# ---------------------------------------------------------------------------
# P8 extension (P4 design §A.1). Paths are relative to the backend/ dir
# (the dir holding app/ and validation/). Qualified names use the same
# dotted form _declaration expects: ClassName.method for methods,
# bare names for module-level declarations.
#
# Corrections to the P4 §A.1 list, verified against the Mac tree
# (2026-12-07, before this table was written): the analysis.py
# additions and the recoverability.py additions are METHODS, so they
# are pinned as Model.<method> / RecoverabilityModel.<method> -- the
# bare names do not exist at module level and _declaration would
# raise. Every name below was checked to resolve to exactly one
# declaration in the Mac files before the table was recorded.
# ---------------------------------------------------------------------------
EXTENDED_SEMANTICS = {
    "app/engine/analysis.py": (
        'LimitReached', 'Model.__init__', 'Model._plan_backup',
        'Model._remember', 'Model._restore_checks', 'Model.assume',
        'Model.attacks', 'Model.authorize', 'Model.authorizer',
        'Model.backup_key_ids', 'Model.check_limit', 'Model.context',
        'Model.freshness', 'Model.key_states', 'Model.plan_recovery',
        'Model.policy_state', 'Model.restore_checks', 'Model.rto',
        'Model.runtime_restore_checks', 'Model.structural_gaps', 'Model.unknown_decision',
        'OPERATION_SCOPE', 'State', '_context_token',
        '_hash', '_step', '_strategy',
        'analyze_inventory',
    ),
    "app/engine/common_recovery.py": (
        'Event', 'Frame', 'RecoveryGame',
        'RecoveryWorld', 'UnsafeRecoveryEffect', 'encode',
        'node_id', 'observation_record', 'projection',
        'world_record',
    ),
    "app/engine/containment.py": (
        '_coverage_complete', 'defender_candidates', 'recovery_containment_status',
    ),
    "app/engine/hardening.py": (
        'apply_controls', 'candidate_controls', 'operational_checks',
        'synthesize_hardening',
    ),
    "app/engine/policy.py": (
        'Authorizer', 'Decision', '_patterns',
        '_principal_match', 'account', 'conditions',
        'document', 'evaluate_document', 'match',
        'union', 'values',
    ),
    "app/engine/recoverability.py": (
        'MAX_KILLING_SETS', 'RecoverabilityModel.__init__', 'RecoverabilityModel._add_atom',
        'RecoverabilityModel._association_status', 'RecoverabilityModel._authority_status', 'RecoverabilityModel._build_plans',
        'RecoverabilityModel._destination_status', 'RecoverabilityModel._key_status', 'RecoverabilityModel._point_status',
        'RecoverabilityModel._repair_step', 'RecoverabilityModel._validation_status', 'RecoverabilityModel.atom_status',
        'RecoverabilityModel.plan_status', 'RecoverabilityModel.recovery_status', 'RecoverabilityModel.trusted_closure',
        'VERSION', '_compose_witness', '_explore',
        '_killing_sets', '_minimal_hitting_sets', '_minimum_cost_killing_set',
        '_plans_export', '_replay', '_step_signature',
        'harden_recoverability', 'verify_recoverability',
    ),
    "app/engine/timed.py": (
        'Pending', 'World', '_encode',
        '_node_id', '_observation_record', '_pending_record',
        '_projection', '_world_record', 'synthesize_timed_containment',
        'unconfigured_timing',
    ),
    "app/gaps_recovery.py": (
        '_approved_manifest_digest_in', '_canonical_digest', '_evaluate_only',
        '_pair_ineligibility', '_parse_lab_pair', '_resolve_binding',
        'check_selection_stale', 'compute_approval_fingerprint',
    ),
    "app/schemas.py": (
        'Bounds', 'ContainmentTiming',
    ),
    "validation/external_recovery_model.py": (
        'RecoveryNode', 'RecoveryScenario', 'TransitionSystem',
        '_Delivery', '_World', '_advance',
        '_deliver', '_observed_node', '_schedule',
        'build_transition_system', 'generated_scenarios',
    ),
    "validation/recovery_properties.py": (
        'MAX_STATES', 'MAX_TRANSITIONS',
        '_path', 'bounded_failure_check', 'check_recovery_properties',
        'replay_failure', 'replay_liveness_counterexample',
    ),
}

# P8 / T1: the reviewed pin for the extended fragment. Approved
# per MacBook Addendum 337 (T1 GATE PASSED): MacBook re-ran the 49
# tests green, recomputed the corrected pin independently over a
# clean Mac backend tree (exact match), verified both bounds trips
# and ran a negative control proving the bounds test genuinely
# guards both, and confirmed the 16 RecoveryGame methods and
# Authorizer.authorize are correctly excluded. The corrected pin
# (120 declarations, MAX_STATES / MAX_TRANSITIONS included) is
# the reviewed pin from here on.
REVIEWED_EXTENDED_FINGERPRINT = "a951bc8f13957f9efb4850c121c11e7f5ca0d089db3b7a54d746d38cfcc01adf"


def _fingerprint(backend_dir: Path, semantics: dict) -> str:
    fragment = {}
    for rel_path, declarations in semantics.items():
        tree = ast.parse((backend_dir / rel_path).read_text(encoding="utf-8"))
        fragment[rel_path] = {
            name: ast.dump(_declaration(tree, name), include_attributes=False)
            for name in declarations
        }
    canonical = json.dumps(fragment, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def extended_refinement_fingerprint(backend_dir: Path) -> str:
    """Hash the declared extended semantic fragment."""
    return _fingerprint(backend_dir, EXTENDED_SEMANTICS)


def extended_refinement_review_scope(backend_dir: Path) -> dict:
    """Mark changed or unavailable extended semantics as requiring review."""
    try:
        actual = extended_refinement_fingerprint(backend_dir)
    except (OSError, SyntaxError, ValueError, UnicodeError):
        actual = None
    reviewed = REVIEWED_EXTENDED_FINGERPRINT
    return {
        "fingerprint": actual,
        "reviewed_fingerprint": reviewed,
        "state": "conditional_review" if reviewed is not None and actual == reviewed else "requalification_required",
        "open_obligations": list(OPEN_OBLIGATIONS),
    }


# ---------------------------------------------------------------------------
# Call closure (P4 design §A.1). A pinned declaration's callees must
# themselves be pinned, or listed in CALL_CLOSURE_EXCLUSIONS with a
# recorded reason. Calls that resolve outside the pinned files (other
# modules, stdlib, builtins) are out of scope by construction. Calls
# that cannot be resolved statically (dynamic dispatch, higher-order
# calls, attribute calls on local values) are reported as
# unresolvable and must be listed explicitly -- never silently skipped.
# ---------------------------------------------------------------------------

# (rel_path, qualified_name) -> reason. A callee is excludable only
# when it is not semantic: a pure formatting / logging / conversion
# helper with no effect on the verdict. The reason is recorded here,
# next to the name, so a reviewer can challenge it.
CALL_CLOSURE_EXCLUSIONS = {}


def _module_definitions(tree):
    """Top-level definitions of one module: name -> node."""
    defs = {}
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            defs[node.name] = node
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    defs[target.id] = node
    return defs


def _class_methods(class_node):
    return {node.name: node for node in class_node.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def check_call_closure(backend_dir: Path, *, exclusions=None):
    """Check the extended fragment is closed under calls.

    Returns {"violations": [...], "unresolvable": [...],
    "exclusions_used": [...]} where each violation is
    {"caller": (rel_path, qualified_name), "callee": (rel_path,
    qualified_name)} and each unresolvable entry is {"caller": ...,
    "call": <ast.dump of the call>} -- both sorted for determinism.
    """
    exclusions = CALL_CLOSURE_EXCLUSIONS if exclusions is None else exclusions
    pinned = {(rel, name) for rel, names in EXTENDED_SEMANTICS.items() for name in names}
    trees = {}
    for rel_path in EXTENDED_SEMANTICS:
        trees[rel_path] = ast.parse((backend_dir / rel_path).read_text(encoding="utf-8"))
    violations, unresolvable, used = [], [], []

    def resolve_call(module_path, tree, call, enclosing_class):
        """Resolve one call to (rel_path, qualified_name) or None when
        it is out of scope (another module / stdlib / builtin), or
        "unresolvable" when it cannot be resolved statically.

        A call to a class name resolves to its __init__ when the
        class defines one explicitly (that is the function the call
        invokes); for a class with no explicit __init__ (a dataclass
        whose constructor is synthesized from its fields) the class
        declaration itself is the callee -- the fields ARE the
        constructor's shape. An attribute call on a module-level
        data object (an Assign) is a builtin method on that data,
        not a call into the pinned fragment.
        """
        func = call.func
        defs = _module_definitions(tree)
        if isinstance(func, ast.Name):
            name = func.id
            if name in defs:
                node = defs[name]
                if isinstance(node, ast.ClassDef):
                    if "__init__" in _class_methods(node):
                        return (module_path, f"{name}.__init__")
                    return (module_path, name)
                return (module_path, name)
            return None  # builtin, imported name, or a local -- out of scope / unresolvable
        if isinstance(func, ast.Attribute):
            value = func.value
            if isinstance(value, ast.Name) and value.id in ("self", "cls") and enclosing_class is not None:
                methods = _class_methods(_declaration(tree, enclosing_class))
                if func.attr in methods:
                    return (module_path, f"{enclosing_class}.{func.attr}")
                return "unresolvable"
            if isinstance(value, ast.Name) and value.id in defs and isinstance(defs[value.id], ast.Assign):
                return None  # builtin method on module-level data
            return None  # call on an imported module / unknown object
        return "unresolvable"

    for rel_path, names in EXTENDED_SEMANTICS.items():
        tree = trees[rel_path]
        for qualified_name in names:
            node = _declaration(tree, qualified_name)
            enclosing_class = qualified_name.split(".")[0] if "." in qualified_name else None
            for child in ast.walk(node):
                if not isinstance(child, ast.Call):
                    continue
                resolved = resolve_call(rel_path, tree, child, enclosing_class)
                if resolved is None:
                    continue
                if resolved == "unresolvable":
                    unresolvable.append({
                        "caller": (rel_path, qualified_name),
                        "call": ast.dump(child, include_attributes=False),
                    })
                    continue
                if resolved in pinned or resolved in exclusions:
                    if resolved in exclusions and resolved not in used:
                        used.append(resolved)
                    continue
                violations.append({"caller": (rel_path, qualified_name), "callee": resolved})
    # One entry per (caller, callee) pair, however many call sites
    # invoke it -- the report names the dependency, not the call sites.
    seen = set()
    deduped = []
    for entry in violations:
        key = (entry["caller"], entry["callee"])
        if key not in seen:
            seen.add(key)
            deduped.append(entry)
    deduped.sort(key=lambda v: (v["caller"], v["callee"]))
    unresolvable.sort(key=lambda v: (v["caller"], v["call"]))
    return {"violations": deduped, "unresolvable": unresolvable,
            "exclusions_used": sorted(used)}


APP_SEMANTICS = {
    "app/policy_synthesis.py": (
        "SOLVER_PER_CALL_TIMEOUT_MS", "SYNTHESIS_DEADLINE_CAP_SECONDS",
        "REVERIFY_CAP", "ALTERNATIVES_RETURNED", "PREVIEW_DEADLINE_SECONDS",
        "MAX_GRAPH_NODES", "MAX_GRAPH_EDGES", "MAX_FINDINGS", "MAX_KILLING_SETS",
        "MAX_FALLBACK_SUBSETS", "STAGE2_RESERVE_SECONDS",
        "SUPPORTED_GRAPH_SCHEMA_VERSION", "SUPPORTED_GRAPH_SCOPE",
        "SUPPORTED_EXPOSURE_SCHEMA_VERSION", "SUPPORTED_EXPOSURE_SCOPE",
        "REPAIR_ACTIONS", "SHARED_ATOM_KINDS", "CHAIN_ROLES",
        "COST_NOTE", "MODELED_STATEMENT", "_WOULD_NEED_WORKLOAD",
        "SynthesisError", "SynthesisLimitError", "_Unknown",
        "_require_str", "_require_list",
        "validate_graph", "validate_findings", "validate_plan_sets", "validate_controls",
        "MAPPING_TABLE", "mapping_table_fingerprint",
        "_denies_repair_action", "classify_control", "_classified",
        "_ranking_key", "_candidate_record", "_evaluate_subset", "_fallback_enumeration",
        "_solve_with_z3", "_optimise_levels", "_NoMoreCandidates", "_lex_smallest_cut_ids",
        "_Unsat", "explain_conflict", "_exclusion_words", "_exclusion_detail",
        "estimate_cost", "rank_candidates", "build_workspace", "check_stale",
        "temporal_fields", "_deadline_seconds", "_classify_all", "_stage1_result",
        "synthesize_stage1", "synthesize", "_preserves", "_partly_closed", "_coverage",
    ),
    "validation/recovery_properties.py": (
        "MAX_STATES", "MAX_TRANSITIONS", "_path",
        "check_recovery_properties", "replay_liveness_counterexample",
        "bounded_failure_check", "replay_failure",
    ),
}
APP_REVIEWED_FINGERPRINT = "c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57"


def app_refinement_fingerprint(backend_dir: Path) -> str:
    """The app pin: the synthesis module plus the temporal checker,
    over a backend dir holding both (``app/policy_synthesis.py`` and
    ``validation/recovery_properties.py``)."""
    return _fingerprint(backend_dir, APP_SEMANTICS)


def app_refinement_review_scope(backend_dir: Path) -> dict:
    """The app pin's scope. Deliberately NOT ``conditional_review``:
    the pin is REVIEWED — MacBook confirmed the P5 app pin
    (Addendum 340); renamed from PROPOSED at landing, then re-pinned
    to ``c7c727d1...`` after the ``validate_graph`` docstring fix
    (schema 6 → 7, Addendum 358) moved the pin from ``657eec52...``;
    the re-pin awaits MacBook verification. ``state`` is ``reviewed``
    while the computed pin matches the reviewed value,
    ``requalification_required`` otherwise (or when the files are
    missing)."""
    try:
        actual = app_refinement_fingerprint(backend_dir)
    except (OSError, SyntaxError, ValueError, UnicodeError):
        actual = None
    return {
        "fingerprint": actual,
        "reviewed_fingerprint": APP_REVIEWED_FINGERPRINT,
        "state": "reviewed" if actual == APP_REVIEWED_FINGERPRINT else "requalification_required",
        "open_obligations": list(OPEN_OBLIGATIONS),
    }
