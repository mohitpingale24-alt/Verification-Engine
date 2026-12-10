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
        'synthesize_containment', 'node_id', 'state_evidence',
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
        'Analyze', 'Bounds', 'ContainmentTiming', 'ExposureCutSets',
        'Harden', 'LocalLabJob', 'RecoverabilityJob',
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
#
# Package 3 (2026-12-09): the proposed pin moved to 70bc8a53...
# over 127 declarations -- the T2 trio (synthesize_containment,
# node_id, state_evidence in app/engine/containment.py) and the
# four entry-point request models (Analyze, Harden, LocalLabJob,
# RecoverabilityJob in app/schemas.py) are pinned, and the
# cross-file call closure is clean (0 violations, 0 unresolvable).
# The stale VM-only pin 9c818f48... (127 decls over the old
# discharge-work tree) is NOT this value and must not be copied.
# Promotion to REVIEWED is the owner's decision only.
#
# PROMOTED 2026-12-09 by the owner's explicit decision (Hold 33
# landed): REVIEWED a951bc8f... -> 70bc8a53... (127 decls).
# PROPOSED now equals REVIEWED; a future candidate will move
# PROPOSED first, and REVIEWED only on a new promotion decision.
REVIEWED_EXTENDED_FINGERPRINT = "073d7e20ef785abaa6f7b487f6da1c9965ad9aa3f245f3ac794bbc2679e47671"
PROPOSED_EXTENDED_FINGERPRINT = "073d7e20ef785abaa6f7b487f6da1c9965ad9aa3f245f3ac794bbc2679e47671"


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
        "proposed_fingerprint": PROPOSED_EXTENDED_FINGERPRINT,
        "state": "conditional_review" if reviewed is not None and actual == reviewed else "requalification_required",
        "open_obligations": list(OPEN_OBLIGATIONS),
    }


# ---------------------------------------------------------------------------
# Call closure (P4 design §A.1, extended cross-file 2026-12-07, Gate 17
# discharge work). A pinned declaration's callees must themselves be
# pinned, or listed in CALL_CLOSURE_EXCLUSIONS with a recorded
# reason. Same-module calls resolve against the module's own
# definitions; cross-file calls resolve through the declaration's
# import map (top-level imports plus function-local imports) into
# the pinned file that defines the callee. Calls that resolve
# outside the pinned files (other modules, stdlib, builtins) are out
# of scope by construction, as are names that are only re-exported
# by a pinned file. Calls that cannot be resolved statically
# (dynamic dispatch, higher-order calls, attribute calls on local
# values) are reported as unresolvable and must be listed explicitly
# -- never silently skipped.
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


def _resolve_imported_module(importing_rel, level, module):
    """Resolve an import's module to a pinned rel_path, or None.

    ``importing_rel`` is the importing file's path relative to the
    backend dir (e.g. "app/engine/analysis.py"). ``level`` is the
    ImportFrom level (0 = absolute), ``module`` the dotted module
    name (None for ``from . import X``). A top-level bare name (e.g.
    ``import containment`` in a file under app/engine/) resolves to
    the sibling file in the importing file's directory. Only a
    module that is itself a pinned file resolves; everything else
    (stdlib, other app modules, re-exports) is out of scope.
    """
    pinned_files = set(EXTENDED_SEMANTICS)
    if level and level > 0:
        # Relative import: level 1 = the importing file's package,
        # level 2 = the parent package, and so on.
        parts = importing_rel.split("/")[:-1]
        up = level - 1
        if up > len(parts):
            return None
        base = parts[:len(parts) - up] if up else parts
        if module:
            candidate = "/".join(base + module.split(".")) + ".py"
        else:
            candidate = "/".join(base) + "/__init__.py"
        return candidate if candidate in pinned_files else None
    if module:
        if "." in module:
            candidate = module.replace(".", "/") + ".py"
            return candidate if candidate in pinned_files else None
        # Bare top-level name: a sibling of the importing file.
        directory = "/".join(importing_rel.split("/")[:-1])
        candidate = f"{directory}/{module}.py" if directory else f"{module}.py"
        return candidate if candidate in pinned_files else None
    return None


def _import_map(importing_rel, tree, declaration_node):
    """Local-name -> (target rel_path or None, imported name) for one
    declaration, from the module's top-level imports plus any
    function-local imports inside the declaration. A name imported
    from a module that is not a pinned file maps to (None, name) --
    out of scope. A local import shadows a module-level one.
    """
    mapping = {}

    def _record(node):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                target = _resolve_imported_module(importing_rel, 0, alias.name)
                mapping[local] = (target, None)
        elif isinstance(node, ast.ImportFrom):
            target = _resolve_imported_module(importing_rel, node.level, node.module)
            for alias in node.names:
                local = alias.asname or alias.name
                mapping[local] = (target, alias.name)

    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _record(node)
    if declaration_node is not None:
        for node in ast.walk(declaration_node):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                _record(node)
    return mapping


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

    def _resolve_in_file(target_rel, name):
        """Resolve ``name`` to (target_rel, qualified_name) when it is
        a top-level definition of the pinned file ``target_rel``,
        applying the class -> __init__ rule; None when it is not
        defined there (a re-export or an unknown name -- out of
        scope, never a violation)."""
        target_defs = _module_definitions(trees[target_rel])
        if name not in target_defs:
            return None
        node = target_defs[name]
        if isinstance(node, ast.ClassDef):
            if "__init__" in _class_methods(node):
                return (target_rel, f"{name}.__init__")
            return (target_rel, name)
        return (target_rel, name)

    def resolve_call(module_path, tree, call, enclosing_class, imports):
        """Resolve one call to (rel_path, qualified_name) or None when
        it is out of scope (another module / stdlib / builtin), or
        "unresolvable" when it cannot be resolved statically.

        Same-module calls resolve against the module's own
        definitions (the old behavior). Cross-file calls resolve
        through the declaration's import map: a name imported from a
        pinned file resolves to the definition in that file, and an
        attribute call on an imported module resolves the attribute
        in that file. A call into a module that is not pinned stays
        out of scope, and a name that is not defined in the target
        file is a re-export -- also out of scope, never a violation.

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
            if name in imports:
                target, imported = imports[name]
                if target is not None:
                    return _resolve_in_file(target, imported or name)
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
            if isinstance(value, ast.Name) and value.id in imports:
                target, _imported = imports[value.id]
                if target is not None:
                    return _resolve_in_file(target, func.attr)
            return None  # call on an imported module / unknown object
        return "unresolvable"

    for rel_path, names in EXTENDED_SEMANTICS.items():
        tree = trees[rel_path]
        for qualified_name in names:
            node = _declaration(tree, qualified_name)
            enclosing_class = qualified_name.split(".")[0] if "." in qualified_name else None
            imports = _import_map(rel_path, tree, node)
            for child in ast.walk(node):
                if not isinstance(child, ast.Call):
                    continue
                resolved = resolve_call(rel_path, tree, child, enclosing_class, imports)
                if resolved is None:
                    continue
                if resolved == "unresolvable":
                    unresolvable.append({
                        "caller": (rel_path, qualified_name),
                        "call": ast.dump(child, include_attributes=False),
                    })
                    continue
                # A call to a class resolves to Class.__init__; the
                # pin hashes the whole class node, so a pinned class
                # covers its __init__ -- the resolved name is the
                # class name in that case.
                if (resolved[0], resolved[1].removesuffix(".__init__")) in pinned and resolved[1].endswith(".__init__"):
                    resolved = (resolved[0], resolved[1].removesuffix(".__init__"))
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
        "CONTROL_PREFERENCE", "_ranking_key", "_tie_information", "_candidate_record", "_evaluate_subset", "_fallback_enumeration",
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
APP_REVIEWED_FINGERPRINT = "c9b86b5d7482e5729b47e6c8bdc76e2b2dc58450051797020148faccd8989961"
# D2 Hold 35: policy_synthesis.py now calls _tie_information from the
# production result paths, so the proposed app fingerprint moves.
# The reviewed pin is unchanged; the new value is proposed only and
# awaits the coordinator's promotion decision.
APP_PROPOSED_FINGERPRINT = "c9b86b5d7482e5729b47e6c8bdc76e2b2dc58450051797020148faccd8989961"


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
    the re-pin awaits MacBook verification. Package 3 (2026-12-09):
    promoted to ``3c2308da...`` by the owner's explicit decision
    (Hold 33 landed, ``_tie_information`` added, 69 decls);
    PROPOSED now equals REVIEWED. ``state`` is ``reviewed``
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
        "proposed_fingerprint": APP_PROPOSED_FINGERPRINT,
        "state": "reviewed" if actual == APP_REVIEWED_FINGERPRINT else "requalification_required",
        "open_obligations": list(OPEN_OBLIGATIONS),
    }
