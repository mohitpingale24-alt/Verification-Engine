"""Fingerprint the source fragment used by the recovery refinement argument.

Extended pin (P4 R2 machinery, design p4-r2-r3-design.md §A.1–A.3;
Addendum 324 Mediums V-1/V-2). The original five-file table is
extended to the full §A.1 list plus the same-file callees the
call-closure test requires, and a second table covers the
non-engine files (§A.1: gaps_recovery, schemas, the two validation
checkers). Three pins, each with its scope named next to it:

- ``REVIEWED_FINGERPRINT`` — the engine pin: ``SEMANTICS`` over an
  engine dir (7 files, 109 declarations). PROPOSED value
  ``761418ac…``; per trigger T1 it is recorded only after a reviewer
  confirms the change is intended.
- ``PREVIOUS_REVIEWED_FINGERPRINT`` — ``a8e60c15…``, the pin of the
  ORIGINAL five-file table. It is preserved here so the move is
  never silent: that pin is still the correct pin of the five-file
  table, and it must not be quoted as evidence about any file
  outside that table.
- ``EXTENDED_REVIEWED_FINGERPRINT`` — the extended pin:
  ``EXTENDED_SEMANTICS`` over a backend dir (4 files, 28
  declarations). PROPOSED value ``c2365767…``.
- ``APP_PROPOSED_FINGERPRINT`` — the app pin: ``APP_SEMANTICS``
  over a backend dir (2 files, 67 declarations: the P5 synthesis
  module plus the temporal checker). PROPOSED value ``e3743acc…``,
  carried from the P5 candidate. It is deliberately NOT named
  ``APP_REVIEWED_FINGERPRINT``: P5 is with MacBook for verification
  and nothing in this file is reviewed. If the verdict changes the
  module, the pin moves; rename it only after MacBook confirms the
  P5 app pin.

Design-vs-file corrections recorded here (the Mac files win):
- §A.1 names several methods bare (``_point_status``,
  ``_plan_backup``, …). ``_declaration`` resolves bare names at
  module level only, so methods are pinned in qualified form
  (``RecoverabilityModel._point_status``, ``Model._plan_backup``).
  Same correction the P5 candidate made for recoverability.py.
- §A.1 cites ``_plan_backup``'s ``+ 3`` allowance at "line 592";
  the file as it stands has it at line 589 (``if status == "holds"
  and len(steps) + 3 <= self.bounds["recovery_depth"]``). Same
  allowance, same method; the line number moved.
- ``hardening.py`` in §A.1 is the ENGINE file
  (``backend/app/engine/hardening.py``); the validation file of the
  same name (``backend/validation/hardening.py``) is a different
  module and is not pinned.
- ``schemas.py`` in §A.1 is the app file
  (``backend/app/schemas.py``). Its ``Bounds``/``ContainmentTiming``
  declarations are byte-identical between the dev-v4 copy (which
  also carries the P5 proposal/preview classes) and the Mac copy
  read for the security review, so the pin is the same either way.
- The P5 candidate (unlanded VM work,
  ``resume-243bd37/next-increments/refinement/``) already pins
  ``recoverability.py`` (qualified form) and the temporal checker
  under an app pin. This file subsumes the candidate's
  ``recoverability.py`` portion verbatim. The candidate's app pin is
  integrated below as PROPOSED (``APP_SEMANTICS`` +
  ``APP_PROPOSED_FINGERPRINT``) — that integration IS the
  reconciliation the R2 note owed: ``recovery_properties.py`` now
  carries the identical 7 declarations in both ``EXTENDED_SEMANTICS``
  and ``APP_SEMANTICS`` (same file, same declarations, two tables
  with different scopes; both pins are computed over the same file
  content, so there is no conflict to resolve, only duplication by
  design). Adding the app table moves neither R2 pin: their tables
  are untouched, and the tests prove both still recompute unchanged.
"""

import ast
import hashlib
import json
from pathlib import Path

SEMANTICS = {
    # Original five-file table (pin a8e60c15…), unchanged.
    "analysis.py": ("OPERATION_SCOPE", "State", "Model.__init__", "Model.key_states",
                    "Model.authorize", "Model.assume", "Model.attacks",
                    # §A.1 additions (Model methods, qualified form).
                    "Model.structural_gaps", "Model.freshness", "Model._restore_checks",
                    "Model.runtime_restore_checks", "Model.rto", "Model._plan_backup",
                    "Model.plan_recovery", "analyze_inventory",
                    # Call-closure additions: same-file callees of the
                    # pinned declarations (fixpoint; see the note).
                    "Model._remember", "Model.authorizer", "Model.context",
                    "Model.policy_state", "Model.check_limit", "Model.unknown_decision",
                    "Model.restore_checks", "Model.backup_key_ids",
                    "LimitReached", "_step", "_hash", "_strategy", "_context_token"),
    "containment.py": ("recovery_containment_status", "defender_candidates",
                       # Call-closure addition.
                       "_coverage_complete"),
    "policy.py": ("conditions", "evaluate_document", "Authorizer",
                  # §A.1 additions.
                  "match", "union", "Decision",
                  # Call-closure additions.
                  "_patterns", "values", "_principal_match", "document", "account",
                  "Authorizer.authorize"),
    "timed.py": ("synthesize_timed_containment",
                 # Call-closure additions.
                 "Pending", "World", "_node_id", "_observation_record", "_pending_record",
                 "_projection", "_world_record", "unconfigured_timing", "_encode"),
    "common_recovery.py": ("RecoveryGame",
                           # Call-closure additions: the game's methods
                           # plus the same-file classes/functions it uses.
                           "RecoveryGame._effect", "RecoveryGame._transition",
                           "RecoveryGame.allowed", "RecoveryGame.candidates",
                           "RecoveryGame.check", "RecoveryGame.common_actors",
                           "RecoveryGame.containment", "RecoveryGame.delay",
                           "RecoveryGame.deliver", "RecoveryGame.dependencies_available",
                           "RecoveryGame.effect", "RecoveryGame.enqueue",
                           "RecoveryGame.poll", "RecoveryGame.record",
                           "RecoveryGame.solve", "RecoveryGame.transition",
                           "Event", "Frame", "RecoveryWorld", "UnsafeRecoveryEffect",
                           "node_id", "observation_record", "projection", "world_record",
                           "encode"),
    # §A.1 addition (verbatim from the P5 candidate, whose pin
    # b739a3c7… recomputes over the dev-v4 engine): the 2.0
    # recoverability engine, methods in qualified form. This is what
    # pins the R1 optimizer timeout: ``_minimum_cost_killing_set``
    # contains ``optimizer.set(timeout=timeout_ms)`` — removing that
    # line moves this pin (test, not just inspection).
    "recoverability.py": (
        "VERSION", "MAX_KILLING_SETS",
        "RecoverabilityModel.__init__", "RecoverabilityModel._add_atom",
        "RecoverabilityModel._build_plans", "RecoverabilityModel.trusted_closure",
        "RecoverabilityModel.atom_status", "RecoverabilityModel._point_status",
        "RecoverabilityModel._key_status", "RecoverabilityModel._repair_step",
        "RecoverabilityModel._authority_status",
        "RecoverabilityModel._association_status",
        "RecoverabilityModel._destination_status",
        "RecoverabilityModel._validation_status",
        "RecoverabilityModel.plan_status", "RecoverabilityModel.recovery_status",
        "_step_signature", "_explore", "_minimal_hitting_sets", "_killing_sets",
        "_minimum_cost_killing_set", "_replay", "_compose_witness", "_plans_export",
        "verify_recoverability", "harden_recoverability",
    ),
    # §A.1 addition: the engine hardening module, plus the
    # call-closure addition ``operational_checks``.
    "hardening.py": ("candidate_controls", "synthesize_hardening", "apply_controls",
                     "operational_checks"),
}
# PROPOSED engine pin (109 declarations, 7 files), computed over the
# dev-v4 engine dir, which matches the Mac's files for every file in
# this table. Recorded per trigger T1; a reviewer must confirm the
# change is intended before this value is treated as reviewed.
REVIEWED_FINGERPRINT = "761418ac0d0f622fa389dd0ef51084ab458cfbc800bc36d52c132bda4a45e685"
# The pin of the ORIGINAL five-file table. Preserved, never silently
# moved: it is still the correct pin of that table.
PREVIOUS_REVIEWED_FINGERPRINT = "a8e60c157154312c10af8d7e9d154db23225df99aad25852c2b4fe3d4e5e605c"
OPEN_OBLIGATIONS = (
    "coverage of implementation effects and observations",
    "sound transfer from the repair oracle to the declared predicate",
    "coverage of all handoff callers and provider behaviors",
)

# §A.1 non-engine files: backend-relative paths, computed over a
# backend dir (mirrors the candidate's APP_SEMANTICS pattern).
EXTENDED_SEMANTICS = {
    "app/gaps_recovery.py": ("compute_approval_fingerprint", "check_selection_stale",
                             "_resolve_binding", "_evaluate_only", "_pair_ineligibility",
                             # Call-closure additions.
                             "_parse_lab_pair", "_approved_manifest_digest_in",
                             "_canonical_digest"),
    "app/schemas.py": ("Bounds", "ContainmentTiming"),
    "validation/external_recovery_model.py": ("RecoveryScenario", "build_transition_system",
                                              "generated_scenarios",
                                              # Call-closure additions.
                                              "RecoveryNode", "TransitionSystem", "_World",
                                              "_advance", "_deliver", "_observed_node",
                                              "_schedule", "_Delivery"),
    "validation/recovery_properties.py": ("MAX_STATES", "MAX_TRANSITIONS", "_path",
                                          "check_recovery_properties",
                                          "replay_liveness_counterexample",
                                          "bounded_failure_check", "replay_failure"),
}
# PROPOSED extended pin (28 declarations, 4 files), computed over an
# assembled backend dir holding the Mac files (gaps_recovery and the
# generator as the Mac/dev-v4 copies stand; schemas as the Mac copy;
# the temporal checker as the Mac file stands). Same T1 condition as
# the engine pin. The pin is identical computed over the dev-v4
# schemas copy: Bounds/ContainmentTiming do not differ between them.
EXTENDED_REVIEWED_FINGERPRINT = "c2365767c4abd5ef08f102ea757d6648bb513ce6c97af823d9486474ad328077"

# P5 app pin (design section 9.1, integrated here from the P5
# candidate): the new synthesis module and the temporal checker it
# consumes. Every top-level name of policy_synthesis.py is pinned —
# the whole module is the artifact, including the mapping table
# (MAPPING_TABLE) and the named bound constants, so a bound change
# (a T3 trigger) is a fingerprint change. recovery_properties.py is
# pinned as the Mac file stands (it does not exist in dev-v4's
# backend/validation/); the app pin is computed over a backend dir
# holding both files. The 7 recovery_properties.py declarations are
# identical to the EXTENDED_SEMANTICS entry for the same file.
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
# PROPOSED app pin (67 declarations: 60 + 7), computed over an
# assembled backend dir holding the P5-delivered module (the dev-v4
# copy is byte-identical to the P5 stage copy) and the temporal
# checker as the Mac file stands. The value is carried from the P5
# candidate, whose constant is named APP_REVIEWED_FINGERPRINT —
# that name is NOT used here: P5 is with MacBook for verification
# and nothing in this file is reviewed. If the verdict changes the
# module, this pin moves; rename to APP_REVIEWED_FINGERPRINT only
# after MacBook confirms the P5 app pin.
APP_PROPOSED_FINGERPRINT = "e3743accbe52f92c084b95daef61fbfe41bed958e539eba05aee7a86920dcb00"

# Call-closure exclusions (§A.1): calls a pinned declaration makes
# that the same-file analysis cannot resolve are listed here
# explicitly, never silently skipped. ``cross_file`` names the
# imported modules whose callees live outside the pinned file (their
# closure is conditional on those files' own pins — T2 open where no
# such pin exists); ``same_file`` names same-file callees that are
# deliberately not pinned, with the reason. The test asserts the
# cross-file list covers every import of the file, and that every
# same-file callee is pinned or listed here. Two deliberate limits,
# recorded, not hidden: (1) attribute calls on receivers other than
# self/cls (``world.method()``) cannot be resolved by this AST
# analysis and are treated as cross-file — where the receiver's class
# is defined in the same file, the class itself is pinned instead
# (``Pending``, ``World``, ``Event``, ``Frame``, ``RecoveryWorld``,
# ``RecoveryNode``, ``TransitionSystem``, ``_World``), so its methods'
# code is in the pin even though the call edges are not enumerated;
# (2) the analysis does not do type inference, so a same-file
# function reached only through a higher-order call or dynamic
# dispatch would appear as neither a callee nor an exclusion — the
# test lists every *unresolved* name and fails on it, so such a case
# fails loudly rather than passing silently.
CALL_CLOSURE_EXCLUSIONS = {
    "analysis.py": {
        "cross_file": ("collections", "containment", "copy", "dataclasses", "datetime",
                       "hashlib", "inventory", "json", "policy", "time", "timed", "typing"),
        "same_file": {
            # Instantiated, never called as a function; its methods
            # are pinned individually.
            "Model": "class instantiation; methods pinned individually",
        },
    },
    "containment.py": {
        "cross_file": ("analysis", "collections", "dataclasses", "hashlib", "inventory",
                       "json", "time"),
        "same_file": {},
    },
    "policy.py": {
        "cross_file": ("dataclasses", "fnmatch", "json", "typing"),
        "same_file": {},
    },
    "timed.py": {
        "cross_file": ("analysis", "certificates", "collections", "common_recovery",
                       "containment", "dataclasses", "hashlib", "itertools", "json",
                       "schemas", "time"),
        "same_file": {},
    },
    "common_recovery.py": {
        "cross_file": ("analysis", "collections", "containment", "dataclasses", "hashlib",
                       "itertools", "json"),
        "same_file": {},
    },
    "recoverability.py": {
        "cross_file": ("analysis", "hardening", "inventory", "policy", "z3",
                       "collections", "itertools", "math", "time", "typing"),
        "same_file": {
            # Instantiated, never called as a function; its methods
            # are pinned individually.
            "RecoverabilityModel": "class instantiation; methods pinned individually",
        },
    },
    "hardening.py": {
        "cross_file": ("analysis", "copy", "inventory", "itertools", "math", "policy",
                       "time", "z3"),
        "same_file": {},
    },
    "app/gaps_recovery.py": {
        # "app" covers the relative import ``from . import auth``;
        # "database" covers ``from .database import ...``.
        "cross_file": ("app", "database", "datetime", "engine", "fastapi", "hashlib",
                       "json", "lab", "logging", "pathlib", "sqlalchemy", "sqlite3",
                       "tempfile", "time"),
        "same_file": {},
    },
    "app/schemas.py": {
        "cross_file": ("datetime", "math", "pydantic", "re", "typing"),
        "same_file": {},
    },
    "validation/external_recovery_model.py": {
        "cross_file": ("collections", "dataclasses"),
        "same_file": {},
    },
    "validation/recovery_properties.py": {
        "cross_file": ("collections", "time", "z3"),
        "same_file": {},
    },
    "app/policy_synthesis.py": {
        # P5 app file: only the stdlib, time, and z3.
        "cross_file": ("hashlib", "json", "time", "z3"),
        "same_file": {},
    },
}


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


def _fingerprint(base_dir: Path, table: dict) -> str:
    """Hash selected semantic declarations without comments or source coordinates."""
    fragment = {}
    for filename, declarations in table.items():
        tree = ast.parse((base_dir / filename).read_text(encoding="utf-8"))
        fragment[filename] = {
            name: ast.dump(_declaration(tree, name), include_attributes=False)
            for name in declarations
        }
    canonical = json.dumps(fragment, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def refinement_fingerprint(engine_dir: Path) -> str:
    return _fingerprint(engine_dir, SEMANTICS)


def extended_refinement_fingerprint(backend_dir: Path) -> str:
    """The extended pin: the §A.1 non-engine files, over a backend
    dir holding ``app/gaps_recovery.py``, ``app/schemas.py``,
    ``validation/external_recovery_model.py`` and
    ``validation/recovery_properties.py``."""
    return _fingerprint(backend_dir, EXTENDED_SEMANTICS)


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


def extended_refinement_review_scope(backend_dir: Path) -> dict:
    """The extended pin's review scope, same shape as the engine scope."""
    try:
        actual = extended_refinement_fingerprint(backend_dir)
    except (OSError, SyntaxError, ValueError, UnicodeError):
        actual = None
    return {
        "fingerprint": actual,
        "reviewed_fingerprint": EXTENDED_REVIEWED_FINGERPRINT,
        "state": "conditional_review" if actual == EXTENDED_REVIEWED_FINGERPRINT else "requalification_required",
        "open_obligations": list(OPEN_OBLIGATIONS),
    }


def app_refinement_fingerprint(backend_dir: Path) -> str:
    """The app pin: the synthesis module plus the temporal checker,
    over a backend dir holding both (``app/policy_synthesis.py`` and
    ``validation/recovery_properties.py``)."""
    return _fingerprint(backend_dir, APP_SEMANTICS)


def app_refinement_review_scope(backend_dir: Path) -> dict:
    """The app pin's scope. Deliberately NOT ``conditional_review``:
    the pin is PROPOSED, not reviewed — P5 is with MacBook for
    verification. ``state`` is ``proposed`` while the computed pin
    matches the proposed value, ``requalification_required`` otherwise
    (or when the files are missing). Rename the state and the
    constant only after MacBook confirms the P5 app pin."""
    try:
        actual = app_refinement_fingerprint(backend_dir)
    except (OSError, SyntaxError, ValueError, UnicodeError):
        actual = None
    return {
        "fingerprint": actual,
        "proposed_fingerprint": APP_PROPOSED_FINGERPRINT,
        "state": "proposed" if actual == APP_PROPOSED_FINGERPRINT else "requalification_required",
        "open_obligations": list(OPEN_OBLIGATIONS),
    }
