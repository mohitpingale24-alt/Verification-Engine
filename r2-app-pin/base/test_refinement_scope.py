from pathlib import Path
import os
import shutil

from refinement_scope import SEMANTICS, refinement_review_scope

ENGINE = Path(os.environ["CSX_REFINE_QUAL_ENGINE"])


def test_current_refinement_fragment_matches_reviewed_pin():
    scope = refinement_review_scope(ENGINE)
    assert scope["state"] == "conditional_review", scope
    assert scope["open_obligations"]


def test_condition_change_requires_refinement_requalification(tmp_path):
    for filename in SEMANTICS:
        shutil.copyfile(ENGINE / filename, tmp_path / filename)
    path = tmp_path / "policy.py"
    before = path.read_text()
    path.write_text("# Comment-only edits preserve the semantic fingerprint\n" + before)
    assert refinement_review_scope(tmp_path)["state"] == "conditional_review"
    assert '"NumericEquals"' in before
    path.write_text(before.replace('"NumericEquals"', '"DifferentOperator"', 1))
    assert refinement_review_scope(tmp_path)["state"] == "requalification_required"
    path.unlink()
    evidence = refinement_review_scope(tmp_path)
    assert evidence["state"] == "requalification_required" and evidence["fingerprint"] is None

# --- P4 R2 machinery: extended pin, change detection, call closure --------

import ast
import builtins

from refinement_scope import (
    CALL_CLOSURE_EXCLUSIONS,
    EXTENDED_REVIEWED_FINGERPRINT,
    EXTENDED_SEMANTICS,
    PREVIOUS_REVIEWED_FINGERPRINT,
    REVIEWED_FINGERPRINT,
    _declaration,
    extended_refinement_review_scope,
)

V4_WORK = Path(__file__).resolve().parents[3]
GAPS_RECOVERY_SRC = Path(os.environ.get(
    "CSX_R2_GAPS_RECOVERY",
    V4_WORK / "dev-v4/backend/app/gaps_recovery.py"))
SCHEMAS_SRC = Path(os.environ.get(
    "CSX_R2_SCHEMAS",
    V4_WORK / "security-review-20261207/mac/schemas.py"))
EXTERNAL_MODEL_SRC = Path(os.environ.get(
    "CSX_R2_EXTERNAL_MODEL",
    V4_WORK / "dev-v4/backend/validation/external_recovery_model.py"))
RECOVERY_PROPERTIES_SRC = Path(os.environ.get(
    "CSX_R2_RECOVERY_PROPERTIES",
    V4_WORK / "p5-policy-synthesis/mac-reads/recovery_properties.py"))

_BUILTINS = set(dir(builtins))

# The original five-file table, pinned by a8e60c15…. Kept inline here
# so the test can prove the old pin still computes — the pin must
# never silently move, and this test fails if the meaning of the old
# table ever changes under it.
ORIGINAL_SEMANTICS = {
    "analysis.py": ("OPERATION_SCOPE", "State", "Model.__init__", "Model.key_states",
                    "Model.authorize", "Model.assume", "Model.attacks"),
    "containment.py": ("recovery_containment_status", "defender_candidates"),
    "policy.py": ("conditions", "evaluate_document", "Authorizer"),
    "timed.py": ("synthesize_timed_containment",),
    "common_recovery.py": ("RecoveryGame",),
}


def _assemble_backend_dir(tmp_path):
    """The backend dir the extended pin is computed over: the Mac
    files as they stand (gaps_recovery and the case generator as the
    Mac/dev-v4 copies stand; schemas as the Mac copy; the temporal
    checker as the Mac file stands)."""
    backend = tmp_path / "backend"
    (backend / "app").mkdir(parents=True)
    (backend / "validation").mkdir(parents=True)
    shutil.copyfile(GAPS_RECOVERY_SRC, backend / "app" / "gaps_recovery.py")
    shutil.copyfile(SCHEMAS_SRC, backend / "app" / "schemas.py")
    shutil.copyfile(EXTERNAL_MODEL_SRC, backend / "validation" / "external_recovery_model.py")
    shutil.copyfile(RECOVERY_PROPERTIES_SRC, backend / "validation" / "recovery_properties.py")
    return backend


def test_previous_pin_still_computes():
    """The old pin a8e60c15… is still the correct pin of the original
    five-file table: the table did not change, only the review pin
    moved to the extended table."""
    from refinement_scope import _fingerprint
    assert _fingerprint(ENGINE, ORIGINAL_SEMANTICS) == PREVIOUS_REVIEWED_FINGERPRINT
    assert PREVIOUS_REVIEWED_FINGERPRINT != REVIEWED_FINGERPRINT


def test_extended_engine_pin_matches_reviewed():
    scope = refinement_review_scope(ENGINE)
    assert scope["state"] == "conditional_review", scope
    assert scope["fingerprint"] == REVIEWED_FINGERPRINT
    assert scope["open_obligations"]


def test_extended_engine_pin_change_detection(tmp_path):
    """V-1, closed by detection: removing the R1 optimizer timeout
    moves the pin. Same for the design's _plan_backup experiment,
    which the old pin could not see."""
    for filename in SEMANTICS:
        shutil.copyfile(ENGINE / filename, tmp_path / filename)
    path = tmp_path / "analysis.py"
    before = path.read_text()
    path.write_text("# Comment-only edits preserve the semantic fingerprint\n" + before)
    assert refinement_review_scope(tmp_path)["state"] == "conditional_review"
    # Design §A.1 experiment 1, now detected: the appended-step
    # allowance in _plan_backup (3 -> 2).
    assert 'len(steps) + 3 <= self.bounds["recovery_depth"]' in before
    path.write_text(before.replace(
        'len(steps) + 3 <= self.bounds["recovery_depth"]',
        'len(steps) + 2 <= self.bounds["recovery_depth"]', 1))
    assert refinement_review_scope(tmp_path)["state"] == "requalification_required"
    # The R1 timeout (Addendum 324 V-1): removing the optimizer
    # timeout from _minimum_cost_killing_set must trip the pin.
    path = tmp_path / "recoverability.py"
    before = path.read_text()
    assert "    optimizer.set(timeout=timeout_ms)\n" in before
    path.write_text(before.replace("    optimizer.set(timeout=timeout_ms)\n", "", 1))
    assert refinement_review_scope(tmp_path)["state"] == "requalification_required"
    # Control: a pinned OPERATION_SCOPE edit still trips it.
    path = tmp_path / "analysis.py"
    before = path.read_text()
    assert '"sts:AssumeRole"' in before
    path.write_text(before.replace('"sts:AssumeRole"', '"sts:AssumeRoleX"', 1))
    assert refinement_review_scope(tmp_path)["state"] == "requalification_required"


def test_extended_pin_matches_reviewed(tmp_path):
    backend = _assemble_backend_dir(tmp_path)
    scope = extended_refinement_review_scope(backend)
    assert scope["state"] == "conditional_review", scope
    assert scope["fingerprint"] == EXTENDED_REVIEWED_FINGERPRINT
    assert scope["open_obligations"]


def test_extended_pin_change_detection(tmp_path):
    backend = _assemble_backend_dir(tmp_path)
    path = backend / "app" / "gaps_recovery.py"
    before = path.read_text()
    path.write_text("# Comment-only edits preserve the semantic fingerprint\n" + before)
    assert extended_refinement_review_scope(backend)["state"] == "conditional_review"
    # T3: a bounds default change is a fingerprint change.
    path = backend / "app" / "schemas.py"
    before = path.read_text()
    assert "recovery_depth: int = Field(default=8, ge=1, le=16)" in before
    path.write_text(before.replace(
        "recovery_depth: int = Field(default=8, ge=1, le=16)",
        "recovery_depth: int = Field(default=9, ge=1, le=16)", 1))
    assert extended_refinement_review_scope(backend)["state"] == "requalification_required"
    # The case generator (V-2): changing what generated_scenarios
    # produces must trip the pin.
    path = backend / "validation" / "external_recovery_model.py"
    before = path.read_text()
    assert '("synchronous", (0, 0), (0, 0), (0, 0))' in before
    path.write_text(before.replace(
        '("synchronous", (0, 0), (0, 0), (0, 0))',
        '("synchronous", (0, 1), (0, 0), (0, 0))', 1))
    assert extended_refinement_review_scope(backend)["state"] == "requalification_required"
    path.unlink()
    assert extended_refinement_review_scope(backend)["fingerprint"] is None


def test_every_pinned_declaration_resolves(tmp_path):
    """Every name in both tables resolves to exactly one declaration
    in its file: a stale table name fails here, not silently."""
    backend = _assemble_backend_dir(tmp_path)
    for filename, names in SEMANTICS.items():
        tree = ast.parse((ENGINE / filename).read_text())
        for name in names:
            _declaration(tree, name)
    for relpath, names in EXTENDED_SEMANTICS.items():
        tree = ast.parse((backend / relpath).read_text())
        for name in names:
            _declaration(tree, name)


def _import_map(tree):
    """Imported name -> top-level module, for the file's imports.
    A relative import (``from . import x``) has no module; it maps
    to "" and the caller normalizes it to the file's package."""
    mapping = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mapping[(alias.asname or alias.name).split(".")[0]] = alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").split(".")[0]
            for alias in node.names:
                mapping[alias.asname or alias.name] = module
    return mapping


def _locally_bound_names(declaration):
    """Names bound inside a declaration: parameters, assignments,
    nested definitions, loop targets, handlers. A call to one of
    these resolves locally, not to a module-level declaration."""
    bound = set()
    for child in ast.walk(declaration):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bound.add(child.name)
            args = child.args
            for arg in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
                bound.add(arg.arg)
            if args.vararg:
                bound.add(args.vararg.arg)
            if args.kwarg:
                bound.add(args.kwarg.arg)
        elif isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
            bound.add(child.id)
        elif isinstance(child, (ast.For, ast.AsyncFor)):
            for target in ast.walk(child.target):
                if isinstance(target, ast.Name):
                    bound.add(target.id)
        elif isinstance(child, ast.comprehension):
            for target in ast.walk(child.target):
                if isinstance(target, ast.Name):
                    bound.add(target.id)
        elif isinstance(child, ast.ExceptHandler):
            if child.name:
                bound.add(child.name)
    return bound


def _same_file_callees(tree, declaration, qualified_name):
    """Same-file callees of one pinned declaration, as the names the
    pin uses: bare names for module-level functions and classes,
    ``Class.method`` for methods called on self/cls. Attribute calls
    on any other receiver are cross-file by construction (a call into
    another module or onto an object it returned) and are not
    returned here. Strengthened vs the P5 helper: a whole-class pin
    (``Authorizer``, ``RecoveryGame``) also resolves its methods'
    self-calls to ``Class.method`` instead of silently skipping them.
    """
    module_defs = {node.name for node in tree.body
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    imports = _import_map(tree)
    locally_bound = _locally_bound_names(declaration)
    if "." in qualified_name:
        enclosing_class = qualified_name.split(".")[0]
    elif isinstance(declaration, ast.ClassDef):
        enclosing_class = declaration.name
    else:
        enclosing_class = None
    callees = set()
    unresolved = set()
    for node in ast.walk(declaration):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            name = func.id
            if name in locally_bound:
                continue
            if name in module_defs:
                callees.add(name)
            elif name in imports or name in _BUILTINS:
                continue
            else:
                unresolved.add(name)
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            receiver = func.value.id
            if receiver in ("self", "cls") and enclosing_class is not None:
                callees.add(f"{enclosing_class}.{func.attr}")
            # Any other named receiver is a cross-file call.
    return callees, unresolved


def test_call_closure(tmp_path):
    """Every same-file callee of a pinned declaration is itself
    pinned or explicitly excluded with a reason; no call is
    silently unaccounted for. Covers both tables (engine + extended)."""
    backend = _assemble_backend_dir(tmp_path)
    files = {relpath: (ENGINE, pinned) for relpath, pinned in SEMANTICS.items()}
    files.update({relpath: (backend, pinned)
                  for relpath, pinned in EXTENDED_SEMANTICS.items()})
    for relpath, (base, pinned) in sorted(files.items()):
        path = base / relpath
        tree = ast.parse(path.read_text())
        exclusions = CALL_CLOSURE_EXCLUSIONS[relpath]["same_file"]
        for qualified_name in pinned:
            declaration = _declaration(tree, qualified_name)
            callees, unresolved = _same_file_callees(tree, declaration, qualified_name)
            assert not unresolved, (relpath, qualified_name, sorted(unresolved))
            for callee in sorted(callees):
                assert callee in pinned or callee in exclusions, (
                    relpath, qualified_name, "calls unpinned same-file", callee)


def test_cross_file_imports_listed(tmp_path):
    """Every import of a pinned file is covered by its cross-file
    exclusion list: cross-file calls are listed, not skipped. A
    relative import (module "") is normalized to the file's package
    (``app`` for app/*.py)."""
    backend = _assemble_backend_dir(tmp_path)
    files = {relpath: ENGINE / relpath for relpath in SEMANTICS}
    files.update({relpath: backend / relpath for relpath in EXTENDED_SEMANTICS})
    for relpath, path in sorted(files.items()):
        tree = ast.parse(path.read_text())
        imports = _import_map(tree)
        covered = CALL_CLOSURE_EXCLUSIONS[relpath]["cross_file"]
        package = relpath.split("/")[0] if "/" in relpath else ""
        for name, module in sorted(imports.items()):
            if module.startswith("__"):
                continue
            module = module or package
            assert module in covered, (relpath, "import not listed", name, module)
