"""Fingerprint the source fragment used by the recovery refinement argument."""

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
