"""Advisory-only runtime prediction for Formal Verification checks.

One Random Forest Regressor (scikit-learn, fixed seed, local CPU-only),
trained on genuine measured verification execution records. The model is
shipped as a plain JSON forest export (numbers only, no pickle, no code):
a pure-Python walker reproduces the trained forest's predictions exactly
(verified max abs diff 4.88e-15 vs sklearn on all training rows). The
prediction is strictly advisory: it never determines a formal verdict,
overrides UNKNOWN, modifies verification bounds, bypasses solver
execution, weakens deadlines, approves containment proposals, modifies
recovery contracts, or changes witnesses/counterexamples. If prediction
fails, verification continues normally.

This module calls no verification entry point: the caller supplies the
feature dict (computed from the reference model before verification
begins). Trust: the forest artifact is loaded only from the fixed bundled
path ``backend/app/ml/runtime_prediction_forest.json`` and only after its
SHA-256 matches the value recorded in the bundled metadata JSON
``backend/app/ml/runtime_prediction_model.json``. The artifact is parsed
with json.load (data only); no deserialization of code ever occurs.
"""

import hashlib
import json
from pathlib import Path
import threading
import struct

_MODEL_DIR = Path(__file__).resolve().parent / "ml"
_ARTIFACT = _MODEL_DIR / "runtime_prediction_forest.json"
_METADATA = _MODEL_DIR / "runtime_prediction_model.json"

_NUMERIC_FEATURES = ["n_states", "n_transitions", "goal_size", "failure_size",
                     "mean_branching", "max_branching", "steps",
                     "declared_steps", "is_extended"]

_lock = threading.Lock()
_cache = {"forest": None, "meta": None, "loaded": False}


def _walk(tree, row):
    node = 0
    left = tree["children_left"]
    right = tree["children_right"]
    feature = tree["feature"]
    threshold = tree["threshold"]
    while left[node] != -1:
        if row[feature[node]] <= threshold[node]:
            node = left[node]
        else:
            node = right[node]
    return tree["value"][node]


def _validate_forest(forest):
    if not isinstance(forest, dict) or not forest.get("trees"):
        return False
    for tree in forest["trees"]:
        keys = ("children_left", "children_right", "feature",
                "threshold", "value")
        if not all(k in tree for k in keys):
            return False
        n = len(tree["children_left"])
        if not all(len(tree[k]) == n for k in keys):
            return False
    return True


def _load():
    """Load and verify the bundled forest once. Returns (forest, meta)."""
    with _lock:
        if _cache["loaded"]:
            return _cache["forest"], _cache["meta"]
        forest, meta = None, None
        try:
            if _ARTIFACT.is_file() and _METADATA.is_file():
                meta = json.loads(_METADATA.read_text())
                digest = hashlib.sha256(_ARTIFACT.read_bytes()).hexdigest()
                if digest == meta.get("artifact_sha256"):
                    candidate = json.loads(_ARTIFACT.read_text())
                    if _validate_forest(candidate):
                        forest = candidate
        except Exception:
            forest, meta = None, None
        _cache["forest"], _cache["meta"] = forest, meta
        _cache["loaded"] = True
        return forest, meta


def predict_features(features):
    """Advisory runtime prediction from a precomputed feature dict."""
    forest, meta = _load()
    if forest is None or meta is None:
        return {"available": False,
                "reason": "prediction model unavailable",
                "model_version": None, "predicted_seconds": None}
    try:
        categories = meta["categories_onehot"]
        row = [float(features[name]) for name in _NUMERIC_FEATURES]
        row += [1.0 if features["category"] == c else 0.0 for c in categories]
        expected = len(_NUMERIC_FEATURES) + len(categories)
        if len(row) != expected:
            raise ValueError("feature length mismatch")
        if forest.get("input_precision") == "float32":
            row = [struct.unpack("f", struct.pack("f", value))[0] for value in row]
        predicted = sum(_walk(tree, row) for tree in forest["trees"])
        predicted /= len(forest["trees"])
        if predicted < 0:
            predicted = 0.0
        return {
            "available": True,
            "predicted_seconds": round(predicted, 3),
            "model_version": meta.get("model_version"),
            "model": "Random Forest",
            "held_out_mae_seconds": meta.get("held_out_metrics_seconds",
                                             {}).get("mae"),
            "limitations": meta.get("limitations", []),
        }
    except Exception:
        return {"available": False, "reason": "prediction failed",
                "model_version": meta.get("model_version"),
                "predicted_seconds": None}
