"""Recheck a saved policy against updated local model inputs.

Freshly verifies the original bundle, then checks the selected policy under
the supplied updated input. Branch dependency mode can reuse local obligations
established during that replay.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.validation.requalification import ModelRequalificationSession
from scripts.verify_strategy_certificate import (
    BUNDLE_LIMIT, EXPECTED_INPUTS_LIMIT, CERTIFICATE_LIMIT, InvalidSource,
    _load, _expected_inputs, _positive_integer, _timeout, _failure,
)

EXIT_CODES = {"verified": 0, "invalid": 2, "unsupported": 3, "unknown": 4,
              "reanalysis_required": 5}


def _save_new(path, result):
    # Exclusive creation refuses existing files, symlinks and hardlinks, even
    # if another writer creates the path after argument validation.
    try:
        serialized = json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + "\n"
        with path.open("x", encoding="utf-8") as target:
            target.write(serialized)
    except (OSError, ValueError, RuntimeError):
        raise InvalidSource("Result could not be saved to a new file; existing files are preserved") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependency-mode", choices=("complete", "physical_predicates", "branch_dependencies"),
                        default="complete")
    parser.add_argument("--bundle", type=Path, required=True, help="Original exported strategy bundle")
    parser.add_argument("--updated-inputs", type=Path, required=True,
                        help="JSON containing exactly snapshot, contract and bounds")
    parser.add_argument("--output", type=Path, help="New result file; existing files are preserved")
    parser.add_argument("--timeout-seconds", type=_timeout, default=10.0,
                        help="Limit for each of baseline replay and updated replay")
    parser.add_argument("--max-states", type=_positive_integer(1_000_000), default=200_000)
    args = parser.parse_args(argv)
    try:
        if args.output and (args.output.exists() or args.output.is_symlink()):
            raise InvalidSource("Output already exists; choose a new file to preserve evidence")
        bundle = _load(args.bundle, BUNDLE_LIMIT, "Original bundle")
        if not isinstance(bundle, dict) or set(bundle) != {"schema_version", "analysis_id", "certificate", "expected_inputs"}:
            raise InvalidSource("Original bundle requires exactly schema_version, analysis_id, certificate and expected_inputs")
        if type(bundle["schema_version"]) is not int or bundle["schema_version"] != 1:
            raise InvalidSource("Unsupported original bundle schema version")
        if not isinstance(bundle["analysis_id"], str) or not 0 < len(bundle["analysis_id"]) <= 512:
            raise InvalidSource("A nonempty bounded analysis identifier is required")
        original = _expected_inputs(bundle["expected_inputs"], "Original inputs")
        updated = _expected_inputs(_load(args.updated_inputs, EXPECTED_INPUTS_LIMIT, "Updated inputs"), "Updated inputs")
        session = ModelRequalificationSession(bundle["certificate"], **original,
            dependency_mode=args.dependency_mode, timeout_seconds=args.timeout_seconds, max_states=args.max_states,
            max_certificate_bytes=CERTIFICATE_LIMIT)
        result = session.requalify(**updated)
        result.update(analysis_id=bundle["analysis_id"], baseline_verification=session.baseline_result)
    except InvalidSource as error:
        result = _failure(str(error))
    result.update(input_authenticity_verified=False, execution_authorized=False,
                  freshness_qualified=False, input_anchor="local_original_bundle_and_updated_inputs")
    if args.output:
        try:
            _save_new(args.output, result)
        except InvalidSource as error:
            result = {**_failure(str(error)), "execution_authorized": False, "freshness_qualified": False}
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    status = result.get("baseline_status") if result["status"] == "baseline_unverified" else result["status"]
    return EXIT_CODES.get(status, 4)


if __name__ == "__main__":
    raise SystemExit(main())
