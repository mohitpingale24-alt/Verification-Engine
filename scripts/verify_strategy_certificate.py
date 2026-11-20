"""Verify an exported strategy bundle locally, without cloud access or synthesis.

Exit codes are 0 verified, 2 invalid, 3 unsupported, and 4 unknown. A bundled
snapshot supplies relative model facts, not an independent source of truth.
Use --expected-inputs to bind verification to separately obtained facts.
"""
from __future__ import annotations

import argparse
import json
from math import isfinite
import os
from pathlib import Path
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.validation.certificates import verify_strategy_certificate

BUNDLE_LIMIT = 25 * 1024 * 1024
EXPECTED_INPUTS_LIMIT = 25 * 1024 * 1024
CERTIFICATE_LIMIT = 16 * 1024 * 1024
INPUT_FIELDS = {"snapshot", "contract", "bounds"}
EXIT_CODES = {"verified": 0, "invalid": 2, "unsupported": 3, "unknown": 4}


class InvalidSource(ValueError):
    """A source cannot be safely read as bounded, strict JSON."""


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidSource("Duplicate JSON keys are forbidden")
        result[key] = value
    return result


def _constant(_value):
    raise InvalidSource("Nonfinite JSON numbers are forbidden")


def _float(value):
    result = float(value)
    if not isfinite(result):
        raise InvalidSource("Nonfinite JSON numbers are forbidden")
    return result


def _load(path, limit, label):
    # Nonblocking open prevents a supplied FIFO from hanging before fstat.
    # Only regular local files are accepted, and a second byte bound handles
    # growth between the size check and the read.
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise InvalidSource(label + " must be a regular local file")
            if info.st_size > limit:
                raise InvalidSource(label + " exceeds its byte limit")
            raw = source.read(limit + 1)
        if len(raw) > limit:
            raise InvalidSource(label + " exceeds its byte limit")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                          parse_constant=_constant, parse_float=_float)
    except InvalidSource:
        raise
    except OSError:
        raise InvalidSource(label + " could not be read") from None
    except (UnicodeError, ValueError, RecursionError, OverflowError):
        # JSON decoder diagnostics can contain private source text. Report a
        # fixed reason instead of echoing file contents or filesystem paths.
        raise InvalidSource(label + " must contain well-formed UTF-8 JSON") from None


def _expected_inputs(value, label):
    if not isinstance(value, dict) or set(value) != INPUT_FIELDS:
        raise InvalidSource(label + " requires exactly snapshot, contract and bounds")
    if not all(isinstance(value[name], dict) for name in INPUT_FIELDS):
        raise InvalidSource(label + " snapshot, contract and bounds must be objects")
    return value


def _positive_integer(maximum):
    def parse(value):
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("a positive bounded integer is required") from None
        if number < 1 or number > maximum:
            raise argparse.ArgumentTypeError("value must be between 1 and " + str(maximum))
        return number
    return parse


def _timeout(value):
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("a finite positive timeout is required") from None
    if not isfinite(number) or not 0 < number <= 120:
        raise argparse.ArgumentTypeError("timeout must be finite, positive and at most 120 seconds")
    return number


def _parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", type=Path, required=True,
                        help="local exported JSON bundle (at most 25 MiB; certificate at most 16 MiB)")
    parser.add_argument("--expected-inputs", type=Path,
                        help="separately pinned JSON object containing exactly snapshot, contract and bounds (at most 25 MiB)")
    parser.add_argument("--output", type=Path, help="also write the JSON result to this local file")
    parser.add_argument("--timeout-seconds", type=_timeout, default=10.0, help="local verifier time limit, at most 120 (default: 10)")
    parser.add_argument("--max-states", type=_positive_integer(1_000_000), default=200_000,
                        help="local verifier state limit, at most 1000000 (default: 200000)")
    parser.add_argument("--max-nodes", type=_positive_integer(100_000), default=20_000,
                        help="selected graph node limit, at most 100000 (default: 20000)")
    parser.add_argument("--max-edges", type=_positive_integer(500_000), default=100_000,
                        help="selected graph edge limit, at most 500000 (default: 100000)")
    return parser


def _failure(reason):
    return {"status": "invalid", "verified": False, "supported": False, "complete": True,
            "model_policy_verified": False, "model_recovery_strategy_verified": False,
            "model_overall_restore_deadline_verified": False, "live_cloud_verified": False,
            "provider_conformance_verified": False, "certificate_authenticity_verified": False,
            "reason": reason}


def _save(path, result, source_paths):
    try:
        # An explicit output must never overwrite either source, including a
        # symlink or an existing hard link to it.
        if any(path.resolve() == source.resolve() or
               (path.exists() and source.exists() and os.path.samefile(path, source))
               for source in source_paths):
            raise InvalidSource("Output must be different from all input files")
        serialized = json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + "\n"
        temporary = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                             prefix=".certificate-result-", delete=False) as target:
                temporary = target.name
                target.write(serialized)
            os.replace(temporary, path)
            temporary = None
        finally:
            if temporary is not None:
                os.unlink(temporary)
    except InvalidSource:
        raise
    except (OSError, ValueError, RuntimeError):
        raise InvalidSource("Verification result could not be written") from None


def main(argv=None):
    args = _parser().parse_args(argv)
    input_anchor = "external_expected_inputs" if args.expected_inputs else "bundled_facts"
    analysis_id = None
    try:
        bundle = _load(args.bundle, BUNDLE_LIMIT, "Bundle")
        if not isinstance(bundle, dict) or set(bundle) != {"schema_version", "analysis_id", "certificate", "expected_inputs"}:
            raise InvalidSource("Bundle requires exactly schema_version, analysis_id, certificate and expected_inputs")
        if type(bundle["schema_version"]) is not int or bundle["schema_version"] != 1:
            raise InvalidSource("Unsupported bundle schema version")
        if not isinstance(bundle["analysis_id"], str) or not 0 < len(bundle["analysis_id"]) <= 512:
            raise InvalidSource("A nonempty bounded analysis identifier is required")
        analysis_id = bundle["analysis_id"]
        if not isinstance(bundle["certificate"], dict):
            raise InvalidSource("Bundle certificate must be an object")
        bundled = _expected_inputs(bundle["expected_inputs"], "Bundled expected inputs")
        inputs = (_expected_inputs(_load(args.expected_inputs, EXPECTED_INPUTS_LIMIT, "Expected inputs"),
                                   "External expected inputs") if args.expected_inputs else bundled)
        result = verify_strategy_certificate(bundle["certificate"], **inputs,
                    timeout_seconds=args.timeout_seconds, max_states=args.max_states,
                    max_nodes=args.max_nodes, max_edges=args.max_edges,
                    max_certificate_bytes=CERTIFICATE_LIMIT)
    except InvalidSource as exc:
        result = _failure(str(exc))
    result.update(bundle_schema_version=1, input_anchor=input_anchor,
                  expected_inputs_independently_supplied=bool(args.expected_inputs),
                  input_authenticity_verified=False, certificate_authenticity_verified=False)
    if analysis_id is not None:
        result["analysis_id"] = analysis_id
    if args.output:
        try:
            sources = [args.bundle] + ([args.expected_inputs] if args.expected_inputs else [])
            _save(args.output, result, sources)
        except InvalidSource as exc:
            result = {**_failure(str(exc)), "input_anchor": input_anchor,
                      "input_authenticity_verified": False,
                      "expected_inputs_independently_supplied": bool(args.expected_inputs)}
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return EXIT_CODES[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
