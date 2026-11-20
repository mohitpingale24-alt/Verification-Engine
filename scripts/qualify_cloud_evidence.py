"""Prepare future cloud qualification or check an explicitly supplied evidence bundle offline."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.validation.cloud_qualification import inspect_bundle, plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--bundle", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = plan() if args.prepare else inspect_bundle(args.bundle)
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(result["status"])
    return int(not args.prepare and not result["integrity_passed"])


if __name__ == "__main__":
    raise SystemExit(main())
