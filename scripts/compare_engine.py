#!/usr/bin/env python3
"""Compare the current finite engine with a preserved source baseline offline."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.validation.performance import compare_engines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True,
                        help='Verified engine source directory or flat .zip archive')
    parser.add_argument('--current-engine', type=Path,
                        default=ROOT / 'backend/app/engine')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--account-id', default='123456789012',
                        help='Generated test namespace only; no account is accessed')
    parser.add_argument('--region', default='us-east-1',
                        help='Generated test namespace only; no region is accessed')
    parser.add_argument('--timeout-seconds', type=float, default=30)
    parser.add_argument('--max-states', type=int, default=200000)
    args = parser.parse_args()
    if not .01 <= args.timeout_seconds <= 300:
        parser.error('timeout-seconds must be .01 to 300')
    if not 1 <= args.max_states <= 200000:
        parser.error('max-states must be 1 to 200000')
    try:
        report = compare_engines(args.baseline, args.current_engine,
                                 account_id=args.account_id, region=args.region,
                                 timeout_seconds=args.timeout_seconds, max_states=args.max_states)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    report['source']['comparison_script_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'summary': report['summary'], 'output': str(args.output.resolve())}, sort_keys=True))
    return 0 if report['summary']['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
