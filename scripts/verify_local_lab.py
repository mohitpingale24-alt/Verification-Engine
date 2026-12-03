"""Replay exported lab evidence without invoking any runtime adapter."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.app.lab.checker import verify_bundle

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('bundle', type=Path)
    args = parser.parse_args()
    result = verify_bundle(json.loads(args.bundle.read_text()))
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['status'] == 'verified' else 1)
