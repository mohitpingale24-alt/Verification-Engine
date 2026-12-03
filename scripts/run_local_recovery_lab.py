"""Run the fixed disposable recovery exercise and print its observed evidence."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.app.lab.execution import run_disposable_recovery

if __name__ == '__main__':
    report = run_disposable_recovery()
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report['status'] == 'passed' else 1)
