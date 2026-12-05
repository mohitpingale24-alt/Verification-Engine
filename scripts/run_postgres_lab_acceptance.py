#!/usr/bin/env python3
"""Mac acceptance runner for the CloudSentinel-X 3.0 Phase A Postgres lab.

Run on Mohit's Mac from the ERI project root with the project venv:

    .venv/bin/python scripts/run_postgres_lab_acceptance.py

Docker must be running (the Docker path is the qualified path on the Mac).
Each check prints PASS / FAIL / SKIP and the runner exits 0 only when
every check passes. Use --check for a dry run that validates the runner
itself without starting any container or cluster:

    .venv/bin/python scripts/run_postgres_lab_acceptance.py --check

Use --backend local to qualify the Postgres logic against a disposable
local PostgreSQL instance instead of Docker (the path used in the VM
replica, where Docker is absent). The local path qualifies the SQL,
validation and scenario logic; it does NOT qualify the Docker container
lifecycle, and the evidence scope field says so.

Expected duration on the Mac with Docker: roughly 5-10 minutes (each
scenario starts fresh disposable Postgres containers).
"""
import argparse
import glob
import json
import os
import sys
import tempfile
import traceback
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.lab.interface import SCENARIOS, SCENARIO_OUTCOMES  # noqa: E402
from backend.app.lab.postgres_adapter import (  # noqa: E402
    PostgresPayments, PostgresUnsupported, docker_available)
from backend.app.lab.workflow import run_exercise, run_lab  # noqa: E402
from backend.app.worker import Cancelled  # noqa: E402


def _http(url, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


class Runner:
    def __init__(self, backend):
        self.backend = backend
        self.results = []

    def record(self, name, status, detail=""):
        self.results.append((name, status, detail))
        print("[%s] %s%s" % (status, name, (" -- " + detail) if detail else ""))

    def run(self, name, func):
        try:
            detail = func()
            self.record(name, "PASS", detail or "")
            return True
        except Exception as exc:  # noqa: BLE001 - acceptance runner reports, not raises
            self.record(name, "FAIL", "%s: %s" % (type(exc).__name__, exc))
            if os.environ.get("CSX_ACCEPTANCE_TRACEBACK"):
                traceback.print_exc()
            return False

    def summary(self):
        failed = [r for r in self.results if r[1] == "FAIL"]
        skipped = [r for r in self.results if r[1] == "SKIP"]
        print("\n%d passed, %d failed, %d skipped"
              % (len(self.results) - len(failed) - len(skipped), len(failed), len(skipped)))
        return 1 if failed else 0


def check_lifecycle(runner):
    def _check():
        with PostgresPayments(True, backend=runner.backend) as adapter:
            adapter.backup()
            discovery = adapter.discover()
            assert discovery["adapter"] == "postgres_payments_v1"
            assert discovery["backup_write_blocked"] is True
            assert discovery["backup_valid"] is True
            assert adapter.observe()["app_service"]["healthy"] is True
            assert adapter.inject("delete_workload") == "executed"
            assert adapter.inject("delete_backup") == "denied"
            containment = adapter.contain()
            assert containment["passed"] is True
            assert containment["reconnect_denied"] is True
            adapter.restore()
            assert adapter.validate()["passed"] is True
            assert adapter.observe()["app_service"]["healthy"] is True
            assert adapter.verify_backup_integrity()["passed"] is True
        assert adapter.cleanup_record["removed"] is True
        return "protected lifecycle + app healthy after restore"
    return runner.run("lifecycle (protected backup)", _check)


def check_app(runner):
    def _check():
        with PostgresPayments(True, backend=runner.backend) as adapter:
            adapter.backup()
            adapter.discover()
            status, body = _http(adapter.app_url + "/login", method="POST",
                                 body={"username": adapter.demo_user,
                                       "password": adapter.demo_password})
            assert status == 200 and body["token"] == adapter.demo_token
            status, _ = _http(adapter.app_url + "/login", method="POST",
                              body={"username": "demo", "password": "wrong"})
            assert status == 401
            status, body = _http(adapter.app_url + "/orders", token=adapter.demo_token)
            assert status == 200 and [o["id"] for o in body["orders"]] == [1, 2]
            status, created = _http(adapter.app_url + "/orders", method="POST",
                                    body={"customer": "customer-c", "amount_cents": 500},
                                    token=adapter.demo_token)
            assert status == 201
            status, body = _http(adapter.app_url + "/orders", token=adapter.demo_token)
            assert body["total_cents"] == 4500
            adapter.inject("delete_workload")
            adapter.inject("delete_backup")
            adapter.contain()
            adapter.restore()
            status, body = _http(adapter.app_url + "/orders", token=adapter.demo_token)
            assert status == 200 and [o["id"] for o in body["orders"]] == [1, 2]
        return "login + orders + POST order + orders after restore"
    return runner.run("reference app (auth, orders, restore)", _check)


def check_scenario(runner, scenario):
    def _check():
        if scenario == "deadline_exceeded":
            bundle = run_lab(False, adapter="postgres", backend=runner.backend,
                             scenario=scenario, deadline_seconds=0.001)
            runs = bundle["report"]["runs"]
            assert bundle["independent_check"]["status"] == "verified"
            assert runs[0]["outcome"] == "deadline_exceeded"
            return "recorded as deadline_exceeded, not passed"
        if scenario == "interrupted_recovery":
            pattern = os.path.join(tempfile.gettempdir(), "csx-pg-exercise-*")
            before = set(glob.glob(pattern))

            def progress(percent, operation):
                if operation == "authorize_restore":
                    raise Cancelled("cancelled by acceptance run")

            try:
                run_exercise(True, progress=progress, adapter="postgres",
                             backend=runner.backend, scenario="data_deletion")
            except Cancelled:
                pass
            else:
                raise AssertionError("cancellation did not propagate")
            assert set(glob.glob(pattern)) == before
            return "cancelled mid-restore; no partial restore left behind"
        bundle = run_lab(True, adapter="postgres", backend=runner.backend,
                         scenario=scenario)
        assert bundle["independent_check"]["status"] == "verified"
        outcomes = [r["outcome"] for r in bundle["report"]["runs"]]
        expected = [SCENARIO_OUTCOMES[scenario][False], SCENARIO_OUTCOMES[scenario][True]]
        assert outcomes == expected, "got %s, expected %s" % (outcomes, expected)
        return "baseline=%s protected=%s" % (outcomes[0], outcomes[1])
    return runner.run("scenario: " + scenario, _check)


def check_dry_run():
    """Validate the runner itself without Docker or any cluster."""
    from backend.app.lab.postgres_adapter import _DOCKER_COMMANDS
    from backend.app.lab.adapter import make_adapter
    assert set(SCENARIOS) == {
        "data_deletion", "app_unavailable", "backup_unavailable",
        "compromised_app_identity", "recovery_identity_unavailable",
        "backup_integrity_failure", "shared_dependency_failure",
        "wrong_business_data", "deadline_exceeded", "interrupted_recovery"}
    assert set(SCENARIO_OUTCOMES) == set(SCENARIOS) - {"interrupted_recovery"}
    for name in ("sqlite", "postgres"):
        assert make_adapter(name, True) is not None
    assert _DOCKER_COMMANDS >= {"info", "network", "run", "exec", "rm", "build",
                                "stop", "inspect"}
    assert callable(PostgresPayments)
    print("CHECK OK: runner self-validation passed")
    print("  scenarios: %d defined, outcomes table covers %d"
          % (len(SCENARIOS), len(SCENARIO_OUTCOMES)))
    print("  docker available in this environment: %s" % docker_available())
    if not docker_available():
        print("  NOTE: docker is absent here, so the Docker path is NOT qualified")
        print("  by this dry run. Run the full acceptance on the Mac with Docker,")
        print("  or pass --backend local to qualify the Postgres logic only.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="dry run: validate the runner without Docker")
    parser.add_argument("--backend", choices=("docker", "local"), default="docker",
                        help="runtime backend (default: docker)")
    parser.add_argument("--scenarios", nargs="*", default=None,
                        help="only run these scenarios (default: all)")
    args = parser.parse_args(argv)
    if args.check:
        return check_dry_run()
    runner = Runner(args.backend)
    if args.backend == "docker" and not docker_available():
        print("FAIL: docker is not available; the Docker path cannot be qualified here.")
        print("Start Docker and re-run, or use --backend local to qualify the")
        print("Postgres logic against a disposable local instance instead.")
        return 2
    check_lifecycle(runner)
    check_app(runner)
    scenarios = args.scenarios or list(SCENARIOS)
    for scenario in scenarios:
        if scenario not in SCENARIOS:
            runner.record("scenario: " + scenario, "FAIL", "unknown scenario id")
            continue
        check_scenario(runner, scenario)
    return runner.summary()


if __name__ == "__main__":
    sys.exit(main())
