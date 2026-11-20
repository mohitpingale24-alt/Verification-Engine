"""Exercise a uniquely named local Compose stack; never use a normal workspace."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import statistics
import subprocess
import sys
import time

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.validation.joint_recovery import _joint_fixture
from backend.validation.reporting import source_manifest


def run(output, image, seconds, keep):
    output.mkdir(parents=True, exist_ok=False)
    private = output / "private"
    private.mkdir(mode=0o700)
    project = "csx-qualification-" + secrets.token_hex(4)
    override = private / "override.yml"
    override.write_text("services:\n" + "".join(f"  {service}:\n    image: {image}\n" +
        ('    ports: !override ["127.0.0.1:18070:8020"]\n' if service == "api" else "") for service in ("api", "worker", "migrate")))
    env = dict(os.environ, CSX_SECRET=secrets.token_hex(32), POSTGRES_PASSWORD=secrets.token_hex(24),
               CSX_CLOUD_ACCESS_ENABLED="false", CSX_ALLOWED_ORIGINS="http://127.0.0.1:18070", CSX_SECURE_COOKIES="false")
    command = ["docker", "compose", "-p", project, "-f", str(ROOT/"compose.yml"), "-f", str(override)]
    log = (output / "compose.log").open("w")
    report = {"status": "running", "project": project, "url": "http://127.0.0.1:18070", "image": image,
              "scope": "Generated local Docker/PostgreSQL/network workload; not hosted or real-workload qualification", "checks": {}}
    (private / "environment.json").write_text(json.dumps({k: env[k] for k in ("CSX_SECRET", "POSTGRES_PASSWORD", "CSX_CLOUD_ACCESS_ENABLED", "CSX_ALLOWED_ORIGINS", "CSX_SECURE_COOKIES")}))
    (private / "environment.json").chmod(0o600)

    def compose(*args, capture=False, data=None):
        return subprocess.run(command + list(args), env=env, cwd=ROOT, check=True, input=data,
            stdout=subprocess.PIPE if capture else log, stderr=log, timeout=180).stdout

    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")

    def healthy(client):
        until = time.monotonic() + 90
        while time.monotonic() < until:
            try:
                if client.get("/api/health").status_code == 200: return
            except httpx.HTTPError: pass
            time.sleep(.5)
        raise RuntimeError("API health deadline exceeded")

    def check(value, name):
        report["checks"][name] = bool(value)
        save()
        if not value: raise RuntimeError(name)

    try:
        compose("config", "--quiet")
        compose("up", "-d", "--no-build")
        with httpx.Client(base_url=report["url"], headers={"Origin": report["url"]}, timeout=15) as owner:
            healthy(owner)
            check(owner.get("/api/overview").status_code == 401, "unauthenticated_denied")
            response = owner.post("/api/auth/setup", json={"name": "Qualification operator", "email": "owner@qualification.test", "password": "Qualification owner test 2026!"})
            check(response.status_code == 201, "owner_setup")
            owner.headers["X-CSRF-Token"] = response.json()["csrf_token"]
            snapshot, contract, bounds = _joint_fixture(2)
            bounds.update(max_states=200000, timeout_seconds=30, strategy_certificate=True)
            for item in snapshot["resources"] + snapshot["principals"]: item["name"] = "Generated qualification input"
            response = owner.post("/api/inventories/import", json={"name": "Generated qualification inventory", "payload": snapshot})
            check(response.status_code == 201, "inventory_import")
            contract["snapshot_id"] = response.json()["id"]
            response = owner.post("/api/contracts", json=contract)
            check(response.status_code == 201, "contract_persistence")
            contract_id = response.json()["id"]
            response = owner.post("/api/team", json={"name": "Qualification reviewer", "email": "reviewer@qualification.test", "password": "Qualification reviewer test 2026!", "role": "reviewer"})
            check(response.status_code == 201, "reviewer_creation")
            with httpx.Client(base_url=report["url"], headers={"Origin": report["url"]}) as reviewer:
                login = reviewer.post("/api/auth/login", json={"email": "reviewer@qualification.test", "password": "Qualification reviewer test 2026!"})
                check(login.status_code == 200, "reviewer_login")
                reviewer.headers["X-CSRF-Token"] = login.json()["csrf_token"]
                check(reviewer.get("/api/inventories").status_code == 200 and reviewer.post("/api/contracts", json=contract).status_code == 403, "reviewer_read_only")
            compose("stop", "worker")
            queued = owner.post("/api/jobs/analyze", json={"contract_id": contract_id, "bounds": bounds})
            check(queued.status_code in (200, 202), "queued_while_worker_stopped")
            job_id = queued.json()["id"]
            compose("restart", "api")
            healthy(owner)
            check(owner.get("/api/contracts").status_code == 200, "session_and_persistence_after_api_restart")
            check(owner.get(f"/api/jobs/{job_id}").json()["status"] == "queued", "queued_work_survives_restart")
            compose("start", "worker")
            until = time.monotonic() + 90
            while time.monotonic() < until:
                status = owner.get(f"/api/jobs/{job_id}").json()["status"]
                if status in ("succeeded", "failed", "cancelled"): break
                time.sleep(.5)
            check(status == "succeeded", "durable_worker_recovery")
            cookies = dict(owner.cookies)
            deadline = time.monotonic() + seconds
            def reader(index):
                values, errors = [], []
                paths = ("/api/overview", "/api/inventories?limit=50", "/api/contracts?limit=50", "/api/jobs?limit=50")
                with httpx.Client(base_url=report["url"], cookies=cookies, timeout=15) as client:
                    while time.monotonic() < deadline:
                        start = time.perf_counter()
                        try:
                            reply = client.get(paths[len(values) % len(paths)])
                            if reply.status_code != 200: errors.append(reply.status_code)
                        except httpx.HTTPError as error: errors.append(type(error).__name__)
                        values.append((time.perf_counter()-start)*1000)
                        time.sleep(.02)
                return values, errors
            with ThreadPoolExecutor(max_workers=4) as pool: samples = list(pool.map(reader, range(4)))
            latency = sorted(v for row, _ in samples for v in row)
            errors = [e for _, row in samples for e in row]
            report["load"] = {"seconds": seconds, "clients": 4, "requests": len(latency), "requests_per_second": len(latency)/seconds,
                "errors": errors, "p50_ms": statistics.median(latency), "p95_ms": latency[int(.95*(len(latency)-1))], "maximum_ms": max(latency),
                "acceptance": "No HTTP failures; p95 below the pre-existing 500 ms local workspace target; generated bounded run only"}
            check(not errors and report["load"]["p95_ms"] < 500, "bounded_network_load")
            report["container_stats"] = json.loads(subprocess.check_output(["docker", "stats", "--no-stream", "--format", "{{json .}}", compose("ps", "-q", "api", capture=True).decode().strip()], env=env))
            dump = compose("exec", "-T", "database", "pg_dump", "-U", "sentinel", "-Fc", "cloudsentinel", capture=True)
            (private/"workspace.dump").write_bytes(dump)
            (private/"workspace.dump").chmod(0o600)
            compose("exec", "-T", "database", "createdb", "-U", "sentinel", "qualification_restored")
            compose("exec", "-T", "database", "pg_restore", "-U", "sentinel", "-d", "qualification_restored", data=dump)
            query = "SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM inventories),(SELECT count(*) FROM contracts),(SELECT count(*) FROM jobs),(SELECT version_num FROM alembic_version);"
            original = compose("exec", "-T", "database", "psql", "-U", "sentinel", "-d", "cloudsentinel", "-Atc", query, capture=True)
            restored = compose("exec", "-T", "database", "psql", "-U", "sentinel", "-d", "qualification_restored", "-Atc", query, capture=True)
            check(original == restored, "postgres_native_dump_restore_counts_and_revision")
            report["restored_counts_and_revision"] = restored.decode().strip()
            report["dump_sha256"] = hashlib.sha256(dump).hexdigest()
        report["status"] = "passed"
    except Exception as error:
        report.update(status="failed", error_type=type(error).__name__, error=str(error))
        raise
    finally:
        report["source_manifest"] = source_manifest(["scripts/qualify_local_runtime.py", "compose.yml", "Dockerfile", "backend/app/main.py", "backend/app/database.py", "backend/app/worker.py"])
        report["kept_running_for_browser_acceptance"] = keep
        save()
        if not keep: compose("down", "--volumes")
        log.close()
    return report


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir", required=True, type=Path)
    p.add_argument("--image", required=True)
    p.add_argument("--seconds", type=int, default=120)
    p.add_argument("--keep", action="store_true")
    args=p.parse_args()
    if not 30 <= args.seconds <= 600: p.error("Use 30–600 seconds for bounded local qualification")
    run(args.output_dir.resolve(), args.image, args.seconds, args.keep)
