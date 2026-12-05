"""Opt-in qualification against an explicitly provisioned disposable Mac database."""
import json
import os
from pathlib import Path

import psycopg

from backend.tests.gate_helpers import approve_pg_destination, make_source, sign_in, sync_and_drain, workspace


def test_authenticated_postgresql_and_docker_discovery(workspace):
    client, app, _, _ = workspace
    secret = Path(os.environ["ERI_QA_PG_PASSWORD_FILE"]).read_text().strip()
    port = int(os.environ["ERI_QA_PG_PORT"])
    dsn = f"postgresql://eri_probe:{secret}@127.0.0.1:{port}/postgres"
    with psycopg.connect(dsn) as connection:
        assert connection.execute("SELECT current_user").fetchone()[0] == "eri_probe"
        connection.execute("CREATE TABLE IF NOT EXISTS observed_payment (id integer PRIMARY KEY)")
    sign_in(client)
    destination = approve_pg_destination(client, "127.0.0.1", port)
    source = make_source(client, "postgres_db", "Disposable Mac PostgreSQL", dsn=dsn)
    tested = client.post(f"/api/data-sources/{source['id']}/test")
    assert tested.status_code == 200
    assert tested.json()["status"] == "ok"
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded"
    resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
    assert any(r["details"].get("table") == "observed_payment" or r["name"] == "observed_payment" for r in resources)
    assert secret not in json.dumps(resources)
    container = make_source(client, "container_env", "Mac Docker")
    docker = sync_and_drain(client, app, container["id"])
    assert docker["status"] == "succeeded" and docker["discovered"] > 0, docker
    print(json.dumps({"destination":destination["id"],"postgres_resource_count":len(resources),
                      "docker_discovered":docker["discovered"],"postgres_run":run["id"],"docker_run":docker["id"]}))
