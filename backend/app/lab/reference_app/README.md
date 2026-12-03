# Reference application (lab fixture)

Minimal payments service for the Postgres lab workload: `GET /health`,
`POST /login`, `GET /orders`. It reads through a read-only database role
and cannot write.

## Demo-only credentials

The login user (`DEMO_USER`/`DEMO_PASSWORD`, defaults `demo` /
`demo-only`) and the bearer token (`DEMO_TOKEN`) are static demo
credentials. They exist so the lab can prove a real login and a real
authenticated read after a restore. They must never guard real data, never
leave the disposable lab network, and never be reused outside this fixture.
The lab adapter overrides the token with a fresh random value per run.

## Running it

The lab adapter starts it: in a Docker container on the lab's private
network for the Docker backend, or as a local subprocess for the local
Postgres qualification backend. It binds loopback only (`127.0.0.1`) and
takes all database settings from the environment (`PGHOST`, `PGPORT`,
`PGDATABASE`, `PGUSER`, `PGPASSWORD`, `APP_PORT`).
