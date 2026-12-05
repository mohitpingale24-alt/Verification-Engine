#!/bin/bash
set -eu
tmp=$(mktemp -d /tmp/eri-dec05-authpg.XXXXXXXX)
export ERI_QA_PG_PORT=$(.venv/bin/python -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
export ERI_QA_PG_PASSWORD_FILE="$tmp/password"
umask 077
openssl rand -hex 24 > "$ERI_QA_PG_PASSWORD_FILE"
initdb --auth=scram-sha-256 --username=eri_probe --pwfile="$ERI_QA_PG_PASSWORD_FILE" -D "$tmp/data" > "$tmp/init.log"
pg_ctl -D "$tmp/data" -o "-p $ERI_QA_PG_PORT -h 127.0.0.1 -k $tmp" -l "$tmp/server.log" -w start
trap 'pg_ctl -D "$tmp/data" -m fast -w stop' EXIT
.venv/bin/python -m pytest -q -s artifacts/validation/dec05/test_live_adapters.py
