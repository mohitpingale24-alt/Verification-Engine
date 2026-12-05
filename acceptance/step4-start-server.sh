#!/bin/bash
# Start the Step 4 screenshot server (fresh seeded DB, port 8044).
cd /home/hatch/workspace/eri_data_collection/dev || exit 1
export TMPDIR=$PWD/acceptance/step4-work/tmp
export CSX_DATA_DIR=$PWD/acceptance/step4-work/data
export CSX_ALLOWED_ORIGINS=http://127.0.0.1:8044,http://localhost:8044
export CSX_PORT=8044
exec .venv/bin/python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8044 --no-server-header
