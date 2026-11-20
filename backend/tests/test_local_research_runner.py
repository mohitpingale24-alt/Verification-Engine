"""A failed or incomplete validator must never become passing evidence."""
import json
import os

import pytest

from scripts.run_local_research import execute, run


def execute_source(tmp_path, source, timeout=3):
    script=tmp_path/'validator.py'
    script.write_text(source)
    return execute(script, tmp_path/'report.json', tmp_path/'run.log', timeout, dict(os.environ))


def test_success_requires_a_retained_object_report(tmp_path):
    result=execute_source(tmp_path, 'import sys,json\nfrom pathlib import Path\nPath(sys.argv[2]).write_text(json.dumps({"summary":{"cases":2}}))\n')
    assert result['status']=='passed' and result['summary']=={'cases':2}
    assert len(result['report_sha256'])==64


@pytest.mark.parametrize('source', [
    'raise SystemExit(1)',
    'pass',
    'import sys\nfrom pathlib import Path\nPath(sys.argv[2]).write_text("not-json")',
    'import sys\nfrom pathlib import Path\nPath(sys.argv[2]).write_text("[]")',
    'import sys,json\nfrom pathlib import Path\nPath(sys.argv[2]).write_text(json.dumps({"status":"failed"}))',
    'import sys,json\nfrom pathlib import Path\nPath(sys.argv[2]).write_text(json.dumps({"status":"running"}))',
])
def test_failure_missing_or_malformed_report_never_passes(tmp_path, source):
    assert execute_source(tmp_path, source)['status']=='failed'


def test_timeout_never_passes(tmp_path):
    assert execute_source(tmp_path, 'import time\ntime.sleep(10)', timeout=0.1)['status']=='timeout'


def test_python_socket_access_is_blocked_before_connection(tmp_path):
    result=execute_source(tmp_path, 'import socket\nsocket.socket().connect(("127.0.0.1",1))')
    assert result['status']=='failed'
    assert 'Network operation blocked by local research runner: socket.connect' in (tmp_path/'run.log').read_text()


def test_existing_evidence_directory_is_never_replaced(tmp_path):
    original=tmp_path/'manifest.json'
    original.write_text('{"prior_evidence":true}')
    with pytest.raises(FileExistsError):
        run(tmp_path, ('atomic-reference',), 3)
    assert json.loads(original.read_text())=={'prior_evidence':True}
