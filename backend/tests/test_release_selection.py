from datetime import datetime, timedelta, timezone
from hashlib import sha256
from backend.app.engine.release_selection import evaluate_pairs


def test_independent_pin_schema_and_freshness_gate():
    now = datetime.now(timezone.utc)
    digest = sha256(b'approved').hexdigest()
    pin = dict(sha256=digest, schemas=[2], migrations=['m2'], components=['payments'])
    good = dict(id='current', artifact=b'approved')
    tampered = dict(id='changed', artifact=b'changed', sha256=sha256(b'changed').hexdigest())
    point = dict(id='rp', schema=2, migration='m2', integrity=True, authorized=True,
                 infrastructure_ready=True, restore_seconds=2, created_at=now)
    evidence = dict(collected_at=now, covered_components=['payments'], source='fixture',
                    version='1', blocking=False)
    def run():
        return evaluate_pairs([good, tampered], [point], pins={'current':pin,'changed':pin},
            advisories={digest:evidence}, now=now, max_advisory_age=timedelta(days=1), deadline_seconds=3)
    assert run()['selected']['release'] == 'current'
    assert run()['pairs'][1]['requirements']['artifact'] == 'failed'
    point['migration'] = 'm3'
    assert run()['status'] == 'no_eligible_path'
    point['migration'] = 'm2'
    evidence['collected_at'] -= timedelta(days=2)
    assert run()['status'] == 'inconclusive'
