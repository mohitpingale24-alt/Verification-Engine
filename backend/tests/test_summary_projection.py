from copy import deepcopy
from sqlalchemy import event, select
from backend.app.database import Analysis, Job
from backend.tests.test_evidence_monitoring_core import store, saved_inputs, submit
from backend.app.evidence_monitoring import queue_due_monitors
from backend.app.main import analysis_view, job_view


def test_summary_queries_omit_large_saved_inputs_but_details_still_load(store):
    engine, factory, origin = store
    submit(store)
    jobs = queue_due_monitors(factory, now=origin.timestamp())
    assert jobs
    statements = []
    def record(conn, cursor, statement, params, context, many):
        statements.append(statement)
    event.listen(engine, 'before_cursor_execute', record)
    try:
        with factory() as db:
            analysis = db.scalar(select(Analysis))
            assert 'contract_snapshot' not in analysis.__dict__
            assert 'bounds' not in analysis.__dict__
            assert 'coverage' not in analysis.__dict__
            summary = analysis_view(analysis)
            assert summary['id'] == 'analysis'
            assert len(statements) == 1
            job = db.scalar(select(Job).where(Job.id == jobs[0]))
            assert 'params' not in job.__dict__
            assert job_view(job)['analysis_id'] == 'analysis'
            assert 'params' not in job.__dict__
            assert len(statements) == 2
            assert 'contract_snapshot' not in statements[0]
            assert ', jobs.params,' not in statements[1]
            assert job.params['analysis_id'] == 'analysis'
            assert analysis_view(analysis, detail=True)['contract_snapshot']
    finally:
        event.remove(engine, 'before_cursor_execute', record)
