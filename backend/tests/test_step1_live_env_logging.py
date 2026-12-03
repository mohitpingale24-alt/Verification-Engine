"""Step 1 (d) — V2: live-env tick failures must be logged (LOW).

The _Runner._loop daemon thread used to swallow every exception from
_tick_once() with a bare `except Exception: continue` — a persistently
failing tick spun forever with no log line, no metric, no alert, and
the monitor looked alive while doing nothing. The fix logs each
failure with traceback (logger.exception) and keeps the loop alive.

Log growth is bounded in practice: one log record per failed tick,
and ticks are 10s apart (TICK_SECONDS), so a permanently failing
monitor emits ~6 records/minute — no cap needed.
"""
import logging
import time

from backend.app.data_collection import live_env


def test_failing_tick_is_logged_and_loop_continues(monkeypatch, caplog):
    calls = []

    def flaky_tick(factory, settings):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom: tick failed")
        return None

    monkeypatch.setattr(live_env, "_tick_once", flaky_tick)
    monkeypatch.setattr(live_env, "TICK_SECONDS", 0.05)
    runner = live_env._Runner(factory=None, settings=None)
    with caplog.at_level(logging.ERROR, logger="backend.app.data_collection.live_env"):
        runner.start()
        deadline = time.time() + 5
        while len(calls) < 3 and time.time() < deadline:
            time.sleep(0.05)
        runner.stop()
    assert len(calls) >= 3, "loop did not continue after the failing tick"
    failures = [r for r in caplog.records if "live-env tick failed" in r.message]
    assert len(failures) >= 1, "failing tick produced no log record"
    assert failures[0].exc_info is not None, "log record carries no traceback"
    assert "boom: tick failed" in caplog.text


def test_repeated_tick_failures_each_produce_a_log_record(monkeypatch, caplog):
    monkeypatch.setattr(live_env, "_tick_once",
                        lambda factory, settings: (_ for _ in ()).throw(RuntimeError("always broken")))
    monkeypatch.setattr(live_env, "TICK_SECONDS", 0.05)
    runner = live_env._Runner(factory=None, settings=None)
    with caplog.at_level(logging.ERROR, logger="backend.app.data_collection.live_env"):
        runner.start()
        time.sleep(0.35)
        runner.stop()
    failures = [r for r in caplog.records if "live-env tick failed" in r.message]
    assert len(failures) >= 2, "each failing tick must be logged, not just the first"
