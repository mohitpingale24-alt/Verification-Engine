import multiprocessing
from pathlib import Path
import threading
from time import monotonic, sleep

import pytest

from app.verification_deadline import VerificationLimit, run_with_deadline


def _record_result(value, *, deadline):
    return value, monotonic() < deadline


def _wait_without_checking_deadline(marker, *, deadline):
    Path(marker).touch()
    sleep(20)


def test_returns_only_completed_results():
    assert run_with_deadline(_record_result, (42,), timeout_seconds=5) == (42, True)


def test_kills_work_that_does_not_cooperate(tmp_path):
    marker = tmp_path / "started"
    before = set(multiprocessing.active_children())
    started = monotonic()
    with pytest.raises(VerificationLimit, match="deadline"):
        run_with_deadline(_wait_without_checking_deadline, (marker,), timeout_seconds=1.5)
    assert marker.exists()
    assert monotonic() - started < 3.0
    assert set(multiprocessing.active_children()) <= before


def test_cancellation_reaps_child_and_allows_next_run(tmp_path):
    marker = tmp_path / "started"
    before = set(multiprocessing.active_children())

    class Cancelled(Exception):
        pass

    def checkpoint():
        if marker.exists():
            raise Cancelled

    with pytest.raises(Cancelled):
        run_with_deadline(_wait_without_checking_deadline, (marker,), timeout_seconds=5,
                          checkpoint=checkpoint)
    assert set(multiprocessing.active_children()) <= before
    assert run_with_deadline(_record_result, (0,), timeout_seconds=5) == (0, True)


def test_parallel_calls_return_independent_results():
    results = {}

    def verify(value):
        results[value] = run_with_deadline(_record_result, (value,), timeout_seconds=5)

    threads = [threading.Thread(target=verify, args=(value,)) for value in (1, 2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=8)
    assert results == {1: (1, True), 2: (2, True)}
