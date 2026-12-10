"""Isolate bounded verification from native solvers and reap expired work."""

from math import isfinite
import multiprocessing
from pathlib import Path
import pickle
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore
from time import monotonic


_IO_LIMIT = 32 * 1024 * 1024
_POLL_SECONDS = 0.05
_REAP_GRACE_SECONDS = 0.25


class VerificationLimit(RuntimeError):
    """No completed result was admitted from the isolated verifier."""


class _LimitedWriter:
    def __init__(self, stream):
        self.stream = stream
        self.remaining = _IO_LIMIT

    def write(self, data):
        if len(data) > self.remaining:
            raise VerificationLimit("verification transfer limit")
        self.remaining -= len(data)
        return self.stream.write(data)


def _entry(operation, request_path, result_path, private_args):
    """Both private files are produced by trusted local code."""
    with open(request_path, "rb") as source:
        args, deadline = pickle.load(source)
    if monotonic() >= deadline:
        return
    result = operation(*private_args, *args, deadline=deadline)
    with open(result_path, "wb") as destination:
        pickle.dump(result, _LimitedWriter(destination), protocol=pickle.HIGHEST_PROTOCOL)


def run_with_deadline(operation, args, *, timeout_seconds, checkpoint=None, private_args=()):
    """Return only a completed result received before the monotonic deadline.

    Child computation is isolated from the caller and the native solver is
    terminated at expiry. OS scheduling and bounded process reaping can add
    latency to an unknown result. The optional parent callback may raise to
    cancel work and runs before admission and between short waits. Small
    trusted configuration values in private_args travel on the spawn
    channel, without being written to a transfer file.
    """
    if (type(timeout_seconds) not in (int, float)
            or not isfinite(timeout_seconds) or not 0 < timeout_seconds <= 300):
        raise VerificationLimit("invalid verification budget")
    deadline = monotonic() + timeout_seconds
    if checkpoint is not None:
        checkpoint()

    with TemporaryDirectory(prefix="csx-verifier-") as scratch:
        request = Path(scratch) / "request"
        result = Path(scratch) / "result"
        with request.open("wb") as destination:
            pickle.dump((args, deadline), _LimitedWriter(destination), protocol=pickle.HIGHEST_PROTOCOL)
        if monotonic() >= deadline:
            raise VerificationLimit("verification deadline")

        process = multiprocessing.get_context("spawn").Process(
            target=_entry, args=(operation, request, result, private_args), daemon=True,
        )
        try:
            process.start()
        except (OSError, RuntimeError) as exc:
            process.close()
            raise VerificationLimit("verification child could not start") from exc
        try:
            while True:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise VerificationLimit("verification deadline")
                process.join(timeout=min(_POLL_SECONDS, remaining))
                if checkpoint is not None:
                    checkpoint()
                if not process.is_alive():
                    break
            if monotonic() >= deadline:
                raise VerificationLimit("verification deadline")
            if process.exitcode != 0 or not result.is_file():
                raise VerificationLimit("verification child did not complete")
            if result.stat().st_size > _IO_LIMIT:
                raise VerificationLimit("verification transfer limit")
            with result.open("rb") as source:
                value = pickle.load(source)
            if checkpoint is not None:
                checkpoint()
            if monotonic() >= deadline:
                raise VerificationLimit("verification deadline")
            return value
        finally:
            if process.is_alive():
                process.kill()
                process.join(timeout=_REAP_GRACE_SECONDS)
            if not process.is_alive():
                process.close()


_preview_slots = BoundedSemaphore(2)


def _preview_compute(body, *, deadline):
    from .policy_synthesis import SynthesisError, synthesize_stage1

    try:
        return None, synthesize_stage1(
            body["graph"], body["findings"], body["plan_sets"], body["controls"],
            trusted_principals=set(body["trusted_principals"] or ()) or None,
            deadline_seconds=max(0.001, deadline - monotonic()))
    except SynthesisError as exc:
        return str(exc), None


def run_policy_preview(body, *, timeout_seconds):
    if not _preview_slots.acquire(blocking=False):
        raise VerificationLimit("verification capacity reached")
    try:
        return run_with_deadline(_preview_compute, (body,), timeout_seconds=timeout_seconds)
    finally:
        _preview_slots.release()
