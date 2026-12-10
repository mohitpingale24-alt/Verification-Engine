"""Read-only observations of listening TCP sockets on explicitly selected Mac processes."""

from ipaddress import ip_address
from itertools import islice
from sys import platform
from typing import Iterable

from .adapters import _check_cancel, _run


MAX_PIDS = 16
MAX_LISTENERS = 256
MAC_LSOF = "/usr/sbin/lsof"


class ListenerCollectionError(ValueError):
    """The operating-system observation could not be completed."""


def _endpoint(value: str) -> tuple[str, int, str]:
    address, separator, port = value.rpartition(":")
    if not separator or not port.isascii() or not port.isdecimal() or len(port) > 5:
        raise ListenerCollectionError("Unexpected listening TCP endpoint")
    number = int(port)
    if not 1 <= number <= 65_535:
        raise ListenerCollectionError("Unexpected listening TCP port")
    if address == "*":
        return address, number, "wildcard"
    try:
        parsed = ip_address(address.removeprefix("[").removesuffix("]"))
    except ValueError:
        raise ListenerCollectionError("Unexpected listening TCP address") from None
    if parsed.is_unspecified:
        binding = "wildcard"
    elif parsed.is_loopback:
        binding = "loopback"
    else:
        binding = "specific"
    return str(parsed), number, binding


def _parse_listeners(output: str, allowed_pids: set[int]) -> list[dict]:
    listeners = {}
    pid = None
    file_seen = False
    for line in output.splitlines():
        field, value = line[:1], line[1:]
        if field == "p":
            if not value.isascii() or not value.isdecimal() or len(value) > 10:
                raise ListenerCollectionError("Unexpected process identifier")
            pid = int(value)
            if pid not in allowed_pids:
                raise ListenerCollectionError("Listener output contains an unselected process")
            file_seen = False
        elif field == "f":
            file_seen = True
        elif field == "n":
            if pid is None or not file_seen:
                raise ListenerCollectionError("Listener output is missing process or socket attribution")
            address, port, binding = _endpoint(value)
            listeners[(pid, address, port)] = {
                "pid": pid, "address": address, "port": port, "protocol": "tcp", "binding": binding,
            }
            if len(listeners) > MAX_LISTENERS:
                raise ListenerCollectionError("Listener observation exceeds the socket limit")
    return [listeners[key] for key in sorted(listeners)]


def collect_mac_listeners(pids: Iterable[int], *, on_cancel=None) -> dict:
    """Inspect OS socket metadata. The caller supplies the authorized PID set."""
    selected = tuple(islice(pids, MAX_PIDS + 1))
    if not selected or len(selected) > MAX_PIDS or any(
        type(pid) is not int or not 1 <= pid <= 2**31 - 1 for pid in selected
    ):
        raise ListenerCollectionError("Select between one and sixteen valid process IDs")
    if platform != "darwin":
        raise ListenerCollectionError("Mac listener collection requires macOS")
    allowed = set(selected)
    _check_cancel(on_cancel)
    output, _, _ = _run([
        MAC_LSOF, "-nP", "-a", "-p", ",".join(map(str, sorted(allowed))),
        "-iTCP", "-sTCP:LISTEN", "-Fpfn",
    ], timeout=5)
    _check_cancel(on_cancel)
    if not output:
        # A nonzero lsof result can also indicate no visible matching sockets.
        # It cannot establish that an inspected service is absent.
        raise ListenerCollectionError("Could not establish listener evidence for the selected processes")
    listeners = _parse_listeners(output, allowed)
    return {
        "scope": "mac_selected_process_listeners",
        "source": "system_lsof",
        "selected_pids": sorted(allowed),
        "pids_without_observed_listeners": sorted(allowed - {row["pid"] for row in listeners}),
        "listeners": listeners,
    }
