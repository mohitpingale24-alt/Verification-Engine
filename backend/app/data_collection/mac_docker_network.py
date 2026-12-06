"""Read only one explicitly selected internal Docker Desktop bridge network."""

from ipaddress import ip_interface
import json
from pathlib import Path
import re
import shutil

from .adapters import _check_cancel, _run

_ID = re.compile(r"[a-f0-9]{64}")
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
_MAX_ENDPOINTS = 64
_FORMAT = (
    '{"id":{{json .ID}},"name":{{json .Name}},"internal":{{json .Internal}},'
    '"scope":{{json .Scope}},"driver":{{json .Driver}},"containers":{{json .Containers}}}'
)


class DockerNetworkError(ValueError):
    """The selected network could not be safely observed."""


def _address(value, version):
    if value == "":
        return None
    if not isinstance(value, str) or len(value) > 50:
        raise DockerNetworkError("Invalid Docker attachment address")
    try:
        address = ip_interface(value)
    except ValueError:
        raise DockerNetworkError("Invalid Docker attachment address") from None
    if address.version != version or "/" not in value:
        raise DockerNetworkError("Invalid Docker attachment address")
    return str(address)


def inspect_internal_network(network_id, *, on_cancel=None):
    if not isinstance(network_id, str) or not _ID.fullmatch(network_id):
        raise DockerNetworkError("A full Docker network ID is required")
    _check_cancel(on_cancel)
    docker = shutil.which("docker")
    if docker is None:
        raise DockerNetworkError("Docker CLI is not available")
    socket = Path.home() / ".docker" / "run" / "docker.sock"
    if not socket.is_socket():
        raise DockerNetworkError("Local Docker Desktop socket is unavailable")
    output, _, _ = _run(
        [docker, "--host", f"unix://{socket}", "network", "inspect", "--format", _FORMAT, network_id],
        timeout=5, env={"DOCKER_HOST": "", "DOCKER_CONTEXT": "", "DOCKER_TLS_VERIFY": "", "DOCKER_CERT_PATH": ""},
    )
    _check_cancel(on_cancel)
    if output is None:
        raise DockerNetworkError("Local Docker Desktop could not inspect the selected network")
    try:
        data = json.loads(output)
    except (ValueError, RecursionError):
        raise DockerNetworkError("Invalid Docker network metadata") from None
    if not isinstance(data, dict) or data.get("id") != network_id:
        raise DockerNetworkError("Docker returned an unexpected network identity")
    if data.get("internal") is not True or data.get("scope") != "local" or data.get("driver") != "bridge":
        raise DockerNetworkError("Select an internal local bridge network")
    name = data.get("name")
    raw_endpoints = data.get("containers")
    if not isinstance(name, str) or not _NAME.fullmatch(name) or not isinstance(raw_endpoints, dict):
        raise DockerNetworkError("Invalid Docker network metadata")
    if len(raw_endpoints) > _MAX_ENDPOINTS:
        raise DockerNetworkError("Docker network exceeds the attachment limit")
    endpoints = []
    for container_id, metadata in sorted(raw_endpoints.items()):
        _check_cancel(on_cancel)
        if not _ID.fullmatch(container_id) or not isinstance(metadata, dict):
            raise DockerNetworkError("Invalid Docker attachment metadata")
        container_name = metadata.get("Name")
        if not isinstance(container_name, str) or not _NAME.fullmatch(container_name):
            raise DockerNetworkError("Invalid Docker attachment name")
        endpoints.append({
            "container_id": container_id, "name": container_name,
            "ipv4": _address(metadata.get("IPv4Address"), 4),
            "ipv6": _address(metadata.get("IPv6Address"), 6),
        })
    return {"id": network_id, "name": name}, endpoints
