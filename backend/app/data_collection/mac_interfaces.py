"""Bounded macOS interface observations. No packets are sent."""

from ipaddress import IPv4Address, IPv4Network, ip_interface
import re

MAX_INTERFACES = 128
MAX_ADDRESSES = 128
# Darwin interface names are bounded by IFNAMSIZ (16 bytes including the
# NUL), so a real name is at most 15 characters (en0, bridge100, stf0).
# The header regex alone would accept an arbitrarily long name and only
# fail later, fail-closed, at the 2048-char Resource.id cap.
MAX_INTERFACE_NAME_LENGTH = 15
_INTERFACE = re.compile(r"([A-Za-z0-9]+):\s+flags=[0-9a-fA-F]+<([^>]*)>")
_IPV4_MASK = re.compile(r"0x[0-9a-fA-F]{8}")


class InterfaceEvidenceError(ValueError):
    """The interface inventory is unavailable or incomplete."""


def parse_interfaces(output):
    """Keep interface flags and IP prefixes. Ignore link-layer identifiers."""
    interfaces = {}
    current = None
    total = 0
    for line in output.splitlines():
        if line and not line[0].isspace():
            header = _INTERFACE.match(line)
            if header is None:
                raise InterfaceEvidenceError("Unrecognized interface header")
            name, flag_data = header.groups()
            if len(name) > MAX_INTERFACE_NAME_LENGTH:
                raise InterfaceEvidenceError("Interface name exceeds its length limit")
            if name in interfaces or len(interfaces) >= MAX_INTERFACES:
                raise InterfaceEvidenceError("Duplicate interface or interface count exceeds limit")
            flags = set(flag_data.split(","))
            current = {"name": name, "up": "UP" in flags, "loopback": "LOOPBACK" in flags,
                       "prefixes": set()}
            interfaces[name] = current
            continue
        parts = line.split()
        if not parts or parts[0] not in ("inet", "inet6"):
            continue
        total += 1
        if current is None or total > MAX_ADDRESSES:
            raise InterfaceEvidenceError("Missing interface attribution or address count exceeds limit")
        try:
            family, address, tag, raw_prefix = parts[:4]
            if family == "inet":
                if tag != "netmask" or not _IPV4_MASK.fullmatch(raw_prefix):
                    raise ValueError
                mask = IPv4Network((0, str(IPv4Address(int(raw_prefix, 16))))).prefixlen
                version = 4
            else:
                if tag != "prefixlen" or not raw_prefix.isascii() or not raw_prefix.isdecimal():
                    raise ValueError
                mask = int(raw_prefix)
                version = 6
            if "%" in address:
                address, _, scope = address.partition("%")
                if version != 6 or scope != current["name"]:
                    raise ValueError
            interface = ip_interface(f"{address}/{mask}")
            if interface.version != version:
                raise ValueError
        except ValueError:
            raise InterfaceEvidenceError("Invalid interface address or prefix") from None
        current["prefixes"].add(str(interface))
    if not interfaces:
        raise InterfaceEvidenceError("No interface observations are available")
    return [{**record, "prefixes": sorted(record["prefixes"])}
            for _, record in sorted(interfaces.items())]
