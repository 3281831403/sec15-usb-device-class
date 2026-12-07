"""USB device class: descriptor chains, interface tables and class binding."""

from __future__ import annotations

import hashlib

__all__ = (
    "CLASSES",
    "POLICIES",
    "STAGES",
    "TRANSFERS",
    "canonical",
    "digest",
    "parse_config",
    "parse_descriptor",
    "profile",
    "run_enumerate",
)

ERROR = "invalid usb class layout"
STAGES = ("descriptor", "configuration", "interface", "endpoint", "binding")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
TRANSFERS = ("bulk", "control", "interrupt", "isochronous")
CLASSES = ("03", "08", "09", "ff")
DESCRIPTOR_TYPES = ("01", "02", "04", "05", "24")
VENDOR_CLASS = "ff"
HEX = frozenset("0123456789abcdef")
MAX_BLOB = 256
MAX_INTERFACES = 4
MAX_ENDPOINTS = 2
MIN_PACKET = 8
MAX_PACKET = 1024
MAX_ISO_INTERVAL = 16
MAX_INTERRUPT_INTERVAL = 255
CONFIG_FIELDS = frozenset({"configuration", "interfaces"})
INTERFACE_FIELDS = frozenset({"number", "class_code", "endpoints"})
ENDPOINT_FIELDS = frozenset({"address", "transfer", "packet", "interval"})
REQUEST_FIELDS = frozenset({"blob", "config", "binding"})


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _is_power_of_two(value):
    return value > 0 and (value & (value - 1)) == 0


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the descriptor budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "transfers": list(TRANSFERS),
        "classes": list(CLASSES),
        "descriptor_types": list(DESCRIPTOR_TYPES),
        "max_interfaces": MAX_INTERFACES,
    }


def parse_descriptor(blob):
    """Walk one descriptor chain of length-prefixed records.

    The chain is lowercase hex of at most 256 characters with even length.
    Every record starts with a one-byte length (which includes the length
    byte itself), the length is at least two and the whole record must fit
    inside the bytes that remain.  The record type must be one of the five
    supported descriptor kinds and the walk has to consume the whole chain.
    """
    if not isinstance(blob, str) or not blob:
        raise ValueError(ERROR)
    if len(blob) > MAX_BLOB or len(blob) % 2:
        raise ValueError(ERROR)
    if any(char not in HEX for char in blob):
        raise ValueError(ERROR)

    size = len(blob) // 2
    offset = 0
    chain = []
    while offset < size:
        # The length byte and the type byte must both be present.
        if size - offset < 2:
            raise ValueError(ERROR)
        length = int(blob[offset * 2 : offset * 2 + 2], 16)
        if length < 2:
            raise ValueError(ERROR)
        # The complete record (length byte included) must stay in the chain.
        if length > size - offset:
            raise ValueError(ERROR)
        kind = blob[offset * 2 + 2 : offset * 2 + 4]
        if kind not in DESCRIPTOR_TYPES:
            raise ValueError(ERROR)
        body = blob[(offset + 2) * 2 : (offset + length) * 2]
        chain.append({"type": kind, "size": length, "body": body})
        offset += length

    if offset != size:
        raise ValueError(ERROR)
    return chain


def parse_config(config):
    """Fold one configuration with its interfaces and endpoints."""
    if not isinstance(config, dict) or set(config) != CONFIG_FIELDS:
        raise ValueError(ERROR)
    value = _hex(config["configuration"], 2)
    interfaces_raw = config["interfaces"]
    if not isinstance(interfaces_raw, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(interfaces_raw) <= MAX_INTERFACES:
        raise ValueError(ERROR)

    interfaces = []
    endpoints = 0
    for position, item in enumerate(interfaces_raw):
        if not isinstance(item, dict) or set(item) != INTERFACE_FIELDS:
            raise ValueError(ERROR)
        number = _hex(item["number"], 2)
        # Interface numbering is positional: the first interface is "00",
        # the second "01", and so on.
        if int(number, 16) != position:
            raise ValueError(ERROR)
        class_code = item["class_code"]
        if class_code not in CLASSES:
            raise ValueError(ERROR)
        endpoints_raw = item["endpoints"]
        if not isinstance(endpoints_raw, (list, tuple)):
            raise ValueError(ERROR)
        if len(endpoints_raw) > MAX_ENDPOINTS:
            raise ValueError(ERROR)

        folded_endpoints = []
        for raw in endpoints_raw:
            if not isinstance(raw, dict) or set(raw) != ENDPOINT_FIELDS:
                raise ValueError(ERROR)
            address = _hex(raw["address"], 2)
            transfer = raw["transfer"]
            if transfer not in TRANSFERS:
                raise ValueError(ERROR)

            low_nibble = int(address, 16) & 0x0F
            if transfer == "control":
                # Control endpoints use endpoint number zero.
                if low_nibble != 0:
                    raise ValueError(ERROR)
            else:
                # Non-control endpoints must carry a real endpoint number.
                if not 1 <= low_nibble <= 15:
                    raise ValueError(ERROR)

            packet = _count(raw["packet"], MIN_PACKET, MAX_PACKET)
            if not _is_power_of_two(packet):
                raise ValueError(ERROR)

            interval = _count(raw["interval"], 0, MAX_INTERRUPT_INTERVAL)
            if transfer in ("bulk", "control"):
                if interval != 0:
                    raise ValueError(ERROR)
            elif transfer == "isochronous":
                if not 1 <= interval <= MAX_ISO_INTERVAL:
                    raise ValueError(ERROR)
            else:  # interrupt
                if not 1 <= interval <= MAX_INTERRUPT_INTERVAL:
                    raise ValueError(ERROR)

            folded_endpoints.append(
                {
                    "address": address,
                    "transfer": transfer,
                    "packet": packet,
                    "interval": interval,
                }
            )

        endpoints += len(folded_endpoints)
        interfaces.append(
            {
                "number": number,
                "class_code": class_code,
                "endpoints": folded_endpoints,
            }
        )

    return {
        "configuration": value,
        "interfaces": interfaces,
        "endpoints": endpoints,
    }


def _canonical_folded(folded):
    """Render a folded table as the pipe-joined canonical wire string."""
    parts = []
    for interface in folded["interfaces"]:
        parts.append(
            "iface:%s:%s" % (interface["number"], interface["class_code"])
        )
        for endpoint in interface["endpoints"]:
            parts.append(
                "endpoint:%s:%s:%s:%s"
                % (
                    endpoint["address"],
                    endpoint["transfer"],
                    endpoint["packet"],
                    endpoint["interval"],
                )
            )
    return "|".join(parts)


def canonical(config):
    """Join the interface table in wire order."""
    return _canonical_folded(parse_config(config))


def _digest_folded(folded):
    """Hash the class binding material for a folded configuration."""
    material = "|".join(
        ("usb-class", folded["configuration"], _canonical_folded(folded))
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def digest(config):
    """Fold the configuration into the class binding octets."""
    return _digest_folded(parse_config(config))


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "configuration": "",
        "interfaces": 0,
        "endpoints": 0,
        "token": "",
        "confirmed": False,
    }


def run_enumerate(request, policy=DEFAULT_POLICY):
    """Walk descriptor, configuration, interface, endpoint and binding."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)

    # Stage 1 - descriptor chain: first record is the device and the chain
    # carries exactly one configuration record.
    try:
        chain = parse_descriptor(request["blob"])
        kinds = [item["type"] for item in chain]
        if not kinds or kinds[0] != "01":
            raise ValueError(ERROR)
        if kinds.count("02") != 1:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("descriptor", "descriptor_invalid")

    # Stage 2 - configuration table: the descriptor counts must agree with
    # the interface and endpoint counts declared by the table.
    try:
        folded = parse_config(request["config"])
        if kinds.count("04") != len(folded["interfaces"]):
            raise ValueError(ERROR)
        if kinds.count("05") != folded["endpoints"]:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("configuration", "configuration_invalid")

    # Stage 3 - interface policy: strict mode refuses vendor-specific class.
    if policy == "strict":
        for interface in folded["interfaces"]:
            if interface["class_code"] == VENDOR_CLASS:
                return _reject("interface", "interface_invalid")

    # Stage 4 - endpoint policy: strict mode requires every interface to
    # expose at least one endpoint.
    if policy == "strict":
        for interface in folded["interfaces"]:
            if not interface["endpoints"]:
                return _reject("endpoint", "endpoint_invalid")

    # Stage 5 - binding: the supplied credential must match the digest of
    # the prefix, configuration value and canonical normalization.
    try:
        expected = _digest_folded(folded)
        if _hex(request["binding"], 64) != expected:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("binding", "binding_mismatch")

    return {
        "state": "bound",
        "stage": "binding",
        "reason": "",
        "stages": list(STAGES),
        "configuration": folded["configuration"],
        "interfaces": len(folded["interfaces"]),
        "endpoints": folded["endpoints"],
        "token": expected,
        "confirmed": True,
    }
