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
HEX = frozenset("0123456789abcdef")
MAX_BLOB = 256
MAX_INTERFACES = 4
MAX_ENDPOINTS = 2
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


def _byte(value):
    if not isinstance(value, str) or len(value) != 2:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return int(value, 16)


def _count(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(ERROR)
    return value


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
    """Walk one descriptor chain of length-prefixed records."""
    if not isinstance(blob, str) or not blob.isascii():
        raise ValueError(ERROR)
    if not blob or len(blob) > MAX_BLOB or len(blob) % 2:
        raise ValueError(ERROR)
    if any(char not in HEX for char in blob):
        raise ValueError(ERROR)
    size = len(blob) // 2
    offset = 0
    chain = []
    while offset < size:
        if size - offset < 2:
            raise ValueError(ERROR)
        length = int(blob[offset * 2 : offset * 2 + 2], 16)
        if length < 2:
            raise ValueError(ERROR)
        if length > size - offset + 1:
            raise ValueError(ERROR)
        kind = blob[offset * 2 + 2 : offset * 2 + 4]
        if not isinstance(kind, str):
            raise ValueError(ERROR)
        body = blob[(offset + 2) * 2 : (offset + length) * 2]
        chain.append({"type": kind, "size": length, "body": body})
        offset += length
    return chain


def parse_config(config):
    """Fold one configuration with its interfaces and endpoints."""
    if not isinstance(config, dict) or set(config) != CONFIG_FIELDS:
        raise ValueError(ERROR)
    value = _hex(config["configuration"], 2)
    if not isinstance(config["interfaces"], (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(config["interfaces"]) <= MAX_INTERFACES:
        raise ValueError(ERROR)
    interfaces = []
    endpoints = 0
    for position, item in enumerate(config["interfaces"]):
        if not isinstance(item, dict) or set(item) != INTERFACE_FIELDS:
            raise ValueError(ERROR)
        number = _hex(item["number"], 2)
        if len(number) != 2:
            raise ValueError(ERROR)
        class_code = item["class_code"]
        if class_code not in CLASSES:
            raise ValueError(ERROR)
        if not isinstance(item["endpoints"], (list, tuple)):
            raise ValueError(ERROR)
        if len(item["endpoints"]) > MAX_ENDPOINTS:
            raise ValueError(ERROR)
        folded = []
        for raw in item["endpoints"]:
            if not isinstance(raw, dict) or set(raw) != ENDPOINT_FIELDS:
                raise ValueError(ERROR)
            address = _hex(raw["address"], 2)
            transfer = raw["transfer"]
            if transfer not in TRANSFERS:
                raise ValueError(ERROR)
            low = int(address, 16) & 0x0F
            if transfer == "control":
                if low != 0:
                    raise ValueError(ERROR)
            else:
                if not 1 <= low <= 15:
                    raise ValueError(ERROR)
            packet = _count(raw["packet"], 8, 4096)
            if packet < 0:
                raise ValueError(ERROR)
            interval = _count(raw["interval"], 0, 255)
            if transfer in ("bulk", "control"):
                if interval < 0:
                    raise ValueError(ERROR)
            elif transfer == "isochronous":
                if not 1 <= interval <= 16:
                    raise ValueError(ERROR)
            else:
                if not 1 <= interval <= 255:
                    raise ValueError(ERROR)
            folded.append(
                {
                    "address": address,
                    "transfer": transfer,
                    "packet": packet,
                    "interval": interval,
                }
            )
        endpoints += len(folded)
        interfaces.append(
            {"number": number, "class_code": class_code, "endpoints": folded}
        )
    return {
        "configuration": value,
        "interfaces": interfaces,
        "endpoints": endpoints,
    }


def canonical(config):
    """Join the interface table in wire order."""
    folded = parse_config(config)
    parts = []
    for interface in folded["interfaces"]:
        parts.append("iface:%s:%s" % (interface["number"], interface["class_code"]))
        for endpoint in interface["endpoints"]:
            parts.append(
                "endpoint:%s:%s:%s"
                % (
                    endpoint["address"],
                    endpoint["transfer"],
                    endpoint["packet"],
                )
            )
    return "|".join(parts)


def digest(config):
    """Fold the configuration into the class binding octets."""
    folded = parse_config(config)
    material = "|".join(("usb-class", canonical(config)))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "configuration": "",
        "interfaces": 1,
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
    try:
        chain = parse_descriptor(request["blob"])
        kinds = [item["type"] for item in chain]
        if kinds[0] != "01":
            raise ValueError(ERROR)
        if kinds.count("02") != 1:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("descriptor", "descriptor_invalid")
    try:
        folded = parse_config(request["config"])
        kinds = [item["type"] for item in chain]
        if kinds.count("04") != len(folded["interfaces"]):
            raise ValueError(ERROR)
        if kinds.count("05") != folded["endpoints"]:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("configuration", "configuration_invalid")
    try:
        if policy == "strict":
            for interface in folded["interfaces"]:
                if interface["class_code"] == "00":
                    raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("interface", "interface_invalid")
    try:
        if policy == "strict":
            for interface in folded["interfaces"]:
                if not interface["endpoints"]:
                    raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("endpoint", "endpoint_invalid")
    try:
        expected = digest(request["config"])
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