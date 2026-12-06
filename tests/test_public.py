"""Public smoke tests for the USB device class exercise."""

from __future__ import annotations

import hashlib

import pytest

from usbclass import (
    STAGES,
    canonical,
    digest,
    parse_config,
    parse_descriptor,
    profile,
    run_enumerate,
)


def record(kind, body):
    length = 2 + len(body) // 2
    return "%02x" % length + kind + body


DEVICE = record("01", "00" * 16)
CONFIG_DESC = record("02", "20" * 7)
IFACE = record("04", "00" * 8)
ENDPOINT = record("05", "00" * 6)


def endpoint(address="81", transfer="interrupt", packet=64, interval=8):
    return {
        "address": address,
        "transfer": transfer,
        "packet": packet,
        "interval": interval,
    }


def interface(number="00", class_code="03", endpoints=None):
    return {
        "number": number,
        "class_code": class_code,
        "endpoints": [endpoint()] if endpoints is None else endpoints,
    }


def config(interfaces=None, value="01"):
    return {
        "configuration": value,
        "interfaces": [interface()] if interfaces is None else interfaces,
    }


def expected_canonical(parts):
    return "|".join(parts)


def test_profile_and_descriptor_chain():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["descriptor_types"] == ["01", "02", "04", "05", "24"]
    blob = DEVICE + CONFIG_DESC + IFACE + ENDPOINT
    chain = parse_descriptor(blob)
    assert [item["type"] for item in chain] == ["01", "02", "04", "05"]
    assert chain[0]["size"] == 18
    with pytest.raises(ValueError):
        parse_descriptor("00" + "01")
    with pytest.raises(ValueError):
        parse_descriptor(record("01", "00" * 16)[:-2])
    with pytest.raises(ValueError):
        parse_descriptor(record("07", "00"))


def test_configuration_table_rules():
    folded = parse_config(config())
    assert len(folded["interfaces"]) == 1 and folded["endpoints"] == 1
    with pytest.raises(ValueError):
        parse_config(config(interfaces=[interface("01")]))
    with pytest.raises(ValueError):
        parse_config(config(interfaces=[interface(endpoints=[endpoint(packet=100)])]))
    with pytest.raises(ValueError):
        parse_config(
            config(interfaces=[interface(endpoints=[endpoint(transfer="bulk", interval=4)])])
        )
    with pytest.raises(ValueError):
        parse_config(config(value="1"))


def test_canonical_and_digest():
    body = expected_canonical(["iface:00:03", "endpoint:81:interrupt:64:8"])
    assert canonical(config()) == body
    material = "|".join(("usb-class", "01", body))
    assert digest(config()) == hashlib.sha256(material.encode("ascii")).hexdigest()
    other = config(interfaces=[interface(endpoints=[endpoint(interval=4)])])
    assert digest(other) != digest(config())


def test_strict_class_policy():
    vendor = config(interfaces=[interface(class_code="ff")])
    blob = DEVICE + CONFIG_DESC + IFACE + ENDPOINT
    out = run_enumerate({"blob": blob, "config": vendor, "binding": digest(vendor)})
    assert out["stage"] == "interface" and out["state"] == "rejected"
    assert out["interfaces"] == 0 and out["configuration"] == ""
    relaxed = run_enumerate(
        {"blob": blob, "config": vendor, "binding": digest(vendor)}, "relaxed"
    )
    assert relaxed["state"] == "bound"


def test_enumeration_binds_the_table():
    payload = config()
    blob = DEVICE + CONFIG_DESC + IFACE + ENDPOINT
    out = run_enumerate({"blob": blob, "config": payload, "binding": digest(payload)})
    assert out["state"] == "bound" and out["confirmed"] is True
    assert out["configuration"] == "01" and out["interfaces"] == 1
    assert out["endpoints"] == 1 and out["stages"] == list(STAGES)
    material = "|".join(
        ("usb-class", "01", "iface:00:03|endpoint:81:interrupt:64:8")
    )
    assert out["token"] == hashlib.sha256(material.encode("ascii")).hexdigest()