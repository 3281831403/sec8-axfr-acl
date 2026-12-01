"""Public smoke tests for zone transfer admission."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from axfracl import (
    check_tsig,
    digest_stream,
    match_acl,
    normalize_zone,
    parse_request,
    transfer,
)

SECRET = "s3cret"


def mac_of(zone, kind, serial, client, secret=SECRET):
    text = "|".join((zone, kind, "-" if serial is None else str(serial), client))
    return hmac.new(secret.encode(), text.encode(), hashlib.sha256).hexdigest()


def policy(**overrides):
    value = {
        "zones": ["example.test"],
        "serial": 2026111901,
        "rows": ["a A 192.0.2.1", "b A 192.0.2.2", "c A 192.0.2.3"],
        "max_records": 8,
        "keys": {
            "k1": {"secret": SECRET, "algorithm": "hmac-sha256"},
            "k2": {"secret": "legacy", "algorithm": "hmac-md5"},
        },
        "algorithms": ["hmac-sha256"],
        "acl": [
            {"cidr": "10.0.0.0/8", "action": "allow"},
            {"cidr": "10.1.0.0/16", "action": "deny"},
            {"cidr": "192.0.2.0/24", "action": "allow"},
        ],
    }
    value.update(overrides)
    return value


def request(zone="example.test", kind="AXFR", serial=None, client="192.0.2.10"):
    canonical = zone.lower().rstrip(".")
    kind = kind.upper()
    mac = mac_of(canonical, kind, serial, client)
    return {
        "zone": zone,
        "kind": kind,
        "serial": serial,
        "client": client,
        "tsig": {"key": "k1", "mac": mac},
    }


def test_zone_names_are_normalised():
    parsed = parse_request({"zone": "Example.Test.", "client": "192.0.2.10"})
    assert parsed["zone"] == "example.test"
    assert parsed["kind"] == "AXFR"
    for bad in ("", ".example.test", "bad..name", "bad name"):
        with pytest.raises(ValueError):
            normalize_zone(bad)


def test_acl_prefers_the_most_specific_rule():
    acl = policy()["acl"]
    assert match_acl("10.1.2.3", acl) == "deny"
    assert match_acl("10.2.0.1", acl) == "allow"
    assert match_acl("203.0.113.9", acl) == "deny"


def test_acl_ties_resolve_to_deny():
    tied = [
        {"cidr": "198.51.100.0/24", "action": "allow"},
        {"cidr": "198.51.100.0/24", "action": "deny"},
    ]
    assert match_acl("198.51.100.7", tied) == "deny"
    assert match_acl("198.51.100.7", list(reversed(tied))) == "deny"


def test_tsig_mac_compare_ignores_case():
    request_ok = request()
    request_ok["tsig"]["mac"] = request_ok["tsig"]["mac"].upper()
    parsed = parse_request(request_ok)
    assert check_tsig(parsed, policy())["ok"] is True
    parsed["tsig"]["mac"] = "ab" * 32
    assert check_tsig(parsed, policy())["reason"] == "mac"


def test_ixfr_at_current_serial_is_up_to_date():
    state = {}
    result = transfer(request(kind="IXFR", serial=2026111901), policy(), state)
    assert result["ok"] is True
    assert result["records"] == []
    assert result["digest"] == digest_stream([])
    assert state["stats"] == {"transfers": 1, "refused": 0, "records": 0}