"""Zone transfer admission: ACL, TSIG, zone policy and IXFR serials.

An authoritative server admits AXFR and IXFR requests through four gates, in
this fixed order:

1. zone  - the requested zone must be one the server serves;
2. acl   - the client address must match an allow rule (longest prefix wins,
           a same-prefix conflict resolves to deny, no match defaults deny);
3. tsig  - the request must carry a signature whose key is registered, whose
           algorithm is allowed and whose HMAC-SHA256 digest matches;
4. serial - an IXFR serial must not exceed the served serial (equal means
           already up to date and yields an empty stream, smaller replays the
           tail two changes).

A failure at any gate stops the pipeline: the served serial is not rewritten,
nothing is cached, and neither the transfer nor the record counter moves;
only the refusal counter is incremented. A request that clears every gate is
streamed, the served serial and transfer counters are committed, and the
result is cached under a key that includes the client address so replays from
the same client are served from the cache while different clients never share
one.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
from collections.abc import Mapping

LOCAL_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-_")
MAX_LABEL = 63


def _fail(reason):
    return {"ok": False, "reason": reason, "records": [], "digest": None, "cached": False}


def normalize_zone(value):
    """Fold a zone name into its canonical lower case, dot free form.

    The name is folded to lower case first, then the trailing root dot is
    removed. Every label must be 1..63 characters long and drawn from the
    local character set (lower-case letters, digits, ``-`` and ``_``).
    """
    if not isinstance(value, str) or not value:
        raise ValueError("zone must be a name")
    name = value.strip().lower()
    if name.endswith("."):
        name = name[:-1]
    if not name or ".." in name or name.startswith("."):
        raise ValueError("zone must be a well formed name")
    for label in name.split("."):
        if not label:
            raise ValueError("zone must not carry empty labels")
        if len(label) > MAX_LABEL:
            raise ValueError("zone label is too long")
        if any(char not in LOCAL_CHARS for char in label):
            raise ValueError("zone label has characters outside the local set")
    return name


def parse_request(value):
    """Parse one transfer request into its canonical form."""
    if not isinstance(value, Mapping):
        raise ValueError("request must be a mapping")
    zone = normalize_zone(value.get("zone"))
    kind = value.get("kind", "AXFR")
    if not isinstance(kind, str):
        raise ValueError("kind must be a transfer type")
    kind = kind.upper()
    if kind not in ("AXFR", "IXFR"):
        raise ValueError("kind must be AXFR or IXFR")
    client = value.get("client")
    try:
        address = ipaddress.ip_address(str(client))
    except ValueError as exc:
        raise ValueError("client must be an address") from exc
    serial = value.get("serial")
    if kind == "IXFR":
        if isinstance(serial, bool) or not isinstance(serial, int) or serial < 0:
            raise ValueError("an IXFR request needs a serial")
    else:
        serial = None
    tsig = value.get("tsig")
    if tsig is not None:
        if not isinstance(tsig, Mapping):
            raise ValueError("tsig must be a mapping")
        name = tsig.get("key")
        mac = tsig.get("mac")
        if not isinstance(name, str) or not name:
            raise ValueError("tsig needs a key name")
        if not isinstance(mac, str) or len(mac) != 64:
            raise ValueError("tsig mac must be a full hmac-sha256 digest")
        if any(char not in "0123456789abcdefABCDEF" for char in mac):
            raise ValueError("tsig mac must be hexadecimal")
        tsig = {"key": name, "mac": mac}
    return {
        "zone": zone,
        "kind": kind,
        "client": str(address),
        "serial": serial,
        "tsig": tsig,
    }


def _mac(request, secret):
    """HMAC-SHA256 over the four canonical segments joined by ``|``.

    Segments are the normalized zone, the upper-case transfer type, the
    serial (``-`` for AXFR which has none) and the canonical client address.
    The digest is returned as full lower-case hexadecimal.
    """
    serial = request.get("serial")
    text = "|".join(
        (
            request["zone"],
            request["kind"],
            "-" if serial is None else str(serial),
            request["client"],
        )
    )
    return hmac.new(
        str(secret).encode("utf-8"), text.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def match_acl(client, acl):
    """Return the action of the matching access-control rule.

    The most specific (longest prefix) matching rule wins. When multiple
    rules share the winning prefix length, a conflict between allow and deny
    resolves to deny. A client that matches no rule is denied by default.
    """
    if not isinstance(acl, (list, tuple)):
        raise ValueError("acl must be a sequence")
    try:
        address = ipaddress.ip_address(str(client))
    except ValueError as exc:
        raise ValueError("client must be an address") from exc
    best_prefix = -1
    winning_actions = []
    for rule in acl:
        if not isinstance(rule, Mapping):
            raise ValueError("acl rule must be a mapping")
        verdict = rule.get("action", "deny")
        if verdict not in ("allow", "deny"):
            raise ValueError("acl action must be allow or deny")
        try:
            network = ipaddress.ip_network(str(rule.get("cidr")), strict=False)
        except ValueError as exc:
            raise ValueError("acl cidr is invalid") from exc
        if network.version != address.version or address not in network:
            continue
        if network.prefixlen > best_prefix:
            best_prefix = network.prefixlen
            winning_actions = [verdict]
        elif network.prefixlen == best_prefix:
            winning_actions.append(verdict)
    if not winning_actions:
        return "deny"
    return "deny" if "deny" in winning_actions else "allow"


def check_tsig(request, policy):
    """Check the transaction signature against the configured key ring.

    The four rejection classes are kept distinct: no signature (``unsigned``),
    unknown key (``key``), algorithm not in the allowed set (``algorithm``)
    and digest mismatch (``mac``). Digests are compared as lower-case bytes,
    so hexadecimal case differences do not fail the comparison.
    """
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    keys = policy.get("keys", {})
    algorithms = policy.get("algorithms", ("hmac-sha256",))
    if not isinstance(keys, Mapping):
        raise ValueError("policy keys must be a mapping")
    if not isinstance(algorithms, (list, tuple)):
        raise ValueError("policy algorithms must be a sequence")
    tsig = request.get("tsig")
    if tsig is None:
        return {"ok": False, "reason": "unsigned", "key": None}
    if not isinstance(tsig, Mapping):
        raise ValueError("tsig must be a mapping")
    name = tsig.get("key")
    if not isinstance(name, str) or name not in keys:
        return {"ok": False, "reason": "key", "key": None}
    entry = keys[name]
    if not isinstance(entry, Mapping):
        raise ValueError("key entry must be a mapping")
    if entry.get("algorithm", "hmac-sha256") not in algorithms:
        return {"ok": False, "reason": "algorithm", "key": name}
    mac = tsig.get("mac")
    if not isinstance(mac, str) or len(mac) != 64:
        return {"ok": False, "reason": "mac", "key": name}
    expected = _mac(request, entry.get("secret", ""))
    if not hmac.compare_digest(mac.lower().encode("ascii"), expected.lower().encode("ascii")):
        return {"ok": False, "reason": "mac", "key": name}
    return {"ok": True, "reason": None, "key": name}


def plan_transfer(request, policy, state):
    """Run the four admission gates and size the transfer plan.

    Gate order is zone -> access control -> signature -> sequence; an
    earlier gate's failure is returned without evaluating later gates.
    """
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    zones = policy.get("zones", ())
    if not isinstance(zones, (list, tuple)) or not zones:
        raise ValueError("policy needs zones")
    # Gate 1: the zone must be served by this server.
    allowed = {normalize_zone(zone) for zone in zones}
    if request["zone"] not in allowed:
        return {"ok": False, "reason": "zone", "count": 0, "mode": "AXFR", "uptodate": False}
    # Gate 2: access control. Most specific rule wins; same-prefix conflicts
    # and unmatched clients default to deny.
    if match_acl(request["client"], policy.get("acl", ())) != "allow":
        return {"ok": False, "reason": "acl", "count": 0, "mode": "AXFR", "uptodate": False}
    # Gate 3: transaction signature.
    verdict = check_tsig(request, policy)
    if not verdict["ok"]:
        return {"ok": False, "reason": verdict["reason"], "count": 0, "mode": "AXFR", "uptodate": False}
    rows = policy.get("rows", ())
    if not isinstance(rows, (list, tuple)):
        raise ValueError("policy rows must be a sequence")
    limit = policy.get("max_records", 8)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_records must be a positive integer")
    # The row ceiling rejects only when the count is strictly above it;
    # exactly the limit is allowed.
    if len(rows) > limit:
        return {"ok": False, "reason": "size", "count": 0, "mode": "AXFR", "uptodate": False}
    served = state.get("served", {})
    if not isinstance(served, Mapping):
        raise ValueError("state served table is malformed")
    mode = request["kind"]
    # Gate 4: IXFR serial walk. A serial ahead of the served one is refused;
    # the current serial means already up to date (empty stream); an older
    # serial replays the tail two changes.
    if mode == "IXFR":
        current = served.get(request["zone"], policy.get("serial", 0))
        if request["serial"] > current:
            return {"ok": False, "reason": "serial", "count": 0, "mode": mode, "uptodate": False}
        if request["serial"] == current:
            return {"ok": True, "reason": None, "count": 0, "mode": mode, "uptodate": True}
        return {"ok": True, "reason": None, "count": 2, "mode": mode, "uptodate": False}
    return {"ok": True, "reason": None, "count": len(rows), "mode": mode, "uptodate": False}


def digest_stream(records):
    """Fold the transferred records into a stable stream digest."""
    if not isinstance(records, (list, tuple)):
        raise ValueError("records must be a sequence")
    text = "\n".join(str(record) for record in records)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def zone_status(state, zone):
    """Report the served serial and the counters for one zone."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    name = normalize_zone(zone)
    served = state.get("served", {})
    stats = state.get("stats", {})
    if not isinstance(served, Mapping) or not isinstance(stats, Mapping):
        raise ValueError("session tables are malformed")
    return {
        "zone": name,
        "serial": served.get(name),
        "transfers": int(stats.get("transfers", 0)),
        "refused": int(stats.get("refused", 0)),
        "records": int(stats.get("records", 0)),
    }


def _cache_key(parsed):
    serial = parsed["serial"]
    serial_segment = "-" if serial is None else str(serial)
    return "|".join((parsed["zone"], parsed["kind"], serial_segment, parsed["client"]))


def transfer(request, policy, state):
    """Run the transfer gates and stream the zone for a single client."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    served = state.setdefault("served", {})
    cache = state.setdefault("cache", {})
    stats = state.setdefault("stats", {})
    if not isinstance(served, dict) or not isinstance(cache, dict) or not isinstance(stats, dict):
        raise ValueError("session tables are malformed")
    for counter in ("transfers", "refused", "records"):
        stats.setdefault(counter, 0)
    try:
        parsed = parse_request(request)
    except ValueError:
        # Malformed requests never reach a gate; they count only as refusals.
        stats["refused"] += 1
        return _fail("request")
    key = _cache_key(parsed)
    if key in cache:
        # Replay of the same request from the same client: serve the cached
        # stream and flag it. Counters and the served serial are not touched.
        result = dict(cache[key])
        result["records"] = list(result.get("records", []))
        result["cached"] = True
        return result
    plan = plan_transfer(parsed, policy, state)
    if not plan["ok"]:
        # A refused request commits nothing: no served-serial rewrite, no cache
        # write, no transfer/record counts — only the refusal tally rises.
        stats["refused"] += 1
        return _fail(plan["reason"])
    rows = [str(row) for row in policy.get("rows", ())]
    if plan["uptodate"]:
        records = []
    elif plan["mode"] == "IXFR":
        records = rows[-2:]
    else:
        records = list(rows)
    digest = digest_stream(records)
    served[parsed["zone"]] = int(policy.get("serial", 0))
    stats["transfers"] += 1
    stats["records"] += len(records)
    result = {
        "ok": True,
        "reason": None,
        "records": records,
        "digest": digest,
        "cached": False,
    }
    cache[key] = dict(result)
    return result
