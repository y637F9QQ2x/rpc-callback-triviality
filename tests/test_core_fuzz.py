"""Randomized robustness checks: the core raises only ParseError and the verdict invariants hold."""

from __future__ import annotations

import os
import random
import time

import json

from rpc_callback_triviality.core.attributes import MAX_ATTRIBUTE_READS, MAX_CALLEES, attribute_reads, classify_operand
from rpc_callback_triviality.core.classify import MAX_BRANCHES, MAX_FLAGS, MAX_REGISTRATIONS, classify, parse_registration
from rpc_callback_triviality.core.errors import ParseError
from rpc_callback_triviality.core.model import CLASSES, NO_CALLBACK
from rpc_callback_triviality.core.report import rpc_callback_triviality, to_dict
from rpc_callback_triviality.core.returns import MAX_RETURNS, MAX_STATUS_BITS, MAX_VALUES, normalize_return_site

ITERATIONS = 2500
VALID_VERDICTS = set(CLASSES) | {NO_CALLBACK}

#: Status values, including worst-case strings: a long hex string (slips past the decimal digit
#: guard, must hit the magnitude cap), separator-corrupting numeric strings, and over-cap integers.
_STATUS = [0, 5, 1722, -1, "RPC_S_OK", "ok", "0x5", "nope", 1.5, True, None,
           "0x" + "f" * 4000, "1-000", "1 000", "-5", "0o777", "0b1010",
           1 << (MAX_STATUS_BITS + 4), -(1 << (MAX_STATUS_BITS + 4)), 0xC0000022]
_OPERANDS = ["ProcNum", "opnum", "AuthLevel", "ClientSid", "ProtocolSequence", "InterfaceId", "stopnumber",
             "", None, 7, "x" * 3000, "Proc" + "n" * 2000 + "Num"]
_RELATIONS = ["==", "<=", ">=", "range", "!=", None, 3]
_CALLEES = ["memset", "RpcServerInqCallAttributes", "RpcBindingInqAuthClient", "RpcImpersonateClient",
            "NdrServerCall2", "", 5, None, "x" * 3000]
_FLAGS = ["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH", "RPC_IF_AUTOLISTEN", "x", "allow-callbacks-with-no-auth",
          "a" * 2000, 5, None]


def _maybe_oversized(rng, element, cap):
    """Occasionally a list one past ``cap`` (the length check must fire before any per-item work)."""
    return [element] * (cap + 1)


def _random_return(rng):
    site = {}
    choice = rng.random()
    if choice < 0.4:
        if rng.random() < 0.03:
            site["values"] = _maybe_oversized(rng, 0, MAX_VALUES)
        else:
            site["values"] = [rng.choice(_STATUS) for _ in range(rng.randrange(6))]
    elif choice < 0.6:
        site["value"] = rng.choice(_STATUS)
    if rng.random() < 0.4:
        site["address"] = rng.choice([rng.randrange(0, 1 << 20), -1, "x", None, True])
    if rng.random() < 0.3:
        site["resolved"] = rng.choice([True, False, "x", 1])
    return site if rng.random() < 0.9 else rng.choice([5, "x", None, [1]])


def _random_branch(rng):
    branch = {}
    if rng.random() < 0.85:
        branch["operand"] = rng.choice(_OPERANDS)
    if rng.random() < 0.6:
        branch["relation"] = rng.choice(_RELATIONS)
    if rng.random() < 0.3:
        branch["category"] = rng.choice(["procnum", "sid", "other", 5, None])
    if rng.random() < 0.3:
        branch["address"] = rng.choice([rng.randrange(1 << 16), "x", None])
    return branch if rng.random() < 0.9 else rng.choice([5, "x", None])


def _random_callback(rng):
    body = {}
    if rng.random() < 0.85:
        if rng.random() < 0.03:
            body["returns"] = _maybe_oversized(rng, 0, MAX_RETURNS)
        else:
            body["returns"] = [_random_return(rng) for _ in range(rng.randrange(6))]
    if rng.random() < 0.7:
        if rng.random() < 0.03:
            body["callees"] = _maybe_oversized(rng, "memset", MAX_CALLEES)
        else:
            body["callees"] = [rng.choice(_CALLEES) for _ in range(rng.randrange(5))]
    if rng.random() < 0.3:
        if rng.random() < 0.05:
            body["attribute_reads"] = _maybe_oversized(rng, "RpcBindingInqAuthClient", MAX_ATTRIBUTE_READS)
        else:
            body["attribute_reads"] = [rng.choice(["RpcBindingInqAuthClient", {"name": "f", "kind": "struct_field"},
                                                   5, None]) for _ in range(rng.randrange(3))]
    if rng.random() < 0.7:
        if rng.random() < 0.03:
            body["branches"] = _maybe_oversized(rng, {}, MAX_BRANCHES)
        else:
            body["branches"] = [_random_branch(rng) for _ in range(rng.randrange(5))]
    return body if rng.random() < 0.95 else rng.choice([5, "x", [1]])


def _random_flags(rng):
    if rng.random() < 0.04:
        return _maybe_oversized(rng, "RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH", MAX_FLAGS)
    return rng.choice([[rng.choice(_FLAGS) for _ in range(rng.randrange(5))], ["x"], [5], "x", None])


def _random_registration(rng):
    reg = {}
    if rng.random() < 0.6:
        reg["callback_address"] = rng.choice([rng.randrange(1 << 32), -1, "x", None, True])
    if rng.random() < 0.6:
        reg["callback"] = _random_callback(rng)
    if rng.random() < 0.3:
        reg["interface"] = rng.choice(["uuid", 5, None])
    if rng.random() < 0.3:
        reg["interface_name"] = rng.choice(["LSM", 5, None])
    if rng.random() < 0.35:
        reg["flags"] = _random_flags(rng)
    return reg if rng.random() < 0.92 else rng.choice([5, "x", None, [1]])


def _random_top(rng):
    kind = rng.random()
    if rng.random() < 0.02:
        return {"registrations": [0] * (MAX_REGISTRATIONS + 1)}
    regs = [_random_registration(rng) for _ in range(rng.randrange(4))]
    if kind < 0.4:
        return {"registrations": regs}
    if kind < 0.6:
        return regs
    if kind < 0.8:
        return _random_registration(rng)
    return rng.choice([5, "x", None, {"registrations": "x"}])


def test_classify_raises_only_parse_error_and_holds_invariants():
    rng = random.Random(0x37998)
    produced = 0
    for _ in range(ITERATIONS):
        data = _random_top(rng)
        try:
            verdicts = classify(data)
            result = rpc_callback_triviality(data)
        except ParseError:
            continue
        produced += 1
        assert to_dict(verdicts) == result
        # the result dict must always be JSON-serializable: an over-cap status must have been
        # rejected as ParseError above, never turned into an un-serializable arbitrary-magnitude int
        json.dumps(result)
        total = 0
        for verdict in verdicts:
            assert verdict.verdict in VALID_VERDICTS
            reg = verdict.registration
            assert verdict.reads_attributes == bool(reg.attribute_reads)
            # every deciding return site is one of the body's return sites
            for site in verdict.deciding_returns:
                assert site in reg.returns
            # every authorization branch is one of the body's branches and is an authorization category
            for branch in verdict.authorization_branches:
                assert branch in reg.branches and branch.is_authorization
            if verdict.verdict == "always-allow":
                assert verdict.all_returns_allow and reg.returns
            if verdict.verdict == "attribute-blind":
                assert not verdict.reads_attributes and not verdict.authorization_branches
            total += 1
        counts = result["counts"]
        assert sum(counts.values()) == result["registration_count"] == total
        assert result["trivial_count"] == counts["always-allow"] + counts["attribute-blind"]
        for row in result["verdicts"]:
            for key in ("verdict", "reads_attributes", "deciding_returns", "authorization_branches", "reason"):
                assert key in row
    assert produced > 0  # the generator must reach the happy path too


def test_normalize_return_site_raises_only_parse_error():
    rng = random.Random(0x37973)
    for _ in range(ITERATIONS):
        obj = _random_return(rng)
        try:
            site = normalize_return_site(obj, 0)
        except ParseError:
            continue
        # a resolved, non-empty, all-zero value-set is the only always-allow site
        assert site.is_allow == (site.resolved and bool(site.values) and all(v == 0 for v in site.values))
        assert not (site.is_allow and site.is_deny)


def test_attribute_reads_raises_only_parse_error():
    rng = random.Random(0x5426)
    for _ in range(ITERATIONS):
        callees = rng.choice([[rng.choice(_CALLEES) for _ in range(rng.randrange(4))], "x", None, 5])
        explicit = rng.choice([[rng.choice(["RpcBindingInqAuthClient", {"name": "f"}, 5]) for _ in range(2)],
                               "x", None])
        try:
            reads = attribute_reads(callees, explicit)
        except ParseError:
            continue
        for read in reads:
            assert isinstance(read.name, str) and isinstance(read.kind, str)


def test_classify_operand_is_total_and_never_raises():
    rng = random.Random(0x2022)
    valid = {"procnum", "auth_level", "sid", "protseq", "other"}
    for _ in range(ITERATIONS):
        name = rng.choice(_OPERANDS + ["Proc Num", "auth-level", "client_sid", "prot seq", "xyz123", 1.0])
        assert classify_operand(name) in valid


def test_parse_registration_raises_only_parse_error():
    rng = random.Random(0xBEEF)
    for _ in range(ITERATIONS):
        obj = _random_registration(rng)
        try:
            reg = parse_registration(obj, 0)
        except ParseError:
            continue
        assert isinstance(reg.returns, tuple) and isinstance(reg.branches, tuple)
        assert reg.has_callback == (reg.callback_address is not None or
                                    (isinstance(obj, dict) and obj.get("callback") is not None))


#: Wall-clock budget for :func:`test_large_input_stays_within_budget`, checked only under
#: ``RPC_CALLBACK_TRIVIALITY_PERF`` (shared CI runners are several times slower than a workstation).
LARGE_INPUT_BUDGET_SECONDS = 10.0


def test_large_input_stays_within_budget():
    """A large, valid input is classified in full; the clock comparison is opt-in."""
    body = {"returns": [{"address": 0x1000 + i, "values": [0, 5]} for i in range(64)],
            "callees": ["memset"] * 64 + ["RpcServerInqCallAttributes"],
            "branches": [{"address": 0x2000 + i, "operand": "RPCProcNum", "relation": "=="} for i in range(64)]}
    data = {"registrations": [{"callback_address": 0x10000 + i, "callback": body} for i in range(2000)]}
    started = time.perf_counter()
    result = rpc_callback_triviality(data)
    elapsed = time.perf_counter() - started
    assert result["registration_count"] == 2000
    assert result["counts"]["real-check"] == 2000
    assert all(len(row["authorization_branches"]) == 64 for row in result["verdicts"])
    if os.environ.get("RPC_CALLBACK_TRIVIALITY_PERF"):
        assert elapsed < LARGE_INPUT_BUDGET_SECONDS, f"classified in {elapsed:.2f} s"
