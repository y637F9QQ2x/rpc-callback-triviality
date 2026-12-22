"""Parsing registrations and classifying each callback into a strength class."""

from __future__ import annotations

import pytest

from rpc_callback_triviality.core.classify import (
    MAX_BRANCHES,
    MAX_FLAGS,
    MAX_REGISTRATIONS,
    classify,
    classify_registration,
    parse_registration,
)
from rpc_callback_triviality.core.errors import ParseError
from rpc_callback_triviality.core.model import ALWAYS_ALLOW, ATTRIBUTE_BLIND, NO_CALLBACK, REAL_CHECK

ALWAYS_ALLOW_REG = {
    "interface": "d9b06932-bf6b-4e4e-9d02-32d1e56e1254",
    "interface_name": "LSM",
    "callback_address": 0x1000,
    "callback_name": "LsmSecurityCallback",
    "callback": {"returns": [{"address": 0x1100, "values": ["RPC_S_OK"]}, {"address": 0x1120, "values": [0]}],
                 "callees": ["memset", "NdrServerCall2"], "branches": []},
}
REAL_CHECK_REG = {
    "callback_address": 0x2000,
    "callback": {"returns": [{"address": 0x2100, "values": [0]}, {"address": 0x2120, "values": [5]}],
                 "callees": ["RpcServerInqCallAttributes"],
                 "branches": [{"address": 0x2050, "operand": "ProcNum", "relation": "=="}]},
}
ATTRIBUTE_BLIND_REG = {
    "callback_address": 0x3000,
    "callback": {"returns": [{"values": [0]}, {"values": [5]}], "callees": ["memcpy"], "branches": []},
}
NO_CALLBACK_REG = {"interface_name": "NoGuard"}


def test_always_allow_lsm_shape():
    verdict = classify_registration(parse_registration(ALWAYS_ALLOW_REG))
    assert verdict.verdict == ALWAYS_ALLOW
    assert verdict.all_returns_allow is True
    assert len(verdict.deciding_returns) == 2  # every return site decides it
    assert "allows every caller" in verdict.reason


def test_always_allow_even_when_it_reads_attributes():
    reg = {"callback_address": 0x1, "callback": {"returns": [{"values": [0]}],
                                                 "callees": ["RpcServerInqCallAttributes"]}}
    verdict = classify_registration(parse_registration(reg))
    assert verdict.verdict == ALWAYS_ALLOW and verdict.reads_attributes is True
    assert any("still returns RPC_S_OK" in note for note in verdict.notes)


def test_real_check_reads_attributes_and_branches():
    verdict = classify_registration(parse_registration(REAL_CHECK_REG))
    assert verdict.verdict == REAL_CHECK
    assert verdict.reads_attributes is True
    assert [b.category for b in verdict.authorization_branches] == ["procnum"]
    # the deny / unresolved sites are the deciding ones for a non-always-allow verdict
    assert len(verdict.deciding_returns) == 1 and verdict.deciding_returns[0].is_deny


def test_real_check_branch_without_attribute_read():
    reg = {"callback_address": 0x1, "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                                 "callees": [], "branches": [{"operand": "AuthLevel"}]}}
    verdict = classify_registration(parse_registration(reg))
    assert verdict.verdict == REAL_CHECK
    assert [b.category for b in verdict.authorization_branches] == ["auth_level"]


def test_real_check_attribute_read_without_a_named_branch_is_noted():
    reg = {"callback_address": 0x1, "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                                 "callees": ["RpcBindingInqAuthClient"]}}
    verdict = classify_registration(parse_registration(reg))
    assert verdict.verdict == REAL_CHECK
    assert any("no ProcNum" in note for note in verdict.notes)


def test_attribute_blind_shape():
    verdict = classify_registration(parse_registration(ATTRIBUTE_BLIND_REG))
    assert verdict.verdict == ATTRIBUTE_BLIND
    assert verdict.reads_attributes is False and verdict.authorization_branches == ()
    assert "nothing about the caller" in verdict.reason


def test_attribute_blind_with_no_returns():
    reg = {"callback_address": 0x1, "callback": {"returns": [], "callees": ["memset"]}}
    verdict = classify_registration(parse_registration(reg))
    assert verdict.verdict == ATTRIBUTE_BLIND
    assert any("no return sites were supplied" in note for note in verdict.notes)


def test_attribute_blind_with_returns_carries_an_absence_caveat():
    # Even with return sites present (so the "no return sites" note does not fire), an
    # attribute-blind verdict must disclose that it rests on the ABSENCE of supplied
    # call-attribute / branch facts, so a partial extraction is not read as a proven finding.
    reg = {"callback": {"returns": [{"address": 0x1000, "values": [5], "resolved": True}]}}
    verdict = classify_registration(parse_registration(reg))
    assert verdict.verdict == ATTRIBUTE_BLIND and verdict.is_trivial
    assert verdict.notes, "an attribute-blind verdict must never be emitted with an empty notes list"
    assert any("rests on the absence" in note for note in verdict.notes)


def test_flags_list_is_capped():
    # flags is a caller-supplied list like every other, so it is bounded; an oversized list is
    # rejected with ParseError rather than processed.
    with pytest.raises(ParseError, match="too many flags"):
        parse_registration({"callback_address": 1, "flags": ["x"] * (MAX_FLAGS + 1)})


def test_real_check_with_no_returns_is_noted():
    reg = {"callback_address": 0x1, "callback": {"returns": [], "callees": ["RpcServerInqCallAttributes"]}}
    verdict = classify_registration(parse_registration(reg))
    assert verdict.verdict == REAL_CHECK
    assert any("no return sites were supplied" in note for note in verdict.notes)


def test_no_callback_is_reported_separately():
    verdict = classify_registration(parse_registration(NO_CALLBACK_REG))
    assert verdict.verdict == NO_CALLBACK
    assert verdict.deciding_returns == () and verdict.authorization_branches == ()
    assert any("not automatically fail-open" in note for note in verdict.notes)


def test_no_callback_with_allow_no_auth_flag():
    verdict = classify_registration(parse_registration({"flags": ["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH"]}))
    assert verdict.verdict == NO_CALLBACK
    assert any("RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH is set" in note for note in verdict.notes)


def test_callback_address_without_body_is_attribute_blind():
    verdict = classify_registration(parse_registration({"callback_address": 0x9000}))
    assert verdict.verdict == ATTRIBUTE_BLIND and verdict.registration.has_callback is True


def test_parse_registration_bad_types():
    with pytest.raises(ParseError, match="a registration must be an object"):
        parse_registration(5)
    with pytest.raises(ParseError, match="interface"):
        parse_registration({"interface": 5})
    with pytest.raises(ParseError, match="callback_address"):
        parse_registration({"callback_address": "x"})
    with pytest.raises(ParseError, match="callback must be an object"):
        parse_registration({"callback": 5})
    with pytest.raises(ParseError, match="flags must be a list"):
        parse_registration({"flags": "x"})
    with pytest.raises(ParseError, match="a flag must be a string"):
        parse_registration({"flags": [5]})


def test_parse_branches_bad_types():
    with pytest.raises(ParseError, match="branches must be a list"):
        parse_registration({"callback_address": 1, "callback": {"branches": "x"}})
    with pytest.raises(ParseError, match="a branch must be an object"):
        parse_registration({"callback_address": 1, "callback": {"branches": [5]}})
    with pytest.raises(ParseError, match="operand must be a string"):
        parse_registration({"callback_address": 1, "callback": {"branches": [{"operand": 5}]}})
    with pytest.raises(ParseError, match="relation must be a string"):
        parse_registration({"callback_address": 1, "callback": {"branches": [{"relation": 5}]}})
    with pytest.raises(ParseError, match="category must be a string"):
        parse_registration({"callback_address": 1, "callback": {"branches": [{"category": 5}]}})


def test_branch_explicit_category_overrides_operand():
    reg = parse_registration({"callback_address": 1,
                              "callback": {"branches": [{"operand": "whatever", "category": "sid"}]}})
    assert reg.branches[0].category == "sid"


def test_too_many_branches():
    with pytest.raises(ParseError, match="too many branches"):
        parse_registration({"callback_address": 1, "callback": {"branches": [{}] * (MAX_BRANCHES + 1)}})


def test_classify_accepts_registrations_wrapper():
    verdicts = classify({"registrations": [ALWAYS_ALLOW_REG, REAL_CHECK_REG, ATTRIBUTE_BLIND_REG, NO_CALLBACK_REG]})
    assert [v.verdict for v in verdicts] == [ALWAYS_ALLOW, REAL_CHECK, ATTRIBUTE_BLIND, NO_CALLBACK]


def test_classify_accepts_a_single_registration_object():
    verdicts = classify(ALWAYS_ALLOW_REG)
    assert len(verdicts) == 1 and verdicts[0].verdict == ALWAYS_ALLOW


def test_classify_accepts_a_bare_list():
    verdicts = classify([ATTRIBUTE_BLIND_REG, REAL_CHECK_REG])
    assert [v.verdict for v in verdicts] == [ATTRIBUTE_BLIND, REAL_CHECK]


def test_classify_rejects_bad_top_level():
    with pytest.raises(ParseError, match="must be an object or a list"):
        classify(5)
    with pytest.raises(ParseError, match="registrations must be a list"):
        classify({"registrations": "x"})


def test_classify_too_many_registrations():
    with pytest.raises(ParseError, match="too many registrations"):
        classify({"registrations": [NO_CALLBACK_REG] * (MAX_REGISTRATIONS + 1)})


def test_runtime_locality_and_transport_checks_are_real_checks():
    # A callback that authorizes on I_RpcBindingIsClientLocal / I_RpcBindingInqTransportType and
    # branches on the result does consult the caller; it must not be reported attribute-blind.
    for callee, operand in (("I_RpcBindingIsClientLocal", "isClientLocal"),
                            ("I_RpcBindingInqTransportType", "transportType"),
                            ("RpcGetAuthorizationContextForClient", "status"),
                            ("I_RpcBindingInqClientTokenAttributes", "status")):
        verdict = classify({"callback_address": 0x1000,
                            "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                         "callees": [callee],
                                         "branches": [{"operand": operand, "relation": "=="}]}})[0]
        assert verdict.verdict == "real-check", callee
        assert verdict.reads_attributes, callee
    branch_only = classify({"callback_address": 0x1000,
                            "callback": {"returns": [{"values": [0]}, {"values": [5]}], "callees": [],
                                         "branches": [{"operand": "transportType", "relation": "=="}]}})[0]
    assert branch_only.verdict == "real-check"
    assert [b.category for b in branch_only.authorization_branches] == ["protseq"]


def test_acronym_operands_are_authorization_branches():
    for operand in ("RPCProcNum", "ClientSIDValue"):
        verdict = classify({"callback_address": 0x1000,
                            "callback": {"returns": [{"values": [0]}, {"values": [5]}], "callees": [],
                                         "branches": [{"operand": operand, "relation": "=="}]}})[0]
        assert verdict.verdict == "real-check", operand
