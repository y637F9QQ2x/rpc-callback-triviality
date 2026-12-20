"""Attribute-read detection and branch-operand classification."""

from __future__ import annotations

import pytest

from rpc_callback_triviality.core.attributes import (
    MAX_ATTRIBUTE_READS,
    MAX_CALLEES,
    attribute_kind,
    attribute_reads,
    classify_operand,
)
from rpc_callback_triviality.core.errors import ParseError


def test_attribute_kind_known_sources():
    assert attribute_kind("RpcServerInqCallAttributes") == "call_attributes"
    assert attribute_kind("RpcServerInqCallAttributesEx") == "call_attributes"
    assert attribute_kind("RpcBindingInqAuthClient") == "auth_client"
    assert attribute_kind("I_RpcBindingInqAuthClientEx") == "auth_client"
    assert attribute_kind("RpcBindingInqAuthInfo") == "auth_info"
    assert attribute_kind("I_RpcBindingInqLocalClientPID") == "local_pid"
    assert attribute_kind("I_RpcBindingInqSecurityContext") == "security_context"
    assert attribute_kind("I_RpcBindingInqWireIdForSnego") == "wire_identity"
    assert attribute_kind("RpcImpersonateClient") == "impersonate"
    assert attribute_kind("RPC_CALL_ATTRIBUTES_V2") == "call_attributes"


def test_attribute_kind_non_sources():
    for name in ("memcpy", "memset", "NdrServerCall2", "", 5, None):
        assert attribute_kind(name) is None


def test_attribute_reads_from_callees():
    reads = attribute_reads(["memset", "RpcServerInqCallAttributes", "NdrServerCall2"], None)
    assert len(reads) == 1 and reads[0].kind == "call_attributes"
    assert reads[0].name == "RpcServerInqCallAttributes"


def test_attribute_reads_explicit_string_and_object():
    reads = attribute_reads(None, ["RpcBindingInqAuthClient", {"name": "field", "kind": "struct_field",
                                                               "address": 0x40}])
    kinds = sorted(read.kind for read in reads)
    assert kinds == ["auth_client", "struct_field"]
    by_addr = {read.address for read in reads}
    assert 0x40 in by_addr


def test_attribute_reads_explicit_bare_name_without_known_kind():
    reads = attribute_reads(None, ["SomeHelper"])
    assert len(reads) == 1 and reads[0].kind == "attribute" and reads[0].name == "SomeHelper"


def test_attribute_reads_none_and_empty():
    assert attribute_reads(None, None) == ()
    assert attribute_reads([], []) == ()


def test_attribute_reads_bad_inputs():
    with pytest.raises(ParseError, match="callees must be a list"):
        attribute_reads("RpcServerInqCallAttributes", None)
    with pytest.raises(ParseError, match="a callee must be a string"):
        attribute_reads([5], None)
    with pytest.raises(ParseError, match="attribute_reads must be a list"):
        attribute_reads(None, "x")
    with pytest.raises(ParseError, match="must be an object or a string"):
        attribute_reads(None, [5])
    with pytest.raises(ParseError, match="name must be a string"):
        attribute_reads(None, [{"name": 5}])
    with pytest.raises(ParseError, match="address must be an integer"):
        attribute_reads(None, [{"name": "x", "address": "y"}])
    with pytest.raises(ParseError, match="kind must be a string"):
        attribute_reads(None, [{"name": "x", "kind": 5}])


def test_attribute_reads_too_many_callees():
    with pytest.raises(ParseError, match="too many callees"):
        attribute_reads(["memcpy"] * (MAX_CALLEES + 1), None)


def test_attribute_reads_too_many_explicit():
    with pytest.raises(ParseError, match="too many attribute reads"):
        attribute_reads(None, ["x"] * (MAX_ATTRIBUTE_READS + 1))


def test_classify_operand_with_leading_separator():
    assert classify_operand(".opnum") == "procnum"
    assert classify_operand("::ProcNum") == "procnum"


def test_classify_operand_procnum():
    for name in ("ProcNum", "opnum", "OpNum", "PROCNUM", "proc_num", "ProcedureNumber", "procedure index",
                 "OpNo", "ProcIndex", "operation number"):
        assert classify_operand(name) == "procnum", name


def test_classify_operand_rejects_embedded_substrings():
    for name in ("stopnumber", "StopNumber", "coopnumber", "stop number", "groupnumber"):
        assert classify_operand(name) == "other", name


def test_classify_operand_auth_level():
    for name in ("AuthenticationLevel", "auth_level", "AuthLevel", "ClientAuthLevel", "authnlevel"):
        assert classify_operand(name) == "auth_level", name


def test_classify_operand_sid():
    for name in ("sid", "ClientSid", "client sid", "UserSid"):
        assert classify_operand(name) == "sid", name


def test_classify_operand_protseq():
    for name in ("protseq", "ProtocolSequence", "ProtSeq", "protocol sequence"):
        assert classify_operand(name) == "protseq", name


def test_classify_operand_other():
    for name in ("InterfaceId", "ClientPid", "", None, 5, "flags"):
        assert classify_operand(name) == "other", name
