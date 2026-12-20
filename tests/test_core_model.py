"""The immutable data model: return-site, branch, registration and verdict behavior."""

from __future__ import annotations

from rpc_callback_triviality.core.model import (
    ALWAYS_ALLOW,
    ATTRIBUTE_BLIND,
    CLASSES,
    NO_CALLBACK,
    REAL_CHECK,
    SEVERITY_ORDER,
    AttributeRead,
    Branch,
    CallbackVerdict,
    Registration,
    ReturnSite,
)


def test_classes_and_severity_order():
    assert CLASSES == (ALWAYS_ALLOW, ATTRIBUTE_BLIND, REAL_CHECK)
    assert SEVERITY_ORDER == (ALWAYS_ALLOW, ATTRIBUTE_BLIND, REAL_CHECK, NO_CALLBACK)


def test_return_site_allow_deny_unresolved():
    ok = ReturnSite(address=0x10, values=(0,), resolved=True)
    assert ok.is_allow and not ok.is_deny and not ok.is_unresolved
    deny = ReturnSite(address=0x20, values=(5,), resolved=True)
    assert deny.is_deny and not deny.is_allow and not deny.is_unresolved
    mixed = ReturnSite(address=0x30, values=(0, 5), resolved=True)
    assert mixed.is_deny and not mixed.is_allow
    unresolved_flag = ReturnSite(address=0x40, values=(0,), resolved=False)
    assert unresolved_flag.is_unresolved and not unresolved_flag.is_allow and not unresolved_flag.is_deny
    empty = ReturnSite(address=None, values=(), resolved=True)
    assert empty.is_unresolved and not empty.is_allow and not empty.is_deny


def test_branch_is_authorization():
    for category in ("procnum", "auth_level", "sid", "protseq"):
        assert Branch(address=0x1, operand="x", category=category, relation="==").is_authorization
    assert not Branch(address=0x1, operand="x", category="other", relation=None).is_authorization


def _reg(flags=(), has_callback=True):
    return Registration(interface=None, interface_name=None, callback_address=0x1000, callback_name=None,
                        flags=tuple(flags), has_callback=has_callback, returns=(), attribute_reads=(), branches=())


def test_registration_allow_callbacks_with_no_auth_flag():
    assert _reg(flags=("RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH",)).allow_callbacks_with_no_auth
    assert _reg(flags=("rpc-if-allow-callbacks-with-no-auth",)).allow_callbacks_with_no_auth
    # trailing and leading separators exercise the flag-token normalization edges
    assert _reg(flags=("RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH_",)).allow_callbacks_with_no_auth
    assert not _reg(flags=("__RPC_IF_AUTOLISTEN",)).allow_callbacks_with_no_auth
    assert not _reg(flags=("RPC_IF_AUTOLISTEN",)).allow_callbacks_with_no_auth
    assert not _reg(flags=()).allow_callbacks_with_no_auth


def test_attribute_read_fields():
    read = AttributeRead(address=0x55, name="RpcServerInqCallAttributes", kind="call_attributes")
    assert read.address == 0x55 and read.name == "RpcServerInqCallAttributes" and read.kind == "call_attributes"


def _verdict(kind):
    return CallbackVerdict(registration=_reg(), verdict=kind, reads_attributes=False, all_returns_allow=False,
                           deciding_returns=(), authorization_branches=(), reason="", notes=())


def test_verdict_is_trivial_and_severity_rank():
    assert _verdict(ALWAYS_ALLOW).is_trivial and _verdict(ATTRIBUTE_BLIND).is_trivial
    assert not _verdict(REAL_CHECK).is_trivial and not _verdict(NO_CALLBACK).is_trivial
    assert _verdict(ALWAYS_ALLOW).severity_rank == 0
    assert _verdict(NO_CALLBACK).severity_rank == 3
    assert _verdict("nonsense").severity_rank == len(SEVERITY_ORDER)
