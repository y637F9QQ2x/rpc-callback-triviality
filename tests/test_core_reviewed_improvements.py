"""Integer flag words, deny status names, fail-closed rows, the security-callback cache note,
caller-address attribute sources and the detailed human report."""

from __future__ import annotations

import json
import random

import pytest

from rpc_callback_triviality.core import (
    FLAG_BITS,
    STATUS_NAMES,
    all_return_deny,
    flags_from_bitmask,
)
from rpc_callback_triviality.core.attributes import attribute_kind, attribute_reads
from rpc_callback_triviality.core.classify import MAX_FLAG_BITS, classify, classify_registration, parse_registration
from rpc_callback_triviality.core.errors import ParseError
from rpc_callback_triviality.core.model import (
    ATTRIBUTE_BLIND,
    REAL_CHECK,
    CallbackVerdict,
    Registration,
    ReturnSite,
)
from rpc_callback_triviality.core.report import (
    DISPLAY_LIMIT,
    markdown_report,
    plaintext_report,
    rpc_callback_triviality,
    verdict_to_dict,
)
from rpc_callback_triviality.core.returns import normalize_return_site

ITERATIONS = 2500


# --------------------------------------------------------------------------- integer flags


def test_flag_bit_table_matches_rpcdce():
    assert dict(FLAG_BITS) == {
        "RPC_IF_AUTOLISTEN": 0x1,
        "RPC_IF_OLE": 0x2,
        "RPC_IF_ALLOW_UNKNOWN_AUTHORITY": 0x4,
        "RPC_IF_ALLOW_SECURE_ONLY": 0x8,
        "RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH": 0x10,
        "RPC_IF_ALLOW_LOCAL_ONLY": 0x20,
        "RPC_IF_SEC_NO_CACHE": 0x40,
        "RPC_IF_SEC_CACHE_PER_PROC": 0x80,
        "RPC_IF_ASYNC_CALLBACK": 0x100,
    }


def test_flags_from_bitmask_decodes_in_bit_order_and_keeps_unknown_bits():
    assert flags_from_bitmask(0) == ()
    assert flags_from_bitmask(0x30) == ("RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH", "RPC_IF_ALLOW_LOCAL_ONLY")
    assert flags_from_bitmask(0x1FF) == tuple(name for name, _bit in FLAG_BITS)
    assert flags_from_bitmask(0x10 | 0x200 | 0x1000) == ("RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH", "0x1200")
    # bits above 32 are kept as a hex name, never dropped
    assert flags_from_bitmask(1 << 40) == ("0x10000000000",)
    assert flags_from_bitmask((1 << MAX_FLAG_BITS) - 1)[-1] == f"{((1 << MAX_FLAG_BITS) - 1) & ~0x1FF:#x}"


@pytest.mark.parametrize("bad, message", [
    (True, "must be an integer"),
    ("0x10", "must be an integer"),
    (-1, "must not be negative"),
    (1 << MAX_FLAG_BITS, "too wide"),
])
def test_flags_from_bitmask_rejects_malformed_words(bad, message):
    with pytest.raises(ParseError, match=message):
        flags_from_bitmask(bad)


def test_registration_accepts_an_integer_flag_word():
    reg = parse_registration({"flags": 0x10})
    assert reg.flags == ("RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH",)
    assert reg.allow_callbacks_with_no_auth and reg.flags_known
    # the same no-callback finding as with the name list
    verdict = classify_registration(reg)
    assert verdict.is_finding
    row = verdict_to_dict(verdict)
    assert row["flags"] == ["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH"]  # exported flags stay a list of names
    json.dumps(row)


def test_integer_flag_word_errors_are_parse_errors_and_other_types_still_fail():
    with pytest.raises(ParseError, match="flags"):
        parse_registration({"flags": True})
    with pytest.raises(ParseError, match="flags"):
        parse_registration({"flags": -16})
    with pytest.raises(ParseError, match="too wide"):
        parse_registration({"flags": 1 << 80})
    with pytest.raises(ParseError, match="flags must be a list"):
        parse_registration({"flags": 1.5})


def test_flags_known_distinguishes_absent_from_empty():
    assert parse_registration({"flags": 0}).flags_known is True
    assert parse_registration({"flags": []}).flags_known is True
    assert parse_registration({}).flags_known is False
    assert parse_registration({"flags": None}).flags_known is False
    # a Registration built directly (no flags_given) reads non-empty flags as supplied
    direct = Registration(interface=None, interface_name=None, callback_address=1, callback_name=None,
                          flags=("RPC_IF_SEC_NO_CACHE",), has_callback=True, returns=(), attribute_reads=(),
                          branches=())
    assert direct.flags_known and direct.sec_no_cache and not direct.sec_cache_per_proc
    empty = Registration(interface=None, interface_name=None, callback_address=1, callback_name=None,
                         flags=(), has_callback=True, returns=(), attribute_reads=(), branches=())
    assert not empty.flags_known


# --------------------------------------------------------------------------- deny status names


@pytest.mark.parametrize("name, value", [
    ("RPC_S_ACCESS_DENIED", 5),
    ("ERROR_ACCESS_DENIED", 5),
    ("E_ACCESSDENIED", 0x80070005),
    ("RPC_S_BINDING_HAS_NO_AUTH", 1746),
    ("RPC_S_CANNOT_SUPPORT", 1764),
    ("STATUS_ACCESS_DENIED", 0xC0000022),
    ("rpc-s-access-denied", 5),
    ("  Status_Access_Denied ", 0xC0000022),
])
def test_deny_status_names_map_to_their_values(name, value):
    assert normalize_return_site({"values": [name]}).values == (value,)
    assert normalize_return_site({"value": name}).values == (value,)


def test_status_name_table_is_exact():
    assert dict(STATUS_NAMES) == {
        "rpc_s_access_denied": 5,
        "error_access_denied": 5,
        "e_accessdenied": 0x80070005,
        "rpc_s_binding_has_no_auth": 1746,
        "rpc_s_cannot_support": 1764,
        "status_access_denied": 0xC0000022,
    }


@pytest.mark.parametrize("name", ["ACCESS_DENIED", "RPC_S_ACCESS", "E_FAIL", "STATUS_ACCESS_DENIEDX"])
def test_other_names_are_still_unknown(name):
    with pytest.raises(ParseError, match="unknown return status"):
        normalize_return_site({"values": [name]})


def test_status_names_drive_the_verdict():
    data = {"callback_address": 1, "callback": {"returns": [{"values": ["RPC_S_OK"]},
                                                            {"values": ["RPC_S_ACCESS_DENIED"]}],
                                                "callees": ["RpcServerInqCallAttributes"]}}
    verdict = classify(data)[0]
    assert verdict.verdict == REAL_CHECK
    assert [site.values for site in verdict.deciding_returns] == [(5,)]


# --------------------------------------------------------------------------- fail-closed rows


def _site(values, resolved=True):
    return ReturnSite(address=None, values=tuple(values), resolved=resolved)


def test_all_return_deny_needs_every_site_resolved_to_non_ok_values():
    assert all_return_deny([_site([5]), _site([5, 0xC0000022])])
    assert not all_return_deny([])
    assert not all_return_deny([_site([5]), _site([0, 5])])  # one path allows
    assert not all_return_deny([_site([5]), _site([])])  # unresolved (empty)
    assert not all_return_deny([_site([5]), _site([5], resolved=False)])
    assert _site([5]).only_denies and not _site([0, 5]).only_denies and not _site([0, 5]).is_allow


def test_deny_all_attribute_blind_row_is_marked_fail_closed():
    data = {"callback_address": 1, "callback": {"returns": [{"values": ["RPC_S_ACCESS_DENIED"]},
                                                            {"values": [5]}], "callees": ["memset"]}}
    verdict = classify(data)[0]
    assert verdict.verdict == ATTRIBUTE_BLIND and verdict.is_trivial  # verdict unchanged
    assert verdict.all_returns_deny
    assert any("fail-closed" in note for note in verdict.notes)
    assert any("rests on the absence" in note for note in verdict.notes)
    row = verdict_to_dict(verdict)
    assert row["all_returns_deny"] is True
    result = rpc_callback_triviality(data)
    assert result["trivial_count"] == 1 and result["counts"][ATTRIBUTE_BLIND] == 1


def test_mixed_or_unresolved_attribute_blind_rows_are_not_fail_closed():
    for returns in ([{"values": [0, 5]}], [{"values": [5]}, {"resolved": False}], []):
        verdict = classify({"callback_address": 1, "callback": {"returns": returns, "callees": []}})[0]
        assert verdict.verdict == ATTRIBUTE_BLIND
        assert not verdict.all_returns_deny
        assert not any("fail-closed" in note for note in verdict.notes)
        assert verdict_to_dict(verdict)["all_returns_deny"] is False


def test_deny_all_real_check_gets_the_field_but_no_attribute_blind_note():
    data = {"callback_address": 1, "callback": {"returns": [{"values": [5]}],
                                                "callees": ["RpcServerInqCallAttributes"]}}
    verdict = classify(data)[0]
    assert verdict.verdict == REAL_CHECK and verdict.all_returns_deny
    assert not any("fail-closed" in note for note in verdict.notes)


# --------------------------------------------------------------------------- security-callback cache


def _opnum_check(flags=None, **extra):
    reg = {"callback_address": 1,
           "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                        "branches": [{"address": 0x50, "operand": "ProcNum", "relation": "=="}], **extra}}
    if flags is not None:
        reg["flags"] = flags
    return classify(reg)[0]


@pytest.mark.parametrize("flags", [[], ["RPC_IF_ALLOW_LOCAL_ONLY"], 0, 0x20])
def test_opnum_check_without_cache_flags_is_cache_sensitive(flags):
    verdict = _opnum_check(flags)
    assert verdict.verdict == REAL_CHECK  # verdict unchanged
    assert verdict.cache_sensitive is True
    assert any("caches a successful security-callback result" in note for note in verdict.notes)
    assert verdict_to_dict(verdict)["cache_sensitive"] is True


@pytest.mark.parametrize("flags", [["RPC_IF_SEC_NO_CACHE"], ["RPC_IF_SEC_CACHE_PER_PROC"], 0x40, 0x80, 0xC0])
def test_no_cache_or_per_proc_cache_suppresses_the_note(flags):
    verdict = _opnum_check(flags)
    assert verdict.verdict == REAL_CHECK
    assert verdict.cache_sensitive is False
    assert not any("cache" in note for note in verdict.notes)


def test_opnum_check_without_flags_cannot_be_assessed():
    verdict = _opnum_check()
    assert verdict.cache_sensitive is None
    assert any("could not be assessed" in note for note in verdict.notes)
    row = verdict_to_dict(verdict)
    assert row["cache_sensitive"] is None
    json.dumps(row)


def test_opnum_read_as_attribute_counts_as_opnum_dependent():
    verdict = classify({"callback_address": 1, "flags": [],
                        "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                     "attribute_reads": [{"name": "OpNum", "kind": "struct_field"}]}})[0]
    assert verdict.verdict == REAL_CHECK and verdict.cache_sensitive is True


def test_non_opnum_checks_and_other_verdicts_are_not_cache_sensitive():
    auth_level = classify({"callback_address": 1, "flags": [],
                           "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                        "branches": [{"operand": "AuthenticationLevel"}]}})[0]
    assert auth_level.verdict == REAL_CHECK and auth_level.cache_sensitive is False
    assert not any("cache" in note for note in auth_level.notes)
    always = classify({"callback_address": 1, "flags": [],
                       "callback": {"returns": [{"values": [0]}], "branches": [{"operand": "ProcNum"}]}})[0]
    assert always.cache_sensitive is False
    none = classify({"flags": []})[0]
    assert none.cache_sensitive is False and verdict_to_dict(none)["cache_sensitive"] is False


def test_verdict_built_directly_defaults_to_not_cache_sensitive():
    reg = parse_registration({"callback_address": 1})
    verdict = CallbackVerdict(registration=reg, verdict=REAL_CHECK, reads_attributes=False, all_returns_allow=False,
                              deciding_returns=(), authorization_branches=(), reason="", notes=())
    assert verdict.cache_sensitive is False and verdict.all_returns_deny is False


# --------------------------------------------------------------------------- caller-address sources


@pytest.mark.parametrize("name, kind", [
    ("I_RpcServerInqRemoteConnAddress", "remote_address"),
    ("I_RpcServerInqLocalConnAddress", "local_address"),
    ("RpcBindingServerFromClient", "server_binding"),
    ("RpcBindingToStringBindingW", "string_binding"),
    ("RpcBindingToStringBindingA", "string_binding"),
])
def test_caller_address_sources_count_as_attribute_reads(name, kind):
    assert attribute_kind(name) == kind
    verdict = classify({"callback_address": 1, "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                                            "callees": [name]}})[0]
    assert verdict.verdict == REAL_CHECK


def test_string_binding_parse_alone_is_not_an_attribute_read():
    assert attribute_kind("RpcStringBindingParseW") is None
    assert attribute_reads(["RpcStringBindingParseW", "RpcStringFreeW"], None) == ()
    verdict = classify({"callback_address": 1, "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                                            "callees": ["RpcStringBindingParseW"]}})[0]
    assert verdict.verdict == ATTRIBUTE_BLIND


def test_existing_markers_are_unchanged():
    assert attribute_kind("I_RpcBindingInqLocalClientPID") == "local_pid"
    assert attribute_kind("RpcServerInqCallAttributesW") == "call_attributes"


# --------------------------------------------------------------------------- report detail


REAL = {"callback_address": 0x2000, "callback_name": "Cb", "flags": 0x50,
        "callback": {"returns": [{"address": 0x2100, "values": [0]},
                                 {"address": 0x2120, "values": [5, "E_ACCESSDENIED"]},
                                 {"address": 0x2140, "resolved": False}],
                     "callees": ["RpcServerInqCallAttributesW"],
                     "attribute_reads": [{"name": "ClientPID", "kind": "struct_field", "address": 0x2010}],
                     "branches": [{"address": 0x2050, "operand": "ProcNum"}]}}


def test_report_shows_flags_reads_and_deciding_values():
    verdicts = classify(REAL)
    markdown = markdown_report(verdicts, "t")
    plain = plaintext_report(verdicts, "t")
    assert "flags: RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH, RPC_IF_SEC_NO_CACHE" in plain
    assert "call-attribute reads (2): RpcServerInqCallAttributesW (call_attributes), ClientPID (struct_field)" in plain
    assert "0x2120 returns 5 or 0x80070005" in plain
    assert "0x2140 returns an unresolved value" in plain
    assert "0x2100" not in plain.split("deciding return sites")[1].split("\n")[0]  # allow sites are not deciding
    assert "Flags: RPC\\_IF\\_ALLOW\\_CALLBACKS\\_WITH\\_NO\\_AUTH" in markdown
    assert "- Call-attribute reads (2): RpcServerInqCallAttributesW \\(call\\_attributes\\)" in markdown
    assert "0x2120 returns 5 or 0x80070005" in markdown
    # the existing lines are still there
    assert "Reads call attributes: yes" in markdown and "reads call attributes: yes" in plain


def test_report_flags_line_distinguishes_not_given_from_none_set():
    not_given = plaintext_report(classify({"callback_address": 1, "callback": {"returns": [{"values": [5]}]}}), "t")
    none_set = plaintext_report(classify({"callback_address": 1, "flags": 0,
                                          "callback": {"returns": [{"values": [5]}]}}), "t")
    assert "flags: (not given)" in not_given
    assert "flags: (none set)" in none_set
    assert "call-attribute reads" not in not_given  # only listed when there are reads


def test_report_caps_reads_values_and_flags_without_silent_truncation():
    many = DISPLAY_LIMIT + 5
    reg = {"callback_address": 1, "flags": [f"FLAG_{i}" for i in range(many)],
           "callback": {"returns": [{"address": 0x10, "values": list(range(1, many + 1))}],
                        "callees": ["RpcServerInqCallAttributes"] * many}}
    plain = plaintext_report(classify(reg), "t")
    assert f"and at least 5 more (of {many})" in plain
    assert plain.count(f"and at least 5 more (of {many})") == 2  # flags and reads
    # the site's own value overflow is rendered inside the site, not as an overflow of the site list
    assert f"or {DISPLAY_LIMIT} (and at least 5 more values, of {many})" in plain
    row = verdict_to_dict(classify(reg)[0])
    assert len(row["flags"]) == many and len(row["attribute_reads"]) == many  # the export keeps everything


def test_small_and_large_status_values_render_readably():
    plain = plaintext_report(classify({"callback_address": 1, "callback": {
        "returns": [{"address": 1, "values": [5, -1, 0xFFFF, 0x10000, -0x10000]}]}}), "t")
    assert "returns 5 or -1 or 65535 or 0x10000 or -0x10000" in plain


# --------------------------------------------------------------------------- fuzz


_FLAG_WORDS = [0, 0x10, 0x40, 0x80, 0x1FF, 0x200, 1 << 40, (1 << 64) - 1, 1 << 64, 1 << 200, -1, True, False,
               1.5, "0x10", None, [], ["RPC_IF_SEC_NO_CACHE"], [0x10]]
_NAMES = ["RPC_S_OK", "RPC_S_ACCESS_DENIED", "E_ACCESSDENIED", "status-access-denied", "ERROR_ACCESS_DENIED ",
          "RPC_S_CANNOT_SUPPORT", "RPC_S_BINDING_HAS_NO_AUTH", "ACCESS_DENIED", "", "0x5", 0, 5, None, True]
_CALLEES = ["RpcBindingToStringBindingW", "RpcStringBindingParseW", "I_RpcServerInqRemoteConnAddress",
            "I_RpcServerInqLocalConnAddress", "RpcBindingServerFromClient", "memset", 5]
_OPERANDS = ["ProcNum", "OpNum", "AuthLevel", "x", None]


def _mutate(rng):
    reg = {}
    if rng.random() < 0.8:
        reg["flags"] = rng.choice(_FLAG_WORDS)
    if rng.random() < 0.7:
        reg["callback_address"] = rng.randrange(1 << 32)
    if rng.random() < 0.8:
        body = {"returns": [{"values": [rng.choice(_NAMES) for _ in range(rng.randrange(4))]}
                            for _ in range(rng.randrange(4))],
                "callees": [rng.choice(_CALLEES) for _ in range(rng.randrange(4))],
                "branches": [{"operand": rng.choice(_OPERANDS)} for _ in range(rng.randrange(3))]}
        if rng.random() < 0.2:
            body["attribute_reads"] = [rng.choice(["OpNum", {"name": "OpNum"}, {"name": 5}, 5])]
        reg["callback"] = body
    return reg


def test_new_input_forms_raise_only_parse_error_and_hold_invariants():
    rng = random.Random(0x38034)
    produced = 0
    for _ in range(ITERATIONS):
        data = [_mutate(rng) for _ in range(rng.randrange(1, 4))]
        try:
            verdicts = classify(data)
            result = rpc_callback_triviality(data)
        except ParseError:
            continue
        produced += 1
        json.dumps(result)
        for verdict, row in zip(verdicts, result["verdicts"]):
            assert all(isinstance(flag, str) for flag in row["flags"])
            assert row["all_returns_deny"] == verdict.all_returns_deny
            assert not (verdict.all_returns_deny and verdict.all_returns_allow)
            assert verdict.cache_sensitive in (True, False, None)
            if verdict.cache_sensitive is not False:
                assert verdict.verdict == REAL_CHECK
            if verdict.cache_sensitive is True:
                reg = verdict.registration
                assert reg.flags_known and not (reg.sec_no_cache or reg.sec_cache_per_proc)
            assert plaintext_report([verdict], "t") and markdown_report([verdict], "t")
    assert produced > 0
