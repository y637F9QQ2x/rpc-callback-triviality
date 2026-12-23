"""Regressions: fail-closed opnum checks and the cache note, numeric flag strings, the busy check
before the export dialogs, and the per-site value overflow and signed status rendering."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest

from rpc_callback_triviality import plugin
from rpc_callback_triviality.core.classify import classify, parse_registration
from rpc_callback_triviality.core.errors import ParseError
from rpc_callback_triviality.core.model import REAL_CHECK
from rpc_callback_triviality.core.report import DISPLAY_LIMIT, markdown_report, plaintext_report, verdict_to_dict

# --------------------------------------------------------------------------- fail-closed opnum check


@pytest.mark.parametrize("flags", [[], 0, None])
def test_opnum_check_that_denies_everywhere_is_not_cache_sensitive(flags):
    reg = {"callback_address": 1,
           "callback": {"returns": [{"values": [5]}, {"values": ["E_ACCESSDENIED"]}],
                        "branches": [{"address": 0x50, "operand": "ProcNum", "relation": "=="}]}}
    if flags is not None:
        reg["flags"] = flags
    verdict = classify(reg)[0]
    assert verdict.verdict == REAL_CHECK and verdict.all_returns_deny
    assert verdict.cache_sensitive is False
    assert not any("cache" in note for note in verdict.notes)
    assert verdict_to_dict(verdict)["cache_sensitive"] is False


def test_opnum_check_with_an_allow_site_stays_cache_sensitive():
    verdict = classify({"callback_address": 1, "flags": [],
                        "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                     "branches": [{"operand": "ProcNum"}]}})[0]
    assert verdict.cache_sensitive is True


# --------------------------------------------------------------------------- numeric flag strings


@pytest.mark.parametrize("raw, name, attr", [
    (["0x40"], "RPC_IF_SEC_NO_CACHE", "sec_no_cache"),
    (["64"], "RPC_IF_SEC_NO_CACHE", "sec_no_cache"),
    ([" 0x80 "], "RPC_IF_SEC_CACHE_PER_PROC", "sec_cache_per_proc"),
    (["0x10"], "RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH", "allow_callbacks_with_no_auth"),
])
def test_numeric_flag_strings_decode_like_the_integer_form(raw, name, attr):
    reg = parse_registration({"flags": raw})
    assert reg.flags == (name,)
    assert getattr(reg, attr) is True


def test_numeric_flag_strings_mix_with_names_and_are_deduplicated():
    reg = parse_registration({"flags": ["RPC_IF_SEC_NO_CACHE", "0x50", "CUSTOM", "0x0", "0x200"]})
    assert reg.flags == ("RPC_IF_SEC_NO_CACHE", "RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH", "CUSTOM", "0x200")


def test_repeated_flag_names_are_kept_once_in_first_seen_order():
    # Intended: a flag is a set member, so a repeated name (as for the integer form) is listed once.
    reg = parse_registration({"flags": ["CUSTOM", "RPC_IF_OLE", "CUSTOM", "RPC_IF_OLE"]})
    assert reg.flags == ("CUSTOM", "RPC_IF_OLE")


def test_numeric_flag_string_suppresses_the_cache_note():
    verdict = classify({"callback_address": 1, "flags": ["0x40"],
                        "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                     "branches": [{"operand": "ProcNum"}]}})[0]
    assert verdict.cache_sensitive is False


@pytest.mark.parametrize("raw", [["-1"], [hex(1 << 64)]])
def test_malformed_numeric_flag_strings_raise_parse_error_naming_the_entry(raw):
    with pytest.raises(ParseError) as info:
        parse_registration({"flags": ["RPC_IF_OLE"] + raw})
    assert info.value.field == "flags[1]"


# --------------------------------------------------------------------------- busy view before the export dialogs


def test_export_on_a_busy_view_asks_for_nothing(tmp_path):
    bv = bn.BinaryView(b"", filename="lsm.dll")
    path = tmp_path / "data.json"
    path.write_text(json.dumps({"registrations": []}), encoding="utf-8")
    bn.queue_response("get_open_filename_input", str(path))
    bn.queue_response("get_save_filename_input", str(tmp_path / "result.json"))
    plugin._RUNNING.add(plugin._view_key(bv))
    try:
        assert plugin.classify_file_and_export(bv) is None
    finally:
        plugin._RUNNING.discard(plugin._view_key(bv))
    asked = [name for name, _args in bn.PROMPTS]
    assert "get_open_filename_input" not in asked and "get_save_filename_input" not in asked
    assert any("already running on this view" in t for _l, t, _g in bn.LOG)
    assert not (tmp_path / "result.json").exists()


# --------------------------------------------------------------------------- report rendering


def test_value_overflow_is_rendered_inside_its_site():
    many = DISPLAY_LIMIT + 7
    verdicts = classify({"callback_address": 1, "callback": {"returns": [
        {"address": 0x2, "values": list(range(1, many + 1))},
        {"address": 0x3, "values": ["E_ACCESSDENIED", -5]}]}})
    plain = plaintext_report(verdicts, "t")
    assert f"or {DISPLAY_LIMIT} (and at least 7 more values, of {many}), 0x3 returns 0x80070005 or -5" in plain
    assert f"and at least 7 more (of {many})" not in plain
    assert "more values, of" in markdown_report(verdicts, "t")


@pytest.mark.parametrize("value, shown", [
    (-2147024891, "0x80070005"),
    (-0x80000000, "0x80000000"),
    (-0x3FFFFFDE, "0xc0000022"),
    (-0x10000, "-0x10000"),
    (-1, "-1"),
    (0x80070005, "0x80070005"),
])
def test_negative_32_bit_status_values_render_unsigned(value, shown):
    plain = plaintext_report(classify({"callback_address": 1, "callback": {
        "returns": [{"address": 1, "values": [value]}]}}), "t")
    assert f"returns {shown}\n" in plain
