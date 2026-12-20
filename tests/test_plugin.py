"""The Binary Ninja commands, settings and reporting, driven through the fake API."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest

from rpc_callback_triviality import plugin

ALWAYS_ALLOW = {"callback_address": 0x1000,
                "callback": {"returns": [{"values": ["RPC_S_OK"]}], "callees": ["memset"]}}
REAL_CHECK = {"callback_address": 0x2000,
              "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                           "callees": ["RpcServerInqCallAttributes"],
                           "branches": [{"operand": "ProcNum", "relation": "=="}]}}
DATA = {"registrations": [ALWAYS_ALLOW, REAL_CHECK]}


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    yield


@pytest.fixture
def ui():
    bn.STATE["ui"] = True
    yield
    bn.STATE["ui"] = False


def _write(tmp_path, name, obj):
    path = tmp_path / name
    path.write_text(json.dumps(obj), encoding="utf-8")
    return str(path)


def test_settings_registered_and_read():
    assert bn.Settings().contains(plugin._key("onlyFindings"))
    assert plugin._setting_bool("onlyFindings") is False
    assert plugin._setting_bool("showReport") is True
    bn.Settings().set_bool(plugin._key("onlyFindings"), True)
    bn.Settings().set_bool(plugin._key("showReport"), False)
    assert plugin._setting_bool("onlyFindings") is True
    assert plugin._setting_bool("showReport") is False


def test_settings_defaults_when_backend_fails(monkeypatch):
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, key, resource=None: 1 / 0)
    assert plugin._setting_bool("showReport") is True
    assert plugin._setting_bool("onlyFindings") is False


def test_settings_registration_failure_is_logged(monkeypatch):
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert sum("could not be registered" in t for _l, t, _g in bn.LOG) == len(plugin.SETTINGS)


def test_classify_from_text_reports(ui):
    bn.queue_response("get_text_line_input", json.dumps(DATA))
    bv = bn.BinaryView(b"\x00" * 16, filename="lsm.dll")
    verdicts = plugin.classify_from_text(bv)
    assert verdicts is not None and len(verdicts) == 2 and verdicts[0].verdict == "always-allow"
    view, title, markdown, _plain = bn.REPORTS[-1]
    assert view is bv and title.endswith("pasted data")
    assert "always-allow" in markdown


def test_classify_from_text_cancelled():
    assert plugin.classify_from_text(bn.BinaryView(b"")) is None


def test_classify_from_text_empty_is_an_error():
    bn.queue_response("get_text_line_input", "   ")
    assert plugin.classify_from_text(bn.BinaryView(b"")) is None
    assert any("no analysis data" in t for _l, t, _g in bn.LOG)


def test_classify_from_text_invalid_json_is_an_error():
    bn.queue_response("get_text_line_input", "{not json")
    assert plugin.classify_from_text(bn.BinaryView(b"")) is None
    assert any("not valid JSON" in t for _l, t, _g in bn.LOG)


def test_classify_from_text_invalid_data_is_an_error():
    bn.queue_response("get_text_line_input", json.dumps({"registrations": [{"callback_address": "x"}]}))
    assert plugin.classify_from_text(bn.BinaryView(b"")) is None
    assert any("is invalid" in t for _l, t, _g in bn.LOG)


def test_only_findings_setting_hides_real_check(ui):
    bn.Settings().set_bool(plugin._key("onlyFindings"), True)
    bn.queue_response("get_text_line_input", json.dumps({"registrations": [REAL_CHECK]}))
    plugin.classify_from_text(bn.BinaryView(b""))
    _view, _title, markdown, _plain = bn.REPORTS[-1]
    assert "No registrations to report." in markdown


def test_classify_from_file_reports(tmp_path, ui):
    path = _write(tmp_path, "data.json", DATA)
    bn.queue_response("get_open_filename_input", path)
    verdicts = plugin.classify_from_file(bn.BinaryView(b""))
    assert verdicts is not None and len(verdicts) == 2


def test_classify_from_file_cancelled():
    bn.queue_response("get_open_filename_input", "")
    assert plugin.classify_from_file(bn.BinaryView(b"")) is None


def test_classify_from_file_unreadable(tmp_path):
    bn.queue_response("get_open_filename_input", str(tmp_path / "missing.json"))
    assert plugin.classify_from_file(bn.BinaryView(b"")) is None
    assert any("could not read" in t for _l, t, _g in bn.LOG)


def test_show_report_off_logs_plaintext():
    bn.Settings().set_bool(plugin._key("showReport"), False)
    bn.queue_response("get_text_line_input", json.dumps(DATA))
    verdicts = plugin.classify_from_text(bn.BinaryView(b""))
    assert verdicts is not None and not bn.REPORTS
    assert any("Registrations: 2" in t for _l, t, _g in bn.LOG)


def test_export_writes_result(tmp_path):
    path = _write(tmp_path, "data.json", DATA)
    out = tmp_path / "result.json"
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", str(out))
    written = plugin.classify_file_and_export(bn.BinaryView(b"", filename="lsm.dll"))
    assert written == str(out)
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["registration_count"] == 2 and result["trivial_count"] == 1
    assert result["verdicts"][0]["verdict"] == "always-allow"


def test_export_cancelled_before_file(tmp_path):
    bn.queue_response("get_open_filename_input", "")
    assert plugin.classify_file_and_export(bn.BinaryView(b"")) is None


def test_export_cancelled_before_output(tmp_path):
    path = _write(tmp_path, "data.json", DATA)
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", "")
    assert plugin.classify_file_and_export(bn.BinaryView(b"")) is None


def test_export_invalid_data(tmp_path):
    path = _write(tmp_path, "data.json", {"registrations": [{"callback_address": "x"}]})
    bn.queue_response("get_open_filename_input", path)
    assert plugin.classify_file_and_export(bn.BinaryView(b"")) is None
    assert any("is invalid" in t for _l, t, _g in bn.LOG)


def test_safe_wrapper_catches_exceptions(monkeypatch, ui):
    monkeypatch.setattr(plugin, "classify_from_text", lambda bv: 1 / 0)
    wrapped = plugin._safe(plugin.classify_from_text)
    assert wrapped(bn.BinaryView(b"")) is None
    assert any("failed" in t for lvl, t, _g in bn.LOG if lvl == "error")


def test_guard_never_raises():
    guard = plugin._guard(lambda bv: 1 / 0)
    assert guard(None) is False


def test_valid_view_guard():
    assert plugin._valid_view(bn.BinaryView(b"")) is True
    assert plugin._valid_view(None) is False


def test_report_without_ui_logs_plaintext():
    bn.queue_response("get_text_line_input", json.dumps(DATA))
    verdicts = plugin.classify_from_text(bn.BinaryView(b""))
    assert verdicts is not None and not bn.REPORTS
    assert any("Registrations: 2" in t for _l, t, _g in bn.LOG)


def test_message_box_shown_on_error(ui):
    bn.queue_response("get_text_line_input", "{bad json")
    assert plugin.classify_from_text(bn.BinaryView(b"")) is None
    assert bn.MESSAGES and bn.MESSAGES[-1][0] == plugin.TITLE
