"""The Binary Ninja commands, settings and reporting, driven through the fake API."""

from __future__ import annotations

import copy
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


def _paste(text):
    """Script the analysis-data text as the UI asks for it: the multi-line form field."""
    bn.queue_response("get_form_input", {plugin._TEXT_PROMPT: text})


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
    _paste(json.dumps(DATA))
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
    _paste(json.dumps({"registrations": [REAL_CHECK]}))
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
    bn.queue_response("get_save_filename_input", str(tmp_path / "result.json"))
    assert plugin.classify_file_and_export(bn.BinaryView(b"")) is None
    assert any("is invalid" in t for _l, t, _g in bn.LOG)
    assert not (tmp_path / "result.json").exists()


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
    _paste("{bad json")
    assert plugin.classify_from_text(bn.BinaryView(b"")) is None
    assert bn.MESSAGES and bn.MESSAGES[-1][0] == plugin.TITLE


def test_second_command_on_the_same_view_is_refused_while_the_first_runs(monkeypatch):
    # Binary Ninja builds a fresh BinaryView wrapper per command call; the busy guard must match the
    # core view, not the Python object, or two classifications run on one view at once.
    first = bn.BinaryView(b"\x00" * 16, filename="lsm.dll")
    second = copy.copy(first)
    assert second is not first and id(second) != id(first) and second == first
    inner = []
    real_classify = plugin.adapter.classify_text

    def classify_and_relaunch(text):
        if not inner:
            bn.queue_response("get_text_line_input", json.dumps(DATA))
            inner.append(plugin.classify_from_text(second))
        return real_classify(text)

    monkeypatch.setattr(plugin.adapter, "classify_text", classify_and_relaunch)
    bn.queue_response("get_text_line_input", json.dumps(DATA))
    verdicts = plugin.classify_from_text(first)
    assert verdicts is not None and len(verdicts) == 2
    assert inner == [None]
    assert any("already running on this view" in t for _l, t, _g in bn.LOG)
    assert not plugin._RUNNING
    # Once the first task has finished, the same view can be classified again.
    bn.queue_response("get_text_line_input", json.dumps(DATA))
    assert plugin.classify_from_text(second) is not None


def test_commands_on_different_views_run_independently(monkeypatch):
    first = bn.BinaryView(b"", filename="a.dll")
    other = bn.BinaryView(b"", filename="b.dll")
    assert first != other
    inner = []
    launched = []
    real_classify = plugin.adapter.classify_text

    def classify_and_launch_other(text):
        if not launched:
            launched.append(True)
            bn.queue_response("get_text_line_input", json.dumps(DATA))
            inner.append(plugin.classify_from_text(other))
        return real_classify(text)

    monkeypatch.setattr(plugin.adapter, "classify_text", classify_and_launch_other)
    bn.queue_response("get_text_line_input", json.dumps(DATA))
    assert plugin.classify_from_text(first) is not None
    assert len(inner) == 1 and inner[0] is not None and len(inner[0]) == 2
    assert not plugin._RUNNING


def test_view_key_falls_back_to_id_for_an_unhashable_object():
    unhashable = []
    assert plugin._view_key(unhashable) == id(unhashable)


# --------------------------------------------------------------------------- reviewed improvements


def test_export_asks_for_the_output_before_the_background_task(tmp_path, monkeypatch):
    # The save dialog runs on the main thread, before the task starts; the task never prompts.
    path = _write(tmp_path, "data.json", DATA)
    out = tmp_path / "result.json"
    order = []
    real_classify = plugin.adapter.classify_text

    def classify(text):
        order.append(("classify", [name for name, _args in bn.PROMPTS]))
        return real_classify(text)

    monkeypatch.setattr(plugin.adapter, "classify_text", classify)
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", str(out))
    assert plugin.classify_file_and_export(bn.BinaryView(b"", filename="lsm.dll")) == str(out)
    assert order == [("classify", ["get_open_filename_input", "get_save_filename_input"])]
    save = [args for name, args in bn.PROMPTS if name == "get_save_filename_input"]
    assert save == [("Write the triviality result to", "*.json", "lsm.dll.callback-triviality.json")]


def test_export_cancelled_save_dialog_skips_classification(tmp_path, monkeypatch):
    path = _write(tmp_path, "data.json", DATA)
    monkeypatch.setattr(plugin.adapter, "classify_text", lambda text: pytest.fail("classified after cancel"))
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", None)
    assert plugin.classify_file_and_export(bn.BinaryView(b"")) is None
    assert not plugin._RUNNING


@pytest.mark.parametrize("cancel_at", ["classify", "report"])
def test_export_honors_cancel_and_writes_nothing(tmp_path, monkeypatch, cancel_at):
    path = _write(tmp_path, "data.json", DATA)
    out = tmp_path / "result.json"
    real_classify = plugin.adapter.classify_text
    real_report = plugin.adapter.report_for
    tasks = []
    real_init = plugin._ExportTask.__init__

    def init(self, *args, **kwargs):
        real_init(self, *args, **kwargs)
        tasks.append(self)

    def classify(text):
        verdicts = real_classify(text)
        if cancel_at == "classify":
            tasks[-1].cancel()
        return verdicts

    def report(*args, **kwargs):
        result = real_report(*args, **kwargs)
        if cancel_at == "report":
            tasks[-1].cancel()
        return result

    monkeypatch.setattr(plugin._ExportTask, "__init__", init)
    monkeypatch.setattr(plugin.adapter, "classify_text", classify)
    monkeypatch.setattr(plugin.adapter, "report_for", report)
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", str(out))
    assert plugin.classify_file_and_export(bn.BinaryView(b"")) is None
    assert not out.exists()
    assert any(level == "warn" and "cancelled" in t for level, t, _g in bn.LOG)
    assert not plugin._RUNNING


def test_export_task_without_an_output_writes_nothing(tmp_path):
    task = plugin._ExportTask(bn.BinaryView(b""), json.dumps(DATA), "export")
    task.start()
    assert task.written is None and task.verdicts is not None


def test_text_prompt_is_multiline_with_a_ui(ui):
    _paste(json.dumps(DATA))
    verdicts = plugin.classify_from_text(bn.BinaryView(b""))
    assert verdicts is not None and len(verdicts) == 2
    names = [name for name, _args in bn.PROMPTS]
    assert "get_form_input" in names and "get_text_line_input" not in names
    form = [args for name, args in bn.PROMPTS if name == "get_form_input"]
    assert form == [(plugin.TITLE, [plugin._TEXT_PROMPT])]


def test_multiline_text_keeps_line_structure(ui):
    pretty = json.dumps(DATA, indent=2)
    assert "\n" in pretty
    _paste(pretty)
    verdicts = plugin.classify_from_text(bn.BinaryView(b""))
    assert verdicts is not None and [v.verdict for v in verdicts] == ["always-allow", "real-check"]


def test_multiline_form_cancelled(ui):
    assert plugin.classify_from_text(bn.BinaryView(b"")) is None
    assert any(name == "get_form_input" for name, _args in bn.PROMPTS)
    assert not bn.REPORTS


def test_text_prompt_is_a_single_line_without_a_ui():
    bn.queue_response("get_text_line_input", json.dumps(DATA))
    assert plugin.classify_from_text(bn.BinaryView(b"")) is not None
    names = [name for name, _args in bn.PROMPTS]
    assert "get_text_line_input" in names and "get_form_input" not in names


def test_text_prompt_falls_back_without_the_form_api(ui, monkeypatch):
    monkeypatch.delattr(bn, "MultilineTextField")
    bn.queue_response("get_text_line_input", json.dumps(DATA))
    assert plugin.classify_from_text(bn.BinaryView(b"")) is not None
    assert [name for name, _args in bn.PROMPTS] == ["get_text_line_input"]
