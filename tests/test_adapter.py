"""The Binary Ninja adapter: reading, parsing and reporting, driven through the fake API."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest

from rpc_callback_triviality import bn_adapter as adapter

CVE_DATA = {"registrations": [
    {"interface_name": "LSM", "callback_address": 0x1000,
     "callback": {"returns": [{"address": 0x1100, "values": ["RPC_S_OK"]}], "callees": ["memset"]}}]}


def test_log_levels():
    for level in ("debug", "info", "warn", "error", "other"):
        adapter.log(level, f"message {level}")
    levels = [lvl for lvl, _t, _g in bn.LOG]
    assert levels == ["debug", "info", "warn", "error", "info"]
    assert all(g == adapter.LOGGER_NAME for _l, _t, g in bn.LOG)


def test_ui_enabled_reflects_state(monkeypatch):
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False


def test_read_input_file(tmp_path):
    path = tmp_path / "data.json"
    path.write_text(json.dumps(CVE_DATA), encoding="utf-8")
    assert json.loads(adapter.read_input_file(str(path))) == CVE_DATA


def test_read_input_file_missing(tmp_path):
    with pytest.raises(adapter.AdapterError, match="could not read"):
        adapter.read_input_file(str(tmp_path / "missing.json"))


def test_read_input_file_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_INPUT_BYTES", 4)
    path = tmp_path / "big.json"
    path.write_text("123456789", encoding="utf-8")
    with pytest.raises(adapter.AdapterError, match="larger than"):
        adapter.read_input_file(str(path))


def test_read_input_file_not_utf8(tmp_path):
    path = tmp_path / "bad.bin"
    path.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(adapter.AdapterError, match="not UTF-8"):
        adapter.read_input_file(str(path))


def test_classify_text_success():
    verdicts = adapter.classify_text(json.dumps(CVE_DATA))
    assert len(verdicts) == 1 and verdicts[0].verdict == "always-allow"


def test_classify_text_invalid_json():
    with pytest.raises(adapter.AdapterError, match="not valid JSON"):
        adapter.classify_text("{oops")


def test_classify_text_invalid_data():
    with pytest.raises(adapter.AdapterError, match="is invalid"):
        adapter.classify_text(json.dumps({"registrations": [{"callback_address": "x"}]}))


def test_classify_text_deeply_nested_json_is_an_adapter_error():
    # CPython's JSON scanner raises RecursionError (not a ValueError/TypeError) on deep nesting;
    # it must still surface as AdapterError, not escape classify_text as a raw RecursionError.
    text = "[" * 20000 + "]" * 20000
    with pytest.raises(adapter.AdapterError, match="not valid JSON"):
        adapter.classify_text(text)


def test_report_for_shapes():
    verdicts = adapter.classify_text(json.dumps(CVE_DATA))
    markdown, plaintext, result = adapter.report_for(verdicts, "title")
    assert markdown.startswith("# title") and "Registrations" in plaintext
    assert result["trivial_count"] == 1


def test_report_for_only_findings():
    data = {"registrations": [{"callback_address": 0x1,
                               "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                            "callees": ["RpcServerInqCallAttributes"]}}]}
    verdicts = adapter.classify_text(json.dumps(data))
    markdown, _plain, _result = adapter.report_for(verdicts, "t", only_findings=True)
    assert "No registrations to report." in markdown  # the one real-check row is hidden


def test_show_report_without_ui_logs():
    adapter.show_report(None, "t", "# md", "plain")
    assert any(t == "plain" for _l, t, _g in bn.LOG)
    assert not bn.REPORTS


def test_show_report_on_view():
    bn.STATE["ui"] = True
    bv = bn.BinaryView(b"")
    adapter.show_report(bv, "t", "# md", "plain")
    view, title, markdown, plaintext = bn.REPORTS[-1]
    assert view is bv and title == "t" and markdown == "# md" and plaintext == "plain"


def test_show_report_without_view_uses_module_report():
    bn.STATE["ui"] = True
    adapter.show_report(None, "t", "# md", "plain")
    view, title, _md, _plain = bn.REPORTS[-1]
    assert view is None and title == "t"


def test_show_report_falls_back_when_view_report_raises():
    bn.STATE["ui"] = True

    class Bad:
        def show_markdown_report(self, *args):
            raise RuntimeError("no")

    adapter.show_report(Bad(), "t", "# md", "plain")
    assert bn.REPORTS and bn.REPORTS[-1][0] is None


def test_show_report_logs_when_module_report_raises(monkeypatch):
    bn.STATE["ui"] = True
    monkeypatch.setattr(bn, "show_markdown_report", lambda *a, **k: 1 / 0)
    adapter.show_report(None, "t", "# md", "plain")
    assert any("could not show the report" in t for _l, t, _g in bn.LOG)
    assert any(t == "plain" for _l, t, _g in bn.LOG)


def test_file_name_and_saved_filename():
    assert adapter.file_name(bn.BinaryView(b"", filename="C:/x/lsm.dll")) == "lsm.dll"
    assert adapter.file_name(bn.BinaryView(b"", filename="")) == "view"
    assert adapter.saved_filename(bn.BinaryView(b"", filename="lsm.dll")) == "lsm.dll.callback-triviality.json"


def test_file_name_when_view_raises():
    class Bad:
        @property
        def file(self):
            raise RuntimeError("no")

    assert adapter.file_name(Bad()) == "view"
