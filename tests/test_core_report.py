"""Serializing verdicts to the tool result and to human-readable text."""

from __future__ import annotations

from rpc_callback_triviality.core.classify import classify
from rpc_callback_triviality.core.report import (
    DISPLAY_LIMIT,
    markdown_report,
    plaintext_report,
    rpc_callback_triviality,
    to_dict,
    verdict_to_dict,
)

ALWAYS_ALLOW_REG = {
    "interface": "d9b06932-bf6b-4e4e-9d02-32d1e56e1254",
    "interface_name": "LSM",
    "callback_address": 0x1000,
    "callback_name": "LsmSecurityCallback",
    "callback": {"returns": [{"address": 0x1100, "values": ["RPC_S_OK"]}], "callees": ["memset"], "branches": []},
}
REAL_CHECK_REG = {
    "callback_address": 0x2000,
    "callback": {"returns": [{"address": 0x2100, "values": [0]}, {"address": 0x2120, "values": [5]}],
                 "callees": ["RpcServerInqCallAttributes"],
                 "branches": [{"address": 0x2050, "operand": "ProcNum", "relation": "=="}]},
}
ATTRIBUTE_BLIND_REG = {"callback_address": 0x3000, "callback": {"returns": [{"values": [5]}], "callees": ["memcpy"]}}
NO_CALLBACK_REG = {"interface_name": "NoGuard"}
ALL = [ALWAYS_ALLOW_REG, REAL_CHECK_REG, ATTRIBUTE_BLIND_REG, NO_CALLBACK_REG]


def test_to_dict_summary_and_counts():
    result = to_dict(classify(ALL))
    assert result["registration_count"] == 4
    assert result["counts"] == {"always-allow": 1, "attribute-blind": 1, "real-check": 1, "no-callback": 1}
    assert result["trivial_count"] == 2
    assert len(result["verdicts"]) == 4


def test_verdict_to_dict_row_shape():
    verdict = classify(REAL_CHECK_REG)[0]
    row = verdict_to_dict(verdict)
    assert row["verdict"] == "real-check" and row["is_trivial"] is False
    assert row["reads_attributes"] is True and row["return_count"] == 2
    assert row["deciding_return_count"] == 1 and row["deciding_returns"][0]["values"] == [5]
    assert row["attribute_reads"][0]["kind"] == "call_attributes"
    assert row["authorization_branches"][0]["category"] == "procnum"
    assert row["callback_address"] == 0x2000


def test_always_allow_row_names_every_return():
    row = verdict_to_dict(classify(ALWAYS_ALLOW_REG)[0])
    assert row["verdict"] == "always-allow" and row["is_trivial"] is True
    assert row["all_returns_allow"] is True and row["deciding_return_count"] == 1


def test_rpc_callback_triviality_tool_entry():
    result = rpc_callback_triviality({"registrations": ALL})
    assert result["trivial_count"] == 2 and result["verdicts"][0]["verdict"] == "always-allow"


def test_markdown_report_lists_each_registration():
    markdown = markdown_report(classify(ALL), "srvsvc")
    assert markdown.startswith("# srvsvc")
    assert "always-allow: 1, attribute-blind: 1, real-check: 1, no-callback: 1" in markdown
    assert "## LsmSecurityCallback: always-allow" in markdown
    assert "Reads call attributes: no" in markdown  # the always-allow row reads none here
    assert "procnum@0x2050" in markdown  # the real-check row's authorization branch


def test_markdown_only_findings_hides_real_check_and_no_callback():
    markdown = markdown_report(classify(ALL), "t", only_findings=True)
    assert "Showing only the trivial callbacks" in markdown
    assert "always-allow" in markdown and "attribute-blind" in markdown
    assert ": real-check" not in markdown and ": no-callback" not in markdown


def test_only_findings_surfaces_fail_open_no_callback():
    # A registration with no security callback but RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH set is
    # fail-open (the runtime does not filter unauthenticated callers); it must not be dropped from
    # the findings-only view even though it is not a triviality class.
    fail_open = {"interface_name": "VulnIface", "flags": ["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH"]}
    verdicts = classify([fail_open])
    markdown = markdown_report(verdicts, "t", only_findings=True)
    assert "VulnIface: no-callback" in markdown
    assert "No registrations to report." not in markdown
    plaintext = plaintext_report(verdicts, "t", only_findings=True)
    assert "VulnIface" in plaintext
    # a plain no-callback (no fail-open flag) is still not a finding
    plain = classify([{"interface_name": "Guarded"}])
    assert "No registrations to report." in markdown_report(plain, "t", only_findings=True)


def test_result_dict_is_json_serializable_for_accepted_values():
    # Every value the core accepts must stay JSON-serializable; an oversized status is rejected
    # (not turned into an un-serializable arbitrary-magnitude integer).
    import json

    data = {"registrations": [{"callback_address": 0x1,
                               "callback": {"returns": [{"values": [0xC0000022, "0x80070005", -5]}]}}]}
    result = rpc_callback_triviality(data)
    json.dumps(result)  # must not raise


def test_markdown_no_rows_to_report():
    only_real = {"callback_address": 0x1, "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                                       "callees": ["RpcServerInqCallAttributes"]}}
    markdown = markdown_report(classify(only_real), "t", only_findings=True)
    assert "No registrations to report." in markdown


def test_markdown_handles_empty_input():
    markdown = markdown_report(classify([]), "t")
    assert "Registrations: 0" in markdown and "No registrations to report." in markdown


def test_plaintext_report():
    text = plaintext_report(classify(ALL), "srvsvc")
    assert "Registrations: 4" in text
    assert "[always-allow] LsmSecurityCallback" in text
    assert "reads call attributes: yes" in text  # the real-check row
    assert "why:" in text


def test_plaintext_only_findings_no_rows():
    only_real = {"callback_address": 0x1, "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                                       "callees": ["RpcServerInqCallAttributes"]}}
    text = plaintext_report(classify(only_real), "t", only_findings=True)
    assert "No registrations to report." in text


def test_report_caps_named_sites_without_silent_truncation():
    many = DISPLAY_LIMIT + 8
    reg = {"callback_address": 0x1, "callback": {
        "returns": [{"address": 0x100 + i, "values": [5]} for i in range(many)],
        "callees": [],
        "branches": [{"address": 0x900 + i, "operand": "ProcNum"} for i in range(many)]}}
    verdicts = classify(reg)
    markdown = markdown_report(verdicts, "t")
    plaintext = plaintext_report(verdicts, "t")
    assert f"and at least {many - DISPLAY_LIMIT} more" in markdown  # parens are Markdown-escaped
    assert f"and at least {many - DISPLAY_LIMIT} more (of {many})" in plaintext
    # the full counts are always reported in the dict (no silent loss)
    row = verdict_to_dict(verdicts[0])
    assert row["deciding_return_count"] == many and len(row["deciding_returns"]) == many


def test_markdown_escapes_and_handles_unknown_address():
    reg = {"callback": {"returns": [{"values": [5]}], "callees": []}}  # no address -> "unknown"
    markdown = markdown_report(classify(reg), "t")
    assert "Callback: unknown" in markdown


def test_report_uses_interface_name_then_index_for_heading():
    by_interface = {"interface_name": "Srvsvc", "callback_address": 0x1,
                    "callback": {"returns": [{"values": [5]}], "callees": []}}
    anonymous = {"callback_address": 0x2, "callback": {"returns": [{"values": [5]}], "callees": []}}
    markdown = markdown_report(classify([by_interface, anonymous]), "t")
    assert "## Srvsvc: attribute-blind" in markdown
    assert "registration 1: attribute-blind" in markdown


def test_only_findings_heading_keeps_the_input_index():
    # With onlyFindings the anonymous registration must keep its input index (the position of its
    # row in the exported verdicts list), not its position among the shown rows.
    real = {"callback_address": 0x1, "callback": {"returns": [{"values": [0]}, {"values": [5]}],
                                                  "callees": ["RpcServerInqCallAttributes"]}}
    anonymous = {"callback_address": 0x2, "callback": {"returns": [{"values": [5]}], "callees": []}}
    verdicts = classify([real, real, anonymous])
    assert to_dict(verdicts)["verdicts"][2]["verdict"] == "attribute-blind"
    markdown = markdown_report(verdicts, "t", only_findings=True)
    assert "registration 2: attribute-blind" in markdown
    assert "registration 0" not in markdown
    plain = plaintext_report(verdicts, "t", only_findings=True)
    assert "[attribute-blind] registration 2 (callback 0x2)" in plain
    assert "registration 0" not in plain
