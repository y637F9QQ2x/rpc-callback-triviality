"""Value-set analysis over return operands."""

from __future__ import annotations

import pytest

from rpc_callback_triviality.core.errors import ParseError
from rpc_callback_triviality.core.returns import (
    MAX_RETURNS,
    MAX_STATUS_BITS,
    MAX_VALUES,
    all_return_allow,
    normalize_return_site,
    normalize_returns,
)


def test_values_list_of_ints():
    site = normalize_return_site({"address": 0x10, "values": [0, 5]})
    assert site.address == 0x10 and site.values == (0, 5) and site.resolved is True
    assert site.is_deny and not site.is_allow


def test_rpc_s_ok_string_maps_to_zero():
    site = normalize_return_site({"values": ["RPC_S_OK"]})
    assert site.values == (0,) and site.is_allow


def test_ok_aliases_and_hex_strings():
    assert normalize_return_site({"values": ["ok"]}).values == (0,)
    assert normalize_return_site({"values": ["0x5"]}).values == (5,)
    assert normalize_return_site({"values": ["S-OK"]}).values == (0,)


def test_scalar_value_shorthand():
    assert normalize_return_site({"value": 5}).values == (5,)
    assert normalize_return_site({"value": "RPC_S_OK"}).values == (0,)


def test_missing_value_set_is_unresolved():
    site = normalize_return_site({"address": 0x10})
    assert site.values == () and site.resolved is False and site.is_unresolved


def test_resolved_flag_overrides():
    site = normalize_return_site({"values": [0], "resolved": False})
    assert site.resolved is False and site.is_unresolved
    assert normalize_return_site({"resolved": True}).resolved is True


def test_bad_return_site_type():
    with pytest.raises(ParseError, match="must be an object"):
        normalize_return_site(5, 0)


def test_bad_value_type():
    with pytest.raises(ParseError, match="integer"):
        normalize_return_site({"values": [1.5]})
    with pytest.raises(ParseError, match="integer, got bool"):
        normalize_return_site({"values": [True]})


def test_unknown_status_string():
    with pytest.raises(ParseError, match="unknown return status"):
        normalize_return_site({"values": ["ACCESS_DENIED"]})


def test_oversized_hex_status_string_is_rejected_not_accepted():
    # A huge hex/oct/bin status string slips past CPython's decimal-only int-string-length guard;
    # the core must reject it as ParseError so the result stays JSON-serializable, not build an
    # arbitrary-magnitude integer that later makes json.dumps raise.
    with pytest.raises(ParseError, match="magnitude is too large"):
        normalize_return_site({"values": ["0x" + "f" * 20000]})
    with pytest.raises(ParseError, match="magnitude is too large"):
        normalize_return_site({"values": [1 << (MAX_STATUS_BITS + 1)]})
    with pytest.raises(ParseError, match="magnitude is too large"):
        normalize_return_site({"values": [-(1 << (MAX_STATUS_BITS + 1))]})


def test_in_range_status_values_are_accepted():
    # Real 32-bit RPC/HRESULT/NTSTATUS codes, signed and unsigned, are within the magnitude cap.
    assert normalize_return_site({"values": [0xC0000022]}).values == (0xC0000022,)
    assert normalize_return_site({"values": ["0x80070005"]}).values == (0x80070005,)


def test_malformed_numeric_strings_are_rejected_not_reinterpreted():
    # The alias-normalization must not corrupt numeric strings: "1-000" / "1 000" would become
    # 1000 if "-"/" " were stripped before int() parsing; they must be rejected instead.
    with pytest.raises(ParseError, match="unknown return status"):
        normalize_return_site({"values": ["1-000"]})
    with pytest.raises(ParseError, match="unknown return status"):
        normalize_return_site({"values": ["1 000"]})


def test_negative_status_is_consistent_between_int_and_string():
    # A negative status as an integer is accepted, so the same value as a string is too.
    assert normalize_return_site({"values": [-5]}).values == (-5,)
    assert normalize_return_site({"values": ["-5"]}).values == (-5,)


def test_empty_value_set_defaults_to_unresolved():
    # An empty value-set carries no concrete status; with resolved omitted the site must be
    # unresolved (not resolved-but-valueless, which would echo a contradictory site).
    site = normalize_return_site({"address": 0x10, "values": []})
    assert site.values == () and site.resolved is False and site.is_unresolved
    # an explicit resolved flag is still honored, but the site is still not an allow site
    explicit = normalize_return_site({"address": 0x10, "values": [], "resolved": True})
    assert explicit.resolved is True and not explicit.is_allow and explicit.is_unresolved


def test_values_must_be_a_list_or_scalar():
    with pytest.raises(ParseError, match="must be a list"):
        normalize_return_site({"values": {"a": 1}})


def test_too_many_values():
    with pytest.raises(ParseError, match="too many return values"):
        normalize_return_site({"values": [0] * (MAX_VALUES + 1)})


def test_bad_address_and_resolved():
    with pytest.raises(ParseError, match="must be an integer"):
        normalize_return_site({"address": "x"})
    with pytest.raises(ParseError, match="resolved must be a boolean"):
        normalize_return_site({"values": [0], "resolved": "yes"})


def test_normalize_returns_none_and_list():
    assert normalize_returns(None) == ()
    sites = normalize_returns([{"values": [0]}, {"values": [5]}])
    assert len(sites) == 2 and sites[0].is_allow and sites[1].is_deny


def test_normalize_returns_rejects_non_list():
    with pytest.raises(ParseError, match="returns must be a list"):
        normalize_returns({"values": [0]})


def test_normalize_returns_too_many():
    with pytest.raises(ParseError, match="too many return sites"):
        normalize_returns([{"values": [0]}] * (MAX_RETURNS + 1))


def test_all_return_allow():
    assert all_return_allow([normalize_return_site({"values": [0]})])
    assert not all_return_allow([])
    assert not all_return_allow([normalize_return_site({"values": [0]}), normalize_return_site({"values": [5]})])
    assert not all_return_allow([normalize_return_site({"address": 0x1})])  # unresolved blocks always-allow
