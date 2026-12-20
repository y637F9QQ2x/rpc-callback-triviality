"""The core's own exception types."""

from __future__ import annotations

import pytest

from rpc_callback_triviality.core.errors import ParseError, RpcCallbackError


def test_parse_error_is_an_rpc_error_and_a_value_error():
    assert issubclass(ParseError, RpcCallbackError)
    assert issubclass(ParseError, ValueError)


def test_parse_error_without_a_field():
    exc = ParseError("bad input")
    assert str(exc) == "bad input" and exc.reason == "bad input" and exc.field is None


def test_parse_error_with_a_field():
    exc = ParseError("must be an integer", field="callback_address")
    assert str(exc) == "callback_address: must be an integer"
    assert exc.reason == "must be an integer" and exc.field == "callback_address"


def test_parse_error_can_be_raised_and_caught_as_value_error():
    with pytest.raises(ValueError):
        raise ParseError("x")
