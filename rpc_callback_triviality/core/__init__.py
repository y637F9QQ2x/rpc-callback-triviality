"""Pure-Python core of RPC Security-Callback Triviality Verdict (no Binary Ninja, no I/O, no shared state)."""

from __future__ import annotations

from .attributes import MAX_ATTRIBUTE_READS, MAX_CALLEES, attribute_kind, attribute_reads, classify_operand
from .classify import MAX_BRANCHES, MAX_REGISTRATIONS, classify, classify_registration, parse_registration
from .errors import ParseError, RpcCallbackError
from .model import (
    ALWAYS_ALLOW,
    ATTRIBUTE_BLIND,
    AUTHORIZATION_CATEGORIES,
    CLASSES,
    NO_CALLBACK,
    REAL_CHECK,
    RPC_S_OK,
    SEVERITY_ORDER,
    AttributeRead,
    Branch,
    CallbackVerdict,
    Registration,
    ReturnSite,
)
from .report import (
    DISPLAY_LIMIT,
    markdown_report,
    plaintext_report,
    rpc_callback_triviality,
    to_dict,
    verdict_to_dict,
)
from .returns import MAX_RETURNS, MAX_VALUES, all_return_allow, normalize_return_site, normalize_returns

__all__ = [
    "ALWAYS_ALLOW",
    "ATTRIBUTE_BLIND",
    "AUTHORIZATION_CATEGORIES",
    "AttributeRead",
    "Branch",
    "CLASSES",
    "CallbackVerdict",
    "DISPLAY_LIMIT",
    "MAX_ATTRIBUTE_READS",
    "MAX_BRANCHES",
    "MAX_CALLEES",
    "MAX_REGISTRATIONS",
    "MAX_RETURNS",
    "MAX_VALUES",
    "NO_CALLBACK",
    "ParseError",
    "REAL_CHECK",
    "RPC_S_OK",
    "Registration",
    "ReturnSite",
    "RpcCallbackError",
    "SEVERITY_ORDER",
    "all_return_allow",
    "attribute_kind",
    "attribute_reads",
    "classify",
    "classify_operand",
    "classify_registration",
    "markdown_report",
    "normalize_return_site",
    "normalize_returns",
    "parse_registration",
    "plaintext_report",
    "rpc_callback_triviality",
    "to_dict",
    "verdict_to_dict",
]
