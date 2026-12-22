"""Value-set analysis over the return operands of a security callback.

The caller supplies, for each return point of the callback, the value-set of the
status the callback returns there (a possible-value-set analysis of the return
operand, or any tool that produces it).  This module normalizes
those facts into :class:`~.model.ReturnSite` objects and summarizes them: whether
the callback is known to return only ``RPC_S_OK`` on every path (the always-allow
shape), and which sites deny or are unresolved.

A return value may be given as an integer status, a numeric string (``"5"``,
``"0x80070005"``), the string ``"RPC_S_OK"`` (normalized to ``0``) or one of the
common deny status names in :data:`STATUS_NAMES` (``"RPC_S_ACCESS_DENIED"`` and so
on).  The module is pure: no I/O, no shared state; it raises only
:class:`~.errors.ParseError` on malformed facts.
"""

from __future__ import annotations

from typing import Any, Optional, Sequence, Tuple

from .errors import ParseError
from .model import RPC_S_OK, ReturnSite

__all__ = [
    "MAX_RETURNS",
    "MAX_STATUS_BITS",
    "MAX_VALUES",
    "STATUS_NAMES",
    "all_return_allow",
    "all_return_deny",
    "normalize_return_site",
    "normalize_returns",
]

#: Most return sites accepted for one callback; a larger list is rejected rather than processed.
MAX_RETURNS = 1 << 16
#: Most concrete values accepted in one return site's value-set.
MAX_VALUES = 1 << 12
#: Largest magnitude (in bits) of a single status value.  RPC/HRESULT/NTSTATUS codes are 32-bit;
#: 64 bits is a generous ceiling.  A larger integer is a malformed fact, not a status: it is
#: rejected as :class:`~.errors.ParseError` so the result dict stays JSON-serializable (a multi-
#: thousand-digit integer would make ``json.dumps`` raise, which base-16/8/2 strings slip past
#: CPython's decimal-only ``int_max_str_digits`` guard).
MAX_STATUS_BITS = 64

_OK_ALIASES = ("rpc_s_ok", "s_ok", "ok", "0")

#: Common deny status names (normalized like the ``RPC_S_OK`` aliases: lowercase, spaces removed,
#: ``-`` read as ``_``) mapped to their numeric values (winerror.h / ntstatus.h).  A disassembler
#: that shows constants by their enumeration name emits exactly these; any other name is still an
#: unknown status.
STATUS_NAMES = (
    ("rpc_s_access_denied", 5),
    ("error_access_denied", 5),
    ("e_accessdenied", 0x80070005),
    ("rpc_s_binding_has_no_auth", 1746),
    ("rpc_s_cannot_support", 1764),
    ("status_access_denied", 0xC0000022),
)


def _bounded_status(value: int, field: str) -> int:
    """``value`` itself when its magnitude is within :data:`MAX_STATUS_BITS`, else a ParseError."""
    if value.bit_length() > MAX_STATUS_BITS:
        raise ParseError(f"return status magnitude is too large ({value.bit_length()} bits); "
                         f"the limit is {MAX_STATUS_BITS} bits", field)
    return value


def _status_int(value: Any, field: str) -> int:
    """One return status value as an integer (``"RPC_S_OK"`` and ``0`` map to ``RPC_S_OK``).

    A string is parsed from its original text (``int(token, 0)``), not from an
    alias-normalized form, so a malformed value such as ``"1-000"`` or ``"1 000"`` is
    rejected rather than silently reinterpreted; only the ``RPC_S_OK`` aliases are
    matched case- and separator-insensitively.  Every accepted value is bounded by
    :data:`MAX_STATUS_BITS`.
    """
    if isinstance(value, bool):
        raise ParseError("return value must be an integer, got bool", field)
    if isinstance(value, int):
        return _bounded_status(value, field)
    if isinstance(value, str):
        stripped = value.strip()
        alias = stripped.lower().replace(" ", "").replace("-", "_")
        if alias in _OK_ALIASES:
            return RPC_S_OK
        for name, number in STATUS_NAMES:
            if alias == name:
                return number
        try:
            parsed = int(stripped, 0)
        except ValueError:
            raise ParseError(f"unknown return status {value!r}", field) from None
        return _bounded_status(parsed, field)
    raise ParseError(f"return value must be an integer or a status name, got {type(value).__name__}", field)


def _parse_values(raw: Any, field: str) -> Tuple[Tuple[int, ...], bool]:
    """``(values, present)`` for the value-set ``raw`` (``present`` is False when none was given)."""
    if raw is None:
        return (), False
    if isinstance(raw, (int, str)) and not isinstance(raw, bool):
        return (_status_int(raw, field),), True
    if not isinstance(raw, (list, tuple)):
        raise ParseError("return values must be a list, an integer or 'RPC_S_OK'", field)
    if len(raw) > MAX_VALUES:
        raise ParseError(f"too many return values ({len(raw)}); the limit is {MAX_VALUES}", field)
    if not raw:
        # An empty value-set carries no concrete status, so the site is not resolved: it must not
        # default ``resolved`` to True (which would echo a contradictory resolved-but-valueless site).
        return (), False
    return tuple(_status_int(item, field) for item in raw), True


def normalize_return_site(obj: Any, index: int = 0) -> ReturnSite:
    """Normalize one return-site fact into a :class:`~.model.ReturnSite`.

    ``obj`` is ``{"address": int, "values": [int, ...], "resolved": bool}``; ``value``
    (a scalar) is accepted in place of ``values``.  When no value-set is given, or
    ``resolved`` is False, the site is unresolved and cannot be claimed to return
    ``RPC_S_OK``.
    """
    field = f"returns[{index}]"
    if not isinstance(obj, dict):
        raise ParseError(f"a return site must be an object, got {type(obj).__name__}", field)
    address = _opt_int(obj.get("address"), f"{field}.address")
    if "values" in obj:
        values, present = _parse_values(obj.get("values"), f"{field}.values")
    elif "value" in obj:
        values, present = _parse_values(obj.get("value"), f"{field}.value")
    else:
        values, present = (), False
    resolved_raw = obj.get("resolved")
    if resolved_raw is None:
        resolved = present
    elif isinstance(resolved_raw, bool):
        resolved = resolved_raw
    else:
        raise ParseError("resolved must be a boolean", f"{field}.resolved")
    return ReturnSite(address=address, values=values, resolved=resolved)


def normalize_returns(raw: Any) -> Tuple[ReturnSite, ...]:
    """Normalize the list of return-site facts (a missing list is taken as none)."""
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ParseError("returns must be a list", "returns")
    if len(raw) > MAX_RETURNS:
        raise ParseError(f"too many return sites ({len(raw)}); the limit is {MAX_RETURNS}", "returns")
    return tuple(normalize_return_site(item, index) for index, item in enumerate(raw))


def all_return_allow(sites: Sequence[ReturnSite]) -> bool:
    """Whether there is at least one return site and every one returns only ``RPC_S_OK``."""
    return bool(sites) and all(site.is_allow for site in sites)


def all_return_deny(sites: Sequence[ReturnSite]) -> bool:
    """Whether there is at least one return site and every one is resolved to non-``RPC_S_OK`` values only.

    Such a callback denies every caller (fail-closed).  This is stricter than
    :attr:`~.model.ReturnSite.is_deny`, which holds when a site denies on SOME path.
    """
    return bool(sites) and all(site.only_denies for site in sites)


def _opt_int(value: Any, field: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"must be an integer, got {type(value).__name__}", field)
    return value
