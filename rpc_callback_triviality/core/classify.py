"""Classify each RPC interface registration's security callback into a strength class.

:func:`classify` takes the supplied analysis data - one entry per interface
registration, each with the interface identity, the resolved security-callback
address, and the callback body facts (the deep-verb output: return-site value-sets,
the callee inventory, explicit call-attribute reads, and branch/guard facts) - and
returns one :class:`~.model.CallbackVerdict` per registration.

The decision, most fail-open first:

1. ``always-allow`` when the body has return sites and every one is known to return
   only ``RPC_S_OK`` (:func:`~.returns.all_return_allow`).  The callback authorizes
   nothing regardless of the caller.
2. ``real-check`` when it is not always-allow and the body reads a call attribute /
   the auth client (:func:`~.attributes.attribute_reads`) or branches on the opnum,
   the authentication level, the client SID or the protocol sequence.
3. ``attribute-blind`` otherwise: it is not always-allow and it consults none of the
   caller's attributes, so whatever it returns is based on nothing about the caller.

A registration with no security callback is reported as ``no-callback`` (not a
triviality class), with a note that this is not automatically fail-open.  The module
is pure and raises only :class:`~.errors.ParseError`.
"""

from __future__ import annotations

from typing import Any, List, Optional, Sequence, Tuple

from .attributes import attribute_reads, classify_operand
from .errors import ParseError
from .model import (
    ALWAYS_ALLOW,
    ATTRIBUTE_BLIND,
    NO_CALLBACK,
    REAL_CHECK,
    Branch,
    CallbackVerdict,
    Registration,
)
from .returns import all_return_allow, normalize_returns

__all__ = ["MAX_BRANCHES", "MAX_FLAGS", "MAX_REGISTRATIONS", "classify", "classify_registration",
           "parse_registration"]

#: Most registrations classified in one call, and most branch facts per callback body.
MAX_REGISTRATIONS = 1 << 16
MAX_BRANCHES = 1 << 16
#: Most interface flags accepted on one registration; a larger list is rejected rather than processed
#: (every other caller-supplied list in the core is capped, so this one is too).
MAX_FLAGS = 1 << 16


def _opt_str(value: Any, field: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ParseError(f"must be a string, got {type(value).__name__}", field)
    return value


def _opt_int(value: Any, field: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"must be an integer, got {type(value).__name__}", field)
    return value


def _flags(raw: Any) -> Tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ParseError("flags must be a list", "flags")
    if len(raw) > MAX_FLAGS:
        raise ParseError(f"too many flags ({len(raw)}); the limit is {MAX_FLAGS}", "flags")
    out: List[str] = []
    for index, flag in enumerate(raw):
        if not isinstance(flag, str):
            raise ParseError(f"a flag must be a string, got {type(flag).__name__}", f"flags[{index}]")
        out.append(flag)
    return tuple(out)


def _branches(raw: Any) -> Tuple[Branch, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ParseError("branches must be a list", "branches")
    if len(raw) > MAX_BRANCHES:
        raise ParseError(f"too many branches ({len(raw)}); the limit is {MAX_BRANCHES}", "branches")
    out: List[Branch] = []
    for index, entry in enumerate(raw):
        field = f"branches[{index}]"
        if not isinstance(entry, dict):
            raise ParseError(f"a branch must be an object, got {type(entry).__name__}", field)
        operand = entry.get("operand")
        if operand is not None and not isinstance(operand, str):
            raise ParseError("operand must be a string", f"{field}.operand")
        relation = entry.get("relation")
        if relation is not None and not isinstance(relation, str):
            raise ParseError("relation must be a string", f"{field}.relation")
        address = _opt_int(entry.get("address"), f"{field}.address")
        category = entry.get("category")
        if category is not None and not isinstance(category, str):
            raise ParseError("category must be a string", f"{field}.category")
        resolved = category if category else classify_operand(operand)
        out.append(Branch(address=address, operand=operand, category=resolved, relation=relation))
    return tuple(out)


def parse_registration(obj: Any, index: int = 0) -> Registration:
    """Normalize one registration entry into a :class:`~.model.Registration`."""
    field = f"registrations[{index}]"
    if not isinstance(obj, dict):
        raise ParseError(f"a registration must be an object, got {type(obj).__name__}", field)
    interface = _opt_str(obj.get("interface"), f"{field}.interface")
    interface_name = _opt_str(obj.get("interface_name"), f"{field}.interface_name")
    callback_address = _opt_int(obj.get("callback_address"), f"{field}.callback_address")
    callback_name = _opt_str(obj.get("callback_name"), f"{field}.callback_name")
    flags = _flags(obj.get("flags"))
    body = obj.get("callback")
    if body is not None and not isinstance(body, dict):
        raise ParseError(f"callback must be an object, got {type(body).__name__}", f"{field}.callback")
    has_callback = body is not None or callback_address is not None
    if body is None:
        returns: Tuple = ()
        reads: Tuple = ()
        branches: Tuple[Branch, ...] = ()
    else:
        returns = normalize_returns(body.get("returns"))
        reads = attribute_reads(body.get("callees"), body.get("attribute_reads"))
        branches = _branches(body.get("branches"))
    return Registration(
        interface=interface,
        interface_name=interface_name,
        callback_address=callback_address,
        callback_name=callback_name,
        flags=flags,
        has_callback=has_callback,
        returns=returns,
        attribute_reads=reads,
        branches=branches,
    )


def classify_registration(reg: Registration) -> CallbackVerdict:
    """Classify one already-normalized registration into its :class:`~.model.CallbackVerdict`."""
    auth_branches = tuple(branch for branch in reg.branches if branch.is_authorization)
    reads_attributes = bool(reg.attribute_reads)
    all_allow = all_return_allow(reg.returns)
    notes: List[str] = []

    if not reg.has_callback:
        if reg.allow_callbacks_with_no_auth:
            notes.append("no security callback is registered, and RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH is set, "
                         "so unauthenticated callers are not filtered by the runtime")
        else:
            notes.append("no security callback is registered; without RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH the "
                         "runtime still filters unauthenticated calls, so this is not automatically fail-open")
        return CallbackVerdict(
            registration=reg,
            verdict=NO_CALLBACK,
            reads_attributes=False,
            all_returns_allow=False,
            deciding_returns=(),
            authorization_branches=(),
            reason="no security callback was registered",
            notes=tuple(notes),
        )

    non_allow = tuple(site for site in reg.returns if not site.is_allow)

    if all_allow:
        verdict = ALWAYS_ALLOW
        deciding = reg.returns
        reason = (f"every return site ({len(reg.returns)}) is known to return only RPC_S_OK, "
                  "so the callback allows every caller")
        if reads_attributes:
            notes.append("the body reads a call attribute but still returns RPC_S_OK on every path")
    elif reads_attributes or auth_branches:
        verdict = REAL_CHECK
        deciding = non_allow
        parts: List[str] = []
        if reads_attributes:
            parts.append(f"reads {len(reg.attribute_reads)} call attribute / auth-client fact(s)")
        if auth_branches:
            parts.append("branches on " + ", ".join(sorted({branch.category for branch in auth_branches})))
        reason = "the callback " + " and ".join(parts) if parts else "the callback performs a real check"
        if reads_attributes and not auth_branches:
            notes.append("a call attribute is read, but no ProcNum / auth-level / SID / protocol-sequence branch "
                         "was identified among the supplied facts")
        if not reg.returns:
            notes.append("no return sites were supplied; the verdict rests on the attribute read")
    else:
        verdict = ATTRIBUTE_BLIND
        deciding = non_allow
        if reg.returns:
            reason = ("the callback reads no call attribute or auth client, so its return value is based on "
                      "nothing about the caller's authenticated identity")
        else:
            reason = ("the callback reads no call attribute or auth client, and no return sites were supplied; "
                      "no identity-based authorization is evident")
            notes.append("no return sites were supplied; the verdict rests on the absence of any call-attribute read")
        # This verdict rests on the ABSENCE of a call-attribute / auth-client read and of an authorization
        # branch among the supplied facts.  Absence is also what an incomplete deep-verb extraction looks
        # like (no callee inventory or branch facts handed in), so the caveat is attached to every
        # attribute-blind verdict, not only to the no-return-site case, to keep a partial extraction from
        # being read as a proven fail-open finding.
        notes.append("this verdict rests on the absence of any call-attribute or auth-client read and of any "
                     "authorization branch in the supplied facts; if the callee inventory or branch facts "
                     "were not fully supplied, the callback may consult the caller's identity after all")

    return CallbackVerdict(
        registration=reg,
        verdict=verdict,
        reads_attributes=reads_attributes,
        all_returns_allow=all_allow,
        deciding_returns=deciding,
        authorization_branches=auth_branches,
        reason=reason,
        notes=tuple(notes),
    )


def _registration_entries(data: Any) -> Sequence[Any]:
    """The list of registration entries from the supplied data (one entry, a list, or a wrapper)."""
    if isinstance(data, dict):
        if "registrations" in data:
            entries = data.get("registrations")
            if not isinstance(entries, (list, tuple)):
                raise ParseError("registrations must be a list", "registrations")
            return entries
        return (data,)  # a single registration object
    if isinstance(data, (list, tuple)):
        return data
    raise ParseError("the analysis data must be an object or a list of registrations")


def classify(data: Any) -> Tuple[CallbackVerdict, ...]:
    """Classify every registration in ``data`` and return the verdicts in input order."""
    entries = _registration_entries(data)
    if len(entries) > MAX_REGISTRATIONS:
        raise ParseError(f"too many registrations ({len(entries)}); the limit is {MAX_REGISTRATIONS}",
                         "registrations")
    return tuple(classify_registration(parse_registration(entry, index)) for index, entry in enumerate(entries))
