"""Detect reads of call attributes / the auth client, and classify branch operands.

Two concerns the classifier needs, both over facts the caller supplies (the callee
inventory and the branch/guard facts extracted from the callback body):

* Does the callback read any call attribute or auth client?  A callback that never
  reaches ``RpcServerInqCallAttributes`` and never touches ``RPC_CALL_ATTRIBUTES`` /
  ``RpcBindingInqAuthClient`` performs no identity-based authorization (the
  attribute-blind class).  :func:`attribute_reads` recognizes the attribute-source
  callees by name and folds in any explicit attribute-read facts.

* What does a branch test?  :func:`classify_operand` maps an operand name to one of
  ``procnum``, ``auth_level``, ``sid``, ``protseq`` or ``other`` by word-boundary
  tokens (not a bare substring, so ``stopnumber`` is not read as the opnum).

The module is pure: no I/O, no shared state; it raises only
:class:`~.errors.ParseError` on malformed facts.
"""

from __future__ import annotations

from typing import Any, List, Optional, Tuple

from .errors import ParseError
from .model import AttributeRead

__all__ = [
    "MAX_ATTRIBUTE_READS",
    "MAX_CALLEES",
    "attribute_kind",
    "attribute_reads",
    "classify_operand",
]

#: Most callee names and explicit attribute reads accepted for one callback body.
MAX_CALLEES = 1 << 16
MAX_ATTRIBUTE_READS = 1 << 16

#: Normalized (alphanumeric, lowercase) substrings of the RPC runtime functions that read a
#: call attribute or the auth client, each mapped to the category it reads.  Ordered most
#: specific first.  The substrings survive the ``I_`` prefix and the ``Ex`` / ``2`` suffixes.
_ATTRIBUTE_CALLEE_MARKERS = (
    ("inqcallattributes", "call_attributes"),
    ("inqauthclient", "auth_client"),
    ("inqauthinfo", "auth_info"),
    ("inqlocalclientpid", "local_pid"),
    ("inqsecuritycontext", "security_context"),
    ("inqwireid", "wire_identity"),
    ("impersonateclient", "impersonate"),
    ("isclientlocal", "client_local"),
    ("inqtransporttype", "transport_type"),
    ("getauthorizationcontextforclient", "authz_context"),
    ("inqclienttokenattributes", "token_attributes"),
    # The caller's network address / protocol sequence: the binding of the current call turned into
    # a string binding (to parse its protseq), or the connection addresses the runtime reports.
    # RpcStringBindingParse alone parses any string, so it is deliberately not a marker.
    ("inqremoteconnaddress", "remote_address"),
    ("inqlocalconnaddress", "local_address"),
    ("bindingserverfromclient", "server_binding"),
    ("bindingtostringbinding", "string_binding"),
)

#: Normalized substrings of the RPC_CALL_ATTRIBUTES struct / its typedef, for explicit reads.
_ATTRIBUTE_STRUCT_MARKERS = ("rpccallattributes", "callattributes")


def _normalize(name: Any) -> str:
    """Lowercase alphanumeric form of ``name`` (``I_RpcBindingInqAuthClientEx`` -> ``irpcbindinginqauthclientex``)."""
    return "".join(char for char in str(name).lower() if char.isalnum())


def attribute_kind(name: Any) -> Optional[str]:
    """The attribute category a callee ``name`` reads, or ``None`` when it reads none."""
    norm = _normalize(name)
    if not norm:
        return None
    for marker, kind in _ATTRIBUTE_CALLEE_MARKERS:
        if marker in norm:
            return kind
    if any(marker in norm for marker in _ATTRIBUTE_STRUCT_MARKERS):
        return "call_attributes"
    return None


def _read_from_entry(entry: Any, index: int) -> AttributeRead:
    """Normalize one explicit attribute-read fact (an object or a bare callee name)."""
    field = f"attribute_reads[{index}]"
    if isinstance(entry, str):
        kind = attribute_kind(entry) or "attribute"
        return AttributeRead(address=None, name=entry, kind=kind)
    if not isinstance(entry, dict):
        raise ParseError(f"an attribute read must be an object or a string, got {type(entry).__name__}", field)
    name = entry.get("name")
    if name is not None and not isinstance(name, str):
        raise ParseError("name must be a string", f"{field}.name")
    address = entry.get("address")
    if address is not None and (isinstance(address, bool) or not isinstance(address, int)):
        raise ParseError("address must be an integer", f"{field}.address")
    kind = entry.get("kind")
    if kind is not None and not isinstance(kind, str):
        raise ParseError("kind must be a string", f"{field}.kind")
    resolved_kind = kind or attribute_kind(name) or "attribute"
    return AttributeRead(address=address, name=name or resolved_kind, kind=resolved_kind)


def attribute_reads(callees: Any, explicit: Any) -> Tuple[AttributeRead, ...]:
    """Every call-attribute / auth-client read, from the callee inventory and explicit facts.

    ``callees`` is the body's callee name list; a callee recognized by
    :func:`attribute_kind` is an attribute read.  ``explicit`` is the list of
    attribute-read facts the caller may supply directly (for a struct-field read that
    is not a call).  Both are bounded; either may be ``None``.
    """
    reads: List[AttributeRead] = []
    if callees is not None:
        if not isinstance(callees, (list, tuple)):
            raise ParseError("callees must be a list", "callees")
        if len(callees) > MAX_CALLEES:
            raise ParseError(f"too many callees ({len(callees)}); the limit is {MAX_CALLEES}", "callees")
        for index, callee in enumerate(callees):
            if not isinstance(callee, str):
                raise ParseError(f"a callee must be a string, got {type(callee).__name__}", f"callees[{index}]")
            kind = attribute_kind(callee)
            if kind is not None:
                reads.append(AttributeRead(address=None, name=callee, kind=kind))
    if explicit is not None:
        if not isinstance(explicit, (list, tuple)):
            raise ParseError("attribute_reads must be a list", "attribute_reads")
        if len(explicit) > MAX_ATTRIBUTE_READS:
            raise ParseError(f"too many attribute reads ({len(explicit)}); the limit is {MAX_ATTRIBUTE_READS}",
                             "attribute_reads")
        for index, entry in enumerate(explicit):
            reads.append(_read_from_entry(entry, index))
    return tuple(reads)


#: Whole tokens that name the operand on their own.
_PROCNUM_WHOLE = frozenset(("opnum", "procnum", "opno", "procindex"))
_PROC_LEAD = frozenset(("proc", "procedure", "op", "opcode", "operation"))
_NUM_TAIL = frozenset(("num", "number", "no", "idx", "index"))
_AUTH_WHOLE = frozenset(("authlevel", "authnlevel", "authenticationlevel"))
_AUTH_LEAD = frozenset(("auth", "authn", "authentication"))
_LEVEL_TAIL = frozenset(("level", "lvl"))
_SID_WHOLE = frozenset(("sid", "clientsid", "usersid", "ownersid"))
_PROTSEQ_WHOLE = frozenset(("protseq", "protocolsequence", "protseqstring"))
_PROT_LEAD = frozenset(("prot", "protocol"))
_SEQ_TAIL = frozenset(("seq", "sequence"))
#: A transport-type or client-is-local test restricts the caller by protocol sequence (ncalrpc).
_TRANSPORT_WHOLE = frozenset(("transporttype", "clientlocal", "isclientlocal"))
_TRANSPORT_LEAD = frozenset(("transport",))
_TYPE_TAIL = frozenset(("type", "kind"))
_CLIENT_LEAD = frozenset(("client",))
_LOCAL_TAIL = frozenset(("local",))


def _tokens(operand: str) -> List[str]:
    """Split ``operand`` into lowercase words on non-alphanumeric, camelCase, acronym and digit breaks.

    An uppercase run followed by a capitalized word splits before that word's capital
    (``RPCProcNum`` -> ``rpc``, ``proc``, ``num``).
    """
    tokens: List[str] = []
    current: List[str] = []
    prev = ""
    for position, char in enumerate(operand):
        if not char.isalnum():
            if current:
                tokens.append("".join(current))
                current = []
            prev = ""
            continue
        following = operand[position + 1:position + 2]
        acronym_end = prev.isupper() and char.isupper() and following.islower()
        if current and ((prev.islower() and char.isupper()) or (prev.isdigit() != char.isdigit()) or acronym_end):
            tokens.append("".join(current))
            current = []
        current.append(char.lower())
        prev = char
    if current:
        tokens.append("".join(current))
    return tokens


def _adjacent(tokens: List[str], leads: frozenset, tails: frozenset) -> bool:
    return any(a in leads and b in tails for a, b in zip(tokens, tokens[1:]))


def classify_operand(operand: Any) -> str:
    """The category a branch operand tests: ``procnum``, ``auth_level``, ``sid``, ``protseq`` or ``other``."""
    if not isinstance(operand, str):
        return "other"
    tokens = _tokens(operand)
    if not tokens:
        return "other"
    joined = "".join(tokens)
    if any(token in _PROCNUM_WHOLE for token in tokens) or _adjacent(tokens, _PROC_LEAD, _NUM_TAIL):
        return "procnum"
    if any(token in _AUTH_WHOLE for token in tokens) or joined in _AUTH_WHOLE or _adjacent(tokens, _AUTH_LEAD, _LEVEL_TAIL):
        return "auth_level"
    if any(token in _SID_WHOLE for token in tokens):
        return "sid"
    if any(token in _PROTSEQ_WHOLE for token in tokens) or joined in _PROTSEQ_WHOLE or _adjacent(tokens, _PROT_LEAD, _SEQ_TAIL):
        return "protseq"
    if (any(token in _TRANSPORT_WHOLE for token in tokens) or joined in _TRANSPORT_WHOLE
            or _adjacent(tokens, _TRANSPORT_LEAD, _TYPE_TAIL) or _adjacent(tokens, _CLIENT_LEAD, _LOCAL_TAIL)):
        return "protseq"
    return "other"
