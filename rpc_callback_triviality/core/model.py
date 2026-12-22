"""Immutable data model for the RPC security-callback triviality verdict.

These dataclasses are plain, frozen containers; the analysis logic lives in
:mod:`.returns`, :mod:`.attributes` and :mod:`.classify`.  A single security
callback is described by one :class:`Registration` (the interface identity, the
resolved callback address, and the callback body facts), and the classifier
turns it into one :class:`CallbackVerdict`.

The strength classes, in order of how fail-open they are:

* ``always-allow``   - every resolved return site yields ``RPC_S_OK``, so the
  callback authorizes nothing regardless of the caller (the shape of the LSM
  denial-of-service CVEs, CVE-2022-37998 / CVE-2022-37973, where the interface
  "is registered with a security callback that always returns RPC_S_OK").
* ``attribute-blind``- the body never reads a call attribute or the auth client
  (it never reaches ``RpcServerInqCallAttributes`` and never touches
  ``RPC_CALL_ATTRIBUTES``), so whatever it returns is based on nothing about the
  caller's authenticated identity.
* ``real-check``     - the body reads a call attribute or branches on the opnum,
  the authentication level, the client SID or the protocol sequence.

``no-callback`` is reported separately: a registration with no security callback
is NOT automatically fail-open (the RPC runtime filters unauthenticated calls
unless ``RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH`` is set), so it is not one of the
three triviality classes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

__all__ = [
    "ALWAYS_ALLOW",
    "ATTRIBUTE_BLIND",
    "AUTHORIZATION_CATEGORIES",
    "CLASSES",
    "NO_CALLBACK",
    "REAL_CHECK",
    "RPC_S_OK",
    "SEVERITY_ORDER",
    "AttributeRead",
    "Branch",
    "CallbackVerdict",
    "Registration",
    "ReturnSite",
]

#: The RPC status that means "allow"; an unconditional return of it is fail-open.
RPC_S_OK = 0

ALWAYS_ALLOW = "always-allow"
ATTRIBUTE_BLIND = "attribute-blind"
REAL_CHECK = "real-check"
NO_CALLBACK = "no-callback"

#: The three callback-strength classes, most fail-open first.
CLASSES = (ALWAYS_ALLOW, ATTRIBUTE_BLIND, REAL_CHECK)
#: Every verdict value, ordered from most to least concerning (for ranking rows).
SEVERITY_ORDER = (ALWAYS_ALLOW, ATTRIBUTE_BLIND, REAL_CHECK, NO_CALLBACK)
#: Branch operand categories that count as a genuine authorization check.
AUTHORIZATION_CATEGORIES = frozenset(("procnum", "auth_level", "sid", "protseq"))


@dataclass(frozen=True)
class ReturnSite:
    """One return point of the callback body with the value-set of the status it returns.

    ``values`` holds the resolved concrete status values (``RPC_S_OK`` is ``0``).
    ``resolved`` is False, or ``values`` is empty, when the value-set could not be
    determined; such a site cannot be claimed to return ``RPC_S_OK``.
    """

    address: Optional[int]
    values: Tuple[int, ...]
    resolved: bool

    @property
    def is_unresolved(self) -> bool:
        return (not self.resolved) or (not self.values)

    @property
    def is_allow(self) -> bool:
        """Whether this site is known to return only ``RPC_S_OK``."""
        return self.resolved and bool(self.values) and all(v == RPC_S_OK for v in self.values)

    @property
    def is_deny(self) -> bool:
        """Whether this site is known to return a non-``RPC_S_OK`` status on some path."""
        return self.resolved and bool(self.values) and any(v != RPC_S_OK for v in self.values)

    @property
    def only_denies(self) -> bool:
        """Whether this site is known to return a non-``RPC_S_OK`` status on EVERY path."""
        return self.resolved and bool(self.values) and all(v != RPC_S_OK for v in self.values)


@dataclass(frozen=True)
class AttributeRead:
    """A read of a call attribute or the auth client that the callback body performs.

    ``name`` is the callee or field that performed the read; ``kind`` is the
    category (for example ``call_attributes``, ``auth_client`` or ``struct_field``).
    """

    address: Optional[int]
    name: str
    kind: str


@dataclass(frozen=True)
class Branch:
    """A branch/guard fact in the callback body on one named operand.

    ``category`` is the operand kind the branch tests (``procnum``, ``auth_level``,
    ``sid``, ``protseq`` or ``other``); ``relation`` is the comparison when known.
    """

    address: Optional[int]
    operand: Optional[str]
    category: str
    relation: Optional[str]

    @property
    def is_authorization(self) -> bool:
        return self.category in AUTHORIZATION_CATEGORIES


@dataclass(frozen=True)
class Registration:
    """One interface registration and the facts about its security callback.

    ``has_callback`` is False when no security callback was registered.  The body
    facts (``returns``, ``attribute_reads``, ``branches``) are the extracted facts
    for the resolved callback function; they are empty when there is no callback.
    ``flags_given`` says whether the registration flags were supplied at all (an empty
    ``flags`` tuple then means "no flag set"); ``None`` (the default) reads a non-empty
    ``flags`` tuple as supplied and an empty one as not supplied.
    """

    interface: Optional[str]
    interface_name: Optional[str]
    callback_address: Optional[int]
    callback_name: Optional[str]
    flags: Tuple[str, ...]
    has_callback: bool
    returns: Tuple[ReturnSite, ...]
    attribute_reads: Tuple[AttributeRead, ...]
    branches: Tuple[Branch, ...]
    flags_given: Optional[bool] = None

    @property
    def allow_callbacks_with_no_auth(self) -> bool:
        """Whether the registration carries ``RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH``."""
        return any("allow_callbacks_with_no_auth" in _flag_token(f) for f in self.flags)

    @property
    def flags_known(self) -> bool:
        """Whether the registration flags were supplied, so an absent flag means "not set"."""
        return bool(self.flags) if self.flags_given is None else self.flags_given

    @property
    def sec_no_cache(self) -> bool:
        """Whether the registration carries ``RPC_IF_SEC_NO_CACHE``."""
        return any("sec_no_cache" in _flag_token(f) for f in self.flags)

    @property
    def sec_cache_per_proc(self) -> bool:
        """Whether the registration carries ``RPC_IF_SEC_CACHE_PER_PROC``."""
        return any("sec_cache_per_proc" in _flag_token(f) for f in self.flags)


@dataclass(frozen=True)
class CallbackVerdict:
    """The strength verdict for one registration, with the deciding evidence named.

    ``cache_sensitive`` is True when the decision depends on the opnum while the runtime's
    security-callback cache is shared across procedures (neither ``RPC_IF_SEC_NO_CACHE`` nor
    ``RPC_IF_SEC_CACHE_PER_PROC`` is set), ``None`` when the decision depends on the opnum but
    no flags were supplied to tell, and False otherwise.
    """

    registration: Registration
    verdict: str
    reads_attributes: bool
    all_returns_allow: bool
    deciding_returns: Tuple[ReturnSite, ...]
    authorization_branches: Tuple[Branch, ...]
    reason: str
    notes: Tuple[str, ...]
    cache_sensitive: Optional[bool] = False

    @property
    def all_returns_deny(self) -> bool:
        """Whether every return site is known to return only non-``RPC_S_OK`` statuses (fail-closed)."""
        sites = self.registration.returns
        return bool(sites) and all(site.only_denies for site in sites)

    @property
    def is_trivial(self) -> bool:
        """Whether the verdict is a triviality finding (always-allow or attribute-blind)."""
        return self.verdict in (ALWAYS_ALLOW, ATTRIBUTE_BLIND)

    @property
    def is_finding(self) -> bool:
        """Whether a findings-only view should surface this verdict.

        Every trivial callback is a finding, and so is a ``no-callback`` registration that
        carries ``RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH``: with that flag and no callback the
        runtime does not filter unauthenticated callers, which is the fail-open shape the tool
        exists to surface, so it must not be dropped from the findings view.
        """
        if self.is_trivial:
            return True
        return self.verdict == NO_CALLBACK and self.registration.allow_callbacks_with_no_auth

    @property
    def severity_rank(self) -> int:
        try:
            return SEVERITY_ORDER.index(self.verdict)
        except ValueError:
            return len(SEVERITY_ORDER)


def _flag_token(flag: str) -> str:
    """Normalize a flag name to lowercase alphanumerics joined by single underscores."""
    out = []
    word = []
    for char in str(flag):
        if char.isalnum():
            word.append(char.lower())
        elif word:
            out.append("".join(word))
            word = []
    if word:
        out.append("".join(word))
    return "_".join(out)
