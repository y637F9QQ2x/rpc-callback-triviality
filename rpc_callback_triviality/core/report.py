"""Serialize the callback verdicts to the tool result and to human-readable reports.

:func:`rpc_callback_triviality` is the one entry point the orchestrator wraps: it
takes the supplied analysis data and returns the result dictionary - one row per
interface registration with its strength class (``always-allow``, ``attribute-blind``,
``real-check`` or ``no-callback``), the deciding return sites named, the call-attribute
reads and the authorization branches, plus a summary with the per-class counts.
:func:`markdown_report` and :func:`plaintext_report` render the same verdicts for the
Binary Ninja UI.  The module is pure and raises only :class:`~.errors.ParseError`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from .classify import classify
from .model import CLASSES, NO_CALLBACK, AttributeRead, Branch, CallbackVerdict, ReturnSite

__all__ = [
    "DISPLAY_LIMIT",
    "markdown_report",
    "plaintext_report",
    "rpc_callback_triviality",
    "to_dict",
    "verdict_to_dict",
]

#: Most return sites / attribute reads / branches named in a human report per row; the full
#: counts are always reported, and a capped list says "and N more" (no silent truncation).
DISPLAY_LIMIT = 32

_MARKDOWN_SPECIAL = "\\`*_{}[]<>()#+-.!|"


def _addr(address: Optional[int]) -> str:
    return "unknown" if address is None else f"{address:#x}"


def _return_dict(site: ReturnSite) -> Dict[str, Any]:
    return {"address": site.address, "values": list(site.values), "resolved": site.resolved}


def _attribute_dict(read: AttributeRead) -> Dict[str, Any]:
    return {"address": read.address, "name": read.name, "kind": read.kind}


def _branch_dict(branch: Branch) -> Dict[str, Any]:
    return {"address": branch.address, "operand": branch.operand,
            "category": branch.category, "relation": branch.relation}


def verdict_to_dict(verdict: CallbackVerdict) -> Dict[str, Any]:
    """The full result row for one registration's verdict."""
    reg = verdict.registration
    return {
        "interface": reg.interface,
        "interface_name": reg.interface_name,
        "callback_address": reg.callback_address,
        "callback_name": reg.callback_name,
        "has_callback": reg.has_callback,
        "flags": list(reg.flags),
        "verdict": verdict.verdict,
        "is_trivial": verdict.is_trivial,
        "reads_attributes": verdict.reads_attributes,
        "all_returns_allow": verdict.all_returns_allow,
        "return_count": len(reg.returns),
        "deciding_return_count": len(verdict.deciding_returns),
        "deciding_returns": [_return_dict(site) for site in verdict.deciding_returns],
        "attribute_reads": [_attribute_dict(read) for read in reg.attribute_reads],
        "authorization_branches": [_branch_dict(branch) for branch in verdict.authorization_branches],
        "reason": verdict.reason,
        "notes": list(verdict.notes),
    }


def _counts(verdicts: Sequence[CallbackVerdict]) -> Dict[str, int]:
    counts = {name: 0 for name in CLASSES}
    counts[NO_CALLBACK] = 0
    for verdict in verdicts:
        counts[verdict.verdict] = counts.get(verdict.verdict, 0) + 1
    return counts


def to_dict(verdicts: Sequence[CallbackVerdict]) -> Dict[str, Any]:
    """The full result dictionary for every verdict, with the per-class summary."""
    counts = _counts(verdicts)
    return {
        "registration_count": len(verdicts),
        "counts": counts,
        "trivial_count": sum(1 for verdict in verdicts if verdict.is_trivial),
        "verdicts": [verdict_to_dict(verdict) for verdict in verdicts],
    }


def rpc_callback_triviality(data: Any) -> Dict[str, Any]:
    """Classify ``data`` and return the result dictionary (the orchestrator tool entry)."""
    return to_dict(classify(data))


def _escape(text: object) -> str:
    flat = " ".join(str(text).split())
    return "".join("\\" + char if char in _MARKDOWN_SPECIAL else char for char in flat)


def _selected(verdicts: Sequence[CallbackVerdict], only_findings: bool) -> List[Tuple[int, CallbackVerdict]]:
    """The rows to show, each with its index in the full input (the exported ``verdicts`` list)."""
    rows = [(index, verdict) for index, verdict in enumerate(verdicts) if (verdict.is_finding or not only_findings)]
    return rows


def _name(reg_name: Optional[str], reg_iface: Optional[str], index: int) -> str:
    if reg_name:
        return reg_name
    if reg_iface:
        return reg_iface
    return f"registration {index}"


def _returns_line(sites: Sequence[ReturnSite]) -> str:
    shown = [_addr(site.address) for site in sites[:DISPLAY_LIMIT]]
    text = ", ".join(shown) if shown else "(none given)"
    if len(sites) > DISPLAY_LIMIT:
        text += f", and at least {len(sites) - DISPLAY_LIMIT} more (of {len(sites)})"
    return text


def _branches_line(branches: Sequence[Branch]) -> str:
    shown = [f"{branch.category}@{_addr(branch.address)}" for branch in branches[:DISPLAY_LIMIT]]
    text = ", ".join(shown) if shown else "(none)"
    if len(branches) > DISPLAY_LIMIT:
        text += f", and at least {len(branches) - DISPLAY_LIMIT} more (of {len(branches)})"
    return text


def markdown_report(verdicts: Sequence[CallbackVerdict], title: str, only_findings: bool = False) -> str:
    """A Markdown report: the per-class summary, then one block per registration."""
    counts = _counts(verdicts)
    rows = _selected(verdicts, only_findings)
    lines = [f"# {_escape(title)}", ""]
    lines.append(f"- Registrations: {len(verdicts)}")
    lines.append(f"- always-allow: {counts[CLASSES[0]]}, attribute-blind: {counts[CLASSES[1]]}, "
                 f"real-check: {counts[CLASSES[2]]}, no-callback: {counts[NO_CALLBACK]}")
    lines.append(f"- Trivial callbacks (always-allow or attribute-blind): "
                 f"{sum(1 for v in verdicts if v.is_trivial)}")
    lines.append("")
    if only_findings:
        lines.append("Showing only the trivial callbacks (always-allow and attribute-blind) and no-callback "
                     "registrations with RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH set.")
        lines.append("")
    if not rows:
        lines.append("No registrations to report.")
        lines.append("")
        return "\n".join(lines)
    for index, verdict in rows:
        reg = verdict.registration
        heading = _name(reg.callback_name, reg.interface_name, index)
        lines.append(f"## {_escape(heading)}: {verdict.verdict}")
        lines.append("")
        if reg.interface:
            lines.append(f"- Interface: {_escape(reg.interface)}")
        lines.append(f"- Callback: {_addr(reg.callback_address)}"
                     + (f" ({_escape(reg.callback_name)})" if reg.callback_name else ""))
        lines.append(f"- Reads call attributes: {'yes' if verdict.reads_attributes else 'no'}")
        lines.append(f"- Deciding return sites ({len(verdict.deciding_returns)}): "
                     f"{_escape(_returns_line(verdict.deciding_returns))}")
        lines.append(f"- Authorization branches ({len(verdict.authorization_branches)}): "
                     f"{_escape(_branches_line(verdict.authorization_branches))}")
        lines.append(f"- Why: {_escape(verdict.reason)}")
        for note in verdict.notes:
            lines.append(f"- Note: {_escape(note)}")
        lines.append("")
    return "\n".join(lines)


def plaintext_report(verdicts: Sequence[CallbackVerdict], title: str, only_findings: bool = False) -> str:
    """The same report as plain text (for logs and the plain-text report pane)."""
    counts = _counts(verdicts)
    rows = _selected(verdicts, only_findings)
    lines = [title, ""]
    lines.append(f"Registrations: {len(verdicts)}")
    lines.append(f"always-allow: {counts[CLASSES[0]]}, attribute-blind: {counts[CLASSES[1]]}, "
                 f"real-check: {counts[CLASSES[2]]}, no-callback: {counts[NO_CALLBACK]}")
    lines.append(f"Trivial callbacks: {sum(1 for v in verdicts if v.is_trivial)}")
    lines.append("")
    if not rows:
        lines.append("No registrations to report.")
        lines.append("")
        return "\n".join(lines)
    for index, verdict in rows:
        reg = verdict.registration
        heading = _name(reg.callback_name, reg.interface_name, index)
        lines.append(f"[{verdict.verdict}] {heading} (callback {_addr(reg.callback_address)})")
        lines.append(f"  reads call attributes: {'yes' if verdict.reads_attributes else 'no'}")
        lines.append(f"  deciding return sites ({len(verdict.deciding_returns)}): "
                     f"{_returns_line(verdict.deciding_returns)}")
        lines.append(f"  authorization branches ({len(verdict.authorization_branches)}): "
                     f"{_branches_line(verdict.authorization_branches)}")
        lines.append(f"  why: {verdict.reason}")
        for note in verdict.notes:
            lines.append(f"  note: {note}")
    lines.append("")
    return "\n".join(lines)
