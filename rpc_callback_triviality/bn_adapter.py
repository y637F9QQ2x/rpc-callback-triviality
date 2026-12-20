"""Bridge between Binary Ninja and the pure core.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.  The core
classifies each RPC interface registration's security callback from supplied analysis
data; the adapter only moves that data between Binary Ninja and the core: it reads the
JSON text the user supplies (a file or a typed string), parses it, runs the core and
shows the report.  It never derives the analysis from raw bytes - the resolved callback
address, the return-site value-sets, the callee inventory and the branch facts come from
the research workflow's own deep verbs (``bn_resolve_dispatch`` / ``bn_possible_values`` /
``bn_sinks`` / ``bn_guards``) and are handed in as structured data.

File reading is bounded (:data:`MAX_INPUT_BYTES`); malformed JSON and malformed analysis
data surface as :class:`AdapterError` with a clear message.
"""

from __future__ import annotations

import json
from typing import Any, Optional, Sequence, Tuple

import binaryninja as bn

from .core.classify import classify
from .core.errors import ParseError
from .core.model import CallbackVerdict
from .core.report import markdown_report, plaintext_report, to_dict

__all__ = [
    "LOGGER_NAME",
    "MAX_INPUT_BYTES",
    "AdapterError",
    "classify_text",
    "file_name",
    "log",
    "read_input_file",
    "report_for",
    "saved_filename",
    "show_report",
    "ui_enabled",
]

LOGGER_NAME = "RPC Security-Callback Triviality Verdict"
#: Most bytes read from an analysis-data file; a larger file is refused.
MAX_INPUT_BYTES = 8 * 1024 * 1024


class AdapterError(Exception):
    """A problem reading or parsing the analysis data; the message says what."""


def log(level: str, message: str) -> None:
    """Log through Binary Ninja under the plugin's logger name."""
    writer = {
        "debug": bn.log_debug,
        "info": bn.log_info,
        "warn": bn.log_warn,
        "error": bn.log_error,
    }.get(level, bn.log_info)
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def read_input_file(path: str) -> str:
    """Read the analysis-data file at ``path`` (bounded); :class:`AdapterError` on failure."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise AdapterError(f"could not read {path}: {exc}") from None
    if len(raw) > MAX_INPUT_BYTES:
        raise AdapterError(f"{path} is larger than {MAX_INPUT_BYTES} bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AdapterError(f"{path} is not UTF-8 text: {exc}") from None


def classify_text(text: str) -> Tuple[CallbackVerdict, ...]:
    """Parse ``text`` as the analysis data (JSON) and classify every registration.

    JSON errors and malformed analysis data are reported as :class:`AdapterError`.
    """
    try:
        data = json.loads(text)
    except (ValueError, TypeError, RecursionError) as exc:
        # CPython's JSON scanner raises RecursionError (a subclass of neither ValueError nor
        # TypeError) on deeply-nested input, so it must be caught here to honor the documented
        # contract that malformed JSON surfaces as AdapterError.
        raise AdapterError(f"the analysis data is not valid JSON: {exc}") from None
    try:
        return classify(data)
    except ParseError as exc:
        raise AdapterError(f"the analysis data is invalid: {exc}") from None


def report_for(verdicts: Sequence[CallbackVerdict], title: str, only_findings: bool = False):
    """``(markdown, plaintext, result dict)`` for ``verdicts``."""
    return (markdown_report(verdicts, title, only_findings),
            plaintext_report(verdicts, title, only_findings),
            to_dict(verdicts))


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """Show the report in Binary Ninja's UI, or log it when there is no UI."""
    if not ui_enabled():
        log("info", plaintext)
        return
    if not _show_on_view(bv, title, markdown, plaintext):
        try:
            bn.show_markdown_report(title, markdown, plaintext)
        except Exception as exc:
            log("warn", f"could not show the report ({exc}); logging it instead")
            log("info", plaintext)


def _show_on_view(bv: Any, title: str, markdown: str, plaintext: str) -> bool:
    report = getattr(bv, "show_markdown_report", None)
    if not callable(report):
        return False
    try:
        report(title, markdown, plaintext)
        return True
    except Exception:
        return False


def file_name(bv: Any) -> str:
    """A short name for the current view, for report titles (``"view"`` when unknown)."""
    try:
        name = bv.file.filename
    except Exception:
        name = ""
    leaf = str(name or "").replace("\\", "/").rsplit("/", 1)[-1]
    return leaf or "view"


def saved_filename(bv: Any) -> Optional[str]:
    """A default output name for an export, derived from the view (None when unavailable)."""
    name = file_name(bv)
    return f"{name}.callback-triviality.json" if name else None
