"""Binary Ninja registration for RPC Security-Callback Triviality Verdict: settings and commands.

The plugin exposes the callback-triviality classifier in the UI.  The caller supplies the
analysis data as JSON, in a file or typed in.  For each interface registration it holds the
resolved security-callback address and the callback body facts (return-site value-sets,
callee inventory, call-attribute reads and branch facts) that another analysis extracted.
The plugin runs the pure core and shows each registration's strength verdict.  Each
command reports to the log and the status bar; with a UI it shows a Markdown report, and
failures open a message box.  :func:`register` is idempotent.
"""

from __future__ import annotations

import functools
import json
import threading
import traceback
from typing import Any, Callable, Optional, Sequence, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.model import CallbackVerdict

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "TITLE", "register"]

TITLE = "RPC Security-Callback Triviality Verdict"
MENU = "RPC Security-Callback Triviality Verdict"
SETTINGS_GROUP = "rpc_callback_triviality"
_IGNORED_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("onlyFindings", {
        "title": "Only Trivial Callbacks",
        "type": "boolean",
        "default": False,
        "description": ("Show only the trivial callbacks (always-allow and attribute-blind) in the report. "
                        "The exported result always contains every registration."),
        "ignore": _IGNORED_SCOPES,
    }),
    ("showReport", {
        "title": "Show Report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after an analysis. Without it, the result only goes to the log.",
        "ignore": _IGNORED_SCOPES,
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}

_REGISTERED = False
#: Views with a classification task already running, so a second command does not pile on.
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


def _setting_bool(name: str) -> bool:
    try:
        settings = bn.Settings()
        if not settings.contains(_key(name)):
            return bool(_DEFAULTS[name])
        return bool(settings.get_bool(_key(name)))
    except Exception:
        return bool(_DEFAULTS[name])


def _ui() -> bool:
    return adapter.ui_enabled()


def _message(text: str, *, error: bool = False) -> None:
    adapter.log("error" if error else "info", text)
    if _ui():
        try:
            icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
            bn.show_message_box(TITLE, text, bn.MessageBoxButtonSet.OKButtonSet, icon)
        except Exception:
            pass


def _present(bv: Any, verdicts: Sequence[CallbackVerdict], title: str) -> None:
    only = _setting_bool("onlyFindings")
    markdown, plaintext, result = adapter.report_for(verdicts, title, only)
    trivial = result["trivial_count"]
    summary = (f"{title}: {len(verdicts)} registrations, {trivial} trivial "
               f"(always-allow {result['counts']['always-allow']}, "
               f"attribute-blind {result['counts']['attribute-blind']})")
    adapter.log("info", summary)
    for verdict in verdicts:
        for note in verdict.notes:
            adapter.log("debug", note)
    if _setting_bool("showReport"):
        adapter.show_report(bv, title, markdown, plaintext)
    else:
        adapter.log("info", plaintext)
    _ = result  # the dictionary form is used by the export command and the orchestrator


def _view_key(bv: Any) -> object:
    """The identity of the view behind ``bv``.

    Binary Ninja hands each command a fresh ``BinaryView`` wrapper, so ``id(bv)`` differs between
    two commands on the same view; the wrapper's own ``__eq__`` / ``__hash__`` compare the core
    view handle, so the wrapper itself is the key.  An unhashable object falls back to its id.
    """
    try:
        hash(bv)
    except TypeError:
        return id(bv)
    return bv


def _busy_message() -> None:
    _message(f"{TITLE}: a classification is already running on this view; wait for it to finish or "
             "cancel it in the status bar.", error=True)


def _busy(bv: Any) -> bool:
    """Whether a task of this plugin is running on ``bv`` now; if so, say so.

    A command calls this before its dialogs so a busy view does not ask for input it cannot use.
    It is advisory only: :func:`_launch` still does the atomic check-and-claim.
    """
    with _RUNNING_LOCK:
        busy = _view_key(bv) in _RUNNING
    if busy:
        _busy_message()
    return busy


def _launch(bv: Any, task: "_ClassifyTask") -> Optional["_ClassifyTask"]:
    """Start ``task`` in the background unless a task of this plugin is already running on ``bv``.

    Under the test fake ``start()`` runs the task synchronously, so the task's result
    (``verdicts`` / ``written``) is already populated when this returns.
    """
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        _busy_message()
        return None
    task.guard = key
    try:
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


class _ClassifyTask(bn.BackgroundTaskThread):
    """Classify analysis-data text and present the report, as a cancellable background task.

    The interactive prompts (choosing a file, pasting text) run on the main thread in the
    command functions; the classification and report rendering, which take seconds on a
    large input, run here so the UI stays responsive and the task can be cancelled.
    """

    def __init__(self, bv: Any, text: str, source: str) -> None:
        super().__init__(f"{TITLE}: {source}", True)
        self.bv = bv
        self.text = text
        self.source = source
        self.guard: Optional[object] = None
        self.verdicts: Optional[Tuple[CallbackVerdict, ...]] = None

    def run(self) -> None:
        try:
            self._run()
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if _ui():
                _message(f"{TITLE}: the command failed; the details are in the log.", error=True)
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _classify(self) -> Optional[Tuple[CallbackVerdict, ...]]:
        self.progress = f"{TITLE}: classifying {self.source}"
        try:
            verdicts = adapter.classify_text(self.text)
        except adapter.AdapterError as exc:
            _message(f"{TITLE}: {exc}", error=True)
            return None
        self.verdicts = verdicts
        return verdicts

    def _run(self) -> None:
        verdicts = self._classify()
        if verdicts is None:
            return
        if bool(self.cancelled):
            adapter.log("warn", f"{TITLE}: cancelled")
            return
        self.progress = f"{TITLE}: rendering the report"
        _present(self.bv, verdicts, f"{TITLE}: {self.source}")


class _ExportTask(_ClassifyTask):
    """Classify analysis-data text and write the full result to the JSON file ``out``.

    The output path is asked for on the main thread before the task starts (a file dialog must
    not be opened from a background thread); the task only classifies and writes, and it stops
    without writing when it is cancelled.
    """

    def __init__(self, bv: Any, text: str, source: str, out: Optional[str] = None) -> None:
        super().__init__(bv, text, source)
        self.out = out
        self.written: Optional[str] = None

    def _cancelled(self) -> bool:
        if bool(self.cancelled):
            adapter.log("warn", f"{TITLE}: cancelled; nothing was written")
            return True
        return False

    def _run(self) -> None:
        verdicts = self._classify()
        if verdicts is None or not self.out or self._cancelled():
            return
        _, _, result = adapter.report_for(verdicts, TITLE)
        if self._cancelled():
            return
        out = str(self.out)
        self.progress = f"{TITLE}: writing the result"
        try:
            with open(out, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(result, indent=2) + "\n")
        except OSError as exc:
            _message(f"{TITLE}: could not write {out}: {exc}", error=True)
            return
        self.written = out
        _message(f"{TITLE}: wrote the triviality result ({result['trivial_count']} trivial of "
                 f"{result['registration_count']}) to {out}.")


def classify_from_file(bv: Any) -> Optional[Tuple[CallbackVerdict, ...]]:
    """Command: pick a JSON analysis-data file, classify it and show the report."""
    path = bn.get_open_filename_input("RPC callback analysis data (JSON)", "*.json")
    if not path:
        return None
    path = str(path)
    try:
        text = adapter.read_input_file(path)
    except adapter.AdapterError as exc:
        _message(f"{TITLE}: {exc}", error=True)
        return None
    leaf = path.replace("\\", "/").rsplit("/", 1)[-1]
    task = _launch(bv, _ClassifyTask(bv, text, leaf))
    return task.verdicts if task is not None else None


_TEXT_PROMPT = "RPC callback analysis data (JSON)"


def _ask_text() -> Any:
    """Ask for the analysis data: a multi-line field with a UI, a single text line otherwise.

    ``MultilineTextField`` is not supported on the command line, so without a UI (and on a
    build without the form API) the single-line prompt is used.  ``None`` means cancelled.
    """
    if _ui() and hasattr(bn, "MultilineTextField") and callable(getattr(bn, "get_form_input", None)):
        field = bn.MultilineTextField(_TEXT_PROMPT)
        if not bn.get_form_input([field], TITLE):
            return None
        return field.result
    return bn.get_text_line_input(_TEXT_PROMPT, TITLE)


def classify_from_text(bv: Any) -> Optional[Tuple[CallbackVerdict, ...]]:
    """Command: paste JSON analysis data and classify it."""
    text = _ask_text()
    if text is None:
        return None
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if not str(text).strip():
        _message(f"{TITLE}: no analysis data was given.", error=True)
        return None
    task = _launch(bv, _ClassifyTask(bv, str(text), "pasted data"))
    return task.verdicts if task is not None else None


def classify_file_and_export(bv: Any) -> Optional[str]:
    """Command: classify a JSON analysis-data file and write the full result to a JSON file."""
    if _busy(bv):
        return None
    path = bn.get_open_filename_input("RPC callback analysis data (JSON)", "*.json")
    if not path:
        return None
    try:
        text = adapter.read_input_file(str(path))
    except adapter.AdapterError as exc:
        _message(f"{TITLE}: {exc}", error=True)
        return None
    out = bn.get_save_filename_input("Write the triviality result to", "*.json",
                                     adapter.saved_filename(bv) or "result.json")
    if not out:
        return None
    task = _launch(bv, _ExportTask(bv, text, "export", str(out)))
    return task.written if task is not None else None


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            if _ui():
                _message(f"{TITLE}: the command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _guard(predicate: Callable[..., bool]) -> Callable[..., bool]:
    @functools.wraps(predicate)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(predicate(*args))
        except Exception:
            return False

    return wrapper


#: ``(menu name, description, action, is_valid)`` for every command, in menu order.
COMMANDS: Tuple[Tuple[str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    (f"{MENU}\\Classify Callbacks from File...",
     "Load JSON analysis data and classify each RPC interface callback's authorization strength",
     classify_from_file, _valid_view),
    (f"{MENU}\\Classify Callbacks from Text...",
     "Paste JSON analysis data and classify each RPC interface callback's authorization strength",
     classify_from_text, _valid_view),
    (f"{MENU}\\Classify File and Export Result...",
     "Classify JSON analysis data and write the full triviality result to a JSON file",
     classify_file_and_export, _valid_view),
)


def register() -> bool:
    """Register the settings and commands once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for name, description, action, is_valid in COMMANDS:
        bn.PluginCommand.register(name, description, _safe(action), _guard(is_valid))
    return True
