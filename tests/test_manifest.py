"""plugin.json must satisfy the Binary Ninja extension-repository rules."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(v == "Install via the Extension Manager (Plugins > Manage Extensions)."
               for v in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    long = manifest["longdescription"]
    assert "## Features" in long and "## Usage" in long
    assert "Plugins > RPC Security-Callback Triviality Verdict" in long
    assert "Settings > RPC Security-Callback Triviality Verdict" in long and 100 <= len(long) < 4000
    for target in re.findall(r"\]\(([^)]+)\)", long):
        assert target.startswith("https://"), target
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "RPC Security-Callback Triviality Verdict" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    description = manifest["description"]
    assert description == "Classify an RPC security callback: always-allow, attribute-blind or real-check"
    assert 0 < len(description) <= 80 and "\n" not in description


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and version == "1.0.2"
    from rpc_callback_triviality import __version__

    assert __version__ == version


def test_license(manifest):
    license_file = (ROOT / "LICENSE").read_bytes()
    assert b"\r" not in license_file and license_file.decode("utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_manifest_formatting(manifest):
    """UTF-8 without BOM, 2-space indent, non-ASCII kept, one trailing newline: exactly what the writer produces."""
    expected = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    assert (ROOT / "plugin.json").read_bytes() == expected


def test_repository_files_exist():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", ".gitattributes",
                 "pyproject.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        assert (ROOT / name).is_file(), name
    assert (ROOT / ".gitattributes").read_text(encoding="utf-8").split() == ["*", "text=auto", "eol=lf"]
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    for line in ("fail_under = 90", "branch = true", 'include = ["rpc_callback_triviality/core/*"]'):
        assert line in pyproject, line
    assert (ROOT / "rpc_callback_triviality" / "__init__.py").is_file()
    assert (ROOT / "rpc_callback_triviality" / "core" / "__init__.py").is_file()


def test_readme_documents_commands_settings_and_test_variables():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    from rpc_callback_triviality import plugin

    for name, *_rest in plugin.COMMANDS:
        menu, _, leaf = name.partition("\\")
        assert f"Plugins > {menu} > {leaf}" in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`{plugin.SETTINGS_GROUP}.{key}`" in readme and properties["title"] in readme, key
    variables = set()
    for path in sorted((ROOT / "tests").glob("*.py")):
        variables |= set(re.findall(r"""os\.environ(?:\.get\(|\[)\s*["']([A-Z][A-Z0-9_]*)["']""",
                                    path.read_text(encoding="utf-8")))
    variables.discard("LOCALAPPDATA")
    assert {"BN_PYTHON_API", "RPC_CALLBACK_TRIVIALITY_PERF"} <= variables
    for variable in sorted(variables):
        assert f"`{variable}`" in readme, variable
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    assert "not affiliated with or endorsed by" in prior_art and "No code from these projects is used" in prior_art


def test_ci_runs_the_full_matrix_with_coverage():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for needle in ("ubuntu-latest", "windows-latest", "coverage run", "coverage report"):
        assert needle in ci, needle
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in ci, version
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    assert "macos" not in ci.lower()
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release


def test_prior_art_describes_other_tools_without_listing_their_gaps():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    flat = " ".join(prior_art.split())
    for phrase in ("does not", "does nothing", "emits no", "lists no", "list no", "rather than"):
        assert phrase not in flat, phrase
    assert "This plugin turns the supplied return value-sets" in flat


#: Tool-specific terms that shipped text must not use; it describes the analysis input generically.
_TOOL_SPECIFIC_TERMS = tuple(re.compile(pattern) for pattern in (
    re.escape("bn_resolve_dispatch"), re.escape("bn_possible_values"), re.escape("bn_sinks"),
    re.escape("bn_guards"), r"deep[ -]verb", r"research\s+workflow"))


def test_shipped_text_names_no_tool_specific_terms():
    shipped = [ROOT / "README.md", ROOT / "plugin.json"]
    shipped += sorted((ROOT / "rpc_callback_triviality").rglob("*.py"))
    for path in shipped:
        text = path.read_text(encoding="utf-8").lower()
        for term in _TOOL_SPECIFIC_TERMS:
            assert not term.search(text), f"{path.name}: {term.pattern}"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "[bn-orchestrator-mcp](https://github.com/y637F9QQ2x/bn-orchestrator-mcp)" in readme


def test_longdescription_possessives_are_intact():
    long_description = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))["longdescription"]
    assert "the plugin own " not in long_description
    assert "the plugin's own ParseError" in long_description


def test_limitations_do_not_promise_a_note_for_unresolved_sites():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    limitations = " ".join(readme.split("\n## Limitations\n", 1)[1].split("\n## ", 1)[0].split())
    assert "`attribute-blind`, never silently assumed to allow" in limitations
    assert "with a note, never silently" not in limitations


def test_perf_variable_gates_a_real_timing_check():
    # The README documents RPC_CALLBACK_TRIVIALITY_PERF as gating wall-clock budgets: at least one
    # test must branch on it in code (not only mention it inside a string literal).
    import ast

    gated = False
    for path in sorted((ROOT / "tests").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and any(isinstance(n, ast.Constant) and n.value == "RPC_CALLBACK_TRIVIALITY_PERF"
                                                for n in ast.walk(node.test)):
                gated = gated or any(isinstance(n, ast.Assert) for child in node.body for n in ast.walk(child))
    assert gated
