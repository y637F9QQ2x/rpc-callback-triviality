# RPC Security-Callback Triviality Verdict

Classifies the security callback registered for each Windows RPC interface into one
of three strength classes, so that a callback which performs no real authorization is
flagged rather than quietly skipped.

A Windows RPC interface registered with `RpcServerRegisterIf2` / `RpcServerRegisterIfEx`
/ `RpcServerRegisterIf3` may supply an `RPC_IF_CALLBACK` security callback that the
runtime invokes on each call; the callback returns `RPC_S_OK` to allow the call or a
non-zero status to deny it. A callback that returns `RPC_S_OK` on every path authorizes
nothing: this is the shape of the Windows Local Session Manager denial-of-service issues
CVE-2022-37998 and CVE-2022-37973, where the interface was registered with a security
callback that always returns `RPC_S_OK`, allowing access to everyone.

This plugin takes the resolved callback address and the callback body facts extracted by
deeper analysis, and emits one verdict per registration:

| Class | Meaning |
| --- | --- |
| `always-allow` | Every return site is known to return only `RPC_S_OK`, so the callback allows every caller. |
| `attribute-blind` | The body never reads a call attribute or the auth client (never reaches `RpcServerInqCallAttributes`, never touches `RPC_CALL_ATTRIBUTES`), so its return value is based on nothing about the caller's authenticated identity. |
| `real-check` | The body reads a call attribute, or branches on the opnum, the authentication level, the client SID or the protocol sequence. |

A registration with no security callback is reported separately as `no-callback`: this
is **not** automatically fail-open, because without `RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH`
the runtime still filters unauthenticated calls before any callback would run.

```json
{
  "registrations": [
    {
      "interface": "d9b06932-bf6b-4e4e-9d02-32d1e56e1254",
      "interface_name": "LSM",
      "callback_address": 5368713216,
      "callback": {
        "returns": [{"address": 5368713400, "values": ["RPC_S_OK"]}],
        "callees": ["memset", "NdrServerCall2"],
        "branches": []
      }
    }
  ]
}
```

With this analysis data the verdict is `always-allow`: the only return site yields
`RPC_S_OK`, and nothing reads a call attribute. Everything runs locally; the plugin makes
no network connections and collects no telemetry.

## How the analysis is driven

The classification is a pure decision over supplied facts. The resolved callback address,
the return-site value-sets, the callee inventory, the call-attribute reads and the branch
facts are **supplied as structured data**; the plugin never derives them from raw bytes.
In the autonomous research workflow they come from the deep verbs run on the security
callback: `bn_resolve_dispatch` (the callback function from the registration argument),
`bn_possible_values` (the value-set of each return operand), `bn_sinks` (the callee
inventory) and `bn_guards` (the branch facts). The orchestrator wraps the same pure core
as the `classify_callbacks(data)` tool.

## Installation

Install via the Extension Manager (*Plugins > Manage Extensions*), or clone (or copy)
this repository into the Binary Ninja user plugin folder (*Plugins > Open Plugin
Folder...*) and restart Binary Ninja. It needs Binary Ninja build 10601 or newer and
Python 3.10 or newer. There are no third-party dependencies.

## Usage

All commands are under *Plugins > RPC Security-Callback Triviality Verdict* and in the
command palette. Each takes the analysis data as JSON: one entry per interface
registration (a single registration object, a list, or an object with a `registrations`
list).

| Command | What it does |
| --- | --- |
| `Plugins > RPC Security-Callback Triviality Verdict > Classify Callbacks from File...` | Loads JSON analysis data and classifies each RPC interface callback's authorization strength. |
| `Plugins > RPC Security-Callback Triviality Verdict > Classify Callbacks from Text...` | Classifies JSON analysis data typed or pasted in. |
| `Plugins > RPC Security-Callback Triviality Verdict > Classify File and Export Result...` | Classifies JSON analysis data and writes the full result (every verdict row, the deciding sites and the per-class counts) to a JSON file. |

The report gives the per-class counts and, for each registration, the verdict, whether a
call attribute is read, the deciding return sites, the authorization branches and the
reason.

### Analysis data

Each registration entry is an object:

| Field | Meaning |
| --- | --- |
| `interface`, `interface_name` | The interface UUID and name (optional, for labelling). |
| `callback_address`, `callback_name` | The resolved security-callback address and name. A missing address with no `callback` body means no callback is registered. |
| `flags` | The interface registration flags (for example `RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH`). |
| `callback` | The callback body facts: `returns`, `callees`, `attribute_reads`, `branches`. |

Each return site is `{"address": int, "values": [int or "RPC_S_OK"], "resolved": bool}`;
a missing or empty value-set, or `resolved: false`, marks an unresolved site that cannot
be claimed to return `RPC_S_OK`. Each branch is `{"address": int, "operand": str,
"relation": str}`; the operand is categorized as `procnum`, `auth_level`, `sid`, `protseq`
or `other`, and the first four count as a real authorization check. A callee named like
`RpcServerInqCallAttributes`, `RpcBindingInqAuthClient` or `RpcImpersonateClient` counts
as a call-attribute read.

### Result

`Classify File and Export Result...` writes a JSON object with a summary and one row per
registration:

- `registration_count`, `counts` (per class), `trivial_count` (always-allow plus attribute-blind).
- `verdicts`: for each registration, `verdict`, `is_trivial`, `reads_attributes`,
  `all_returns_allow`, `return_count`, `deciding_returns`, `attribute_reads`,
  `authorization_branches`, `reason` and `notes`.

## Settings

Under *Settings > RPC Security-Callback Triviality Verdict*:

| Key | Title | Default | Meaning |
| --- | --- | --- | --- |
| `rpc_callback_triviality.onlyFindings` | Only Trivial Callbacks | `false` | Show only the trivial callbacks (always-allow and attribute-blind) in the report. The exported result always contains every registration. |
| `rpc_callback_triviality.showReport` | Show Report | `true` | Show a Markdown report after an analysis. Without it, the result only goes to the log. |

## Python API

The analysis is a pure standard-library package (`rpc_callback_triviality/core`) with no
Binary Ninja dependency:

- `core.classify.classify(data)`: returns a tuple of `CallbackVerdict` objects.
- `core.returns`: value-set logic over the return operands (`all_return_allow`).
- `core.attributes`: `attribute_reads(callees, explicit)` and `classify_operand(name)`.
- `core.report.rpc_callback_triviality(data)`: the result dictionary; `markdown_report`
  and `plaintext_report` render the report.

```python
from rpc_callback_triviality.core import rpc_callback_triviality

result = rpc_callback_triviality({"registrations": [
    {"callback_address": 0x1000, "callback": {"returns": [{"values": ["RPC_S_OK"]}], "callees": []}}
]})
result["verdicts"][0]["verdict"]   # "always-allow"
```

The orchestrator exposes `rpc_callback_triviality` as the `classify_callbacks` tool. Malformed input
(a non-integer address, an unknown return status, a non-list of registrations, a count
beyond the limit) raises `core.ParseError` (a `ValueError`) and nothing else.

## Limitations

- The plugin classifies the callback from supplied facts; it does not disassemble the
  security callback to extract the return value-sets, the callee inventory or the branch
  facts itself. Those come from deeper analysis (the research workflow's deep verbs, or any
  tool that produces them) and are handed in as structured data.
- `always-allow` needs the return value-sets of every return site. If some sites are
  unresolved, the callback cannot be called always-allow; it is reported as `real-check` or
  `attribute-blind` with a note, never silently assumed to allow.
- `real-check` means the callback consults a call attribute or branches on an authorization
  operand; it does not prove the check is correct or sufficient, only that one is present.
- A callback whose authorization is a table lookup or a helper call that this facts model
  does not capture as an attribute read or a branch may be reported as attribute-blind. The
  deciding evidence is always listed so the verdict can be checked.

## Prior art

Several tools analyze Windows RPC interfaces and their security callbacks; thanks to their
authors and maintainers.

- [Akamai RPC Toolkit](https://github.com/akamai/akamai-security-research/tree/main/rpc_toolkit)
  (Akamai, Ben Barnea, Ophir Harpaz and Stiv Kupchik, Apache-2.0) is the closest, and the
  published source of this bug class: its LSM CVE writeup documents the security callback
  that "always returns `RPC_S_OK`". Its IDA Hex-Rays security-callback analyzer records each
  `if` condition on the `RPC_CALL_ATTRIBUTES` struct, and gates that deep analysis on whether
  the callback reads `RPC_CALL_ATTRIBUTES` at all. The attribute-blind callback (one that
  reads no attribute) is the input for which that gate does nothing; the published triage
  filters list no trivial-callback filter. This plugin takes the derived step: it turns the
  return value-sets and the attribute-read fact into an explicit three-class verdict and
  names the deciding return sites.
- [symrpc](https://github.com/mounir-khaled/symrpc) (Mounir Elgharabawy, Apache-2.0)
  symbolically executes the security callback to extract the valid clients and extra checks
  under a `possible_clients` field; an unrestricted `possible_clients` is the functional
  analogue of the always-allow class. It emits no explicit class label, does not name the
  deciding return sites, and is a standalone angr tool rather than a Binary Ninja plugin.
- [NtObjectManager / NtApiDotNet](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  (James Forshaw, Google Project Zero, Apache-2.0) reports per interface whether a security
  callback is present, with full NDR decode; it does not analyze the callback body.
- [rpv / rpv-ghidra](https://github.com/qtc-de/rpv-ghidra) (qtc-de, MIT) surfaces the
  callback address and lets the analyst navigate to it; it does not audit the callback's
  logic or emit a strength verdict.
- [RpcView](https://github.com/silverf0x/RpcView) (Jean-Marie Borello et al., GPL-3.0) is a
  live interface explorer that lists interfaces, opnums, routines and the callback; it does
  not classify callback authorization strength.

No code from these projects is used; this implementation follows the publicly documented
behavior of the Windows RPC runtime security callback (the `RPC_IF_CALLBACK` and
`RPC_CALL_ATTRIBUTES` documentation) and the public account of CVE-2022-37998 and
CVE-2022-37973. This plugin is not affiliated with or endorsed by Akamai, Mounir
Elgharabawy, Google Project Zero, qtc-de, Jean-Marie Borello or Vector 35.

## Development

The tests run without Binary Ninja: `tests/fake_binaryninja` stands in for the API calls
the plugin makes, and `tests/conftest.py` puts it on `sys.path`.
`tests/test_api_conformance.py` keeps that stand-in honest: when a Binary Ninja
installation is found (or `BN_PYTHON_API` points at one), it parses the real Python API
with `ast` and checks the signatures, property names, enum values and exports the plugin
relies on; without an installation it is skipped.

| Environment variable | Effect |
| --- | --- |
| `BN_PYTHON_API` | Directory that contains `binaryninja/` for `tests/test_api_conformance.py`. Without it, the test looks in the default install locations and skips when none exists, as on CI. |
| `RPC_CALLBACK_TRIVIALITY_PERF` | Run the opt-in wall-clock budget assertions. Off by default (shared CI runners are several times slower than a workstation); the tests still run their work and functional checks. |

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

The coverage report covers `rpc_callback_triviality/core` and fails below 90%.

## License

Two parts of this repository rely on material that Vector 35 publishes, with thanks;
neither is part of the plugin itself:

- `.github/workflows/release.yml` is the release workflow of
  [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT License),
  copied unmodified as its header invites. Its notice is in `.github/PROVENANCE.md`.
- The stand-in in `tests/fake_binaryninja/` was written for these tests and contains no
  code of Binary Ninja, but it repeats the names, signatures and enumeration values of the
  Binary Ninja Python API
  ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api), MIT License,
  Copyright (c) 2015-2026 Vector 35 Inc) so that the tests can run without Binary Ninja.
  Its notice is in `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
