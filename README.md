# RPC Security-Callback Triviality Verdict

Reads JSON facts about the security callback of each Windows RPC interface registration
(its return-site status values, callees and branch operands) and classifies the callback
as `always-allow`, `attribute-blind` or `real-check`, so that a callback which performs
no real authorization is flagged rather than skipped.

A Windows RPC interface registered with `RpcServerRegisterIf2` / `RpcServerRegisterIfEx`
/ `RpcServerRegisterIf3` may supply an `RPC_IF_CALLBACK` security callback that the
runtime invokes on each call; the callback returns `RPC_S_OK` to allow the call or a
non-zero status to deny it. A callback that returns `RPC_S_OK` on every path authorizes
nothing. The Windows Local Session Manager denial-of-service issues CVE-2022-37998 and
CVE-2022-37973 have this shape: the affected interface was registered with such a
callback.

The plugin emits one verdict per registration:

| Class | Meaning |
| --- | --- |
| `always-allow` | Every return site is known to return only `RPC_S_OK`, so the callback allows every caller. |
| `attribute-blind` | The supplied facts show no call-attribute or auth-client read (such as a call to `RpcServerInqCallAttributes` or a read of `RPC_CALL_ATTRIBUTES`) and no authorization branch. The verdict carries a note that incomplete facts look the same. |
| `real-check` | The body reads a call attribute, or branches on the opnum, the authentication level, the client SID or the protocol sequence. |

A registration with no security callback is reported separately as `no-callback`.
Without `RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH` the runtime still filters unauthenticated
calls before any callback would run, so a missing callback is not automatically
fail-open.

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

The classification is a pure decision over five inputs: the resolved callback address,
the return-site value-sets, the callee inventory, the call-attribute reads and the branch
facts. Any analysis that resolves the callback from the registration argument and
extracts its return value-sets, callees and branch conditions can produce them, for
example one built on Binary Ninja's possible-value-set and MLIL APIs. The format is
described under [Analysis data](#analysis-data).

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

The report gives the per-class counts and, for each registration, the verdict, the flags,
whether a call attribute is read and which reads were found (name and kind), the deciding
return sites with the status values each one returns, the authorization branches, the
reason and the notes. Each list shows at most 32 entries and then says how many more
there are; the exported result always contains every entry.

`Classify Callbacks from Text...` asks for the data in a multi-line text field, so
pretty-printed JSON can be pasted as it is. Without a UI (headless Binary Ninja) it uses
a single-line prompt.

`Classify File and Export Result...` asks for the output file before the classification
starts. Cancelling the background task in the status bar stops it before anything is
written.

### Analysis data

Each registration entry is an object:

| Field | Meaning |
| --- | --- |
| `interface`, `interface_name` | The interface UUID and name (optional, for labelling). |
| `callback_address`, `callback_name` | The resolved security-callback address and name. A missing address with no `callback` body means no callback is registered. |
| `flags` | The interface registration flags: a list of names (for example `["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH"]`), or the integer `Flags` argument of `RpcServerRegisterIf2` / `RpcServerRegisterIfEx` / `RpcServerRegisterIf3` (for example `16`), which is decoded into the `RPC_IF_*` names (bits without a name are kept as one hexadecimal entry such as `"0x200"`). A list entry that is a number written as text (`"0x40"`, `"64"`) is decoded the same way; any other string is kept as a name. Leave it out when the flags are unknown; `[]` or `0` means no flag is set. |
| `callback` | The callback body facts: `returns`, `callees`, `attribute_reads`, `branches`. |

Each return site is `{"address": int, "values": [status, ...], "resolved": bool}`. A
single status may be given as `value` instead of `values`, and `values` may also be a
single status rather than a list. A status is an integer, a numeric string read with
Python's `int(text, 0)` (`"5"`, `"0x80070005"`), one of the `RPC_S_OK` spellings
(`RPC_S_OK`, `S_OK`, `ok`, `0`, compared without regard to case, with `-` read as `_`),
or one of the deny status names `RPC_S_ACCESS_DENIED` (5), `ERROR_ACCESS_DENIED` (5),
`E_ACCESSDENIED` (0x80070005), `RPC_S_BINDING_HAS_NO_AUTH` (1746), `RPC_S_CANNOT_SUPPORT`
(1764) and `STATUS_ACCESS_DENIED` (0xC0000022); any other name is an error. A missing or
empty value-set, or `resolved: false`, marks an unresolved site that cannot be claimed to
return `RPC_S_OK`.

Each branch is `{"address": int, "operand": str, "relation": str, "category": str}`. The
operand is categorized as `procnum`, `auth_level`, `sid`, `protseq` or `other`, and the
first four count as a real authorization check. A non-empty `category` overrides that
categorization (for example when the extractor already knows what the branch tests).

A callee counts as a call-attribute read when its name, lowercased and stripped of
everything but letters and digits, contains one of these markers: `InqCallAttributes`,
`InqAuthClient`, `InqAuthInfo`, `InqLocalClientPid`, `InqSecurityContext`, `InqWireId`,
`ImpersonateClient`, `IsClientLocal`, `InqTransportType`,
`GetAuthorizationContextForClient`, `InqClientTokenAttributes`, `InqRemoteConnAddress`,
`InqLocalConnAddress`, `BindingServerFromClient` or `BindingToStringBinding`. The `I_`
prefix and the `Ex` and `2` suffixes therefore still match, so `RpcServerInqCallAttributes`,
`RpcBindingInqAuthClient`, `RpcImpersonateClient`, `I_RpcBindingIsClientLocal`,
`I_RpcBindingInqTransportType`, `I_RpcServerInqRemoteConnAddress`,
`I_RpcServerInqLocalConnAddress`, `RpcBindingServerFromClient` and
`RpcBindingToStringBinding` all count. `RpcStringBindingParse` alone does not, because it
parses any string. Each `attribute_reads` entry is either a string (a callee or field
name) or `{"name": str, "address": int, "kind": str}`, for a struct-field read that is
not a call.

The decision is made in this order: when every return site is known to return only
`RPC_S_OK` the verdict is `always-allow`, even if a call attribute is read; otherwise a
call-attribute read or an authorization branch makes it `real-check`; otherwise it is
`attribute-blind`.

Two notes qualify a verdict without changing it:

- An `attribute-blind` callback whose every return site is known to return a
  non-`RPC_S_OK` status denies every caller (fail-closed). It stays `attribute-blind`,
  but the row says so (`all_returns_deny` is true).
- A `real-check` that depends on the opnum (a `procnum` branch, or an attribute read named
  like the opnum) can be weakened by the RPC runtime's security-callback cache: a
  successful callback result is cached per security context, so an allow decision for one
  opnum can be reused for other opnums on the same connection unless
  `RPC_IF_SEC_NO_CACHE` is set (or `RPC_IF_SEC_CACHE_PER_PROC` makes the cache per
  procedure). Such a row is noted and gets `cache_sensitive: true`. When the input
  leaves out `flags`, the row gets `cache_sensitive: null` and a note that the cache
  could not be assessed. A callback whose every return site denies produces nothing to
  cache, so it gets `cache_sensitive: false` and the cache note is left out.

### Result

`Classify File and Export Result...` writes a JSON object with a summary and one row per
registration:

- `registration_count`, `counts` (per class), `trivial_count` (always-allow plus attribute-blind).
- `verdicts`: for each registration, `verdict`, `is_trivial`, `reads_attributes`,
  `all_returns_allow`, `all_returns_deny`, `cache_sensitive` (true, false or null, see
  above), `flags` (always a list of names), `return_count`, `deciding_returns`,
  `attribute_reads`, `authorization_branches`, `reason` and `notes`.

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

[bn-orchestrator-mcp](https://github.com/y637F9QQ2x/bn-orchestrator-mcp) exposes
`rpc_callback_triviality` as its `rpc-callback-triviality.classify` tool. Malformed input
(a non-integer address, an unknown return status, a non-list of registrations, a count
beyond the limit) raises `core.ParseError` (a `ValueError`) and nothing else.

## Limitations

- The plugin does not disassemble the security callback. The return value-sets, the
  callee inventory and the branch facts come from whatever tool wrote the JSON input.
- `always-allow` needs the return value-sets of every return site. If some sites are
  unresolved, the callback cannot be called always-allow; it is reported as `real-check` or
  `attribute-blind`, never silently assumed to allow.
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
  `if` condition on the `RPC_CALL_ATTRIBUTES` struct of a callback that reads it.
- [symrpc](https://github.com/mounir-khaled/symrpc) (Mounir Elgharabawy, Apache-2.0)
  symbolically executes the security callback to extract the valid clients and extra checks
  under a `possible_clients` field; an unrestricted `possible_clients` is the functional
  analogue of the always-allow class. It is built on angr.
- [NtObjectManager / NtApiDotNet](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  (James Forshaw, Google Project Zero, Apache-2.0) reports per interface whether a security
  callback is present, with full NDR decode.
- [rpv / rpv-ghidra](https://github.com/qtc-de/rpv-ghidra) (qtc-de, MIT) surfaces the
  callback address and lets the analyst navigate to it.
- [RpcView](https://github.com/silverf0x/RpcView) (Jean-Marie Borello et al., GPL-3.0) is a
  live interface explorer that lists interfaces, opnums, routines and the callback.

This plugin turns the supplied return value-sets and attribute-read facts into a three-class
verdict and names the deciding return sites.

No code from these projects is used; this implementation follows the publicly documented
behavior of the Windows RPC runtime security callback (the `RPC_IF_CALLBACK` and
`RPC_CALL_ATTRIBUTES` documentation) and the public account of CVE-2022-37998 and
CVE-2022-37973. This plugin is not affiliated with or endorsed by Akamai, Mounir
Elgharabawy, Google Project Zero, qtc-de, Jean-Marie Borello or Vector 35.

## Development

The tests run without Binary Ninja: `tests/fake_binaryninja` stands in for the API calls
the plugin makes, and `tests/conftest.py` puts it on `sys.path`.
`tests/test_api_conformance.py` checks that stand-in against the real API: when a Binary Ninja
installation is found (or `BN_PYTHON_API` points at one), it parses the real Python API
with `ast` and checks the signatures, property names, enum values and exports the plugin
relies on; without an installation it is skipped.

| Environment variable | Effect |
| --- | --- |
| `BN_PYTHON_API` | Directory that contains `binaryninja/` for `tests/test_api_conformance.py`. Without it, the test looks in the default install locations and skips when none exists, as on CI. |
| `RPC_CALLBACK_TRIVIALITY_PERF` | Run the opt-in wall-clock budget assertions. Off by default (shared CI runners are several times slower than a workstation); the tests still run their work and functional checks. |

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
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
