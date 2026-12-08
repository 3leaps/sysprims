# Process Catalog (`contract: process-catalog/v0`)

Authoritative, language-neutral reference data for process signals, platform numeric assignments, Windows console-event/termination mappings, process exit-code profiles, lossy `128 + N` shell presentation conventions, and opt-in directional BSD `sysexits.h` mappings.

## Files

- `contract.json` — contract family manifest (`capability: "contract: process-catalog/v0"`).
- `manifest.schema.json`, `signals.schema.json`, `exit-codes.schema.json`, `vector-suite.schema.json` — JSON Schema Draft 2020-12 definitions (`$id: contract:process-catalog/v0/<name>.schema.json`).
- `signals.data.json`, `exit-codes.data.json` — deterministic **RFC 8785** canonical JSON exports with a single trailing LF (`\n`), declared stable array ordering, and zero timestamps or host paths.
- `MANIFEST.json` — export integrity manifest binding contract identity/version, generator identity/version/digest, upstream provenance commits and license, and `sha256:` digests of all exported files.
- `vectors/` — curated, independently authored golden and negative conformance vectors.
- `rejects/` — negative control fixtures proving fail-closed semantic validation (duplicate IDs, duplicate platform numbers, duplicate aliases, invalid Windows mappings, range violations, unknown signal references, invalid BSD mappings, and manifest digest mismatch).

## Core Semantics

1. **Per-platform signal numbers:** Consumers resolve signal numbers against an explicit target platform (`linux`, `darwin`, `freebsd`). There is no universal POSIX integer table (`SIGUSR1` is `10` and `SIGUSR2` is `12` on Linux `amd64`/`arm64`, vs. `30`/`31` on Darwin and FreeBSD). The `v0` Linux numeric table covers the standard Linux `amd64`/`arm64` (x86_64/aarch64) ABI only — architectures with divergent Linux signal tables (such as Linux/MIPS, where `SIGUSR1` is `16` and `SIGUSR2` is `17`) are outside `v0`, and consumers must decline numeric translation on an unverified Linux ABI rather than guessing from OS name alone. Windows does not use POSIX signal numbers and must refuse Unix-integer lookups.
2. **Windows console-event mappings (`convention: "fulmen-v1"`):** On Windows, `platform_support.windows == "mapped"` with `windows_mapping.kind == "console_event"` means mapped under the named **`fulmen-v1`** convention — **not** universal native runtime support. Only `SIGINT → CTRL_C_EVENT` agrees across runtimes; other pairings diverge across language runtimes:
   - Go's runtime delivers `CTRL_BREAK_EVENT` as `SIGINT` and `CTRL_CLOSE_EVENT` / `CTRL_LOGOFF_EVENT` / `CTRL_SHUTDOWN_EVENT` as `SIGTERM`.
   - The MSVC CRT raises `SIGBREAK` for `CTRL_BREAK_EVENT`.
   - The `fulmen-v1` convention maps `SIGQUIT → CTRL_BREAK_EVENT` and `SIGTERM → CTRL_CLOSE_EVENT` only.
   - `SIGKILL → TerminateProcess` (`kind: "terminate_process"`) records the Windows process-termination mechanism (sending only; non-catchable).
3. **Three distinct exit concepts:**
   - **Observed termination:** exited with a numeric code vs. terminated by a native signal. An observed exit code of `143` does not prove `SIGTERM` termination.
   - **Shell presentation (`128 + N`):** explicitly typed as a lossy presentation projection (`semantics: "presentation_projection_only"`). Inverse lookup yields a candidate only.
   - **Application exit profiles:** Fulmen exit codes and BSD `sysexits.h` are distinct profiles. Numeric coincidence (`70`, `71`, `72`, `73`) does not imply equivalence.
4. **One-directional BSD `sysexits` mappings:** `bsd_to_fulmen` and `fulmen_to_bsd` are separate directional tables with explicit `disposition` (`mapped` | `unmapped`), `quality` (`exact` | `partial`), and `invertible` flags. Where legacy implementations diverged (`gofulmen` vs. `rsfulmen`), the catalog records the authoritative mapping and a named `compatibility_notes` entry.
5. **Trust and distribution:** Releases distribute the repository tree at a signed tag (no separate release assets). `MANIFEST.json` SHA-256 digests identify exact content; trust comes from the signed release tag and repository release verification. Release version, contract version, and generator version are tracked separately.
6. **Permanent IDs and change control:** Signal `id`/`name` values and Fulmen `EXIT_*` names are permanent and must never be reused or reassigned. Changes to Fulmen profile rows are additive only and require cross-org concurrence prior to tagging.

## Fulmen Round-Trip Field-Mapping Table

This contract is the authority for core process reference data, while `fulmenhq/crucible` retains Fulmen application overlays and regenerates its published `config/library/foundry/{signals,exit-codes}.yaml` (v1.0.0 schema shape) from a pinned `3leaps/crucible` tag plus its overlay. Every upstream field from `fulmenhq/crucible` `v0.5.1` is accounted for below so regeneration round-trips without silent drops.

### `signals.yaml`

| Upstream `fulmenhq/crucible` `v0.5.1` field | Placement | `process-catalog/v0` field / round-trip rule |
| --- | --- | --- |
| `$schema` | Fulmen overlay | Emitted by Fulmen generator (`v1.0.0` schema URL); never referenced by 3leaps schemas |
| `version` | Fulmen overlay | Emitted by Fulmen generator (`1.0.0`) |
| `description` | Core | `signals.data.json` → `description` |
| `signals[].id` | Core | `signals[].id` (permanent record ID) |
| `signals[].name` | Core | `signals[].name` (permanent canonical POSIX name) |
| `signals[].description` | Core | `signals[].description` |
| `signals[].unix_number` | Core | `signals[].platform_numbers.linux` |
| `signals[].platform_overrides.{darwin,freebsd}` | Core | `signals[].platform_numbers.{darwin,freebsd}` (emit override when distinct from `linux`) |
| `signals[].windows_event` | Core | `signals[].windows_mapping.event` when `kind == "console_event"`, else `null` |
| `signals[].exit_code` | Core (derived presentation) | `signals[].shell_presentation_exit_codes.linux` |
| `signals[].double_tap_window_seconds` | Core default | `signals[].double_tap_defaults.window_seconds` (marked `overridable: true`) |
| `signals[].double_tap_exit_code` | Core default | `signals[].double_tap_defaults.exit_code` (marked `overridable: true`) |
| `signals[].double_tap_behavior` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `signals[].double_tap_message` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `signals[].default_behavior` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `signals[].timeout_seconds` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `signals[].cleanup_actions` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `signals[].reload_strategy` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `signals[].validation_required` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `signals[].usage_notes` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `signals[].windows_fallback` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `behaviors[]` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `os_mappings.unix` | Core (reconstructed) | Rebuilt from `signals[].name` → `signals[].platform_numbers.linux` |
| `os_mappings.platform_overrides` | Core (reconstructed) | Rebuilt from `signals[]` where `darwin`/`freebsd` differs from `linux` |
| `os_mappings.windows` | Core | `windows_console_events[]` (`name` → `code`) |
| `os_mappings.signal_to_event` | Core (reconstructed) | Rebuilt from `signals[].windows_mapping` (`console_event` → `event`, else `null`) |
| `platform_support[].{signal,linux,macos,freebsd,windows}` | Core | `signals[].platform_support` (`darwin` ↔ `macos`); `windows: "mapped"` always names a core `windows_mapping` target |
| `platform_support[].{fallback,notes}` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `exit_codes` (top-level map + `note`) | Derived / Fulmen overlay | Map rebuilt from `signals[].shell_presentation_exit_codes.linux`; prose `note` kept in Fulmen overlay |

### `exit-codes.yaml`

| Upstream `fulmenhq/crucible` `v0.5.1` field | Placement | `process-catalog/v0` field / round-trip rule |
| --- | --- | --- |
| `$schema` | Fulmen overlay | Emitted by Fulmen generator (`v1.0.0` schema URL); never referenced by 3leaps schemas |
| `version` | Fulmen overlay | Emitted by Fulmen generator (`1.0.0`) |
| `description` | Core | `exit-codes.data.json` → `description` |
| `categories[].{id,name,description,range}` | Core | `categories[]` |
| `categories[].codes[].code` | Core | `exit_codes[].code` |
| `categories[].codes[].name` | Core | `exit_codes[].name` (permanent `EXIT_*` ID) |
| `categories[].codes[].description` | Core | `exit_codes[].description` |
| `categories[].codes[].signal_catalog` | Core | `exit_codes[].signal_id` (Fulmen generator renders as `config/library/foundry/signals.yaml#<signal_id>`) |
| `categories[].codes[].bsd_equivalent` | Core (split) | True BSD `sysexits` rows (`64`, `73`, `126`, `127`) rebuild from `bsd_sysexits.fulmen_to_bsd` (`bsd_name`, appending ` (partial)` when `quality == "partial"`); signal rows (`129`, `130`, `131`, `137`, `141`, `142`, `143`) rebuild `"128 + <linux_number>"` from `shell_presentation` |
| `categories[].codes[].context` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `categories[].codes[].retry_hint` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `categories[].codes[].linux_calculation` | Fulmen overlay | Kept verbatim in Fulmen overlay (documentation only) |
| `categories[].codes[].macos_calculation` | Fulmen overlay | Kept verbatim in Fulmen overlay (documentation only) |
| `categories[].codes[].python_note` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `bsd_compatibility` | Core | `bsd_sysexits.bsd_to_fulmen` (`disposition == "mapped"` rows) |
| `extensions` | Fulmen overlay | Kept verbatim in Fulmen overlay |
| `simplified_modes` | Fulmen overlay | Kept verbatim in Fulmen overlay |

## Corrections vs. Upstream Source (`fulmenhq/crucible` `v0.5.1`)

- **`137` (`EXIT_SIGNAL_KILL`):** `fulmenhq/crucible` `v0.5.1` omitted `signal_catalog` on `EXIT_SIGNAL_KILL` even though `signals.yaml` defines `id: kill` with `exit_code: 137`. This export adds `signal_id: "kill"` on code `137` so all 9 `signals`-category exit codes satisfy referential integrity against `signals.data.json`. This additive correction was concurred with `fulmenhq` prior to tagging.
