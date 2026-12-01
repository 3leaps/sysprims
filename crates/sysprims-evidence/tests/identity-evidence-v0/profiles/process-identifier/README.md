# Process Identifier Profile (`process-identifier:v0`)

- **Status:** `draft`
- **Profile ID:** `urn:3leaps:identity-evidence:process-identifier:v0`
- **Evidence method:** `os-observation`
- **Evidence schema:** [`evidence.schema.json`](evidence.schema.json) (`https://schemas.3leaps.dev/identity-evidence/v0/profiles/process-identifier/evidence.schema.json`)

> **Identifiers are not secrets, not authentication, and not proof of recency.**
> An identifier is not a secret, not authentication, and not proof that the
> collection is recent. `collected_at` is a claimed timestamp. Equal process
> identifiers indicate incarnation-tuple equality only, **not** uninterrupted
> execution without a retained continuity handle or freshness check. Replay
> protection and request binding belong to a separate later request contract,
> not to `identity-evidence/v0`.

## Scope and boundaries

This profile defines an observation-only `identity-evidence/v0` payload and
deterministic incarnation identifier derivation for a live OS process, building
directly on [`native-process-observation:v0`](../native-process-observation/README.md)
without modifying that profile.

- **Method separation:** Valid **only** for evidence records with
  `method: "os-observation"`. Declared processes MUST use
  [`process-declaration:v0`](../process-declaration/README.md).
- **Observation-only reports:** Reports emitting this profile MUST omit
  `evaluator` and carry `assessments: []`.
- **Lifecycle metadata:** Derived identifiers carry `stability: "process"` and
  `clone_behavior: "unknown"`.
- **Claimed cells:** `linux/amd64` and `darwin/arm64` (with `linux/arm64`
  claimed only with a native qualification receipt; Windows stays `unsupported`
  / reserved following `windows-filetime:v0`).

## Clock-domain-scoped `start_identity` projection (mandatory)

Implementations MUST NOT hash raw Linux `/proc/<pid>/stat` start ticks directly.
Instead, `process-identifier:v0` reuses `native-process-observation:v0`'s
clock-domain-scoped `start_identity` projection:

- **Linux (`urn:3leaps:identity-evidence:start-identity:linux-procfs-stat-timens-scoped:v0`):**
  - `"<observer.time_namespace.value>;ticks=<raw_ticks>"` when
    `observer.time_namespace.status == "observed"` (e.g.,
    `"timens:0:4:4026531834;ticks=987654321"`), or
  - `"host-boottime;ticks=<raw_ticks>"` when
    `observer.time_namespace.status == "not-present"` (kernel without `timens`).
  - Two observations with identical `pid` and raw start ticks under different
    observer time namespaces MUST yield different process identifiers.
  - Missing or unprojected time-namespace status (`inaccessible`, `error`,
    `unknown`, `unsupported`, `not-probed`) MUST refuse derivation (no token
    emitted).
  - `pid_numbering_namespace` MUST be `observed` (`pidns:<maj>:<min>:<ino>`).
- **macOS (`urn:3leaps:identity-evidence:start-identity:macos-kinfo-starttime:v0`):**
  - `projected_start_identity` is the validated `<seconds>.<6digits>` string
    from `kinfo_proc` `p_starttime`, and `pid_numbering_namespace` is
    `unsupported` (encoded as the empty string `""` in the preimage).
- **Windows (`urn:3leaps:identity-evidence:start-identity:windows-filetime:v0`):**
  - Reserved / `unsupported`; no process identifier token is emitted.

## Revision-independent host-scope binding

The evidence payload carries the observed `host_scope` descriptor
`{namespace, value, derivation {id, revision}, stability, clone_behavior}`
(matching `native-process-observation:v0`'s `host-scope` shape). To preserve
editorial-fix invariance end-to-end (an editorial edit to `host-identifier/README.md`
rotates `host_scope.derivation.revision` without rotating deployed host or
process tokens), the preimage frames `(host_scope.namespace, host_scope.value,
host_scope.derivation.id, host_scope.stability, host_scope.clone_behavior)`
directly and does **not** include `host_scope.derivation.revision`.
`project_host_scope_urn` in `native-process-observation:v0` remains untouched
for `local-process-session:v0`.

`host_scope.stability` MUST be established (`boot`, `installation`,
`enrollment`, or `device`), and any built-in `urn:3leaps:identity-evidence:*`
`host_scope.derivation.id` MUST be an established host-identifier derivation
matching the platform's normative lifecycle metadata and `sha256:` token format.
A `host-declaration:v0` identifier (`stability: "unknown"`), a weak/reserved
host source (`container-id`, `smbios-uuid`, `machine-guid`), or a
process-scoped derivation (`process-incarnation:v0`, `process-declaration:v0`)
MUST NOT be supplied as `host_scope` for a derived process token.

## Semantic admission rules for `identifier_ref`

`evidence.schema.json` checks structural shape only and permits probe-only
payloads that omit `identifier_ref`. Before admitting any payload that carries
`identifier_ref`, a reader MUST enforce all of the following semantic checks
and refuse otherwise:

1. `host_scope` is an established host identifier for `observer.platform_family`
   (`unestablished-host-scope`):
   - `host_scope.stability` is in `{boot, installation, enrollment, device}`.
   - If `host_scope.derivation.id` is `urn:3leaps:identity-evidence:host-composite:v0`,
     `host_scope.value` MUST match `^sha256:[0-9a-f]{64}$` and
     `(host_scope.stability, host_scope.clone_behavior)` MUST match the platform's
     normative composite lifecycle (`("installation", "copyable")` on `linux`;
     `("device", "unknown")` on `macos`).
   - If `host_scope.derivation.id` has prefix
     `urn:3leaps:identity-evidence:host-source:`, it MUST name an established
     built-in host source valid for `observer.platform_family` with matching
     lifecycle metadata and `host_scope.value` matching `^sha256:[0-9a-f]{64}$`:
     - `linux`: `machine-id:v0` (`("installation", "copyable")`) or
       `dmi-product-uuid:v0` (`("device", "unknown")`).
     - `macos`: `io-platform-uuid:v0` (`("device", "unknown")`).
     - Weak or reserved sources (`container-id:v0`, `smbios-uuid:v0`,
       `machine-guid:v0`) and cross-platform or unknown `host-source:*`
       derivations MUST be refused.
   - Any other built-in `urn:3leaps:identity-evidence:*` derivation ID
     (including `process-incarnation:v0`, `host-declaration:v0`, and
     `process-declaration:v0`) MUST be refused.
2. `observer.platform_family` is `"linux"` or `"macos"` (Windows MUST refuse
   with `windows-collector-not-qualified`).
3. `process.boot_id.status == "observed"` (`missing-boot-id`).
4. `process.start_identity.status == "observed"` (`missing-start-identity`).
5. On `linux`:
   - `process.pid_numbering_namespace.status == "observed"` and matches
     `pidns:<maj>:<min>:<ino>` with numeric bounds `0 <= maj, min <= 4294967295`
     (`u32`) and `0 <= ino <= 18446744073709551615` (`u64`) (`missing-pid-namespace`).
   - `process.start_identity.profile.id == "urn:3leaps:identity-evidence:start-identity:linux-procfs-stat-timens-scoped:v0"`
     and `process.start_identity.profile.revision` equals the exact pinned
     revision in `profile.json` `reused_start_identity_profiles.linux.revision`
     (`incompatible-start-identity-profile`).
   - `observer.time_namespace.status` is `"observed"` (matching
     `timens:<maj>:<min>:<ino>` with `u32` `maj`/`min` and `u64` `ino`) or
     `"not-present"` (`unprojected-time-namespace`).
   - `process.start_identity.value` matches exact projected clock-domain syntax:
     `"<observer.time_namespace.value>;ticks=<u64>"` when `observed` or
     `"host-boottime;ticks=<u64>"` when `not-present`, with
     `0 <= ticks <= 18446744073709551615` (`u64`) (raw ticks without clock
     domain, out-of-range ticks, or a clock domain differing from
     `observer.time_namespace` MUST refuse with `clock-domain-mismatch`).
6. On `macos`:
   - `process.pid_numbering_namespace.status == "unsupported"` and
     `observer.time_namespace.status == "unsupported"` (`invalid-macos-namespace-state`).
   - `process.start_identity.profile.id == "urn:3leaps:identity-evidence:start-identity:macos-kinfo-starttime:v0"`
     and `process.start_identity.profile.revision` equals the exact pinned
     revision in `profile.json` `reused_start_identity_profiles.macos.revision`
     (`incompatible-start-identity-profile`).
   - `process.start_identity.value` matches `^(?:0|[1-9][0-9]{0,18})\.[0-9]{6}$`
     with `0 <= seconds <= 9223372036854775807` (nonnegative `i64`)
     (`invalid-start-identity`).

## Derivation rule (`urn:3leaps:identity-evidence:process-incarnation:v0`)

```text
token = SHA-256(
  "3leaps.identity-evidence.process-identifier.v0\0"
  || u32_be(len(namespace))                  || namespace
  || u32_be(len(derivation_id))              || derivation_id
  || u32_be(len(host_scope.namespace))       || host_scope.namespace
  || u32_be(len(host_scope.value))           || host_scope.value
  || u32_be(len(host_scope.derivation.id))   || host_scope.derivation.id
  || u32_be(len(host_scope.stability))       || host_scope.stability
  || u32_be(len(host_scope.clone_behavior))  || host_scope.clone_behavior
  || u32_be(len(boot_id))                    || boot_id
  || u32_be(len(pid_numbering_namespace))    || pid_numbering_namespace
  || u32_be(len(pid))                        || pid
  || u32_be(len(start_identity_profile_id))  || start_identity_profile_id
  || u32_be(len(projected_start_identity))   || projected_start_identity
)
identifier.value = "sha256:" || lowercase_hex(token)
```

Preimages bind `derivation.id`, `host_scope.derivation.id`, and
`start_identity_profile_id`, **not** `derivation.revision` or
`host_scope.derivation.revision`.

## Documented residuals

- **Linux sub-tick PID reuse:** Two rapid incarnations reusing the same numeric
  PID within one clock tick produce the same projected start identity.
- **macOS wall-clock `p_starttime`:** Wall-clock steps or microsecond-window PID
  reuse can collide on `(pid, p_starttime)`.
- **Live VM clone / snapshot restore:** Restoring a live snapshot preserves
  `boot_id`, `pid`, and `start_identity`.

Consequently, equal process identifiers prove incarnation-tuple equality only,
never uninterrupted execution.
