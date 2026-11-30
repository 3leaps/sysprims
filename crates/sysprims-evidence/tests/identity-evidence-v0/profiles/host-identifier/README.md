# Host Identifier Profile (`host-identifier:v0`)

- **Status:** `draft`
- **Profile ID:** `urn:3leaps:identity-evidence:host-identifier:v0`
- **Evidence method:** `os-observation`
- **Evidence schema:** [`evidence.schema.json`](evidence.schema.json) (`https://schemas.3leaps.dev/identity-evidence/v0/profiles/host-identifier/evidence.schema.json`)

> **Identifiers are not secrets, not authentication, and not proof of recency.**
> An identifier is not a secret, not authentication, and not proof that the
> collection is recent. `collected_at` is a claimed timestamp. Low-entropy
> hardware or OS inputs can be guessed under a public namespace. Replay
> protection, issuer-supplied fresh values, and request binding belong to a
> separate later request contract, not to `identity-evidence/v0`.

## Scope and boundaries

This profile defines an observation-only `identity-evidence/v0` provider
payload and deterministic token derivation rules for naming a host
(`physical-device`, `os-installation`, `virtual-machine`, or `container`)
without exporting raw machine IDs or hardware serials.

- **Method separation:** This profile is valid **only** for evidence records
  with `method: "os-observation"`. A declaration payload MUST use
  [`host-declaration:v0`](../host-declaration/README.md); neither payload
  grammar validates as the other.
- **Observation-only reports:** Reports emitting this profile MUST omit
  `evaluator` and carry `assessments: []`.
- **Absence is a verdict:** If no accepted source is usable, the report MUST
  emit zero host identifiers and record the per-source probe statuses and
  reasons. Hostname, NIC lists, MAC addresses, and IP addresses MUST NOT be
  used as identity inputs or fallbacks.
- **Compatibility with `native-process-observation:v0`:** A composite or
  per-source identifier with established stability (`boot`, `installation`,
  `enrollment`, or `device`) may be supplied as `process.host_scope` in
  `native-process-observation:v0` without modifying that profile. Weak sources
  (`stability: "process"`) and declarations (`stability: "unknown"`) cannot
  satisfy strict process-scope matching.

## Sources, tiers, and platform claims

Across all file- and command-sourced host inputs, implementations strip at most
**one** trailing LF (`\n`, `0x0a`) before validation and then match the entire
remaining string against the source's canonical pattern (`fullmatch`). Multiple
trailing newlines (such as `\n\n`), trailing CR (`\r`), or extra whitespace MUST
be rejected as `malformed`.

| Source | Platforms | Tier | `derivation.id` | `stability` | `clone_behavior` | Canonical grammar & notes |
| --- | --- | --- | --- | --- | --- | --- |
| `machine-id` | `linux` | `base` | `urn:3leaps:identity-evidence:host-source:machine-id:v0` | `installation` | `copyable` | 32 lowercase hex chars (`/etc/machine-id`, fallback `/var/lib/dbus/machine-id`); optional single trailing LF stripped before validation; max 33 raw bytes; regular file only (refuse symlinks, directories, FIFOs). Some containers inherit the host's `machine-id`; never promote to `device`. |
| `dmi-product-uuid` | `linux` | `elevated` (opt-in) | `urn:3leaps:identity-evidence:host-source:dmi-product-uuid:v0` | `device` | `unknown` | Canonical lowercase RFC 4122/9562 UUID (`/sys/class/dmi/id/product_uuid`); optional single trailing LF stripped; opt-in only; mode `0400` non-root reports `inaccessible` (never `not-present`). |
| `io-platform-uuid` | `macos` | `base` | `urn:3leaps:identity-evidence:host-source:io-platform-uuid:v0` | `device` | `unknown` | Canonical lowercase UUID normalized from `IOPlatformUUID` (optional single trailing LF stripped; ASCII uppercase hex normalized to lowercase before validation). |
| `container-id` | `linux` | `weak` | `urn:3leaps:identity-evidence:host-source:container-id:v0` | `process` | `unknown` | 64 lowercase hex chars; reserved weak source; never included in the base composite. |
| `smbios-uuid` | `windows` | `reserved` | `urn:3leaps:identity-evidence:host-source:smbios-uuid:v0` | `device` | `unknown` | Reserved; returns `unsupported` (`windows-collector-not-qualified`). |
| `machine-guid` | `windows` | `reserved` | `urn:3leaps:identity-evidence:host-source:machine-guid:v0` | `installation` | `copyable` | Reserved; returns `unsupported` (`windows-collector-not-qualified`). |

**Claimed collector cells:** New-reader qualification cells are `linux/amd64`
and `darwin/arm64`. `linux/arm64` is claimed only with a native qualification
receipt. Windows host collection stays `unsupported` / reserved.

## Continuity metadata (excluded from stable host digests)

`continuity.boot_id` (`linux` `/proc/sys/kernel/random/boot_id`, `macos`
`kern.bootsessionuuid`, canonical lowercase UUID) records boot continuity only
and MUST NOT be included in any stable host identifier preimage. In containers
where `/proc/sys` is masked, `continuity.boot_id` reports `inaccessible` with a
typed reason and MUST NOT fail host collection when an accepted host source is
usable.

## Deny-list and refusal reason codes

After stripping at most one trailing LF, collectors and pure validators MUST
reject unusable values before derivation with one of the closed typed reason
codes:

| Reason code | Condition |
| --- | --- |
| `empty` | Empty or whitespace-only input. |
| `oversize` | Raw input exceeds the source's `max_bytes` limit. |
| `symlink-or-non-regular` | Source path is a symlink, directory, FIFO, or other non-regular file. |
| `malformed` | Fails canonical source grammar (`fullmatch`, including wrong length, non-hex, embedded NUL, double trailing LF, trailing CR/garbage, or wrong case where case-strict). |
| `all-zero` | All-zero hex (`00000000000000000000000000000000` or `00000000-0000-0000-0000-000000000000`). |
| `all-ones` | All-ones hex (`ffffffffffffffffffffffffffffffff` or `ffffffff-ffff-ffff-ffff-ffffffffffff`). |
| `uninitialized` | Literal `uninitialized` (case-insensitive). |
| `known-placeholder` | Known OEM/firmware placeholder (case-insensitive trimmed match against `profile.json` `deny_list.placeholders`, including `not settable`, `not specified`, `to be filled by o.e.m.`, `default string`, `system uuid`, `03000200-0400-0500-0006-000700080009`). |

Raw source values MUST NEVER appear in serialized reports, evidence payloads, or
error messages.

## Derivation rules

All framing uses NUL-terminated ASCII domain tags and `u32_be(len(utf8_bytes)) || utf8_bytes`
for every field, matching `native-process-observation:v0`. Preimages bind
`derivation.id` (which versions the algorithm and normalization rules), **not**
`derivation.revision`, so editorial `README.md` or `profile.json` updates do
not rotate deployed identifiers. In `report.identifiers[]`, `derivation.revision`
carries the pinned `profile.json` `specification.revision`.

Namespace validation: `namespace` MUST be non-empty UTF-8, at most 512 Unicode
scalar values, and contain no NUL (`\u0000`).

### Per-source host identifier

```text
token = SHA-256(
  "3leaps.identity-evidence.host-identifier.source.v0\0"
  || u32_be(len(namespace))       || namespace
  || u32_be(len(derivation_id))   || derivation_id
  || u32_be(len(source_name))     || source_name
  || u32_be(len(canonical_value)) || canonical_value
)
identifier.value = "sha256:" || lowercase_hex(token)
```

### Fixed unprivileged base-tier composite (`urn:3leaps:identity-evidence:host-composite:v0`)

To guarantee privilege invariance (running as root vs. unprivileged never
changes the composite), each platform has a fixed unprivileged base source set:

- `linux`: `["machine-id"]`
- `macos`: `["io-platform-uuid"]`

The composite is **never degraded**: if any required base-tier source for the
platform is not `observed` and usable, the composite MUST NOT be emitted
(`composite.status` reflects the blocking probe outcome, and `sources` lists the
required base sources). Elevated (`dmi-product-uuid`) and weak (`container-id`)
sources are emitted only as separate per-source identifiers and never enter the
base composite.

```text
composite_token = SHA-256(
  "3leaps.identity-evidence.host-identifier.composite.v0\0"
  || u32_be(len(namespace))      || namespace
  || u32_be(len(derivation_id))  || derivation_id
  || u32_be(len(platform_family))|| platform_family
  || u32_be(count)
  || concat_{i=0..count-1}(
       u32_be(len(source_name_i))     || source_name_i
       || u32_be(len(canonical_value_i)) || canonical_value_i
     )
)
identifier.value = "sha256:" || lowercase_hex(composite_token)
```

where `(source_name_i, canonical_value_i)` pairs are sorted in ascending ASCII
lexicographical order by `source_name_i`.

**Weakest-link inheritance:** A composite's `stability` is the weakest of its
constituent sources under `unknown < process < boot < installation < enrollment < device`,
and its `clone_behavior` is the most permissive under
`device-bound < regenerated < copyable < unknown` (with `copyable` treated as
weaker than `regenerated` and `device-bound`, and `unknown` treated as
unestablished).

### Optional RFC 9562 UUIDv8 display projection (`to_uuid_v8`)

Reports ALWAYS carry full `sha256:<64 lowercase hex>` values. Where an external
interface requires a 36-character UUID slot, an implementation MAY expose a
deterministic one-way RFC 9562 UUIDv8 projection over the 32-byte digest:

1. Take the first 16 bytes `b[0..16]` of the 32-byte SHA-256 digest (big-endian).
2. Set version 8: `b[6] = (b[6] & 0x0f) | 0x80`.
3. Set RFC 9562 variant (`10xx`): `b[8] = (b[8] & 0x3f) | 0x80`.
4. Format as lowercase canonical `8-4-4-4-12` hex (122 surviving digest bits).

## Host comparison rules (`compare_host_identifiers`)

Comparing two admitted observation-only host reports is deterministic and
policy-parameterized with **no implicit policy defaults** (omitting
`allowed_clone_behaviors` or `require_established_stability` is a refusal:
`insufficient:missing-policy`). By default, identifier descriptor comparison
binds **both** `derivation.id` and `derivation.revision` per the parent
`identity-evidence/v0` contract (editorial README updates preserve derived token
bytes, while matching two descriptors across different pinned recipe revisions
requires an explicit future compatibility rule rather than silent equality).
Evaluation proceeds in strict precedence order:

1. **Policy check:** Missing required policy fields → `insufficient:missing-policy`.
2. **Method / declaration check:** Either report carries `method: "declaration"`
   or a declaration `format_profile` → `insufficient:declaration-not-comparable`.
3. **Namespace check:** Different `namespace` → `insufficient:namespace-mismatch`.
4. **Composite basis & derivation pin check:**
   - Differing `derivation.id` or differing constituent base `sources` →
     `insufficient:composite-basis-differs`.
   - Differing `derivation.revision` → `insufficient:derivation-revision-mismatch`.
5. **Availability check:** One side has the compared identifier and the other
   reports the required source as `inaccessible`, `not-probed`, `not-present`,
   `unsupported`, `error`, or `unknown` → `insufficient:source-unavailable`.
6. **Stability check:** If `require_established_stability == true` and either
   side has `stability` not in `{boot, installation, enrollment, device}` →
   `insufficient:unestablished-stability`.
7. **Clone-behavior check:** Either side's `clone_behavior` is not in
   `policy.allowed_clone_behaviors` → `insufficient:disallowed-clone-behavior`.
8. **Value comparison:**
   - Different `value` for the same `(namespace, derivation)` →
     `mismatch:host-identifier-mismatch`.
   - Equal `value` and both `continuity.boot_id` observed and different →
     `match:host-match-rebooted` (same host across a reboot; does not rule out
     a cold-booted clone).
   - Equal `value` otherwise → `match:host-match` (note: live-memory VM clones
     and snapshot restores are not detectable from two reports alone; off-host
     history decides).
