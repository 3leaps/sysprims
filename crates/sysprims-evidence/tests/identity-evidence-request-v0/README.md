# Identity evidence request v0 — proposed

This draft contract family defines a closed request envelope
(`identity-evidence-request/v0`) that wraps an unmodified observation-only
[`identity-evidence/v0`](../../identity-evidence/v0/README.md) report with
issuer freshness, explicit audience binding, honest binding self-description,
and optional session-key possession proof metadata.

Read the
[contract](../../../docs/standards/identity-evidence-request-contract.md) and
[DDR-0005](../../../docs/decisions/DDR-0005-identity-evidence-request-contract-boundary.md)
for normative semantics and boundary rationale.

## Artifacts

- [`request.schema.json`](request.schema.json) — closed Draft 2020-12 envelope
  schema (`additionalProperties: false` throughout).
- [`profile.json`](profile.json) — digest-pinned manifest specifying domain
  tags, freshness/skew limits, outer vs. inner wire budgets (`320 KiB` / depth
  `18` outer; `256 KiB` / depth `16` inner), staged suite status
  (`crypto_profile_status: "not-selected"`), and normative refusal codes.
- `examples/` — three synthetic envelope examples (`observed-host-deferred-key`,
  `declared-host-not-possible-key`, and `observed-host-present-key-shape`).
- [`vectors.json`](vectors.json) — contract-authored positive and
  negative-control vectors covering canonical `request_digest`, domain-separated
  `public_key_digest`, canonical possession-proof `transcript_digest`, all
  request-admission gates, and wire boundary cases.

## Verification

Run from the repository root:

```sh
python3 scripts/test-identity-evidence-request-controls.py
```

The script uses Python stdlib and `goneat` only (`PDR-0006` Rule 2c). It checks
schema validity, pinned `sha256:` manifest digests, example conformance,
RFC 8785 canonical digest derivations, positive and negative admission gates,
wire boundary controls, and `EPR-0002` mutation witnesses proving each gate can
fail.

All identities, keys, nonces, digests, and timestamps in this corpus are
synthetic. No schema URL in this draft implies hosted publication, and passing
these offline controls is not cryptographic suite qualification.
