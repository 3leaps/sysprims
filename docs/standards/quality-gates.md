# Quality Gates

A PR is mergeable only if all gates pass.

## Required Gates (CI)

| Gate              | Command                                                                             | Failure Action                   |
| ----------------- | ----------------------------------------------------------------------------------- | -------------------------------- |
| Format            | `cargo fmt --all -- --check`                                                        | Block merge                      |
| Lint              | `cargo clippy --workspace --all-targets --all-features`                             | Block merge (warnings as errors) |
| Test              | `cargo test --workspace --all-features`                                             | Block merge                      |
| License           | `cargo deny check licenses`                                                         | Block merge                      |
| Advisories        | `cargo deny check advisories`                                                       | Block merge                      |
| Schema validation | Golden tests + meta-validation                                                      | Block merge                      |
| Conformance       | Rust + Go + Python + TypeScript vectors ([standard](cross-language-conformance.md)) | Block merge                      |

Note: The repo includes a minimal root `go.mod` plus `go.work` to support repo-root Go tooling (goneat/golangci-lint).
Go sources are pure-Go packages in the root module (`syserror/`, `signal/`, `session/`, `timeout/`, `proc/`,
`evidence/`, `procobserve/`) and the separate `go/recurrence/` module, plus a small placeholder package under
`internal/gowork/`.

Similarly, we include a minimal repo-root `package.json` as a tooling shim so repo-root npm invocations (from tooling like goneat) do not fail.

## Review Gates (Humans)

### Binding Surface Changes

Any change to a public Go, Python, or TypeScript surface requires explicit reviewer sign-off from:

- Lead maintainer
- Bindings maintainer (if it impacts a binding)

### Schema Changes

Any schema change requires:

- Schema version update
- Changelog note
- Golden test update
- Meta-validation pass (JSON Schema 2020-12)

## CI Workflow Strategy

### Core CI (`ci.yml`)

Runs on every push to `main` and on PRs. Validates Rust code quality:

- Format, lint, test, license checks
- Cross-platform matrix (Linux, macOS, Windows)

### Binding Workflows

Pure-Go packages are tested by the `test-go` job in `ci.yml` (`CGO_ENABLED=0`);
there is no separate Go bindings workflow. `typescript-bindings.yml` supports
manual runs and also runs on pull requests that change the TypeScript binding or
its Rust capability dependencies. The TypeScript PR matrix runs native behavior
on Node 18, Node 22, and pinned Bun across Linux x64, macOS arm64, and Windows
x64, plus build/package-only checks for supported non-runtime targets.

**Rationale:**

- Building native binding addons on every platform is expensive
- Path-filtered TypeScript PR validation catches projection and runtime drift
  without running for unrelated changes
- Pure-Go packages are cheap to test and run on every push and PR
- This keeps the feedback loop fast for core Rust development

**When to run binding workflows manually:**

1. Before tagging a release (validates bindings against current Rust crates)
2. After significant binding changes (manual verification)
3. When debugging binding-specific issues

### Release Workflow (`release.yml`)

Triggered manually or by tag push. Builds all artifacts and publishes releases.

### Release Validation (`validate-release.yml`)

Optional post-publish smoke test to verify released artifacts are accessible and functional.

**What it validates:**

- Go bindings: Module is fetchable via `go get`
- TypeScript bindings: FFI bundle downloads and tests pass

**When to run:**

- After publishing a release (manual spot-check)
- When investigating user-reported download/installation issues

This workflow is separate from binding workflows because it tests the _published release assets_, not the source code. Binding workflows validate "does the code work?" while this validates "can users download and use the release?"

## "Stop the Line" Conditions

These conditions MUST block all merges until resolved:

- Undefined memory ownership in FFI
- Non-deterministic process cleanup in timeout without being observable
- Schema drift (output no longer validates)
- Runtime validation bypass without ADR exemption

## References

- [SAFETY.md](../../SAFETY.md)
- [Cross-Language Conformance Standard](cross-language-conformance.md)
- [Schema Validation Policy](schema-validation-policy.md)
- [MAINTAINERS.md](../../MAINTAINERS.md)
