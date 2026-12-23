# Release Checklist

This document walks maintainers through the build/sign/publish flow for each sysprims release.

## Prerequisites

- GPG and minisign installed (`make doctor` / `make doctor-release` verifies host tool minimums)
- Signing keys configured (see `docs/security/signing-runbook.md`)
- Environment variables set (see step 2 below)
- `gh` CLI authenticated with push access
- `limensafe` installed and `LIMENSAFE_CATALOG_PATH` exported from the
  maintainer's release environment (outside the repository). The PR final and
  release preflight gates require it; `make surface-scan` skips without it
- The yamlprims CLI from the release pinned in `config/yamlprims-cli.txt`, with
  `SYSPRIMS_YAMLPRIMS_BIN` set to its absolute path. The workflow checkers
  (`make check`, release preflight, tagging and tag verification) read YAML
  only through it and run it only if its SHA-256 matches the committed digest.
  Every post-tag step runs from the tag checkout, so the binary must match the
  **tag's** `config/yamlprims-cli.txt`, not a newer yamlprims on `PATH`; keep
  each pinned release at a versioned path (for example
  `~/.local/share/yamlprims/<version>/yamlprims`)
- All feature PRs for this release are merged and branch is `main`

## 1. Pre-Release Preparation

### Release tag in the shell (once, before any release target)

Release targets that read the tag require `SYSPRIMS_RELEASE_TAG` and refuse a
bare `RELEASE_TAG` from any origin. Set this in the shell you use for the whole
release, after `VERSION` holds the release version:

```bash
unset RELEASE_TAG
unset RELEASE_RUN_ID RELEASE_RUN_ATTEMPT
export SYSPRIMS_RELEASE_TAG="v$(cat VERSION)"
```

Targets that read no tag (for example `release-guard-provenance`,
`release-plan-check`, `release-validate-pin`) work with or without it.

### PR Merge Gate

- [ ] Confirm all in-scope PRs are merged: `gh pr list --state open`
- [ ] Confirm you are on `main`: `git branch --show-current`
- [ ] Pull latest: `git pull origin main`

### Code Quality Gates

- [ ] Ensure `main` is clean: `git status` shows no uncommitted changes
- [ ] Run pre-push checks: `make prepush` passes (`make pr-final` also needs the PR text; see Release Pack Verification)
- [ ] Run full test suite: `cargo test --workspace`
- [ ] Verify cargo-deny passes: `cargo deny check`
- [ ] (Recommended) Run container tests locally:
  ```bash
  docker build -t sysprims-test-fixture -f Dockerfile.container .
  docker run --rm -v $(pwd):/workspace:ro -v $(pwd)/target:/workspace/target sysprims-test-fixture
  ```
  This catches Linux-specific issues (musl builds, `/proc` behavior), privileged test edge cases,
  and cross-user permission scenarios that can't be tested on macOS. Particularly valuable when
  changes touch platform-specific code paths or signal/process handling.

### Version & Documentation

- [ ] Update `VERSION` file with new semver (e.g., `0.1.1`)
- [ ] Create `docs/releases/vX.Y.Z.json` with the exact publish/skip decision for
      Rust, CLI, Go, Python, and TypeScript, retained versions for skipped
      surfaces, `provenance_policy: commit_footer`, and `go.lock_phase: resolved`.
      From v0.5.0 the plan must not declare an `ffi` surface (plans before v0.5.0
      required it, and their Go publishes moved from `pre_build` to `resolved` in
      the retired Go Bindings Prep step).
- [ ] Sync version to Cargo.toml: `make version-sync`
- [ ] Update `CHANGELOG.md` (move Unreleased to new version section)
- [ ] **Advance CHANGELOG footer compare-links** (reference-style definitions at the bottom of
      the file): set `[Unreleased]: .../compare/vX.Y.Z...HEAD` and add
      `[X.Y.Z]: .../compare/vPREV...vX.Y.Z`. Then verify every `## [x.y.z]` heading has a matching
      `[x.y.z]:` footer definition. A missing definition renders as an undefined link, and `goneat`
      / `make` do not flag it. Backfill prior-release gaps while here.
- [ ] Create release notes: `docs/releases/vX.Y.Z.md`
- [ ] **Record the recurrence time-zone bundle rebuild (network, human step).**
      Run `make recurrence-tzdata-check`, which rebuilds the TZif bundle from the
      hash-pinned tzdata and tzcode and requires byte equality with both committed
      copies, and paste its output into the "pre-tag rebuild" block of
      `docs/releases/vX.Y.Z.md` **in this release-pack PR**, so the record is part
      of the commit that is merged, prepared and tagged. CI checks copy-and-pin
      equality only, so this is the check that a bundle and its pins were not
      replaced together. It is not run in CI, and it is not repeated after the
      final preflight (that would dirty the tag target).
- [ ] Run `make release-plan-check version-check`. Do not tag a cut whose
      plan, manifests, or lock evidence disagree.

### Scope Control (Recommended)

- [ ] Confirm release scope is intentional and minimal.
  - For v0.1.7: keep scope to TypeScript Node-API bindings rollout only (no extra refactors).

### Release Pack Verification

- [ ] Write the release pack PR title and body to a file outside the
      repository and run `SYSPRIMS_SURFACE_PR_TEXT=<file> make pr-final`.
- [ ] From v0.5.0 the Go surface is pure Go (`CGO_ENABLED=0`) with no prebuilt
      native libraries, so there is no Go bindings prep step and the release plan
      uses `go.lock_phase: resolved`. Releases up to v0.4.0 ran a separate Go
      Bindings Prep workflow and tagged its merge commit.

### Commit & Tag

- [ ] Before merging the release pack PR, prepare the exact squash subject and
      body in a file. The body must contain the complete standard attribution
      footer. Pass that file to the merge command/UI; do not assume GitHub will
      inherit the branch-tip body.
  - Prefer `gh pr merge --squash --body-file <file>` with the exact subject.
    The footer must sit after a blank line, and the stored message must end at
    `Committer-of-Record: @3leapsdave` with nothing after it: the provenance
    guard anchors on trailing whitespace (`\s*$`), and GitHub's UI merge can
    append an extra `Co-authored-by: 3leapsdave` trailer that fails the check.
- [ ] Merge the release pack with that exact squash message.
- [ ] After merge, pull `main` and verify the stored commit body before any
      workflow or tag:

  ```bash
  git log -1 --format=%B
  make release-guard-provenance
  ```

  A missing footer is blocking. Do not rewrite public `main` and do not add an
  empty attribution commit. Escalate to the maintainer. The only exception path
  is an out-of-band signed provenance receipt bound to the version, final
  40-character commit, every required tag, and each complete tag-message hash.

- [ ] **Verify local/remote sync** (required before running workflows):
      Before running any release workflows, confirm local and remote are in sync:

  ```bash
  git fetch origin
  # Must show no output (no divergence):
  git log --oneline origin/main..HEAD
  git log --oneline HEAD..origin/main
  ```

  If there's divergence, resolve it before proceeding. Release workflows run on
  the remote HEAD, so any unpushed local commits will cause the PR merge to
  diverge from your local state. See [Troubleshooting: Local/Remote Divergence](#troubleshooting-localremote-divergence).

- [ ] Final preflight (required): the release pack merge commit is the tag
      target.
  - Ensure `main` is green on the release pack merge commit.
  - Run `make release-preflight` (with `SYSPRIMS_RELEASE_TAG` exported and no
    bare `RELEASE_TAG`, as set at the start of this checklist) on this
    synchronized final `main`. It requires `go.lock_phase: resolved`, clean
    local/remote state, the complete commit attribution footer (or approved
    signed receipt), all normal gates, and the release-scope public-surface
    scan of the tree and every commit message (`LIMENSAFE_CATALOG_PATH`
    required). **It must pass before tagging.**

- [ ] TypeScript bindings validation (recommended):
  - After the release pack is merged (and `main` is green), run the TypeScript workflow on `main`.
    This is the normal order: push/merge to `main` first, then run the manual TS workflow on that exact commit.
    ```bash
    gh workflow run "TypeScript Bindings" --ref main
    ```
  - Pull-request TypeScript validation uses `npm install --omit=optional` rather than
    `npm ci` because release-prep branches reference same-version platform packages
    before the npm publication workflow has created them. Do not switch these PR
    validation jobs back to `npm ci` unless the release process also changes how
    platform optional dependencies are staged.

- [ ] Load the ceremony environment. The explicit tag is already exported
      (start of this checklist); nothing derives it from `VERSION`, and `make`
      refuses a bare `RELEASE_TAG`.

  ```bash
  unset RELEASE_TAG
  export SYSPRIMS_RELEASE_TAG="v$(cat VERSION)"
  # Export required maintainer release environment variables:
  # SYSPRIMS_TAG_MESSAGE_DIR=/path/outside/the/repository/$SYSPRIMS_RELEASE_TAG
  # SYSPRIMS_DECERNOR_BIN=/absolute/path/to/decernor   (>= 0.1.8; no PATH fallback)
  # SYSPRIMS_YAMLPRIMS_BIN=/absolute/path/to/yamlprims (config/yamlprims-cli.txt; no PATH fallback)
  # SYSPRIMS_TAGGER_NAME / SYSPRIMS_TAGGER_EMAIL       (config/release/tagger-identity.txt)
  # SYSPRIMS_PGP_KEY_ID="<signing subkey>!"            (config/release/signing-subkey.txt)
  # SYSPRIMS_GPG_HOMEDIR=/path/outside/the/repository
  ```

- [ ] Prepare the annotation messages: `make release-prepare-tag-message`.
      It creates one file per tag in `SYSPRIMS_TAG_MESSAGE_DIR` (`v${VERSION}.txt`,
      and `go__recurrence__v${VERSION}.txt` when the recurrence module is present;
      releases up to v0.4.0 also had `bindings__go__sysprims__v${VERSION}.txt`) and
      never overwrites a file. Complete each one: subject `Release ${VERSION}` for
      the canonical tag and the tag name for the others, the release text, and the
      complete attribution footer. The tag scripts and the post-tag guards refuse a
      file with a placeholder, a different subject or no footer.

- [ ] Validate the committed pins: `make release-validate-pin`.

  **First adoption only** (the pins are not in the tree yet): the public pins
  are written once and reviewed as their own change, before any release uses
  them. With the approved GPG home, subkey selector and minisign public key
  loaded, run `make release-export-pin` (it validates in scratch and then writes
  `docs/security/release-signing-keys.asc`, `docs/security/sysprims-minisign.pub`
  and `config/release/signing-subkey.txt`, refusing to overwrite), commit them,
  then run `make release-insert-anchors` (decernor derives
  `keys/expected-fingerprints.{txt,ndjson}` from the committed exports) and
  commit those. Both land on `main` through review before the release pack.

- [ ] Create every tag, signed, local only: `make release-tag`. All tags point
      at the release pack merge SHA (the release's provenance-anchored commit) and
      peel to that one commit. Later `main` recuts
      never move the tags.

- [ ] Verify them: `make release-verify-tag` (message bytes, tagger, common
      target, and each signature against the pin committed in the tagged commit).

- [ ] Push them in one atomic push and re-verify the remote objects:
      `make release-push-tag`. Then run `make release-guard-tag-version-post`.

Notes:

- Go requires a path-prefixed tag for each module in a subdirectory:
  `go/recurrence/vX.Y.Z` (and, through v0.4.0, `bindings/go/sysprims/vX.Y.Z`).
  The root module `github.com/3leaps/sysprims` uses the canonical `vX.Y.Z` tag
  ([ADR-0017](docs/decisions/ADR-0017-recurrence-go-module-and-release-tags.md)).
- Python (PyPI) and TypeScript (npm) do not use git tags for version resolution in the same way.
- See `docs/decisions/ADR-0012-language-bindings-distribution.md` and `docs/guides/language-bindings.md` for details.
- Changes to the recurrence TZif bundle, its `.sha256` pins, or the corpus `PIN`
  file are trust-material changes and need security review.

### Required Post-Tag Execution Order

Post-tag release execution runs from the immutable tag checkout, never `main`
(later recuts can move `main`, and the `release-*` guards require the exact tags
on HEAD):

```bash
VERSION=$(cat VERSION)
git switch --detach "v${VERSION}"
```

After every release tag is pushed (`vX.Y.Z` and `go/recurrence/vX.Y.Z`), keep
release execution in this order:

1. Verify the tag-triggered release workflow and optional validation workflow.
   Locate the successful `release.yml` run id and attempt with optional
   `make release-find-run` (or `gh run list --workflow release.yml --branch "$SYSPRIMS_RELEASE_TAG"`).
2. From this detached tag checkout, clean any prior staging directory, fetch the
   CI payload with explicit `SYSPRIMS_RELEASE_RUN_ID` and
   `SYSPRIMS_RELEASE_RUN_ATTEMPT`, and build the draft GitHub release with every
   asset, in order:
   `make release-clean`,
   `make release-download SYSPRIMS_RELEASE_RUN_ID=<run> SYSPRIMS_RELEASE_RUN_ATTEMPT=<attempt>`,
   `make release-stage` (`release-notes`, `release-stage-anchors`, the downloaded
   payload check and `release-checksums`), `make release-sign`,
   `make release-export-keys`, `make release-verify`, `make release-create-draft`.
   The release stays a draft.
3. Promote the verified draft to an immutable public GitHub release with
   `make release-publish` (which re-verifies every uploaded asset digest against
   local `dist/release`, promotes the draft, and requires `.draft == false && .immutable == true`),
   then download and verify the published immutable release into `dist/published`
   with `make release-stage-published`.
4. Confirm you are still on the detached tag checkout
   (`git switch --detach "$SYSPRIMS_RELEASE_TAG"`), export
   `SYSPRIMS_CARGO_TOKEN_FILE=/path/to/crates-io.token` (with
   `CARGO_REGISTRY_TOKEN` and `CARGO_REGISTRIES_CRATES_IO_TOKEN` unset;
   `publish-new` scope is not required unless adding a new crate), and publish
   the eight crates.io library crates in dependency order with
   `make release-crates-publish` (fails fast if `SYSPRIMS_CARGO_TOKEN_FILE` is
   missing or empty).
5. When the plan marks Python and/or TypeScript `publish`, run
   `make release-publish-registries` (dry-run default `DRY_RUN=true` first, then
   `make release-publish-registries DRY_RUN=false`) to verify the remote tags and
   immutable GitHub Release and dispatch `.github/workflows/registry-publish.yml`
   from the verified tag ref (`publish-pypi` and `publish-npm` with zero rebuild).
   Check propagation progress at any time with `make release-registry-status`.
6. Run `make release-verify-registries` (and `make release-guard-remote`) to
   verify crates.io, Go module proxy, PyPI (including PEP 740 provenance
   attestations), and npm (including Sigstore SLSA v1 provenance attestations
   and byte identity across all eight `@3leaps/sysprims*` packages).
7. Re-attach your local checkout to `main` when post-tag verification is
   complete: `git switch main`.

If any step fails or produces unexpected artifacts, pause before moving to the
next step.

### CI Verification

- [ ] Wait for GitHub Actions release workflow to complete
- [ ] Verify CI status is green on the tag
- [ ] (Recommended) Run the validation workflow against the tag:
  ```bash
  VERSION=$(cat VERSION)
  gh workflow run "Validate Release" --ref "v${VERSION}" -f tag="v${VERSION}"
  ```
- [ ] Note the Release workflow run id and successful attempt for the tag:
      run `make release-find-run` (optional helper that prints
      `SYSPRIMS_RELEASE_RUN_ID` and `SYSPRIMS_RELEASE_RUN_ATTEMPT`) or query
      `gh run list --workflow release.yml --branch "$SYSPRIMS_RELEASE_TAG"`;
      `make release-download` requires both. The workflow has read-only permissions
      and creates no release.
- [ ] Check the run's `release-packages-vX.Y.Z` artifact has all expected files:
  - Eight CLI archives (darwin-amd64, darwin-arm64, linux-amd64,
    linux-amd64-musl, linux-arm64, linux-arm64-musl, windows-amd64,
    windows-arm64)
  - SBOM (sbom-X.Y.Z.cdx.json)
  - Eight Python `cp310-abi3` wheels + sdist (`sysprims-X.Y.Z-*.whl`, `sysprims-X.Y.Z.tar.gz`)
  - Eight npm tarballs (`3leaps-sysprims*-X.Y.Z.tgz`)
  - Licenses (LICENSE-MIT, LICENSE-APACHE)

  Go: the root module and `go/recurrence` are pure Go and resolve from the
  tags; `make release-verify-registries` checks them on the Go module proxy.

  Do not run `registry-publish.yml` yet; it runs after crates.io publication
  and immutable signed GitHub Release promotion.

  Integrity rule: anything we intentionally publish as a release asset must be covered by the signed checksum manifests.

### crates.io (library crates only, after the tag)

Do this only after the exact release tag is on `origin` and points at the
intended release commit. The principal or Echo lead must explicitly cue the
upload. Token and owners stay out of the tree.

`make release-check` / `cargo package --workspace --no-verify` creates local
tarballs. It does **not** publish anything to crates.io. For **every** new
version, dependent crates cannot resolve the new version from crates.io during a
standalone `cargo publish --dry-run` until their predecessor workspace crates
have actually been published and indexed in the cued publish sequence.

What gets published:

| Crate                 | crates.io                                                                  |
| --------------------- | -------------------------------------------------------------------------- |
| `sysprims-catalog`    | yes (first; new name in v0.6.0, first publish needs a `publish-new` token) |
| `sysprims-core`       | yes (after catalog is indexed)                                             |
| `sysprims-evidence`   | yes                                                                        |
| `sysprims-signal`     | yes (after core is indexed)                                                |
| `sysprims-session`    | yes (after core is indexed)                                                |
| `sysprims-proc`       | yes (after signal is indexed)                                              |
| `sysprims-timeout`    | yes                                                                        |
| `sysprims-recurrence` | yes (last)                                                                 |
| `sysprims-cli`        | **never** (`publish = false`)                                              |
| `sysprims-ts-napi`    | **no** (`publish = false`)                                                 |

Workspace `publish` stays `false`. The public Rust libraries opt in.

Use a crates.io token scoped to the library crate names, stored in a local file
named by `SYSPRIMS_CARGO_TOKEN_FILE` (with `CARGO_REGISTRY_TOKEN` and
`CARGO_REGISTRIES_CRATES_IO_TOKEN` unset so the token is released only through
the Cargo credential provider for the approved `.crate` digest). First upload of a
crate name requires `publish-new` and `publish-update`; later releases should
use update-only scope. Never store the token in this repository.

Publish from a clean detached checkout of the tag. The order comes from
`config/release/publishable-crates.txt` and is checked against the workspace
dependency graph (`make release-crates-list`).

**Important:** Always detach HEAD at the release tag before publishing crates
(`release-crates-publish` refuses an untagged commit):

```bash
git switch --detach "$SYSPRIMS_RELEASE_TAG"
unset CARGO_REGISTRY_TOKEN CARGO_REGISTRIES_CRATES_IO_TOKEN
export SYSPRIMS_CARGO_TOKEN_FILE=/path/to/crates-io.token
# Optional: make release-crates-dry-run (writes no state for publish, and
# dependent crates will fail for every new version until predecessors are indexed)
make release-crates-publish     # one confirmed upload per crate, waits for the index
```

- [ ] Run the cued publish (`make release-crates-publish`). Each crate is
      uploaded only after you type its name, and the next one waits until it is
      on the index. Already-published crates are skipped, so a rerun resumes in
      order.
- [ ] `make release-crates-dry-run` is **optional** — it produces no state
      consumed by `make release-crates-publish`, and for **every** new release
      version it will fail on dependent crates (`sysprims-core` onward) until
      their predecessor crates are actually published and indexed on crates.io
      (only leaf crates such as `sysprims-catalog` pass before upload).
- [ ] Do **not** `cargo publish -p sysprims-cli` or `sysprims-ts-napi`.

Negative control:

```bash
cargo publish --dry-run -p sysprims-cli
cargo publish --dry-run -p sysprims-ts-napi
# expected: error, crate cannot be published
```

## 2. Manual Signing (Local Machine)

### Set Environment Variables

```bash
export SYSPRIMS_RELEASE_TAG="v$(cat VERSION)"
export SYSPRIMS_MINISIGN_KEY=/path/to/signing.key
export SYSPRIMS_PGP_KEY_ID="keyid!"
export SYSPRIMS_GPG_HOMEDIR=/path/to/gpg/homedir  # optional
```

### Signing Steps

Everything below runs from the detached release tag (`git switch --detach
"v$(cat VERSION)"`), never `main`; the `release-*` guards require the exact tags
on HEAD.

1. **Clean previous release artifacts**

   ```bash
   make release-clean
   ```

2. **Fetch the CI payload artifact**

   Optionally locate the run id and attempt first with `make release-find-run`,
   then fetch with explicit `SYSPRIMS_RELEASE_RUN_ID` and
   `SYSPRIMS_RELEASE_RUN_ATTEMPT`:

   ```bash
   make release-find-run   # optional: prints SYSPRIMS_RELEASE_RUN_ID & SYSPRIMS_RELEASE_RUN_ATTEMPT
   make release-download SYSPRIMS_RELEASE_RUN_ID=<run> SYSPRIMS_RELEASE_RUN_ATTEMPT=<attempt>
   ```

   Verifies the pushed tags, refuses a non-empty `dist/release` or existing
   `dist/release.anchor` (run `make release-clean` first), requires the named
   attempt to be a successful tag-push Release run on the tagged commit, binds
   to the single `release-packages-vX.Y.Z` artifact by id and digest, and
   records each file's SHA-256 in `dist/release.anchor`. Later phases check the
   staged CI files against that record.

3. **Copy the tagged release notes, stage the fingerprint anchors, and
   generate exact checksum manifests**

   ```bash
   make release-stage
   ```

   Runs, in order, `make release-notes`, `make release-stage-anchors` and
   `make release-checksums` (which first runs `make release-guard-downloaded`).
   Each can still be run on its own; when a guard finds files missing it names
   the target(s) to run next.

   The copied note must be byte-identical to `docs/releases/vX.Y.Z.md` in the
   immutable tag tree. It is part of both signed checksum manifests.

4. **What the staging step checks**

   `release-stage-anchors` copies `keys/expected-fingerprints.txt` and
   `keys/expected-fingerprints.ndjson` from the tagged commit's blobs; the
   anchors are published as release assets, covered by both signed checksum
   manifests. `release-checksums` refuses to run without them. Unexpected,
   foreign-version, or leftover files are blocking.

5. **Sign checksum manifests** (minisign + PGP)

   ```bash
   make release-sign
   ```

   Produces: `.minisig` and `.asc` signatures for both checksum files

6. **Export public keys**

   ```bash
   make release-export-keys
   ```

   Produces: `sysprims-minisign.pub`, `sysprims-release-signing-key.asc`

7. **Verify everything before creating the draft**

   ```bash
   make release-verify
   ```

   Validates:
   - Checksums match artifacts
   - Signatures verify correctly
   - Exported keys are public-only (no secret key material)

8. **Create the draft GitHub release with every signed asset**

   ```bash
   make release-create-draft
   ```

   > **Note:** One `gh release create --verify-tag --draft` call with the
   > complete signed set, after re-verifying the pushed tags against the
   > fetched payload's tag object. An existing release refuses; assets are
   > never replaced. The uploaded guard then downloads a fresh copy and
   > requires exact digest parity. The release remains a draft.

9. **Promote the verified draft to an immutable release and verify published bytes**:

   ```bash
   make release-publish
   make release-stage-published
   ```

   Do not invoke `gh release edit --draft=false` directly; `make release-publish`
   verifies every remote draft asset digest before promotion and requires
   `.draft == false && .immutable == true` afterwards. `make release-stage-published`
   downloads the published release into `dist/published` and verifies both
   minisign and OpenPGP signing-subkey signatures and all asset checksums.

### PyPI and npm registry publication (after immutable release promotion)

Run `make release-publish-registries` (which re-verifies remote tags and
`.draft == false && .immutable == true` before dispatching
`.github/workflows/registry-publish.yml`) only after the signed GitHub release
is promoted and crates.io publication is complete:

1. Dry-run stage and registry comparison first (default `DRY_RUN=true`; no OIDC
   environment entered). Wait for it to pass before the live run:

   ```bash
   make release-publish-registries
   # equivalent explicit form:
   # make release-publish-registries REGISTRY=all DRY_RUN=true
   ```

2. Run live OIDC publication to PyPI (`publish-pypi`) and npm (`publish-npm`)
   directly from the signed immutable GitHub Release (zero rebuild):

   ```bash
   make release-publish-registries DRY_RUN=false
   # single-registry rerun if needed:
   # make release-publish-registries REGISTRY=npm DRY_RUN=false
   ```

   Check live propagation progress across crates.io, PyPI, and all eight
   `@3leaps/sysprims*` npm packages from the terminal at any time:

   ```bash
   make release-registry-status
   ```

The `stage` job runs outside the protected OIDC environments and without
`id-token: write`. It downloads and verifies the signed Python wheels + sdist
(`scripts/release-stage-published.sh --pypi-only`) and the signed npm `.tgz`
tarballs (`scripts/release-stage-published.sh --npm-only`) directly from the
immutable GitHub Release, verifying the `decernor` tag signature and both
minisign and OpenPGP checksum signatures. It installs decernor and the yamlprims
CLI only from the tag's committed pins (`scripts/ci-install-decernor.sh` with
`config/release/decernor-ci-sha256.txt`, `scripts/ci-install-yamlprims.sh` with
`config/yamlprims-cli.txt`). A dry run ends after staging and
registry comparison. The protected `publish-pypi` (`environment: publish-pypi`)
and `publish-npm` (`environment: publish-npm`) jobs receive only the verified
staged artifacts, re-verify their anchor digests against the tagged commit, and
publish via Trusted Publishing OIDC (PEP 740 attestations on PyPI and Sigstore
SLSA v1 provenance on npm). `scripts/npm-release.mjs` uploads all seven absent
native platform packages up front, then polls their CDN visibility in one shared
300s window before publishing `@3leaps/sysprims` (all seven native packages must
be present and byte-identical before `@3leaps/sysprims` can publish; if npm
propagation exceeds the window, re-running `make release-publish-registries REGISTRY=npm DRY_RUN=false`
safely verifies and skips already-published packages); a same-version mismatch
is blocking.

The workflow validates:

- Running from a `v*` tag ref (required for OIDC and environment protection)
- Node.js >= 22.14.0 and npm >= 11.5.1 for npm trusted publishing
- VERSION file, tag signatures, and release plan match the tag
- Published GitHub Release is `.immutable == true` and all staged bytes match signed `SHA256SUMS`

Note: both PyPI and npm publish use OIDC trusted publishing (no long-lived API
tokens). The workflow must be dispatched from the `v*` release tag ref
(`--ref "v${VERSION}"`) so that the Fulcio certificate SAN, OIDC workflow
extensions, PEP 740 attestations, and SLSA v1 provenance statements bind
`refs/tags/v${VERSION}` (`main` and branch refs are refused by the workflow and
by `make release-verify-registries`).

3. After every planned registry/module surface resolves, verify crates.io, Go
   module proxy, PyPI (PEP 740 provenance attestations), and npm (Sigstore SLSA
   v1 provenance attestations and byte identity on all eight `@3leaps/sysprims*`
   packages) from the detached tag checkout:

   ```bash
   make release-verify-registries
   make release-guard-remote
   ```

   Optional one-time defensive bare-name redirector (`sysprims` -> `@3leaps/sysprims`):
   `make release-pack-npm-redirector` builds `dist/npm-redirector/sysprims-X.Y.Z.tgz`;
   if published, immediately deprecate `sysprims` so no consumer relies on the
   unscoped name across `0.x` minor bumps.

#### Configuring npm Trusted Publishers (CLI)

Manage npm OIDC trusted publishers from the `npm` CLI (`npm >= 11.15.0` for
`npm trust` subcommands, distinct from the `npm >= 11.5.1` publishing runtime
minimum; 2FA prompt per call) rather than the npm web UI. The web UI cannot edit
an existing publisher (delete + re-add only) and rate-limits settings writes
(`429`); pace calls if updating multiple packages.

All eight `@3leaps/sysprims*` packages must point at `registry-publish.yml` and
environment `publish-npm`:

- `@3leaps/sysprims`
- `@3leaps/sysprims-darwin-arm64`
- `@3leaps/sysprims-linux-arm64-gnu`
- `@3leaps/sysprims-linux-arm64-musl`
- `@3leaps/sysprims-linux-x64-gnu`
- `@3leaps/sysprims-linux-x64-musl`
- `@3leaps/sysprims-win32-arm64-msvc`
- `@3leaps/sysprims-win32-x64-msvc`

```bash
# Inspect current trusted publisher configuration for one package
npm trust list <pkg>

# Revoke an outdated publisher entry by id
npm trust revoke --id <id> <pkg>

# Register registry-publish.yml / publish-npm for one package
npm trust github <pkg> \
  --file registry-publish.yml \
  --repo 3leaps/sysprims \
  --env publish-npm \
  --allow-publish -y
```

## 3. Post-Release Verification

- [ ] Verify release is public: `gh release view v$(cat VERSION)`
- [ ] Verify checksums match: download and verify locally
- [ ] Test binary: download and run `sysprims --version`
- [ ] Verify signatures with public keys
- [ ] Return your local checkout from the detached tag back to `main`:
      `git switch main`

### Binary Verification Example

```bash
# Download and verify
curl -LO https://github.com/3leaps/sysprims/releases/download/vX.Y.Z/sysprims-X.Y.Z-darwin-arm64.tar.gz
curl -LO https://github.com/3leaps/sysprims/releases/download/vX.Y.Z/SHA256SUMS
curl -LO https://github.com/3leaps/sysprims/releases/download/vX.Y.Z/SHA256SUMS.minisig
curl -LO https://github.com/3leaps/sysprims/releases/download/vX.Y.Z/sysprims-minisign.pub

# Verify checksum
shasum -a 256 -c SHA256SUMS --ignore-missing

# Verify signature (minisign)
minisign -Vm SHA256SUMS -p sysprims-minisign.pub
```

## 4. Post-Release Version Bump

After release, bump VERSION for next development cycle:

```bash
make version-patch   # 0.1.0 -> 0.1.1
# or: make version-minor  # 0.1.0 -> 0.2.0
# or: make version-major  # 0.1.0 -> 1.0.0

git add VERSION
git commit -m "chore: bump version to $(cat VERSION)-dev"
git push origin main
```

## Quick Reference: All Release Targets

| Target                             | Description                                                                                                                                                                                                                                |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `make release-preflight`           | **REQUIRED**: Verify pre-tag requirements (tree, checks, surface scan, version, notes, sync)                                                                                                                                               |
| `make release-clean`               | Remove dist/release contents                                                                                                                                                                                                               |
| `make release-plan-check`          | Validate the machine-readable per-cut surface plan                                                                                                                                                                                         |
| `make release-find-run`            | Optional: locate `SYSPRIMS_RELEASE_RUN_ID` and `SYSPRIMS_RELEASE_RUN_ATTEMPT` for `SYSPRIMS_RELEASE_TAG`                                                                                                                                   |
| `make release-download`            | Fetch the exact CI payload artifact (named run and attempt)                                                                                                                                                                                |
| `make release-stage`               | After download: notes, anchors, payload check, checksums (in order)                                                                                                                                                                        |
| `make release-stage-anchors`       | Stage the fingerprint anchors from the tagged commit (before checksums)                                                                                                                                                                    |
| `make release-checksums`           | Generate SHA256SUMS and SHA512SUMS                                                                                                                                                                                                         |
| `make release-sign`                | Sign checksums with minisign + PGP                                                                                                                                                                                                         |
| `make release-export-keys`         | Stage the committed public keys from the tagged commit                                                                                                                                                                                     |
| `make release-verify`              | Verify checksums, signatures, and keys                                                                                                                                                                                                     |
| `make release-notes`               | Copy release notes to dist                                                                                                                                                                                                                 |
| `make release-fetch-anchors`       | Fetch a published release's anchors, verified, into `ANCHORS_DIR` (never `keys/`); needs `SYSPRIMS_DECERNOR_BIN`, or `ANCHORS_TRUST_LOCAL_TAG=1` as a command-line argument (never the environment) after `make release-verify-remote-tag` |
| `make release-create-draft`        | Create the draft with every signed asset; never replaces                                                                                                                                                                                   |
| `make release-publish`             | Sole maintainer-cued draft → immutable public promotion                                                                                                                                                                                    |
| `make release-publish-registries`  | Re-verify remote tag + immutable release and dispatch `registry-publish.yml` (`DRY_RUN=true\|false`, `REGISTRY=all\|pypi\|npm`)                                                                                                            |
| `make release-registry-status`     | Lightweight visibility status check across crates.io, PyPI, and all 8 npm packages                                                                                                                                                         |
| `make release-stage-published`     | Download and verify the published GitHub release into `dist/published`                                                                                                                                                                     |
| `make release-verify-registries`   | Verify crates.io, Go proxy, PyPI (PEP 740 attestations), and npm (SLSA provenance)                                                                                                                                                         |
| `make release-pack-npm-redirector` | Build the bare-name npm redirector tarball (`sysprims-X.Y.Z.tgz`)                                                                                                                                                                          |
| `make release-guard-remote`        | Verify the remote release, registries/modules, and native runtime                                                                                                                                                                          |
| `make release`                     | Full preparation workflow (clean → draft; remains draft)                                                                                                                                                                                   |
| `make release-prepare-tag-message` | Prepare the per-tag annotation messages                                                                                                                                                                                                    |
| `make release-tag`                 | Create every release tag, signed, local only                                                                                                                                                                                               |
| `make release-verify-tag`          | Verify local tags against the committed pin                                                                                                                                                                                                |
| `make release-push-tag`            | Push the verified tags atomically and re-verify                                                                                                                                                                                            |
| `make release-validate-pin`        | Validate the committed public pins and anchors                                                                                                                                                                                             |
| `make release-crates-dry-run`      | Per-crate publish dry run from the release tag                                                                                                                                                                                             |
| `make release-crates-publish`      | Cued crates.io upload, one crate at a time                                                                                                                                                                                                 |
| `make release-tooling-test`        | Synthetic release-tooling controls                                                                                                                                                                                                         |

## Troubleshooting

### "SYSPRIMS_MINISIGN_KEY not set"

Export the path to your minisign secret key outside the repository:

```bash
export SYSPRIMS_MINISIGN_KEY=/path/to/signing.key
```

### "No release notes found"

Create the release notes file:

```bash
mkdir -p docs/releases
# Write release notes to docs/releases/vX.Y.Z.md
```

### CI workflow failed

1. Check GitHub Actions logs.
2. If the failure is transient, re-run the failed jobs of the same Release
   workflow run, clean `dist/release` (`make release-clean`), then fetch with
   the new attempt number
   (`make release-download SYSPRIMS_RELEASE_RUN_ID=<run> SYSPRIMS_RELEASE_RUN_ATTEMPT=<new>`).
3. If the source needs a fix, fix it on main and release a new version. A
   pushed release tag is never deleted, moved, or reused.

### Signature verification failed

1. Ensure you used the correct signing key
2. Re-run `make release-sign`
3. Re-run `make release-verify` to confirm

### Troubleshooting: Local/Remote Divergence

If you ran the Go bindings workflow while local and remote were out of sync,
the PR merge will create divergent branches:

```
Local:  A -- B -- C (unpushed local commit)
Remote: A -- B -- D -- E (Go bindings PR merge)
```

**Symptoms:**

- `git pull` fails with "divergent branches" error
- `git log origin/main..HEAD` shows local commits not on remote
- `git log HEAD..origin/main` shows remote commits not on local

**Resolution:**

1. If the local commit should be part of the release:

   ```bash
   git merge origin/main -m "Merge remote Go bindings PR"
   git push origin main
   # Wait for CI to pass, then re-run Go bindings workflow
   ```

2. If the local commit can be discarded:
   ```bash
   git reset --hard origin/main
   ```

**Prevention:** Always verify sync before running release workflows:

```bash
git fetch origin
git log --oneline origin/main..HEAD  # should be empty
git log --oneline HEAD..origin/main  # should be empty
```

## Key Rotation

If rotating signing keys, update:

- [ ] `RELEASE_CHECKLIST.md` - verification example public key
- [ ] `README.md` - verification snippet
- [ ] `docs/security/signing-runbook.md`

## Versioning Policy

Before `1.0.0`, minor releases may include breaking API or behavior changes.
Those changes must be explicit in the release notes and upgrade guidance.

- **Pre-1.0 patch** (0.1.1): Backward-compatible fixes and additions (breaking changes take a minor)
- **Pre-1.0 minor** (0.2.0): Features and explicitly documented breaking changes
- **Post-1.0 patch** (1.0.1): Backward-compatible bug and security fixes
- **Post-1.0 minor** (1.1.0): Backward-compatible features
- **Post-1.0 major** (2.0.0): Breaking behavior or API changes

See `docs/decisions/` for versioning decisions.
