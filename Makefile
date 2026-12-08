# sysprims Makefile
# GPL-free, cross-platform process utilities library
#
# Compliant with docs/standards/repository-conventions.md
#
# Quick Reference:
#   make help       - Show all available targets
#   make bootstrap  - Install tools (sfetch -> goneat)
#   make check      - Run all quality checks (fmt, lint, test, deny)
#   make fmt        - Format code (cargo fmt + goneat assess format --fix)
#   make build      - Build all crates

# Freeze command-line SYSPRIMS_CARGO_TOKEN_FILE before any $(shell ...) evaluation
# (GNU Make 4.4+ exports command-line variables into parse-time $(shell ...) calls).
ifeq ($(origin SYSPRIMS_CARGO_TOKEN_FILE),command line)
override SYSPRIMS_CARGO_TOKEN_FILE := $(value SYSPRIMS_CARGO_TOKEN_FILE)
endif


.PHONY: recurrence-test recurrence-crosscheck recurrence-tzdata-check catalog-pin-check catalog-sync
.PHONY: evidence-test evidence-crosscheck signal-test signal-crosscheck session-test session-crosscheck timeout-test timeout-crosscheck proc-test proc-crosscheck python-check test-python build-python
.PHONY: release-require-tag
.PHONY: all help bootstrap bootstrap-force tools goneat-version check test test-diabolical fmt fmt-check lint typecheck build clean version install
.PHONY: precommit prepush pr-final deps-check audit deny miri msrv
.PHONY: content-check surface-scan workflow-pin ci-pins-sync ci-pins-check doctor doctor-release
.PHONY: check-windows check-windows-msvc check-windows-gnu
.PHONY: build-release typescript-api-generate typescript-api-check
.PHONY: go-test
.PHONY: release release-check release-clean release-find-run release-download release-checksums release-sign
.PHONY: release-export-keys release-verify-checksums release-verify-signatures
.PHONY: release-stage-anchors release-fetch-anchors
.PHONY: release-verify-keys release-notes release-create-draft release-preflight
.PHONY: release-plan-check release-guard-provenance release-guard-tag-version release-guard-tag-version-post
.PHONY: release-guard-downloaded release-guard-checksummed release-guard-signed
.PHONY: release-guard-uploaded release-guard-remote release-publish release-publish-registries release-registry-status
.PHONY: release-stage-published release-stage-published-pypi release-stage-published-npm release-verify-registries release-pack-npm-redirector release-source-check
.PHONY: release-require-checksummed
.PHONY: version-patch version-minor version-major version-set version-sync
.PHONY: version-check version-tooling-test

# Every target that reads the release tag runs its prerequisites serially, so
# release-require-tag (always first) finishes before any other prerequisite.
.NOTPARALLEL: release release-checksums release-stage release-stage-anchors release-fetch-anchors release-find-run release-crates-dry-run release-crates-publish release-download release-export-keys release-guard-checksummed release-guard-downloaded release-guard-provenance release-guard-remote release-guard-signed release-guard-tag-version release-guard-tag-version-post release-guard-uploaded release-notes release-preflight release-prepare-tag-message release-publish release-publish-registries release-push-tag release-registry-status release-require-checksummed release-sign release-stage-published release-stage-published-pypi release-stage-published-npm release-tag release-create-draft release-verify release-verify-registries release-verify-remote-tag release-verify-signatures release-verify-tag

# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------

# VERSION is the release-coordinate SSOT. version-check proves every owned
# Cargo/TypeScript surface agrees before release work can proceed.
VERSION := $(shell tr -d '\r\n' < VERSION 2>/dev/null || echo "dev")

# Tool installation directory
# Bootstrap installs sfetch to repo-local bin/
BIN_DIR := $(CURDIR)/bin

# Pinned tool versions for reproducibility
SFETCH_VERSION := v0.4.11
GONEAT_VERSION ?= v0.6.11
GONEAT_FORMAT_FAIL_ON ?= medium
CONTAINER_RUNTIME ?= docker

# Tool paths
# sfetch: repo-local (trust anchor) or PATH
# goneat: user-space PATH only (like prettier, biome, ruff)
SFETCH = $(shell [ -x "$(BIN_DIR)/sfetch" ] && echo "$(BIN_DIR)/sfetch" || command -v sfetch 2>/dev/null)
GONEAT = $(shell command -v goneat 2>/dev/null)

# Rust toolchain (assumed installed - rustup is developer responsibility)
CARGO = cargo
PYTHON ?= python3

# -----------------------------------------------------------------------------
# Default and Help
# -----------------------------------------------------------------------------

all: check

help: ## Show available targets
	@echo "sysprims - GPL-free Process Utilities (Group-by-default process tree management)"
	@echo "Development:"
	@echo "  help            Show this help message"
	@echo "  bootstrap       Install tools (sfetch -> goneat)"
	@echo "  build           Build all crates (debug) | build-release (release)"
	@echo "  install         Install sysprims binary to ~/.local/bin"
	@echo "  clean           Remove build artifacts"
	@echo "Go, Python & TypeScript:"
	@echo "  go-test             Run pure-Go module tests (CGO_ENABLED=0)"
	@echo "  python-check        Build and verify the Python abi3 wheel and sdist"
	@echo "  typescript-api-generate / typescript-api-check  Generate or check TS public API docs"
	@echo "Quality gates:"
	@echo "  check           Run all quality checks (fmt, lint, test, deny)"
	@echo "  check-windows   Fast Windows compile check (check-windows-msvc / check-windows-gnu)"
	@echo "  test            Run test suite | test-diabolical: isolated container process tests"
	@echo "  fmt / lint      Format code or run linting (cargo + goneat)"
	@echo "  precommit / prepush / pr-final  Pre-commit, pre-push, and PR final gates"
	@echo "  deny / audit    Run cargo-deny and cargo-audit security checks"
	@echo "  content-check   Refuse local paths, keys, tokens and commit markers in tracked files"
	@echo "  surface-scan    Public-surface scan when LIMENSAFE_CATALOG_PATH is set (required by pr-final and release-preflight)"
	@echo "  workflow-pin    Verify every workflow matches its reviewed digest and is read-only"
	@echo "  ci-pins-sync / ci-pins-check  Synchronize or verify CI runner labels and Rust pins"
	@echo "  doctor          Report host tool versions against recommended minimums (doctor-release)"
	@echo "  miri / msrv     Run Miri UB detection (nightly) or verify MSRV (Rust 1.88.0)"
	@echo "Release (manual signing workflow):"
	@echo "  release-preflight     Verify all pre-tag requirements (REQUIRED before tagging)"
	@echo "  release-check         Version consistency + cargo package (does not publish)"
	@echo "  release-find-run      Locate Release workflow run id and attempt for SYSPRIMS_RELEASE_TAG"
	@echo "  release-download      Fetch the CI payload artifact (SYSPRIMS_RELEASE_RUN_ID, SYSPRIMS_RELEASE_RUN_ATTEMPT)"
	@echo "  release-stage         After download: notes, anchors, payload check, checksums (in order)"
	@echo "  release-checksums     Generate SHA256SUMS and SHA512SUMS"
	@echo "  release-sign          Sign checksums (requires SYSPRIMS_MINISIGN_KEY)"
	@echo "  release-stage-anchors Stage the fingerprint anchors (release-fetch-anchors: pull, verified)"
	@echo "  release-export-keys   Stage committed public keys from the tagged commit"
	@echo "  release-verify        Verify checksums, signatures, and keys"
	@echo "  release-create-draft  Create the draft release with every signed asset"
	@echo "  release-publish       Verify remote draft and promote to immutable release"
	@echo "  release-publish-registries Dispatch registry-publish.yml (DRY_RUN=true|false, REGISTRY=all|pypi|npm)"
	@echo "  release-registry-status   Check version visibility on crates.io, PyPI, and npm"
	@echo "  release-stage-published   Download and verify the published GitHub release into dist/published"
	@echo "  release-verify-registries Verify crates.io, Go proxy, and npm (with SLSA provenance)"
	@echo "  release-pack-npm-redirector Build bare-name npm redirector tarball"
	@echo "  release               Full release workflow (all of the above)"
	@echo "Tag ceremony (maintainer; SYSPRIMS_RELEASE_TAG=vX.Y.Z required):"
	@echo "  release-prepare-tag-message  Prepare per-tag annotation messages"
	@echo "  release-tag                  Create every release tag, signed, local only"
	@echo "  release-verify-tag           Verify local tags against the committed pin"
	@echo "  release-push-tag             Push the verified tags atomically"
	@echo "  release-verify-remote-tag    Verify the pushed tags"
	@echo "  release-export-pin / release-validate-pin / release-insert-anchors  Public key pins & anchors"
	@echo "  release-crates-dry-run / release-crates-publish  Per-crate dry-run or cued crates.io upload"
	@echo "  release-tooling-test         Synthetic release-tooling controls"
	@echo "Version management (Current version: $(VERSION)):"
	@echo "  version / version-patch / version-minor / version-major / version-set (V=X.Y.Z)"
	@echo "  version-sync / version-check / version-tooling-test"

# -----------------------------------------------------------------------------
# Bootstrap - Trust Anchor Chain
# -----------------------------------------------------------------------------
#
# Trust chain: curl -> sfetch -> goneat -> tools declared in .goneat/tools.yaml
#
# sfetch (3leaps/sfetch) is the trust anchor - a minimal, auditable binary fetcher.
# goneat (fulmenhq/goneat) is installed via sfetch and manages additional tooling.
#
# NOTE: Rust toolchain (rustup/cargo) is a developer prerequisite, not bootstrapped.

bootstrap: ## Install required tools (sfetch -> goneat)
	@echo "Bootstrapping sysprims development environment..."
	@echo ""
	@# Step 0: Verify prerequisites
	@if ! command -v curl >/dev/null 2>&1; then \
		echo "[!!] curl not found (required for bootstrap)"; \
		exit 1; \
	fi
	@echo "[ok] curl found"
	@if ! command -v cargo >/dev/null 2>&1; then \
		echo "[!!] cargo not found (required)"; \
		echo ""; \
		echo "Install Rust toolchain:"; \
		echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"; \
		exit 1; \
	fi
	@echo "[ok] cargo: $$(cargo --version)"
	@echo ""
	@# Step 1: Install sfetch (trust anchor)
	@mkdir -p "$(BIN_DIR)"
	@if [ ! -x "$(BIN_DIR)/sfetch" ] && ! command -v sfetch >/dev/null 2>&1; then \
		echo "[..] Installing sfetch (trust anchor)..."; \
		curl -fsSL https://github.com/3leaps/sfetch/releases/download/$(SFETCH_VERSION)/install-sfetch.sh | bash -s -- --dest "$(BIN_DIR)"; \
	else \
		echo "[ok] sfetch already installed"; \
	fi
	@# Verify sfetch
	@SFETCH_BIN=""; \
	if [ -x "$(BIN_DIR)/sfetch" ]; then SFETCH_BIN="$(BIN_DIR)/sfetch"; \
	elif command -v sfetch >/dev/null 2>&1; then SFETCH_BIN="$$(command -v sfetch)"; fi; \
	if [ -z "$$SFETCH_BIN" ]; then echo "[!!] sfetch installation failed"; exit 1; fi; \
	echo "[ok] sfetch: $$SFETCH_BIN"
	@echo ""
	@# Step 2: Install goneat via sfetch
	@SFETCH_BIN=""; \
	if [ -x "$(BIN_DIR)/sfetch" ]; then SFETCH_BIN="$(BIN_DIR)/sfetch"; \
	elif command -v sfetch >/dev/null 2>&1; then SFETCH_BIN="$$(command -v sfetch)"; fi; \
	if [ "$(FORCE)" = "1" ] || ! command -v goneat >/dev/null 2>&1; then \
		echo "[..] Installing goneat $(GONEAT_VERSION) via sfetch (user-space)..."; \
		$$SFETCH_BIN --repo fulmenhq/goneat --tag $(GONEAT_VERSION); \
	else \
		echo "[ok] goneat already installed"; \
	fi
	@# Verify goneat (user-space only, not repo-local)
	@if command -v goneat >/dev/null 2>&1; then \
		echo "[ok] goneat: $$(goneat version 2>&1 | head -n1)"; \
	else \
		echo "[!!] goneat installation failed"; exit 1; \
	fi
	@echo ""
	@# Step 3: Tools declared in .goneat/tools.yaml. Go is a developer
	@# prerequisite (the pinned go-install tools build with it), checked first.
	@if ! command -v go >/dev/null 2>&1; then \
		echo "[!!] go not found (required: pinned tools install with go install)"; exit 1; \
	fi
	@# Install only the bootstrap scope: exact pins via go install or a reviewed
	@# cargo command, so no package manager is fetched. Other scopes are checked
	@# and never installed here; required ones fail closed with install hints.
	@echo "[..] goneat tools: bootstrap (install pinned)"
	@goneat doctor tools --config .goneat/tools.yaml --scope bootstrap --install --yes
	@for scope in foundation rust security; do \
		echo "[..] goneat tools: $$scope (check)"; \
		goneat doctor tools --config .goneat/tools.yaml --scope $$scope --print-instructions || exit $$?; \
	done
	@echo "[..] goneat tools: bindings (check, advisory)"
	@goneat doctor tools --config .goneat/tools.yaml --scope bindings --print-instructions || \
		echo "[--] some bindings toolchains are missing on this host (continuing)"
	@echo ""
	@echo "[ok] Bootstrap complete"
	@echo ""
	@echo "Ensure $(BIN_DIR) is in your PATH, or tools will be found automatically."

bootstrap-force: ## Force reinstall all tools
	@$(MAKE) bootstrap FORCE=1

tools: ## Verify external tools are available
	@echo "Verifying tools..."
	@# Check cargo (required)
	@if command -v cargo >/dev/null 2>&1; then \
		echo "[ok] cargo: $$(cargo --version)"; \
	else \
		echo "[!!] cargo not found (required - install rustup)"; \
	fi
	@# Check rustfmt
	@if cargo fmt --version >/dev/null 2>&1; then \
		echo "[ok] rustfmt: $$(cargo fmt --version)"; \
	else \
		echo "[!!] rustfmt not found (rustup component add rustfmt)"; \
	fi
	@# Check clippy
	@if cargo clippy --version >/dev/null 2>&1; then \
		echo "[ok] clippy: $$(cargo clippy --version)"; \
	else \
		echo "[!!] clippy not found (rustup component add clippy)"; \
	fi
	@# Check cargo-deny
	@if command -v cargo-deny >/dev/null 2>&1; then \
		echo "[ok] cargo-deny: $$(cargo-deny --version)"; \
	else \
		echo "[!!] cargo-deny not found (cargo install cargo-deny)"; \
	fi
	@# Check cargo-audit
	@if command -v cargo-audit >/dev/null 2>&1; then \
		echo "[ok] cargo-audit: $$(cargo-audit --version)"; \
	else \
		echo "[!!] cargo-audit not found (cargo install cargo-audit)"; \
	fi
	@# Check cargo-edit
	@if cargo set-version -V >/dev/null 2>&1; then \
		echo "[ok] cargo-edit: $$(cargo set-version -V)"; \
	else \
		echo "[!!] cargo-edit not found (cargo install cargo-edit)"; \
	fi
	@# Check sfetch
	@if [ -x "$(BIN_DIR)/sfetch" ]; then \
		echo "[ok] sfetch: $(BIN_DIR)/sfetch"; \
	elif command -v sfetch >/dev/null 2>&1; then \
		echo "[ok] sfetch: $$(command -v sfetch)"; \
	else \
		echo "[!!] sfetch not found (run 'make bootstrap')"; \
	fi
	@# Check goneat (user-space)
	@if command -v goneat >/dev/null 2>&1; then \
		echo "[ok] goneat: $$(goneat version 2>&1 | head -n1)"; \
	else \
		echo "[!!] goneat not found (run 'make bootstrap')"; \
	fi
	@echo ""

# -----------------------------------------------------------------------------
# Quality Gates
# -----------------------------------------------------------------------------

# Print the goneat binary actually on PATH. GONEAT_VERSION uses ?= so a host
# env can shadow the Makefile pin; the printed version is what gates run.
goneat-version: ## Print PATH goneat vs Makefile pin
	@if ! command -v goneat >/dev/null 2>&1; then \
		echo "[!!] goneat not found (run 'make bootstrap')"; \
		exit 1; \
	fi
	@echo "[ok] goneat: $$(goneat version 2>&1 | head -n1)"
	@echo "[ok] Makefile GONEAT_VERSION=$(GONEAT_VERSION)"

check: fmt-check lint test evidence-test signal-test session-test timeout-test proc-test check-windows content-check catalog-pin-check workflow-pin release-source-check deny ## Run all quality checks
	@echo "[ok] All quality checks passed"

# The public-surface scan uses limensafe with a maintainer catalog named by
# LIMENSAFE_CATALOG_PATH, outside this repository. It never runs in CI.
surface-scan: ## Public-surface scan (tree, commit messages, PR text, branch) when LIMENSAFE_CATALOG_PATH is set
	@PYTHON=$(PYTHON) ./scripts/surface-scan.sh

# Vocabulary-free shapes only (local paths, keys, tokens, commit markers); runs
# in CI as part of check.
content-check: ## Refuse local paths, private keys, tokens and commit markers in tracked files
	@$(PYTHON) -I -B scripts/content-check.py
	@for dir in go/recurrence bindings/typescript/sysprims bindings/python; do \
		for file in LICENSE-MIT LICENSE-APACHE NOTICE; do \
			cmp -s "$$file" "$$dir/$$file" || { echo "error: $$dir/$$file differs from root $$file" >&2; exit 1; }; \
		done; \
	done

# The vendored crucible process-catalog/v0 export must match its pinned
# manifest digest and every MANIFEST artifact hash (offline; no crucible clone).
catalog-pin-check: ## Verify vendored process-catalog/v0 and its generated tables
	@./scripts/sync-process-catalog.sh --verify
	@python3 -I -B scripts/gen-process-catalog.py --check
	@python3 -I -B scripts/gen-process-catalog.test.py
	@./scripts/check-binding-catalog-copies.sh

catalog-sync: ## Re-vendor process-catalog/v0 from CRUCIBLE_REF (needs a crucible clone; CRUCIBLE_DIR)
	@test -n "$(CRUCIBLE_REF)" || { echo "error: CRUCIBLE_REF=<tag> is required" >&2; exit 2; }
	@./scripts/sync-process-catalog.sh "$(CRUCIBLE_REF)"

# The workflow checkers read YAML only through the yamlprims CLI named by
# SYSPRIMS_YAMLPRIMS_BIN (absolute path; no PATH lookup, here or in CI and the
# release ceremony), authenticated by the digests in config/yamlprims-cli.txt.
workflow-pin: ## Every workflow matches its reviewed digest, CI pins, and read-only policy (needs SYSPRIMS_YAMLPRIMS_BIN)
	@$(PYTHON) -B -E scripts/release-workflow-pin.py check
	@$(PYTHON) -B -P -E scripts/ci-pins.py check

ci-pins-sync: ## Propagate config/ci/pins.toml to workflow pin markers and refresh workflow digests
	@$(PYTHON) -B -P -E scripts/ci-pins.py sync

ci-pins-check: ## Verify CI runner labels and Rust toolchain pins match config/ci/pins.toml, and tool fetches come from committed pins
	@$(PYTHON) -B -P -E scripts/ci-pins.py check

doctor: ## Report host tool versions against the recommended minimums (DOCTOR_SCOPE=release|dev)
	@./scripts/doctor.sh $(or $(DOCTOR_SCOPE),release)

doctor-release: ## Report host tool versions for the release ceremony scope
	@./scripts/doctor.sh release

check-windows: check-windows-msvc check-windows-gnu ## Fast Windows compile checks (no SDK)
	@echo "[ok] Windows cross-target checks passed"

check-windows-msvc: ## cargo check for x86_64-pc-windows-msvc (no SDK)
	@echo "Checking Windows target compilation (msvc) ..."
	@if ! command -v rustup >/dev/null 2>&1; then \
		echo "[!!] rustup not found (required to add Windows targets)"; \
		exit 1; \
	fi
	@rustup target add x86_64-pc-windows-msvc >/dev/null
	@RUSTFLAGS="-Dwarnings" $(CARGO) check --workspace --exclude sysprims-ts-napi --target x86_64-pc-windows-msvc
	@echo "[ok] Windows MSVC target check passed"

check-windows-gnu: ## cargo check for x86_64-pc-windows-gnu (no SDK)
	@echo "Checking Windows target compilation (gnu) ..."
	@if ! command -v rustup >/dev/null 2>&1; then \
		echo "[!!] rustup not found (required to add Windows targets)"; \
		exit 1; \
	fi
	@rustup target add x86_64-pc-windows-gnu >/dev/null
	@RUSTFLAGS="-Dwarnings" $(CARGO) check --workspace --exclude sysprims-ts-napi --target x86_64-pc-windows-gnu
	@echo "[ok] Windows GNU target check passed"

test: ## Run test suite
	@echo "Running tests..."
	$(CARGO) test --workspace
	@echo "[ok] Tests passed"

recurrence-test: ## Test the recurrence crate, the Go module, and their byte-for-byte agreement
	$(CARGO) test -p sysprims-recurrence
	cd go/recurrence && GOWORK=off CGO_ENABLED=0 go vet ./... && GOWORK=off CGO_ENABLED=0 go test -count=1 ./...
	@$(MAKE) --no-print-directory recurrence-crosscheck

recurrence-crosscheck: ## Compare Rust and Go recurrence outputs (corpus NDJSON and generated rules)
	@scripts/recurrence-crosscheck.sh

recurrence-tzdata-check: ## Rebuild the pinned tz bundle and require byte equality (network)
	@scripts/recurrence-tzdata-bundle.sh --check

evidence-test: ## Test sysprims-evidence, native process collectors, pure-Go packages, and parity
	$(CARGO) test -p sysprims-evidence
	$(CARGO) test -p sysprims-proc --test observation
	GOWORK=off CGO_ENABLED=0 go vet ./evidence/... ./procobserve/... && GOWORK=off CGO_ENABLED=0 go test -count=1 ./evidence/... ./procobserve/...
	@$(MAKE) --no-print-directory evidence-crosscheck

evidence-crosscheck: ## Compare Rust and Go evidence NDJSON outputs and verify out-of-tree Go build
	@bash scripts/evidence-crosscheck.sh

signal-test: ## Test sysprims-signal, pure-Go syserror + signal packages, and parity
	$(CARGO) test -p sysprims-signal
	GOWORK=off CGO_ENABLED=0 go vet ./syserror/... ./signal/... && GOWORK=off CGO_ENABLED=0 go test -count=1 ./syserror/... ./signal/...
	@$(MAKE) --no-print-directory signal-crosscheck

signal-crosscheck: ## Compare Rust and Go signal NDJSON outputs and verify out-of-tree Go build
	@bash scripts/signal-crosscheck.sh

session-test: ## Test sysprims-session, pure-Go syserror + session packages, and parity
	$(CARGO) test -p sysprims-session
	GOWORK=off CGO_ENABLED=0 go vet ./syserror/... ./session/... && GOWORK=off CGO_ENABLED=0 go test -count=1 ./syserror/... ./session/...
	@$(MAKE) --no-print-directory session-crosscheck

session-crosscheck: ## Compare Rust and Go session NDJSON outputs and verify out-of-tree Go build
	@bash scripts/session-crosscheck.sh

timeout-test: ## Test sysprims-timeout, pure-Go syserror + timeout packages, and parity
	$(CARGO) test -p sysprims-timeout
	GOWORK=off CGO_ENABLED=0 go vet ./syserror/... ./timeout/... && GOWORK=off CGO_ENABLED=0 go test -count=1 ./syserror/... ./timeout/...
	@$(MAKE) --no-print-directory timeout-crosscheck

timeout-crosscheck: ## Compare Rust and Go timeout NDJSON outputs and verify out-of-tree Go build
	@bash scripts/containment-crosscheck.sh

proc-test: ## Test sysprims-proc, pure-Go syserror + proc packages, and parity
	$(CARGO) test -p sysprims-proc
	GOWORK=off CGO_ENABLED=0 go vet ./syserror/... ./proc/... && GOWORK=off CGO_ENABLED=0 go test -count=1 ./syserror/... ./proc/...
	@$(MAKE) --no-print-directory proc-crosscheck

proc-crosscheck: ## Compare Rust and Go proc NDJSON outputs and verify out-of-tree Go build
	@bash scripts/proc-crosscheck.sh

python-check: ## Build, install, and test the Python abi3 wheel and offline sdist
	@PYTHON=$(PYTHON) ./scripts/python-check.sh

test-python: python-check ## Alias for python-check

build-python: ## Build the local Python abi3 wheel and sdist into dist/local/python
	@PYTHON=$(PYTHON) ./scripts/build-wheel.sh wheel dist/local/python/wheels
	@PYTHON=$(PYTHON) ./scripts/build-wheel.sh sdist dist/local/python/sdist

test-diabolical: ## Run hostile process-control tests in a disposable container
	@echo "Running isolated process-control tests with $(CONTAINER_RUNTIME)..."
	@if ! command -v "$(CONTAINER_RUNTIME)" >/dev/null 2>&1; then \
		echo "[!!] $(CONTAINER_RUNTIME) not found"; \
		exit 1; \
	fi
	$(CONTAINER_RUNTIME) build -t sysprims-test-fixture -f Dockerfile.container .
	@mkdir -p "$(CURDIR)/target"
	$(CONTAINER_RUNTIME) run --rm \
		-v "$(CURDIR):/workspace:ro" \
		-v "$(CURDIR)/target:/workspace/target" \
		sysprims-test-fixture
	@echo "[ok] Isolated process-control tests passed"

fmt: ## Format code (cargo fmt + goneat assess format --fix)
	@echo "Formatting Rust..."
	$(CARGO) fmt --all
	$(CARGO) fmt --manifest-path bindings/python/Cargo.toml --all
	@if command -v goneat >/dev/null 2>&1; then \
		echo "Formatting markdown, YAML, JSON (goneat assess format --fix)..."; \
		goneat assess --categories format --fix --fail-on $(GONEAT_FORMAT_FAIL_ON) --ci-summary --log-level warn --output /dev/null; \
	else \
		echo "[!!] goneat not found — skipping non-Rust formatting (run 'make bootstrap')"; \
	fi
	@if command -v shfmt >/dev/null 2>&1; then \
		echo "Formatting shell scripts (shfmt)..."; \
		shfmt -w $$(git ls-files '*.sh'); \
	fi
	@echo "[ok] Formatting complete"

fmt-check: goneat-version ## Check formatting without modifying
	@echo "Checking Rust formatting..."
	$(CARGO) fmt --all -- --check
	$(CARGO) fmt --manifest-path bindings/python/Cargo.toml --all -- --check
	@echo "Checking markdown, YAML, JSON formatting (goneat assess format)..."
	goneat assess --categories format --check --fail-on $(GONEAT_FORMAT_FAIL_ON) --ci-summary --log-level warn --output /dev/null
	@echo "[ok] Formatting check passed"

lint: goneat-version ## Run linting (cargo clippy + goneat lint)
	@echo "Linting Rust..."
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) clippy --manifest-path bindings/python/Cargo.toml -- -D warnings
	@bash scripts/check-npm-trusted-publish-runtime.sh
	@echo "Linting YAML, shell, workflows..."
	goneat assess --categories lint --check --fail-on medium --ci-summary --log-level warn --output /dev/null
	@echo "[ok] Linting passed"

typecheck: ## Run TypeScript type checking
	@echo "Type checking TypeScript bindings..."
	@cd bindings/typescript/sysprims && npx tsc --noEmit -p tsconfig.test.json
	@echo "[ok] TypeScript type check passed"

typescript-api-generate: ## Generate checked-in TypeScript public API documentation
	@cd bindings/typescript/sysprims && npm run api:generate

typescript-api-check: ## Check TypeScript capability, export, and documentation drift
	@cd bindings/typescript/sysprims && npm run api:check

deny: ## Run cargo-deny license and advisory checks
	@echo "Running cargo-deny..."
	@if command -v cargo-deny >/dev/null 2>&1; then \
		cargo-deny check && \
		cargo-deny --manifest-path bindings/python/Cargo.toml check; \
	else \
		echo "[!!] cargo-deny not found (run 'make bootstrap')"; \
		exit 1; \
	fi
	@echo "[ok] cargo-deny passed"

audit: ## Run cargo-audit security scan
	@echo "Running cargo-audit..."
	@if command -v cargo-audit >/dev/null 2>&1; then \
		cargo-audit audit && \
		cargo-audit audit --file bindings/python/Cargo.lock; \
	else \
		echo "[!!] cargo-audit not found (run 'make bootstrap')"; \
		exit 1; \
	fi
	@echo "[ok] cargo-audit passed"

miri: ## Run Miri to detect undefined behavior in unsafe code (requires nightly)
	@echo "Running Miri..."
	@if rustup run nightly cargo miri --version >/dev/null 2>&1; then \
		rustup run nightly cargo miri test -p sysprims-core --lib; \
	else \
		echo "[!!] Miri not installed. Install with:"; \
		echo "  rustup +nightly component add miri"; \
		exit 1; \
	fi
	@echo "[ok] Miri passed"

msrv: ## Verify build with Minimum Supported Rust Version (1.88.0)
	@echo "Checking MSRV (1.88.0)..."
	@if rustup run 1.88.0 cargo --version >/dev/null 2>&1; then \
		rustup run 1.88.0 cargo build --workspace && \
		rustup run 1.88.0 cargo test --workspace; \
	else \
		echo "[!!] Rust 1.88.0 not installed. Install with:"; \
		echo "  rustup install 1.88.0"; \
		exit 1; \
	fi
	@echo "[ok] MSRV check passed"

# -----------------------------------------------------------------------------
# Build
# -----------------------------------------------------------------------------

build: ## Build all crates (debug)
	@echo "Building (debug)..."
	$(CARGO) build --workspace
	@echo "[ok] Build complete"

build-release: ## Build all crates (release)
	@echo "Building (release)..."
	$(CARGO) build --workspace --release
	@echo "[ok] Release build complete"

clean: ## Remove build artifacts
	@echo "Cleaning..."
	$(CARGO) clean
	@rm -rf bin/
	@echo "[ok] Clean complete"

# -----------------------------------------------------------------------------
# Pure-Go Module Tests
# -----------------------------------------------------------------------------

go-test: ## Run pure-Go module tests (root module + go/recurrence, CGO_ENABLED=0)
	@echo "Running pure-Go tests..."
	GOWORK=off CGO_ENABLED=0 go vet ./...
	GOWORK=off CGO_ENABLED=0 go test -count=1 ./...
	cd go/recurrence && GOWORK=off CGO_ENABLED=0 go vet ./... && GOWORK=off CGO_ENABLED=0 go test -count=1 ./...
	@echo "[ok] Pure-Go tests passed"

# -----------------------------------------------------------------------------
# Install
# -----------------------------------------------------------------------------
#
# Install sysprims binary to user-space bin directory.
# Default: ~/.local/bin (macOS/Linux)
#
# Override with: make install INSTALL_BINDIR=/usr/local/bin

INSTALL_BINDIR ?= $(HOME)/.local/bin

install: build-release ## Install sysprims binary to INSTALL_BINDIR
	@echo "Installing sysprims to $(INSTALL_BINDIR)..."
	@mkdir -p "$(INSTALL_BINDIR)"
	@cp target/release/sysprims "$(INSTALL_BINDIR)/sysprims"
	@chmod 755 "$(INSTALL_BINDIR)/sysprims"
	@echo "[ok] Installed sysprims to $(INSTALL_BINDIR)/sysprims"
	@echo ""
	@echo "Ensure $(INSTALL_BINDIR) is in your PATH:"
	@echo '  export PATH="$$HOME/.local/bin:$$PATH"'

# -----------------------------------------------------------------------------
# Pre-commit / Pre-push Hooks
# -----------------------------------------------------------------------------
#
# precommit: Fast checks suitable for every commit
#   - Format check, clippy
#   - No tests (too slow for every commit)
#
# prepush: Thorough checks before pushing
#   - Format check, clippy, full test suite, cargo-deny
#
# Install hooks: goneat hooks init && goneat hooks generate && goneat hooks install

precommit: ## Run pre-commit checks (fast)
	@$(MAKE) GONEAT_FORMAT_FAIL_ON=high fmt-check lint
	@echo "[ok] Pre-commit checks passed"

prepush: ## Run pre-push checks (thorough)
	@$(MAKE) GONEAT_FORMAT_FAIL_ON=medium check
	@$(MAKE) release-plan-check version-check version-tooling-test surface-scan
	@echo "[ok] Pre-push checks passed"

pr-final: prepush ## Final PR merge-readiness gate (requires LIMENSAFE_CATALOG_PATH and SYSPRIMS_SURFACE_PR_TEXT)
	@SYSPRIMS_SURFACE_SCAN_REQUIRED=1 PYTHON=$(PYTHON) ./scripts/surface-scan.sh
	@echo "[ok] PR final checks passed"

deps-check: ## Check dependencies for cooling violations
	@echo "Checking dev dependencies..."
	@if command -v goneat >/dev/null 2>&1; then \
		goneat dependencies check --cooling-days 7 --dev-deps-only 2>/dev/null || \
		echo "[--] Dependency cooling check not available"; \
	else \
		echo "[--] goneat not found, skipping dependency check"; \
	fi

# -----------------------------------------------------------------------------
# Version Management
# -----------------------------------------------------------------------------
#
# Version is managed via Cargo.toml (SSOT).
# Use: cargo set-version <version> (requires cargo-edit)
# Or edit [workspace.package].version in Cargo.toml directly.

version: ## Print current version
	@echo "$(VERSION)"

# -----------------------------------------------------------------------------
# Release Workflow
# -----------------------------------------------------------------------------
#
# Manual signing workflow (CI builds unsigned with read-only permissions; the
# maintainer verifies, signs, creates the draft and publishes locally):
#
# 1. CI uploads the unsigned payload as a workflow artifact on tag push
# 2. Fetch it: make release-download SYSPRIMS_RELEASE_RUN_ID=<run> SYSPRIMS_RELEASE_RUN_ATTEMPT=<n>
# 3. Stage tagged notes and anchors, then checksums: make release-stage
#    (release-notes, release-stage-anchors, release-checksums in order)
# 4. Sign checksums: make release-sign (requires SYSPRIMS_MINISIGN_KEY)
# 5. Export public keys: make release-export-keys
# 6. Verify everything: make release-verify
# 7. Create the draft with every asset (draft remains): make release-create-draft

DIST_RELEASE := dist/release
DIST_PUBLISHED := dist/published
DIST_LOCAL := dist/local

# The release tag is an explicit input (SYSPRIMS_RELEASE_TAG=vX.Y.Z). It is
# never derived from VERSION, git describe, or the branch. Every release target
# that reads the tag, directly or through a prerequisite or a script, lists
# release-require-tag as its first prerequisite, so a bare RELEASE_TAG from any
# origin (set or empty) or a missing SYSPRIMS_RELEASE_TAG fails before any other
# prerequisite or recipe runs. RELEASE_TAG_FREE_TARGETS names the release
# targets that read no tag; scripts/release-tag-controls.test.sh checks both
# lists against the recipes. Release targets run serially (.NOTPARALLEL).
RELEASE_TAG_ORIGIN := $(origin RELEASE_TAG)
# The anchor-fetch trust opt-in is honoured only from the make command line.
ANCHORS_TRUST_ORIGIN := $(origin ANCHORS_TRUST_LOCAL_TAG)
RELEASE_TAG_FREE_TARGETS := release-clean release-tooling-test release-plan-check release-check \
	release-crates-list release-source-check release-export-pin release-validate-pin release-insert-anchors \
	release-verify-checksums release-verify-keys release-require-tag release-guard-provenance \
	release-pack-npm-redirector

release-require-tag:
	@if [ "$(RELEASE_TAG_ORIGIN)" != "undefined" ]; then \
		echo "error: RELEASE_TAG is not accepted; set SYSPRIMS_RELEASE_TAG=vX.Y.Z"; exit 1; fi
	@if [ -z "$(SYSPRIMS_RELEASE_TAG)" ]; then \
		echo "error: SYSPRIMS_RELEASE_TAG=vX.Y.Z is required"; exit 1; fi

# Signing keys (operator environment). The minisign public pin is the committed
# docs/security/sysprims-minisign.pub, read from the tagged commit; there is no
# environment override for it.
SYSPRIMS_MINISIGN_KEY ?=
SYSPRIMS_PGP_KEY_ID ?=
SYSPRIMS_GPG_HOMEDIR ?=

# Tag ceremony and public identity (maintainer, local). Inputs:
#   SYSPRIMS_RELEASE_TAG      vX.Y.Z (explicit; never derived)
#   SYSPRIMS_TAG_MESSAGE_DIR  per-release message directory ending in the tag
#   SYSPRIMS_DECERNOR_BIN     absolute path to decernor >= 0.1.8 (no fallback)
#   SYSPRIMS_YAMLPRIMS_BIN    absolute path to the yamlprims CLI pinned in config/yamlprims-cli.txt (no fallback)
#   SYSPRIMS_TAGGER_NAME/EMAIL, SYSPRIMS_PGP_KEY_ID (<subkey>!), SYSPRIMS_GPG_HOMEDIR
release-prepare-tag-message: release-require-tag ## Prepare the per-tag annotation messages (outside the repo)
	./scripts/release-tag-operator.sh prepare-message

release-tag: release-require-tag ## Create every release tag, signed and local only
	./scripts/release-tag-operator.sh local-tag

release-push-tag: release-require-tag ## Push the verified release tags atomically, then verify them
	./scripts/release-tag-operator.sh remote-push

release-verify-tag: release-require-tag ## Verify the local release tags against the committed pin
	./scripts/release-verify-tag.sh

release-verify-remote-tag: release-require-tag ## Verify the pushed release tags against the committed pin
	./scripts/release-verify-remote-tag.sh

release-export-pin: ## One time: write the public pins for review (refuses overwrite)
	./scripts/release-export-pin.sh

release-validate-pin: ## Validate the committed public pins and anchors
	./scripts/release-validate-pin.sh

release-insert-anchors: ## Derive the fingerprint anchors with decernor (refuses overwrite)
	./scripts/release-insert-anchors.sh

release-crates-list: ## List the published crates in registry order
	@python3 scripts/release-crates.py list

release-source-check: ## Refuse build.rs, Cargo configuration, or path/git overrides in publishable crates
	@$(PYTHON) -I -B scripts/release-source-check.py HEAD

release-crates-dry-run: release-require-tag ## Per-crate cargo publish --dry-run from the detached release tag
	./scripts/release-crates-dry-run.sh

release-crates-publish: release-require-tag ## Maintainer-cued crates.io upload, one crate at a time
	@token_file="$${SYSPRIMS_CARGO_TOKEN_FILE:-}"; \
	if [ -z "$$token_file" ] || [ "$${token_file#/}" = "$$token_file" ] || [ ! -f "$$token_file" ] || [ -L "$$token_file" ] || [ ! -s "$$token_file" ] || ! grep -q '[^[:space:]]' "$$token_file"; then \
		echo "error: SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path to an existing, non-empty regular file holding your crates.io token" >&2; \
		exit 1; \
	fi
	./scripts/release-crates-dry-run.sh --publish

release-find-run: release-require-tag ## Print SYSPRIMS_RELEASE_RUN_ID and SYSPRIMS_RELEASE_RUN_ATTEMPT for SYSPRIMS_RELEASE_TAG
	./scripts/release-find-run.sh

release-tooling-test: ## Synthetic release-tooling controls (no operator keys)
	./scripts/release-tooling-test.sh

release-clean: ## Remove dist/release and dist/published contents
	@echo "Cleaning release directory..."
	rm -rf $(DIST_RELEASE) $(DIST_RELEASE).anchor $(DIST_PUBLISHED) $(DIST_PUBLISHED).anchor dist/published-pypi dist/published-pypi.anchor dist/published-npm dist/published-npm.anchor
	@echo "[ok] Release directory cleaned"

dist-local-clean: ## Remove dist/local contents
	@echo "Cleaning local dist directory..."
	rm -rf $(DIST_LOCAL)
	@echo "[ok] Local dist directory cleaned"

release-download: release-require-tag release-guard-tag-version-post release-guard-provenance ## Fetch the CI release payload (SYSPRIMS_RELEASE_RUN_ID, SYSPRIMS_RELEASE_RUN_ATTEMPT)
	./scripts/release-fetch-ci-artifacts.sh $(DIST_RELEASE)

release-stage-anchors: release-require-tag release-guard-tag-version-post ## Stage the fingerprint anchors from the tagged commit (before checksums)
	./scripts/release-stage-public.sh --anchors $(DIST_RELEASE)

release-fetch-anchors: release-require-tag ## Fetch a published release's verified anchors into ANCHORS_DIR (needs SYSPRIMS_DECERNOR_BIN, or ANCHORS_TRUST_LOCAL_TAG=1 after release-verify-remote-tag)
	@test -n "$(ANCHORS_DIR)" || { echo "error: ANCHORS_DIR=<new or empty directory> is required"; exit 1; }
	@case "$(ANCHORS_TRUST_ORIGIN)" in undefined|"command line") ;; *) \
		echo "error: ANCHORS_TRUST_LOCAL_TAG is accepted only on the make command line, for one run (make release-fetch-anchors ... ANCHORS_TRUST_LOCAL_TAG=1)"; exit 1;; esac
	env -u ANCHORS_TRUST_LOCAL_TAG SYSPRIMS_FETCH_TRUST_LOCAL="$(ANCHORS_TRUST_LOCAL_TAG)" \
		./scripts/release-fetch-anchors.sh "$(ANCHORS_DIR)"

release-stage: release-require-tag ## After release-download: copy notes, stage anchors, verify the payload, write checksums
	@$(MAKE) release-notes
	@$(MAKE) release-stage-anchors
	@$(MAKE) release-checksums

release-checksums: release-require-tag release-guard-downloaded ## Generate SHA256SUMS and SHA512SUMS
	./scripts/generate-checksums.sh $(DIST_RELEASE) $(SYSPRIMS_RELEASE_TAG)
	@$(MAKE) release-guard-checksummed --silent

release-sign: release-require-tag release-require-checksummed ## Sign checksum manifests (requires SYSPRIMS_MINISIGN_KEY)
	@if [ -z "$(SYSPRIMS_MINISIGN_KEY)" ]; then \
		echo "Error: SYSPRIMS_MINISIGN_KEY not set"; \
		echo ""; \
		echo "Set the path to your minisign secret key:"; \
		echo "  export SYSPRIMS_MINISIGN_KEY=/path/to/sysprims.key"; \
		exit 1; \
	fi
	SYSPRIMS_MINISIGN_KEY=$(SYSPRIMS_MINISIGN_KEY) \
	SYSPRIMS_PGP_KEY_ID=$(SYSPRIMS_PGP_KEY_ID) \
	SYSPRIMS_GPG_HOMEDIR=$(SYSPRIMS_GPG_HOMEDIR) \
	./scripts/sign-release-assets.sh $(SYSPRIMS_RELEASE_TAG) $(DIST_RELEASE)

release-export-keys: release-require-tag release-require-checksummed release-guard-tag-version-post ## Stage committed public keys from the tagged commit
	./scripts/release-stage-public.sh $(DIST_RELEASE)

release-verify-checksums: ## Verify checksums match artifacts
	@echo "Verifying checksums..."
	cd $(DIST_RELEASE) && shasum -a 256 -c SHA256SUMS
	@echo "[ok] Checksums verified"

release-verify-signatures: release-require-tag ## Verify minisign/PGP signatures
	./scripts/verify-signatures.sh $(DIST_RELEASE)

release-verify-keys: ## Verify exported keys are public-only
	./scripts/verify-public-keys.sh $(DIST_RELEASE)

release-verify: release-require-tag release-guard-signed ## Run all release verification
	@echo "[ok] All release verifications passed"

release-check: version-check ## Version consistency + package check (does not publish)
	@echo "Checking release readiness..."
	@echo ""
	@echo "Packaging workspace crates (does not cargo publish)..."
	$(CARGO) package --workspace --no-verify
	@echo "[ok] Package check passed"
	@echo ""
	@echo "Release checklist:"
	@echo "  ✓ Version consistency validated"
	@echo "  ✓ Package check passed"
	@echo "  ✓ cargo publish was not run"

release-notes: release-require-tag ## Copy release notes to dist
	@src="docs/releases/$(SYSPRIMS_RELEASE_TAG).md"; \
	if [ -f "$$src" ]; then \
		cp "$$src" "$(DIST_RELEASE)/release-notes-$(SYSPRIMS_RELEASE_TAG).md" || exit 1; \
		echo "[ok] Copied release notes"; \
	else \
		echo "[!!] No release notes found at $$src"; \
		exit 1; \
	fi

release-create-draft: release-require-tag release-guard-tag-version-post release-guard-provenance release-guard-signed ## Create the draft release with every signed asset (never replaces)
	./scripts/release-create-draft.sh $(DIST_RELEASE)
	@$(MAKE) release-guard-uploaded --silent

release-publish: release-require-tag release-guard-tag-version-post release-guard-provenance ## Publish the verified draft release and require .immutable == true
	@node scripts/release-integrity.mjs publish --dir $(DIST_RELEASE)

release-publish-registries: release-require-tag release-guard-tag-version-post ## Dispatch registry-publish.yml after verifying immutable release (DRY_RUN=true|false, REGISTRY=all|pypi|npm)
	./scripts/release-publish-registries.sh

release-registry-status: release-require-tag ## Check published version visibility across crates.io, PyPI, and all 8 npm packages
	@$(PYTHON) -I -B scripts/release-registry-status.py --tag "$(SYSPRIMS_RELEASE_TAG)"

release-stage-published: release-require-tag release-guard-tag-version-post ## Download and verify the published GitHub release into dist/published
	rm -rf $(DIST_PUBLISHED) $(DIST_PUBLISHED).anchor
	./scripts/release-stage-published.sh $(DIST_PUBLISHED)

release-stage-published-pypi: release-require-tag release-guard-tag-version-post ## Download, verify, and stage only PyPI wheels/sdist into dist/published-pypi
	rm -rf dist/published-pypi dist/published-pypi.anchor
	./scripts/release-stage-published.sh --pypi-only

release-stage-published-npm: release-require-tag release-guard-tag-version-post ## Download, verify, and stage only npm tarballs into dist/published-npm
	rm -rf dist/published-npm dist/published-npm.anchor
	./scripts/release-stage-published.sh --npm-only

release-verify-registries: release-require-tag release-guard-tag-version-post ## Verify crates.io, Go module proxy, PyPI, and npm (with SLSA provenance) serve the exact release
	@node scripts/release-integrity.mjs verify-registries --dir $(DIST_PUBLISHED)

release-pack-npm-redirector: ## Build the bare-name npm redirector tarball (sysprims-<version>.tgz)
	./scripts/pack-npm-redirector.sh dist/npm-redirector "$(VERSION)"

release-preflight: release-require-tag release-plan-check version-check ## Verify all pre-tag requirements (REQUIRED before tagging)
	@echo "Running release preflight checks..."
	@echo ""
	@# Check 0: the pinned YAML reader the workflow checkers need (config/yamlprims-cli.txt)
	@$(PYTHON) -I -B scripts/yaml_json.py identify >/dev/null && echo "[ok] YAML reader $$SYSPRIMS_YAMLPRIMS_BIN"
	@# Check 1: Working tree must be clean
	@if [ -n "$$(git status --porcelain 2>/dev/null)" ]; then \
		echo "[!!] Working tree not clean - commit or stash changes first"; \
		git status --short; \
		exit 1; \
	fi
	@echo "[ok] Working tree is clean"
	@# Check 2: Explicit intended tag and complete authored version pack
	@$(MAKE) release-guard-tag-version MODE=pre-tag --silent
	@$(MAKE) release-guard-provenance --silent
	@# Check 3: Prepush quality gates
	@$(MAKE) prepush --silent
	@echo "[ok] Prepush checks passed"
	@# Check 4: Required release-scope public-surface scan (tree and every commit message)
	@SYSPRIMS_SURFACE_SCAN_REQUIRED=1 SYSPRIMS_SURFACE_SCOPE=release PYTHON=$(PYTHON) ./scripts/surface-scan.sh
	@# Check 5: Release notes and local/remote sync
	@version_file=$$(cat $(VERSION_FILE)); \
	release_notes="docs/releases/v$$version_file.md"; \
	if [ ! -f "$$release_notes" ]; then \
		echo "[!!] Release notes not found at $$release_notes"; \
		exit 1; \
	fi; \
	echo "[ok] Release notes exist: $$release_notes"; \
	echo "[..] Verifying local/remote sync..."; \
	git fetch origin >/dev/null 2>&1; \
	local_only=$$(git log --oneline origin/main..HEAD 2>/dev/null | wc -l | tr -d ' '); \
	remote_only=$$(git log --oneline HEAD..origin/main 2>/dev/null | wc -l | tr -d ' '); \
	if [ "$$local_only" -gt 0 ] || [ "$$remote_only" -gt 0 ]; then \
		echo "[!!] Local and remote are out of sync"; \
		if [ "$$local_only" -gt 0 ]; then \
			echo "    $$local_only local commit(s) not pushed"; \
		fi; \
		if [ "$$remote_only" -gt 0 ]; then \
			echo "    $$remote_only remote commit(s) not pulled"; \
		fi; \
		exit 1; \
	fi; \
	echo "[ok] Local and remote are in sync"; \
	echo ""; \
	echo "[ok] All preflight checks passed - ready to tag"; \
	echo "    Next: make release-prepare-tag-message, then make release-tag (every tag in the set, signed)"

release: release-require-tag ## Fetch, sign and create the draft release; it remains unpublished
	@$(MAKE) release-clean
	@$(MAKE) release-download
	@$(MAKE) release-stage
	@$(MAKE) release-sign
	@$(MAKE) release-export-keys
	@$(MAKE) release-verify
	@$(MAKE) release-create-draft
	@echo "[ok] Release $(SYSPRIMS_RELEASE_TAG) draft created; it remains unpublished"

# -----------------------------------------------------------------------------
# Version Management
# -----------------------------------------------------------------------------
#
# Version SSOT is the VERSION file. All authored Cargo/TypeScript coordinates
# move in the same rollback-capable command.
#
# Usage:
#   make version-patch    # 0.1.0 -> 0.1.1
#   make version-minor    # 0.1.0 -> 0.2.0
#   make version-major    # 0.1.0 -> 1.0.0
#   make version-set V=1.2.3

VERSION_FILE := VERSION

version-patch: ## Bump patch version (0.1.0 -> 0.1.1)
	@node scripts/version-pack.mjs bump patch

version-minor: ## Bump minor version (0.1.0 -> 0.2.0)
	@node scripts/version-pack.mjs bump minor

version-major: ## Bump major version (0.1.0 -> 1.0.0)
	@node scripts/version-pack.mjs bump major

version-set: ## Set explicit version (V=X.Y.Z)
	@if [ -z "$(V)" ]; then \
		echo "Usage: make version-set V=1.2.3"; \
		exit 1; \
	fi
	@node scripts/version-pack.mjs set "$(V)"

version-sync: ## Sync VERSION to every authored Rust/TypeScript coordinate
	@node scripts/version-pack.mjs sync

version-check: ## Validate the complete authored version pack
	@node scripts/version-pack.mjs check

release-plan-check: ## Validate the machine-readable release surface plan
	@node scripts/version-pack.mjs plan-check

version-tooling-test: ## Run isolated version and tag-guard controls
	@node --test scripts/version-pack.test.mjs scripts/release-integrity.test.mjs scripts/npm-release.test.mjs

MODE ?= pre-tag
release-guard-tag-version: release-require-tag ## Validate the explicit release tag against VERSION
	@SYSPRIMS_TAG_GUARD_MODE="$(MODE)" \
		SYSPRIMS_RELEASE_TAG="$(SYSPRIMS_RELEASE_TAG)" \
		bash scripts/release-guard-tag-version.sh

release-guard-tag-version-post: release-require-tag ## Require exact annotated canonical/Go tags on HEAD
	@SYSPRIMS_TAG_GUARD_MODE=post-tag \
		SYSPRIMS_RELEASE_TAG="$(SYSPRIMS_RELEASE_TAG)" \
		bash scripts/release-guard-tag-version.sh

release-guard-provenance: ## Require attribution and bind stored tag messages when tags exist
	@node scripts/release-integrity.mjs provenance

release-guard-downloaded: release-require-tag ## Verify the exact downloaded draft payload inventory
	@node scripts/release-integrity.mjs downloaded --dir $(DIST_RELEASE)

release-guard-checksummed: release-require-tag ## Verify both checksum manifests cover the exact payload
	@node scripts/release-integrity.mjs checksummed --dir $(DIST_RELEASE)

release-require-checksummed: release-require-tag ## Internal prerequisite allowing known later-phase files during recovery
	@node scripts/release-integrity.mjs require-checksummed --dir $(DIST_RELEASE)

release-guard-signed: release-require-tag ## Verify exact signatures, public keys, and any prior remote assets
	@node scripts/release-integrity.mjs signed --dir $(DIST_RELEASE)

release-guard-uploaded: release-require-tag ## Verify a fresh copy of the complete remote draft
	@node scripts/release-integrity.mjs uploaded --dir $(DIST_RELEASE)

release-guard-remote: release-require-tag release-guard-tag-version-post ## Verify staged published release and native runtime smoke after publish
	@node scripts/release-integrity.mjs remote --dir $(DIST_PUBLISHED)
