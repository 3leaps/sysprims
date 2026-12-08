#!/usr/bin/env bash
# Vendor the process-catalog/v0 contract export from a crucible ref.
#
# Usage: scripts/sync-process-catalog.sh <crucible-ref> [--check]
#        scripts/sync-process-catalog.sh --verify
#   CRUCIBLE_DIR  crucible checkout (default: ../crucible next to this repo)
#
# Copies schemas/process-catalog/v0 at <ref> via `git archive` (never the
# working tree), verifies MANIFEST.json against the pinned manifest digest,
# verifies every exported file against its MANIFEST sha256 and byte count, and
# requires the file set to equal the MANIFEST artifact set exactly. It records
# the pin in PIN and never edits the export. --check fails unless the vendored
# tree already equals <ref>. --verify needs no crucible checkout: it checks the
# vendored tree against the pinned manifest digest, its own MANIFEST, and the
# exact PIN this script would write (the offline CI drift gate).
#
# Re-pinning is a reviewed edit: set EXPECTED_CRUCIBLE_REF,
# EXPECTED_CRUCIBLE_COMMIT, and EXPECTED_MANIFEST_DIGEST below to the new
# crucible release, then run with that ref. A ref resolving to any other
# commit is refused.
#
# The vendored tree is the input to scripts/gen-process-catalog.py and to the
# catalog conformance runners. Shipped crates and Go packages consume the
# generated tables, never this tree.
set -euo pipefail

CONTRACT_ID="contract:process-catalog/v0"
CONTRACT_VERSION="0.1.0"
EXPECTED_MANIFEST_DIGEST="sha256:bf311d1eb3ef3b7a09fd083ee5321ac38b5d4f1f371acae34f3a34459412fdb0"
EXPECTED_CRUCIBLE_REF="v0.2.17"
EXPECTED_CRUCIBLE_COMMIT="8404affe1659731bcccc6be2d39140414c5d2c0d"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${ROOT}/testdata/conformance/catalog/process-catalog-v0"
CRUCIBLE_DIR="${CRUCIBLE_DIR:-${ROOT}/../crucible}"

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

expected_pin() {
	printf '%s\n' \
		"crucible_repository https://github.com/3leaps/crucible" \
		"crucible_ref ${EXPECTED_CRUCIBLE_REF}" \
		"crucible_commit ${EXPECTED_CRUCIBLE_COMMIT}" \
		"contract ${CONTRACT_ID}" \
		"contract_version ${CONTRACT_VERSION}" \
		"manifest_digest ${EXPECTED_MANIFEST_DIGEST}"
}

verify_tree() {
	local dir="$1" digest
	[[ -f "${dir}/MANIFEST.json" ]] || {
		echo "error: ${dir#"${ROOT}"/} has no MANIFEST.json" >&2
		return 1
	}
	digest="sha256:$(sha256 "${dir}/MANIFEST.json")"
	if [[ "$digest" != "$EXPECTED_MANIFEST_DIGEST" ]]; then
		echo "error: manifest digest ${digest} is not the pinned ${EXPECTED_MANIFEST_DIGEST}" >&2
		return 1
	fi
	python3 -I -B "${ROOT}/scripts/process-catalog-verify.py" "$dir" "$CONTRACT_ID" "$CONTRACT_VERSION"
}

ref="${1:-}"
mode="${2:-}"
if [[ "$ref" == "--verify" && -z "$mode" ]]; then
	verify_tree "$DEST"
	if [[ -L "${DEST}/PIN" ]] || ! cmp -s "${DEST}/PIN" <(expected_pin); then
		echo "error: ${DEST#"${ROOT}"/}/PIN is not the pinned ${EXPECTED_CRUCIBLE_REF} record" >&2
		exit 1
	fi
	echo "[ok] vendored process-catalog/v0 matches its pinned manifest (${EXPECTED_CRUCIBLE_REF} ${EXPECTED_CRUCIBLE_COMMIT})"
	exit 0
fi
if [[ -z "$ref" || (-n "$mode" && "$mode" != "--check") ]]; then
	echo "usage: $0 <crucible-ref> [--check] | --verify" >&2
	exit 2
fi

commit="$(git -C "$CRUCIBLE_DIR" rev-parse --verify "${ref}^{commit}")"
if [[ "$ref" != "$EXPECTED_CRUCIBLE_REF" || "$commit" != "$EXPECTED_CRUCIBLE_COMMIT" ]]; then
	echo "error: ${ref} (${commit}) is not the pinned ${EXPECTED_CRUCIBLE_REF} (${EXPECTED_CRUCIBLE_COMMIT}); edit the EXPECTED_* pins to re-pin" >&2
	exit 1
fi
work="$(mktemp -d "${TMPDIR:-/tmp}/sysprims-process-catalog.XXXXXX")"
staged=""
trap 'rm -rf "$work" ${staged:+"$staged"}' EXIT

git -C "$CRUCIBLE_DIR" archive --format=tar "$commit" schemas/process-catalog/v0 | tar -xf - -C "$work"
src="${work}/schemas/process-catalog/v0"
[[ -f "${src}/MANIFEST.json" ]] || {
	echo "error: ${ref} has no schemas/process-catalog/v0/MANIFEST.json" >&2
	exit 1
}

verify_tree "$src"

expected_pin >"${src}/PIN"

if [[ "$mode" == "--check" ]]; then
	# The ref spelling is recorded for humans; equality is judged on content.
	if [[ ! -d "$DEST" ]] || ! diff -r "$src" "$DEST" >/dev/null; then
		echo "error: vendored process-catalog/v0 differs from ${ref} (${commit})" >&2
		[[ -d "$DEST" ]] && diff -r "$src" "$DEST" >&2 || true
		exit 1
	fi
	echo "[ok] vendored process-catalog/v0 equals ${ref} (${commit})"
	exit 0
fi

# Stage beside DEST, then swap, so a failed copy never leaves a partial tree.
# An interrupted swap leaves the previous tree in ${DEST}.previous.*.
mkdir -p "$(dirname "$DEST")"
staged="$(mktemp -d "${DEST}.staged.XXXXXX")"
cp -R "${src}/." "$staged/"
previous=""
if [[ -e "$DEST" ]]; then
	previous="$(mktemp -d "${DEST}.previous.XXXXXX")"
	rmdir "$previous"
	mv "$DEST" "$previous"
fi
mv "$staged" "$DEST"
[[ -z "$previous" ]] || rm -rf "$previous"
echo "[ok] vendored process-catalog/v0 from ${ref} (${commit}) into ${DEST#"${ROOT}"/}"
