#!/usr/bin/env bash
# Dispatch .github/workflows/registry-publish.yml for SYSPRIMS_RELEASE_TAG after
# verifying the remote tags and confirming the GitHub Release is published and
# immutable (.draft == false && .immutable == true).
set -euo pipefail

die() {
	echo "error: $*" >&2
	exit 1
}

repo=3leaps/sysprims
tag="${SYSPRIMS_RELEASE_TAG:-}"
registry="${REGISTRY:-all}"
dry_run="${DRY_RUN:-true}"

[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
	die 'SYSPRIMS_RELEASE_TAG=vX.Y.Z is required'

case "$registry" in
all | pypi | npm) ;;
*) die "REGISTRY must be one of: all, pypi, npm (got: $registry)" ;;
esac

case "$dry_run" in
true | false) ;;
*) die "DRY_RUN must be true or false (got: $dry_run)" ;;
esac

for tool in gh jq git; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool not found in PATH"
done

root="$(cd "$(dirname "$0")/.." && pwd -P)"

# Re-run remote tag verification before dispatching OIDC registry publication.
"$root/scripts/release-verify-remote-tag.sh" >/dev/null ||
	die "published tag $tag failed remote verification"

release_json="$(gh api "repos/$repo/releases/tags/$tag")" ||
	die "GitHub Release for $tag does not exist; promote draft with make release-publish first"

jq -e '.draft == false and .immutable == true' <<<"$release_json" >/dev/null || {
	state="$(jq -r '"draft=\(.draft) immutable=\(.immutable)"' <<<"$release_json")"
	die "GitHub Release $tag must be published and immutable before registry publication ($state)"
}

echo "[ok] verified immutable GitHub Release for $tag"
echo "[..] dispatching registry-publish.yml (ref=$tag, registry=$registry, dry_run=$dry_run)"

gh workflow run registry-publish.yml \
	--repo "$repo" \
	--ref "$tag" \
	-f "tag=$tag" \
	-f "registry=$registry" \
	-f "dry_run=$dry_run"

echo "[ok] dispatched registry-publish.yml for $tag (registry=$registry, dry_run=$dry_run)"
if [[ "$dry_run" == "true" ]]; then
	echo "    Next (after dry-run passes): make release-publish-registries DRY_RUN=false"
else
	echo "    Monitor progress: make release-registry-status"
	echo "    Final verify:     make release-verify-registries && make release-guard-remote"
fi
