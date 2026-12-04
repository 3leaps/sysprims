#!/usr/bin/env bash
# Locate the successful tag-push Release workflow run and attempt for
# SYSPRIMS_RELEASE_TAG, printing copy-pasteable SYSPRIMS_RELEASE_RUN_ID and
# SYSPRIMS_RELEASE_RUN_ATTEMPT values for `make release-download`.
# Manual env vars remain supported; this helper is strictly read-only.
set -euo pipefail

die() {
	echo "error: $*" >&2
	exit 1
}

repo=3leaps/sysprims
tag="${SYSPRIMS_RELEASE_TAG:-}"
[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
	die 'SYSPRIMS_RELEASE_TAG=vX.Y.Z is required'

for tool in gh jq git; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool not found in PATH"
done

root="$(cd "$(dirname "$0")/.." && pwd -P)"
expected_commit=""
if object="$(git -C "$root" rev-parse --verify --quiet "refs/tags/$tag" 2>/dev/null)"; then
	expected_commit="$(git -C "$root" rev-parse "${object}^{commit}" 2>/dev/null || true)"
fi

runs_json="$(gh api "repos/$repo/actions/workflows/release.yml/runs?branch=${tag}&event=push&per_page=20")" ||
	die "could not query release.yml runs for $tag"

# Pick the most recent successful tag-push run (matching local tag commit if present).
match="$(jq -r --arg tag "$tag" --arg commit "$expected_commit" '
	[
		.workflow_runs[]
		| select(
			.path == ".github/workflows/release.yml"
			and .event == "push"
			and .head_branch == $tag
			and .status == "completed"
			and .conclusion == "success"
			and ($commit == "" or .head_sha == $commit)
		)
	]
	| sort_by(.created_at)
	| last
	| if . == null then "" else "\(.id) \(.run_attempt) \(.head_sha)" end
' <<<"$runs_json")"

if [[ -z "$match" ]]; then
	latest="$(jq -r --arg tag "$tag" '
		[
			.workflow_runs[]
			| select(.path == ".github/workflows/release.yml" and .event == "push" and .head_branch == $tag)
		]
		| sort_by(.created_at)
		| last
		| if . == null then "none" else "run \(.id) attempt \(.run_attempt): status=\(.status) conclusion=\(.conclusion // "pending") sha=\(.head_sha)" end
	' <<<"$runs_json")"
	die "no successful tag-push release.yml run found for $tag (latest: $latest)"
fi

read -r run_id run_attempt head_sha <<<"$match"
echo "SYSPRIMS_RELEASE_RUN_ID=$run_id"
echo "SYSPRIMS_RELEASE_RUN_ATTEMPT=$run_attempt"
echo "# commit: $head_sha"
download="make release-download SYSPRIMS_RELEASE_RUN_ID=$run_id SYSPRIMS_RELEASE_RUN_ATTEMPT=$run_attempt"
# release-download refuses an existing dist/release.anchor or leftover payload;
# say so up front instead of after the refusal.
if [[ -e "$root/dist/release.anchor" ]] ||
	{ [[ -d "$root/dist/release" ]] && [[ -n "$(ls -A "$root/dist/release" 2>/dev/null)" ]]; }; then
	echo "# note:   dist/release is not empty (earlier payload or release.anchor present)"
	echo "# next:   make release-clean && $download"
else
	echo "# next:   $download"
fi
