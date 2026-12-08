#!/usr/bin/env bash
# Synthetic tests for release ceremony ergonomics helpers:
#   - scripts/release-find-run.sh
#   - scripts/release-publish-registries.sh
#   - scripts/release-registry-status.py
#   - Makefile release-crates-publish fail-fast SYSPRIMS_CARGO_TOKEN_FILE check
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"

# ---------------------------------------------------------------------------
# 1. release-find-run.sh
# ---------------------------------------------------------------------------
expect_fail_with 'SYSPRIMS_RELEASE_TAG=vX.Y.Z is required' \
	env -u SYSPRIMS_RELEASE_TAG "$fixture_root/scripts/release-find-run.sh"

find_bin="$fixture_dir/find-bin"
mkdir -p "$find_bin"
cat >"$find_bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
cat "$FAKE_GH_RUNS_JSON"
SH
chmod +x "$find_bin/gh"

# Returns newest successful push release.yml run for the tag, ignoring failed/other runs.
cat >"$fixture_dir/runs-ok.json" <<'JSON'
{
  "workflow_runs": [
    {
      "id": 1001,
      "run_attempt": 1,
      "path": ".github/workflows/release.yml",
      "event": "push",
      "head_branch": "v9.9.9",
      "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "status": "completed",
      "conclusion": "failure",
      "created_at": "2026-12-01T10:00:00Z"
    },
    {
      "id": 1002,
      "run_attempt": 2,
      "path": ".github/workflows/release.yml",
      "event": "push",
      "head_branch": "v9.9.9",
      "head_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "status": "completed",
      "conclusion": "success",
      "created_at": "2026-12-01T11:00:00Z"
    }
  ]
}
JSON

out="$(env PATH="$find_bin:$PATH" SYSPRIMS_RELEASE_TAG=v9.9.9 FAKE_GH_RUNS_JSON="$fixture_dir/runs-ok.json" \
	"$fixture_root/scripts/release-find-run.sh")"
[[ "$out" == *"SYSPRIMS_RELEASE_RUN_ID=1002"* ]] || {
	echo "missing run id: $out" >&2
	exit 1
}
[[ "$out" == *"SYSPRIMS_RELEASE_RUN_ATTEMPT=2"* ]] || {
	echo "missing attempt: $out" >&2
	exit 1
}
# dist/ hint cases run in a scratch root so the test never reads or touches
# the real dist/.
find_root="$fixture_dir/find-root"
mkdir -p "$find_root/scripts" "$find_root/dist"
cp "$fixture_root/scripts/release-find-run.sh" "$find_root/scripts/"

# Clean dist/release: next hint is the bare download.
out="$(env PATH="$find_bin:$PATH" SYSPRIMS_RELEASE_TAG=v9.9.9 FAKE_GH_RUNS_JSON="$fixture_dir/runs-ok.json" \
	"$find_root/scripts/release-find-run.sh")"
[[ "$out" == *"# next:   make release-download SYSPRIMS_RELEASE_RUN_ID=1002 SYSPRIMS_RELEASE_RUN_ATTEMPT=2"* ]] || {
	echo "missing clean next hint: $out" >&2
	exit 1
}
[[ "$out" != *"release-clean"* ]] || {
	echo "unexpected release-clean hint on clean dist: $out" >&2
	exit 1
}

# Leftover dist/release.anchor: next hint leads with release-clean.
: >"$find_root/dist/release.anchor"
out="$(env PATH="$find_bin:$PATH" SYSPRIMS_RELEASE_TAG=v9.9.9 FAKE_GH_RUNS_JSON="$fixture_dir/runs-ok.json" \
	"$find_root/scripts/release-find-run.sh")"
[[ "$out" == *"# next:   make release-clean && make release-download SYSPRIMS_RELEASE_RUN_ID=1002"* ]] || {
	echo "missing release-clean hint with anchor present: $out" >&2
	exit 1
}
rm -f "$find_root/dist/release.anchor"

# Leftover payload in dist/release (no anchor): same hint.
mkdir -p "$find_root/dist/release"
: >"$find_root/dist/release/stale.tar.gz"
out="$(env PATH="$find_bin:$PATH" SYSPRIMS_RELEASE_TAG=v9.9.9 FAKE_GH_RUNS_JSON="$fixture_dir/runs-ok.json" \
	"$find_root/scripts/release-find-run.sh")"
[[ "$out" == *"# next:   make release-clean && make release-download"* ]] || {
	echo "missing release-clean hint with leftover payload: $out" >&2
	exit 1
}

# Fails cleanly when no successful run exists.
cat >"$fixture_dir/runs-pending.json" <<'JSON'
{
  "workflow_runs": [
    {
      "id": 1003,
      "run_attempt": 1,
      "path": ".github/workflows/release.yml",
      "event": "push",
      "head_branch": "v9.9.9",
      "head_sha": "cccccccccccccccccccccccccccccccccccccccc",
      "status": "in_progress",
      "conclusion": null,
      "created_at": "2026-12-01T12:00:00Z"
    }
  ]
}
JSON

expect_fail_with 'no successful tag-push release.yml run found' \
	env PATH="$find_bin:$PATH" SYSPRIMS_RELEASE_TAG=v9.9.9 FAKE_GH_RUNS_JSON="$fixture_dir/runs-pending.json" \
	"$fixture_root/scripts/release-find-run.sh"

# ---------------------------------------------------------------------------
# 2. release-publish-registries.sh
# ---------------------------------------------------------------------------
pub_root="$fixture_dir/pub-root"
mkdir -p "$pub_root/scripts" "$pub_root/bin"
cp "$fixture_root/scripts/release-publish-registries.sh" "$pub_root/scripts/"
chmod +x "$pub_root/scripts/release-publish-registries.sh"
cat >"$pub_root/scripts/release-verify-remote-tag.sh" <<'SH'
#!/usr/bin/env bash
exit 0
SH
chmod +x "$pub_root/scripts/release-verify-remote-tag.sh"

cat >"$pub_root/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "api" ]]; then
	cat "$FAKE_RELEASE_JSON"
	exit 0
fi
if [[ "$1" == "workflow" && "$2" == "run" ]]; then
	printf '%s\n' "$*" >"$FAKE_WORKFLOW_LOG"
	exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
SH
chmod +x "$pub_root/bin/gh"

expect_fail_with 'REGISTRY must be one of' \
	env PATH="$pub_root/bin:$PATH" SYSPRIMS_RELEASE_TAG=v1.2.3 REGISTRY=invalid \
	"$pub_root/scripts/release-publish-registries.sh"

expect_fail_with 'DRY_RUN must be true or false' \
	env PATH="$pub_root/bin:$PATH" SYSPRIMS_RELEASE_TAG=v1.2.3 DRY_RUN=maybe \
	"$pub_root/scripts/release-publish-registries.sh"

printf '{"draft":true,"immutable":false}\n' >"$fixture_dir/release-draft.json"
expect_fail_with 'must be published and immutable' \
	env PATH="$pub_root/bin:$PATH" SYSPRIMS_RELEASE_TAG=v1.2.3 \
	FAKE_RELEASE_JSON="$fixture_dir/release-draft.json" \
	FAKE_WORKFLOW_LOG="$fixture_dir/workflow.log" \
	"$pub_root/scripts/release-publish-registries.sh"

printf '{"draft":false,"immutable":true}\n' >"$fixture_dir/release-ok.json"
env PATH="$pub_root/bin:$PATH" SYSPRIMS_RELEASE_TAG=v1.2.3 \
	FAKE_RELEASE_JSON="$fixture_dir/release-ok.json" \
	FAKE_WORKFLOW_LOG="$fixture_dir/workflow.log" \
	"$pub_root/scripts/release-publish-registries.sh" >/dev/null
dispatched="$(cat "$fixture_dir/workflow.log")"
[[ "$dispatched" == "workflow run registry-publish.yml --repo 3leaps/sysprims --ref v1.2.3 -f tag=v1.2.3 -f registry=all -f dry_run=true" ]] || {
	echo "unexpected dispatch args: $dispatched" >&2
	exit 1
}

env PATH="$pub_root/bin:$PATH" SYSPRIMS_RELEASE_TAG=v1.2.3 REGISTRY=npm DRY_RUN=false \
	FAKE_RELEASE_JSON="$fixture_dir/release-ok.json" \
	FAKE_WORKFLOW_LOG="$fixture_dir/workflow.log" \
	"$pub_root/scripts/release-publish-registries.sh" >/dev/null
dispatched="$(cat "$fixture_dir/workflow.log")"
[[ "$dispatched" == "workflow run registry-publish.yml --repo 3leaps/sysprims --ref v1.2.3 -f tag=v1.2.3 -f registry=npm -f dry_run=false" ]] || {
	echo "unexpected live dispatch args: $dispatched" >&2
	exit 1
}

# ---------------------------------------------------------------------------
# 3. release-registry-status.py
# ---------------------------------------------------------------------------
python3 - "$fixture_root" <<'PY'
import http.server
import json
from pathlib import Path
import subprocess
import sys
import threading
import urllib.parse

root = Path(sys.argv[1])
script = root / "scripts" / "release-registry-status.py"
version = "1.2.3"
crates = [
    line.strip().split()[0]
    for line in (root / "config" / "release" / "publishable-crates.txt")
    .read_text(encoding="utf-8")
    .splitlines()
    if line.strip() and not line.strip().startswith("#")
]
npm_pkgs = [
    "@3leaps/sysprims-darwin-arm64",
    "@3leaps/sysprims-linux-arm64-gnu",
    "@3leaps/sysprims-linux-arm64-musl",
    "@3leaps/sysprims-linux-x64-gnu",
    "@3leaps/sysprims-linux-x64-musl",
    "@3leaps/sysprims-win32-arm64-msvc",
    "@3leaps/sysprims-win32-x64-msvc",
    "@3leaps/sysprims",
]
state = {"missing_npm": set(), "yanked_crates": set()}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/crates/"):
            crate = self.path.rsplit("/", 1)[-1]
            if crate in crates:
                body = json.dumps({
                    "name": crate,
                    "vers": version,
                    "yanked": crate in state["yanked_crates"],
                }) + "\n"
                raw = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
        elif self.path == f"/pypi/sysprims/{version}/json":
            if state.get("pypi_raw") is not None:
                raw = state["pypi_raw"]
            else:
                raw = json.dumps({"info": {"name": "sysprims", "version": version}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        elif self.path.startswith("/npm/"):
            rest = self.path[len("/npm/"):]
            pkg_enc, _, req_ver = rest.partition("/")
            pkg = urllib.parse.unquote(pkg_enc)
            if pkg in npm_pkgs and pkg not in state["missing_npm"] and req_ver == version:
                reported_name = state.get("npm_wrong_name", {}).get(pkg, pkg)
                raw = json.dumps({"name": reported_name, "version": version}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        pass

srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
try:
    base = f"http://127.0.0.1:{port}"
    # All present -> exit 0
    res = subprocess.run(
        [
            sys.executable, "-I", str(script),
            "--tag", f"v{version}",
            "--crates-index-base", f"{base}/crates",
            "--pypi-base", f"{base}/pypi",
            "--npm-base", f"{base}/npm",
            "--allow-http",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res.returncode == 0, f"expected 0, got {res.returncode}: {res.stdout}{res.stderr}"
    assert f"crates.io: {len(crates)}/{len(crates)}, PyPI: 1/1, npm: 8/8" in res.stdout, res.stdout

    # One npm package absent -> exit 1; --surfaces crates,pypi skips npm -> exit 0
    state["missing_npm"].add("@3leaps/sysprims")
    res = subprocess.run(
        [
            sys.executable, "-I", str(script),
            "--tag", f"v{version}",
            "--crates-index-base", f"{base}/crates",
            "--pypi-base", f"{base}/pypi",
            "--npm-base", f"{base}/npm",
            "--allow-http",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res.returncode == 1, f"expected 1, got {res.returncode}"
    assert "npm: 7/8" in res.stdout, res.stdout

    res = subprocess.run(
        [
            sys.executable, "-I", str(script),
            "--tag", f"v{version}",
            "--surfaces", "crates,pypi",
            "--crates-index-base", f"{base}/crates",
            "--pypi-base", f"{base}/pypi",
            "--npm-base", f"{base}/npm",
            "--allow-http",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res.returncode == 0, f"expected 0 when npm skipped: {res.stdout}{res.stderr}"
    assert "npm: skipped" in res.stdout, res.stdout

    # Malformed null JSON payload -> per-registry error, no Python traceback
    state["missing_npm"].clear()
    state["pypi_raw"] = b"null"
    res = subprocess.run(
        [
            sys.executable, "-I", str(script),
            "--tag", f"v{version}",
            "--crates-index-base", f"{base}/crates",
            "--pypi-base", f"{base}/pypi",
            "--npm-base", f"{base}/npm",
            "--allow-http",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res.returncode == 1, "expected 1 for null PyPI payload"
    assert "malformed json" in res.stdout and "Traceback" not in res.stderr, f"{res.stdout}\n{res.stderr}"
    state["pypi_raw"] = None

    # Mismatched package name in npm response -> error, not present
    state["npm_wrong_name"] = {"@3leaps/sysprims": "@other/pkg"}
    res = subprocess.run(
        [
            sys.executable, "-I", str(script),
            "--tag", f"v{version}",
            "--crates-index-base", f"{base}/crates",
            "--pypi-base", f"{base}/pypi",
            "--npm-base", f"{base}/npm",
            "--allow-http",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res.returncode == 1, "expected 1 for mismatched npm package name"
    assert "package name or version mismatch" in res.stdout, res.stdout
    state["npm_wrong_name"] = {}

    # http:// rejected without --allow-http -> exit 1
    state["missing_npm"].clear()
    res = subprocess.run(
        [
            sys.executable, "-I", str(script),
            "--tag", f"v{version}",
            "--crates-index-base", f"{base}/crates",
            "--pypi-base", f"{base}/pypi",
            "--npm-base", f"{base}/npm",
        ],
        capture_output=True, text=True, check=False,
    )
    assert res.returncode == 1, "expected http:// rejection without --allow-http"

    # HTTPS -> HTTP redirect downgrade must be rejected when allow_http=False
    import importlib.util
    import urllib.error
    import urllib.request
    spec = importlib.util.spec_from_file_location("release_registry_status", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    handler = mod.SchemeCheckedRedirectHandler(("https",))
    req = urllib.request.Request("https://registry.npmjs.org/@3leaps%2Fsysprims/1.2.3")
    try:
        handler.redirect_request(req, None, 302, "Found", {}, f"{base}/npm/@3leaps%2Fsysprims/1.2.3")
    except urllib.error.URLError as exc:
        assert "disallowed redirect URL scheme" in str(exc), str(exc)
    else:
        raise AssertionError("expected HTTPS->HTTP redirect downgrade to be rejected")
finally:
    srv.shutdown()
    srv.server_close()
PY

# ---------------------------------------------------------------------------
# 4. Makefile release-crates-publish fail-fast SYSPRIMS_CARGO_TOKEN_FILE check
# ---------------------------------------------------------------------------
empty_token="$fixture_dir/empty.token"
: >"$empty_token"
ws_token="$fixture_dir/ws.token"
printf '   \n\t \n' >"$ws_token"
good_token="$fixture_dir/good.token"
printf 'cio-test-token\n' >"$good_token"
link_token="$fixture_dir/link.token"
ln -s "$good_token" "$link_token"

expect_fail_with 'SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path' \
	env -u RELEASE_TAG -u SYSPRIMS_CARGO_TOKEN_FILE SYSPRIMS_RELEASE_TAG=v1.2.3 \
	make -s -C "$fixture_root" release-crates-publish

expect_fail_with 'SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path' \
	env -u RELEASE_TAG SYSPRIMS_RELEASE_TAG=v1.2.3 SYSPRIMS_CARGO_TOKEN_FILE="$empty_token" \
	make -s -C "$fixture_root" release-crates-publish

expect_fail_with 'SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path' \
	env -u RELEASE_TAG SYSPRIMS_RELEASE_TAG=v1.2.3 SYSPRIMS_CARGO_TOKEN_FILE="$ws_token" \
	make -s -C "$fixture_root" release-crates-publish

expect_fail_with 'SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path' \
	env -u RELEASE_TAG SYSPRIMS_RELEASE_TAG=v1.2.3 SYSPRIMS_CARGO_TOKEN_FILE="$link_token" \
	make -s -C "$fixture_root" release-crates-publish

expect_fail_with 'SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path' \
	env -u RELEASE_TAG SYSPRIMS_RELEASE_TAG=v1.2.3 SYSPRIMS_CARGO_TOKEN_FILE="relative.token" \
	make -s -C "$fixture_root" release-crates-publish

# Shell metacharacters in SYSPRIMS_CARGO_TOKEN_FILE must never execute commands.
pwn_marker="$fixture_dir/pwned"
expect_fail_with 'SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path' \
	env -u RELEASE_TAG SYSPRIMS_RELEASE_TAG=v1.2.3 \
	SYSPRIMS_CARGO_TOKEN_FILE="/tmp/\$(touch $pwn_marker)" \
	make -s -C "$fixture_root" release-crates-publish
[[ ! -e "$pwn_marker" ]] || {
	echo "error: metacharacter env SYSPRIMS_CARGO_TOKEN_FILE executed shell command" >&2
	exit 1
}

expect_fail_with 'SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path' \
	env -u RELEASE_TAG SYSPRIMS_RELEASE_TAG=v1.2.3 \
	make -s -C "$fixture_root" release-crates-publish \
	"SYSPRIMS_CARGO_TOKEN_FILE=/tmp/\$(touch $pwn_marker)"
[[ ! -e "$pwn_marker" ]] || {
	echo "error: metacharacter CLI SYSPRIMS_CARGO_TOKEN_FILE executed shell command" >&2
	exit 1
}

# GNU Make $(shell ...) function in command-line SYSPRIMS_CARGO_TOKEN_FILE must not evaluate.
expect_fail_with 'SYSPRIMS_CARGO_TOKEN_FILE must be an absolute path' \
	env -u RELEASE_TAG SYSPRIMS_RELEASE_TAG=v1.2.3 \
	make -s -C "$fixture_root" release-crates-publish \
	"SYSPRIMS_CARGO_TOKEN_FILE=/tmp/\$(shell touch $pwn_marker)"
[[ ! -e "$pwn_marker" ]] || {
	echo "error: Make \$(shell ...) in CLI SYSPRIMS_CARGO_TOKEN_FILE executed command" >&2
	exit 1
}

echo '[ok] release ergonomics controls passed'
