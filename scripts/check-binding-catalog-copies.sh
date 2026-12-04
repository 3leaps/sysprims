#!/usr/bin/env bash
# The Python and TypeScript bindings each compile a copy of the process-catalog
# JSON projection (catalog.rs). The two copies must stay byte-identical.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
py="${ROOT}/bindings/python/src/catalog.rs"
ts="${ROOT}/bindings/typescript/sysprims/native/src/catalog.rs"

if ! cmp -s "$py" "$ts"; then
	echo "error: binding catalog.rs copies differ:" >&2
	diff -u "$py" "$ts" >&2 || true
	exit 1
fi
echo "[ok] binding catalog.rs copies are identical"
