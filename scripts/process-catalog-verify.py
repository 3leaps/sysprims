#!/usr/bin/env python3
"""Verify a vendored process-catalog/v0 tree against its own MANIFEST.json.

Usage: process-catalog-verify.py <dir> <contract-id> <contract-version>

Checks the manifest contract identity, that the artifact path set equals the
file set (excluding MANIFEST.json and the local PIN), and every artifact's
sha256 and byte count. The pinned manifest digest itself is checked by
scripts/sync-process-catalog.sh.
"""

import hashlib
import os
import json
import pathlib
import stat
import sys


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    src = pathlib.Path(argv[1])
    contract_id, contract_version = argv[2], argv[3]

    manifest = json.loads((src / "MANIFEST.json").read_text(encoding="utf-8"))
    contract = manifest.get("contract") or {}
    if contract.get("id") != contract_id or contract.get("version") != contract_version:
        sys.exit(
            f"error: manifest contract {contract} is not {contract_id}@{contract_version}"
        )

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        sys.exit("error: manifest has no artifacts")

    listed: dict[str, dict] = {}
    for artifact in artifacts:
        path = artifact.get("path")
        if (
            not isinstance(path, str)
            or path.startswith("/")
            or ".." in pathlib.PurePosixPath(path).parts
        ):
            sys.exit(f"error: unsafe manifest path {path!r}")
        if path in listed:
            sys.exit(f"error: duplicate manifest path {path}")
        listed[path] = artifact

    # Walk without following links. Every entry must be a plain directory or a
    # regular file; only the top-level MANIFEST.json and PIN are unlisted.
    present = set()
    dirs = set()
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        for entry in dirnames + filenames:
            full = pathlib.Path(dirpath) / entry
            mode = full.lstat().st_mode
            rel = full.relative_to(src).as_posix()
            if stat.S_ISDIR(mode):
                dirs.add(rel)
                continue
            if not stat.S_ISREG(mode):
                sys.exit(f"error: {rel} is not a regular file")
            if rel not in ("MANIFEST.json", "PIN"):
                present.add(rel)
    if set(listed) != present:
        sys.exit(f"error: manifest/file set mismatch: {sorted(set(listed) ^ present)}")
    # Every directory must hold a listed artifact (no empty or stray dirs).
    needed = {
        p.as_posix()
        for a in listed
        for p in pathlib.PurePosixPath(a).parents
        if p.as_posix() != "."
    }
    if dirs != needed:
        sys.exit(f"error: unexpected directories: {sorted(dirs - needed)}")

    for path, artifact in sorted(listed.items()):
        data = (src / path).read_bytes()
        got = "sha256:" + hashlib.sha256(data).hexdigest()
        if got != artifact.get("sha256"):
            sys.exit(f"error: {path} hash {got} != manifest {artifact.get('sha256')}")
        if len(data) != artifact.get("bytes"):
            sys.exit(
                f"error: {path} size {len(data)} != manifest {artifact.get('bytes')}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
