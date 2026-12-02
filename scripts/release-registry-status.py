#!/usr/bin/env python3
"""Lightweight registry version visibility status check for SYSPRIMS_RELEASE_TAG.

Checks crates.io (sparse index), PyPI (JSON API), and npm (8 @3leaps/sysprims*
packages) in parallel without requiring a local dist/published staging directory.
Exits 0 when every expected surface reports the target version as present, and 1
otherwise.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "sysprims-release-status/1.0 (+https://github.com/3leaps/sysprims)"
TAG_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")

NPM_PACKAGES = [
    "@3leaps/sysprims-darwin-arm64",
    "@3leaps/sysprims-linux-arm64-gnu",
    "@3leaps/sysprims-linux-arm64-musl",
    "@3leaps/sysprims-linux-x64-gnu",
    "@3leaps/sysprims-linux-x64-musl",
    "@3leaps/sysprims-win32-arm64-msvc",
    "@3leaps/sysprims-win32-x64-msvc",
    "@3leaps/sysprims",
]


def load_crates(repo_root: Path) -> list[str]:
    crates_file = repo_root / "config" / "release" / "publishable-crates.txt"
    crates: list[str] = []
    for raw in crates_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        crates.append(line.split()[0])
    if not crates:
        raise ValueError(f"no crates listed in {crates_file}")
    return crates


def sparse_index_relpath(crate: str) -> str:
    lower = crate.lower()
    if len(lower) == 1:
        return f"1/{lower}"
    if len(lower) == 2:
        return f"2/{lower}"
    if len(lower) == 3:
        return f"3/{lower[0]}/{lower}"
    return f"{lower[:2]}/{lower[2:4]}/{lower}"


class SchemeCheckedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_schemes: tuple[str, ...]) -> None:
        super().__init__()
        self._allowed_schemes = allowed_schemes

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlparse(resolved)
        if parsed.scheme not in self._allowed_schemes:
            raise urllib.error.URLError(f"disallowed redirect URL scheme in {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def http_get_text(url: str, timeout: float, allow_http: bool) -> tuple[int, str]:
    parsed = urllib.parse.urlparse(url)
    allowed_schemes = ("http", "https") if allow_http else ("https",)
    if parsed.scheme not in allowed_schemes:
        raise ValueError(f"disallowed URL scheme in {url}")
    opener = urllib.request.build_opener(SchemeCheckedRedirectHandler(allowed_schemes))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""


def check_crate(
    crate: str, version: str, index_base: str, timeout: float, allow_http: bool
) -> tuple[str, str, str]:
    url = f"{index_base.rstrip('/')}/{sparse_index_relpath(crate)}"
    try:
        status, body = http_get_text(url, timeout, allow_http)
    except Exception as exc:
        return ("crates.io", crate, f"error: {exc}")
    if status == 404:
        return ("crates.io", crate, "absent")
    if status != 200:
        return ("crates.io", crate, f"error: HTTP {status}")
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        entry_name = entry.get("name")
        if (
            isinstance(entry_name, str)
            and entry_name.lower() == crate.lower()
            and entry.get("vers") == version
        ):
            if entry.get("yanked"):
                return ("crates.io", crate, "yanked")
            return ("crates.io", crate, "present")
    return ("crates.io", crate, "absent")


def check_pypi(
    version: str, pypi_base: str, timeout: float, allow_http: bool
) -> tuple[str, str, str]:
    url = f"{pypi_base.rstrip('/')}/sysprims/{version}/json"
    try:
        status, body = http_get_text(url, timeout, allow_http)
    except Exception as exc:
        return ("PyPI", "sysprims", f"error: {exc}")
    if status == 404:
        return ("PyPI", "sysprims", "absent")
    if status != 200:
        return ("PyPI", "sysprims", f"error: HTTP {status}")
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        return ("PyPI", "sysprims", f"error: invalid json ({exc})")
    if not isinstance(payload, dict):
        return ("PyPI", "sysprims", "error: malformed json (expected object)")
    info = payload.get("info")
    if not isinstance(info, dict):
        return ("PyPI", "sysprims", "error: malformed json (missing info object)")
    pkg_name = info.get("name")
    if (
        isinstance(pkg_name, str)
        and pkg_name.lower() == "sysprims"
        and info.get("version") == version
    ):
        return ("PyPI", "sysprims", "present")
    return ("PyPI", "sysprims", "error: package name or version mismatch")


def check_npm(
    pkg: str, version: str, npm_base: str, timeout: float, allow_http: bool
) -> tuple[str, str, str]:
    encoded = urllib.parse.quote(pkg, safe="")
    url = f"{npm_base.rstrip('/')}/{encoded}/{version}"
    try:
        status, body = http_get_text(url, timeout, allow_http)
    except Exception as exc:
        return ("npm", pkg, f"error: {exc}")
    if status == 404:
        return ("npm", pkg, "absent")
    if status != 200:
        return ("npm", pkg, f"error: HTTP {status}")
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        return ("npm", pkg, f"error: invalid json ({exc})")
    if not isinstance(payload, dict):
        return ("npm", pkg, "error: malformed json (expected object)")
    if payload.get("name") == pkg and payload.get("version") == version:
        return ("npm", pkg, "present")
    return ("npm", pkg, "error: package name or version mismatch")


def resolve_surfaces(
    repo_root: Path, tag: str, surfaces_arg: str | None
) -> dict[str, bool]:
    """Return which registry surfaces (crates.io, PyPI, npm) are expected."""
    if surfaces_arg:
        selected = {s.strip().lower() for s in surfaces_arg.split(",") if s.strip()}
        valid = {"all", "crates", "pypi", "npm"}
        unknown = selected - valid
        if unknown or not selected:
            raise ValueError(
                f"--surfaces must be 'all' or comma-separated subset of crates,pypi,npm (got: {surfaces_arg})"
            )
        if "all" in selected:
            return {"crates.io": True, "PyPI": True, "npm": True}
        return {
            "crates.io": "crates" in selected,
            "PyPI": "pypi" in selected,
            "npm": "npm" in selected,
        }

    plan_path = repo_root / "docs" / "releases" / f"{tag}.json"
    if not plan_path.is_file():
        return {"crates.io": True, "PyPI": True, "npm": True}
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    surfaces = plan.get("surfaces", {}) if isinstance(plan, dict) else {}
    if not isinstance(surfaces, dict):
        return {"crates.io": True, "PyPI": True, "npm": True}

    def is_published(key: str) -> bool:
        entry = surfaces.get(key)
        if not isinstance(entry, dict):
            return True
        return entry.get("disposition", "publish") != "skip"

    return {
        "crates.io": is_published("rust"),
        "PyPI": is_published("python"),
        "npm": is_published("typescript"),
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tag",
        default=os.environ.get("SYSPRIMS_RELEASE_TAG", ""),
        help="Release tag vX.Y.Z (defaults to SYSPRIMS_RELEASE_TAG)",
    )
    parser.add_argument(
        "--surfaces",
        default=None,
        help="Override release-plan surface selection (all, or comma-separated crates,pypi,npm)",
    )
    parser.add_argument(
        "--crates-index-base",
        default="https://index.crates.io",
        help="Sparse index base URL",
    )
    parser.add_argument(
        "--pypi-base",
        default="https://pypi.org/pypi",
        help="PyPI JSON API base URL",
    )
    parser.add_argument(
        "--npm-base",
        default="https://registry.npmjs.org",
        help="npm registry base URL",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request HTTP timeout in seconds",
    )
    parser.add_argument(
        "--allow-http",
        action="store_true",
        help="Allow http:// URLs (for local synthetic tests only)",
    )
    args = parser.parse_args(argv)

    if not TAG_RE.match(args.tag):
        print("error: SYSPRIMS_RELEASE_TAG=vX.Y.Z is required", file=sys.stderr)
        return 1

    version = args.tag[1:]
    repo_root = Path(__file__).resolve().parent.parent
    try:
        enabled = resolve_surfaces(repo_root, args.tag, args.surfaces)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    crates = load_crates(repo_root) if enabled["crates.io"] else []

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = []
        if enabled["crates.io"]:
            futures.extend(
                pool.submit(
                    check_crate,
                    crate,
                    version,
                    args.crates_index_base,
                    args.timeout,
                    args.allow_http,
                )
                for crate in crates
            )
        if enabled["PyPI"]:
            futures.append(
                pool.submit(
                    check_pypi, version, args.pypi_base, args.timeout, args.allow_http
                )
            )
        if enabled["npm"]:
            futures.extend(
                pool.submit(
                    check_npm,
                    pkg,
                    version,
                    args.npm_base,
                    args.timeout,
                    args.allow_http,
                )
                for pkg in NPM_PACKAGES
            )
        results = [f.result() for f in futures]

    print(f"Registry status for {args.tag} ({version}):")
    counts: dict[str, list[int]] = {
        "crates.io": [0, 0],
        "PyPI": [0, 0],
        "npm": [0, 0],
    }
    all_present = True
    for surface, name, state in results:
        counts[surface][1] += 1
        if state == "present":
            counts[surface][0] += 1
            marker = "[ok]"
        elif state == "absent":
            all_present = False
            marker = "[--]"
        else:
            all_present = False
            marker = "[!!]"
        print(f"  {marker} {surface:<9} {name:<36} {state}")
    for surface in ("crates.io", "PyPI", "npm"):
        if not enabled[surface]:
            print(f"  [--] {surface:<9} {'(skipped)':<36} skipped")

    summary = ", ".join(
        f"{surface}: {'skipped' if not enabled[surface] else f'{present}/{total}'}"
        for surface, (present, total) in counts.items()
    )
    print(f"Summary ({args.tag}): {summary}")
    return 0 if all_present else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
