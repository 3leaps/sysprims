#!/usr/bin/env python3
"""Generate sysprims process-catalog tables from the vendored crucible export.

Usage: gen-process-catalog.py [--check]

Reads testdata/conformance/catalog/process-catalog-v0 (vendored and pinned by
scripts/sync-process-catalog.sh), validates the records sysprims consumes, and
writes:

  crates/sysprims-catalog/src/generated/signals.rs
  crates/sysprims-catalog/src/generated/exit_codes.rs
  catalog/signals_gen.go
  catalog/exitcodes_gen.go

--check regenerates in memory and fails if any committed file differs.

Validation is fail-closed: an unexpected or missing key, a duplicate identity,
alias collision, duplicate platform number, dangling reference, or a shell
projection that is not 128 + the platform number stops generation. The
crucible vectors are not read here; the conformance runners consume them
directly so expected answers stay independent of this generator.

Standard library only, plus gofmt (Go output is formatted with it so the
committed files stay gofmt-clean). No YAML, no network. Rust output carries
#[rustfmt::skip] at its module declarations and needs no formatter.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

GENERATOR_VERSION = "1"
ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "testdata/conformance/catalog/process-catalog-v0"
RUST_DIR = ROOT / "crates/sysprims-catalog/src/generated"
GO_DIR = ROOT / "catalog"

UNIX_PLATFORMS = ("linux", "darwin", "freebsd")

# Independent pins, checked against the export (not derived from it).
# Win32 console control event codes (wincon.h).
WIN32_CONSOLE_EVENTS = {
    "CTRL_C_EVENT": 0,
    "CTRL_BREAK_EVENT": 1,
    "CTRL_CLOSE_EVENT": 2,
    "CTRL_LOGOFF_EVENT": 5,
    "CTRL_SHUTDOWN_EVENT": 6,
}
# The fulmen-v1 console-event convention: signal id -> event name.
FULMEN_V1_CONSOLE_EVENTS = {
    "int": "CTRL_C_EVENT",
    "quit": "CTRL_BREAK_EVENT",
    "term": "CTRL_CLOSE_EVENT",
}
# Reviewed exit codes allowed outside their category range: (code, name, category).
REVIEWED_RANGE_EXCEPTIONS = frozenset({(64, "EXIT_USAGE", "usage")})


class CatalogError(Exception):
    pass


def fail(msg: str) -> None:
    raise CatalogError(msg)


def keys(
    obj: dict, required: set[str], optional: set[str] = frozenset(), where: str = ""
) -> None:
    if not isinstance(obj, dict):
        fail(f"{where}: expected object, got {type(obj).__name__}")
    got = set(obj)
    missing = required - got
    unexpected = got - required - set(optional)
    if missing:
        fail(f"{where}: missing keys {sorted(missing)}")
    if unexpected:
        fail(f"{where}: unexpected keys {sorted(unexpected)}")


def is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def need_int(v, lo: int, hi: int, where: str) -> int:
    if not is_int(v) or not lo <= v <= hi:
        fail(f"{where}: expected integer in [{lo}, {hi}], got {v!r}")
    return v


# Strings the generator emits as identifiers (not as string literals) must
# match these patterns exactly, so a catalog value can never inject code.
IDENT = {
    "signal_id": re.compile(r"[a-z][a-z0-9]*"),
    "signal_name": re.compile(r"SIG[A-Z][A-Z0-9]*"),
    "signal_alias": re.compile(r"[A-Z][A-Z0-9]*"),
    "exit_name": re.compile(r"EXIT_[A-Z0-9]+(?:_[A-Z0-9]+)*"),
    "bsd_name": re.compile(r"EX_[A-Z]+"),
}
PIN_FORMAT = {
    "crucible_repository": re.compile(r"https://github\.com/3leaps/crucible"),
    "crucible_ref": re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+"),
    "crucible_commit": re.compile(r"[0-9a-f]{40}"),
    "contract": re.compile(r"contract:process-catalog/v0"),
    "contract_version": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"),
    "manifest_digest": re.compile(r"sha256:[0-9a-f]{64}"),
}


SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
KEY = re.compile(r"[a-z][a-z0-9_]*")
MAX_STRING = 1024


# Keys whose value is always a string or always a boolean wherever they
# appear in the export (signals and exit-codes schemas).
STRING_KEYS = frozenset(
    {
        "description",
        "notes",
        "legacy_behavior",
        "implementation",
        "disposition",
        "array_order",
        "convention",
        "event",
        "api",
        "category",
        "quality",
        "semantics",
        "profile_id",
        "contract_id",
        "catalog_version",
        "bsd_name",
        "fulmen_name",
        "signal_name",
        "exit_code_name",
        "signal_id",
        "name",
        "id",
        "kind",
    }
)
BOOL_KEYS = frozenset(
    {
        "invertible",
        "equivalent",
        "lossy",
        "catchable",
        "sendable",
        "overridable",
        "range_exception",
    }
)


def check_leaves(v, where: str) -> None:
    # Schema-wide bounds the generator relies on: object keys are snake_case
    # ASCII, strings are 1..1024 characters with no control characters other
    # than LF and no Unicode line or paragraph separators.
    if isinstance(v, dict):
        for k, x in v.items():
            if not KEY.fullmatch(k):
                fail(f"{where}: key {k!r} is not snake_case ASCII")
            if k in STRING_KEYS and not isinstance(x, str):
                fail(f"{where}.{k}: must be a string")
            if k in BOOL_KEYS and not isinstance(x, bool):
                fail(f"{where}.{k}: must be a boolean")
            check_leaves(x, f"{where}.{k}")
    elif isinstance(v, list):
        for i, x in enumerate(v):
            check_leaves(x, f"{where}[{i}]")
    elif isinstance(v, str):
        if not 1 <= len(v) <= MAX_STRING:
            fail(f"{where}: string length {len(v)} outside 1..{MAX_STRING}")
        # Printable ASCII plus LF only: no controls, no bidi or line
        # separators, nothing a doc comment or string literal must defend.
        for ch in v:
            if not (0x20 <= ord(ch) < 0x7F or ch == "\n"):
                fail(f"{where}: character U+{ord(ch):04X} is not printable ASCII or LF")
    elif v is None or isinstance(v, (bool, int)):
        return
    else:
        fail(f"{where}: unsupported JSON value {type(v).__name__}")


def need_ident(v, kind: str, where: str) -> str:
    if not isinstance(v, str) or not IDENT[kind].fullmatch(v):
        fail(f"{where}: {v!r} is not a valid {kind}")
    return v


def ident(v: str, kind: str) -> str:
    # Emitter-side guard: refuse to write anything validation did not admit.
    if not isinstance(v, str) or not IDENT[kind].fullmatch(v):
        raise CatalogError(f"refusing to emit {kind} {v!r}")
    return v


def need_str(v, where: str) -> str:
    if not isinstance(v, str) or not v:
        fail(f"{where}: expected non-empty string, got {v!r}")
    return v


def need_bool(v, where: str) -> bool:
    if not isinstance(v, bool):
        fail(f"{where}: expected boolean, got {v!r}")
    return v


def need_sorted(seq: list, key, where: str) -> None:
    ks = [key(x) for x in seq]
    if ks != sorted(ks):
        fail(f"{where}: not in declared ascending order")
    if len(set(ks)) != len(ks):
        fail(f"{where}: duplicate sort keys")


# --------------------------------------------------------------------------
# Load and validate
# --------------------------------------------------------------------------


def load_pin() -> dict[str, str]:
    pin = {}
    for line in (SRC / "PIN").read_text(encoding="utf-8").splitlines():
        k, _, v = line.partition(" ")
        pin[k] = v
    for k in (
        "crucible_repository",
        "crucible_ref",
        "crucible_commit",
        "contract",
        "contract_version",
        "manifest_digest",
    ):
        if not pin.get(k):
            fail(f"PIN: missing {k}")
    for k, pattern in PIN_FORMAT.items():
        if not pattern.fullmatch(pin[k]):
            fail(f"PIN: {k} {pin[k]!r} is malformed")
    manifest = (
        "sha256:" + hashlib.sha256((SRC / "MANIFEST.json").read_bytes()).hexdigest()
    )
    if pin["manifest_digest"] != manifest:
        fail(f"PIN: manifest_digest {pin['manifest_digest']} != vendored {manifest}")
    return pin


def validate_signals(doc: dict) -> dict:
    keys(
        doc,
        {
            "contract_id",
            "catalog_version",
            "description",
            "array_order",
            "windows_console_events",
            "signals",
        },
        where="signals.data.json",
    )
    if doc["contract_id"] != "contract:process-catalog/v0/signals":
        fail(f"signals: contract_id {doc['contract_id']!r}")
    check_leaves(doc, "signals")
    if not SEMVER.fullmatch(
        need_str(doc["catalog_version"], "signals.catalog_version")
    ):
        fail(f"signals: catalog_version {doc['catalog_version']!r} is not x.y.z")

    events = doc["windows_console_events"]
    event_codes: dict[str, int] = {}
    for i, ev in enumerate(events):
        w = f"windows_console_events[{i}]"
        keys(ev, {"name", "code"}, where=w)
        name = need_str(ev["name"], w + ".name")
        if name in event_codes:
            fail(f"{w}: duplicate event {name}")
        event_codes[name] = need_int(ev["code"], 0, 255, w + ".code")
        if WIN32_CONSOLE_EVENTS.get(name) != event_codes[name]:
            fail(f"{w}: {name}={event_codes[name]} is not the Win32 console event code")
    need_sorted(events, lambda e: e["code"], "windows_console_events")

    sigs = doc["signals"]
    need_sorted(sigs, lambda s: s["id"], "signals")
    tokens: dict[str, str] = {}
    numbers: dict[str, dict[int, str]] = {p: {} for p in UNIX_PLATFORMS}
    for s in sigs:
        sid = need_ident(s.get("id"), "signal_id", "signals[].id")
        w = f"signal {sid}"
        keys(
            s,
            {
                "id",
                "name",
                "aliases",
                "description",
                "capabilities",
                "platform_numbers",
                "platform_support",
                "windows_mapping",
                "shell_presentation_exit_codes",
            },
            {"double_tap_defaults"},
            where=w,
        )
        name = need_ident(s["name"], "signal_name", w + ".name")
        need_str(s["description"], w + ".description")
        if not isinstance(s["aliases"], list) or s["aliases"] != sorted(s["aliases"]):
            fail(f"{w}: aliases must be a sorted list")
        for alias in s["aliases"]:
            need_ident(alias, "signal_alias", w + ".alias")
        for tok in [sid, name, *s["aliases"]]:
            low = tok.lower()
            if tokens.get(low, sid) != sid:
                fail(f"{w}: token {tok!r} collides with signal {tokens[low]}")
            tokens[low] = sid

        keys(s["capabilities"], {"sendable", "catchable"}, where=w + ".capabilities")
        need_bool(s["capabilities"]["sendable"], w + ".sendable")
        need_bool(s["capabilities"]["catchable"], w + ".catchable")

        keys(s["platform_numbers"], set(UNIX_PLATFORMS), where=w + ".platform_numbers")
        for p in UNIX_PLATFORMS:
            n = need_int(s["platform_numbers"][p], 1, 64, f"{w}.platform_numbers.{p}")
            if n in numbers[p]:
                fail(f"{w}: {p} number {n} already used by {numbers[p][n]}")
            numbers[p][n] = sid

        keys(
            s["platform_support"],
            {*UNIX_PLATFORMS, "windows"},
            where=w + ".platform_support",
        )
        for p in UNIX_PLATFORMS:
            if s["platform_support"][p] not in ("native", "unsupported"):
                fail(f"{w}: platform_support.{p} {s['platform_support'][p]!r}")
        if s["platform_support"]["windows"] not in ("mapped", "unsupported"):
            fail(f"{w}: platform_support.windows {s['platform_support']['windows']!r}")

        wm = s["windows_mapping"]
        if wm is None:
            if s["platform_support"]["windows"] != "unsupported":
                fail(f"{w}: windows mapped without windows_mapping")
            if sid in FULMEN_V1_CONSOLE_EVENTS:
                fail(
                    f"{w}: fulmen-v1 maps {sid} to {FULMEN_V1_CONSOLE_EVENTS[sid]} but export has none"
                )
        else:
            if s["platform_support"]["windows"] != "mapped":
                fail(f"{w}: windows_mapping present but support is not mapped")
            kind = wm.get("kind")
            if kind == "console_event":
                keys(
                    wm,
                    {"kind", "convention", "event", "event_code"},
                    where=w + ".windows_mapping",
                )
                if wm["convention"] != "fulmen-v1":
                    fail(f"{w}: convention {wm['convention']!r}")
                if event_codes.get(wm["event"]) != wm["event_code"]:
                    fail(
                        f"{w}: event {wm['event']}={wm['event_code']} not in windows_console_events"
                    )
                if FULMEN_V1_CONSOLE_EVENTS.get(sid) != wm["event"]:
                    fail(f"{w}: fulmen-v1 does not pair {sid} with {wm['event']}")
                if not s["capabilities"]["catchable"]:
                    fail(f"{w}: console_event mapping on a non-catchable signal")
            elif kind == "terminate_process":
                keys(wm, {"kind", "api"}, where=w + ".windows_mapping")
                if wm["api"] != "TerminateProcess":
                    fail(f"{w}: api {wm['api']!r}")
                if s["capabilities"]["catchable"]:
                    fail(f"{w}: terminate_process mapping on a catchable signal")
            else:
                fail(f"{w}: windows_mapping.kind {kind!r}")

        spe = s["shell_presentation_exit_codes"]
        keys(spe, set(UNIX_PLATFORMS), where=w + ".shell_presentation_exit_codes")
        for p in UNIX_PLATFORMS:
            code = need_int(spe[p], 129, 192, f"{w}.shell_presentation_exit_codes.{p}")
            if code != 128 + s["platform_numbers"][p]:
                fail(
                    f"{w}: {p} shell presentation {code} != 128 + {s['platform_numbers'][p]}"
                )

        dt = s.get("double_tap_defaults")
        if dt is not None:
            keys(
                dt,
                {"overridable", "window_seconds", "exit_code"},
                where=w + ".double_tap_defaults",
            )
            if dt["overridable"] is not True:
                fail(f"{w}: double_tap_defaults.overridable must be true")
            need_int(dt["window_seconds"], 1, 60, w + ".double_tap.window_seconds")
            need_int(dt["exit_code"], 1, 255, w + ".double_tap.exit_code")
        # sysprims exports a native constant for every catalog signal on every
        # Unix platform, so each must be sendable and natively supported there.
        if s["capabilities"]["sendable"] is not True:
            fail(f"{w}: every catalog signal must be sendable")
        for p in UNIX_PLATFORMS:
            if s["platform_support"][p] != "native":
                fail(f"{w}: {p} support {s['platform_support'][p]!r}, want native")
    return doc


def validate_exit_codes(doc: dict, signals: dict) -> dict:
    keys(
        doc,
        {
            "contract_id",
            "catalog_version",
            "description",
            "array_order",
            "categories",
            "exit_codes",
            "shell_presentation",
            "bsd_sysexits",
        },
        where="exit-codes.data.json",
    )
    if doc["contract_id"] != "contract:process-catalog/v0/exit-codes":
        fail(f"exit-codes: contract_id {doc['contract_id']!r}")
    check_leaves(doc, "exit-codes")
    if not SEMVER.fullmatch(
        need_str(doc["catalog_version"], "exit-codes.catalog_version")
    ):
        fail(f"exit-codes: catalog_version {doc['catalog_version']!r} is not x.y.z")
    sig_by_id = {s["id"]: s for s in signals["signals"]}

    cats = {}
    for c in doc["categories"]:
        w = f"category {c.get('id')}"
        keys(c, {"id", "name", "description", "range"}, where=w)
        keys(c["range"], {"min", "max"}, where=w + ".range")
        lo = need_int(c["range"]["min"], 0, 255, w)
        hi = need_int(c["range"]["max"], 0, 255, w)
        if lo > hi:
            fail(f"{w}: min > max")
        if c["id"] in cats:
            fail(f"{w}: duplicate")
        cats[c["id"]] = (lo, hi)
    need_sorted(doc["categories"], lambda c: c["range"]["min"], "categories")

    names: dict[str, int] = {}
    by_code: dict[int, dict] = {}
    for e in doc["exit_codes"]:
        w = f"exit code {e.get('code')}"
        keys(
            e,
            {"code", "name", "category", "aliases", "description"},
            {"signal_id", "range_exception"},
            where=w,
        )
        code = need_int(e["code"], 0, 255, w)
        if code in by_code:
            fail(f"{w}: duplicate code")
        by_code[code] = e
        if e["category"] not in cats:
            fail(f"{w}: unknown category {e['category']!r}")
        lo, hi = cats[e["category"]]
        in_range = lo <= code <= hi
        if e.get("range_exception", False):
            need_bool(e["range_exception"], w + ".range_exception")
            if in_range:
                fail(f"{w}: range_exception on an in-range code")
            if (code, e["name"], e["category"]) not in REVIEWED_RANGE_EXCEPTIONS:
                fail(f"{w}: range_exception is not a reviewed exception")
        elif not in_range:
            fail(f"{w}: outside category {e['category']} range without range_exception")
        if e["aliases"] != sorted(e["aliases"]):
            fail(f"{w}: aliases not sorted")
        for tok in [e["name"], *e["aliases"]]:
            need_ident(tok, "exit_name", w + ".name")
            if tok in names:
                fail(f"{w}: name/alias {tok} already used by {names[tok]}")
            names[tok] = code
        if "signal_id" in e and e["signal_id"] not in sig_by_id:
            fail(f"{w}: unknown signal_id {e['signal_id']!r}")
    need_sorted(doc["exit_codes"], lambda e: e["code"], "exit_codes")

    sp = doc["shell_presentation"]
    keys(
        sp,
        {"offset", "lossy", "semantics", "description", "signal_projections"},
        where="shell_presentation",
    )
    if (
        sp["offset"] != 128
        or sp["lossy"] is not True
        or sp["semantics"] != "presentation_projection_only"
    ):
        fail("shell_presentation: offset/lossy/semantics constants changed")
    projected = set()
    for pr in sp["signal_projections"]:
        w = f"shell projection {pr.get('signal_id')}"
        keys(
            pr,
            {
                "signal_id",
                "signal_name",
                "exit_code_name",
                "linux_code",
                "darwin_code",
                "freebsd_code",
            },
            where=w,
        )
        sig = sig_by_id.get(pr["signal_id"])
        if sig is None or sig["name"] != pr["signal_name"]:
            fail(f"{w}: unknown signal or name mismatch")
        for p in UNIX_PLATFORMS:
            if pr[f"{p}_code"] != sig["shell_presentation_exit_codes"][p]:
                fail(f"{w}: {p}_code disagrees with signals.data.json")
        target = by_code.get(names.get(pr["exit_code_name"], -1))
        if target is None or target["name"] != pr["exit_code_name"]:
            fail(
                f"{w}: exit_code_name {pr['exit_code_name']} is not a canonical exit code name"
            )
        if (
            target.get("signal_id") != pr["signal_id"]
            or target["code"] != pr["linux_code"]
        ):
            fail(
                f"{w}: exit_code_name {pr['exit_code_name']} does not project {pr['signal_id']}"
            )
        projected.add(pr["signal_id"])
    if projected != set(sig_by_id):
        fail(
            f"shell_presentation: projections {sorted(projected)} != signals {sorted(sig_by_id)}"
        )
    need_sorted(
        sp["signal_projections"], lambda p: p["signal_id"], "signal_projections"
    )

    bsd = doc["bsd_sysexits"]
    keys(
        bsd,
        {
            "profile_id",
            "description",
            "codes",
            "bsd_to_fulmen",
            "fulmen_to_bsd",
            "numeric_coincidences",
        },
        where="bsd_sysexits",
    )
    if bsd["profile_id"] != "bsd-sysexits":
        fail("bsd_sysexits: profile_id")
    bsd_codes = {}
    for b in bsd["codes"]:
        keys(b, {"code", "name", "description"}, where=f"bsd code {b.get('code')}")
        need_int(b["code"], 64, 78, "bsd code")
        need_ident(b["name"], "bsd_name", f"bsd code {b['code']}.name")
        if b["code"] in bsd_codes or b["name"] in {
            v["name"] for v in bsd_codes.values()
        }:
            fail(f"bsd code {b['code']}: duplicate")
        bsd_codes[b["code"]] = b
    need_sorted(bsd["codes"], lambda b: b["code"], "bsd_sysexits.codes")

    def check_note(n, w):
        keys(n, {"implementation", "legacy_behavior", "disposition"}, where=w)

    def check_mapping(m, src_key, w, fulmen_is_source):
        base = {
            src_key,
            "bsd_name" if not fulmen_is_source else "fulmen_name",
            "disposition",
            "notes",
        }
        if m["disposition"] == "mapped":
            req = base | {
                "fulmen_code",
                "fulmen_name",
                "bsd_code",
                "bsd_name",
                "quality",
                "invertible",
            }
        elif m["disposition"] == "unmapped":
            req = base
        else:
            fail(f"{w}: disposition {m['disposition']!r}")
        keys(m, req, {"compatibility_notes"}, where=w)
        for i, n in enumerate(m.get("compatibility_notes", [])):
            check_note(n, f"{w}.compatibility_notes[{i}]")
        if "bsd_code" in m:
            b = bsd_codes.get(m["bsd_code"])
            if b is None or b["name"] != m["bsd_name"]:
                fail(f"{w}: bsd {m['bsd_code']}/{m['bsd_name']} not in codes")
        if "fulmen_code" in m:
            e = by_code.get(m["fulmen_code"])
            if e is None or e["name"] != m["fulmen_name"]:
                fail(
                    f"{w}: fulmen {m['fulmen_code']}/{m['fulmen_name']} not in exit_codes"
                )
        if m["disposition"] == "mapped" and m["quality"] not in ("exact", "partial"):
            fail(f"{w}: quality {m['quality']!r}")

    for m in bsd["bsd_to_fulmen"]:
        check_mapping(m, "bsd_code", f"bsd_to_fulmen {m.get('bsd_code')}", False)
    need_sorted(bsd["bsd_to_fulmen"], lambda m: m["bsd_code"], "bsd_to_fulmen")
    for m in bsd["fulmen_to_bsd"]:
        check_mapping(m, "fulmen_code", f"fulmen_to_bsd {m.get('fulmen_code')}", True)
    need_sorted(bsd["fulmen_to_bsd"], lambda m: m["fulmen_code"], "fulmen_to_bsd")

    for nc in bsd["numeric_coincidences"]:
        w = f"numeric_coincidence {nc.get('code')}"
        keys(nc, {"code", "fulmen_name", "bsd_name", "equivalent", "notes"}, where=w)
        e, b = by_code.get(nc["code"]), bsd_codes.get(nc["code"])
        if (
            e is None
            or b is None
            or e["name"] != nc["fulmen_name"]
            or b["name"] != nc["bsd_name"]
        ):
            fail(f"{w}: names do not match both profiles at this code")
        need_bool(nc["equivalent"], w)
        if nc["equivalent"]:
            # Equivalence is expressed by an exact, invertible mapping at the
            # same code, never by a coincidence row.
            m = next(
                (x for x in bsd["fulmen_to_bsd"] if x["fulmen_code"] == nc["code"]),
                None,
            )
            if not (
                m
                and m["disposition"] == "mapped"
                and m["bsd_code"] == nc["code"]
                and m["quality"] == "exact"
                and m["invertible"]
            ):
                fail(f"{w}: equivalent=true without an exact invertible mapping")
    need_sorted(
        bsd["numeric_coincidences"], lambda n: n["code"], "numeric_coincidences"
    )
    # Exit-code names become Rust constants as written and Go constants via
    # go_exit_const; both spellings must be unique and unreserved.
    go_names: dict[str, str] = {}
    for e in doc["exit_codes"]:
        if e["name"] in RESERVED_RUST_EXIT_NAMES:
            fail(f"exit code {e['code']}: name {e['name']} is reserved")
        g = go_exit_const(e["name"])
        if g in RESERVED_GO_EXIT_NAMES or g in go_names:
            fail(
                f"exit code {e['code']}: Go name {g} collides ({go_names.get(g, 'reserved')})"
            )
        go_names[g] = e["name"]
    # Invertibility is a two-sided claim: an invertible mapping is exact and
    # the opposite direction maps the same pair back, also invertible.
    b2f = {
        m["bsd_code"]: m for m in bsd["bsd_to_fulmen"] if m["disposition"] == "mapped"
    }
    f2b = {
        m["fulmen_code"]: m
        for m in bsd["fulmen_to_bsd"]
        if m["disposition"] == "mapped"
    }
    for table, rows, back, src_key, dst_key in (
        ("bsd_to_fulmen", b2f, f2b, "bsd_code", "fulmen_code"),
        ("fulmen_to_bsd", f2b, b2f, "fulmen_code", "bsd_code"),
    ):
        for code, m in rows.items():
            if m["invertible"] is not True:
                continue
            w = f"{table} {code}"
            if m["quality"] != "exact":
                fail(f"{w}: invertible mapping must be exact")
            r = back.get(m[dst_key])
            if r is None or r[src_key] != code or r["invertible"] is not True:
                fail(f"{w}: invertible but the reverse direction does not map back")
    return doc


# --------------------------------------------------------------------------
# Emitters
# --------------------------------------------------------------------------


def rs_str(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20 or o > 0x7E:
            out.append(f"\\u{{{o:x}}}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def go_str(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20 or o == 0x7F:
            out.append(f"\\x{o:02x}")
        elif o > 0x7E:
            out.append(f"\\u{o:04x}" if o <= 0xFFFF else f"\\U{o:08x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def rs_strs(items: list[str]) -> str:
    return "&[" + ", ".join(rs_str(x) for x in items) + "]"


def go_strs(items: list[str]) -> str:
    return "[]string{" + ", ".join(go_str(x) for x in items) + "}"


def rs_opt_str(v) -> str:
    return "None" if v is None else f"Some({rs_str(v)})"


def header_lines(pin: dict, comment: str) -> list[str]:
    return [
        f"{comment} Code generated by scripts/gen-process-catalog.py; DO NOT EDIT.",
        f"{comment}",
        f"{comment} Source: {pin['crucible_repository']} {pin['crucible_ref']} ({pin['crucible_commit']})",
        f"{comment} Contract: {pin['contract']} {pin['contract_version']}",
        f"{comment} Manifest: {pin['manifest_digest']}",
        f"{comment} Generator: gen-process-catalog.py v{GENERATOR_VERSION}",
    ]


def rust_quality(q: str) -> str:
    return {"exact": "MappingQuality::Exact", "partial": "MappingQuality::Partial"}[q]


def go_quality(q: str) -> str:
    return {"exact": "QualityExact", "partial": "QualityPartial"}[q]


def rust_notes(notes: list[dict], indent: str) -> str:
    if not notes:
        return "&[]"
    parts = ["&["]
    for n in notes:
        parts.append(f"{indent}    CompatibilityNote {{")
        parts.append(f"{indent}        implementation: {rs_str(n['implementation'])},")
        parts.append(
            f"{indent}        legacy_behavior: {rs_str(n['legacy_behavior'])},"
        )
        parts.append(f"{indent}        disposition: {rs_str(n['disposition'])},")
        parts.append(f"{indent}    }},")
    parts.append(f"{indent}]")
    return "\n".join(parts)


def go_notes(notes: list[dict], indent: str) -> str:
    if not notes:
        return "nil"
    parts = ["[]CompatibilityNote{"]
    for n in notes:
        parts.append(f"{indent}\t{{")
        parts.append(f"{indent}\t\tImplementation: {go_str(n['implementation'])},")
        parts.append(f"{indent}\t\tLegacyBehavior: {go_str(n['legacy_behavior'])},")
        parts.append(f"{indent}\t\tDisposition:    {go_str(n['disposition'])},")
        parts.append(f"{indent}\t}},")
    parts.append(f"{indent}}}")
    return "\n".join(parts)


def emit_rust_signals(pin: dict, sig: dict) -> str:
    L = header_lines(pin, "//")
    L += [
        "",
        "use crate::types::*;",
        "",
        "/// Provenance of these tables.",
        "pub const SOURCE: crate::CatalogSource = crate::CatalogSource {",
        f"    repository: {rs_str(pin['crucible_repository'])},",
        f"    git_ref: {rs_str(pin['crucible_ref'])},",
        f"    commit: {rs_str(pin['crucible_commit'])},",
        f"    contract: {rs_str(pin['contract'])},",
        f"    contract_version: {rs_str(pin['contract_version'])},",
        f"    manifest_digest: {rs_str(pin['manifest_digest'])},",
        "};",
        "",
        "/// Catalog version of the signal export (`catalog_version`).",
        f"pub const SIGNALS_CATALOG_VERSION: &str = {rs_str(sig['catalog_version'])};",
        "",
        "/// Windows console control events named by the catalog, by code ascending.",
        "pub static WINDOWS_CONSOLE_EVENTS: &[WindowsConsoleEvent] = &[",
    ]
    for ev in sig["windows_console_events"]:
        L.append(
            f"    WindowsConsoleEvent {{ name: {rs_str(ev['name'])}, code: {ev['code']} }},"
        )
    L += [
        "];",
        "",
        "/// Signal records, sorted by `id` ascending (contract order).",
        "pub static SIGNALS: &[Signal] = &[",
    ]
    for s in sig["signals"]:
        ps = s["platform_support"]
        wm = s["windows_mapping"]
        if wm is None:
            wm_rs = "None"
        elif wm["kind"] == "console_event":
            wm_rs = (
                "Some(WindowsMapping::ConsoleEvent {\n"
                f"            convention: {rs_str(wm['convention'])},\n"
                f"            event: {rs_str(wm['event'])},\n"
                f"            event_code: {wm['event_code']},\n"
                "        })"
            )
        else:
            wm_rs = (
                f"Some(WindowsMapping::TerminateProcess {{ api: {rs_str(wm['api'])} }})"
            )
        dt = s.get("double_tap_defaults")
        dt_rs = (
            "None"
            if dt is None
            else (
                "Some(DoubleTapDefaults {\n"
                f"            window_seconds: {dt['window_seconds']},\n"
                f"            exit_code: {dt['exit_code']},\n"
                f"            overridable: {str(dt['overridable']).lower()},\n"
                "        })"
            )
        )

        def unix(v):
            return (
                "UnixSupport::Native" if v == "native" else "UnixSupport::Unsupported"
            )

        win = (
            "WindowsSupport::Mapped"
            if ps["windows"] == "mapped"
            else "WindowsSupport::Unsupported"
        )
        pn, spe = s["platform_numbers"], s["shell_presentation_exit_codes"]
        L += [
            "    Signal {",
            f"        id: {rs_str(s['id'])},",
            f"        name: {rs_str(s['name'])},",
            f"        aliases: {rs_strs(s['aliases'])},",
            f"        description: {rs_str(s['description'])},",
            "        capabilities: SignalCapabilities {",
            f"            sendable: {str(s['capabilities']['sendable']).lower()},",
            f"            catchable: {str(s['capabilities']['catchable']).lower()},",
            "        },",
            f"        platform_numbers: UnixTriple {{ linux: {pn['linux']}, darwin: {pn['darwin']}, freebsd: {pn['freebsd']} }},",
            "        platform_support: PlatformSupport {",
            f"            linux: {unix(ps['linux'])},",
            f"            darwin: {unix(ps['darwin'])},",
            f"            freebsd: {unix(ps['freebsd'])},",
            f"            windows: {win},",
            "        },",
            f"        windows_mapping: {wm_rs},",
            f"        shell_presentation_exit_codes: UnixTriple {{ linux: {spe['linux']}, darwin: {spe['darwin']}, freebsd: {spe['freebsd']} }},",
            f"        double_tap_defaults: {dt_rs},",
            "    },",
        ]
    L += ["];", ""]
    # Per-platform numeric constants.
    for p, mod in (("linux", "linux"), ("darwin", "darwin"), ("freebsd", "freebsd")):
        L += [
            f"/// Native signal numbers on {p} (Linux: the amd64/arm64 ABI only).",
            f"pub mod {mod} {{",
        ]
        for s in sorted(sig["signals"], key=lambda s: s["platform_numbers"][p]):
            name = ident(s["name"], "signal_name")
            L.append(f"    /// `{name}` on {p}.")
            L.append(f"    pub const {name}: i32 = {s['platform_numbers'][p]};")
        L += ["}", ""]
    return "\n".join(L)


def emit_rust_exit_codes(pin: dict, ec: dict) -> str:
    L = header_lines(pin, "//")
    L += [
        "",
        "use crate::types::*;",
        "",
        "/// Catalog version of the exit-code export (`catalog_version`).",
        f"pub const EXIT_CODES_CATALOG_VERSION: &str = {rs_str(ec['catalog_version'])};",
        "",
    ]
    for e in ec["exit_codes"]:
        L.append("/// " + doc_text(e["description"]))
        L.append(f"pub const {ident(e['name'], 'exit_name')}: i32 = {e['code']};")
    L.append("")
    L += [
        "/// Exit-code categories, by `range.min` ascending.",
        "pub static EXIT_CATEGORIES: &[ExitCategory] = &[",
    ]
    for c in ec["categories"]:
        L += [
            "    ExitCategory {",
            f"        id: {rs_str(c['id'])},",
            f"        name: {rs_str(c['name'])},",
            f"        description: {rs_str(c['description'])},",
            f"        min: {c['range']['min']},",
            f"        max: {c['range']['max']},",
            "    },",
        ]
    L += [
        "];",
        "",
        "/// Fulmen exit-code profile rows, by code ascending.",
        "pub static EXIT_CODES: &[ExitCode] = &[",
    ]
    for e in ec["exit_codes"]:
        L += [
            "    ExitCode {",
            f"        code: {e['code']},",
            f"        name: {rs_str(e['name'])},",
            f"        category: {rs_str(e['category'])},",
            f"        aliases: {rs_strs(e['aliases'])},",
            f"        description: {rs_str(e['description'])},",
            f"        signal_id: {rs_opt_str(e.get('signal_id'))},",
            f"        range_exception: {str(e.get('range_exception', False)).lower()},",
            "    },",
        ]
    sp = ec["shell_presentation"]
    L += [
        "];",
        "",
        "/// The lossy `128 + N` shell presentation convention.",
        "pub static SHELL_PRESENTATION: ShellPresentation = ShellPresentation {",
        f"    offset: {sp['offset']},",
        f"    lossy: {str(sp['lossy']).lower()},",
        f"    semantics: {rs_str(sp['semantics'])},",
        f"    description: {rs_str(sp['description'])},",
        "    signal_projections: &[",
    ]
    for pr in sp["signal_projections"]:
        L += [
            "        ShellProjection {",
            f"            signal_id: {rs_str(pr['signal_id'])},",
            f"            signal_name: {rs_str(pr['signal_name'])},",
            f"            exit_code_name: {rs_str(pr['exit_code_name'])},",
            f"            codes: UnixTriple {{ linux: {pr['linux_code']}, darwin: {pr['darwin_code']}, freebsd: {pr['freebsd_code']} }},",
            "        },",
        ]
    bsd = ec["bsd_sysexits"]
    L += [
        "    ],",
        "};",
        "",
        "/// The BSD `sysexits.h` profile and its directional mappings to and from Fulmen.",
        "pub static BSD_SYSEXITS: BsdSysexits = BsdSysexits {",
        f"    profile_id: {rs_str(bsd['profile_id'])},",
        f"    description: {rs_str(bsd['description'])},",
        "    codes: &[",
    ]
    for b in bsd["codes"]:
        L.append(
            f"        BsdCode {{ code: {b['code']}, name: {rs_str(b['name'])}, description: {rs_str(b['description'])} }},"
        )
    L += ["    ],", "    bsd_to_fulmen: &["]
    for m in bsd["bsd_to_fulmen"]:
        L += [
            "        BsdToFulmen {",
            f"            bsd_code: {m['bsd_code']},",
            f"            bsd_name: {rs_str(m['bsd_name'])},",
            f"            target: {rust_target(m, 'fulmen')},",
            f"            notes: {rs_str(m['notes'])},",
            f"            compatibility_notes: {rust_notes(m.get('compatibility_notes', []), '            ')},",
            "        },",
        ]
    L += ["    ],", "    fulmen_to_bsd: &["]
    for m in bsd["fulmen_to_bsd"]:
        L += [
            "        FulmenToBsd {",
            f"            fulmen_code: {m['fulmen_code']},",
            f"            fulmen_name: {rs_str(m['fulmen_name'])},",
            f"            target: {rust_target(m, 'bsd')},",
            f"            notes: {rs_str(m['notes'])},",
            f"            compatibility_notes: {rust_notes(m.get('compatibility_notes', []), '            ')},",
            "        },",
        ]
    L += ["    ],", "    numeric_coincidences: &["]
    for nc in bsd["numeric_coincidences"]:
        L += [
            "        NumericCoincidence {",
            f"            code: {nc['code']},",
            f"            fulmen_name: {rs_str(nc['fulmen_name'])},",
            f"            bsd_name: {rs_str(nc['bsd_name'])},",
            f"            equivalent: {str(nc['equivalent']).lower()},",
            f"            notes: {rs_str(nc['notes'])},",
            "        },",
        ]
    L += ["    ],", "};", ""]
    return "\n".join(L)


def rust_target(m: dict, side: str) -> str:
    if m["disposition"] == "unmapped":
        return "None"
    return (
        "Some(MappedCode {\n"
        f"                code: {m[side + '_code']},\n"
        f"                name: {rs_str(m[side + '_name'])},\n"
        f"                quality: {rust_quality(m['quality'])},\n"
        f"                invertible: {str(m['invertible']).lower()},\n"
        "            })"
    )


def go_target(m: dict, side: str) -> str:
    if m["disposition"] == "unmapped":
        return "nil"
    return (
        "&MappedCode{\n"
        f"\t\t\tCode:       {m[side + '_code']},\n"
        f"\t\t\tName:       {go_str(m[side + '_name'])},\n"
        f"\t\t\tQuality:    {go_quality(m['quality'])},\n"
        f"\t\t\tInvertible: {str(m['invertible']).lower()},\n"
        "\t\t}"
    )


def emit_go_signals(pin: dict, sig: dict) -> str:
    L = header_lines(pin, "//")
    L += [
        "",
        "package catalog",
        "",
        "// Source records the pinned export these tables were generated from.",
        "var Source = CatalogSource{",
        f"\tRepository:      {go_str(pin['crucible_repository'])},",
        f"\tRef:             {go_str(pin['crucible_ref'])},",
        f"\tCommit:          {go_str(pin['crucible_commit'])},",
        f"\tContract:        {go_str(pin['contract'])},",
        f"\tContractVersion: {go_str(pin['contract_version'])},",
        f"\tManifestDigest:  {go_str(pin['manifest_digest'])},",
        "}",
        "",
        "// SignalsCatalogVersion is the catalog_version of the signal export.",
        f"const SignalsCatalogVersion = {go_str(sig['catalog_version'])}",
        "",
        "// windowsConsoleEvents lists the Windows console control events, by code ascending.",
        "var windowsConsoleEvents = []WindowsConsoleEvent{",
    ]
    for ev in sig["windows_console_events"]:
        L.append(f"\t{{Name: {go_str(ev['name'])}, Code: {ev['code']}}},")
    L += [
        "}",
        "",
        "// signals holds the signal records, sorted by ID ascending (contract order).",
        "var signals = []Signal{",
    ]
    for s in sig["signals"]:
        ps = s["platform_support"]
        wm = s["windows_mapping"]
        if wm is None:
            wm_go = "nil"
        elif wm["kind"] == "console_event":
            wm_go = (
                "&WindowsMapping{\n"
                "\t\t\tKind:       WindowsMappingConsoleEvent,\n"
                f"\t\t\tConvention: {go_str(wm['convention'])},\n"
                f"\t\t\tEvent:      {go_str(wm['event'])},\n"
                f"\t\t\tEventCode:  {wm['event_code']},\n"
                "\t\t}"
            )
        else:
            wm_go = (
                "&WindowsMapping{\n"
                "\t\t\tKind: WindowsMappingTerminateProcess,\n"
                f"\t\t\tAPI:  {go_str(wm['api'])},\n"
                "\t\t}"
            )
        dt = s.get("double_tap_defaults")
        dt_go = (
            "nil"
            if dt is None
            else (
                "&DoubleTapDefaults{\n"
                f"\t\t\tWindowSeconds: {dt['window_seconds']},\n"
                f"\t\t\tExitCode:      {dt['exit_code']},\n"
                f"\t\t\tOverridable:   {str(dt['overridable']).lower()},\n"
                "\t\t}"
            )
        )

        def unix(v):
            return "UnixNative" if v == "native" else "UnixUnsupported"

        win = "WindowsMapped" if ps["windows"] == "mapped" else "WindowsUnsupported"
        pn, spe = s["platform_numbers"], s["shell_presentation_exit_codes"]
        L += [
            "\t{",
            f"\t\tID:          {go_str(s['id'])},",
            f"\t\tName:        {go_str(s['name'])},",
            f"\t\tAliases:     {go_strs(s['aliases'])},",
            f"\t\tDescription: {go_str(s['description'])},",
            "\t\tCapabilities: SignalCapabilities{",
            f"\t\t\tSendable:  {str(s['capabilities']['sendable']).lower()},",
            f"\t\t\tCatchable: {str(s['capabilities']['catchable']).lower()},",
            "\t\t},",
            f"\t\tPlatformNumbers: UnixTriple{{Linux: {pn['linux']}, Darwin: {pn['darwin']}, FreeBSD: {pn['freebsd']}}},",
            "\t\tPlatformSupport: PlatformSupport{",
            f"\t\t\tLinux:   {unix(ps['linux'])},",
            f"\t\t\tDarwin:  {unix(ps['darwin'])},",
            f"\t\t\tFreeBSD: {unix(ps['freebsd'])},",
            f"\t\t\tWindows: {win},",
            "\t\t},",
            f"\t\tWindowsMapping:             {wm_go},",
            f"\t\tShellPresentationExitCodes: UnixTriple{{Linux: {spe['linux']}, Darwin: {spe['darwin']}, FreeBSD: {spe['freebsd']}}},",
            f"\t\tDoubleTapDefaults:          {dt_go},",
            "\t},",
        ]
    L += ["}", ""]
    for p, title in (("linux", "Linux"), ("darwin", "Darwin"), ("freebsd", "FreeBSD")):
        L += [
            f"// Native signal numbers on {p} (Linux: the amd64/arm64 ABI only).",
            "const (",
        ]
        for s in sorted(sig["signals"], key=lambda s: s["platform_numbers"][p]):
            L.append(
                f"\t{title}{ident(s['name'], 'signal_name')} = {s['platform_numbers'][p]}"
            )
        L += [")", ""]
    return "\n".join(L)


def doc_text(text: str) -> str:
    # One line of rustdoc text: whitespace collapsed and HTML metacharacters,
    # backticks, and backslashes escaped so catalog prose renders as text.
    return re.sub(r"([<>&`\\])", r"\\\1", " ".join(text.split()))


# Names the exit-code modules already declare; an exit-code constant must
# not collide with them (Rust names as written, Go names after go_exit_const).
RESERVED_RUST_EXIT_NAMES = frozenset(
    {"EXIT_CODES", "EXIT_CATEGORIES", "EXIT_CODES_CATALOG_VERSION"}
)
RESERVED_GO_EXIT_NAMES = frozenset({"ExitCodesCatalogVersion"})


def go_exit_const(name: str) -> str:
    # EXIT_SIGNAL_TERM -> ExitSignalTerm
    return "".join(part.capitalize() for part in name.split("_"))


def emit_go_exit_codes(pin: dict, ec: dict) -> str:
    L = header_lines(pin, "//")
    L += [
        "",
        "package catalog",
        "",
        "// ExitCodesCatalogVersion is the catalog_version of the exit-code export.",
        f"const ExitCodesCatalogVersion = {go_str(ec['catalog_version'])}",
        "",
        "// Fulmen exit-code profile constants.",
        "const (",
    ]
    for e in ec["exit_codes"]:
        name = ident(e["name"], "exit_name")
        L.append(f"\t{go_exit_const(name)} = {e['code']} // {name}")
    L += [
        ")",
        "",
        "// exitCategories lists the exit-code categories, by range.min ascending.",
        "var exitCategories = []ExitCategory{",
    ]
    for c in ec["categories"]:
        L.append(
            f"\t{{ID: {go_str(c['id'])}, Name: {go_str(c['name'])}, Description: {go_str(c['description'])}, Min: {c['range']['min']}, Max: {c['range']['max']}}},"
        )
    L += [
        "}",
        "",
        "// exitCodes holds the Fulmen exit-code profile rows, by code ascending.",
        "var exitCodes = []ExitCode{",
    ]
    for e in ec["exit_codes"]:
        sig = go_str(e["signal_id"]) if "signal_id" in e else '""'
        L += [
            "\t{",
            f"\t\tCode:           {e['code']},",
            f"\t\tName:           {go_str(e['name'])},",
            f"\t\tCategory:       {go_str(e['category'])},",
            f"\t\tAliases:        {go_strs(e['aliases']) if e['aliases'] else 'nil'},",
            f"\t\tDescription:    {go_str(e['description'])},",
            f"\t\tSignalID:       {sig},",
            f"\t\tRangeException: {str(e.get('range_exception', False)).lower()},",
            "\t},",
        ]
    sp = ec["shell_presentation"]
    L += [
        "}",
        "",
        "// shellPresentation is the lossy 128 + N shell presentation convention.",
        "var shellPresentation = ShellPresentation{",
        f"\tOffset:      {sp['offset']},",
        f"\tLossy:       {str(sp['lossy']).lower()},",
        f"\tSemantics:   {go_str(sp['semantics'])},",
        f"\tDescription: {go_str(sp['description'])},",
        "\tSignalProjections: []ShellProjection{",
    ]
    for pr in sp["signal_projections"]:
        L.append(
            f"\t\t{{SignalID: {go_str(pr['signal_id'])}, SignalName: {go_str(pr['signal_name'])}, ExitCodeName: {go_str(pr['exit_code_name'])}, Codes: UnixTriple{{Linux: {pr['linux_code']}, Darwin: {pr['darwin_code']}, FreeBSD: {pr['freebsd_code']}}}}},"
        )
    bsd = ec["bsd_sysexits"]
    L += [
        "\t},",
        "}",
        "",
        "// bsdSysexits is the BSD sysexits.h profile and its directional mappings.",
        "var bsdSysexits = BsdSysexits{",
        f"\tProfileID:   {go_str(bsd['profile_id'])},",
        f"\tDescription: {go_str(bsd['description'])},",
        "\tCodes: []BsdCode{",
    ]
    for b in bsd["codes"]:
        L.append(
            f"\t\t{{Code: {b['code']}, Name: {go_str(b['name'])}, Description: {go_str(b['description'])}}},"
        )
    L += ["\t},", "\tBsdToFulmen: []BsdToFulmen{"]
    for m in bsd["bsd_to_fulmen"]:
        L += [
            "\t\t{",
            f"\t\t\tBsdCode:            {m['bsd_code']},",
            f"\t\t\tBsdName:            {go_str(m['bsd_name'])},",
            f"\t\t\tTarget:             {go_target(m, 'fulmen').replace(chr(10) + chr(9) + chr(9), chr(10) + chr(9) + chr(9) + chr(9))},",
            f"\t\t\tNotes:              {go_str(m['notes'])},",
            f"\t\t\tCompatibilityNotes: {go_notes(m.get('compatibility_notes', []), chr(9) * 3)},",
            "\t\t},",
        ]
    L += ["\t},", "\tFulmenToBsd: []FulmenToBsd{"]
    for m in bsd["fulmen_to_bsd"]:
        L += [
            "\t\t{",
            f"\t\t\tFulmenCode:         {m['fulmen_code']},",
            f"\t\t\tFulmenName:         {go_str(m['fulmen_name'])},",
            f"\t\t\tTarget:             {go_target(m, 'bsd').replace(chr(10) + chr(9) + chr(9), chr(10) + chr(9) + chr(9) + chr(9))},",
            f"\t\t\tNotes:              {go_str(m['notes'])},",
            f"\t\t\tCompatibilityNotes: {go_notes(m.get('compatibility_notes', []), chr(9) * 3)},",
            "\t\t},",
        ]
    L += ["\t},", "\tNumericCoincidences: []NumericCoincidence{"]
    for nc in bsd["numeric_coincidences"]:
        L += [
            "\t\t{",
            f"\t\t\tCode:       {nc['code']},",
            f"\t\t\tFulmenName: {go_str(nc['fulmen_name'])},",
            f"\t\t\tBsdName:    {go_str(nc['bsd_name'])},",
            f"\t\t\tEquivalent: {str(nc['equivalent']).lower()},",
            f"\t\t\tNotes:      {go_str(nc['notes'])},",
            "\t\t},",
        ]
    L += ["\t},", "}", ""]
    return "\n".join(L)


def gofmt(text: str) -> str:
    exe = shutil.which("gofmt")
    if exe is None:
        raise CatalogError("gofmt not found on PATH (needed to format generated Go)")
    proc = subprocess.run(
        [exe], input=text, capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise CatalogError(f"gofmt failed on generated Go: {proc.stderr.strip()}")
    return proc.stdout


# --------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    check = argv[1:] == ["--check"]
    if argv[1:] and not check:
        print("usage: gen-process-catalog.py [--check]", file=sys.stderr)
        return 2
    try:
        pin = load_pin()
        sig = validate_signals(
            json.loads((SRC / "signals.data.json").read_text(encoding="utf-8"))
        )
        ec = validate_exit_codes(
            json.loads((SRC / "exit-codes.data.json").read_text(encoding="utf-8")), sig
        )
        outputs = {
            RUST_DIR / "signals.rs": emit_rust_signals(pin, sig),
            RUST_DIR / "exit_codes.rs": emit_rust_exit_codes(pin, ec),
            GO_DIR / "signals_gen.go": gofmt(emit_go_signals(pin, sig)),
            GO_DIR / "exitcodes_gen.go": gofmt(emit_go_exit_codes(pin, ec)),
        }
    except CatalogError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    drift = []
    for path, text in outputs.items():
        rel = path.relative_to(ROOT).as_posix()
        if check:
            # Compare bytes: read_text would fold CR/CRLF into LF.
            if not path.exists() or path.read_bytes() != text.encode("utf-8"):
                drift.append(rel)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"[ok] wrote {rel}")
    if drift:
        print(
            f"error: generated catalog drift (run scripts/gen-process-catalog.py): {drift}",
            file=sys.stderr,
        )
        return 1
    if check:
        print(
            f"[ok] generated catalog matches {pin['crucible_ref']} ({len(outputs)} files)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
