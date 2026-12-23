#!/usr/bin/env python3
"""Fail-closed controls for scripts/gen-process-catalog.py.

Every crucible reject fixture under
testdata/conformance/catalog/process-catalog-v0/rejects names a mutation.
This test applies a concrete instance of each data mutation to an in-memory
copy of the vendored export and requires the generator's validator to refuse
it. Manifest and vector-schema rejects are covered by the pinned manifest
digest and the per-artifact hash check; this test proves those controls too.
An unclassified reject fails the test, so new crucible rejects cannot be
silently ignored.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "testdata/conformance/catalog/process-catalog-v0"

spec = importlib.util.spec_from_file_location(
    "gen", ROOT / "scripts/gen-process-catalog.py"
)
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

SIG = json.loads((SRC / "signals.data.json").read_text(encoding="utf-8"))
EC = json.loads((SRC / "exit-codes.data.json").read_text(encoding="utf-8"))


def sig_by(doc, sid):
    return next(s for s in doc["signals"] if s["id"] == sid)


def ec_by(doc, code):
    return next(e for e in doc["exit_codes"] if e["code"] == code)


# mutation name -> function(signals_doc, exit_codes_doc) mutating in place
def m_duplicate_signal_alias(s, e):
    sig_by(s, "hup")["aliases"] = sorted(sig_by(s, "hup")["aliases"] + ["TERM"])


def m_duplicate_signal_id(s, e):
    dup = copy.deepcopy(sig_by(s, "term"))
    dup["name"] = "SIGTERMX"
    dup["aliases"] = []
    s["signals"].append(dup)
    s["signals"].sort(key=lambda x: x["id"])


def m_duplicate_platform_number(s, e):
    sig_by(s, "usr2")["platform_numbers"]["linux"] = 10


def m_catchable_terminate_process(s, e):
    sig_by(s, "kill")["capabilities"]["catchable"] = True


def m_invalid_windows_event_code(s, e):
    # Self-consistent but non-canonical: CTRL_C_EVENT renumbered everywhere.
    for ev in s["windows_console_events"]:
        if ev["name"] == "CTRL_C_EVENT":
            ev["code"] = 7
    s["windows_console_events"].sort(key=lambda x: x["code"])
    sig_by(s, "int")["windows_mapping"]["event_code"] = 7


def m_invalid_windows_mapping(s, e):
    sig_by(s, "term")["windows_mapping"] = None


def m_wrong_windows_event_pairing(s, e):
    wm = sig_by(s, "term")["windows_mapping"]
    wm["event"], wm["event_code"] = "CTRL_BREAK_EVENT", 1


def m_duplicate_exit_code(s, e):
    dup = copy.deepcopy(ec_by(e, 1))
    dup["name"] = "EXIT_FAILURE_AGAIN"
    e["exit_codes"].append(dup)
    e["exit_codes"].sort(key=lambda x: x["code"])


def m_range_violation(s, e):
    ec_by(e, 10)["category"] = "configuration"


def m_undeclared_range_exception(s, e):
    row = ec_by(e, 10)
    row["category"] = "configuration"
    row["range_exception"] = True


def m_unknown_signal_ref(s, e):
    ec_by(e, 143)["signal_id"] = "bogus"


def m_duplicate_projection_id(s, e):
    projs = e["shell_presentation"]["signal_projections"]
    projs.append(copy.deepcopy(projs[0]))
    projs.sort(key=lambda p: p["signal_id"])


def m_projection_target_mismatch(s, e):
    p = next(
        p
        for p in e["shell_presentation"]["signal_projections"]
        if p["signal_id"] == "term"
    )
    p["exit_code_name"] = "EXIT_SIGNAL_INT"


def m_duplicate_bsd_name(s, e):
    e["bsd_sysexits"]["codes"][1]["name"] = e["bsd_sysexits"]["codes"][0]["name"]


def m_duplicate_bsd_mapping_source(s, e):
    rows = e["bsd_sysexits"]["bsd_to_fulmen"]
    rows.append(copy.deepcopy(rows[0]))
    rows.sort(key=lambda r: r["bsd_code"])


def m_bsd_missing_target(s, e):
    row = next(
        r for r in e["bsd_sysexits"]["bsd_to_fulmen"] if r["disposition"] == "mapped"
    )
    row["fulmen_code"] = 250


def m_invalid_numeric_coincidence(s, e):
    e["bsd_sysexits"]["numeric_coincidences"][0]["bsd_name"] = "EX_NOPE"


def m_false_coincidence_equivalence(s, e):
    nc = next(n for n in e["bsd_sysexits"]["numeric_coincidences"] if n["code"] == 72)
    nc["equivalent"] = True


DATA_MUTATIONS = {
    name[2:]: fn
    for name, fn in globals().items()
    if name.startswith("m_") and callable(fn)
}


def expect_refused(mutation: str) -> None:
    s, e = copy.deepcopy(SIG), copy.deepcopy(EC)
    DATA_MUTATIONS[mutation](s, e)
    try:
        sv = gen.validate_signals(s)
        gen.validate_exit_codes(e, sv)
    except gen.CatalogError:
        return
    raise SystemExit(f"FAIL: mutation {mutation} was accepted by the validator")


def check_manifest_controls() -> None:
    # The pinned manifest digest equals the vendored MANIFEST (any MANIFEST
    # edit, including upstream_provenance drift, breaks the pin) ...
    sync = (ROOT / "scripts/sync-process-catalog.sh").read_text(encoding="utf-8")
    pinned = re.search(r'EXPECTED_MANIFEST_DIGEST="(sha256:[0-9a-f]{64})"', sync).group(
        1
    )
    actual = (
        "sha256:" + hashlib.sha256((SRC / "MANIFEST.json").read_bytes()).hexdigest()
    )
    if pinned != actual:
        raise SystemExit(f"FAIL: pinned manifest digest {pinned} != vendored {actual}")
    # ... and a tampered artifact digest or tampered artifact (including a
    # vector file) is refused by the per-artifact check.
    verify = ROOT / "scripts/process-catalog-verify.py"
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp) / "export"
        shutil.copytree(SRC, work)
        manifest = json.loads((work / "MANIFEST.json").read_text(encoding="utf-8"))
        manifest["artifacts"][0]["sha256"] = "sha256:" + "0" * 64
        (work / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
        args = [
            sys.executable,
            "-I",
            "-B",
            str(verify),
            str(work),
            "contract:process-catalog/v0",
            "0.1.0",
        ]
        if subprocess.run(args, capture_output=True).returncode == 0:
            raise SystemExit("FAIL: tampered artifact digest accepted")
        shutil.rmtree(work)
        shutil.copytree(SRC, work)
        vec = work / "vectors/signal-resolution.vectors.json"
        vec.write_bytes(vec.read_bytes().replace(b'"notes"', b'"extra": 1, "notes"', 1))
        if subprocess.run(args, capture_output=True).returncode == 0:
            raise SystemExit("FAIL: tampered vector file accepted")


# Local controls beyond the crucible rejects: identifier injection, PIN
# provenance, and tree shape.
INJECTIONS = {
    "signal name": lambda s, e: rename_signal(s, e, "SIGTERM", "SIGTERM: i32 = 0; //"),
    "signal name newline": lambda s, e: rename_signal(
        s, e, "SIGTERM", "SIGTERM: i32 = 15;\n}\nfn x() {} //"
    ),
    "signal id": lambda s, e: sig_by(s, "usr2").__setitem__("id", "usr2\nx"),
    "signal alias": lambda s, e: sig_by(s, "hup")["aliases"].__setitem__(0, "HUP x"),
    "exit name": lambda s, e: ec_by(e, 125).__setitem__(
        "name",
        'EXIT_TIMEOUT_INTERNAL = 125\n)\nfunc init() { println("x") }\nconst (\n\tQ = 0 //',
    ),
    "exit alias": lambda s, e: ec_by(e, 143)["aliases"].__setitem__(0, "EXIT_SIG TERM"),
    "bsd name": lambda s, e: rename_bsd(e, "EX_USAGE", "EX_USAGE;"),
}


def f2b(e, code):
    return next(
        m for m in e["bsd_sysexits"]["fulmen_to_bsd"] if m["fulmen_code"] == code
    )


def b2f(e, code):
    return next(m for m in e["bsd_sysexits"]["bsd_to_fulmen"] if m["bsd_code"] == code)


def set_partial_invertible(s, e):
    m = b2f(e, 71)
    m["invertible"] = True


# Schema and semantic violations the validator must refuse even though no
# crucible reject fixture names them.
SCHEMA_VIOLATIONS = {
    "alias with space and glob": lambda s, e: sig_by(s, "term")["aliases"].__setitem__(
        0, "TE RM*"
    ),
    "non-ASCII alias": lambda s, e: sig_by(s, "term")["aliases"].__setitem__(
        0, "T\u00c9RM"
    ),
    "catalog_version not semver": lambda s, e: s.__setitem__(
        "catalog_version", "not-semver"
    ),
    "oversized description": lambda s, e: sig_by(s, "term").__setitem__(
        "description", "x" * 5000
    ),
    "control character": lambda s, e: ec_by(e, 1).__setitem__("description", "a\rb"),
    "line separator": lambda s, e: ec_by(e, 1).__setitem__("description", "a\u2028b"),
    "non-string notes": lambda s, e: b2f(e, 64).__setitem__("notes", 7),
    "non-string compatibility note": lambda s, e: b2f(e, 71)["compatibility_notes"][
        0
    ].__setitem__("legacy_behavior", ["x"]),
    "kill not sendable": lambda s, e: sig_by(s, "kill")["capabilities"].__setitem__(
        "sendable", False
    ),
    "term unsupported on linux": lambda s, e: sig_by(s, "term")[
        "platform_support"
    ].__setitem__("linux", "unsupported"),
    "one-sided invertible (73 -> 76)": lambda s, e: f2b(e, 73).__setitem__(
        "invertible", True
    ),
    "one-sided non-invertible (64)": lambda s, e: b2f(e, 64).__setitem__(
        "invertible", False
    ),
    "partial but invertible": set_partial_invertible,
    "bidi override in description": lambda s, e: ec_by(e, 1).__setitem__(
        "description", "a\u202eb"
    ),
    "Go name collision (EXIT_FOO_1 / EXIT_FOO1)": lambda s, e: (
        ec_by(e, 10).__setitem__("name", "EXIT_FOO1"),
        ec_by(e, 11).__setitem__("name", "EXIT_FOO_1"),
    ),
    "reserved Rust name": lambda s, e: ec_by(e, 10).__setitem__("name", "EXIT_CODES"),
    "reserved Go name": lambda s, e: ec_by(e, 10).__setitem__(
        "name", "EXIT_CODES_CATALOG_VERSION"
    ),
}


def mirror_71_33(s, e):
    # A correctly mirrored exact invertible pair with different numbers.
    m = b2f(e, 71)
    m["quality"], m["invertible"] = "exact", True
    r = f2b(e, 33)
    r.clear()
    r.update(
        {
            "fulmen_code": 33,
            "fulmen_name": "EXIT_RESOURCE_EXHAUSTED",
            "bsd_code": 71,
            "bsd_name": "EX_OSERR",
            "disposition": "mapped",
            "quality": "exact",
            "invertible": True,
            "notes": "test mirror",
        }
    )


# Valid variations the validator must accept (guards against over-rejection).
ACCEPTED_VARIATIONS = {"mirrored invertible pair 71 <-> 33": mirror_71_33}


def rename_signal(s, e, old, new):
    # Rename consistently so only the identifier check can refuse it.
    sig = next(x for x in s["signals"] if x["name"] == old)
    sig["name"] = new
    for p in e["shell_presentation"]["signal_projections"]:
        if p["signal_name"] == old:
            p["signal_name"] = new


def rename_bsd(e, old, new):
    bsd = e["bsd_sysexits"]
    for row in bsd["codes"]:
        if row["name"] == old:
            row["name"] = new
    for table in ("bsd_to_fulmen", "fulmen_to_bsd", "numeric_coincidences"):
        for row in bsd[table]:
            if row.get("bsd_name") == old:
                row["bsd_name"] = new


def check_local_controls() -> None:
    for label, mutate in SCHEMA_VIOLATIONS.items():
        s, e = copy.deepcopy(SIG), copy.deepcopy(EC)
        mutate(s, e)
        try:
            sv = gen.validate_signals(s)
            gen.validate_exit_codes(e, sv)
        except gen.CatalogError:
            continue
        raise SystemExit(f"FAIL: {label} was accepted by the validator")
    for label, mutate in ACCEPTED_VARIATIONS.items():
        s, e = copy.deepcopy(SIG), copy.deepcopy(EC)
        mutate(s, e)
        try:
            gen.validate_exit_codes(e, gen.validate_signals(s))
        except gen.CatalogError as exc:
            raise SystemExit(f"FAIL: valid {label} was refused: {exc}")

    for label, mutate in INJECTIONS.items():
        s, e = copy.deepcopy(SIG), copy.deepcopy(EC)
        mutate(s, e)
        try:
            sv = gen.validate_signals(s)
            gen.validate_exit_codes(e, sv)
        except gen.CatalogError:
            pass
        else:
            raise SystemExit(f"FAIL: injected {label} was accepted by the validator")
        # Names are emitted as identifiers, so the emitter-side guard must
        # refuse them even without validation. Other fields are emitted only
        # as escaped string literals.
        if label not in ("signal name", "signal name newline", "exit name"):
            continue
        try:
            for emit in (gen.emit_rust_signals, gen.emit_go_signals):
                emit(gen.load_pin(), s)
            for emit in (gen.emit_rust_exit_codes, gen.emit_go_exit_codes):
                emit(gen.load_pin(), e)
        except (gen.CatalogError, KeyError, TypeError):
            continue
        raise SystemExit(f"FAIL: injected {label} was emitted")

    # PIN: every field is format-checked and the digest must match MANIFEST.
    real_src = gen.SRC
    pin_text = (real_src / "PIN").read_text(encoding="utf-8")
    bad_pins = {
        "ref": pin_text.replace("crucible_ref v0.2.17", "crucible_ref EVIL"),
        "repository": pin_text.replace(
            "https://github.com/3leaps/crucible", "https://evil.example"
        ),
        "commit": re.sub(
            r"crucible_commit [0-9a-f]{40}", "crucible_commit 0000", pin_text
        ),
        "digest": re.sub(
            r"manifest_digest sha256:[0-9a-f]{64}",
            "manifest_digest sha256:" + "0" * 64,
            pin_text,
        ),
    }
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp) / "export"
        shutil.copytree(real_src, work)
        gen.SRC = work
        try:
            for label, text in bad_pins.items():
                (work / "PIN").write_text(text, encoding="utf-8")
                try:
                    gen.load_pin()
                except gen.CatalogError:
                    continue
                raise SystemExit(f"FAIL: PIN with bad {label} accepted")
        finally:
            gen.SRC = real_src

    # Tree shape: nested MANIFEST.json/PIN, symlinks, and FIFOs are refused.
    verify = ROOT / "scripts/process-catalog-verify.py"
    shapes = {
        "nested MANIFEST.json": lambda w: (w / "rejects/MANIFEST.json").write_text(
            "{}"
        ),
        "nested PIN": lambda w: (w / "vectors/PIN").write_text("x"),
        "empty directory": lambda w: (w / "vectors/evil.json").mkdir(),
        "symlinked artifact": lambda w: (
            shutil.copy(w / "signals.data.json", w.parent / "copy.json"),
            (w / "signals.data.json").unlink(),
            (w / "signals.data.json").symlink_to(w.parent / "copy.json"),
        ),
        "dangling symlink": lambda w: (w / "extra").symlink_to(w.parent / "nope"),
        "directory symlink": lambda w: (w / "linkdir").symlink_to(w.parent),
        "fifo": lambda w: os.mkfifo(w / "pipe"),
    }
    if os.name == "nt":
        # Symlinks need privilege and FIFOs do not exist on Windows; the
        # Linux and macOS runs of this test cover those shapes.
        shapes = {k: v for k, v in shapes.items() if k.startswith("nested")}
    for label, mutate in shapes.items():
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp) / "export"
            shutil.copytree(real_src, work)
            args = [sys.executable, "-I", "-B", str(verify), str(work)]
            args += ["contract:process-catalog/v0", "0.1.0"]
            if subprocess.run(args, capture_output=True).returncode != 0:
                raise SystemExit("FAIL: verifier rejects an unmodified copy")
            mutate(work)
            if subprocess.run(args, capture_output=True).returncode == 0:
                raise SystemExit(f"FAIL: verifier accepted {label}")


NON_DATA = {
    "manifest_digest_mismatch": check_manifest_controls,
    "manifest_provenance_drift": check_manifest_controls,
    "unknown_vector_field": check_manifest_controls,
}


def main() -> int:
    # The unmutated export must pass.
    gen.validate_exit_codes(copy.deepcopy(EC), gen.validate_signals(copy.deepcopy(SIG)))
    rejects = sorted((SRC / "rejects").glob("*.json"))
    if not rejects:
        raise SystemExit("FAIL: no reject fixtures found")
    seen = set()
    for path in rejects:
        mutation = json.loads(path.read_text(encoding="utf-8"))["mutation"]
        if mutation in DATA_MUTATIONS:
            expect_refused(mutation)
        elif mutation in NON_DATA:
            NON_DATA[mutation]()
        else:
            raise SystemExit(
                f"FAIL: unclassified reject {path.name} (mutation {mutation})"
            )
        seen.add(mutation)
    unused = set(DATA_MUTATIONS) - seen
    if unused:
        raise SystemExit(f"FAIL: mutations with no crucible reject: {sorted(unused)}")
    check_local_controls()
    print(
        f"[ok] process-catalog validator refuses all {len(rejects)} crucible reject mutations"
        f", {len(INJECTIONS)} identifier injections, and {len(SCHEMA_VIOLATIONS)}"
        " schema/semantic violations; PIN and tree-shape controls hold"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
