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
    print(
        f"[ok] process-catalog validator refuses all {len(rejects)} crucible reject mutations"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
