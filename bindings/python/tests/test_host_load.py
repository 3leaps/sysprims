# SPDX-License-Identifier: MIT OR Apache-2.0
from __future__ import annotations

import json
import os
from pathlib import Path
import unittest

import sysprims

HOST_LOAD_SCHEMA_ID = (
    "https://schemas.3leaps.dev/sysprims/process/v1.0.0/host-load-snapshot.schema.json"
)


def _host_load_vectors_path() -> Path:
    override = os.environ.get("HOST_LOAD_CONFORMANCE_VECTORS")
    if override:
        return Path(override)
    proc_override = os.environ.get("PROC_CONFORMANCE_VECTORS")
    if proc_override:
        return Path(proc_override).resolve().parent / "host-load-v1.json"
    return (
        Path(__file__).resolve().parents[3]
        / "testdata"
        / "conformance"
        / "proc"
        / "host-load-v1.json"
    )


class HostLoadSnapshotTests(unittest.TestCase):
    def test_live_host_load_snapshot_and_roundtrip(self) -> None:
        snap = sysprims.host_load()
        self.assertEqual(snap["schema_id"], HOST_LOAD_SCHEMA_ID)
        self.assertEqual(snap["platform"], sysprims.platform())
        self.assertIsInstance(snap["timestamp"], str)
        self.assertIsInstance(snap["warnings"], list)

        logical_cpus = snap["cpu"]["logical_cpus"]
        self.assertIsNotNone(logical_cpus)
        self.assertGreaterEqual(logical_cpus, 1)

        total_bytes = snap["memory"]["total_bytes"]
        self.assertIsInstance(total_bytes, str)
        self.assertGreater(int(total_bytes), 0)

        if snap["platform"] == "macos":
            self.assertIsNone(snap["memory"]["available_bytes"])
            self.assertIsNone(snap["memory"]["available_basis"])
            self.assertIsNone(snap["cgroup"])
        elif snap["platform"] == "windows":
            self.assertIsNone(snap["cpu"]["load_avg"])
            self.assertIsNone(snap["cgroup"])

        roundtripped = sysprims.parse_host_load_snapshot(json.dumps(snap))
        self.assertEqual(roundtripped, snap)

    def test_conformance_corpus_roundtrip_and_wire_rejections(self) -> None:
        vectors_path = _host_load_vectors_path()
        self.assertTrue(
            vectors_path.is_file(),
            f"missing host-load conformance corpus: {vectors_path}",
        )
        corpus = json.loads(vectors_path.read_text(encoding="utf-8"))
        self.assertEqual(corpus["schema_id"], HOST_LOAD_SCHEMA_ID)

        for case in corpus["collector_vectors"]:
            expected = case.get("expected_snapshot")
            if expected is None:
                continue
            parsed = sysprims.parse_host_load_snapshot(json.dumps(expected))
            self.assertEqual(parsed, expected, case["id"])

        for case in corpus["wire_rejection_vectors"]:
            with self.assertRaises(sysprims.SysprimsError, msg=case["id"]) as ctx:
                sysprims.parse_host_load_snapshot(json.dumps(case["payload"]))
            self.assertEqual(
                ctx.exception.code,
                sysprims.SysprimsErrorCode.INVALID_ARGUMENT,
                case["id"],
            )

        for case in corpus.get("raw_wire_rejection_vectors", ()):
            with self.assertRaises(sysprims.SysprimsError, msg=case["id"]) as ctx:
                sysprims.parse_host_load_snapshot(case["raw_json"])
            self.assertEqual(
                ctx.exception.code,
                sysprims.SysprimsErrorCode.INVALID_ARGUMENT,
                case["id"],
            )

    def test_parse_host_load_snapshot_rejects_non_string(self) -> None:
        with self.assertRaises(sysprims.SysprimsError) as ctx:
            sysprims.parse_host_load_snapshot(123)  # type: ignore[arg-type]
        self.assertEqual(
            ctx.exception.code, sysprims.SysprimsErrorCode.INVALID_ARGUMENT
        )


if __name__ == "__main__":
    unittest.main()
