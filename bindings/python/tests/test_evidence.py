# SPDX-License-Identifier: MIT OR Apache-2.0
"""Conformance and live observation tests for sysprims Python evidence bindings."""

from __future__ import annotations

import copy
import json
import os
import pathlib
import sys
import unittest

import sysprims

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
EVIDENCE_CORPUS_DIR = (
    REPO_ROOT / "crates" / "sysprims-evidence" / "tests" / "identity-evidence-v0"
)
PARITY_CASES_PATH = (
    REPO_ROOT / "crates" / "sysprims-evidence" / "tests" / "parity-cases.json"
)
REQUEST_CORPUS_DIR = (
    REPO_ROOT
    / "crates"
    / "sysprims-evidence"
    / "tests"
    / "identity-evidence-request-v0"
)


def _decode_hex_opt(value: object) -> bytes | None:
    if not isinstance(value, str) or not value or len(value) % 2 != 0:
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


class EvidenceRequestConformanceTests(unittest.TestCase):
    def test_constants_and_fresh_value_tokens(self) -> None:
        self.assertEqual(sysprims.IDENTITY_EVIDENCE_CONTRACT, "identity-evidence/v0")
        self.assertEqual(
            sysprims.IDENTITY_EVIDENCE_REQUEST_CONTRACT, "identity-evidence-request/v0"
        )
        self.assertEqual(
            sysprims.IDENTITY_EVIDENCE_REQUEST_PROFILE_ID,
            "urn:3leaps:identity-evidence-request:v0",
        )
        self.assertEqual(sysprims.MAX_REPORT_BYTES, 262_144)
        self.assertEqual(sysprims.MAX_REQUEST_BYTES, 327_680)
        self.assertEqual(sysprims.MAX_JSON_DEPTH, 16)
        self.assertEqual(sysprims.MAX_REQUEST_JSON_DEPTH, 18)

        self.assertTrue(
            sysprims.is_valid_fresh_value_token(
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
            )
        )
        self.assertTrue(sysprims.is_valid_fresh_value_token("AAECAwQFBgcICQoLDA0ODw"))
        self.assertFalse(sysprims.is_valid_fresh_value_token("AAECAwQFBgcICQoLDA0ODx"))
        self.assertFalse(
            sysprims.is_valid_fresh_value_token("AAECAwQFBgcICQoLDA0ODw==")
        )
        self.assertFalse(sysprims.is_valid_fresh_value_token("too-short"))

    def test_examples_and_derivation_vectors(self) -> None:
        vectors = json.loads(
            (REQUEST_CORPUS_DIR / "vectors.json").read_text(encoding="utf-8")
        )
        for ex_name in (
            "declared-host-not-possible-key.json",
            "observed-host-deferred-key.json",
            "observed-host-present-key-shape.json",
        ):
            raw = (REQUEST_CORPUS_DIR / "examples" / ex_name).read_bytes()
            wire = sysprims.admit_request_bytes(raw)
            sysprims.validate_request_shape(wire.value)
            self.assertTrue(wire.digest.startswith("sha256:"))

        deriv = vectors["derivation_vectors"]
        pk_vec = deriv["public_key_digest"]
        got_pk = sysprims.compute_public_key_digest(
            pk_vec["representation_profile_id"],
            bytes.fromhex(pk_vec["canonical_pubkey_hex"]),
        )
        self.assertEqual(got_pk, pk_vec["expected_digest"])
        self.assertNotEqual(got_pk, pk_vec["forbidden_bare_sha256"])

        tr_vec = deriv["present_request_transcript"]
        present_req = json.loads(
            (REQUEST_CORPUS_DIR / tr_vec["request_example"]).read_text(encoding="utf-8")
        )
        req_digest = sysprims.compute_request_digest(present_req)
        self.assertEqual(req_digest, tr_vec["expected_request_digest"])
        transcript = sysprims.build_possession_proof_transcript(present_req)
        self.assertEqual(
            transcript.canonical_bytes.decode("utf-8"),
            tr_vec["expected_transcript_jcs"],
        )
        self.assertEqual(transcript.digest, tr_vec["expected_transcript_digest"])

    def test_all_62_crucible_admission_vectors(self) -> None:
        vectors = json.loads(
            (REQUEST_CORPUS_DIR / "vectors.json").read_text(encoding="utf-8")
        )
        admission = vectors["admission_vectors"]
        self.assertEqual(len(admission), 62)

        for case in admission:
            case_id = case["id"]
            expected = case["expected"]
            req = case["request"]
            c = case["context"]

            def _make_verifier(outcome: str):
                def _verify(
                    _s: object, _k: object, _pk: bytes, _tr: bytes, _sig: bytes
                ) -> str:
                    return outcome

                return _verify

            def _make_claim(outcome: str):
                def _claim(*_args: object) -> str:
                    return outcome

                return _claim

            verifier_map = {"ok": "valid", "invalid": "invalid", "error": "unavailable"}
            vs = c.get("verifier_state")
            verifier = _make_verifier(verifier_map[vs]) if vs in verifier_map else None

            replay_map = {
                "claimed": "claimed",
                "duplicate_fresh_value": "fresh_value_replayed",
                "duplicate_request_id": "request_id_replayed",
                "unavailable": "unavailable",
                "uncertain": "unavailable",
            }
            rs = c.get("replay_status")
            replay_store = _make_claim(replay_map[rs]) if rs in replay_map else None

            crypto_status = (
                "selected"
                if case.get("use_synthetic_selected_profile")
                else "not-selected"
            )
            ctx: dict[str, object] = {
                "expected_audience": c["expected_audience"],
                "expected_issuer": c["expected_issuer"],
                "issued_fresh_values": c.get("issued_fresh_values", []),
                "now_utc": c["now"],
                "profile_methods": c.get("profile_methods", {}),
                "input_reports": c.get("input_reports", {}),
                "crypto_profile_status": crypto_status,
                "accepted_suites": c.get("accepted_suites", []),
                "accepted_key_representations": c.get(
                    "accepted_key_representations", []
                ),
                "verifier": verifier,
                "supplied_public_key": _decode_hex_opt(c.get("supplied_pubkey_hex")),
                "supplied_signature": _decode_hex_opt(c.get("supplied_sig_hex")),
                "replay_store": replay_store,
            }

            if expected == "admit":
                receipt = sysprims.admit_identity_evidence_request_value(req, ctx)
                self.assertTrue(receipt.envelope_digest.startswith("sha256:"), case_id)
                self.assertTrue(receipt.request_digest.startswith("sha256:"), case_id)
            else:
                with self.assertRaises(sysprims.EvidenceError, msg=case_id) as err_ctx:
                    sysprims.admit_identity_evidence_request_value(req, ctx)
                self.assertEqual(err_ctx.exception.code, expected, case_id)

    def test_builder_in_memory_replay_and_callback_isolation(self) -> None:
        example = json.loads(
            (
                REQUEST_CORPUS_DIR / "examples" / "observed-host-deferred-key.json"
            ).read_text(encoding="utf-8")
        )
        built = sysprims.build_identity_evidence_request(
            {
                "request_id": example["request_id"],
                "created_at": example["created_at"],
                "audience": example["audience"],
                "fresh_value": example["fresh_value"],
                "report": example["evidence"]["report"],
                "tool": example["tool"],
                "session_key_mode": "deferred",
            }
        )
        store = sysprims.InMemoryReplayStore()
        base_ctx: dict[str, object] = {
            "expected_audience": example["audience"],
            "expected_issuer": example["fresh_value"]["issuer"],
            "issued_fresh_values": [
                {
                    "fresh_value": example["fresh_value"],
                    "audience": example["audience"],
                }
            ],
            "now_utc": "2026-11-30T12:00:15Z",
            "profile_methods": {
                "urn:3leaps:identity-evidence:host-identifier:v0@sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076": "os-observation"
            },
            "crypto_profile_status": "not-selected",
            "replay_store": store,
        }

        # Failed admission (wrong audience) must NOT consume replay store keys.
        bad_ctx = dict(base_ctx)
        bad_ctx["expected_audience"] = {
            "namespace": "example.test/issuers",
            "value": "other",
        }
        with self.assertRaises(sysprims.EvidenceError) as bad_err:
            sysprims.admit_identity_evidence_request(built.canonical_bytes, bad_ctx)
        self.assertEqual(bad_err.exception.code, "request-audience-mismatch")

        # First valid admission succeeds; second replays.
        admitted = sysprims.admit_identity_evidence_request(
            built.canonical_bytes, base_ctx
        )
        self.assertEqual(admitted.envelope_digest, built.digest)
        self.assertEqual(admitted.session_key_mode, "deferred")
        with self.assertRaises(sysprims.EvidenceError) as rep_err:
            sysprims.admit_identity_evidence_request(built.canonical_bytes, base_ctx)
        self.assertEqual(rep_err.exception.code, "request-fresh-value-replayed")

        # Custom replay callback throwing an exception fails closed.
        def broken_claim(*_args: object) -> str:
            raise RuntimeError("boom")

        broken_ctx = dict(base_ctx)
        broken_ctx["replay_store"] = broken_claim
        with self.assertRaises(sysprims.EvidenceError) as cb_err:
            sysprims.admit_identity_evidence_request(built.canonical_bytes, broken_ctx)
        self.assertEqual(cb_err.exception.code, "request-replay-store-unavailable")

        # Verifier callback receives owned bytes copies and exception fails closed.
        vectors = json.loads(
            (REQUEST_CORPUS_DIR / "vectors.json").read_text(encoding="utf-8")
        )
        present_vec = next(
            v
            for v in vectors["admission_vectors"]
            if v["id"] == "admit-present-key-suite-enabled"
        )
        seen_types: list[tuple[type, type, type]] = []

        def inspecting_verifier(
            suite: dict[str, str],
            key_rep: dict[str, str],
            pk: bytes,
            transcript: bytes,
            sig: bytes,
        ) -> str:
            self.assertIn("id", suite)
            self.assertIn("id", key_rep)
            seen_types.append((type(pk), type(transcript), type(sig)))
            return "valid"

        present_c = present_vec["context"]
        present_ctx: dict[str, object] = {
            "expected_audience": present_c["expected_audience"],
            "expected_issuer": present_c["expected_issuer"],
            "issued_fresh_values": present_c["issued_fresh_values"],
            "now_utc": present_c["now"],
            "profile_methods": present_c["profile_methods"],
            "crypto_profile_status": "selected",
            "accepted_suites": present_c["accepted_suites"],
            "accepted_key_representations": present_c["accepted_key_representations"],
            "verifier": inspecting_verifier,
            "supplied_public_key": bytes.fromhex(present_c["supplied_pubkey_hex"]),
            "supplied_signature": bytes.fromhex(present_c["supplied_sig_hex"]),
            "replay_store": sysprims.InMemoryReplayStore(),
        }
        admitted_present = sysprims.admit_identity_evidence_request_value(
            present_vec["request"], present_ctx
        )
        self.assertEqual(admitted_present.session_key_mode, "present")
        self.assertEqual(seen_types, [(bytes, bytes, bytes)])

        def throwing_verifier(*_args: object) -> str:
            raise ValueError("verifier exploded")

        throwing_ctx = dict(present_ctx)
        throwing_ctx["verifier"] = throwing_verifier
        throwing_ctx["replay_store"] = sysprims.InMemoryReplayStore()
        with self.assertRaises(sysprims.EvidenceError) as v_err:
            sysprims.admit_identity_evidence_request_value(
                present_vec["request"], throwing_ctx
            )
        self.assertEqual(v_err.exception.code, "proof-verifier-unavailable")

    def test_wire_boundaries_and_large_html_chars(self) -> None:
        # Invalid UTF-8 refused.
        with self.assertRaises(sysprims.EvidenceError) as err:
            sysprims.admit_request_bytes(b"\xff\xfe")
        self.assertEqual(err.exception.code, "request-wire-invalid")

        # Oversized outer wire refused.
        with self.assertRaises(sysprims.EvidenceError) as err2:
            sysprims.admit_request_bytes(b" " * (sysprims.MAX_REQUEST_BYTES + 1))
        self.assertEqual(err2.exception.code, "request-wire-invalid")

        # Lone surrogates in strings and mappings fail closed with normative codes.
        with self.assertRaises(sysprims.EvidenceError) as ls_req:
            sysprims.admit_request_bytes('{"request_id":"bad\ud800"}')
        self.assertEqual(ls_req.exception.code, "request-wire-invalid")
        with self.assertRaises(sysprims.EvidenceError) as ls_rep:
            sysprims.admit_report_bytes('{"report_id":"bad\ud800"}')
        self.assertEqual(ls_rep.exception.code, "lone_surrogate")

        # Value APIs reject raw JSON strings (preventing duplicate-key or size-cap bypass).
        raw_dup = (
            (REQUEST_CORPUS_DIR / "examples" / "observed-host-deferred-key.json")
            .read_text(encoding="utf-8")
            .rstrip()
        )
        dup_str = raw_dup[:-1] + ',"request_id":"dup"}'
        with self.assertRaises(sysprims.EvidenceError) as dup_wire:
            sysprims.admit_request_bytes(dup_str)
        self.assertEqual(dup_wire.exception.code, "request-wire-invalid")
        with self.assertRaises(TypeError):
            sysprims.validate_request_shape(dup_str)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sysprims.compute_request_digest(dup_str)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sysprims.build_possession_proof_transcript(dup_str)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sysprims.admit_identity_evidence_request_value(
                dup_str,  # type: ignore[arg-type]
                {
                    "expected_audience": {
                        "namespace": "example.test/issuers",
                        "value": "issuer-alpha",
                    },
                    "expected_issuer": {
                        "namespace": "example.test/issuers",
                        "value": "issuer-alpha",
                    },
                    "now_utc": "2026-11-30T12:00:15Z",
                    "replay_store": sysprims.InMemoryReplayStore(),
                },
            )
        with self.assertRaises(sysprims.EvidenceError) as ls_dict:
            sysprims.validate_request_shape({"request_id": "bad\ud800"})
        self.assertEqual(ls_dict.exception.code, "request-wire-invalid")

        # Direct native extension also refuses bool PID.
        from sysprims import _sysprims as _native

        with self.assertRaises(_native.RawEvidenceError):
            _native.evidence_collect_process_identifier(True)

        # Large valid request with HTML chars (<, >, &) within both limits builds and admits.
        example = json.loads(
            (
                REQUEST_CORPUS_DIR / "examples" / "observed-host-deferred-key.json"
            ).read_text(encoding="utf-8")
        )
        label = "collector<a&b>" * 36
        base_ev = example["evidence"]["report"]["evidence"][0]
        report = copy.deepcopy(example["evidence"]["report"])
        report["evidence"] = [
            {**base_ev, "id": f"ev-host-{i:04d}", "source": label, "collector": label}
            for i in range(166)
        ]
        built = sysprims.build_identity_evidence_request(
            {
                "request_id": example["request_id"],
                "created_at": example["created_at"],
                "audience": example["audience"],
                "fresh_value": example["fresh_value"],
                "report": report,
                "tool": example["tool"],
                "session_key_mode": "deferred",
            }
        )
        self.assertGreater(len(built.canonical_bytes), 200_000)
        self.assertLessEqual(len(built.canonical_bytes), sysprims.MAX_REQUEST_BYTES)
        ctx: dict[str, object] = {
            "expected_audience": example["audience"],
            "expected_issuer": example["fresh_value"]["issuer"],
            "issued_fresh_values": [
                {"fresh_value": example["fresh_value"], "audience": example["audience"]}
            ],
            "now_utc": "2026-11-30T12:00:15Z",
            "profile_methods": {
                "urn:3leaps:identity-evidence:host-identifier:v0@sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076": "os-observation"
            },
            "crypto_profile_status": "not-selected",
            "replay_store": sysprims.InMemoryReplayStore(),
        }
        admitted = sysprims.admit_identity_evidence_request(built.canonical_bytes, ctx)
        self.assertEqual(admitted.envelope_digest, built.digest)

        # Profile IDs containing '@' resolve cleanly via final-'@' splitting.
        at_profile_id = "urn:example.test:host-observation@v0"
        at_profile_rev = (
            "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076"
        )
        at_report = copy.deepcopy(example["evidence"]["report"])
        at_report["evidence"][0]["format_profile"] = {
            "id": at_profile_id,
            "revision": at_profile_rev,
        }
        at_built = sysprims.build_identity_evidence_request(
            {
                "request_id": "req-at-profile-001",
                "created_at": example["created_at"],
                "audience": example["audience"],
                "fresh_value": example["fresh_value"],
                "report": at_report,
                "tool": example["tool"],
                "session_key_mode": "deferred",
            }
        )
        at_ctx = dict(ctx)
        at_ctx["profile_methods"] = {
            f"{at_profile_id}@{at_profile_rev}": "os-observation"
        }
        at_ctx["replay_store"] = sysprims.InMemoryReplayStore()
        at_admitted = sysprims.admit_identity_evidence_request(
            at_built.canonical_bytes, at_ctx
        )
        self.assertEqual(at_admitted.envelope_digest, at_built.digest)

    def test_portable_report_admission_and_live_observation(self) -> None:
        raw_report = (
            EVIDENCE_CORPUS_DIR / "examples" / "observation-only-installation.json"
        ).read_bytes()
        wire = sysprims.admit_report_bytes(raw_report)
        self.assertTrue(wire.digest.startswith("sha256:"))
        validated = sysprims.admit_and_validate_report(raw_report)
        self.assertEqual(validated.digest, wire.digest)

        side = {
            "method": "os-observation",
            "format_profile": "urn:3leaps:identity-evidence:host-identifier:v0",
            "namespace": "example.test/hosts",
            "derivation_id": "urn:3leaps:identity-evidence:host-composite:v0",
            "derivation_revision": "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076",
            "value": "sha256:" + "a" * 64,
            "sources": ["machine-id"],
            "stability": "installation",
            "clone_behavior": "copyable",
            "boot_id": "sha256:" + "b" * 64,
            "status": "observed",
        }
        no_policy = sysprims.compare_host_identifiers(side, side)
        self.assertEqual(no_policy["outcome"], "insufficient")
        self.assertEqual(no_policy["code"], "missing-policy")
        host_policy = {
            "allowed_clone_behaviors": ["copyable"],
            "require_established_stability": True,
        }
        same_host = sysprims.compare_host_identifiers(side, side, policy=host_policy)
        self.assertEqual(same_host["outcome"], "match")
        diff_side = dict(side, value="sha256:" + "c" * 64)
        diff_host = sysprims.compare_host_identifiers(
            side, diff_side, policy=host_policy
        )
        self.assertEqual(diff_host["outcome"], "mismatch")

        host = sysprims.collect_host_identifier()
        self.assertTrue(host.report_digest.startswith("sha256:"))
        self.assertTrue(host.payload_digest.startswith("sha256:"))
        self.assertEqual(host.report["contract"], "identity-evidence/v0")
        self.assertEqual(host.report["assessments"], [])

        if sys.platform == "win32":
            # Windows collector is intentionally unqualified and returns a clean refusal.
            with self.assertRaises(sysprims.EvidenceError):
                sysprims.collect_process_identifier(os.getpid())
        else:
            overmounted = _linux_proc_sys_kernel_is_overmounted()
            fixture_host_scope = {
                "identifier_ref": "id-host-local",
                "namespace": "urn:3leaps:identity-evidence:host-scope:test-fixture:v0",
                "value": "qualification-fixture-host",
                "derivation": {
                    "id": "urn:3leaps:identity-evidence:derivation:caller-supplied-host-scope:v0",
                    "revision": "sha256:" + "0" * 64,
                },
                "stability": "boot",
                "clone_behavior": "regenerated",
            }
            if host.composite is None:
                if sys.platform.startswith("linux"):
                    # Minimal Linux containers without /etc/machine-id must fail closed on
                    # live process-identifier collection, while explicit host_scope observation
                    # remains supported.
                    with self.assertRaises(sysprims.EvidenceError) as ctx:
                        sysprims.collect_process_identifier(os.getpid())
                    self.assertEqual(ctx.exception.code, "contract-violation")
                    self.assertIn("host-scope-unavailable", str(ctx.exception))
                    host_scope = fixture_host_scope
                else:
                    self.fail(
                        "expected established host composite on non-Linux Unix host"
                    )
            elif overmounted:
                # Unprivileged OCI containers that have /etc/machine-id (e.g. manylinux2014)
                # establish host.composite but bind-mount /proc/sys over /proc, so live
                # process-identifier collection must fail closed on procfs confinement.
                with self.assertRaises(sysprims.EvidenceError) as ctx:
                    sysprims.collect_process_identifier(os.getpid())
                self.assertEqual(ctx.exception.code, "observation-failed")
                self.assertIn("procfs-confinement-violation", str(ctx.exception))
                host_scope = fixture_host_scope
            else:
                proc = sysprims.collect_process_identifier(os.getpid())
                self.assertTrue(proc.report_digest.startswith("sha256:"))
                self.assertEqual(len(proc.uuid_v8), 36)
                host_scope = proc.host_scope

            if overmounted:
                # Unprivileged OCI containers bind-mount /proc/sys over /proc, which must
                # refuse closed under Class B openat2(RESOLVE_NO_XDEV) confinement.
                with self.assertRaises(sysprims.EvidenceError) as ctx:
                    sysprims.observe_process(os.getpid(), host_scope)
                self.assertEqual(ctx.exception.code, "procfs-confinement-violation")
            else:
                obs = sysprims.observe_process(os.getpid(), host_scope)
                rep = sysprims.build_observation_report(obs)
                self.assertTrue(rep.digest.startswith("sha256:"))
                self.assertEqual(rep.value["contract"], "identity-evidence/v0")
                verdict = sysprims.compare_native_observations(
                    obs,
                    obs,
                    {
                        "baseline_host_scope_trusted": True,
                        "candidate_host_scope_trusted": True,
                        "require_live": True,
                        "required_context_facts": [],
                        "detect_observed_context_drift": False,
                    },
                )
                self.assertEqual(verdict, "match")

    def test_identity_evidence_v0_wire_admission_vectors(self) -> None:
        wire_doc = json.loads(
            (EVIDENCE_CORPUS_DIR / "vectors" / "wire-admission.json").read_text(
                encoding="utf-8"
            )
        )
        parity = json.loads(PARITY_CASES_PATH.read_text(encoding="utf-8"))
        cases = list(wire_doc["cases"]) + list(parity["extra_wire_cases"])
        self.assertGreaterEqual(len(cases), 29)
        for case in cases:
            cid = case["id"]
            raw = _materialize_wire_case(case)
            expected = case["expected"]
            with self.subTest(case=cid):
                if expected == "accept":
                    admitted = sysprims.admit_report_bytes(raw)
                    self.assertTrue(admitted.digest.startswith("sha256:"))
                    if "canonical" in case:
                        self.assertEqual(
                            admitted.canonical_bytes.decode("utf-8"),
                            case["canonical"],
                        )
                else:
                    with self.assertRaises(sysprims.EvidenceError) as ctx:
                        sysprims.admit_report_bytes(raw)
                    self.assertEqual(ctx.exception.code, expected)

    def test_identity_evidence_v0_examples_and_report_validation_vectors(self) -> None:
        example_paths = sorted((EVIDENCE_CORPUS_DIR / "examples").glob("*.json"))
        self.assertGreaterEqual(len(example_paths), 14)
        report_inputs: dict[str, object] = {}
        raw_by_path: list[tuple[pathlib.Path, bytes, str]] = []
        for path in example_paths:
            raw = path.read_bytes()
            admitted = sysprims.admit_report_bytes(raw)
            report_inputs[admitted.value["report_id"]] = admitted.value
            raw_by_path.append((path, raw, admitted.digest))
        for path, raw, wire_digest in raw_by_path:
            with self.subTest(example=path.name):
                validated = sysprims.admit_and_validate_report(
                    raw, input_reports=report_inputs
                )
                self.assertEqual(validated.digest, wire_digest)

        parity = json.loads(PARITY_CASES_PATH.read_text(encoding="utf-8"))
        shape_cases = parity["report_shape_cases"]
        self.assertGreaterEqual(len(shape_cases), 25)
        for case in shape_cases:
            cid = case["id"]
            raw = json.dumps(case["report"], ensure_ascii=False).encode("utf-8")
            with self.subTest(shape_case=cid):
                with self.assertRaises(sysprims.EvidenceError) as ctx:
                    sysprims.admit_and_validate_report(raw)
                self.assertEqual(ctx.exception.code, case["expected"])

        semantic_cases = parity["report_semantic_cases"]
        self.assertGreaterEqual(len(semantic_cases), 54)
        for case in semantic_cases:
            cid = case["id"]
            raw = json.dumps(case["report"], ensure_ascii=False).encode("utf-8")
            inputs = case.get("inputs") or {}
            expected = case["expected"]
            with self.subTest(semantic_case=cid):
                if case.get("skip_shape_assert"):
                    with self.assertRaises(sysprims.EvidenceError):
                        sysprims.admit_and_validate_report(raw, input_reports=inputs)
                elif expected == "accept":
                    admitted = sysprims.admit_and_validate_report(
                        raw, input_reports=inputs
                    )
                    self.assertTrue(admitted.digest.startswith("sha256:"))
                else:
                    with self.assertRaises(sysprims.EvidenceError) as ctx:
                        sysprims.admit_and_validate_report(raw, input_reports=inputs)
                    self.assertEqual(ctx.exception.code, expected)

        dag_cases = parity["provenance_dag_cases"]
        self.assertGreaterEqual(len(dag_cases), 3)
        for case in dag_cases:
            cid = case["id"]
            raw = json.dumps(case["report"], ensure_ascii=False).encode("utf-8")
            inputs = case.get("inputs") or {}
            expected = case["expected"]
            with self.subTest(dag_case=cid):
                if expected == "accept":
                    admitted = sysprims.admit_and_validate_report(
                        raw, input_reports=inputs
                    )
                    self.assertTrue(admitted.digest.startswith("sha256:"))
                elif cid == "cycle-reject":
                    # A synthetic SHA-256 cycle cannot have self-consistent digests; full
                    # admit_and_validate_report checks digest binding before DAG traversal.
                    with self.assertRaises(sysprims.EvidenceError) as ctx:
                        sysprims.admit_and_validate_report(raw, input_reports=inputs)
                    self.assertEqual(ctx.exception.code, "input-report-digest-mismatch")
                else:
                    with self.assertRaises(sysprims.EvidenceError) as ctx:
                        sysprims.admit_and_validate_report(raw, input_reports=inputs)
                    self.assertEqual(ctx.exception.code, expected)

    def test_identity_evidence_v0_host_comparison_vectors(self) -> None:
        doc = json.loads(
            (
                EVIDENCE_CORPUS_DIR
                / "profiles"
                / "host-identifier"
                / "comparison-cases.json"
            ).read_text(encoding="utf-8")
        )
        cases = doc["cases"]
        self.assertGreaterEqual(len(cases), 11)
        for case in cases:
            cid = case["id"]
            with self.subTest(host_case=cid):
                verdict = sysprims.compare_host_identifiers(
                    case["baseline"],
                    case["candidate"],
                    policy=case["policy"],
                )
                self.assertEqual(verdict["outcome"], case["expected_outcome"])
                self.assertEqual(verdict["code"], case["expected_code"])

    def test_identity_evidence_v0_native_observation_comparison_vectors(self) -> None:
        parity = json.loads(PARITY_CASES_PATH.read_text(encoding="utf-8"))
        cases = parity["observation_compare_cases"]
        self.assertGreaterEqual(len(cases), 58)
        for case in cases:
            cid = case["id"]
            with self.subTest(obs_compare_case=cid):
                if case["policy"] is None:
                    with self.assertRaises(TypeError):
                        sysprims.compare_native_observations(
                            case["baseline"],
                            case["candidate"],
                            case["policy"],
                        )
                else:
                    verdict = sysprims.compare_native_observations(
                        case["baseline"],
                        case["candidate"],
                        case["policy"],
                    )
                    self.assertEqual(verdict, case["expected"])


def _materialize_wire_case(case: dict[str, object]) -> bytes:
    kind = case["kind"]
    if kind == "raw":
        return str(case["raw"]).encode("utf-8")
    if kind == "hex":
        return bytes.fromhex(str(case["hex"]))
    if kind == "padded-object":
        total = int(case["bytes"])
        return b"{" + (b" " * (total - 2)) + b"}"
    if kind == "nested-array":
        depth = int(case["depth"])
        return (("[" * depth) + "0" + ("]" * depth)).encode("ascii")
    if kind == "number-array":
        count = int(case["count"])
        return ("[" + ",".join(["1e20"] * count) + "]").encode("ascii")
    raise AssertionError(f"unknown wire case kind: {kind!r}")


def _linux_proc_sys_kernel_is_overmounted() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    overmounted = {
        "/proc/sys",
        "/proc/sys/kernel",
        "/proc/sys/kernel/random",
        "/proc/sys/kernel/random/boot_id",
        "/proc/sys/kernel/overflowuid",
        "/proc/sys/kernel/overflowgid",
    }
    try:
        mountinfo = pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8")
    except OSError:
        return False
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) > 4 and fields[4] in overmounted:
            return True
    return False


if __name__ == "__main__":
    unittest.main()
