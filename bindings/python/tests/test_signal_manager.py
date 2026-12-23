# SPDX-License-Identifier: MIT OR Apache-2.0
"""Conformance and host-lifecycle tests for Python SignalManager."""

from __future__ import annotations

import json
import os
import pathlib
import signal
import sys
import threading
import time
import unittest

import sysprims

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
VECTORS_PATH = (
    REPO_ROOT / "testdata" / "conformance" / "signal-manager" / "reducer.vectors.json"
)


class SignalManagerReducerVectorTests(unittest.TestCase):
    """Replay every shared reducer vector against the Rust-backed PyO3 reducer."""

    def test_shared_reducer_vectors(self) -> None:
        self.assertTrue(
            VECTORS_PATH.is_file(),
            f"missing shared reducer vectors at {VECTORS_PATH}",
        )
        suite = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        vectors = suite["vectors"]
        self.assertGreater(len(vectors), 0)

        for vec in vectors:
            with self.subTest(vector=vec["id"]):
                reducer = sysprims.SignalManagerReducer(vec["policy"])
                for idx, step in enumerate(vec["steps"]):
                    if "error" in step:
                        before = reducer.state()
                        with self.assertRaises(sysprims.SignalManagerError) as ctx:
                            reducer.step(step["event"])
                        self.assertEqual(
                            ctx.exception.reason_code,
                            step["error"],
                            f"vector={vec['id']} step={idx}",
                        )
                        # Contract: error leaves state unchanged.
                        self.assertEqual(
                            reducer.state(),
                            before,
                            f"vector={vec['id']} step={idx} mutated state on error",
                        )
                    else:
                        out = reducer.step(step["event"])
                        self.assertEqual(
                            out["effects"],
                            step["effects"],
                            f"vector={vec['id']} step={idx}",
                        )
                self.assertEqual(
                    reducer.state()["phase"],
                    vec["final_phase"],
                    f"vector={vec['id']} final_phase mismatch",
                )

    def test_policy_validation_errors(self) -> None:
        with self.assertRaises(sysprims.SignalManagerError) as ctx:
            sysprims.SignalManagerReducer({"subscriptions": []})
        self.assertEqual(ctx.exception.reason_code, "empty_subscriptions")

        with self.assertRaises(sysprims.SignalManagerError) as ctx:
            sysprims.SignalManagerReducer({"subscriptions": ["kill"]})
        self.assertEqual(ctx.exception.reason_code, "uncatchable_signal")

        with self.assertRaises(sysprims.SignalManagerError) as ctx:
            sysprims.SignalManagerReducer({"subscriptions": ["nope"]})
        self.assertEqual(ctx.exception.reason_code, "unknown_signal")

        with self.assertRaises(sysprims.SignalManagerError) as ctx:
            sysprims.SignalManagerReducer(
                {
                    "subscriptions": ["term"],
                    "double_tap": {"window_ms": 2000, "exit_code": 130},
                }
            )
        self.assertEqual(ctx.exception.reason_code, "double_tap_without_int")

        dt = sysprims.DoubleTap.from_catalog()
        self.assertEqual(dt.window_ms, 2000)
        self.assertEqual(dt.exit_code, 130)


class SignalManagerHostLifecycleTests(unittest.TestCase):
    """Host-runtime lifecycle, ownership, conflict, and real signal delivery tests."""

    def test_inert_construction_and_sticky_stop_before_start(self) -> None:
        prev_int = signal.getsignal(signal.SIGINT)
        mgr = sysprims.SignalManager()
        self.assertEqual(signal.getsignal(signal.SIGINT), prev_int)

        mgr.stop()
        with self.assertRaises(sysprims.SignalManagerError) as ctx:
            mgr.start()
        self.assertEqual(ctx.exception.reason_code, "stopped")
        # Idempotent close.
        mgr.close()
        mgr.close()

    def test_policy_snapshot_is_detached_and_worker_close_refused(self) -> None:
        prev_term = signal.getsignal(signal.SIGTERM)
        mgr = sysprims.SignalManager()
        # Mutating returned policy dict must not alias internal start() subscriptions.
        snap = mgr.policy()
        snap["subscriptions"].clear()
        self.assertEqual(mgr.policy()["subscriptions"], ["int", "term"])

        try:
            readiness = mgr.start()
            self.assertIn("term", readiness.subscribed + readiness.skipped)

            # Worker close() must refuse when OS handlers are installed, preserving ownership.
            worker_errors: list[Exception] = []

            def worker_close() -> None:
                try:
                    mgr.close()
                except Exception as exc:
                    worker_errors.append(exc)

            t = threading.Thread(target=worker_close)
            t.start()
            t.join(timeout=5.0)
            self.assertEqual(len(worker_errors), 1)
            self.assertIsInstance(worker_errors[0], sysprims.SignalManagerError)
            assert isinstance(worker_errors[0], sysprims.SignalManagerError)
            self.assertEqual(worker_errors[0].reason_code, "main_thread_required")

            # Process ownership is still held until main-thread close() restores handlers.
            mgr2 = sysprims.SignalManager()
            with self.assertRaises(sysprims.SignalManagerError) as ctx:
                mgr2.start()
            self.assertEqual(ctx.exception.reason_code, "already_active")
            mgr2.close()
        finally:
            mgr.close()

        # After main-thread close(), original disposition is restored and a new manager can start.
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)
        mgr3 = sysprims.SignalManager()
        try:
            mgr3.start()
        finally:
            mgr3.close()
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)

    def test_worker_close_and_stop_during_startup_interleaving(self) -> None:
        import sysprims.signal_manager as sm_mod

        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)
        real_signal = sm_mod._py_signal.signal

        first_registered = threading.Event()
        release_start = threading.Event()
        worker_close_errors: list[Exception] = []
        worker_wait_errors: list[Exception] = []
        calls = 0

        def paused_signal(signum: int, handler: object) -> object:
            nonlocal calls
            res = real_signal(signum, handler)  # type: ignore[arg-type]
            calls += 1
            if calls == 1:
                first_registered.set()
                release_start.wait(timeout=5.0)
            return res

        mgr = sysprims.SignalManager()

        def worker() -> None:
            self.assertTrue(first_registered.wait(timeout=5.0))
            try:
                mgr.close()
            except Exception as exc:
                worker_close_errors.append(exc)
            try:
                mgr.wait(timeout=0.05)
            except Exception as exc:
                worker_wait_errors.append(exc)
            # Calling stop() during startup must be honored (sticky rollback).
            mgr.stop()
            release_start.set()

        t = threading.Thread(target=worker)
        t.start()
        try:
            sm_mod._py_signal.signal = paused_signal  # type: ignore[assignment]
            with self.assertRaises(sysprims.SignalManagerError) as ctx:
                mgr.start()
            self.assertEqual(ctx.exception.reason_code, "stopped")
        finally:
            sm_mod._py_signal.signal = real_signal
            release_start.set()
            t.join(timeout=5.0)
            mgr.close()

        self.assertEqual(len(worker_close_errors), 1)
        self.assertIsInstance(worker_close_errors[0], sysprims.SignalManagerError)
        assert isinstance(worker_close_errors[0], sysprims.SignalManagerError)
        self.assertEqual(worker_close_errors[0].reason_code, "main_thread_required")

        self.assertEqual(len(worker_wait_errors), 1)
        self.assertIsInstance(worker_wait_errors[0], sysprims.SignalManagerError)
        assert isinstance(worker_wait_errors[0], sysprims.SignalManagerError)
        self.assertEqual(worker_wait_errors[0].reason_code, "main_thread_required")

        # Rolled back cleanly: dispositions restored and sticky stop prevents restart.
        self.assertEqual(signal.getsignal(signal.SIGINT), prev_int)
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)
        with self.assertRaises(sysprims.SignalManagerError) as ctx2:
            mgr.start()
        self.assertEqual(ctx2.exception.reason_code, "stopped")

    def test_stop_during_failed_startup_stays_sticky(self) -> None:
        if sys.platform == "win32":
            return
        import sysprims.signal_manager as sm_mod

        prev_usr1 = signal.getsignal(signal.SIGUSR1)
        prev_usr2 = signal.getsignal(signal.SIGUSR2)
        real_signal = sm_mod._py_signal.signal
        first_registered = threading.Event()
        release_start = threading.Event()
        calls = 0

        def paused_signal(signum: int, handler: object) -> object:
            nonlocal calls
            res = real_signal(signum, handler)  # type: ignore[arg-type]
            calls += 1
            if calls == 1:
                first_registered.set()
                release_start.wait(timeout=5.0)
            return res

        foreign = lambda _s, _f: None  # noqa: E731
        mgr = sysprims.SignalManager(
            sysprims.SignalManagerPolicy(subscriptions=("usr1", "usr2"))
        )

        def worker() -> None:
            self.assertTrue(first_registered.wait(timeout=5.0))
            mgr.stop()
            release_start.set()

        t = threading.Thread(target=worker)
        t.start()
        try:
            signal.signal(signal.SIGUSR1, signal.SIG_DFL)
            signal.signal(signal.SIGUSR2, foreign)
            sm_mod._py_signal.signal = paused_signal  # type: ignore[assignment]
            with self.assertRaises(sysprims.SignalManagerError) as ctx:
                mgr.start()
            self.assertEqual(ctx.exception.reason_code, "foreign_handler")
        finally:
            sm_mod._py_signal.signal = real_signal
            release_start.set()
            t.join(timeout=5.0)
            signal.signal(signal.SIGUSR1, prev_usr1)
            signal.signal(signal.SIGUSR2, prev_usr2)

        # Even after foreign handler is cleared, the stop during startup remains sticky.
        with self.assertRaises(sysprims.SignalManagerError) as ctx2:
            mgr.start()
        self.assertEqual(ctx2.exception.reason_code, "stopped")
        mgr.close()

    def test_reentrant_main_thread_close_during_start_refuses_and_rolls_back(
        self,
    ) -> None:
        import sysprims.signal_manager as sm_mod

        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)
        real_signal = sm_mod._py_signal.signal
        reentrant_errors: list[Exception] = []
        calls = 0

        mgr = sysprims.SignalManager()

        def reentrant_signal(signum: int, handler: object) -> object:
            nonlocal calls
            res = real_signal(signum, handler)  # type: ignore[arg-type]
            calls += 1
            if calls == 1:
                try:
                    mgr.close()
                except Exception as exc:
                    reentrant_errors.append(exc)
            return res

        try:
            sm_mod._py_signal.signal = reentrant_signal  # type: ignore[assignment]
            with self.assertRaises(sysprims.SignalManagerError) as ctx:
                mgr.start()
            self.assertEqual(ctx.exception.reason_code, "stopped")
        finally:
            sm_mod._py_signal.signal = real_signal
            mgr.close()

        self.assertEqual(len(reentrant_errors), 1)
        self.assertIsInstance(reentrant_errors[0], sysprims.SignalManagerError)
        assert isinstance(reentrant_errors[0], sysprims.SignalManagerError)
        self.assertEqual(reentrant_errors[0].reason_code, "already_active")
        self.assertEqual(signal.getsignal(signal.SIGINT), prev_int)
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)

        # Uncaught propagation of reentrant close() after first swap must also
        # restore the swapped disposition and allow a fresh manager to start.
        mgr2 = sysprims.SignalManager()
        calls2 = 0

        def propagating_signal(signum: int, handler: object) -> object:
            nonlocal calls2
            res = real_signal(signum, handler)  # type: ignore[arg-type]
            calls2 += 1
            if calls2 == 1:
                mgr2.close()  # raises already_active, allowed to propagate
            return res

        try:
            sm_mod._py_signal.signal = propagating_signal  # type: ignore[assignment]
            with self.assertRaises(sysprims.SignalManagerError) as ctx2:
                mgr2.start()
            self.assertEqual(ctx2.exception.reason_code, "already_active")
        finally:
            sm_mod._py_signal.signal = real_signal
            mgr2.close()

        self.assertEqual(signal.getsignal(signal.SIGINT), prev_int)
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)
        with self.assertRaises(sysprims.SignalManagerError) as ctx3:
            mgr2.start()
        self.assertEqual(ctx3.exception.reason_code, "stopped")

        mgr3 = sysprims.SignalManager()
        try:
            mgr3.start()
        finally:
            mgr3.close()
        self.assertEqual(signal.getsignal(signal.SIGINT), prev_int)
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)

    def test_main_thread_required_for_start(self) -> None:
        mgr = sysprims.SignalManager()
        errors: list[Exception] = []

        def worker() -> None:
            try:
                mgr.start()
            except Exception as exc:
                errors.append(exc)

        t = threading.Thread(target=worker)
        t.start()
        t.join(timeout=5.0)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], sysprims.SignalManagerError)
        assert isinstance(errors[0], sysprims.SignalManagerError)
        self.assertEqual(errors[0].reason_code, "main_thread_required")
        mgr.close()

    def test_already_active_and_idempotent_close(self) -> None:
        prev_int = signal.getsignal(signal.SIGINT)
        mgr1 = sysprims.SignalManager()
        mgr2 = sysprims.SignalManager()
        try:
            readiness = mgr1.start()
            self.assertIn("int", readiness.subscribed + readiness.skipped)
            with self.assertRaises(sysprims.SignalManagerError) as ctx:
                mgr2.start()
            self.assertEqual(ctx.exception.reason_code, "already_active")
        finally:
            mgr1.close()
            mgr1.close()
            mgr2.close()
        self.assertEqual(signal.getsignal(signal.SIGINT), prev_int)

    def test_unix_real_signal_delivery_reload_and_restoration(self) -> None:
        if sys.platform == "win32":
            return
        prev_usr1 = signal.getsignal(signal.SIGUSR1)
        prev_hup = signal.getsignal(signal.SIGHUP)
        delivered: list[str] = []
        reloaded = threading.Event()
        got_usr1 = threading.Event()

        policy = sysprims.SignalManagerPolicy(
            subscriptions=("int", "term", "hup", "usr1"),
        )
        with sysprims.SignalManager(policy) as mgr:
            mgr.on("usr1", lambda sig: (delivered.append(sig), got_usr1.set()))
            mgr.on_reload(lambda: reloaded.set())

            os.kill(os.getpid(), signal.SIGUSR1)
            self.assertTrue(got_usr1.wait(timeout=3.0), "SIGUSR1 was not delivered")
            self.assertEqual(delivered, ["usr1"])

            os.kill(os.getpid(), signal.SIGHUP)
            self.assertTrue(
                reloaded.wait(timeout=3.0), "SIGHUP reload hook did not run"
            )

        self.assertEqual(signal.getsignal(signal.SIGUSR1), prev_usr1)
        self.assertEqual(signal.getsignal(signal.SIGHUP), prev_hup)

    def test_unix_sig_ign_omitted_and_foreign_handler_rolls_back(self) -> None:
        if sys.platform == "win32":
            return
        prev_usr1 = signal.getsignal(signal.SIGUSR1)
        prev_usr2 = signal.getsignal(signal.SIGUSR2)
        try:
            # SIG_IGN is left intact and reported as skipped.
            signal.signal(signal.SIGUSR1, signal.SIG_IGN)
            mgr_ign = sysprims.SignalManager(
                sysprims.SignalManagerPolicy(subscriptions=("usr1", "usr2"))
            )
            try:
                readiness = mgr_ign.start()
                self.assertIn("usr1", readiness.skipped)
                self.assertIn("usr2", readiness.subscribed)
                self.assertEqual(signal.getsignal(signal.SIGUSR1), signal.SIG_IGN)
            finally:
                mgr_ign.close()
            self.assertEqual(signal.getsignal(signal.SIGUSR1), signal.SIG_IGN)
            self.assertEqual(signal.getsignal(signal.SIGUSR2), prev_usr2)

            # Foreign handler causes start() to fail and roll back earlier registrations.
            signal.signal(signal.SIGUSR1, signal.SIG_DFL)
            foreign = lambda _s, _f: None  # noqa: E731
            signal.signal(signal.SIGUSR2, foreign)
            mgr_foreign = sysprims.SignalManager(
                sysprims.SignalManagerPolicy(subscriptions=("usr1", "usr2"))
            )
            with self.assertRaises(sysprims.SignalManagerError) as ctx:
                mgr_foreign.start()
            self.assertEqual(ctx.exception.reason_code, "foreign_handler")
            self.assertEqual(signal.getsignal(signal.SIGUSR1), signal.SIG_DFL)
            self.assertIs(signal.getsignal(signal.SIGUSR2), foreign)
            mgr_foreign.close()
        finally:
            signal.signal(signal.SIGUSR1, prev_usr1)
            signal.signal(signal.SIGUSR2, prev_usr2)

    def test_unix_double_tap_and_grace_expiry(self) -> None:
        if sys.platform == "win32":
            return
        # 1) Double-tap during a blocked shutdown hook triggers force_exit_requested.
        hook_started = threading.Event()
        release_hook = threading.Event()
        exit_codes: list[int] = []
        forced = threading.Event()

        policy = sysprims.SignalManagerPolicy(
            subscriptions=("int", "term"),
            double_tap=sysprims.DoubleTap(window_ms=5000, exit_code=130),
        )
        mgr = sysprims.SignalManager(policy)
        mgr.on_shutdown(
            lambda _sig: (hook_started.set(), release_hook.wait(timeout=3.0))
        )
        mgr.set_exit_adapter(lambda code: (exit_codes.append(code), forced.set()))
        try:
            mgr.start()
            os.kill(os.getpid(), signal.SIGINT)
            self.assertTrue(hook_started.wait(timeout=3.0))
            os.kill(os.getpid(), signal.SIGINT)
            self.assertTrue(forced.wait(timeout=3.0), "double-tap did not fire")
            self.assertEqual(exit_codes, [130])
            self.assertTrue(mgr.wait(timeout=3.0))
        finally:
            release_hook.set()
            mgr.close()

        # 2) Grace expiry during a blocked shutdown hook triggers force_exit_requested.
        hook_started2 = threading.Event()
        release_hook2 = threading.Event()
        diagnostics: list[dict[str, object]] = []
        forced2 = threading.Event()

        policy2 = sysprims.SignalManagerPolicy(
            subscriptions=("int", "term"),
            grace_ms=sysprims.GraceMs(term=80),
        )
        mgr2 = sysprims.SignalManager(policy2)
        mgr2.on_shutdown(
            lambda _sig: (hook_started2.set(), release_hook2.wait(timeout=3.0))
        )
        mgr2.on_diagnostic(
            lambda d: (
                diagnostics.append(d),
                forced2.set() if d.get("kind") == "force_exit_requested" else None,
            )
        )
        try:
            mgr2.start()
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertTrue(hook_started2.wait(timeout=3.0))
            self.assertTrue(forced2.wait(timeout=3.0), "grace expiry did not fire")
            self.assertTrue(
                any(
                    d.get("kind") == "force_exit_requested"
                    and d.get("code") == 143
                    and d.get("reason") == "grace_expired"
                    for d in diagnostics
                ),
                f"expected grace_expired diagnostic, got {diagnostics}",
            )
            self.assertTrue(mgr2.wait(timeout=3.0))
        finally:
            release_hook2.set()
            mgr2.close()

    def test_rejects_unsubscribed_handler_and_awaits_deliver_without_shutdown_hooks(
        self,
    ) -> None:
        mgr_unsub = sysprims.SignalManager(
            sysprims.SignalManagerPolicy(subscriptions=("term",))
        )
        with self.assertRaises(sysprims.SignalManagerError) as ctx1:
            mgr_unsub.on("int", lambda _sig: None)
        self.assertEqual(ctx1.exception.reason_code, "not_subscribed")
        with self.assertRaises(sysprims.SignalManagerError) as ctx2:
            mgr_unsub.on("nope", lambda _sig: None)
        self.assertEqual(ctx2.exception.reason_code, "not_subscribed")
        mgr_unsub.close()

        if sys.platform == "win32":
            return

        events: list[str] = []
        diagnostics: list[dict[str, object]] = []
        mgr = sysprims.SignalManager(
            sysprims.SignalManagerPolicy(subscriptions=("term",))
        )
        mgr.on_diagnostic(lambda d: diagnostics.append(d))

        def slow_term_handler(sig: str) -> None:
            events.append(f"deliver_start:{sig}")
            time.sleep(0.05)
            events.append(f"deliver_done:{sig}")

        mgr.on("term", slow_term_handler)
        try:
            mgr.start()
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertTrue(mgr.wait(timeout=3.0))
            events.append("wait_returned")
            self.assertEqual(
                events,
                ["deliver_start:term", "deliver_done:term", "wait_returned"],
            )
            self.assertEqual(diagnostics, [])
            self.assertEqual(mgr.state()["phase"], "stopped")
        finally:
            mgr.close()


if __name__ == "__main__":
    unittest.main()
