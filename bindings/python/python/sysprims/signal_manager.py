# SPDX-License-Identifier: MIT OR Apache-2.0
"""SignalManager and pure Rust-backed policy reducer for Python.

The pure policy reducer (`SignalManagerReducer`) is bound once to the Rust
`sysprims_signal::manager` implementation. The host `SignalManager` owns
Python `signal.signal` registration (enforcing CPython's main-thread rule),
serialized event dispatch, grace timers, and isolated callback execution.

CPython teardown note: `signal.signal()` can only be called from the main
thread. When the reducer emits `listener_stopped` on the dispatch thread,
installed OS handlers become immediately inert, while OS disposition
restoration and process-ownership release complete on the main thread in
`wait()`, `close()`, or context-manager `__exit__()`. Calling `wait()` or
`close()` from a non-main thread while handlers are starting or installed
raises `SignalManagerError("main_thread_required", ...)`.

Importing this module or constructing `SignalManager` registers no OS handlers.
"""

from __future__ import annotations

import json
import queue
import signal as _py_signal
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import _sysprims

# Process-global active manager guard (one active SignalManager per process).
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_MANAGER: SignalManager | None = None


class SignalManagerError(Exception):
    """Typed error raised by SignalManagerPolicy, SignalManagerReducer, or SignalManager."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message

    def __repr__(self) -> str:
        return f"SignalManagerError(reason_code={self.reason_code!r}, message={self.message!r})"


def _from_raw_error(exc: _sysprims.RawSignalManagerError) -> SignalManagerError:
    args = exc.args
    if len(args) >= 2 and isinstance(args[0], str) and isinstance(args[1], str):
        return SignalManagerError(args[0], args[1])
    return SignalManagerError("internal_error", str(exc))


def _require_non_neg_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SignalManagerError(
            "invalid_argument", f"{name} must be a non-negative integer"
        )
    return value


@dataclass(frozen=True)
class DoubleTap:
    """Double-tap configuration for repeated `int` deliveries."""

    window_ms: int
    exit_code: int

    @classmethod
    def from_catalog(cls) -> DoubleTap:
        """Return the pinned catalog defaults for `int` double-tap."""
        try:
            raw = _sysprims.signal_manager_double_tap_defaults()
        except _sysprims.RawSignalManagerError as exc:
            raise _from_raw_error(exc) from None
        data = json.loads(raw)
        return cls(window_ms=int(data["window_ms"]), exit_code=int(data["exit_code"]))


@dataclass(frozen=True)
class GraceMs:
    """Per-shutdown-signal grace periods in milliseconds."""

    int: int | None = None
    term: int | None = None


@dataclass(frozen=True)
class SignalManagerPolicy:
    """Validated signal manager policy (fixed for the lifetime of a manager)."""

    subscriptions: tuple[str, ...] = ("int", "term")
    double_tap: DoubleTap | None = None
    grace_ms: GraceMs = field(default_factory=GraceMs)

    def to_wire_json(self) -> str:
        subs = list(self.subscriptions)
        for idx, item in enumerate(subs):
            if not isinstance(item, str):
                raise SignalManagerError(
                    "invalid_argument",
                    f"subscriptions[{idx}] must be a string",
                )
        payload: dict[str, Any] = {
            "subscriptions": subs,
            "grace_ms": {
                "int": (
                    None
                    if self.grace_ms.int is None
                    else _require_non_neg_int(self.grace_ms.int, "grace_ms.int")
                ),
                "term": (
                    None
                    if self.grace_ms.term is None
                    else _require_non_neg_int(self.grace_ms.term, "grace_ms.term")
                ),
            },
        }
        if self.double_tap is not None:
            payload["double_tap"] = {
                "window_ms": _require_non_neg_int(
                    self.double_tap.window_ms, "double_tap.window_ms"
                ),
                "exit_code": (
                    _require_non_neg_int(
                        self.double_tap.exit_code, "double_tap.exit_code"
                    )
                    if not isinstance(self.double_tap.exit_code, bool)
                    and isinstance(self.double_tap.exit_code, int)
                    and self.double_tap.exit_code >= 0
                    else self._reject_exit_code(self.double_tap.exit_code)
                ),
            }
        else:
            payload["double_tap"] = None
        return json.dumps(payload)

    @staticmethod
    def _reject_exit_code(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise SignalManagerError(
                "invalid_argument", "double_tap.exit_code must be an integer"
            )
        raise SignalManagerError(
            "double_tap_exit_code_out_of_range",
            f"double-tap exit_code {value} is outside 1..=255",
        )


@dataclass(frozen=True)
class Readiness:
    """Readiness report returned by `SignalManager.start()`."""

    subscribed: tuple[str, ...]
    skipped: tuple[str, ...]


def _policy_arg_to_json(
    policy: SignalManagerPolicy | dict[str, Any] | None,
) -> str | None:
    if policy is None:
        return None
    if isinstance(policy, SignalManagerPolicy):
        return policy.to_wire_json()
    if isinstance(policy, dict):
        # Validate no booleans sneak into numeric fields before JSON encoding.
        return json.dumps(policy)
    raise SignalManagerError(
        "invalid_argument",
        "policy must be a SignalManagerPolicy, dict, or None",
    )


class SignalManagerReducer:
    """Pure, deterministic Rust-backed signal manager policy reducer."""

    def __init__(
        self,
        policy: SignalManagerPolicy | dict[str, Any] | None = None,
    ) -> None:
        policy_json = _policy_arg_to_json(policy)
        try:
            self._raw = _sysprims.RawSignalManagerReducer(policy_json)
        except _sysprims.RawSignalManagerError as exc:
            raise _from_raw_error(exc) from None

    def policy(self) -> dict[str, Any]:
        """Return the validated canonical policy as a dict."""
        return json.loads(self._raw.policy_json())

    def state(self) -> dict[str, Any]:
        """Return the current reducer state snapshot as a dict."""
        return json.loads(self._raw.state_json())

    def step(self, event: dict[str, Any]) -> dict[str, Any]:
        """Apply one event, returning `{"state": ..., "effects": [...]}`.

        On error, raises `SignalManagerError` and leaves reducer state unchanged.
        """
        if not isinstance(event, dict):
            raise SignalManagerError("invalid_argument", "event must be a dict")
        if "now_ms" in event:
            _require_non_neg_int(event["now_ms"], "event.now_ms")
        try:
            raw = self._raw.step(json.dumps(event))
        except _sysprims.RawSignalManagerError as exc:
            raise _from_raw_error(exc) from None
        return json.loads(raw)


def _resolve_os_signum(signal_id: str) -> int:
    """Resolve a catalog signal id to this platform's Python signal number."""
    if sys.platform == "win32":
        win_map: dict[str, int | None] = {
            "int": getattr(_py_signal, "SIGINT", None),
            "quit": getattr(_py_signal, "SIGBREAK", None),
            "term": getattr(_py_signal, "SIGTERM", None),
        }
        signum = win_map.get(signal_id)
        if signum is None:
            raise SignalManagerError(
                "unsupported_signal",
                f"signal {signal_id!r} cannot be received on Windows",
            )
        return signum

    # Unix: use sysprims catalog to map id -> canonical POSIX name (e.g. "SIGINT")
    # and resolve via Python's signal module for this host OS.
    raw = _sysprims.catalog_resolve_signal(signal_id)
    if raw is None:
        raise SignalManagerError(
            "unsupported_signal",
            f"signal {signal_id!r} is not supported on this platform",
        )
    data = json.loads(raw)
    name = data.get("name")
    if not isinstance(name, str) or not name:
        raise SignalManagerError(
            "unsupported_signal",
            f"signal {signal_id!r} has no OS signal name on this platform",
        )
    sig_name = name if name.startswith("SIG") else f"SIG{name}"
    signum = getattr(_py_signal, sig_name, None)
    if signum is None:
        raise SignalManagerError(
            "unsupported_signal",
            f"signal {signal_id!r} ({sig_name}) is not supported on this platform",
        )
    return int(signum)


def _is_default_handler(signum: int, handler: Any) -> bool:
    if handler == _py_signal.SIG_DFL:
        return True
    if signum == _py_signal.SIGINT and handler is _py_signal.default_int_handler:
        return True
    return False


class SignalManager:
    """Host-runtime signal manager backed by the Rust policy reducer.

    Construction is inert. Call `start()` on the main thread to install OS
    signal handlers and begin dispatching events. Call `stop()` / `close()`
    (or use as a context manager) for idempotent teardown.
    """

    def __init__(
        self,
        policy: SignalManagerPolicy | dict[str, Any] | None = None,
    ) -> None:
        self._reducer = SignalManagerReducer(policy)
        self._policy = self._reducer.policy()
        self._lock = threading.Lock()
        self._starting = False
        self._stop_requested_during_start = False
        self._started = False
        self._stopped_before_start = False
        self._closed = False
        self._handlers_active = threading.Event()
        self._done_event = threading.Event()
        self._start_ns = 0

        self._signal_handlers: dict[str, list[Callable[[str], None]]] = {}
        self._shutdown_hooks: list[Callable[[str], None]] = []
        self._reload_hooks: list[Callable[[], None]] = []
        self._diagnostic_sinks: list[Callable[[dict[str, Any]], None]] = []
        self._exit_adapter: Callable[[int], None] | None = None

        self._saved_handlers: list[tuple[int, Any]] = []
        # SimpleQueue is implemented in C and reentrant-safe for OS signal handlers
        # (unlike queue.Queue, whose threading.Lock can deadlock if interrupted).
        self._event_queue: queue.SimpleQueue[dict[str, Any]] = queue.SimpleQueue()
        self._callback_queue: queue.SimpleQueue[Callable[[], None] | None] = (
            queue.SimpleQueue()
        )
        self._dispatch_thread: threading.Thread | None = None
        self._callback_thread: threading.Thread | None = None

    def policy(self) -> dict[str, Any]:
        """Return a detached snapshot of the validated canonical policy."""
        return self._reducer.policy()

    def state(self) -> dict[str, Any]:
        """Return a snapshot of the current reducer state."""
        return self._reducer.state()

    def on(self, signal_id: str, handler: Callable[[str], None]) -> None:
        """Register a handler for a subscribed catalog signal id."""
        if not isinstance(signal_id, str) or not signal_id:
            raise SignalManagerError(
                "invalid_argument", "signal_id must be a non-empty string"
            )
        if not callable(handler):
            raise SignalManagerError("invalid_argument", "handler must be callable")
        if signal_id not in self._policy["subscriptions"]:
            raise SignalManagerError(
                "not_subscribed",
                f"signal {signal_id!r} is not subscribed by this manager's policy",
            )
        _resolve_os_signum(signal_id)
        with self._lock:
            self._signal_handlers.setdefault(signal_id, []).append(handler)

    def on_shutdown(self, hook: Callable[[str], None]) -> None:
        """Register a shutdown hook invoked when shutdown is requested."""
        if not callable(hook):
            raise SignalManagerError("invalid_argument", "hook must be callable")
        with self._lock:
            self._shutdown_hooks.append(hook)

    def on_reload(self, hook: Callable[[], None]) -> None:
        """Register a reload hook invoked when `hup` requests reload."""
        if not callable(hook):
            raise SignalManagerError("invalid_argument", "hook must be callable")
        with self._lock:
            self._reload_hooks.append(hook)

    def on_diagnostic(self, sink: Callable[[dict[str, Any]], None]) -> None:
        """Register a diagnostic sink for typed lifecycle diagnostics."""
        if not callable(sink):
            raise SignalManagerError("invalid_argument", "sink must be callable")
        with self._lock:
            self._diagnostic_sinks.append(sink)

    def set_exit_adapter(self, adapter: Callable[[int], None] | None) -> None:
        """Install (or clear) the opt-in exit adapter for `force_exit_requested`."""
        if adapter is not None and not callable(adapter):
            raise SignalManagerError(
                "invalid_argument", "exit adapter must be callable or None"
            )
        with self._lock:
            self._exit_adapter = adapter

    def _now_ms(self) -> int:
        if self._start_ns == 0:
            return 0
        elapsed_ns = max(0, time.monotonic_ns() - self._start_ns)
        return elapsed_ns // 1_000_000

    def start(self) -> Readiness:
        """Register OS signal handlers and start dispatch/callback threads.

        Must be called from Python's main thread. Rolls back all registrations
        on failure.
        """
        global _ACTIVE_MANAGER

        if threading.current_thread() is not threading.main_thread():
            raise SignalManagerError(
                "main_thread_required",
                "SignalManager.start() must be called from the main thread",
            )

        with self._lock:
            if self._stopped_before_start or self._closed:
                raise SignalManagerError("stopped", "signal manager is stopped")
            if self._started or self._starting:
                raise SignalManagerError(
                    "already_active", "signal manager is already started"
                )
            self._starting = True
            self._stop_requested_during_start = False

        saved: list[tuple[int, Any]] = []
        skipped: list[str] = []
        subscribed_active: list[str] = []
        acquired_global = False

        try:
            subscriptions: list[str] = list(self._reducer.policy()["subscriptions"])
            if not subscriptions:
                raise SignalManagerError(
                    "empty_subscriptions", "subscription set is empty"
                )

            # Resolve all OS signal numbers before taking process ownership.
            resolved: list[tuple[str, int]] = [
                (sig_id, _resolve_os_signum(sig_id)) for sig_id in subscriptions
            ]

            with _ACTIVE_LOCK:
                if _ACTIVE_MANAGER is not None:
                    raise SignalManagerError(
                        "already_active",
                        "another SignalManager is already active in this process",
                    )
                _ACTIVE_MANAGER = self
                acquired_global = True

            self._start_ns = time.monotonic_ns()
            self._handlers_active.set()

            for sig_id, signum in resolved:
                prev = _py_signal.getsignal(signum)
                if prev == _py_signal.SIG_IGN:
                    skipped.append(sig_id)
                    continue
                if not _is_default_handler(signum, prev):
                    raise SignalManagerError(
                        "foreign_handler",
                        f"signal {sig_id!r} already has a non-default handler registered",
                    )

                def _make_handler(bound_id: str) -> Callable[[int, Any], None]:
                    def _os_handler(_signum: int, _frame: Any) -> None:
                        if not self._handlers_active.is_set():
                            return
                        self._event_queue.put_nowait(
                            {
                                "type": "signal",
                                "id": bound_id,
                                "now_ms": self._now_ms(),
                            }
                        )

                    return _os_handler

                # Record prior disposition before installing so rollback covers
                # any exception or interruption between swap and bookkeeping.
                saved.append((signum, prev))
                _py_signal.signal(signum, _make_handler(sig_id))
                subscribed_active.append(sig_id)

            with self._lock:
                if self._stop_requested_during_start:
                    self._stopped_before_start = True
                    self._closed = True
                    self._done_event.set()
                    raise SignalManagerError(
                        "stopped", "signal manager was stopped during start"
                    )
                self._saved_handlers = saved
                self._started = True
                self._starting = False
        except BaseException:
            self._handlers_active.clear()
            for signum, prev in reversed(saved):
                try:
                    _py_signal.signal(signum, prev)
                except (ValueError, OSError):
                    pass
            with self._lock:
                self._starting = False
                if self._stop_requested_during_start:
                    self._stopped_before_start = True
                    self._closed = True
                    self._done_event.set()
            if acquired_global:
                with _ACTIVE_LOCK:
                    if _ACTIVE_MANAGER is self:
                        _ACTIVE_MANAGER = None
            raise

        self._callback_thread = threading.Thread(
            target=self._callback_loop,
            name="sysprims-signal-callbacks",
            daemon=True,
        )
        self._dispatch_thread = threading.Thread(
            target=self._dispatch_loop,
            name="sysprims-signal-dispatch",
            daemon=True,
        )
        self._callback_thread.start()
        self._dispatch_thread.start()

        return Readiness(
            subscribed=tuple(subscribed_active),
            skipped=tuple(skipped),
        )

    def stop(self) -> None:
        """Request manager stop. Sticky before start, idempotent, non-blocking."""
        with self._lock:
            if self._starting:
                self._stop_requested_during_start = True
                return
            if not self._started:
                self._stopped_before_start = True
                self._done_event.set()
                return
            if self._closed:
                return
        self._event_queue.put_nowait({"type": "stop", "now_ms": self._now_ms()})

    def wait(self, timeout: float | None = None) -> bool:
        """Wait for the dispatch loop to reach `stopped` and restore handlers.

        Returns True if stopped within timeout, False if timeout expired.
        Must be called from the main thread while starting or while OS signal
        handlers are installed, and must not be called from a signal handler or
        shutdown hook.
        """
        if threading.current_thread() is self._callback_thread:
            raise SignalManagerError(
                "invalid_argument",
                "SignalManager.wait() must not be called from a callback",
            )
        with self._lock:
            needs_main = self._starting or bool(self._saved_handlers)
        if needs_main and threading.current_thread() is not threading.main_thread():
            raise SignalManagerError(
                "main_thread_required",
                "SignalManager.wait() must be called from the main thread to restore signal handlers",
            )
        finished = self._done_event.wait(timeout=timeout)
        if finished:
            self._finalize_teardown()
        return finished

    def close(self) -> None:
        """Stop the manager, join the dispatch thread, and restore OS handlers.

        Must be called from the main thread while starting or when OS handlers
        are installed so previous dispositions are restored before completion.
        Idempotent.
        """
        is_main = threading.current_thread() is threading.main_thread()
        with self._lock:
            if (self._starting or self._saved_handlers) and not is_main:
                raise SignalManagerError(
                    "main_thread_required",
                    "SignalManager.close() must be called from the main thread to restore signal handlers",
                )
            if self._starting:
                # Reentrant main-thread close() during start(): record sticky stop
                # for start() to roll back, and refuse to report teardown complete.
                self._stop_requested_during_start = True
                raise SignalManagerError(
                    "already_active",
                    "SignalManager.close() cannot complete reentrantly while start() is in progress",
                )
            if not self._started:
                # Idle (not starting, not started): atomically transition to stopped/closed
                # under self._lock so start() cannot race past this check.
                self._stopped_before_start = True
                self._closed = True
                self._done_event.set()
                return
            dispatch_thread = self._dispatch_thread
            should_enqueue_stop = not self._closed
        if should_enqueue_stop:
            self._event_queue.put_nowait({"type": "stop", "now_ms": self._now_ms()})
        if (
            dispatch_thread is not None
            and threading.current_thread() is not dispatch_thread
        ):
            dispatch_thread.join(timeout=5.0)
        self._finalize_teardown()

    def __enter__(self) -> SignalManager:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _emit_diagnostic(self, diag: dict[str, Any]) -> None:
        with self._lock:
            sinks = list(self._diagnostic_sinks)
        for sink in sinks:
            try:
                sink(dict(diag))
            except Exception:
                pass

    def _finalize_teardown(self) -> None:
        global _ACTIVE_MANAGER
        self._handlers_active.clear()
        with self._lock:
            saved = list(self._saved_handlers)
            if saved and threading.current_thread() is not threading.main_thread():
                raise SignalManagerError(
                    "main_thread_required",
                    "SignalManager teardown must run on the main thread to restore signal handlers",
                )
            self._saved_handlers.clear()
            self._closed = True

        for signum, prev in reversed(saved):
            try:
                _py_signal.signal(signum, prev)
            except (ValueError, OSError):
                pass

        with _ACTIVE_LOCK:
            if _ACTIVE_MANAGER is self:
                _ACTIVE_MANAGER = None

    def _dispatch_loop(self) -> None:
        try:
            while True:
                state = self._reducer.state()
                if state.get("phase") == "stopped":
                    break

                timeout_s: float | None = None
                deadline_ms = state.get("deadline_ms")
                if isinstance(deadline_ms, int):
                    remaining_ms = max(0, deadline_ms - self._now_ms())
                    timeout_s = remaining_ms / 1000.0

                try:
                    event = self._event_queue.get(timeout=timeout_s)
                except queue.Empty:
                    event = {"type": "tick", "now_ms": self._now_ms()}

                try:
                    result = self._reducer.step(event)
                except SignalManagerError as exc:
                    self._emit_diagnostic(
                        {
                            "kind": "reduce_failed",
                            "code": exc.reason_code,
                        }
                    )
                    continue

                stopped_now = False
                for eff in result.get("effects", []):
                    kind = eff.get("effect")
                    if kind == "deliver":
                        sig_id = eff["signal"]
                        self._enqueue_deliver(sig_id)
                    elif kind == "reload_requested":
                        self._enqueue_reload()
                    elif kind == "shutdown_requested":
                        sig_id = eff["signal"]
                        self._enqueue_shutdown(sig_id)
                    elif kind == "force_exit_requested":
                        code = int(eff["code"])
                        reason = str(eff["reason"])
                        self._emit_diagnostic(
                            {
                                "kind": "force_exit_requested",
                                "code": code,
                                "reason": reason,
                            }
                        )
                        with self._lock:
                            adapter = self._exit_adapter
                        if adapter is not None:
                            try:
                                adapter(code)
                            except Exception:
                                self._emit_diagnostic(
                                    {"kind": "exit_adapter_failed", "code": code}
                                )
                    elif kind == "listener_stopped":
                        self._handlers_active.clear()
                        stopped_now = True

                if stopped_now or result.get("state", {}).get("phase") == "stopped":
                    break
        finally:
            self._handlers_active.clear()
            self._callback_queue.put(None)
            self._done_event.set()
            # If no OS signal handlers were installed (e.g. all skipped as SIG_IGN),
            # release ownership immediately; otherwise keep ownership until main thread
            # restores dispositions in close() / wait().
            with self._lock:
                no_handlers = not self._saved_handlers
            if no_handlers:
                self._finalize_teardown()

    def _enqueue_deliver(self, sig_id: str) -> None:
        with self._lock:
            handlers = list(self._signal_handlers.get(sig_id, ()))

        def _run() -> None:
            for handler in handlers:
                try:
                    handler(sig_id)
                except Exception:
                    self._emit_diagnostic({"kind": "handler_failed", "signal": sig_id})

        self._callback_queue.put(_run)

    def _enqueue_reload(self) -> None:
        with self._lock:
            hooks = list(self._reload_hooks)

        def _run() -> None:
            for hook in hooks:
                try:
                    hook()
                except Exception:
                    self._emit_diagnostic({"kind": "reload_hook_failed"})

        self._callback_queue.put(_run)

    def _enqueue_shutdown(self, sig_id: str) -> None:
        with self._lock:
            hooks = list(self._shutdown_hooks)

        def _run() -> None:
            for hook in hooks:
                try:
                    hook(sig_id)
                except Exception:
                    self._emit_diagnostic(
                        {"kind": "shutdown_hook_failed", "signal": sig_id}
                    )
            self._event_queue.put_nowait(
                {"type": "shutdown_complete", "now_ms": self._now_ms()}
            )

        self._callback_queue.put(_run)

    def _callback_loop(self) -> None:
        while True:
            item = self._callback_queue.get()
            if item is None:
                return
            try:
                item()
            except Exception:
                pass


__all__ = [
    "DoubleTap",
    "GraceMs",
    "Readiness",
    "SignalManager",
    "SignalManagerError",
    "SignalManagerPolicy",
    "SignalManagerReducer",
]
