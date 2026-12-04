# Signal Manager Contract (receiving signals)

Status: v0.6.0 design contract. `sysprims-signal` (Rust) and the pure-Go
`signal` package implement it. This document governs **receiving** signals.
Sending (`kill`, `killpg`, `terminate`, ...) is covered by
[signal-spec.md](signal-spec.md).

The manager has two parts:

1. A **policy reducer**. It is pure and deterministic, and is the same in
   Rust and Go. Shared vectors pin it
   (`testdata/conformance/signal-manager/reducer.vectors.json`).
2. An **OS backend**. It owns process-global signal registration and turns
   OS deliveries into reducer events on a dispatch thread or goroutine.
   Isolated child-process tests qualify it on each supported OS.

No user callback ever runs inside an OS signal handler.

## 1. Signals and capabilities

Catalog membership, sendability and catchability are separate:

- Only catalog signals that are `catchable` can be subscribed. Subscribing
  `kill` is refused with `UncatchableSignal`. Adding a signal to the catalog
  does not make it subscribable.
- The default subscription is `{int, term}`. `hup` and every other catchable
  signal are subscribed only when the policy names them. `pipe` is never
  subscribed by default, so the host's SIGPIPE disposition is preserved.
- On Windows only signals with a `console_event` mapping can be received
  (`int` = `CTRL_C_EVENT`, `quit` = `CTRL_BREAK_EVENT`, `term` =
  `CTRL_CLOSE_EVENT`, under the catalog's `fulmen-v1` convention). Subscribing
  any other signal on Windows is refused with `UnsupportedSignal`, never
  silently ignored.

## 2. Policy reducer

`reduce(state, event, policy) -> (state, effects)`

### 2.1 Inputs

Time is a monotonic millisecond count (`now_ms`, unsigned 64-bit) supplied
with every event. The reducer never reads a clock.

The policy is fixed for the lifetime of a manager:

| Field | Meaning | Default |
| --- | --- | --- |
| `subscriptions` | Catchable signal ids delivered to the reducer | `{int, term}` |
| `double_tap` | `None`, or `{window_ms, exit_code}` | `None`; `DoubleTap::from_catalog()` gives `{2000, 130}` from the catalog `int` `double_tap_defaults` |
| `grace_ms` | Per shutdown signal: `None` (no deadline) or a millisecond deadline | `None` for both `int` and `term` |

**Shutdown signals** are `int` and `term`. **Reload** is `hup`. Every other
subscribed signal is delivered and has no policy effect.

**Force-exit codes** come from the catalog exit-code row that carries the
signal id: `term` → 143 (`EXIT_SIGNAL_TERM`), `int` → 130
(`EXIT_SIGNAL_INT`). The double-tap code is `double_tap.exit_code`.

### 2.2 State

- `phase`: `running`, `shutting_down {signal, deadline_ms?}` or `stopped`.
  `stopped` is terminal.
- `last_int_ms`: the time of the last `int` delivery, or none.

The initial state is `running`, with no `last_int_ms`.

### 2.3 Events

- `signal {id, now_ms}`: an OS delivery or an injected test delivery.
- `tick {now_ms}`: the backend's periodic wake while a deadline is pending.
- `shutdown_complete {now_ms}`: the application has finished its shutdown
  work.
- `stop {now_ms}`: a listener stop was requested.

### 2.4 Effects

Effects are emitted in this order within one event:

1. `deliver {signal}`: run the registered handlers for the signal.
2. Policy effects: `shutdown_requested {signal}`, `reload_requested` and
   `force_exit_requested {code, reason}`. `reason` is `double_tap`,
   `grace_expired` or `zero_grace`.
3. `listener_stopped`.

### 2.5 Rules

1. **Terminal.** In `stopped`, every event produces no effects.
2. **Unsubscribed signal.** A `signal` event for an id not in
   `subscriptions` produces no effects and does not change state.
3. **Delivery.** Every other `signal` event emits `deliver {signal}` first.
4. **Double tap.** This rule is checked before shutdown handling. When
   `double_tap` is set and the event is `int`:
   - if `last_int_ms` is set and `now_ms - last_int_ms <= window_ms`, emit
     `force_exit_requested {double_tap.exit_code, double_tap}` and move to
     `stopped`. The window boundary is inclusive.
   - otherwise set `last_int_ms = now_ms` and continue with rule 5.

   A second `int` after the window starts a new window. It does not request
   shutdown again.
5. **Shutdown.** For `int` or `term` in `running`:
   - with `grace_ms = Some(0)`: emit `shutdown_requested {signal}`, then
     `force_exit_requested {signal code, zero_grace}`, and move to `stopped`;
   - otherwise emit `shutdown_requested {signal}` and move to
     `shutting_down {signal, deadline_ms}`, where `deadline_ms = now_ms +
     grace_ms` when a grace is set.

   In `shutting_down`, a further `int` or `term` emits only `deliver` (and
   the double-tap check). Shutdown is requested once per manager.
6. **Reload.** `hup` in `running` emits `reload_requested`. During shutdown
   it emits only `deliver`.
7. **Deadline.** A `tick` (or any event) in `shutting_down` with a
   deadline and `now_ms >= deadline_ms` emits `force_exit_requested {code
   of the shutdown signal, grace_expired}` and moves to `stopped`. The
   deadline is checked before the event's own rules.
8. **Completion.** `shutdown_complete` in `shutting_down` emits
   `listener_stopped` and moves to `stopped`. In `running` it has no effect.
9. **Stop.** `stop` in `running` or `shutting_down` emits `listener_stopped`
   and moves to `stopped`. A pending deadline is abandoned: after the
   listener stops, nothing in sysprims enforces it.

## 3. Lifecycle

- **Inert construction.** Constructing a manager, or importing the crate,
  package or bindings, registers nothing.
- **`start()`.** Registers the OS handlers and returns only after the
  backend is ready. On failure it rolls back every registration it made and
  returns the error. On Unix, a subscribed signal whose disposition at
  start is `SIG_IGN` is not registered. This preserves `nohup` and
  background-job semantics, and the readiness report lists the signal as
  skipped. A disposition that is a foreign handler is refused with
  `ForeignHandler {signal}`. The manager never silently replaces another
  runtime's handler.
- **One active manager per process** on every OS. A second `start()` while
  another manager is active returns `AlreadyActive`.
- **`stop()`.** Sticky before `start()`: a later `start()` returns
  `Stopped`. Idempotent during and after listening. Wakes a blocked backend
  immediately (no polling interval). A stopped manager is never restarted;
  create a new instance instead.
- **Teardown.** On Unix, stop restores each signal's disposition to what it
  was before `start()`. On Windows, stop removes the console control
  handler. In Go, stop calls `signal.Stop` on the manager's own channel only.
- **Callbacks.** Handlers and shutdown hooks run on the manager's dispatch
  thread or goroutine. A panicking handler is isolated: later handlers
  still run, and the panic is reported as a typed diagnostic
  (`handler_panicked {signal}`) with no payload text. Stopping the listener
  does not cancel or kill a running callback. `stop()` and drop wait for the
  dispatch thread only after the current callback returns, so a callback that
  never returns blocks teardown. A blocked shutdown hook does not block
  observing a further signal, because hooks run on a worker separate from the
  dispatch loop.
- **Force exit.** The reducer only reports `force_exit_requested`. The core
  never calls `process::exit` / `os.Exit`. The application opts in with an
  exit adapter, which runs no destructors or deferred functions. On Windows
  the OS deadline for close, logoff and shutdown events can end the process
  before any configured grace.
- **Coalescing.** POSIX signals of the same number can coalesce. The vectors
  prove behaviour for **delivered** events only; they do not prove that
  every physical Ctrl+C is observed.
- **Test injection** is available only behind a test feature or build tag,
  and never synthesizes signals in production code paths.

## 4. Qualification

- **Reducer:** shared vectors with hand-written expected effects, run by the
  Rust and Go reducers.
- **Backend:** isolated child-process tests on Linux, macOS and Windows
  (each child signals only itself). They cover readiness, real delivery, a
  second interrupt during a blocked hook, stop before start, repeated stop and
  drop, `AlreadyActive`, `SIG_IGN` skip, foreign-handler refusal and restored
  dispositions after stop. No test signals anything outside its own child
  process tree.
