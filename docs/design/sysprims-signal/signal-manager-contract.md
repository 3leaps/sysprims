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

Time is a monotonic millisecond count (`now_ms`, unsigned) supplied with
every event. The reducer never reads a clock. `now_ms` must not exceed
`MAX_NOW_MS` = 2^53 - 1. A larger value is refused with `time_out_of_range`
and leaves the state unchanged.

The policy is fixed for the lifetime of a manager and is validated when it is
built:

| Field           | Meaning                                                             | Default                                                                                              | Bounds                                     |
| --------------- | ------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| `subscriptions` | Catchable signal ids delivered to the reducer                       | `{int, term}`                                                                                        | catchable catalog ids (section 1)          |
| `double_tap`    | `None`, or `{window_ms, exit_code}`                                 | `None`; `DoubleTap::from_catalog()` gives `{2000, 130}` from the catalog `int` `double_tap_defaults` | `window_ms` 1..=60000; `exit_code` 1..=255 |
| `grace_ms`      | Per shutdown signal: `None` (no deadline) or a millisecond deadline | `None` for both `int` and `term`                                                                     | 0..=86400000                               |

A `double_tap` without `int` in `subscriptions` is refused
(`double_tap_without_int`), because it could never fire.

A runtime refuses to start with a policy that has no subscriptions
(`empty_subscriptions`), before it takes process ownership or registers
anything. This covers a zero-value policy in languages where one can be
built without the constructor (Go).

A shutdown deadline is never later than `MAX_NOW_MS`, because no accepted
event could reach it. An `int` or `term` that would arm a deadline with
`t + grace_ms > MAX_NOW_MS` is refused with `deadline_overflow` and leaves the
state unchanged (row 11). The sum always fits in `u64`, and the reducer
computes it with checked arithmetic. A deadline is never wrapped. A runtime's
clock counts milliseconds from its own start, so it cannot get near the
ceiling in practice.

**Shutdown signals** are `int` and `term`. **Reload** is `hup`. Every other
subscribed signal is delivered and has no policy effect.

**Force-exit codes** come from the catalog exit-code row that carries the
signal id: `term` → 143 (`EXIT_SIGNAL_TERM`), `int` → 130
(`EXIT_SIGNAL_INT`). The double-tap code is `double_tap.exit_code`.

### 2.2 State

- `phase`: `running`, `shutting_down {signal, deadline_ms?}` or `stopped`.
  `stopped` is terminal.
- `last_int_ms`: the time of the last `int` delivery, or none.
- `clock_ms`: the latest accepted `now_ms`, starting at 0.

### 2.3 Events

- `signal {id, now_ms}`: an OS delivery or an injected test delivery.
- `tick {now_ms}`: the backend's wake while a deadline is pending.
- `shutdown_complete {now_ms}`: the application finished its shutdown work.
- `stop {now_ms}`: a listener stop was requested.

### 2.4 Effects

Effects are emitted in this order within one event:

1. `deliver {signal}`: run the registered handlers for the signal.
2. Policy effects: `shutdown_requested {signal}`, `reload_requested` and
   `force_exit_requested {code, reason}`. `reason` is `double_tap`,
   `grace_expired` or `zero_grace`.
3. `listener_stopped`. This is emitted on **every** transition into
   `stopped`, including a force exit, so the backend always releases its
   registrations and process ownership. If an exit adapter ends the process
   first, the release does not matter.

### 2.5 Decision table

Each event is evaluated by the first matching row, top to bottom.

| #   | Condition                                                                                                                       | Effects                                                                                                         | Next state                                                        |
| --- | ------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| 1   | `now_ms > MAX_NOW_MS`                                                                                                           | error `time_out_of_range`                                                                                       | unchanged                                                         |
| 2   | phase is `stopped`                                                                                                              | none                                                                                                            | `stopped`                                                         |
| 3   | Set `t = max(now_ms, clock_ms)` and `clock_ms = t`. A reversed timestamp is clamped, never moving time backwards. Then continue |                                                                                                                 |                                                                   |
| 4   | `shutting_down` with a deadline and `t >= deadline_ms` (any event type)                                                         | `force_exit_requested {code of the shutdown signal, grace_expired}`, `listener_stopped`                         | `stopped`                                                         |
| 5   | `stop`                                                                                                                          | `listener_stopped`                                                                                              | `stopped`                                                         |
| 6   | `shutdown_complete` in `shutting_down`                                                                                          | `listener_stopped`                                                                                              | `stopped`                                                         |
| 7   | `shutdown_complete` in `running`, or any `tick`                                                                                 | none                                                                                                            | unchanged                                                         |
| 8   | `signal` not in `subscriptions`                                                                                                 | none                                                                                                            | unchanged                                                         |
| 9   | `int` with `double_tap` set, `last_int_ms` set, and `t - last_int_ms <= window_ms`                                              | `deliver {int}`, `force_exit_requested {double_tap.exit_code, double_tap}`, `listener_stopped`                  | `stopped`                                                         |
| 10  | `int` or `term` in `running`, `grace_ms = Some(0)`                                                                              | `deliver`, `shutdown_requested`, `force_exit_requested {signal code, zero_grace}`, `listener_stopped`           | `stopped`                                                         |
| 11  | `int` or `term` in `running`                                                                                                    | `deliver`, `shutdown_requested`; error `deadline_overflow` if `grace_ms` is set and `t + grace_ms > MAX_NOW_MS` | `shutting_down {signal, t + grace_ms if set}`; unchanged on error |
| 12  | `hup` in `running`                                                                                                              | `deliver {hup}`, `reload_requested`                                                                             | unchanged                                                         |
| 13  | any other subscribed `signal`                                                                                                   | `deliver {signal}`                                                                                              | unchanged                                                         |

Every `int` that reaches row 9 or later and does not force an exit sets
`last_int_ms = t`. A second `int` after the window starts a new window, and
shutdown is never requested twice.

Consequences pinned by the vectors:

- **An already-due grace wins at equality** over `stop`, `shutdown_complete`,
  a double tap, and unsubscribed signals (row 4 comes first). A `stop` before
  the deadline drops the timer (row 5).
- An event that triggers row 4 emits no `deliver`.
- Ticks never deliver anything. They only advance the clock for row 4.

## 3. Lifecycle

- **Inert construction.** Constructing a manager, or importing the crate,
  package or bindings, registers nothing.
- **`start()`** registers the OS handlers and returns only after the backend
  is ready. On failure it rolls back every registration it made and returns
  the error. The readiness report lists subscribed signals that were skipped.
- **One active manager per process** on every OS. A second `start()` while
  another manager is active returns `AlreadyActive`.
- **`stop()`.**
  - Sticky before `start()`: a later `start()` returns `Stopped`.
  - Idempotent during and after listening.
  - Never blocks: it enqueues a `stop` event and wakes the backend
    immediately (no polling interval).
  - A stopped manager is never restarted; create a new instance instead.
- **Release.** Registrations and process ownership are released when the
  reducer emits `listener_stopped`. That happens after `stop`, after shutdown
  completion, and after any force exit, including when no exit adapter is
  installed.
- **Threads.** The reducer and the backend run on one **dispatch** thread or
  goroutine. Signal handlers and shutdown hooks run on a separate **callback
  worker**, in order. So a slow handler or a blocked hook never delays a
  deadline or the second-`int` decision.
  - Some callbacks run on the dispatch thread itself, and can delay a
    deadline or the release that follows:
    - the opt-in exit adapter, on a force exit;
    - the diagnostic sink, for `force_exit_requested`, `reduce_failed` and
      `exit_adapter_panicked`.
  - Handler and hook panic diagnostics are reported on the callback worker.
  - Diagnostic sinks and custom exit adapters must return promptly and must
    not block on the manager. The process exit adapter does not return.
- **Joining and teardown.**
  - `stop()` may be called from a callback; it only enqueues. `wait()`
    must not be called from a handler or hook: the callback worker it blocks
    is the one that must finish the hook chain, so it can wait forever.
    `shutdown_complete` is internal: the callback worker sends it when the
    shutdown hook chain finishes, or at once when there are no hooks. v0.6
    has no public manual-completion API.
  - Callbacks already queued when the listener stops still run on the
    callback worker.
  - Drop joins the dispatch thread unless it runs on that thread, in which case
    it does not join.
  - Drop does not wait for the callback worker. A callback that is already
    running can outlive teardown. It is never killed, and it is not
    guaranteed to finish.
- **Callback isolation.** A panicking handler or hook is isolated: later
  callbacks still run, and the panic is reported as a typed diagnostic
  (`handler_panicked {signal}`) with no payload text.
- **Force exit.** The reducer only reports `force_exit_requested`. The core
  never calls `process::exit` / `os.Exit`. The application opts in with an
  exit adapter on the dispatch thread. The adapter runs no destructors or
  deferred functions.
- **Coalescing.** POSIX signals of the same number can coalesce. The vectors
  prove behaviour for **delivered** events only; they do not prove that
  every physical Ctrl+C is observed.
- **Notes:**
  - `reload_requested` carries no built-in reload chain. Handlers
    registered for `hup` run, and the application decides what a reload means.
  - A shutdown hook registered after the chain has started never runs.
  - Native Unix: a child created by `fork` without `exec` inherits the
    handler. In the child, the handler does not notify the parent's manager;
    it restores `SIG_DFL` and raises the signal again, so the child gets the
    default action. The child also inherits the process-wide active flag, so
    it cannot start its own manager until it calls `exec`.
  - Native Windows release sets the stopped latch before removing the
    routine, so a pending close wait ends at once. A failed removal leaves the
    routine registered but inert, and the next start reuses it.
  - A failed `start()` leaves the manager idle, so `start()` can be retried.
    The exception is a failure caused by `stop()`, which is sticky.
  - Rust programs ignore SIGPIPE at startup, so a Rust subscription to
    `pipe` is reported as skipped.
- **Test injection** is available only behind a test feature or build tag,
  and never synthesizes signals in production code paths.

### 3.1 Rust Unix backend (native)

1. The handler's only side effect is one async-signal-safe `write` of the
   signal number to a nonblocking self-pipe. A full pipe drops the byte. The
   handler does not allocate, take a lock or run a callback. The pipe and the
   signal map are fixed before any `sigaction` and stay valid until every
   disposition is restored.
2. Each subscribed signal stays blocked (`pthread_sigmask` on the calling
   thread, and the handler's `sa_mask`) across both disposition swaps.
3. At `start()`, the previous action of each subscribed signal is read:
   - `SIG_IGN` is left in place and the signal is reported as skipped. This
     preserves `nohup` and background-job semantics.
   - `SIG_DFL` is replaced, and is restored at release.
   - Any other handler is `ForeignHandler {signal}`. That start rolls back
     every registration it made.
4. At release, every saved action, including `SIG_DFL`, is restored before
   the handler state is dropped.
5. The process-wide active flag is set before the first `sigaction` and
   cleared only after every restore has finished.

### 3.2 Rust Windows backend (native)

1. `SetConsoleCtrlHandler` registers one handler routine. It records a
   **subscribed** console event (`CTRL_C_EVENT` = `int`, `CTRL_BREAK_EVENT` =
   `quit`, `CTRL_CLOSE_EVENT` = `term`) and returns `TRUE`.
   - Logoff, shutdown, and every event without a subscription are not
     consumed: the routine returns `FALSE`, so the next handler or the
     default runs.
   - Release removes the registration. No handler is left behind.
2. For `CTRL_CLOSE_EVENT` the OS ends the process when the routine returns.
   So after recording a subscribed `term`, the routine waits and only then
   returns. The wait has two bounds, and the first one reached ends it:
   - the reducer reaches `stopped`;
   - the native runtime's own cap of 10 s (`CLOSE_WAIT`) passes, after which
     the routine returns `TRUE` and the OS ends the process.

   The OS also ends the process at its own close deadline (about 5 s by
   default), which can come before either bound. This wait is the only
   window in which shutdown hooks can run. The OS deadline can end the
   process before any configured grace.

### 3.3 Go backend (`os/signal`)

1. The manager owns one channel registered with `signal.Notify` for its
   subscribed signals only.
   - Release calls `signal.Stop` on that channel only. It never calls
     `signal.Reset` or `signal.Ignore`, and never changes a signal it did
     not subscribe.
   - Other `Notify` channels in the process keep working. The Go runtime,
     not the manager, owns the OS dispositions.
2. Because `os/signal` has no disposition query, the native rules in 3.1
   (foreign-handler refusal, `SIG_IGN` skip, saved-action restore) are not
   provided in Go. Go scope is channel ownership only. Go qualification tests
   cover channel registration and stop, not disposition restoration.
3. **Windows.** `os/signal` delivers both Ctrl+C and Ctrl+Break as
   `os.Interrupt`, and delivers close, logoff and shutdown as `SIGTERM`. In
   Go on Windows:
   - `int` covers Ctrl+C and Ctrl+Break.
   - `term` covers close, logoff and shutdown.
   - Subscribing `quit` is refused with `UnsupportedSignal`.

   This coarse mapping is declared, and differs from the Rust native backend.

### 3.4 Capability matrix

| Runtime       | Receivable ids        | Ignored-at-start skip | Foreign-handler refusal                             | Disposition restore          | Exact Windows console event |
| ------------- | --------------------- | --------------------- | --------------------------------------------------- | ---------------------------- | --------------------------- |
| Rust, Unix    | catchable catalog ids | yes                   | yes                                                 | yes                          | n/a                         |
| Rust, Windows | `int`, `quit`, `term` | n/a                   | handler chain (returns `FALSE` when not subscribed) | handler removed              | yes                         |
| Go, Unix      | catchable catalog ids | no (runtime-owned)    | no (runtime-owned)                                  | `signal.Stop` on own channel | n/a                         |
| Go, Windows   | `int`, `term`         | n/a                   | n/a                                                 | `signal.Stop` on own channel | no (coarse, see 3.3)        |

## 4. Qualification

- **Reducer:** shared vectors with hand-written expected effects, run by the
  Rust and Go reducers.
- **Backend:** isolated child-process tests on Linux, macOS and Windows
  (each child signals only itself). They cover readiness, real delivery, a
  second interrupt during a blocked hook, stop before start, repeated stop and
  drop, `AlreadyActive`, and on native Unix `SIG_IGN` skip, foreign-handler
  refusal and restored dispositions after release (section 3.4 scopes Go).
  No test signals anything outside its own child process tree.
