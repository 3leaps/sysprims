// SPDX-License-Identifier: MIT OR Apache-2.0

package signal

// Signal manager runtime: section 3 of
// docs/design/sysprims-signal/signal-manager-contract.md, Go backend
// (section 3.3). The policy decisions are made by the pure reducer in
// manager_policy.go; this file only turns os/signal deliveries into reducer
// events and carries out the effects.
//
// Go scope is channel ownership only (sections 3.3 and 3.4): the Go runtime,
// not the manager, owns the OS dispositions. There is no SIG_IGN skip, no
// foreign-handler refusal and no disposition restore.

import (
	"errors"
	"fmt"
	"os"
	ossignal "os/signal"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Lifecycle errors (contract section 3). Errors returned by Manager methods
// wrap one of these; test with errors.Is.
var (
	// ErrAlreadyActive: another manager is active in this process. Only one
	// manager can be active per process.
	ErrAlreadyActive = errors.New("already_active")
	// ErrStopped: Stop was called on this manager. A stopped manager is never
	// restarted; create a new one instead.
	ErrStopped = errors.New("stopped")
	// ErrAlreadyStarted: Start was already called on this manager.
	ErrAlreadyStarted = errors.New("already_started")
	// ErrNotSubscribed: the signal is not in the manager's policy
	// subscriptions, so a handler for it could never run.
	ErrNotSubscribed = errors.New("not_subscribed")
	// ErrUnsupportedSignal: a subscribed signal cannot be received on this
	// OS (contract sections 1 and 3.3). On Windows only int and term can be
	// received.
	ErrUnsupportedSignal = errors.New("unsupported_signal")
)

// errNilCallback is returned by Handle for a nil handler.
var errNilCallback = errors.New("nil callback")

// managerActive is the process-wide active flag: exactly one manager can be
// active per process (contract section 3). It is set by Start and cleared at
// listener_stopped.
var managerActive atomic.Bool

// sigChanCapacity buffers os/signal deliveries while the dispatch goroutine is
// busy. os/signal never blocks on a full channel; it drops, and POSIX
// signals of the same number can coalesce anyway (contract section 3).
const sigChanCapacity = 16

// DiagnosticKind says what a Diagnostic reports.
type DiagnosticKind uint8

const (
	// DiagnosticHandlerPanicked: a signal handler panicked. Later handlers and
	// hooks still ran. Signal is the delivered signal.
	DiagnosticHandlerPanicked DiagnosticKind = iota + 1
	// DiagnosticHookPanicked: a shutdown hook panicked. Later hooks still ran.
	// Signal is the shutdown signal.
	DiagnosticHookPanicked
	// DiagnosticForceExitRequested: the policy requested a force exit with
	// Code for Reason. Signal is the signal that triggered it (the shutdown
	// signal for grace_expired, int for double_tap). The exit adapter, if
	// one is set, runs after this diagnostic.
	DiagnosticForceExitRequested
	// DiagnosticExitAdapterPanicked: the exit adapter panicked. The release
	// that follows still ran. Code is the requested exit code.
	DiagnosticExitAdapterPanicked
	// DiagnosticReduceFailed: the reducer refused an event (Err wraps the
	// reducer sentinel). The event was dropped, except that a stop still
	// releases. Not reachable with the runtime's own clock.
	DiagnosticReduceFailed
)

// String returns the contract spelling: handler_panicked, hook_panicked,
// force_exit_requested, exit_adapter_panicked or reduce_failed.
func (k DiagnosticKind) String() string {
	switch k {
	case DiagnosticHandlerPanicked:
		return "handler_panicked"
	case DiagnosticHookPanicked:
		return "hook_panicked"
	case DiagnosticForceExitRequested:
		return "force_exit_requested"
	case DiagnosticExitAdapterPanicked:
		return "exit_adapter_panicked"
	case DiagnosticReduceFailed:
		return "reduce_failed"
	default:
		return fmt.Sprintf("DiagnosticKind(%d)", uint8(k))
	}
}

// Diagnostic is a typed report from the manager. It never carries panic
// payload text. Code is set for DiagnosticForceExitRequested and
// DiagnosticExitAdapterPanicked, Reason only for
// DiagnosticForceExitRequested, and Err only for DiagnosticReduceFailed.
type Diagnostic struct {
	Kind   DiagnosticKind
	Signal string
	Code   int
	Reason ForceExitReason
	Err    error
}

// Readiness is returned by Start once os/signal registration is in place.
type Readiness struct {
	// Subscribed lists the catalog ids registered with os/signal, in
	// catalog order.
	Subscribed []string
	// Skipped lists subscribed ids that were not registered. It is always
	// empty in Go: os/signal has no disposition query, so the native
	// SIG_IGN skip does not apply (contract section 3.3).
	Skipped []string
}

// ProcessExitAdapter is an exit adapter that ends the process with
// os.Exit(code). Install it with SetExitAdapter to make a force exit end the
// process. os.Exit runs no deferred functions.
func ProcessExitAdapter(code int) {
	os.Exit(code)
}

// Registration is a signal handler registered with Handle.
type Registration struct {
	m       *Manager
	signal  string
	fn      func(signal string)
	removed atomic.Bool
}

// Unregister removes the handler. It is idempotent. A handler that is
// already running is not interrupted.
func (r *Registration) Unregister() {
	if r == nil || r.removed.Swap(true) {
		return
	}
	m := r.m
	m.mu.Lock()
	defer m.mu.Unlock()
	regs := m.handlers[r.signal]
	for i, x := range regs {
		if x == r {
			m.handlers[r.signal] = append(regs[:i:i], regs[i+1:]...)
			break
		}
	}
}

// Manager receives OS signals for a fixed policy and runs the registered
// handlers and shutdown hooks (contract section 3).
//
// Construction is inert: NewManager registers nothing. Start registers one
// os/signal channel for the subscribed signals; the reducer then runs on a
// dispatch goroutine, and handlers and hooks run in order on a separate
// callback goroutine. A Manager is used once: after it stops it cannot be
// started again.
//
// All methods are safe for concurrent use, and Stop may be called from a
// handler or hook.
type Manager struct {
	policy *ManagerPolicy

	mu          sync.Mutex
	handlers    map[string][]*Registration
	hooks       []func()
	hooksTaken  bool // the hook chain has started; later hooks never run
	sinks       []func(Diagnostic)
	exitAdapter func(code int)
	started     bool
	stopReq     bool

	stopCh   chan struct{} // closed once by Stop
	stopOnce sync.Once
	done     chan struct{} // closed at listener_stopped
	doneOnce sync.Once
	// releaseOnce guards release.
	releaseOnce sync.Once
	stopped     atomic.Bool

	// Set by Start.
	sigCh    chan os.Signal
	complete chan struct{} // shutdown_complete from the callback goroutine
	work     *callbackQueue
	// workerDone is closed when the callback goroutine has drained its queue
	// and exited.
	workerDone chan struct{}

	// inject is nil in production. Tests in this package set it before Start
	// to deliver signal events without the OS.
	inject chan string
}

// NewManager returns an inert manager for policy p. A nil p uses
// DefaultManagerPolicy. Nothing is registered until Start.
func NewManager(p *ManagerPolicy) *Manager {
	if p == nil {
		p = DefaultManagerPolicy()
	}
	return &Manager{
		policy:     p,
		handlers:   make(map[string][]*Registration),
		stopCh:     make(chan struct{}),
		done:       make(chan struct{}),
		workerDone: make(chan struct{}),
	}
}

// Handle registers fn to run on the callback goroutine each time signal (a
// catalog id such as "term") is delivered. Handlers for one signal run in
// registration order. The signal must be subscribed by the policy, otherwise
// the error wraps ErrNotSubscribed. Handle may be called before or after
// Start.
func (m *Manager) Handle(signal string, fn func(signal string)) (*Registration, error) {
	if fn == nil {
		return nil, errNilCallback
	}
	if !m.policy.Subscribed(signal) {
		return nil, fmt.Errorf("%w: %q", ErrNotSubscribed, signal)
	}
	if _, ok := managerOSSignal(signal); !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedSignal, signal)
	}
	r := &Registration{m: m, signal: signal, fn: fn}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handlers[signal] = append(m.handlers[signal], r)
	return r, nil
}

// OnShutdown adds a shutdown hook. When shutdown is requested (int or term
// while running), hooks run on the callback goroutine in LIFO order, after
// the handlers for the shutdown signal. Each hook runs at most once. When the
// last hook returns the manager stops; with no hooks it stops at once. A nil
// fn is ignored.
func (m *Manager) OnShutdown(fn func()) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hooksTaken {
		// The chain has started; a late hook never runs.
		return
	}
	m.hooks = append(m.hooks, fn)
}

// OnDiagnostic adds a diagnostic sink. Sinks run in registration order.
// Panic diagnostics are emitted on the callback goroutine; force-exit
// diagnostics on the dispatch goroutine, so a sink can run on either and
// must be safe for concurrent use. A sink should return quickly: a slow sink
// delays the dispatch goroutine. A panicking sink is recovered and ignored. A
// nil fn is ignored.
func (m *Manager) OnDiagnostic(fn func(Diagnostic)) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sinks = append(m.sinks, fn)
}

// SetExitAdapter sets the exit adapter called with the exit code on the
// dispatch goroutine after a force_exit_requested diagnostic. The default is
// none: a force exit is only reported, and the manager never ends the
// process itself. Pass ProcessExitAdapter to end the process; nil removes
// the adapter.
func (m *Manager) SetExitAdapter(fn func(code int)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exitAdapter = fn
}

// Start registers the os/signal channel for the subscribed signals and
// starts the dispatch and callback goroutines. It returns once the channel
// is registered, so a signal sent after Start returns is observed.
//
// Errors: ErrEmptySubscriptions (a zero-value ManagerPolicy, which subscribes
// to nothing; build policies with NewManagerPolicy or DefaultManagerPolicy),
// ErrStopped (Stop was called), ErrAlreadyStarted, ErrAlreadyActive
// (another manager is active in the process) and ErrUnsupportedSignal (a
// subscription cannot be received on this OS). A failed Start registers
// nothing, and a manager whose Start failed with ErrAlreadyActive can be
// started later.
func (m *Manager) Start() (Readiness, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopReq {
		return Readiness{}, ErrStopped
	}
	if m.started {
		return Readiness{}, ErrAlreadyStarted
	}
	subs := m.policy.Subscriptions()
	// os/signal.Notify with no signals registers for every signal, so an
	// empty (zero-value) policy is refused before anything is taken.
	if len(subs) == 0 {
		return Readiness{}, ErrEmptySubscriptions
	}
	sigs := make([]os.Signal, 0, len(subs))
	ids := make(map[os.Signal]string, len(subs))
	for _, id := range subs {
		s, ok := managerOSSignal(id)
		if !ok {
			return Readiness{}, fmt.Errorf("%w: %s", ErrUnsupportedSignal, id)
		}
		sigs = append(sigs, s)
		ids[s] = id
	}
	if !managerActive.CompareAndSwap(false, true) {
		return Readiness{}, ErrAlreadyActive
	}
	m.started = true
	m.sigCh = make(chan os.Signal, sigChanCapacity)
	m.complete = make(chan struct{}, 1)
	m.work = newCallbackQueue()
	ossignal.Notify(m.sigCh, sigs...)

	start := time.Now()
	go m.callbackLoop()
	go m.dispatch(start, ids)
	return Readiness{Subscribed: subs, Skipped: []string{}}, nil
}

// Stop requests a listener stop. It never blocks: it only wakes the dispatch
// goroutine, which releases the registration. It is idempotent, and may be
// called from a handler or hook. Before Start it is sticky: the manager is
// stopped at once and a later Start returns ErrStopped.
func (m *Manager) Stop() {
	m.mu.Lock()
	m.stopReq = true
	started := m.started
	m.mu.Unlock()
	if !started {
		// Never started: nothing is registered, so there is nothing to
		// release. Waiters are released at once.
		m.markStopped()
		return
	}
	m.stopOnce.Do(func() { close(m.stopCh) })
}

// Wait blocks until the listener has stopped (listener_stopped): after Stop,
// after shutdown completion, or after a force exit. For a manager stopped
// before Start it returns at once. It does not wait for the callback
// goroutine: a handler or hook that is still running can outlive it.
//
// Do not call Wait from a handler or a shutdown hook. They run on the
// callback goroutine, which must finish the hook chain before the manager
// can stop, so Wait there blocks forever unless a stop or grace deadline
// ends the listener. Call Stop from a callback instead.
func (m *Manager) Wait() {
	<-m.done
}

// Stopped reports whether the listener has stopped.
func (m *Manager) Stopped() bool {
	return m.stopped.Load()
}

func (m *Manager) markStopped() {
	m.doneOnce.Do(func() {
		m.stopped.Store(true)
		close(m.done)
	})
}

// dispatch owns the reducer state. now_ms is the monotonic time since start.
func (m *Manager) dispatch(start time.Time, ids map[os.Signal]string) {
	// Normally a no-op: every listener_stopped path has released already.
	// It covers an exit adapter that ends this goroutine with Goexit.
	defer m.release()
	state := NewManagerState()
	nowMs := func() uint64 { return elapsedMs(time.Since(start)) }
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	var timerC <-chan time.Time
	stopCh := m.stopCh

	for {
		var ev ManagerEvent
		select {
		case s := <-m.sigCh:
			id, ok := ids[s]
			if !ok {
				continue
			}
			ev = SignalEvent(id, nowMs())
		case id := <-m.inject:
			ev = SignalEvent(id, nowMs())
		case <-stopCh:
			stopCh = nil
			ev = StopEvent(nowMs())
		case <-m.complete:
			ev = ShutdownCompleteEvent(nowMs())
		case <-timerC:
			timerC = nil
			ev = TickEvent(nowMs())
		}

		prev := state.Phase()
		effects, err := Reduce(state, ev, m.policy)
		if err != nil {
			// Not reachable with this clock: now_ms stays far below MaxNowMs
			// and the catalog carries the int and term exit codes. The state
			// is unchanged and the event is dropped, but a stop must always
			// release.
			m.emit(Diagnostic{Kind: DiagnosticReduceFailed, Signal: ev.SignalID, Err: err})
			if ev.Kind == EventStop {
				timer.Stop()
				m.release()
				return
			}
			continue
		}
		if m.apply(effects, ev, prev) {
			timer.Stop()
			return
		}

		if ph := state.Phase(); ph.Kind == PhaseShuttingDown && ph.HasDeadline {
			timer.Reset(untilDeadline(time.Since(start), ph.DeadlineMs))
			timerC = timer.C
		} else {
			timer.Stop()
			timerC = nil
		}
	}
}

// elapsedMs converts a monotonic elapsed time to now_ms, whole milliseconds.
func elapsedMs(elapsed time.Duration) uint64 {
	ms := elapsed.Milliseconds()
	if ms < 0 {
		return 0
	}
	return uint64(ms)
}

// untilDeadline returns how long to wait, after elapsed, until now_ms reaches
// deadlineMs. The pending deadline was set as t + grace_ms at a now_ms t that
// is not later than elapsed, so the remaining wait never exceeds MaxGraceMs.
func untilDeadline(elapsed time.Duration, deadlineMs uint64) time.Duration {
	now := elapsedMs(elapsed)
	if deadlineMs <= now {
		return 0
	}
	remaining := min(deadlineMs-now, MaxGraceMs)
	// Subtract the part of the current millisecond already elapsed, so the
	// timer fires when now_ms first equals the deadline.
	return time.Duration(remaining)*time.Millisecond - elapsed%time.Millisecond
}

// apply carries out effects in emission order. It returns true after
// listener_stopped.
func (m *Manager) apply(effects []ManagerEffect, ev ManagerEvent, prev ManagerPhase) bool {
	for _, e := range effects {
		switch e.Kind {
		case EffectDeliver:
			m.work.push(callbackItem{signal: e.Signal})
		case EffectShutdownRequested:
			m.work.push(callbackItem{signal: e.Signal, hooks: true})
		case EffectReloadRequested:
			// Reload has no callback of its own: the hup handlers were
			// queued by the preceding deliver.
		case EffectForceExitRequested:
			m.forceExit(e, forceExitSignal(e, ev, prev))
		case EffectListenerStopped:
			m.release()
			return true
		}
	}
	return false
}

// forceExitSignal names the signal behind a force exit: the shutdown signal
// for an expired grace, otherwise the signal of the event (int for a double
// tap, the shutdown signal for a zero grace).
func forceExitSignal(e ManagerEffect, ev ManagerEvent, prev ManagerPhase) string {
	if e.Reason == ForceExitGraceExpired {
		return prev.Signal
	}
	return ev.SignalID
}

// forceExit reports the force exit, then calls the exit adapter if one is
// set. It runs on the dispatch goroutine.
func (m *Manager) forceExit(e ManagerEffect, signal string) {
	m.emit(Diagnostic{Kind: DiagnosticForceExitRequested, Signal: signal, Code: e.Code, Reason: e.Reason})
	m.mu.Lock()
	adapter := m.exitAdapter
	m.mu.Unlock()
	if adapter == nil {
		return
	}
	// A panicking adapter must not prevent the release that follows. An
	// adapter that calls runtime.Goexit ends the dispatch goroutine; its
	// deferred release still runs.
	if panicked(func() { adapter(e.Code) }) {
		m.emit(Diagnostic{Kind: DiagnosticExitAdapterPanicked, Signal: signal, Code: e.Code})
	}
}

// release handles listener_stopped: it unregisters the manager's own
// channel (never signal.Reset or signal.Ignore), clears the process-wide
// active flag, and then releases waiters. It runs once: dispatch also defers
// it, so a dispatch goroutine ended by runtime.Goexit still releases, and a
// second call cannot clear another manager's active flag.
func (m *Manager) release() {
	m.releaseOnce.Do(func() {
		ossignal.Stop(m.sigCh)
		m.work.close()
		managerActive.Store(false)
		m.markStopped()
	})
}

// emit sends d to every sink, isolating sink panics.
func (m *Manager) emit(d Diagnostic) {
	m.mu.Lock()
	sinks := slices.Clone(m.sinks)
	m.mu.Unlock()
	for _, fn := range sinks {
		func() {
			defer func() { _ = recover() }()
			fn(d)
		}()
	}
}

// callbackLoop runs handlers and hooks in order until the queue is closed
// and drained.
func (m *Manager) callbackLoop() {
	defer close(m.workerDone)
	for {
		it, ok := m.work.pop()
		if !ok {
			return
		}
		if it.hooks {
			m.runHooks(it.signal)
		} else {
			m.runHandlers(it.signal)
		}
	}
}

func (m *Manager) runHandlers(signal string) {
	m.mu.Lock()
	regs := slices.Clone(m.handlers[signal])
	m.mu.Unlock()
	for _, r := range regs {
		if r.removed.Load() {
			continue
		}
		if panicked(func() { r.fn(signal) }) {
			m.emit(Diagnostic{Kind: DiagnosticHandlerPanicked, Signal: signal})
		}
	}
}

// runHooks takes the hooks registered so far and runs them, last
// registered first, so each runs once. A hook registered after the chain has
// started never runs (contract section 3). When the chain finishes it sends
// shutdown_complete.
func (m *Manager) runHooks(signal string) {
	m.mu.Lock()
	hooks := m.hooks
	m.hooks = nil
	m.hooksTaken = true
	m.mu.Unlock()
	for i := len(hooks) - 1; i >= 0; i-- {
		if panicked(hooks[i]) {
			m.emit(Diagnostic{Kind: DiagnosticHookPanicked, Signal: signal})
		}
	}
	// Capacity 1 and shutdown is requested at most once, so this never
	// blocks; after listener_stopped nobody reads it.
	select {
	case m.complete <- struct{}{}:
	default:
	}
}

// panicked runs fn and reports whether it panicked. The payload is dropped.
func panicked(fn func()) (p bool) {
	defer func() {
		if recover() != nil {
			p = true
		}
	}()
	fn()
	return false
}

// callbackItem is one unit of work for the callback goroutine: the handlers
// for signal, or (hooks) the shutdown hook chain for shutdown signal.
type callbackItem struct {
	signal string
	hooks  bool
}

// callbackQueue is an unbounded FIFO, so the dispatch goroutine never blocks
// on a slow handler or a blocked hook.
type callbackQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  []callbackItem
	closed bool
}

func newCallbackQueue() *callbackQueue {
	q := &callbackQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *callbackQueue) push(it callbackItem) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.items = append(q.items, it)
	q.cond.Signal()
}

// close stops further pushes. Queued items are still drained.
func (q *callbackQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.cond.Broadcast()
}

func (q *callbackQueue) pop() (callbackItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed {
		q.cond.Wait()
	}
	if len(q.items) == 0 {
		return callbackItem{}, false
	}
	it := q.items[0]
	q.items[0] = callbackItem{}
	q.items = q.items[1:]
	return it, true
}
