// SPDX-License-Identifier: MIT OR Apache-2.0

package signal

// Signal manager policy reducer: section 2 of
// docs/design/sysprims-signal/signal-manager-contract.md. The pure-Go twin of
// crates/sysprims-signal/src/manager. It is pure: no os/signal, no
// goroutines, no clock reads. The shared vectors in
// testdata/conformance/signal-manager/reducer.vectors.json pin it.

import (
	"errors"
	"fmt"

	"github.com/3leaps/sysprims/catalog"
)

// Policy bounds and time limit (contract section 2.1).
const (
	// MaxNowMs is the largest accepted now_ms: 2^53 - 1.
	MaxNowMs uint64 = 1<<53 - 1
	// MinDoubleTapWindowMs is the smallest accepted double-tap window.
	MinDoubleTapWindowMs uint64 = 1
	// MaxDoubleTapWindowMs is the largest accepted double-tap window.
	MaxDoubleTapWindowMs uint64 = 60_000
	// MinManagerExitCode is the smallest accepted double-tap exit code.
	MinManagerExitCode = 1
	// MaxManagerExitCode is the largest accepted double-tap exit code.
	MaxManagerExitCode = 255
	// MaxGraceMs is the largest accepted grace period in milliseconds.
	MaxGraceMs uint64 = 86_400_000
)

// Shutdown and reload signal ids (contract section 2.1).
const (
	managerInt  = "int"
	managerTerm = "term"
	managerHup  = "hup"
)

// Policy validation errors (contract sections 1 and 2.1). Errors returned by
// NewManagerPolicy and DoubleTapFromCatalog wrap one of these; test with
// errors.Is.
var (
	ErrEmptySubscriptions          = errors.New("empty_subscriptions")
	ErrUnknownSignal               = errors.New("unknown_signal")
	ErrUncatchableSignal           = errors.New("uncatchable_signal")
	ErrDoubleTapWindowOutOfRange   = errors.New("double_tap_window_out_of_range")
	ErrDoubleTapExitCodeOutOfRange = errors.New("double_tap_exit_code_out_of_range")
	ErrDoubleTapWithoutInt         = errors.New("double_tap_without_int")
	ErrGraceOutOfRange             = errors.New("grace_out_of_range")
	ErrCatalogDoubleTapMissing     = errors.New("catalog_double_tap_missing")
)

// Reduce errors. Every error leaves the state unchanged. Errors returned by
// Reduce wrap one of these; test with errors.Is.
var (
	// ErrTimeOutOfRange: now_ms exceeds MaxNowMs (section 2.5 row 1).
	ErrTimeOutOfRange = errors.New("time_out_of_range")
	// ErrMissingExitCode: the catalog has no exit-code row for the shutdown
	// signal (section 2.1, force-exit codes).
	ErrMissingExitCode = errors.New("missing_exit_code")
	// ErrDeadlineOverflow: now_ms + grace_ms exceeds MaxNowMs, so no accepted
	// event could reach the deadline (section 2.1, row 11). The state is left
	// unchanged.
	ErrDeadlineOverflow = errors.New("deadline_overflow")
)

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

// DoubleTap configures the double tap: a second int within WindowMs of the
// previous one forces an exit with ExitCode (contract section 2.1, section 2.5
// row 9). The window boundary is inclusive.
type DoubleTap struct {
	// WindowMs is the window in milliseconds, 1..=60000.
	WindowMs uint64
	// ExitCode is the force-exit code, 1..=255.
	ExitCode int
}

// DoubleTapFromCatalog returns the catalog defaults: the int signal's
// double_tap_defaults ({2000, 130} in the pinned catalog), per contract
// section 2.1.
func DoubleTapFromCatalog() (DoubleTap, error) {
	sig, ok := catalog.SignalByID(managerInt)
	if !ok || sig.DoubleTapDefaults == nil || sig.DoubleTapDefaults.WindowSeconds < 0 {
		return DoubleTap{}, ErrCatalogDoubleTapMissing
	}
	d := sig.DoubleTapDefaults
	return DoubleTap{WindowMs: uint64(d.WindowSeconds) * 1000, ExitCode: d.ExitCode}, nil
}

// GraceMs holds the per-shutdown-signal grace periods (contract section 2.1).
// nil means no deadline; a pointer to 0 forces an exit at once (section 2.5
// row 10). Bounds: 0..=86400000.
type GraceMs struct {
	Int  *uint64
	Term *uint64
}

// ManagerPolicy is a validated signal manager policy (contract section 2.1).
// It can only be built by NewManagerPolicy or DefaultManagerPolicy, so every
// instance satisfies the section 2.1 bounds. It is immutable.
type ManagerPolicy struct {
	subscriptions []string // catalog ids, deduplicated, in catalog order
	doubleTap     *DoubleTap
	graceInt      *uint64
	graceTerm     *uint64
}

// DefaultManagerPolicy returns the default policy: subscriptions {int, term},
// no double tap, no grace (contract section 2.1).
func DefaultManagerPolicy() *ManagerPolicy {
	return &ManagerPolicy{subscriptions: catalogOrder([]string{managerInt, managerTerm})}
}

// NewManagerPolicy builds and validates a policy (contract sections 1 and
// 2.1). subscriptions are exact catalog signal ids ("term"); duplicates are
// merged. A nil doubleTap disables the double tap.
//
// Platform receivability (UnsupportedSignal on Windows, section 1) is checked
// by the OS backend at start, not here: the reducer is the same on every OS.
func NewManagerPolicy(subscriptions []string, doubleTap *DoubleTap, grace GraceMs) (*ManagerPolicy, error) {
	if len(subscriptions) == 0 {
		return nil, ErrEmptySubscriptions
	}
	ids := make([]string, 0, len(subscriptions))
	for _, id := range subscriptions {
		sig, ok := catalog.SignalByID(id)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownSignal, id)
		}
		if !sig.Capabilities.Catchable {
			return nil, fmt.Errorf("%w: %s cannot be caught and cannot be subscribed", ErrUncatchableSignal, sig.ID)
		}
		ids = append(ids, sig.ID)
	}
	p := &ManagerPolicy{subscriptions: catalogOrder(ids)}
	if doubleTap != nil {
		if doubleTap.WindowMs < MinDoubleTapWindowMs || doubleTap.WindowMs > MaxDoubleTapWindowMs {
			return nil, fmt.Errorf("%w: window_ms %d is outside %d..=%d",
				ErrDoubleTapWindowOutOfRange, doubleTap.WindowMs, MinDoubleTapWindowMs, MaxDoubleTapWindowMs)
		}
		if doubleTap.ExitCode < MinManagerExitCode || doubleTap.ExitCode > MaxManagerExitCode {
			return nil, fmt.Errorf("%w: exit_code %d is outside %d..=%d",
				ErrDoubleTapExitCodeOutOfRange, doubleTap.ExitCode, MinManagerExitCode, MaxManagerExitCode)
		}
		// A double tap without int could never fire (contract section 2.1).
		if !p.Subscribed(managerInt) {
			return nil, ErrDoubleTapWithoutInt
		}
		dt := *doubleTap
		p.doubleTap = &dt
	}
	for _, g := range []struct {
		signal string
		grace  *uint64
	}{{managerInt, grace.Int}, {managerTerm, grace.Term}} {
		if g.grace != nil && *g.grace > MaxGraceMs {
			return nil, fmt.Errorf("%w: grace_ms %d for %s exceeds %d", ErrGraceOutOfRange, *g.grace, g.signal, MaxGraceMs)
		}
	}
	p.graceInt = copyU64(grace.Int)
	p.graceTerm = copyU64(grace.Term)
	return p, nil
}

func copyU64(v *uint64) *uint64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

// catalogOrder deduplicates catalog ids and orders them as the catalog does.
func catalogOrder(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, s := range catalog.Signals() {
		for _, id := range ids {
			if id == s.ID {
				out = append(out, s.ID)
				break
			}
		}
	}
	return out
}

// Subscriptions returns the subscribed catalog ids in catalog order.
func (p *ManagerPolicy) Subscriptions() []string {
	return append([]string(nil), p.subscriptions...)
}

// DoubleTap returns the double-tap configuration and whether it is enabled.
func (p *ManagerPolicy) DoubleTap() (DoubleTap, bool) {
	if p.doubleTap == nil {
		return DoubleTap{}, false
	}
	return *p.doubleTap, true
}

// GraceMs returns a copy of the per-shutdown-signal grace periods.
func (p *ManagerPolicy) GraceMs() GraceMs {
	return GraceMs{Int: copyU64(p.graceInt), Term: copyU64(p.graceTerm)}
}

// Subscribed reports whether id is a subscribed catalog id.
func (p *ManagerPolicy) Subscribed(id string) bool {
	for _, s := range p.subscriptions {
		if s == id {
			return true
		}
	}
	return false
}

func (p *ManagerPolicy) graceFor(shutdownSignal string) *uint64 {
	if shutdownSignal == managerInt {
		return p.graceInt
	}
	return p.graceTerm
}

// ---------------------------------------------------------------------------
// State, events, effects
// ---------------------------------------------------------------------------

// ManagerPhaseKind is the reducer phase (contract section 2.2).
type ManagerPhaseKind uint8

const (
	// PhaseRunning: listening, no shutdown requested.
	PhaseRunning ManagerPhaseKind = iota
	// PhaseShuttingDown: shutdown was requested by int or term.
	PhaseShuttingDown
	// PhaseStopped: the listener stopped. Terminal.
	PhaseStopped
)

// String returns the contract spelling: running, shutting_down or stopped.
func (k ManagerPhaseKind) String() string {
	switch k {
	case PhaseRunning:
		return "running"
	case PhaseShuttingDown:
		return "shutting_down"
	case PhaseStopped:
		return "stopped"
	default:
		return fmt.Sprintf("ManagerPhaseKind(%d)", uint8(k))
	}
}

// ManagerPhase is the reducer phase with its shutting_down data (contract
// section 2.2). Signal and the deadline are set only in PhaseShuttingDown.
type ManagerPhase struct {
	Kind ManagerPhaseKind
	// Signal is the shutdown signal's catalog id.
	Signal string
	// DeadlineMs is the grace deadline; valid only when HasDeadline.
	DeadlineMs  uint64
	HasDeadline bool
}

// ManagerState is the reducer state (contract section 2.2). The zero value is
// the initial state: running, no int seen, clock at 0. Fields are read-only
// outside the reducer.
type ManagerState struct {
	phase      ManagerPhase
	lastIntMs  uint64
	hasLastInt bool
	clockMs    uint64
}

// NewManagerState returns the initial state.
func NewManagerState() *ManagerState { return &ManagerState{} }

// Phase returns the current phase.
func (s *ManagerState) Phase() ManagerPhase { return s.phase }

// LastIntMs returns the time of the last int delivery that did not force an
// exit, and whether there was one.
func (s *ManagerState) LastIntMs() (uint64, bool) { return s.lastIntMs, s.hasLastInt }

// ClockMs returns the latest accepted now_ms, starting at 0.
func (s *ManagerState) ClockMs() uint64 { return s.clockMs }

// ManagerEventKind is the reducer input kind (contract section 2.3).
type ManagerEventKind uint8

const (
	// EventSignal is an OS delivery or an injected test delivery.
	EventSignal ManagerEventKind = iota + 1
	// EventTick is the backend's wake while a deadline is pending.
	EventTick
	// EventShutdownComplete means the application finished its shutdown work.
	EventShutdownComplete
	// EventStop means a listener stop was requested.
	EventStop
)

// ManagerEvent is a reducer input (contract section 2.3). SignalID is used
// only by EventSignal; an id that is not a subscribed catalog id, including
// one outside the catalog, is ignored (section 2.5 row 8) apart from
// advancing the clock.
type ManagerEvent struct {
	Kind     ManagerEventKind
	SignalID string
	NowMs    uint64
}

// SignalEvent returns a signal event.
func SignalEvent(id string, nowMs uint64) ManagerEvent {
	return ManagerEvent{Kind: EventSignal, SignalID: id, NowMs: nowMs}
}

// TickEvent returns a tick event.
func TickEvent(nowMs uint64) ManagerEvent { return ManagerEvent{Kind: EventTick, NowMs: nowMs} }

// ShutdownCompleteEvent returns a shutdown-complete event.
func ShutdownCompleteEvent(nowMs uint64) ManagerEvent {
	return ManagerEvent{Kind: EventShutdownComplete, NowMs: nowMs}
}

// StopEvent returns a stop event.
func StopEvent(nowMs uint64) ManagerEvent { return ManagerEvent{Kind: EventStop, NowMs: nowMs} }

// ForceExitReason says why a force exit was requested (contract section 2.4).
type ForceExitReason uint8

const (
	// ForceExitDoubleTap: a second int within the double-tap window (row 9).
	ForceExitDoubleTap ForceExitReason = iota + 1
	// ForceExitGraceExpired: the shutdown grace deadline passed (row 4).
	ForceExitGraceExpired
	// ForceExitZeroGrace: the shutdown signal has a zero grace (row 10).
	ForceExitZeroGrace
)

// String returns the contract spelling: double_tap, grace_expired or
// zero_grace.
func (r ForceExitReason) String() string {
	switch r {
	case ForceExitDoubleTap:
		return "double_tap"
	case ForceExitGraceExpired:
		return "grace_expired"
	case ForceExitZeroGrace:
		return "zero_grace"
	default:
		return fmt.Sprintf("ForceExitReason(%d)", uint8(r))
	}
}

// ManagerEffectKind is the reducer output kind (contract section 2.4).
type ManagerEffectKind uint8

const (
	// EffectDeliver: run the registered handlers for Signal.
	EffectDeliver ManagerEffectKind = iota + 1
	// EffectShutdownRequested: begin shutting down (Signal is int or term).
	EffectShutdownRequested
	// EffectReloadRequested: reload (hup).
	EffectReloadRequested
	// EffectForceExitRequested: exit now with Code for Reason. The reducer
	// only reports this; an opt-in exit adapter acts on it (section 3).
	EffectForceExitRequested
	// EffectListenerStopped: release registrations and process ownership.
	// Emitted on every transition into stopped.
	EffectListenerStopped
)

// String returns the contract spelling of the effect kind.
func (k ManagerEffectKind) String() string {
	switch k {
	case EffectDeliver:
		return "deliver"
	case EffectShutdownRequested:
		return "shutdown_requested"
	case EffectReloadRequested:
		return "reload_requested"
	case EffectForceExitRequested:
		return "force_exit_requested"
	case EffectListenerStopped:
		return "listener_stopped"
	default:
		return fmt.Sprintf("ManagerEffectKind(%d)", uint8(k))
	}
}

// ManagerEffect is a reducer output (contract section 2.4). Signal is set for
// deliver and shutdown_requested; Code and Reason for force_exit_requested.
type ManagerEffect struct {
	Kind   ManagerEffectKind
	Signal string
	Code   int
	Reason ForceExitReason
}

// ---------------------------------------------------------------------------
// Reducer
// ---------------------------------------------------------------------------

// shutdownExitCode returns the force-exit code for a shutdown signal: the
// catalog exit-code row whose signal_id is the signal (int -> 130, term ->
// 143), per contract section 2.1.
func shutdownExitCode(signal string) (int, error) {
	for _, row := range catalog.ExitCodes() {
		if row.SignalID == signal {
			return row.Code, nil
		}
	}
	return 0, fmt.Errorf("%w: %s", ErrMissingExitCode, signal)
}

// saturatingSub returns a - b, or 0 when b > a. The clamp in row 3 keeps
// last_int_ms <= t, so the saturation never applies in practice.
func saturatingSub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

// Reduce applies one event (contract section 2.5). Rows are evaluated top to
// bottom and the first match wins. Effects are returned in the section 2.4
// emission order. On error the state is left unchanged.
func Reduce(state *ManagerState, ev ManagerEvent, p *ManagerPolicy) ([]ManagerEffect, error) {
	// Row 1.
	if ev.NowMs > MaxNowMs {
		return nil, fmt.Errorf("%w: now_ms %d exceeds %d", ErrTimeOutOfRange, ev.NowMs, MaxNowMs)
	}
	// Row 2.
	if state.phase.Kind == PhaseStopped {
		return nil, nil
	}
	// Work on a copy and commit only on success.
	next := *state
	// Row 3: clamp a reversed timestamp; time never moves backwards.
	t := max(ev.NowMs, next.clockMs)
	next.clockMs = t
	effects, err := reduceStep(&next, ev, t, p)
	if err != nil {
		return nil, err
	}
	*state = next
	return effects, nil
}

// reduceStep evaluates rows 4 to 13 of the section 2.5 table at clamped time t.
func reduceStep(s *ManagerState, ev ManagerEvent, t uint64, p *ManagerPolicy) ([]ManagerEffect, error) {
	stopped := ManagerPhase{Kind: PhaseStopped}

	// Row 4: an already-due grace deadline wins over every event type.
	if s.phase.Kind == PhaseShuttingDown && s.phase.HasDeadline && t >= s.phase.DeadlineMs {
		code, err := shutdownExitCode(s.phase.Signal)
		if err != nil {
			return nil, err
		}
		s.phase = stopped
		return []ManagerEffect{
			{Kind: EffectForceExitRequested, Code: code, Reason: ForceExitGraceExpired},
			{Kind: EffectListenerStopped},
		}, nil
	}

	switch ev.Kind {
	case EventStop:
		// Row 5.
		s.phase = stopped
		return []ManagerEffect{{Kind: EffectListenerStopped}}, nil
	case EventShutdownComplete:
		// Row 6.
		if s.phase.Kind == PhaseShuttingDown {
			s.phase = stopped
			return []ManagerEffect{{Kind: EffectListenerStopped}}, nil
		}
		// Row 7 (completion in running).
		return nil, nil
	case EventSignal:
	default:
		// Row 7 (any tick). An unknown kind is treated as a tick: it only
		// advances the clock.
		return nil, nil
	}

	// Row 8.
	sig := ev.SignalID
	if !p.Subscribed(sig) {
		return nil, nil
	}

	// Row 9: double tap.
	if sig == managerInt && p.doubleTap != nil && s.hasLastInt && saturatingSub(t, s.lastIntMs) <= p.doubleTap.WindowMs {
		s.phase = stopped
		return []ManagerEffect{
			{Kind: EffectDeliver, Signal: sig},
			{Kind: EffectForceExitRequested, Code: p.doubleTap.ExitCode, Reason: ForceExitDoubleTap},
			{Kind: EffectListenerStopped},
		}, nil
	}

	running := s.phase.Kind == PhaseRunning
	var effects []ManagerEffect
	switch {
	case running && (sig == managerInt || sig == managerTerm):
		grace := p.graceFor(sig)
		if grace != nil && *grace == 0 {
			// Row 10.
			code, err := shutdownExitCode(sig)
			if err != nil {
				return nil, err
			}
			s.phase = stopped
			return []ManagerEffect{
				{Kind: EffectDeliver, Signal: sig},
				{Kind: EffectShutdownRequested, Signal: sig},
				{Kind: EffectForceExitRequested, Code: code, Reason: ForceExitZeroGrace},
				{Kind: EffectListenerStopped},
			}, nil
		}
		// Row 11.
		phase := ManagerPhase{Kind: PhaseShuttingDown, Signal: sig}
		if grace != nil {
			// Both terms are bounded, so the sum cannot wrap; a deadline past
			// MaxNowMs could never be reached by an accepted event.
			deadline := t + *grace
			if deadline < t || deadline > MaxNowMs {
				return nil, fmt.Errorf("%w: deadline %d exceeds %d", ErrDeadlineOverflow, deadline, MaxNowMs)
			}
			phase.DeadlineMs = deadline
			phase.HasDeadline = true
		}
		s.phase = phase
		effects = []ManagerEffect{
			{Kind: EffectDeliver, Signal: sig},
			{Kind: EffectShutdownRequested, Signal: sig},
		}
	case running && sig == managerHup:
		// Row 12.
		effects = []ManagerEffect{{Kind: EffectDeliver, Signal: sig}, {Kind: EffectReloadRequested}}
	default:
		// Row 13.
		effects = []ManagerEffect{{Kind: EffectDeliver, Signal: sig}}
	}

	// An int that reached row 9 or later without forcing an exit opens a new
	// double-tap window.
	if sig == managerInt {
		s.lastIntMs = t
		s.hasLastInt = true
	}
	return effects, nil
}
