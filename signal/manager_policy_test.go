// SPDX-License-Identifier: MIT OR Apache-2.0

package signal

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/3leaps/sysprims/catalog"
)

const expectedManagerVectors = 36

// managerVectorsPath is the shared reducer vector file, relative to this
// package directory. SIGNAL_MANAGER_VECTORS overrides it for out-of-tree
// module runs.
func managerVectorsPath() string {
	if p := os.Getenv("SIGNAL_MANAGER_VECTORS"); p != "" {
		return p
	}
	return filepath.Join("..", "testdata", "conformance", "signal-manager", "reducer.vectors.json")
}

type managerVectorFile struct {
	Suite     string         `json:"suite"`
	MaxNowMs  uint64         `json:"max_now_ms"`
	ExitCodes map[string]int `json:"exit_codes"`
	Vectors   []struct {
		ID     string `json:"id"`
		Policy struct {
			Subscriptions []string `json:"subscriptions"`
			DoubleTap     *struct {
				WindowMs uint64 `json:"window_ms"`
				ExitCode int    `json:"exit_code"`
			} `json:"double_tap"`
			GraceMs struct {
				Int  *uint64 `json:"int"`
				Term *uint64 `json:"term"`
			} `json:"grace_ms"`
		} `json:"policy"`
		Steps []struct {
			Event struct {
				Type  string `json:"type"`
				ID    string `json:"id"`
				NowMs uint64 `json:"now_ms"`
			} `json:"event"`
			Effects []map[string]any `json:"effects"`
			Error   string           `json:"error"`
		} `json:"steps"`
		FinalPhase string `json:"final_phase"`
	} `json:"vectors"`
}

// managerReduceErrors maps the vector error spelling to the sentinel.
var managerReduceErrors = map[string]error{
	"time_out_of_range": ErrTimeOutOfRange,
	"missing_exit_code": ErrMissingExitCode,
	"deadline_overflow": ErrDeadlineOverflow,
}

func managerEffectJSON(e ManagerEffect) map[string]any {
	m := map[string]any{"effect": e.Kind.String()}
	switch e.Kind {
	case EffectDeliver, EffectShutdownRequested:
		m["signal"] = e.Signal
	case EffectForceExitRequested:
		m["code"] = float64(e.Code)
		m["reason"] = e.Reason.String()
	}
	return m
}

func TestManagerReducerVectors(t *testing.T) {
	path := filepath.Clean(managerVectorsPath())
	// #nosec G304 -- test reads the conformance fixture selected by the runner
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc managerVectorFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if doc.Suite != "signal-manager-reducer" {
		t.Fatalf("suite %q", doc.Suite)
	}
	if doc.MaxNowMs != MaxNowMs {
		t.Fatalf("max_now_ms %d, MaxNowMs %d", doc.MaxNowMs, MaxNowMs)
	}
	for id, want := range doc.ExitCodes {
		got, err := shutdownExitCode(id)
		if err != nil || got != want {
			t.Fatalf("catalog exit code for %s: got %d (%v), vectors assume %d", id, got, err, want)
		}
	}
	if len(doc.Vectors) != expectedManagerVectors {
		t.Fatalf("vector count %d changed (want %d); review the new vectors", len(doc.Vectors), expectedManagerVectors)
	}

	for _, v := range doc.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			var dt *DoubleTap
			if v.Policy.DoubleTap != nil {
				dt = &DoubleTap{WindowMs: v.Policy.DoubleTap.WindowMs, ExitCode: v.Policy.DoubleTap.ExitCode}
			}
			p, err := NewManagerPolicy(v.Policy.Subscriptions, dt,
				GraceMs{Int: v.Policy.GraceMs.Int, Term: v.Policy.GraceMs.Term})
			if err != nil {
				t.Fatalf("policy: %v", err)
			}
			state := NewManagerState()
			for i, step := range v.Steps {
				var ev ManagerEvent
				switch step.Event.Type {
				case "signal":
					ev = SignalEvent(step.Event.ID, step.Event.NowMs)
				case "tick":
					ev = TickEvent(step.Event.NowMs)
				case "shutdown_complete":
					ev = ShutdownCompleteEvent(step.Event.NowMs)
				case "stop":
					ev = StopEvent(step.Event.NowMs)
				default:
					t.Fatalf("step %d: unknown event type %q", i, step.Event.Type)
				}
				before := *state
				effects, err := Reduce(state, ev, p)
				if step.Error != "" {
					wantErr, known := managerReduceErrors[step.Error]
					if !known {
						t.Fatalf("step %d: unknown vector error %q", i, step.Error)
					}
					if !errors.Is(err, wantErr) {
						t.Fatalf("step %d: want error %s, got %v (effects %v)", i, step.Error, err, effects)
					}
					if *state != before {
						t.Fatalf("step %d: error changed the state", i)
					}
					continue
				}
				if err != nil {
					t.Fatalf("step %d: unexpected error %v", i, err)
				}
				got := make([]map[string]any, 0, len(effects))
				for _, e := range effects {
					got = append(got, managerEffectJSON(e))
				}
				want := step.Effects
				if want == nil {
					want = []map[string]any{}
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("step %d: effects\n got  %v\n want %v", i, got, want)
				}
			}
			if got := state.Phase().Kind.String(); got != v.FinalPhase {
				t.Fatalf("final phase %s, want %s", got, v.FinalPhase)
			}
		})
	}
}

func u64p(v uint64) *uint64 { return &v }

func TestDefaultManagerPolicy(t *testing.T) {
	p := DefaultManagerPolicy()
	if got := p.Subscriptions(); !reflect.DeepEqual(got, []string{"int", "term"}) {
		t.Fatalf("subscriptions %v", got)
	}
	if _, ok := p.DoubleTap(); ok {
		t.Fatal("default policy has a double tap")
	}
	if g := p.GraceMs(); g.Int != nil || g.Term != nil {
		t.Fatalf("default policy has grace %+v", g)
	}
	q, err := NewManagerPolicy([]string{"term", "int", "term"}, nil, GraceMs{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, q) {
		t.Fatalf("default %+v != explicit %+v", p, q)
	}
}

func TestDoubleTapFromCatalog(t *testing.T) {
	d, err := DoubleTapFromCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if d != (DoubleTap{WindowMs: 2000, ExitCode: 130}) {
		t.Fatalf("got %+v", d)
	}
	sig, _ := catalog.SignalByID("int")
	if d.WindowMs != uint64(sig.DoubleTapDefaults.WindowSeconds)*1000 || d.ExitCode != sig.DoubleTapDefaults.ExitCode {
		t.Fatalf("%+v does not match catalog %+v", d, *sig.DoubleTapDefaults)
	}
	if _, err := NewManagerPolicy([]string{"int"}, &d, GraceMs{}); err != nil {
		t.Fatal(err)
	}
}

func TestManagerShutdownExitCodesFromCatalog(t *testing.T) {
	for id, name := range map[string]string{"int": "EXIT_SIGNAL_INT", "term": "EXIT_SIGNAL_TERM"} {
		row, err := catalog.ExitCodeByName(name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := shutdownExitCode(id)
		if err != nil || got != row.Code {
			t.Fatalf("%s: got %d (%v), want %d", id, got, err, row.Code)
		}
	}
}

func TestManagerPolicyErrors(t *testing.T) {
	dt := func(w uint64, c int) *DoubleTap { return &DoubleTap{WindowMs: w, ExitCode: c} }
	cases := []struct {
		name  string
		subs  []string
		dt    *DoubleTap
		grace GraceMs
		want  error
	}{
		{"empty", nil, nil, GraceMs{}, ErrEmptySubscriptions},
		{"empty slice", []string{}, nil, GraceMs{}, ErrEmptySubscriptions},
		{"unknown", []string{"int", "nope"}, nil, GraceMs{}, ErrUnknownSignal},
		{"name not id", []string{"SIGTERM"}, nil, GraceMs{}, ErrUnknownSignal},
		{"alias not id", []string{"TERM"}, nil, GraceMs{}, ErrUnknownSignal},
		{"empty id", []string{""}, nil, GraceMs{}, ErrUnknownSignal},
		{"kill", []string{"int", "kill"}, nil, GraceMs{}, ErrUncatchableSignal},
		{"window 0", []string{"int"}, dt(0, 130), GraceMs{}, ErrDoubleTapWindowOutOfRange},
		{"window max+1", []string{"int"}, dt(MaxDoubleTapWindowMs+1, 130), GraceMs{}, ErrDoubleTapWindowOutOfRange},
		{"window huge", []string{"int"}, dt(math.MaxUint64, 130), GraceMs{}, ErrDoubleTapWindowOutOfRange},
		{"code 0", []string{"int"}, dt(2000, 0), GraceMs{}, ErrDoubleTapExitCodeOutOfRange},
		{"code -1", []string{"int"}, dt(2000, -1), GraceMs{}, ErrDoubleTapExitCodeOutOfRange},
		{"code 256", []string{"int"}, dt(2000, 256), GraceMs{}, ErrDoubleTapExitCodeOutOfRange},
		{"double tap without int", []string{"term"}, dt(2000, 130), GraceMs{}, ErrDoubleTapWithoutInt},
		{"double tap without int (hup, usr1)", []string{"hup", "usr1"}, dt(2000, 130), GraceMs{}, ErrDoubleTapWithoutInt},
		{"int grace max+1", []string{"int"}, nil, GraceMs{Int: u64p(MaxGraceMs + 1)}, ErrGraceOutOfRange},
		{"term grace max+1", []string{"int"}, nil, GraceMs{Term: u64p(MaxGraceMs + 1)}, ErrGraceOutOfRange},
		{"term grace huge", []string{"int"}, nil, GraceMs{Term: u64p(math.MaxUint64)}, ErrGraceOutOfRange},
	}
	for _, c := range cases {
		p, err := NewManagerPolicy(c.subs, c.dt, c.grace)
		if !errors.Is(err, c.want) || p != nil {
			t.Errorf("%s: got (%v, %v), want %v", c.name, p, err, c.want)
		}
	}

	ok := []struct {
		name  string
		dt    *DoubleTap
		grace GraceMs
	}{
		{"window min", dt(MinDoubleTapWindowMs, 130), GraceMs{}},
		{"window max", dt(MaxDoubleTapWindowMs, 130), GraceMs{}},
		{"code min", dt(2000, MinManagerExitCode), GraceMs{}},
		{"code max", dt(2000, MaxManagerExitCode), GraceMs{}},
		{"grace bounds", nil, GraceMs{Int: u64p(0), Term: u64p(MaxGraceMs)}},
	}
	for _, c := range ok {
		if _, err := NewManagerPolicy([]string{"int", "term"}, c.dt, c.grace); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	for _, s := range catalog.Signals() {
		_, err := NewManagerPolicy([]string{s.ID}, nil, GraceMs{})
		if (err == nil) != s.Capabilities.Catchable {
			t.Errorf("%s: catchable %v, err %v", s.ID, s.Capabilities.Catchable, err)
		}
	}
}

func TestManagerPolicyIsImmutable(t *testing.T) {
	g := u64p(1000)
	d := &DoubleTap{WindowMs: 2000, ExitCode: 130}
	p, err := NewManagerPolicy([]string{"int", "term"}, d, GraceMs{Int: g})
	if err != nil {
		t.Fatal(err)
	}
	*g = MaxGraceMs + 1
	d.WindowMs = 0
	if got := p.GraceMs(); *got.Int != 1000 {
		t.Fatalf("grace aliased caller memory: %d", *got.Int)
	}
	if got, _ := p.DoubleTap(); got.WindowMs != 2000 {
		t.Fatalf("double tap aliased caller memory: %+v", got)
	}
	subs := p.Subscriptions()
	subs[0] = "kill"
	if p.Subscriptions()[0] != "int" {
		t.Fatal("Subscriptions aliased internal slice")
	}
}

func mustReduce(t *testing.T, s *ManagerState, ev ManagerEvent, p *ManagerPolicy, want []ManagerEffect) {
	t.Helper()
	got, err := Reduce(s, ev, p)
	if err != nil {
		t.Fatalf("%+v: %v", ev, err)
	}
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v:\n got  %+v\n want %+v", ev, got, want)
	}
}

// Row 3: the double-tap window is measured from the clamped time, and the
// clamped time is what a non-exiting int records.
func TestManagerClampAppliesToDoubleTapWindow(t *testing.T) {
	p, err := NewManagerPolicy([]string{"int", "term"}, &DoubleTap{WindowMs: 2000, ExitCode: 130}, GraceMs{})
	if err != nil {
		t.Fatal(err)
	}
	s := NewManagerState()
	mustReduce(t, s, SignalEvent("int", 0), p, []ManagerEffect{
		{Kind: EffectDeliver, Signal: "int"}, {Kind: EffectShutdownRequested, Signal: "int"},
	})
	mustReduce(t, s, TickEvent(5000), p, nil)
	// Clamped to 5000: 5000 - 0 is outside the window.
	mustReduce(t, s, SignalEvent("int", 1000), p, []ManagerEffect{{Kind: EffectDeliver, Signal: "int"}})
	if last, ok := s.LastIntMs(); s.ClockMs() != 5000 || !ok || last != 5000 {
		t.Fatalf("clock %d, last int %d/%v", s.ClockMs(), last, ok)
	}
	mustReduce(t, s, SignalEvent("int", 7000), p, []ManagerEffect{
		{Kind: EffectDeliver, Signal: "int"},
		{Kind: EffectForceExitRequested, Code: 130, Reason: ForceExitDoubleTap},
		{Kind: EffectListenerStopped},
	})
}

// Row 3: a reversed shutdown signal computes its deadline from the clamped
// time, never from the earlier timestamp.
func TestManagerClampAppliesToDeadlineBase(t *testing.T) {
	p, err := NewManagerPolicy([]string{"int", "term"}, nil, GraceMs{Term: u64p(1000)})
	if err != nil {
		t.Fatal(err)
	}
	s := NewManagerState()
	mustReduce(t, s, TickEvent(5000), p, nil)
	mustReduce(t, s, SignalEvent("term", 1000), p, []ManagerEffect{
		{Kind: EffectDeliver, Signal: "term"}, {Kind: EffectShutdownRequested, Signal: "term"},
	})
	want := ManagerPhase{Kind: PhaseShuttingDown, Signal: "term", DeadlineMs: 6000, HasDeadline: true}
	if s.Phase() != want {
		t.Fatalf("phase %+v, want %+v", s.Phase(), want)
	}
	mustReduce(t, s, TickEvent(5999), p, nil)
	mustReduce(t, s, TickEvent(6000), p, []ManagerEffect{
		{Kind: EffectForceExitRequested, Code: 143, Reason: ForceExitGraceExpired},
		{Kind: EffectListenerStopped},
	})
}

// Row 2 precedes row 3: a stopped state ignores events and keeps its clock.
func TestManagerStoppedIsTerminalAndKeepsClock(t *testing.T) {
	p := DefaultManagerPolicy()
	s := NewManagerState()
	mustReduce(t, s, StopEvent(10), p, []ManagerEffect{{Kind: EffectListenerStopped}})
	before := *s
	for _, ev := range []ManagerEvent{
		SignalEvent("term", 20), SignalEvent("int", 30), TickEvent(40), ShutdownCompleteEvent(50), StopEvent(60),
	} {
		mustReduce(t, s, ev, p, nil)
	}
	if *s != before {
		t.Fatalf("stopped state changed: %+v -> %+v", before, *s)
	}
}

// Contract section 2.1: a double tap needs int in subscriptions.
func TestManagerDoubleTapWithoutInt(t *testing.T) {
	d := &DoubleTap{WindowMs: 2000, ExitCode: 130}
	for _, subs := range [][]string{{"term"}, {"hup", "term"}, {"usr1"}} {
		if _, err := NewManagerPolicy(subs, d, GraceMs{}); !errors.Is(err, ErrDoubleTapWithoutInt) {
			t.Errorf("%v: got %v, want ErrDoubleTapWithoutInt", subs, err)
		}
	}
	if ErrDoubleTapWithoutInt.Error() != "double_tap_without_int" {
		t.Fatalf("code %q", ErrDoubleTapWithoutInt.Error())
	}
	if _, err := NewManagerPolicy([]string{"term"}, nil, GraceMs{}); err != nil {
		t.Fatalf("term without double tap: %v", err)
	}
	if _, err := NewManagerPolicy([]string{"term", "int"}, d, GraceMs{}); err != nil {
		t.Fatalf("int and term with double tap: %v", err)
	}
}
