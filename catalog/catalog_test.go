// SPDX-License-Identifier: MIT OR Apache-2.0

package catalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// exportDir is the vendored process-catalog/v0 export. PROCESS_CATALOG_EXPORT_DIR
// overrides it for out-of-tree module runs.
func exportDir() string {
	if dir := os.Getenv("PROCESS_CATALOG_EXPORT_DIR"); dir != "" {
		return dir
	}
	return "../testdata/conformance/catalog/process-catalog-v0"
}

func loadJSON(t *testing.T, rel string) any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(exportDir(), rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	return v
}

// normalize round-trips a Go value through JSON so it compares equal to a
// decoded fixture (numbers become float64, maps become map[string]any).
func normalize(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

type obj = map[string]any

func errResult(err error) obj { return obj{"ok": false, "error": err.Error()} }

func mapped(m *MappedCode, codeKey, nameKey string) obj {
	if m == nil {
		return obj{"disposition": "unmapped"}
	}
	return obj{
		"disposition": "mapped", codeKey: m.Code, nameKey: m.Name,
		"quality": string(m.Quality), "invertible": m.Invertible,
	}
}

func num(v any) int { return int(v.(float64)) }

func runVector(t *testing.T, op string, in obj) obj {
	t.Helper()
	switch op {
	case "resolve_signal_name":
		s, err := ResolveSignalName(in["query"].(string))
		if err != nil {
			return errResult(err)
		}
		return obj{"ok": true, "id": s.ID, "name": s.Name,
			"sendable": s.Capabilities.Sendable, "catchable": s.Capabilities.Catchable}
	case "resolve_signal_number":
		p, err := ParsePlatform(in["platform"].(string))
		if err != nil {
			return errResult(err)
		}
		s, err := ResolveSignalNumber(p, num(in["number"]))
		if err != nil {
			return errResult(err)
		}
		return obj{"ok": true, "id": s.ID, "name": s.Name}
	case "match_signal_names":
		return obj{"ok": true, "matches": MatchSignalNames(in["pattern"].(string))}
	case "resolve_windows_mapping":
		s, ok := SignalByID(in["signal_id"].(string))
		if !ok {
			t.Fatalf("unknown signal %v", in["signal_id"])
		}
		// WindowsSupport has no native level: a mapping is never native.
		out := obj{"windows_support": string(s.PlatformSupport.Windows), "is_native": false}
		switch {
		case s.WindowsMapping == nil:
			out["kind"], out["convention"], out["event"], out["event_code"] = nil, nil, nil, nil
		case s.WindowsMapping.Kind == WindowsMappingConsoleEvent:
			out["kind"] = string(s.WindowsMapping.Kind)
			out["convention"] = s.WindowsMapping.Convention
			out["event"] = s.WindowsMapping.Event
			out["event_code"] = s.WindowsMapping.EventCode
		default:
			// The vector shape has no api field: a TerminateProcess mapping
			// reports null convention, event, and event_code.
			out["kind"] = string(s.WindowsMapping.Kind)
			out["convention"], out["event"], out["event_code"] = nil, nil, nil
		}
		return out
	case "resolve_exit_code":
		var e *ExitCode
		var err error
		if q, ok := in["query"]; ok {
			e, err = ExitCodeByName(q.(string))
		} else {
			e, err = ExitCodeByCode(num(in["code"]))
		}
		if err != nil {
			return errResult(err)
		}
		out := obj{"ok": true, "code": e.Code, "name": e.Name, "category": e.Category}
		if e.SignalID != "" {
			out["signal_id"] = e.SignalID
		}
		return out
	case "map_bsd_to_fulmen":
		return mapped(MapBsdToFulmen(num(in["bsd_code"])), "fulmen_code", "fulmen_name")
	case "map_fulmen_to_bsd":
		return mapped(MapFulmenToBsd(num(in["fulmen_code"])), "bsd_code", "bsd_name")
	case "compare_profile_code":
		c, err := CompareProfileCode(num(in["code"]),
			ExitProfile(in["left_profile"].(string)), ExitProfile(in["right_profile"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		return obj{"equivalent": c.Equivalent, "left_name": c.LeftName, "right_name": c.RightName}
	case "project_shell_signal_exit":
		codes := obj{}
		for _, raw := range in["platforms"].([]any) {
			p, err := ParsePlatform(raw.(string))
			if err != nil {
				t.Fatal(err)
			}
			c, err := ShellSignalExitCode(in["signal_id"].(string), p)
			if err != nil {
				t.Fatal(err)
			}
			codes[string(p)] = c
		}
		sp := ShellPresentationConvention()
		return obj{"lossy": sp.Lossy, "semantics": sp.Semantics, "codes": codes}
	case "interpret_observed_exit_code":
		p, err := ParsePlatform(in["platform"].(string))
		if err != nil {
			t.Fatal(err)
		}
		var r ExitInterpretation
		switch in["observed_kind"] {
		case "exited":
			r, err = InterpretObservedExit(ObservedExited, num(in["exit_code"]), p)
		case "signaled":
			r, err = InterpretObservedExit(ObservedSignaled, num(in["signal_number"]), p)
		default:
			t.Fatalf("unknown observed_kind %v", in["observed_kind"])
		}
		if err != nil {
			t.Fatal(err)
		}
		var cand any
		if r.CandidateShellPresentationSignal != nil {
			cand = r.CandidateShellPresentationSignal.ID
		}
		return obj{"proves_signal_termination": r.ProvesSignalTermination,
			"candidate_shell_presentation_signal": cand,
			"semantics":                           ShellPresentationConvention().Semantics}
	}
	t.Fatalf("unhandled vector operation %s", op)
	return nil
}

func TestCrucibleVectors(t *testing.T) {
	ops := map[string]bool{}
	count := 0
	for _, suite := range []string{
		"vectors/signal-resolution.vectors.json",
		"vectors/exit-code-profiles.vectors.json",
	} {
		doc := loadJSON(t, suite).(obj)
		if doc["contract_id"] != "contract:process-catalog/v0" {
			t.Fatalf("%s: contract_id %v", suite, doc["contract_id"])
		}
		for _, raw := range doc["vectors"].([]any) {
			v := raw.(obj)
			op := v["operation"].(string)
			ops[op] = true
			got := normalize(t, runVector(t, op, v["input"].(obj)))
			if !reflect.DeepEqual(got, v["expected"]) {
				t.Errorf("vector %s (%s):\n got  %v\n want %v", v["id"], op, got, v["expected"])
			}
			count++
		}
	}
	if count != 36 {
		t.Fatalf("vector count %d changed; review the new vectors", count)
	}
	schema := loadJSON(t, "vector-suite.schema.json").(obj)
	enum := schema["properties"].(obj)["vectors"].(obj)["items"].(obj)["properties"].(obj)["operation"].(obj)["enum"].([]any)
	var declared, exercised []string
	for _, e := range enum {
		declared = append(declared, e.(string))
	}
	for op := range ops {
		exercised = append(exercised, op)
	}
	sort.Strings(declared)
	sort.Strings(exercised)
	if !reflect.DeepEqual(declared, exercised) {
		t.Fatalf("operations exercised %v != declared %v", exercised, declared)
	}
}

func triple(u UnixTriple) obj {
	return obj{"linux": u.Linux, "darwin": u.Darwin, "freebsd": u.FreeBSD}
}

func notesJSON(ns []CompatibilityNote, into obj) {
	if len(ns) == 0 {
		return
	}
	out := make([]obj, 0, len(ns))
	for _, n := range ns {
		out = append(out, obj{"implementation": n.Implementation,
			"legacy_behavior": n.LegacyBehavior, "disposition": n.Disposition})
	}
	into["compatibility_notes"] = out
}

func TestSignalsMatchExport(t *testing.T) {
	doc := loadJSON(t, "signals.data.json").(obj)
	if doc["catalog_version"] != SignalsCatalogVersion {
		t.Fatalf("catalog_version %v", doc["catalog_version"])
	}
	var got []obj
	for _, s := range Signals() {
		o := obj{
			"id": s.ID, "name": s.Name, "aliases": s.Aliases, "description": s.Description,
			"capabilities":     obj{"sendable": s.Capabilities.Sendable, "catchable": s.Capabilities.Catchable},
			"platform_numbers": triple(s.PlatformNumbers),
			"platform_support": obj{"linux": string(s.PlatformSupport.Linux), "darwin": string(s.PlatformSupport.Darwin),
				"freebsd": string(s.PlatformSupport.FreeBSD), "windows": string(s.PlatformSupport.Windows)},
			"shell_presentation_exit_codes": triple(s.ShellPresentationExitCodes),
		}
		switch {
		case s.WindowsMapping == nil:
			o["windows_mapping"] = nil
		case s.WindowsMapping.Kind == WindowsMappingConsoleEvent:
			o["windows_mapping"] = obj{"kind": string(s.WindowsMapping.Kind), "convention": s.WindowsMapping.Convention,
				"event": s.WindowsMapping.Event, "event_code": s.WindowsMapping.EventCode}
		default:
			o["windows_mapping"] = obj{"kind": string(s.WindowsMapping.Kind), "api": s.WindowsMapping.API}
		}
		if s.DoubleTapDefaults != nil {
			o["double_tap_defaults"] = obj{"overridable": s.DoubleTapDefaults.Overridable,
				"window_seconds": s.DoubleTapDefaults.WindowSeconds, "exit_code": s.DoubleTapDefaults.ExitCode}
		}
		got = append(got, o)
	}
	if !reflect.DeepEqual(normalize(t, got), doc["signals"]) {
		t.Fatalf("generated signals differ from signals.data.json")
	}
	var events []obj
	for _, e := range WindowsConsoleEvents() {
		events = append(events, obj{"name": e.Name, "code": e.Code})
	}
	if !reflect.DeepEqual(normalize(t, events), doc["windows_console_events"]) {
		t.Fatalf("windows_console_events differ")
	}
}

func TestExitCodesMatchExport(t *testing.T) {
	doc := loadJSON(t, "exit-codes.data.json").(obj)
	var cats []obj
	for _, c := range ExitCategories() {
		cats = append(cats, obj{"id": c.ID, "name": c.Name, "description": c.Description,
			"range": obj{"min": c.Min, "max": c.Max}})
	}
	if !reflect.DeepEqual(normalize(t, cats), doc["categories"]) {
		t.Fatalf("categories differ")
	}
	var rows []obj
	for _, e := range ExitCodes() {
		aliases := e.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		o := obj{"code": e.Code, "name": e.Name, "category": e.Category, "aliases": aliases, "description": e.Description}
		if e.SignalID != "" {
			o["signal_id"] = e.SignalID
		}
		if e.RangeException {
			o["range_exception"] = true
		}
		rows = append(rows, o)
	}
	if !reflect.DeepEqual(normalize(t, rows), doc["exit_codes"]) {
		t.Fatalf("exit_codes differ")
	}
	sp := ShellPresentationConvention()
	var projections []obj
	for _, p := range sp.SignalProjections {
		projections = append(projections, obj{"signal_id": p.SignalID, "signal_name": p.SignalName,
			"exit_code_name": p.ExitCodeName, "linux_code": p.Codes.Linux, "darwin_code": p.Codes.Darwin,
			"freebsd_code": p.Codes.FreeBSD})
	}
	if !reflect.DeepEqual(normalize(t, obj{"offset": sp.Offset, "lossy": sp.Lossy, "semantics": sp.Semantics,
		"description": sp.Description, "signal_projections": projections}), doc["shell_presentation"]) {
		t.Fatalf("shell_presentation differs")
	}
	bsd := BsdSysexitsProfile()
	var codes, b2f, f2b, nc []obj
	for _, b := range bsd.Codes {
		codes = append(codes, obj{"code": b.Code, "name": b.Name, "description": b.Description})
	}
	for _, m := range bsd.BsdToFulmen {
		o := mapped(m.Target, "fulmen_code", "fulmen_name")
		o["bsd_code"], o["bsd_name"], o["notes"] = m.BsdCode, m.BsdName, m.Notes
		notesJSON(m.CompatibilityNotes, o)
		b2f = append(b2f, o)
	}
	for _, m := range bsd.FulmenToBsd {
		o := mapped(m.Target, "bsd_code", "bsd_name")
		o["fulmen_code"], o["fulmen_name"], o["notes"] = m.FulmenCode, m.FulmenName, m.Notes
		notesJSON(m.CompatibilityNotes, o)
		f2b = append(f2b, o)
	}
	for _, n := range bsd.NumericCoincidences {
		nc = append(nc, obj{"code": n.Code, "fulmen_name": n.FulmenName, "bsd_name": n.BsdName,
			"equivalent": n.Equivalent, "notes": n.Notes})
	}
	if !reflect.DeepEqual(normalize(t, obj{"profile_id": bsd.ProfileID, "description": bsd.Description,
		"codes": codes, "bsd_to_fulmen": b2f, "fulmen_to_bsd": f2b, "numeric_coincidences": nc}),
		doc["bsd_sysexits"]) {
		t.Fatalf("bsd_sysexits differs")
	}
}

func TestPlatformConstants(t *testing.T) {
	if LinuxSIGUSR1 != 10 || DarwinSIGUSR1 != 30 || FreeBSDSIGUSR2 != 31 {
		t.Fatalf("per-platform constants wrong")
	}
	if ExitSignalTerm != 143 || ExitSuccess != 0 || ExitTimeout != 124 {
		t.Fatalf("exit constants wrong")
	}
	if Source.Contract != "contract:process-catalog/v0" || len(Source.Commit) != 40 {
		t.Fatalf("source pin missing: %+v", Source)
	}
}

// Go's Platform and ObservedKind are open strings; Rust's are closed enums.
// Every entry point refuses values the Rust types cannot hold.
func TestRejectsUnknownPlatformAndKind(t *testing.T) {
	if _, err := ShellSignalExitCode("term", "plan9"); err != ErrUnknownPlatform {
		t.Fatalf("ShellSignalExitCode(plan9) err = %v, want %v", err, ErrUnknownPlatform)
	}
	if _, err := InterpretObservedExit(ObservedSignaled, 15, "plan9"); err != ErrUnknownPlatform {
		t.Fatalf("InterpretObservedExit(plan9) err = %v, want %v", err, ErrUnknownPlatform)
	}
	if _, err := InterpretObservedExit("stopped", 15, Linux); err != ErrUnknownObservedKind {
		t.Fatalf("InterpretObservedExit(stopped) err = %v, want %v", err, ErrUnknownObservedKind)
	}
	if _, err := CompareProfileCode(1, ProfileFulmen, "posix"); err != ErrUnknownProfile {
		t.Fatalf("CompareProfileCode(posix) err = %v, want %v", err, ErrUnknownProfile)
	}
	// Platform is checked before the observed kind, matching the bindings.
	if _, err := InterpretObservedExit("stopped", 1, "plan9"); err != ErrUnknownPlatform {
		t.Fatalf("InterpretObservedExit(stopped, plan9) err = %v, want %v", err, ErrUnknownPlatform)
	}
	if _, err := ResolveSignalNumber("plan9", 15); err != ErrUnknownPlatform {
		t.Fatalf("ResolveSignalNumber(plan9) err = %v, want %v", err, ErrUnknownPlatform)
	}
}
