// SPDX-License-Identifier: MIT OR Apache-2.0

// Command difftool emits deterministic RFC 8785 NDJSON evaluation records over
// the identity-evidence/v0 conformance corpus and parity-cases.json for
// cross-language parity verification against crates/sysprims-evidence.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/3leaps/canonprims/canon"
	"github.com/3leaps/sysprims/evidence"
)

func emitLine(record map[string]any) {
	raw, err := json.Marshal(record)
	if err != nil {
		panic(fmt.Sprintf("marshal NDJSON record: %v", err))
	}
	canonical, err := canon.Canonicalize(canon.JCS, raw, canon.DefaultLimits())
	if err != nil {
		panic(fmt.Sprintf("canonicalize NDJSON record: %v", err))
	}
	fmt.Println(string(canonical))
}

func deepCloneJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCloneJSON(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = deepCloneJSON(val)
		}
		return out
	default:
		return x
	}
}

func asInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		panic(fmt.Sprintf("expected integer number, got %T (%v)", v, v))
	}
}

func materializeWireCase(c map[string]any) []byte {
	kind := c["kind"].(string)
	switch kind {
	case "raw":
		return []byte(c["raw"].(string))
	case "hex":
		b, err := hex.DecodeString(c["hex"].(string))
		if err != nil {
			panic(fmt.Sprintf("decode hex wire case: %v", err))
		}
		return b
	case "padded-object":
		total := asInt(c["bytes"])
		out := make([]byte, total)
		out[0] = '{'
		for i := 1; i < total-1; i++ {
			out[i] = ' '
		}
		out[total-1] = '}'
		return out
	case "nested-array":
		depth := asInt(c["depth"])
		return []byte(strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth))
	case "number-array":
		count := asInt(c["count"])
		elems := make([]string, count)
		for i := range elems {
			elems[i] = "1e20"
		}
		return []byte("[" + strings.Join(elems, ",") + "]")
	default:
		panic("unknown wire case kind: " + kind)
	}
}

func applyJSONChanges(doc any, changes []any) {
	for _, chItem := range changes {
		ch := chItem.(map[string]any)
		path := ch["path"].([]any)
		val := deepCloneJSON(ch["value"])
		cur := doc
		for _, part := range path[:len(path)-1] {
			switch p := part.(type) {
			case string:
				cur = cur.(map[string]any)[p]
			case float64:
				cur = cur.([]any)[int(p)]
			default:
				panic(fmt.Sprintf("unsupported path segment: %T (%v)", part, part))
			}
		}
		leaf := path[len(path)-1]
		if leafStr, ok := leaf.(string); ok && leafStr == "-" {
			parentPath := path[:len(path)-1]
			if len(parentPath) == 0 {
				panic("cannot append '-' at document root")
			}
			// Re-walk to parent of target array so slice growth writes back cleanly.
			parent := doc
			for _, part := range parentPath[:len(parentPath)-1] {
				switch p := part.(type) {
				case string:
					parent = parent.(map[string]any)[p]
				case float64:
					parent = parent.([]any)[int(p)]
				}
			}
			arrSeg := parentPath[len(parentPath)-1]
			switch ap := arrSeg.(type) {
			case string:
				m := parent.(map[string]any)
				m[ap] = append(m[ap].([]any), val)
			case float64:
				a := parent.([]any)
				a[int(ap)] = append(a[int(ap)].([]any), val)
			}
		} else if leafStr, ok := leaf.(string); ok {
			cur.(map[string]any)[leafStr] = val
		} else if leafIdx, ok := leaf.(float64); ok {
			cur.([]any)[int(leafIdx)] = val
		} else {
			panic(fmt.Sprintf("unsupported leaf segment: %T (%v)", leaf, leaf))
		}
	}
}

func parseInputsMap(v any) map[string]any {
	out := make(map[string]any)
	if m, ok := v.(map[string]any); ok {
		for k, val := range m {
			out[k] = deepCloneJSON(val)
		}
	}
	return out
}

func assertEq(got, expected, msg string) {
	if got != expected {
		panic(fmt.Sprintf("%s: got %q, expected %q", msg, got, expected))
	}
}

func readFixtureBytes(path string) []byte {
	clean := filepath.Clean(path)
	// #nosec G304 G703 -- internal conformance harness reads local corpus fixtures selected by the test runner
	raw, err := os.ReadFile(clean)
	if err != nil {
		panic(fmt.Sprintf("read %s: %v", clean, err))
	}
	return raw
}

func mustReadJSON(path string) any {
	raw := readFixtureBytes(path)
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(fmt.Sprintf("unmarshal %s: %v", path, err))
	}
	return out
}

func defaultTestRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		panic("runtime.Caller failed")
	}
	// evidence/internal/difftool/main.go -> repo root is 3 dirs up
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	return filepath.Join(repoRoot, "crates", "sysprims-evidence", "tests")
}

func main() {
	testRoot := defaultTestRoot()
	corpusDir := os.Getenv("EVIDENCE_CORPUS_DIR")
	if corpusDir == "" {
		corpusDir = filepath.Join(testRoot, "identity-evidence-v0")
	}
	parityPath := os.Getenv("EVIDENCE_PARITY_CASES")
	if parityPath == "" {
		parityPath = filepath.Join(testRoot, "parity-cases.json")
	}
	requestCorpusDir := os.Getenv("EVIDENCE_REQUEST_CORPUS_DIR")
	if requestCorpusDir == "" {
		requestCorpusDir = filepath.Join(testRoot, "identity-evidence-request-v0")
	}
	runAll(corpusDir, parityPath)
	runV0215IdentifierVectors(corpusDir)
	runRequestV0Vectors(requestCorpusDir)
}

func runAll(corpusDir, parityPath string) {
	parity := mustReadJSON(parityPath).(map[string]any)

	// 1. Wire admission cases
	wireDoc := mustReadJSON(filepath.Join(corpusDir, "vectors", "wire-admission.json")).(map[string]any)
	wireCases := append([]any{}, wireDoc["cases"].([]any)...)
	wireCases = append(wireCases, parity["extra_wire_cases"].([]any)...)
	for _, item := range wireCases {
		c := item.(map[string]any)
		id := c["id"].(string)
		raw := materializeWireCase(c)
		expected := c["expected"].(string)
		admitted, err := evidence.AdmitReportBytes(raw)
		if err == nil {
			assertEq("accept", expected, "wire case "+id)
			recomputed, rErr := evidence.CanonicalSHA256Value(admitted.Value)
			if rErr != nil {
				panic(fmt.Sprintf("recompute value digest %s: %v", id, rErr))
			}
			assertEq(recomputed, admitted.Digest, "wire value-digest roundtrip "+id)
			if expCan, ok := c["canonical"].(string); ok {
				assertEq(string(admitted.CanonicalBytes), expCan, "wire canonical "+id)
			}
			emitLine(map[string]any{
				"suite":         "wire",
				"id":            id,
				"outcome":       "accept",
				"digest":        admitted.Digest,
				"canonical_len": len(admitted.CanonicalBytes),
			})
		} else {
			code, _ := evidence.RefusalCode(err)
			assertEq(code, expected, "wire refusal "+id)
			emitLine(map[string]any{
				"suite":   "wire",
				"id":      id,
				"outcome": code,
			})
		}
	}

	// 2. Example reports
	examplesByStem := make(map[string]any)
	reportInputs := make(map[string]any)
	entries, err := os.ReadDir(filepath.Join(corpusDir, "examples"))
	if err != nil {
		panic(err)
	}
	var examplePaths []string
	for _, ent := range entries {
		if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".json") {
			examplePaths = append(examplePaths, filepath.Join(corpusDir, "examples", ent.Name()))
		}
	}
	sort.Strings(examplePaths)
	exampleRaw := make(map[string][]byte, len(examplePaths))
	for _, p := range examplePaths {
		raw := readFixtureBytes(p)
		exampleRaw[p] = raw
		admitted, err := evidence.AdmitReportBytes(raw)
		if err != nil {
			panic(fmt.Sprintf("admit example %s: %v", p, err))
		}
		stem := strings.TrimSuffix(filepath.Base(p), ".json")
		repID := admitted.Value.(map[string]any)["report_id"].(string)
		reportInputs[repID] = deepCloneJSON(admitted.Value)
		examplesByStem[stem] = deepCloneJSON(admitted.Value)
	}
	for _, p := range examplePaths {
		stem := strings.TrimSuffix(filepath.Base(p), ".json")
		raw := exampleRaw[p]
		admitted, err := evidence.AdmitAndValidateReport(raw, reportInputs)
		if err != nil {
			panic(fmt.Sprintf("validate example %s: %v", p, err))
		}
		emitLine(map[string]any{
			"suite":   "example-report",
			"id":      stem,
			"outcome": "accept",
			"digest":  admitted.Digest,
		})
	}

	// 3. Two-producer import collision
	collision := mustReadJSON(filepath.Join(corpusDir, "fixtures", "two-producer-collision.json")).(map[string]any)
	colInputs := collision["inputs"].([]any)
	colErr := evidence.CheckImportCollisions(colInputs)
	if colErr == nil {
		panic("two-producer-collision must refuse")
	}
	colCode, _ := evidence.RefusalCode(colErr)
	assertEq(colCode, collision["expected"].(string), "two-producer-collision")
	emitLine(map[string]any{
		"suite":   "import-collision",
		"id":      "two-producer-collision",
		"outcome": colCode,
	})
	if err := evidence.CheckImportCollisions([]any{deepCloneJSON(colInputs[0]), deepCloneJSON(colInputs[0])}); err != nil {
		panic(fmt.Sprintf("identical duplicate report import refused: %v", err))
	}
	emitLine(map[string]any{
		"suite":   "import-collision",
		"id":      "identical-self-duplicate",
		"outcome": "accept",
	})

	// 4. Report shape, semantic & provenance DAG cases
	for _, item := range parity["report_shape_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		got := "accept"
		if err := evidence.ValidateReportShape(c["report"]); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		assertEq(got, expected, "report shape "+id)
		emitLine(map[string]any{"suite": "report-shape", "id": id, "outcome": got})
	}

	for _, item := range parity["report_semantic_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		if skip, _ := c["skip_shape_assert"].(bool); !skip {
			if err := evidence.ValidateReportShape(c["report"]); err != nil {
				panic(fmt.Sprintf("semantic case %s failed shape: %v", id, err))
			}
		}
		inputs := parseInputsMap(c["inputs"])
		got := "accept"
		if err := evidence.NecessaryConditions(c["report"], inputs); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		assertEq(got, expected, "report semantic "+id)
		emitLine(map[string]any{"suite": "report-semantic", "id": id, "outcome": got})
	}

	for _, item := range parity["provenance_dag_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		maxDepth := asInt(c["max_depth"])
		inputs := parseInputsMap(c["inputs"])
		got := "accept"
		if err := evidence.ValidateProvenanceDAG(c["report"], inputs, maxDepth); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		assertEq(got, expected, "provenance dag "+id)
		emitLine(map[string]any{"suite": "provenance-dag", "id": id, "outcome": got})
	}

	// 5. Local-process-session fit cases
	sessDir := filepath.Join(corpusDir, "profiles", "local-process-session")
	sessBundle := mustReadJSON(filepath.Join(sessDir, "evidence.example.json"))
	if err := evidence.ValidateSessionBundleShape(sessBundle); err != nil {
		panic(fmt.Sprintf("valid session bundle example failed shape: %v", err))
	}
	origCtx := mustReadJSON(filepath.Join(sessDir, "evaluation-context.example.json"))
	sessProf := evidence.ProfileRef{
		ID:       evidence.LocalProcessSessionProfileID,
		Revision: evidence.LocalProcessSessionProfileRevision,
	}
	sessCasesA := mustReadJSON(filepath.Join(sessDir, "cases.json")).([]any)
	sessCasesB := mustReadJSON(filepath.Join(sessDir, "report-cases.json")).([]any)
	allSessCases := append(append([]any{}, sessCasesA...), sessCasesB...)
	for _, item := range allSessCases {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		ctx := deepCloneJSON(origCtx)
		rep := deepCloneJSON(examplesByStem["local-process-session-launch"])
		origRep := deepCloneJSON(rep)
		var ctxChanges []any
		if ch, ok := c["change"]; ok && ch != nil {
			ctxChanges = append(ctxChanges, ch)
		}
		if cc, ok := c["context_changes"].([]any); ok {
			ctxChanges = append(ctxChanges, cc...)
		}
		applyJSONChanges(ctx, ctxChanges)
		if rc, ok := c["report_changes"].([]any); ok {
			applyJSONChanges(rep, rc)
		}
		if irc, ok := c["input_report_changes"].([]any); ok {
			applyJSONChanges(origRep, irc)
		}
		if err := evidence.ValidateReportShape(rep); err != nil {
			panic(fmt.Sprintf("session case %s report shape: %v", id, err))
		}
		inMap := map[string]any{
			origRep.(map[string]any)["report_id"].(string): origRep,
		}
		if err := evidence.NecessaryConditions(rep, inMap); err != nil {
			panic(fmt.Sprintf("session case %s necessary conditions: %v", id, err))
		}
		got := "accept"
		if err := evidence.ProcessSessionFit(rep, sessBundle, ctx, sessProf); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		assertEq(got, expected, "session fit "+id)
		emitLine(map[string]any{"suite": "session-fit", "id": id, "outcome": got})
	}

	for _, item := range parity["extra_session_fit_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		if skip, _ := c["skip_shape_assert"].(bool); !skip {
			if err := evidence.ValidateSessionBundleShape(c["bundle"]); err != nil {
				panic(fmt.Sprintf("extra session fit %s bundle shape: %v", id, err))
			}
		}
		got := "accept"
		if err := evidence.ProcessSessionFit(c["report"], c["bundle"], c["context"], sessProf); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		assertEq(got, expected, "extra session fit "+id)
		emitLine(map[string]any{"suite": "session-fit-extra", "id": id, "outcome": got})
	}

	// 6. Native-process-observation suites
	obsProf := evidence.ProfileRef{
		ID:       evidence.NativeProcessObservationProfileID,
		Revision: evidence.NativeProcessObservationProfileRevision,
	}

	for _, item := range parity["observation_shape_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		got := "accept"
		if err := evidence.ValidateObservationShape(c["obs"]); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		assertEq(got, expected, "obs shape "+id)
		emitLine(map[string]any{"suite": "obs-shape", "id": id, "outcome": got})
	}

	for _, item := range parity["observation_admit_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		var nowPtr *string
		if s, ok := c["now_utc"].(string); ok {
			nowPtr = &s
		}
		var repOpt any
		if r, ok := c["report"]; ok && r != nil {
			repOpt = r
		}
		inputs := parseInputsMap(c["inputs"])
		got := "accept"
		if err := evidence.AdmitLiveObservation(c["obs"], nowPtr, obsProf, repOpt, inputs); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		assertEq(got, expected, "obs admit "+id)
		emitLine(map[string]any{"suite": "obs-admit", "id": id, "outcome": got})
	}

	for _, item := range parity["observation_compare_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		got := evidence.CompareNativeObservationsJSON(c["baseline"], c["candidate"], c["policy"], obsProf).Code()
		assertEq(got, expected, "obs compare "+id)
		emitLine(map[string]any{"suite": "obs-compare", "id": id, "outcome": got})
	}

	for _, item := range parity["observation_projection_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		var repOpt any
		if r, ok := c["report"]; ok && r != nil {
			repOpt = r
		}
		inputs := parseInputsMap(c["inputs"])
		proj, err := evidence.ProjectToLocalProcessSessionProcessJSON(
			c["obs"],
			c["host_scope_trusted"],
			c["now_utc"],
			obsProf,
			repOpt,
			inputs,
			c["allowed_clone_behaviors"],
		)
		if err == nil {
			assertEq("accept", expected, "obs projection "+id)
			if !evidence.JSONEqual(proj, c["projected"]) {
				panic("projected payload mismatch on " + id)
			}
			digest, err := evidence.CanonicalSHA256Value(proj)
			if err != nil {
				panic(err)
			}
			emitLine(map[string]any{
				"suite":   "obs-projection",
				"id":      id,
				"outcome": "accept",
				"digest":  digest,
			})
		} else {
			code, _ := evidence.RefusalCode(err)
			assertEq(code, expected, "obs projection refusal "+id)
			emitLine(map[string]any{
				"suite":   "obs-projection",
				"id":      id,
				"outcome": code,
			})
		}
	}

	for _, item := range parity["observation_bind_cases"].([]any) {
		c := item.(map[string]any)
		id := c["id"].(string)
		expected := c["expected"].(string)
		got := "accept"
		if err := evidence.BindNativeObservationReport(c["report"], c["obs"], obsProf); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		assertEq(got, expected, "obs bind "+id)
		emitLine(map[string]any{"suite": "obs-bind", "id": id, "outcome": got})
	}

	// Golden preimages & overflow-mapping parity lines
	linuxObs := mustReadJSON(filepath.Join(corpusDir, "profiles", "native-process-observation", "evidence.linux.example.json")).(map[string]any)
	argvDig := evidence.DeriveArgumentsDigest([][]byte{[]byte("/usr/bin/sleep"), []byte("300")})
	exeDig := evidence.DeriveExecutableDigest([]byte("\x7fELF-synthetic-sleep-image-v0\n"))
	nsMap := map[string]string{
		"cgroup":            "ns:0:4:4026531835",
		"ipc":               "ns:0:4:4026531839",
		"mnt":               "ns:0:4:4026531840",
		"net":               "ns:0:4:4026531992",
		"pid":               "ns:0:4:4026531836",
		"time":              "ns:0:4:4026531834",
		"time_for_children": "ns:0:4:4026531834",
		"user":              "ns:0:4:4026531837",
		"uts":               "ns:0:4:4026531838",
	}
	nsDig, err := evidence.DeriveLinuxNamespaceContextDigest(nsMap)
	if err != nil {
		panic(err)
	}
	secDig, err := evidence.DeriveLinuxSecurityContextDigest(
		[]byte("observer_user_ns=userns:0:4:4026531837;groups=27,1000;no_new_privs=1;seccomp=2;cap_inh=0000000000000000;cap_prm=0000000000000000;cap_eff=0000000000000000;cap_bnd=000001ffffffffff;cap_amb=0000000000000000"),
	)
	if err != nil {
		panic(err)
	}
	hsURN, err := evidence.ProjectHostScopeURN(linuxObs["process"].(map[string]any)["host_scope"])
	if err != nil {
		panic(err)
	}
	idChecks := []bool{
		evidence.LinuxIDIsUnambiguouslyMapped(1000, []evidence.IDMapExtent{{First: 0, Count: math.MaxUint32}}, 65534),
		evidence.LinuxIDIsUnambiguouslyMapped(65534, []evidence.IDMapExtent{{First: 0, Count: math.MaxUint32}}, 65534),
		evidence.LinuxIDIsUnambiguouslyMapped(math.MaxUint32, []evidence.IDMapExtent{{First: 0, Count: math.MaxUint32}}, 65534),
		evidence.LinuxIDIsUnambiguouslyMapped(1000, []evidence.IDMapExtent{{First: 0, Count: 65536}}, 65534),
		evidence.LinuxIDIsUnambiguouslyMapped(65534, []evidence.IDMapExtent{{First: 0, Count: 65536}}, 65534),
		evidence.LinuxIDIsUnambiguouslyMapped(70000, []evidence.IDMapExtent{{First: 0, Count: 65536}}, 65534),
	}
	emitLine(map[string]any{
		"suite":                    "preimage-goldens",
		"id":                       "linux-goldens",
		"arguments_digest":         argvDig,
		"executable_digest":        exeDig,
		"namespace_context_digest": nsDig,
		"security_context_digest":  secDig,
		"host_scope_urn":           hsURN,
		"id_map_checks":            idChecks,
	})

	if extraPath := os.Getenv("EVIDENCE_EXTRA_OBSERVATION_CASES"); extraPath != "" {
		runExtraObservationPack(extraPath, obsProf)
	}
	if extraDerivPath := os.Getenv("EVIDENCE_EXTRA_DERIVATION_CASES"); extraDerivPath != "" {
		runExtraDerivationPack(extraDerivPath)
	}
}

func runExtraObservationPack(path string, obsProf evidence.ProfileRef) {
	doc := mustReadJSON(path)
	var cases []any
	if arr, ok := doc.([]any); ok {
		cases = arr
	} else if m, ok := doc.(map[string]any); ok {
		if arr, ok := m["cases"].([]any); ok {
			cases = arr
		}
	}
	for _, item := range cases {
		c := item.(map[string]any)
		id, _ := c["id"].(string)
		if id == "" {
			id = "unnamed"
		}
		kind, _ := c["kind"].(string)
		if kind == "" {
			kind, _ = c["operation"].(string)
		}
		if kind == "" {
			kind = "compare"
		}
		switch kind {
		case "compare":
			expected := c["expected"].(string)
			got := evidence.CompareNativeObservationsJSON(c["baseline"], c["candidate"], c["policy"], obsProf).Code()
			assertEq(got, expected, "extra compare "+id)
			emitLine(map[string]any{"suite": "extra-obs", "id": id, "outcome": got})
		case "admit":
			expected := c["expected"].(string)
			var nowPtr *string
			if s, ok := c["now_utc"].(string); ok {
				nowPtr = &s
			} else if s, ok := c["now"].(string); ok {
				nowPtr = &s
			}
			var repOpt any
			if r, ok := c["report"]; ok && r != nil {
				repOpt = r
			}
			inRaw := c["inputs"]
			if inRaw == nil {
				inRaw = c["input_reports"]
			}
			inputs := parseInputsMap(inRaw)
			if err := evidence.AdmitLiveObservation(c["obs"], nowPtr, obsProf, repOpt, inputs); err != nil {
				code, ok := evidence.RefusalCode(err)
				if !ok || code == "" {
					panic("empty refusal code on extra admit " + id)
				}
				if expected != "refusal" && expected != "refuse" {
					assertEq(code, expected, "extra admit "+id)
				}
				emitLine(map[string]any{"suite": "extra-obs", "id": id, "outcome": code})
			} else {
				assertEq("accept", expected, "extra admit "+id)
				emitLine(map[string]any{"suite": "extra-obs", "id": id, "outcome": "accept"})
			}
		case "project", "projection":
			expected := c["expected"].(string)
			nowVal, ok := c["now_utc"]
			if !ok {
				nowVal = c["now"]
			}
			var repOpt any
			if r, ok := c["report"]; ok && r != nil {
				repOpt = r
			}
			inRaw := c["inputs"]
			if inRaw == nil {
				inRaw = c["input_reports"]
			}
			inputs := parseInputsMap(inRaw)
			proj, err := evidence.ProjectToLocalProcessSessionProcessJSON(
				c["obs"],
				c["host_scope_trusted"],
				nowVal,
				obsProf,
				repOpt,
				inputs,
				c["allowed_clone_behaviors"],
			)
			if err == nil {
				assertEq("accept", expected, "extra projection "+id)
				if expProj, hasExp := c["projected"]; hasExp {
					if !evidence.JSONEqual(proj, expProj) {
						panic("extra projected mismatch on " + id)
					}
				}
				digest, err := evidence.CanonicalSHA256Value(proj)
				if err != nil {
					panic(err)
				}
				emitLine(map[string]any{
					"suite":   "extra-obs",
					"id":      id,
					"outcome": "accept",
					"digest":  digest,
				})
			} else {
				code, ok := evidence.RefusalCode(err)
				if !ok || code == "" {
					panic("empty refusal code on extra projection " + id)
				}
				if expected != "refusal" && expected != "refuse" {
					assertEq(code, expected, "extra projection refusal "+id)
				}
				emitLine(map[string]any{
					"suite":   "extra-obs",
					"id":      id,
					"outcome": code,
				})
			}
		case "shape":
			expected := c["expected"].(string)
			if err := evidence.ValidateObservationShape(c["obs"]); err != nil {
				code, ok := evidence.RefusalCode(err)
				if !ok || code == "" {
					panic("empty refusal code on extra shape " + id)
				}
				if expected != "refusal" && expected != "refuse" {
					assertEq(code, expected, "extra shape "+id)
				}
				emitLine(map[string]any{"suite": "extra-obs", "id": id, "outcome": code})
			} else {
				assertEq("accept", expected, "extra shape "+id)
				emitLine(map[string]any{"suite": "extra-obs", "id": id, "outcome": "accept"})
			}
		default:
			panic("unsupported extra case kind " + kind + " on " + id)
		}
	}
}

func runExtraDerivationPack(path string) {
	doc := mustReadJSON(path)
	var vectors []any
	if arr, ok := doc.([]any); ok {
		vectors = arr
	} else if m, ok := doc.(map[string]any); ok {
		if arr, ok := m["derivation_vectors"].([]any); ok {
			vectors = arr
		} else if arr, ok := m["cases"].([]any); ok {
			vectors = arr
		}
	}
	for _, item := range vectors {
		vc := item.(map[string]any)
		id, _ := vc["id"].(string)
		if id == "" {
			id = "unnamed"
		}
		kind := vc["kind"].(string)
		deriv := vc["derivation"].(string)
		input := vc["input"].(map[string]any)

		var got string
		var dErr error
		switch deriv {
		case "arguments_digest":
			rawArgv := input["argv_hex"].([]any)
			argv := make([][]byte, 0, len(rawArgv))
			for _, elem := range rawArgv {
				b, err := hex.DecodeString(elem.(string))
				if err != nil {
					panic(fmt.Sprintf("decode argv_hex on %s: %v", id, err))
				}
				argv = append(argv, b)
			}
			got = evidence.DeriveArgumentsDigest(argv)
		case "executable_digest":
			img, err := hex.DecodeString(input["image_hex"].(string))
			if err != nil {
				panic(fmt.Sprintf("decode image_hex on %s: %v", id, err))
			}
			got = evidence.DeriveExecutableDigest(img)
		case "namespace_context_digest":
			nsMap := make(map[string]string)
			dup := false
			switch entries := input["entries"].(type) {
			case map[string]any:
				for k, v := range entries {
					nsMap[k] = v.(string)
				}
			case []any:
				for _, item := range entries {
					pair := item.([]any)
					if len(pair) != 2 {
						panic("ns entry pair len != 2 on " + id)
					}
					k := pair[0].(string)
					v := pair[1].(string)
					if _, exists := nsMap[k]; exists {
						dup = true
					}
					nsMap[k] = v
				}
			default:
				panic(fmt.Sprintf("unsupported entries shape %T on %s", input["entries"], id))
			}
			if dup {
				dErr = &evidence.RefusalError{Code: "duplicate-linux-ns-entry"}
			} else {
				got, dErr = evidence.DeriveLinuxNamespaceContextDigest(nsMap)
			}
		case "security_context_digest":
			raw := input["canonical_context_ascii"].(string)
			got, dErr = evidence.DeriveLinuxSecurityContextDigest([]byte(raw))
		case "host_scope_urn":
			var hs any = input
			if _, hasNested := input["derivation"]; !hasNested {
				hs = map[string]any{
					"namespace": input["namespace"],
					"value":     input["value"],
					"derivation": map[string]any{
						"id":       input["derivation_id"],
						"revision": input["derivation_revision"],
					},
					"stability":      input["stability"],
					"clone_behavior": input["clone_behavior"],
				}
			}
			got, dErr = evidence.ProjectHostScopeURN(hs)
		default:
			panic("unsupported derivation " + deriv + " on " + id)
		}

		switch kind {
		case "derive":
			if dErr != nil {
				panic(fmt.Sprintf("unexpected derivation refusal on %s: %v", id, dErr))
			}
			expected := vc["expected"].(string)
			assertEq(got, expected, "extra derive "+id)
			emitLine(map[string]any{"suite": "extra-derive", "id": id, "outcome": got})
		case "derive-refuse":
			if dErr == nil {
				panic("expected derivation refusal on " + id + ", got " + got)
			}
			code, ok := evidence.RefusalCode(dErr)
			if !ok || code == "" {
				panic("empty derivation refusal code on " + id)
			}
			expected, _ := vc["expected"].(string)
			if expected != "" && expected != "refuse" && expected != "refusal" {
				assertEq(code, expected, "extra derive-refuse "+id)
			}
			emitLine(map[string]any{"suite": "extra-derive", "id": id, "outcome": code})
		default:
			panic("unsupported derivation vector kind " + kind + " on " + id)
		}
	}
}

func runV0215IdentifierVectors(corpusDir string) {
	// 10. Crucible v0.2.15 host/process identifiers, UUIDv8, declarations, and comparator
	profilesDir := filepath.Join(corpusDir, "profiles")
	var hostVecs struct {
		DerivationVectors []struct {
			ID             string `json:"id"`
			Namespace      string `json:"namespace"`
			DerivationID   string `json:"derivation_id"`
			Source         string `json:"source"`
			CanonicalValue string `json:"canonical_value"`
		} `json:"derivation_vectors"`
		CompositeVectors []struct {
			ID              string            `json:"id"`
			Namespace       string            `json:"namespace"`
			PlatformFamily  string            `json:"platform_family"`
			ObservedSources map[string]string `json:"observed_sources"`
		} `json:"composite_vectors"`
		UUIDv8Vectors []struct {
			ID          string `json:"id"`
			SHA256Value string `json:"sha256_value"`
		} `json:"uuid_v8_vectors"`
		SourceValidationVectors []struct {
			ID       string `json:"id"`
			Source   string `json:"source"`
			Raw      string `json:"raw"`
			FileKind string `json:"file_kind"`
		} `json:"source_validation_vectors"`
		NamespaceValidationVectors []struct {
			ID        string `json:"id"`
			Namespace string `json:"namespace"`
		} `json:"namespace_validation_vectors"`
	}
	if err := json.Unmarshal(readFixtureBytes(filepath.Join(profilesDir, "host-identifier", "vectors.json")), &hostVecs); err != nil {
		panic(err)
	}
	for _, v := range hostVecs.DerivationVectors {
		got, err := evidence.DeriveHostSourceToken(v.Namespace, v.DerivationID, v.Source, v.CanonicalValue)
		if err != nil {
			panic(err)
		}
		emitLine(map[string]any{"suite": "host-id-derive", "id": v.ID, "outcome": got})
	}
	for _, v := range hostVecs.CompositeVectors {
		obs := make(map[evidence.HostSource]string, len(v.ObservedSources))
		for k, val := range v.ObservedSources {
			src, ok := evidence.ParseHostSource(k)
			if !ok {
				panic("unknown source " + k)
			}
			obs[src] = val
		}
		ident, err := evidence.DeriveHostComposite(v.Namespace, v.PlatformFamily, obs)
		var out string
		if err != nil {
			out, _ = evidence.RefusalCode(err)
		} else {
			out = ident.Value + "|" + ident.Stability + "|" + ident.CloneBehavior
		}
		emitLine(map[string]any{"suite": "host-id-composite", "id": v.ID, "outcome": out})
	}
	for _, v := range hostVecs.UUIDv8Vectors {
		got, err := evidence.ToUUIDv8(v.SHA256Value)
		if err != nil {
			panic(err)
		}
		emitLine(map[string]any{"suite": "host-id-uuidv8", "id": v.ID, "outcome": got})
	}
	for _, v := range hostVecs.SourceValidationVectors {
		src, ok := evidence.ParseHostSource(v.Source)
		if !ok {
			panic("unknown source " + v.Source)
		}
		canon, err := evidence.ValidateHostSourceValue(src, v.Raw, evidence.SourceFileKind(v.FileKind))
		var out string
		if err != nil {
			code, _ := evidence.RefusalCode(err)
			out = "err:" + code
		} else {
			out = "ok:" + canon
		}
		emitLine(map[string]any{"suite": "host-id-source", "id": v.ID, "outcome": out})
	}
	for _, v := range hostVecs.NamespaceValidationVectors {
		err := evidence.ValidateNamespace(v.Namespace)
		out := "ok"
		if err != nil {
			out, _ = evidence.RefusalCode(err)
		}
		emitLine(map[string]any{"suite": "host-id-namespace", "id": v.ID, "outcome": out})
	}

	var hostCmp struct {
		Cases []struct {
			ID        string                     `json:"id"`
			Baseline  evidence.HostCompareSide   `json:"baseline"`
			Candidate evidence.HostCompareSide   `json:"candidate"`
			Policy    evidence.HostComparePolicy `json:"policy"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(readFixtureBytes(filepath.Join(profilesDir, "host-identifier", "comparison-cases.json")), &hostCmp); err != nil {
		panic(err)
	}
	for _, c := range hostCmp.Cases {
		verdict := evidence.CompareHostIdentifiers(c.Baseline, c.Candidate, c.Policy)
		emitLine(map[string]any{"suite": "host-compare", "id": c.ID, "outcome": verdict.QualifiedSlug()})
	}

	var hostDecl struct {
		DerivationVectors []struct {
			ID                 string                             `json:"id"`
			Namespace          string                             `json:"namespace"`
			DeclaredProperties evidence.HostDeclarationProperties `json:"declared_properties"`
		} `json:"derivation_vectors"`
	}
	if err := json.Unmarshal(readFixtureBytes(filepath.Join(profilesDir, "host-declaration", "vectors.json")), &hostDecl); err != nil {
		panic(err)
	}
	for _, v := range hostDecl.DerivationVectors {
		ident, _, err := evidence.DeriveHostDeclaration(v.Namespace, v.DeclaredProperties)
		var out string
		if err != nil {
			out, _ = evidence.RefusalCode(err)
		} else {
			out = ident.Value
		}
		emitLine(map[string]any{"suite": "host-declaration", "id": v.ID, "outcome": out})
	}

	var procID struct {
		DerivationVectors []struct {
			ID                     string                       `json:"id"`
			PlatformFamily         string                       `json:"platform_family"`
			Namespace              string                       `json:"namespace"`
			DerivationID           string                       `json:"derivation_id"`
			HostScope              evidence.HostScopeDescriptor `json:"host_scope"`
			BootID                 string                       `json:"boot_id"`
			PIDNumberingNamespace  string                       `json:"pid_numbering_namespace"`
			PID                    string                       `json:"pid"`
			ObserverTimeNSStatus   string                       `json:"observer_time_namespace_status"`
			ObserverTimeNSValue    *string                      `json:"observer_time_namespace_value"`
			RawStartTicks          string                       `json:"raw_start_ticks"`
			StartIdentityProfileID string                       `json:"start_identity_profile_id"`
		} `json:"derivation_vectors"`
	}
	if err := json.Unmarshal(readFixtureBytes(filepath.Join(profilesDir, "process-identifier", "vectors.json")), &procID); err != nil {
		panic(err)
	}
	for _, v := range procID.DerivationVectors {
		pidNSState := "observed"
		if v.PlatformFamily == "macos" || v.PlatformFamily == "windows" {
			pidNSState = "unsupported"
		}
		var obsTimeVal string
		if v.ObserverTimeNSValue != nil {
			obsTimeVal = *v.ObserverTimeNSValue
		}
		ident, err := evidence.DeriveProcessIdentifier(evidence.ProcessIdentifierInput{
			PlatformFamily:             v.PlatformFamily,
			Namespace:                  v.Namespace,
			DerivationID:               v.DerivationID,
			HostScope:                  v.HostScope,
			BootIDStatus:               "observed",
			BootID:                     v.BootID,
			PIDNumberingNamespaceState: pidNSState,
			PIDNumberingNamespace:      v.PIDNumberingNamespace,
			PID:                        v.PID,
			ObserverTimeNSStatus:       v.ObserverTimeNSStatus,
			ObserverTimeNSValue:        obsTimeVal,
			StartIdentityStatus:        "observed",
			StartIdentityProfile: evidence.ProfileRef{
				ID:       v.StartIdentityProfileID,
				Revision: evidence.StartIdentityProfileRevision,
			},
			RawStartTicks: v.RawStartTicks,
		})
		var out string
		if err != nil {
			out, _ = evidence.RefusalCode(err)
		} else {
			out = ident.Value + "|" + ident.ProjectedStartIdentity
		}
		emitLine(map[string]any{"suite": "process-identifier", "id": v.ID, "outcome": out})
	}

	var procDecl struct {
		DerivationVectors []struct {
			ID                 string                                `json:"id"`
			Namespace          string                                `json:"namespace"`
			DeclaredProperties evidence.ProcessDeclarationProperties `json:"declared_properties"`
		} `json:"derivation_vectors"`
	}
	if err := json.Unmarshal(readFixtureBytes(filepath.Join(profilesDir, "process-declaration", "vectors.json")), &procDecl); err != nil {
		panic(err)
	}
	for _, v := range procDecl.DerivationVectors {
		ident, _, err := evidence.DeriveProcessDeclaration(v.Namespace, v.DeclaredProperties)
		var out string
		if err != nil {
			out, _ = evidence.RefusalCode(err)
		} else {
			out = ident.Value
		}
		emitLine(map[string]any{"suite": "process-declaration", "id": v.ID, "outcome": out})
	}
}

type fixedRequestReplayStore struct {
	outcome evidence.ReplayClaimOutcome
}

func (f fixedRequestReplayStore) AtomicClaim(evidence.Principal, string, string, int64, int64) evidence.ReplayClaimOutcome {
	return f.outcome
}

func decodeHexOpt(v any) []byte {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func runRequestV0Vectors(reqCorpusDir string) {
	vectors := mustReadJSON(filepath.Join(reqCorpusDir, "vectors.json")).(map[string]any)
	derivs := vectors["derivation_vectors"].(map[string]any)

	pkVec := derivs["public_key_digest"].(map[string]any)
	pkBytes := decodeHexOpt(pkVec["canonical_pubkey_hex"])
	pkDig, err := evidence.ComputePublicKeyDigest(pkVec["representation_profile_id"].(string), pkBytes)
	if err != nil {
		panic(err)
	}
	emitLine(map[string]any{
		"suite":   "request-derive",
		"id":      "public_key_digest",
		"outcome": pkDig,
	})

	trVec := derivs["present_request_transcript"].(map[string]any)
	presentReq := mustReadJSON(filepath.Join(reqCorpusDir, filepath.FromSlash(trVec["request_example"].(string))))
	reqDig, err := evidence.ComputeRequestDigest(presentReq)
	if err != nil {
		panic(err)
	}
	transcript, err := evidence.BuildPossessionProofTranscript(presentReq)
	if err != nil {
		panic(err)
	}
	emitLine(map[string]any{
		"suite":             "request-derive",
		"id":                "present_request_transcript",
		"request_digest":    reqDig,
		"transcript_digest": transcript.Digest,
	})

	parsePrincipal := func(v any) evidence.Principal {
		m := v.(map[string]any)
		return evidence.Principal{Namespace: m["namespace"].(string), Value: m["value"].(string)}
	}
	parseProfileRef := func(v any) evidence.ProfileRef {
		m := v.(map[string]any)
		return evidence.ProfileRef{ID: m["id"].(string), Revision: m["revision"].(string)}
	}

	for _, item := range vectors["admission_vectors"].([]any) {
		vc := item.(map[string]any)
		id := vc["id"].(string)
		expected := vc["expected"].(string)
		req := vc["request"]
		c := vc["context"].(map[string]any)

		cryptoStatus := evidence.CryptoProfileNotSelected
		if sel, _ := vc["use_synthetic_selected_profile"].(bool); sel {
			cryptoStatus = evidence.CryptoProfileSelected
		}

		var verifier evidence.SignatureVerifier
		switch vs, _ := c["verifier_state"].(string); vs {
		case "ok":
			verifier = evidence.SignatureVerifierFunc(func(evidence.ProfileRef, evidence.ProfileRef, []byte, []byte, []byte) evidence.SignatureVerifyOutcome {
				return evidence.SignatureVerifyValid
			})
		case "invalid":
			verifier = evidence.SignatureVerifierFunc(func(evidence.ProfileRef, evidence.ProfileRef, []byte, []byte, []byte) evidence.SignatureVerifyOutcome {
				return evidence.SignatureVerifyInvalid
			})
		case "error":
			verifier = evidence.SignatureVerifierFunc(func(evidence.ProfileRef, evidence.ProfileRef, []byte, []byte, []byte) evidence.SignatureVerifyOutcome {
				return evidence.SignatureVerifyUnavailable
			})
		}

		var replayStore evidence.RequestReplayStore
		switch rs, _ := c["replay_status"].(string); rs {
		case "claimed":
			replayStore = fixedRequestReplayStore{evidence.ReplayClaimed}
		case "duplicate_fresh_value":
			replayStore = fixedRequestReplayStore{evidence.ReplayFreshValueReplayed}
		case "duplicate_request_id":
			replayStore = fixedRequestReplayStore{evidence.ReplayRequestIDReplayed}
		case "unavailable", "uncertain":
			replayStore = fixedRequestReplayStore{evidence.ReplayClaimUnavailable}
		}

		profileMethods := make(map[evidence.ProfileRef]string)
		if m, ok := c["profile_methods"].(map[string]any); ok {
			for k, val := range m {
				if pid, prev, ok := strings.Cut(k, "@"); ok {
					if method, ok := val.(string); ok {
						profileMethods[evidence.ProfileRef{ID: pid, Revision: prev}] = method
					}
				}
			}
		}
		var issuedFVs []evidence.IssuedFreshValue
		if arr, ok := c["issued_fresh_values"].([]any); ok {
			for _, e := range arr {
				em := e.(map[string]any)
				fv := em["fresh_value"].(map[string]any)
				issuedFVs = append(issuedFVs, evidence.IssuedFreshValue{
					FreshValue: evidence.FreshValue{
						Value:     fv["value"].(string),
						Issuer:    parsePrincipal(fv["issuer"]),
						IssuedAt:  fv["issued_at"].(string),
						ExpiresAt: fv["expires_at"].(string),
					},
					Audience: parsePrincipal(em["audience"]),
				})
			}
		}
		inReports := make(map[string]evidence.RequestInputReport)
		if m, ok := c["input_reports"].(map[string]any); ok {
			for k, v := range m {
				inReports[k] = evidence.RequestInputReport{Value: v}
			}
		}
		var suites []evidence.ProfileRef
		if arr, ok := c["accepted_suites"].([]any); ok {
			for _, x := range arr {
				suites = append(suites, parseProfileRef(x))
			}
		}
		var keyReps []evidence.ProfileRef
		if arr, ok := c["accepted_key_representations"].([]any); ok {
			for _, x := range arr {
				keyReps = append(keyReps, parseProfileRef(x))
			}
		}

		ctx := evidence.RequestAdmissionContext{
			ExpectedAudience:           parsePrincipal(c["expected_audience"]),
			ExpectedIssuer:             parsePrincipal(c["expected_issuer"]),
			IssuedFreshValues:          issuedFVs,
			NowUTC:                     c["now"].(string),
			ProfileMethods:             profileMethods,
			InputReports:               inReports,
			CryptoProfileStatus:        cryptoStatus,
			AcceptedSuites:             suites,
			AcceptedKeyRepresentations: keyReps,
			Verifier:                   verifier,
			SuppliedPublicKey:          decodeHexOpt(c["supplied_pubkey_hex"]),
			SuppliedSignature:          decodeHexOpt(c["supplied_sig_hex"]),
			ReplayStore:                replayStore,
		}

		admitted, err := evidence.AdmitIdentityEvidenceRequestValue(req, ctx)
		if err == nil {
			assertEq("admit", expected, "request vector "+id)
			emitLine(map[string]any{
				"suite":           "request-admit",
				"id":              id,
				"outcome":         "admit",
				"envelope_digest": admitted.EnvelopeDigest,
				"request_digest":  admitted.RequestDigest,
			})
		} else {
			code, _ := evidence.RefusalCode(err)
			assertEq(code, expected, "request vector "+id)
			emitLine(map[string]any{
				"suite":   "request-admit",
				"id":      id,
				"outcome": code,
			})
		}
	}

	// Shared positive case: large ordinary labels containing <, >, & within
	// both 256 KiB inner and 320 KiB outer canonical caps.
	bigEx := mustReadJSON(filepath.Join(reqCorpusDir, "examples", "observed-host-deferred-key.json")).(map[string]any)
	htmlLabel := strings.Repeat("collector<a&b>", 36)
	bigReport := bigEx["evidence"].(map[string]any)["report"].(map[string]any)
	baseEv := bigReport["evidence"].([]any)[0].(map[string]any)
	bigItems := make([]any, 0, 166)
	for i := 0; i < 166; i++ {
		item := make(map[string]any, len(baseEv))
		for k, v := range baseEv {
			item[k] = v
		}
		item["id"] = fmt.Sprintf("ev-host-%04d", i)
		item["source"] = htmlLabel
		item["collector"] = htmlLabel
		bigItems = append(bigItems, item)
	}
	bigReport["evidence"] = bigItems
	bigFVMap := bigEx["fresh_value"].(map[string]any)
	bigToolMap := bigEx["tool"].(map[string]any)
	bigAud := parsePrincipal(bigEx["audience"])
	bigFV := evidence.FreshValue{
		Value:     bigFVMap["value"].(string),
		Issuer:    parsePrincipal(bigFVMap["issuer"]),
		IssuedAt:  bigFVMap["issued_at"].(string),
		ExpiresAt: bigFVMap["expires_at"].(string),
	}
	bigBuilt, err := evidence.BuildIdentityEvidenceRequest(evidence.RequestBuildInput{
		RequestID:      bigEx["request_id"].(string),
		CreatedAt:      bigEx["created_at"].(string),
		Audience:       bigAud,
		FreshValue:     bigFV,
		Report:         bigReport,
		Tool:           evidence.RequestTool{Name: bigToolMap["name"].(string), Version: bigToolMap["version"].(string)},
		SessionKeyMode: evidence.SessionKeyDeferred,
	})
	if err != nil {
		panic(fmt.Sprintf("build large HTML-char request: %v", err))
	}
	bigCtx := evidence.RequestAdmissionContext{
		ExpectedAudience: bigAud,
		ExpectedIssuer:   bigFV.Issuer,
		IssuedFreshValues: []evidence.IssuedFreshValue{
			{FreshValue: bigFV, Audience: bigAud},
		},
		NowUTC: "2026-11-30T12:00:15Z",
		ProfileMethods: map[evidence.ProfileRef]string{
			{
				ID:       "urn:3leaps:identity-evidence:host-identifier:v0",
				Revision: "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076",
			}: "os-observation",
		},
		CryptoProfileStatus: evidence.CryptoProfileNotSelected,
		ReplayStore:         fixedRequestReplayStore{evidence.ReplayClaimed},
	}
	bigByBytes, err := evidence.AdmitIdentityEvidenceRequest(bigBuilt.CanonicalBytes, bigCtx)
	if err != nil {
		panic(fmt.Sprintf("admit large HTML-char request bytes: %v", err))
	}
	bigByVal, err := evidence.AdmitIdentityEvidenceRequestValue(bigBuilt.Value, bigCtx)
	if err != nil {
		panic(fmt.Sprintf("admit large HTML-char request value: %v", err))
	}
	emitLine(map[string]any{
		"suite":                 "request-large-html",
		"id":                    "build-and-admit",
		"outcome":               "admit",
		"canonical_len":         len(bigBuilt.CanonicalBytes),
		"envelope_digest_bytes": bigByBytes.EnvelopeDigest,
		"request_digest_bytes":  bigByBytes.RequestDigest,
		"envelope_digest_value": bigByVal.EnvelopeDigest,
		"request_digest_value":  bigByVal.RequestDigest,
	})
}
