// SPDX-License-Identifier: MIT OR Apache-2.0

package evidence_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/3leaps/sysprims/evidence"
)

func readProfileJSON(t *testing.T, rel string, out any) {
	t.Helper()
	p := filepath.Join(corpusRoot(t), "profiles", filepath.FromSlash(rel))
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("unmarshal %s: %v", rel, err)
	}
}

func TestHostIdentifierVectors(t *testing.T) {
	var doc struct {
		DerivationVectors []struct {
			ID             string `json:"id"`
			Namespace      string `json:"namespace"`
			DerivationID   string `json:"derivation_id"`
			Source         string `json:"source"`
			CanonicalValue string `json:"canonical_value"`
			ExpectedValue  string `json:"expected_value"`
		} `json:"derivation_vectors"`
		CompositeVectors []struct {
			ID                    string            `json:"id"`
			Namespace             string            `json:"namespace"`
			PlatformFamily        string            `json:"platform_family"`
			ObservedSources       map[string]string `json:"observed_sources"`
			ExpectedEmitted       bool              `json:"expected_emitted"`
			ExpectedValue         string            `json:"expected_value"`
			ExpectedStability     string            `json:"expected_stability"`
			ExpectedCloneBehavior string            `json:"expected_clone_behavior"`
			ExpectedReason        string            `json:"expected_reason"`
		} `json:"composite_vectors"`
		UUIDv8Vectors []struct {
			ID           string `json:"id"`
			SHA256Value  string `json:"sha256_value"`
			ExpectedUUID string `json:"expected_uuid_v8"`
		} `json:"uuid_v8_vectors"`
		SourceValidationVectors []struct {
			ID                string `json:"id"`
			Source            string `json:"source"`
			Raw               string `json:"raw"`
			FileKind          string `json:"file_kind"`
			ExpectedOK        bool   `json:"expected_ok"`
			ExpectedCanonical string `json:"expected_canonical"`
			ExpectedReason    string `json:"expected_reason"`
		} `json:"source_validation_vectors"`
		NamespaceValidationVectors []struct {
			ID             string `json:"id"`
			Namespace      string `json:"namespace"`
			ExpectedOK     bool   `json:"expected_ok"`
			ExpectedReason string `json:"expected_reason"`
		} `json:"namespace_validation_vectors"`
	}
	readProfileJSON(t, "host-identifier/vectors.json", &doc)

	for _, v := range doc.DerivationVectors {
		got, err := evidence.DeriveHostSourceToken(v.Namespace, v.DerivationID, v.Source, v.CanonicalValue)
		if err != nil {
			t.Fatalf("derivation %s failed: %v", v.ID, err)
		}
		if got != v.ExpectedValue {
			t.Fatalf("derivation %s: got %s, want %s", v.ID, got, v.ExpectedValue)
		}
	}

	for _, v := range doc.CompositeVectors {
		obs := make(map[evidence.HostSource]string, len(v.ObservedSources))
		for k, val := range v.ObservedSources {
			src, ok := evidence.ParseHostSource(k)
			if !ok {
				t.Fatalf("unknown source %q", k)
			}
			obs[src] = val
		}
		ident, err := evidence.DeriveHostComposite(v.Namespace, v.PlatformFamily, obs)
		if v.ExpectedEmitted {
			if err != nil {
				t.Fatalf("composite %s failed: %v", v.ID, err)
			}
			if ident.Value != v.ExpectedValue || ident.Stability != v.ExpectedStability || ident.CloneBehavior != v.ExpectedCloneBehavior {
				t.Fatalf("composite %s mismatch: got %+v", v.ID, ident)
			}
			scope, err := ident.ToHostScope()
			if err != nil || scope.Value != ident.Value {
				t.Fatalf("composite %s ToHostScope failed: %v", v.ID, err)
			}
		} else {
			code, ok := evidence.RefusalCode(err)
			if !ok || code != v.ExpectedReason {
				t.Fatalf("composite %s: got err=%v, want %s", v.ID, err, v.ExpectedReason)
			}
		}
	}

	for _, v := range doc.UUIDv8Vectors {
		got, err := evidence.ToUUIDv8(v.SHA256Value)
		if err != nil {
			t.Fatalf("uuid_v8 %s failed: %v", v.ID, err)
		}
		if got != v.ExpectedUUID {
			t.Fatalf("uuid_v8 %s: got %s, want %s", v.ID, got, v.ExpectedUUID)
		}
	}
	for _, bad := range []string{"", "not-a-digest", "sha256:51DE5B5990A6C8ED0A0A041EF6598281EC21EA2D4E5D3C8AAB56C6E681E106D2", "51de5b59-90a6-88ed-8a0a-041ef6598281"} {
		_, err := evidence.ToUUIDv8(bad)
		code, ok := evidence.RefusalCode(err)
		if !ok || code != evidence.RefusalInvalidSHA256Value {
			t.Fatalf("ToUUIDv8(%q): got %v, want %s", bad, err, evidence.RefusalInvalidSHA256Value)
		}
	}

	for _, v := range doc.SourceValidationVectors {
		src, ok := evidence.ParseHostSource(v.Source)
		if !ok {
			t.Fatalf("unknown source %q", v.Source)
		}
		got, err := evidence.ValidateHostSourceValue(src, v.Raw, evidence.SourceFileKind(v.FileKind))
		if v.ExpectedOK {
			if err != nil || got != v.ExpectedCanonical {
				t.Fatalf("source %s: got (%q, %v), want %q", v.ID, got, err, v.ExpectedCanonical)
			}
		} else {
			code, ok := evidence.RefusalCode(err)
			if !ok || code != v.ExpectedReason {
				t.Fatalf("source %s: got err=%v, want %s", v.ID, err, v.ExpectedReason)
			}
			if trimmed := strings.TrimSpace(v.Raw); trimmed != "" && trimmed != "uninitialized" && strings.Contains(err.Error(), trimmed) {
				t.Fatalf("source %s leaked raw value in error %q", v.ID, err.Error())
			}
		}
	}

	for _, v := range doc.NamespaceValidationVectors {
		err := evidence.ValidateNamespace(v.Namespace)
		code, ok := evidence.RefusalCode(err)
		if !ok || code != v.ExpectedReason {
			t.Fatalf("namespace %s: got err=%v, want %s", v.ID, err, v.ExpectedReason)
		}
	}
}

func TestHostDeclarationVectors(t *testing.T) {
	var doc struct {
		DerivationVectors []struct {
			ID                    string                             `json:"id"`
			Namespace             string                             `json:"namespace"`
			DeclaredProperties    evidence.HostDeclarationProperties `json:"declared_properties"`
			ExpectedOK            bool                               `json:"expected_ok"`
			ExpectedJCS           string                             `json:"expected_jcs"`
			ExpectedValue         string                             `json:"expected_value"`
			ExpectedStability     string                             `json:"expected_stability"`
			ExpectedCloneBehavior string                             `json:"expected_clone_behavior"`
			ExpectedReason        string                             `json:"expected_reason"`
		} `json:"derivation_vectors"`
	}
	readProfileJSON(t, "host-declaration/vectors.json", &doc)

	for _, v := range doc.DerivationVectors {
		ident, jcs, err := evidence.DeriveHostDeclaration(v.Namespace, v.DeclaredProperties)
		if v.ExpectedOK {
			if err != nil {
				t.Fatalf("host-decl %s failed: %v", v.ID, err)
			}
			if v.ExpectedJCS != "" && string(jcs) != v.ExpectedJCS {
				t.Fatalf("host-decl %s jcs: got %s, want %s", v.ID, string(jcs), v.ExpectedJCS)
			}
			if ident.Value != v.ExpectedValue || ident.Stability != v.ExpectedStability || ident.CloneBehavior != v.ExpectedCloneBehavior {
				t.Fatalf("host-decl %s mismatch: %+v", v.ID, ident)
			}
		} else {
			code, ok := evidence.RefusalCode(err)
			if !ok || code != v.ExpectedReason {
				t.Fatalf("host-decl %s: got err=%v, want %s", v.ID, err, v.ExpectedReason)
			}
		}
	}
}

func TestProcessIdentifierVectors(t *testing.T) {
	var doc struct {
		DerivationVectors []struct {
			ID                             string                       `json:"id"`
			PlatformFamily                 string                       `json:"platform_family"`
			Namespace                      string                       `json:"namespace"`
			DerivationID                   string                       `json:"derivation_id"`
			HostScope                      evidence.HostScopeDescriptor `json:"host_scope"`
			BootID                         string                       `json:"boot_id"`
			PIDNumberingNamespace          string                       `json:"pid_numbering_namespace"`
			PID                            string                       `json:"pid"`
			ObserverTimeNSStatus           string                       `json:"observer_time_namespace_status"`
			ObserverTimeNSValue            *string                      `json:"observer_time_namespace_value"`
			RawStartTicks                  string                       `json:"raw_start_ticks"`
			StartIdentityProfileID         string                       `json:"start_identity_profile_id"`
			ExpectedProjectedStartIdentity string                       `json:"expected_projected_start_identity"`
			ExpectedOK                     bool                         `json:"expected_ok"`
			ExpectedValue                  string                       `json:"expected_value"`
			ExpectedReason                 string                       `json:"expected_reason"`
		} `json:"derivation_vectors"`
	}
	readProfileJSON(t, "process-identifier/vectors.json", &doc)

	for _, v := range doc.DerivationVectors {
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
		if v.ExpectedOK {
			if err != nil {
				t.Fatalf("proc-id %s failed: %v", v.ID, err)
			}
			if ident.ProjectedStartIdentity != v.ExpectedProjectedStartIdentity {
				t.Fatalf("proc-id %s projected: got %s, want %s", v.ID, ident.ProjectedStartIdentity, v.ExpectedProjectedStartIdentity)
			}
			if ident.Value != v.ExpectedValue {
				t.Fatalf("proc-id %s value: got %s, want %s", v.ID, ident.Value, v.ExpectedValue)
			}
		} else {
			code, ok := evidence.RefusalCode(err)
			if !ok || code != v.ExpectedReason {
				t.Fatalf("proc-id %s: got err=%v, want %s", v.ID, err, v.ExpectedReason)
			}
		}
	}
}

func TestProcessDeclarationVectors(t *testing.T) {
	var doc struct {
		DerivationVectors []struct {
			ID                    string                                `json:"id"`
			Namespace             string                                `json:"namespace"`
			DeclaredProperties    evidence.ProcessDeclarationProperties `json:"declared_properties"`
			ExpectedOK            bool                                  `json:"expected_ok"`
			ExpectedJCS           string                                `json:"expected_jcs"`
			ExpectedValue         string                                `json:"expected_value"`
			ExpectedStability     string                                `json:"expected_stability"`
			ExpectedCloneBehavior string                                `json:"expected_clone_behavior"`
			ExpectedReason        string                                `json:"expected_reason"`
		} `json:"derivation_vectors"`
	}
	readProfileJSON(t, "process-declaration/vectors.json", &doc)

	for _, v := range doc.DerivationVectors {
		ident, jcs, err := evidence.DeriveProcessDeclaration(v.Namespace, v.DeclaredProperties)
		if v.ExpectedOK {
			if err != nil {
				t.Fatalf("proc-decl %s failed: %v", v.ID, err)
			}
			if v.ExpectedJCS != "" && string(jcs) != v.ExpectedJCS {
				t.Fatalf("proc-decl %s jcs: got %s, want %s", v.ID, string(jcs), v.ExpectedJCS)
			}
			if ident.Value != v.ExpectedValue || ident.Stability != v.ExpectedStability || ident.CloneBehavior != v.ExpectedCloneBehavior {
				t.Fatalf("proc-decl %s mismatch: %+v", v.ID, ident)
			}
		} else {
			code, ok := evidence.RefusalCode(err)
			if !ok || code != v.ExpectedReason {
				t.Fatalf("proc-decl %s: got err=%v, want %s", v.ID, err, v.ExpectedReason)
			}
		}
	}
}

func TestHostComparisonCases(t *testing.T) {
	var doc struct {
		Cases []struct {
			ID              string                     `json:"id"`
			Baseline        evidence.HostCompareSide   `json:"baseline"`
			Candidate       evidence.HostCompareSide   `json:"candidate"`
			Policy          evidence.HostComparePolicy `json:"policy"`
			ExpectedOutcome string                     `json:"expected_outcome"`
			ExpectedCode    string                     `json:"expected_code"`
		} `json:"cases"`
	}
	readProfileJSON(t, "host-identifier/comparison-cases.json", &doc)

	for _, c := range doc.Cases {
		v := evidence.CompareHostIdentifiers(c.Baseline, c.Candidate, c.Policy)
		if string(v.Outcome) != c.ExpectedOutcome || string(v.Code) != c.ExpectedCode {
			t.Fatalf("case %s: got %s, want %s:%s", c.ID, v.QualifiedSlug(), c.ExpectedOutcome, c.ExpectedCode)
		}
	}
}

func TestIdentifierNegativeControlsAndBoundaries(t *testing.T) {
	// Weak observed source cannot become HostScope.
	weak, err := evidence.DeriveObservedHostSource("example.test/hosts", evidence.HostSourceContainerID, strings.Repeat("a", 64))
	if err != nil {
		t.Fatalf("derive weak: %v", err)
	}
	if _, err := weak.ToHostScope(); err == nil {
		t.Fatal("weak source must not convert to HostScope")
	}

	// Raw sentinel never appears in canonical JSON of an ObservedHostIdentifier.
	sentinel := "0123456789abcdef0123456789abcdef"
	obs, err := evidence.DeriveObservedHostSource("example.test/hosts", evidence.HostSourceMachineID, sentinel)
	if err != nil {
		t.Fatalf("derive obs: %v", err)
	}
	canonBytes, err := obs.MarshalCanonicalJSON()
	if err != nil {
		t.Fatalf("MarshalCanonicalJSON: %v", err)
	}
	if strings.Contains(string(canonBytes), sentinel) {
		t.Fatal("raw sentinel leaked into canonical JSON")
	}

	// CompareHostIdentifiers rejects UUIDv8 passed in place of sha256: digest.
	u8, err := obs.ToUUIDv8()
	if err != nil {
		t.Fatalf("ToUUIDv8: %v", err)
	}
	reqEst := true
	side := evidence.HostCompareSide{
		Method:             "os-observation",
		FormatProfile:      evidence.HostIdentifierProfileID,
		Namespace:          "example.test/hosts",
		DerivationID:       obs.Derivation.ID,
		DerivationRevision: obs.Derivation.Revision,
		Value:              &u8,
		Sources:            []string{"machine-id"},
		Stability:          "installation",
		CloneBehavior:      "copyable",
		Status:             "observed",
	}
	verdict := evidence.CompareHostIdentifiers(side, side, evidence.HostComparePolicy{
		AllowedCloneBehaviors:       []string{"copyable"},
		HasAllowedCloneBehaviors:    true,
		RequireEstablishedStability: &reqEst,
	})
	if verdict.Outcome != evidence.HostCompareInsufficient || verdict.Code != evidence.HostCodeSourceUnavailable {
		t.Fatalf("UUIDv8 comparison: got %s, want insufficient:source-unavailable", verdict.QualifiedSlug())
	}

	// Report admission enforces report.schema.json, NecessaryConditions, pinned revision,
	// payload schema, descriptor/digest/identifier binding, and observation-only invariants.
	comp, err := evidence.DeriveHostComposite("example.test/hosts", "linux", map[evidence.HostSource]string{
		evidence.HostSourceMachineID: sentinel,
	})
	if err != nil {
		t.Fatalf("DeriveHostComposite: %v", err)
	}
	hostPayload := map[string]any{
		"profile": map[string]any{
			"id":       evidence.HostIdentifierProfileID,
			"revision": evidence.HostIdentifierProfileRevision,
		},
		"observed_at":       "2026-11-30T12:00:00Z",
		"namespace":         "example.test/hosts",
		"platform_family":   "linux",
		"host_subject_kind": "os-installation",
		"sources": []any{map[string]any{
			"source":         "machine-id",
			"tier":           "base",
			"status":         "observed",
			"identifier_ref": "id-src",
		}},
		"composite": map[string]any{
			"status":         "observed",
			"identifier_ref": "id-comp",
			"sources":        []any{"machine-id"},
		},
		"continuity": map[string]any{
			"boot_id": map[string]any{
				"status": "observed",
				"value":  "550e8400-e29b-41d4-a716-446655440000",
			},
		},
		"collector": map[string]any{
			"name":    "sysprims",
			"version": "0.5.2",
		},
	}
	hostPayloadDigest, err := evidence.CanonicalSHA256Value(hostPayload)
	if err != nil {
		t.Fatalf("CanonicalSHA256Value(hostPayload): %v", err)
	}
	good := evidence.BuildObservationOnlyReportEnvelope(
		"rep-001",
		"2026-11-30T12:00:00Z",
		evidence.ReportProducer{
			Name:     "sysprims",
			Revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		[]any{map[string]any{"id": "subj-host", "kind": "os-installation"}},
		[]any{
			map[string]any{
				"id":             "id-src",
				"subject_ref":    "subj-host",
				"namespace":      obs.Namespace,
				"value":          obs.Value,
				"derivation":     map[string]any{"id": obs.Derivation.ID, "revision": obs.Derivation.Revision},
				"stability":      obs.Stability,
				"clone_behavior": obs.CloneBehavior,
			},
			map[string]any{
				"id":             "id-comp",
				"subject_ref":    "subj-host",
				"namespace":      comp.Namespace,
				"value":          comp.Value,
				"derivation":     map[string]any{"id": comp.Derivation.ID, "revision": comp.Derivation.Revision},
				"stability":      comp.Stability,
				"clone_behavior": comp.CloneBehavior,
			},
		},
		[]any{map[string]any{
			"id":           "ev-1",
			"subject_ref":  "subj-host",
			"method":       "os-observation",
			"source":       "linux-host-observer",
			"collector":    "sysprims",
			"collected_at": "2026-11-30T12:00:00Z",
			"format_profile": map[string]any{
				"id":       evidence.HostIdentifierProfileID,
				"revision": evidence.HostIdentifierProfileRevision,
			},
			"digest": hostPayloadDigest,
		}},
	)
	if err := evidence.ValidateReportShape(good); err != nil {
		t.Fatalf("ValidateReportShape(good): %v", err)
	}
	if err := evidence.NecessaryConditions(good, nil); err != nil {
		t.Fatalf("NecessaryConditions(good): %v", err)
	}
	if err := evidence.ValidateIdentifierReportAdmission(good, hostPayload, evidence.HostIdentifierProfileID); err != nil {
		t.Fatalf("good report refused: %v", err)
	}
	if _, err := evidence.MarshalCanonicalJSON(good); err != nil {
		t.Fatalf("MarshalCanonicalJSON(good): %v", err)
	}
	if err := evidence.ValidateIdentifierReportAdmission(good, hostPayload, evidence.HostDeclarationProfileID); err == nil {
		t.Fatal("expected method-mismatch for host-declaration")
	}

	// Payload-type confusion (GR-01): declaration payload under host-identifier descriptor
	declID, _, err := evidence.DeriveHostDeclaration("example.test/hosts", evidence.HostDeclarationProperties{
		Platform: "linux",
		HostName: "node-1",
	})
	if err != nil {
		t.Fatalf("DeriveHostDeclaration: %v", err)
	}
	declPayload := map[string]any{
		"profile": map[string]any{
			"id":       evidence.HostDeclarationProfileID,
			"revision": evidence.HostDeclarationProfileRevision,
		},
		"declared_at":    "2026-11-30T12:00:00Z",
		"namespace":      "example.test/hosts",
		"identifier_ref": "id-decl",
		"derivation": map[string]any{
			"id":       evidence.HostDeclarationDerivationID,
			"revision": evidence.HostDeclarationProfileRevision,
		},
		"declared_properties": map[string]any{
			"platform":  "linux",
			"host_name": "node-1",
		},
		"collector": map[string]any{
			"name":    "ops",
			"version": "1.0.0",
			"role":    "operator-side",
		},
		"subject_note": "operator entry",
	}
	declDigest, err := evidence.CanonicalSHA256Value(declPayload)
	if err != nil {
		t.Fatalf("CanonicalSHA256Value(declPayload): %v", err)
	}
	spoofed := evidence.BuildObservationOnlyReportEnvelope(
		"rep-spoof",
		"2026-11-30T12:00:00Z",
		evidence.ReportProducer{
			Name:     "sysprims",
			Revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		[]any{map[string]any{"id": "subj-host", "kind": "os-installation"}},
		[]any{map[string]any{
			"id":             "id-decl",
			"subject_ref":    "subj-host",
			"namespace":      declID.Namespace,
			"value":          declID.Value,
			"derivation":     map[string]any{"id": declID.Derivation.ID, "revision": declID.Derivation.Revision},
			"stability":      declID.Stability,
			"clone_behavior": declID.CloneBehavior,
		}},
		[]any{map[string]any{
			"id":           "ev-1",
			"subject_ref":  "subj-host",
			"method":       "os-observation",
			"source":       "linux-host-observer",
			"collector":    "sysprims",
			"collected_at": "2026-11-30T12:00:00Z",
			"format_profile": map[string]any{
				"id":       evidence.HostIdentifierProfileID,
				"revision": evidence.HostIdentifierProfileRevision,
			},
			"digest": declDigest,
		}},
	)
	if err := evidence.ValidateIdentifierReportAdmission(spoofed, declPayload, evidence.HostIdentifierProfileID); err == nil {
		t.Fatal("expected payload-type confusion to be refused")
	}

	good["evaluator"] = map[string]any{"name": "rogue"}
	if err := evidence.ValidateIdentifierReportAdmission(good, hostPayload, evidence.HostIdentifierProfileID); err == nil {
		t.Fatal("expected observation-only-violation for smuggled evaluator")
	}
	delete(good, "evaluator")
	good["assessments"] = []any{map[string]any{"claim": "declared"}}
	if err := evidence.ValidateIdentifierReportAdmission(good, hostPayload, evidence.HostIdentifierProfileID); err == nil {
		t.Fatal("expected observation-only-violation for smuggled assessment")
	}
}

func TestReviewRegressionsGR02ThroughGR07(t *testing.T) {
	// GR-02: comparator rejects non-os-observation methods and unrelated format_profiles
	sentinel := "0123456789abcdef0123456789abcdef"
	obs, err := evidence.DeriveObservedHostSource("example.test/hosts", evidence.HostSourceMachineID, sentinel)
	if err != nil {
		t.Fatalf("derive obs: %v", err)
	}
	val := obs.Value
	reqEst := true
	base := evidence.HostCompareSide{
		Method:             "os-observation",
		FormatProfile:      evidence.HostIdentifierProfileID,
		Namespace:          "example.test/hosts",
		DerivationID:       obs.Derivation.ID,
		DerivationRevision: obs.Derivation.Revision,
		Value:              &val,
		Sources:            []string{"machine-id"},
		Stability:          "installation",
		CloneBehavior:      "copyable",
		Status:             "observed",
	}
	policy := evidence.HostComparePolicy{
		AllowedCloneBehaviors:       []string{"copyable"},
		HasAllowedCloneBehaviors:    true,
		RequireEstablishedStability: &reqEst,
	}
	for _, badMethod := range []string{"authority-statement", "", "enrollment"} {
		bad := base
		bad.Method = badMethod
		v := evidence.CompareHostIdentifiers(base, bad, policy)
		if v.Outcome != evidence.HostCompareInsufficient || v.Code != evidence.HostCodeMethodNotComparable {
			t.Fatalf("method %q: got %s, want insufficient:method-not-comparable", badMethod, v.QualifiedSlug())
		}
	}
	badProf := base
	badProf.FormatProfile = "urn:example:other-profile:v0"
	v := evidence.CompareHostIdentifiers(base, badProf, policy)
	if v.Outcome != evidence.HostCompareInsufficient || v.Code != evidence.HostCodeMethodNotComparable {
		t.Fatalf("unrelated profile: got %s, want insufficient:method-not-comparable", v.QualifiedSlug())
	}

	// GR-03: explicit empty labels:{} vs absent labels produce distinct JCS & digests;
	// explicit empty optional string is rejected.
	emptyLabels := map[string]string{}
	idAbsent, jcsAbsent, err := evidence.DeriveHostDeclaration("example.test/hosts", evidence.HostDeclarationProperties{
		Platform: "linux",
		HostName: "node-1",
	})
	if err != nil {
		t.Fatalf("absent labels: %v", err)
	}
	idEmpty, jcsEmpty, err := evidence.DeriveHostDeclaration("example.test/hosts", evidence.HostDeclarationProperties{
		Platform: "linux",
		HostName: "node-1",
		Labels:   &emptyLabels,
	})
	if err != nil {
		t.Fatalf("empty labels: %v", err)
	}
	if string(jcsAbsent) == string(jcsEmpty) || idAbsent.Value == idEmpty.Value {
		t.Fatalf("empty labels must differ from absent labels: %s vs %s", string(jcsAbsent), string(jcsEmpty))
	}
	if !strings.Contains(string(jcsEmpty), `"labels":{}`) {
		t.Fatalf("expected explicit labels:{} in JCS, got %s", string(jcsEmpty))
	}
	emptyStr := ""
	if _, _, err := evidence.DeriveHostDeclaration("example.test/hosts", evidence.HostDeclarationProperties{
		Platform: "linux",
		HostName: "node-1",
		Region:   &emptyStr,
	}); err == nil {
		t.Fatal("expected explicit empty region string to be refused")
	}

	// GR-04: composite derivation validates source values rather than trusting map presence
	for _, unusable := range []string{"", "00000000000000000000000000000000", "ffffffffffffffffffffffffffffffff", "uninitialized"} {
		_, err := evidence.DeriveHostComposite("example.test/hosts", "linux", map[evidence.HostSource]string{
			evidence.HostSourceMachineID: unusable,
		})
		code, ok := evidence.RefusalCode(err)
		if !ok || code != evidence.RefusalBaseTierSourceUnavailable {
			t.Fatalf("unusable %q: got err=%v, want base-tier-source-unavailable", unusable, err)
		}
	}
	_, err = evidence.DeriveHostComposite("example.test/hosts", "macos", map[evidence.HostSource]string{
		evidence.HostSourceIOPlatformUUID: "To Be Filled By O.E.M.",
	})
	if code, ok := evidence.RefusalCode(err); !ok || code != evidence.RefusalBaseTierSourceUnavailable {
		t.Fatalf("macos placeholder: got err=%v, want base-tier-source-unavailable", err)
	}

	// GR-05: closed declaration decoding rejects unknown keys, explicit nulls, and >256 scalars
	for _, badJSON := range []string{
		`{"platform":"linux","host_name":"n1","extra":"bad"}`,
		`{"platform":"linux","host_name":"n1","region":null}`,
		`{"platform":"linux","host_name":"n1","labels":null}`,
	} {
		if _, err := evidence.ParseHostDeclarationProperties([]byte(badJSON)); err == nil {
			t.Fatalf("expected ParseHostDeclarationProperties to reject %s", badJSON)
		}
	}
	for _, badJSON := range []string{
		`{"workload_name":"w","incarnation_ref":"i","unknown":1}`,
		`{"workload_name":"w","incarnation_ref":"i","started_at":null}`,
	} {
		if _, err := evidence.ParseProcessDeclarationProperties([]byte(badJSON)); err == nil {
			t.Fatalf("expected ParseProcessDeclarationProperties to reject %s", badJSON)
		}
	}
	if _, _, err := evidence.DeriveHostDeclaration("example.test/hosts", evidence.HostDeclarationProperties{
		Platform: "linux",
		HostName: strings.Repeat("a", 256),
	}); err != nil {
		t.Fatalf("256-scalar host_name should succeed: %v", err)
	}
	if _, _, err := evidence.DeriveHostDeclaration("example.test/hosts", evidence.HostDeclarationProperties{
		Platform: "linux",
		HostName: strings.Repeat("a", 257),
	}); err == nil {
		t.Fatal("257-scalar host_name must be refused")
	}
	if _, _, err := evidence.DeriveProcessDeclaration("example.test/procs", evidence.ProcessDeclarationProperties{
		WorkloadName:   strings.Repeat("a", 257),
		IncarnationRef: "inc-1",
	}); err == nil {
		t.Fatal("257-scalar workload_name must be refused")
	}

	// GR-07: Unicode U+0130 is not ASCII-folded to 'i' in placeholder check -> malformed
	_, err = evidence.ValidateHostSourceValue(evidence.HostSourceDMIProductUUID, "not spec\u0130fied", evidence.SourceFileRegular)
	if code, ok := evidence.RefusalCode(err); !ok || code != evidence.RefusalMalformed {
		t.Fatalf("U+0130 placeholder: got err=%v, want malformed", err)
	}
}

func TestReviewRound2ExamplesAndStrictBinding(t *testing.T) {
	// All 4 vendored Crucible v0.2.15 evidence.example.json payloads pass validation.
	var hostEx, hostDeclEx, procEx, procDeclEx map[string]any
	readProfileJSON(t, "host-identifier/evidence.example.json", &hostEx)
	if err := evidence.ValidateHostIdentifierPayload(hostEx); err != nil {
		t.Fatalf("host-identifier example failed: %v", err)
	}
	readProfileJSON(t, "host-declaration/evidence.example.json", &hostDeclEx)
	if _, err := evidence.ValidateHostDeclarationPayload(hostDeclEx); err != nil {
		t.Fatalf("host-declaration example failed: %v", err)
	}
	readProfileJSON(t, "process-identifier/evidence.example.json", &procEx)
	derivedProc, err := evidence.ValidateProcessIdentifierPayload(procEx)
	if err != nil || derivedProc == nil {
		t.Fatalf("process-identifier example failed: %v", err)
	}
	if !strings.Contains(derivedProc.ProjectedStartIdentity, ";ticks=") {
		t.Fatalf("expected ;ticks= projection, got %s", derivedProc.ProjectedStartIdentity)
	}
	readProfileJSON(t, "process-declaration/evidence.example.json", &procDeclEx)
	if _, err := evidence.ValidateProcessDeclarationPayload(procDeclEx); err != nil {
		t.Fatalf("process-declaration example failed: %v", err)
	}

	// Reject duplicate keys (top-level & labels) and lone UTF-16 surrogates in Go declaration parser.
	for _, bad := range []string{
		`{"platform":"linux","host_name":"a","host_name":"b"}`,
		`{"platform":"linux","host_name":"a","labels":{"k":"1","k":"2"}}`,
		`{"platform":"linux","host_name":"bad\ud800"}`,
	} {
		if _, err := evidence.ParseHostDeclarationProperties([]byte(bad)); err == nil {
			t.Fatalf("expected ParseHostDeclarationProperties to reject %s", bad)
		}
	}
	for _, bad := range []string{
		`{"workload_name":"w","workload_name":"w2","incarnation_ref":"i"}`,
		`{"workload_name":"w","incarnation_ref":"i","labels":{"k":"1","k":"2"}}`,
		`{"workload_name":"w\ud800","incarnation_ref":"i"}`,
	} {
		if _, err := evidence.ParseProcessDeclarationProperties([]byte(bad)); err == nil {
			t.Fatalf("expected ParseProcessDeclarationProperties to reject %s", bad)
		}
	}

	// Reject host-declaration derivation relabeled as established HostScope.
	_, err = evidence.DeriveProcessIdentifier(evidence.ProcessIdentifierInput{
		PlatformFamily: "linux",
		Namespace:      "example.test/procs",
		DerivationID:   evidence.ProcessIdentifierDerivationID,
		HostScope: evidence.HostScopeDescriptor{
			Namespace: "example.test/hosts",
			Value:     "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Derivation: evidence.ProfileRef{
				ID:       evidence.HostDeclarationDerivationID,
				Revision: evidence.HostDeclarationProfileRevision,
			},
			Stability:     "device",
			CloneBehavior: "device-bound",
		},
		BootIDStatus:               "observed",
		BootID:                     "550e8400-e29b-41d4-a716-446655440000",
		PIDNumberingNamespaceState: "observed",
		PIDNumberingNamespace:      "pidns:0:4:4026531836",
		PID:                        "1234",
		ObserverTimeNSStatus:       "observed",
		ObserverTimeNSValue:        "timens:0:4:4026531834",
		StartIdentityStatus:        "observed",
		StartIdentityProfile: evidence.ProfileRef{
			ID:       evidence.LinuxProcfsStatTimensScopedProfileID,
			Revision: evidence.StartIdentityProfileRevision,
		},
		RawStartTicks: "987654321",
	})
	if code, ok := evidence.RefusalCode(err); !ok || code != evidence.RefusalUnestablishedHostScope {
		t.Fatalf("declaration host_scope: got err=%v, want unestablished-host-scope", err)
	}

	// Custom process derivation_id refused (devrev GR-15)
	_, err = evidence.DeriveProcessIdentifier(evidence.ProcessIdentifierInput{
		PlatformFamily: "linux",
		Namespace:      "example.test/procs",
		DerivationID:   "urn:example:custom:v0",
		HostScope: evidence.HostScopeDescriptor{
			Namespace: "example.test/hosts",
			Value:     "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Derivation: evidence.ProfileRef{
				ID:       evidence.HostCompositeDerivationID,
				Revision: evidence.HostIdentifierProfileRevision,
			},
			Stability:     "installation",
			CloneBehavior: "copyable",
		},
		BootIDStatus:               "observed",
		BootID:                     "550e8400-e29b-41d4-a716-446655440000",
		PIDNumberingNamespaceState: "observed",
		PIDNumberingNamespace:      "pidns:0:4:4026531836",
		PID:                        "1234",
		ObserverTimeNSStatus:       "observed",
		ObserverTimeNSValue:        "timens:0:4:4026531834",
		StartIdentityStatus:        "observed",
		StartIdentityProfile: evidence.ProfileRef{
			ID:       evidence.LinuxProcfsStatTimensScopedProfileID,
			Revision: evidence.StartIdentityProfileRevision,
		},
		RawStartTicks: "987654321",
	})
	if code, ok := evidence.RefusalCode(err); !ok || code != evidence.RefusalInvalidDerivationID {
		t.Fatalf("custom derivation_id: got err=%v, want invalid-derivation-id", err)
	}

	// Windows observed reserved source refused (GR-17)
	winObs := map[string]any{
		"profile":           hostEx["profile"],
		"observed_at":       hostEx["observed_at"],
		"namespace":         hostEx["namespace"],
		"platform_family":   "windows",
		"host_subject_kind": hostEx["host_subject_kind"],
		"sources": []any{map[string]any{
			"source":         "machine-guid",
			"tier":           "reserved",
			"status":         "observed",
			"identifier_ref": "id-win",
		}},
		"composite": map[string]any{
			"status":  "unsupported",
			"sources": []any{},
			"reason":  "windows-collector-not-qualified",
		},
		"continuity": hostEx["continuity"],
		"collector":  hostEx["collector"],
	}
	if err := evidence.ValidateHostIdentifierPayload(winObs); err == nil {
		t.Fatal("expected Windows observed machine-guid to be refused")
	}

	// Genuine macOS DeriveHostComposite (device/unknown) -> ToHostScope -> DeriveProcessIdentifier succeeds
	macComp, err := evidence.DeriveHostComposite("example.test/hosts", "macos", map[evidence.HostSource]string{
		evidence.HostSourceIOPlatformUUID: "550e8400-e29b-41d4-a716-446655440000",
	})
	if err != nil {
		t.Fatalf("macOS DeriveHostComposite: %v", err)
	}
	macScope, err := macComp.ToHostScope()
	if err != nil {
		t.Fatalf("macOS ToHostScope: %v", err)
	}
	if _, err := evidence.DeriveProcessIdentifier(evidence.ProcessIdentifierInput{
		PlatformFamily:             "macos",
		Namespace:                  "example.test/procs",
		DerivationID:               evidence.ProcessIdentifierDerivationID,
		HostScope:                  macScope,
		BootIDStatus:               "observed",
		BootID:                     "4b9c1a10-2d73-4f88-9b31-8f936a1b2c3d",
		PIDNumberingNamespaceState: "unsupported",
		PID:                        "4242",
		ObserverTimeNSStatus:       "unsupported",
		StartIdentityStatus:        "observed",
		StartIdentityProfile: evidence.ProfileRef{
			ID:       evidence.MacOSKinfoStartTimeProfileID,
			Revision: evidence.StartIdentityProfileRevision,
		},
		RawStartTicks: "1732881600.123456",
	}); err != nil {
		t.Fatalf("macOS composite -> process derivation failed: %v", err)
	}

	// Process-incarnation recipe cannot be promoted to host_scope (GR-22)
	_, err = evidence.DeriveProcessIdentifier(evidence.ProcessIdentifierInput{
		PlatformFamily: "linux",
		Namespace:      "example.test/procs",
		DerivationID:   evidence.ProcessIdentifierDerivationID,
		HostScope: evidence.HostScopeDescriptor{
			Namespace: "example.test/hosts",
			Value:     "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Derivation: evidence.ProfileRef{
				ID:       evidence.ProcessIdentifierDerivationID,
				Revision: evidence.ProcessIdentifierProfileRevision,
			},
			Stability:     "device",
			CloneBehavior: "device-bound",
		},
		BootIDStatus:               "observed",
		BootID:                     "550e8400-e29b-41d4-a716-446655440000",
		PIDNumberingNamespaceState: "observed",
		PIDNumberingNamespace:      "pidns:0:4:4026531836",
		PID:                        "1234",
		ObserverTimeNSStatus:       "observed",
		ObserverTimeNSValue:        "timens:0:4:4026531834",
		StartIdentityStatus:        "observed",
		StartIdentityProfile: evidence.ProfileRef{
			ID:       evidence.LinuxProcfsStatTimensScopedProfileID,
			Revision: evidence.StartIdentityProfileRevision,
		},
		RawStartTicks: "987654321",
	})
	if code, ok := evidence.RefusalCode(err); !ok || code != evidence.RefusalUnestablishedHostScope {
		t.Fatalf("process-as-host host_scope: got err=%v, want unestablished-host-scope", err)
	}
}
