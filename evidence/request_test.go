// SPDX-License-Identifier: MIT OR Apache-2.0

package evidence_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/3leaps/sysprims/evidence"
)

func requestCorpusRoot(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("EVIDENCE_REQUEST_CORPUS_DIR"); env != "" {
		return env
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	p := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "crates", "sysprims-evidence", "tests", "identity-evidence-request-v0"))
	if _, err := os.Stat(p); err != nil {
		t.Skipf("vendored request corpus not found at %s (set EVIDENCE_REQUEST_CORPUS_DIR for out-of-tree runs)", p)
	}
	return p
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

type fixedReplayStore struct {
	outcome evidence.ReplayClaimOutcome
}

func (f fixedReplayStore) AtomicClaim(evidence.Principal, string, string, int64, int64) evidence.ReplayClaimOutcome {
	return f.outcome
}

func parsePrincipal(v any) evidence.Principal {
	m := v.(map[string]any)
	return evidence.Principal{
		Namespace: m["namespace"].(string),
		Value:     m["value"].(string),
	}
}

func parseProfileRef(v any) evidence.ProfileRef {
	m := v.(map[string]any)
	return evidence.ProfileRef{
		ID:       m["id"].(string),
		Revision: m["revision"].(string),
	}
}

func parseProfileMethods(v any) map[evidence.ProfileRef]string {
	out := make(map[evidence.ProfileRef]string)
	if m, ok := v.(map[string]any); ok {
		for k, val := range m {
			id, rev, ok := strings.Cut(k, "@")
			if ok {
				if method, ok := val.(string); ok {
					out[evidence.ProfileRef{ID: id, Revision: rev}] = method
				}
			}
		}
	}
	return out
}

func parseIssuedFreshValues(v any) []evidence.IssuedFreshValue {
	var out []evidence.IssuedFreshValue
	if arr, ok := v.([]any); ok {
		for _, item := range arr {
			m := item.(map[string]any)
			fv := m["fresh_value"].(map[string]any)
			out = append(out, evidence.IssuedFreshValue{
				FreshValue: evidence.FreshValue{
					Value:     fv["value"].(string),
					Issuer:    parsePrincipal(fv["issuer"]),
					IssuedAt:  fv["issued_at"].(string),
					ExpiresAt: fv["expires_at"].(string),
				},
				Audience: parsePrincipal(m["audience"]),
			})
		}
	}
	return out
}

func TestRequestCorpusManifestAndProfilePinsMatch(t *testing.T) {
	root := requestCorpusRoot(t)
	rawManifest, err := os.ReadFile(filepath.Join(root, "MANIFEST.json"))
	if err != nil {
		t.Fatalf("read MANIFEST.json: %v", err)
	}
	var manifest struct {
		FileCount int               `json:"file_count"`
		Files     map[string]string `json:"files"`
	}
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		t.Fatalf("unmarshal MANIFEST.json: %v", err)
	}
	if len(manifest.Files) != manifest.FileCount {
		t.Fatalf("file count mismatch: got %d, want %d", len(manifest.Files), manifest.FileCount)
	}
	for rel, want := range manifest.Files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if got := sha256Hex(b); got != want {
			t.Fatalf("SHA-256 drift on %s: got %s, want %s", rel, got, want)
		}
	}

	rawProfile, err := os.ReadFile(filepath.Join(root, "profile.json"))
	if err != nil {
		t.Fatalf("read profile.json: %v", err)
	}
	var profile map[string]any
	if err := json.Unmarshal(rawProfile, &profile); err != nil {
		t.Fatalf("unmarshal profile.json: %v", err)
	}
	if got := profile["id"].(string); got != evidence.IdentityEvidenceRequestProfileID {
		t.Fatalf("profile id mismatch: %s", got)
	}
	if got := profile["request_schema"].(map[string]any)["revision"].(string); got != evidence.IdentityEvidenceRequestSchemaRevision {
		t.Fatalf("schema revision mismatch: %s", got)
	}
	if got := profile["specification"].(map[string]any)["revision"].(string); got != evidence.IdentityEvidenceRequestSpecRevision {
		t.Fatalf("spec revision mismatch: %s", got)
	}
	if got := profile["directory_readme"].(map[string]any)["revision"].(string); got != evidence.IdentityEvidenceRequestReadmeRevision {
		t.Fatalf("readme revision mismatch: %s", got)
	}
}

func TestRequestExamplesAndDerivationsMatch(t *testing.T) {
	root := requestCorpusRoot(t)
	rawVecs, err := os.ReadFile(filepath.Join(root, "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	var vectors map[string]any
	if err := json.Unmarshal(rawVecs, &vectors); err != nil {
		t.Fatalf("unmarshal vectors.json: %v", err)
	}
	if vectors["contract"].(string) != evidence.IdentityEvidenceRequestContract {
		t.Fatalf("unexpected contract: %v", vectors["contract"])
	}

	for _, name := range []string{
		"observed-host-deferred-key.json",
		"declared-host-not-possible-key.json",
		"observed-host-present-key-shape.json",
	} {
		raw, err := os.ReadFile(filepath.Join(root, "examples", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		wire, err := evidence.AdmitRequestBytes(raw)
		if err != nil {
			t.Fatalf("AdmitRequestBytes(%s): %v", name, err)
		}
		if err := evidence.ValidateRequestShape(wire.Value); err != nil {
			t.Fatalf("ValidateRequestShape(%s): %v", name, err)
		}
		readerWire, err := evidence.AdmitRequestReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("AdmitRequestReader(%s): %v", name, err)
		}
		if readerWire.Digest != wire.Digest {
			t.Fatalf("reader digest mismatch on %s", name)
		}
	}

	derivs := vectors["derivation_vectors"].(map[string]any)
	pkVec := derivs["public_key_digest"].(map[string]any)
	pkBytes := decodeHexOpt(pkVec["canonical_pubkey_hex"])
	gotPK, err := evidence.ComputePublicKeyDigest(pkVec["representation_profile_id"].(string), pkBytes)
	if err != nil {
		t.Fatalf("ComputePublicKeyDigest: %v", err)
	}
	if gotPK != pkVec["expected_digest"].(string) {
		t.Fatalf("public_key_digest mismatch: got %s, want %s", gotPK, pkVec["expected_digest"])
	}
	if gotPK == pkVec["forbidden_bare_sha256"].(string) {
		t.Fatalf("public_key_digest matched forbidden bare sha256")
	}

	trVec := derivs["present_request_transcript"].(map[string]any)
	presentRaw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(trVec["request_example"].(string))))
	if err != nil {
		t.Fatalf("read present example: %v", err)
	}
	var presentReq any
	if err := json.Unmarshal(presentRaw, &presentReq); err != nil {
		t.Fatalf("unmarshal present example: %v", err)
	}
	gotReqDigest, err := evidence.ComputeRequestDigest(presentReq)
	if err != nil {
		t.Fatalf("ComputeRequestDigest: %v", err)
	}
	if gotReqDigest != trVec["expected_request_digest"].(string) {
		t.Fatalf("request_digest mismatch: got %s, want %s", gotReqDigest, trVec["expected_request_digest"])
	}
	transcript, err := evidence.BuildPossessionProofTranscript(presentReq)
	if err != nil {
		t.Fatalf("BuildPossessionProofTranscript: %v", err)
	}
	if string(transcript.CanonicalBytes) != trVec["expected_transcript_jcs"].(string) {
		t.Fatalf("transcript JCS mismatch:\ngot:  %s\nwant: %s", string(transcript.CanonicalBytes), trVec["expected_transcript_jcs"])
	}
	if transcript.Digest != trVec["expected_transcript_digest"].(string) {
		t.Fatalf("transcript digest mismatch: got %s, want %s", transcript.Digest, trVec["expected_transcript_digest"])
	}
}

func TestRequestAll62CrucibleAdmissionVectors(t *testing.T) {
	root := requestCorpusRoot(t)
	rawVecs, err := os.ReadFile(filepath.Join(root, "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	var vectors map[string]any
	if err := json.Unmarshal(rawVecs, &vectors); err != nil {
		t.Fatalf("unmarshal vectors.json: %v", err)
	}
	cases := vectors["admission_vectors"].([]any)
	if len(cases) != 62 {
		t.Fatalf("expected 62 admission vectors, got %d", len(cases))
	}

	for _, item := range cases {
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
			replayStore = fixedReplayStore{evidence.ReplayClaimed}
		case "duplicate_fresh_value":
			replayStore = fixedReplayStore{evidence.ReplayFreshValueReplayed}
		case "duplicate_request_id":
			replayStore = fixedReplayStore{evidence.ReplayRequestIDReplayed}
		case "unavailable", "uncertain":
			replayStore = fixedReplayStore{evidence.ReplayClaimUnavailable}
		}

		inReports := make(map[string]evidence.RequestInputReport)
		if inObj, ok := c["input_reports"].(map[string]any); ok {
			for k, v := range inObj {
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
			IssuedFreshValues:          parseIssuedFreshValues(c["issued_fresh_values"]),
			NowUTC:                     c["now"].(string),
			ProfileMethods:             parseProfileMethods(c["profile_methods"]),
			InputReports:               inReports,
			CryptoProfileStatus:        cryptoStatus,
			AcceptedSuites:             suites,
			AcceptedKeyRepresentations: keyReps,
			Verifier:                   verifier,
			SuppliedPublicKey:          decodeHexOpt(c["supplied_pubkey_hex"]),
			SuppliedSignature:          decodeHexOpt(c["supplied_sig_hex"]),
			ReplayStore:                replayStore,
		}

		got := "admit"
		if _, err := evidence.AdmitIdentityEvidenceRequestValue(req, ctx); err != nil {
			got, _ = evidence.RefusalCode(err)
		}
		if got != expected {
			t.Fatalf("admission vector %s: got %q, want %q", id, got, expected)
		}

		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal %s: %v", id, err)
		}
		gotRaw := "admit"
		if _, err := evidence.AdmitIdentityEvidenceRequest(raw, ctx); err != nil {
			gotRaw, _ = evidence.RefusalCode(err)
		}
		if gotRaw != expected {
			t.Fatalf("raw-bytes admission vector %s: got %q, want %q", id, gotRaw, expected)
		}
	}
}

func TestRequestWireBoundaries(t *testing.T) {
	exact := make([]byte, evidence.MaxRequestBytes)
	exact[0] = '{'
	for i := 1; i < len(exact)-1; i++ {
		exact[i] = ' '
	}
	exact[len(exact)-1] = '}'
	if _, err := evidence.AdmitRequestBytes(exact); err != nil {
		t.Fatalf("exact 320 KiB rejected: %v", err)
	}

	over := make([]byte, evidence.MaxRequestBytes+1)
	over[0] = '{'
	for i := 1; i < len(over)-1; i++ {
		over[i] = ' '
	}
	over[len(over)-1] = '}'
	if _, err := evidence.AdmitRequestBytes(over); err == nil {
		t.Fatalf("320 KiB + 1 accepted")
	}

	for _, bad := range [][]byte{
		[]byte(`[1,2,3]`),
		[]byte(`{"a":1,"a":2}`),
		[]byte(`{"a":"\uD800"}`),
	} {
		if _, err := evidence.AdmitRequestBytes(bad); err == nil {
			t.Fatalf("bad wire input accepted: %s", string(bad))
		}
	}

	d18 := strings.Repeat(`{"a":`, evidence.MaxRequestJSONDepth-1) + `{}` + strings.Repeat(`}`, evidence.MaxRequestJSONDepth-1)
	if _, err := evidence.AdmitRequestBytes([]byte(d18)); err != nil {
		t.Fatalf("depth 18 rejected: %v", err)
	}
	d19 := strings.Repeat(`{"a":`, evidence.MaxRequestJSONDepth) + `{}` + strings.Repeat(`}`, evidence.MaxRequestJSONDepth)
	if _, err := evidence.AdmitRequestBytes([]byte(d19)); err == nil {
		t.Fatalf("depth 19 accepted")
	}

	paddedInner := "{" + strings.Repeat(" ", evidence.MaxReportBytes) + "}"
	outerHugeInner := `{"evidence":{"report":` + paddedInner + `}}`
	if len(outerHugeInner) >= evidence.MaxRequestBytes {
		t.Fatalf("test fixture outer >= MaxRequestBytes")
	}
	if _, err := evidence.AdmitRequestBytes([]byte(outerHugeInner)); err == nil {
		t.Fatalf("inner report > 256 KiB accepted")
	}
}

func TestRequestReplayAtomicityAndConcurrency(t *testing.T) {
	root := requestCorpusRoot(t)
	rawVecs, err := os.ReadFile(filepath.Join(root, "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	var vectors map[string]any
	if err := json.Unmarshal(rawVecs, &vectors); err != nil {
		t.Fatalf("unmarshal vectors.json: %v", err)
	}
	baseline := vectors["admission_vectors"].([]any)[0].(map[string]any)
	baseReq := baseline["request"]
	c := baseline["context"].(map[string]any)

	store := evidence.NewInMemoryReplayStore()
	makeCtx := func(commitNow string) evidence.RequestAdmissionContext {
		return evidence.RequestAdmissionContext{
			ExpectedAudience:    parsePrincipal(c["expected_audience"]),
			ExpectedIssuer:      parsePrincipal(c["expected_issuer"]),
			IssuedFreshValues:   parseIssuedFreshValues(c["issued_fresh_values"]),
			NowUTC:              c["now"].(string),
			CommitNowUTC:        commitNow,
			ProfileMethods:      parseProfileMethods(c["profile_methods"]),
			CryptoProfileStatus: evidence.CryptoProfileNotSelected,
			ReplayStore:         store,
		}
	}

	// Failed submission (wrong audience) must NOT consume keys.
	rawBase, _ := json.Marshal(baseReq)
	var badReq map[string]any
	_ = json.Unmarshal(rawBase, &badReq)
	badReq["audience"].(map[string]any)["value"] = "wrong-issuer"
	if _, err := evidence.AdmitIdentityEvidenceRequestValue(badReq, makeCtx("")); err == nil {
		t.Fatalf("wrong audience unexpectedly admitted")
	} else if code, _ := evidence.RefusalCode(err); code != "request-audience-mismatch" {
		t.Fatalf("got %q, want request-audience-mismatch", code)
	}

	// Commit-time expiry must NOT consume keys.
	if _, err := evidence.AdmitIdentityEvidenceRequestValue(baseReq, makeCtx("2026-11-30T12:05:00Z")); err == nil {
		t.Fatalf("expired commit unexpectedly admitted")
	} else if code, _ := evidence.RefusalCode(err); code != "request-fresh-value-expired" {
		t.Fatalf("got %q, want request-fresh-value-expired", code)
	}

	// Concurrent duplicates: exactly 1 admitted, 15 replayed.
	shared := evidence.NewInMemoryReplayStore()
	const goroutines = 16
	start := make(chan struct{})
	results := make(chan error, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := makeCtx("")
			ctx.ReplayStore = shared
			<-start
			_, err := evidence.AdmitIdentityEvidenceRequest(rawBase, ctx)
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	admitted := 0
	replayed := 0
	for err := range results {
		if err == nil {
			admitted++
			continue
		}
		code, _ := evidence.RefusalCode(err)
		if code == "request-fresh-value-replayed" || code == "request-id-replayed" {
			replayed++
		} else {
			t.Fatalf("unexpected concurrent refusal: %v", err)
		}
	}
	if admitted != 1 || replayed != goroutines-1 {
		t.Fatalf("concurrent counts: admitted=%d replayed=%d", admitted, replayed)
	}

	// First valid submission on `store` still succeeds after earlier failures, second replays.
	receipt, err := evidence.AdmitIdentityEvidenceRequestValue(baseReq, makeCtx(""))
	if err != nil {
		t.Fatalf("valid submission after earlier failures failed: %v", err)
	}
	if receipt.SessionKeyMode != evidence.SessionKeyDeferred {
		t.Fatalf("unexpected session key mode: %s", receipt.SessionKeyMode)
	}
	if _, err := evidence.AdmitIdentityEvidenceRequestValue(baseReq, makeCtx("")); err == nil {
		t.Fatalf("duplicate submission unexpectedly admitted")
	} else if code, _ := evidence.RefusalCode(err); code != "request-fresh-value-replayed" {
		t.Fatalf("got %q, want request-fresh-value-replayed", code)
	}
}

func TestBuildIdentityEvidenceRequestRoundtrip(t *testing.T) {
	if !evidence.IsValidFreshValueToken("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8") {
		t.Fatalf("valid 32-byte base64url rejected")
	}
	if !evidence.IsValidFreshValueToken("AAECAwQFBgcICQoLDA0ODw") {
		t.Fatalf("valid 16-byte base64url rejected")
	}
	if evidence.IsValidFreshValueToken("AAECAwQFBgcICQoLDA0ODx") {
		t.Fatalf("non-canonical trailing bits accepted")
	}

	root := requestCorpusRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "examples", "observed-host-deferred-key.json"))
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	var ex map[string]any
	if err := json.Unmarshal(raw, &ex); err != nil {
		t.Fatalf("unmarshal example: %v", err)
	}
	fv := ex["fresh_value"].(map[string]any)
	tool := ex["tool"].(map[string]any)
	built, err := evidence.BuildIdentityEvidenceRequest(evidence.RequestBuildInput{
		RequestID: ex["request_id"].(string),
		CreatedAt: ex["created_at"].(string),
		Audience:  parsePrincipal(ex["audience"]),
		FreshValue: evidence.FreshValue{
			Value:     fv["value"].(string),
			Issuer:    parsePrincipal(fv["issuer"]),
			IssuedAt:  fv["issued_at"].(string),
			ExpiresAt: fv["expires_at"].(string),
		},
		Report: ex["evidence"].(map[string]any)["report"],
		Tool: evidence.RequestTool{
			Name:    tool["name"].(string),
			Version: tool["version"].(string),
		},
		SessionKeyMode: evidence.SessionKeyDeferred,
	})
	if err != nil {
		t.Fatalf("BuildIdentityEvidenceRequest: %v", err)
	}
	want, err := evidence.AdmitRequestBytes(raw)
	if err != nil {
		t.Fatalf("AdmitRequestBytes: %v", err)
	}
	if built.Digest != want.Digest {
		t.Fatalf("built digest %s != example digest %s", built.Digest, want.Digest)
	}
}

func TestLargeHTMLCharsWithinLimitsBuildAndAdmitBothEntrypoints(t *testing.T) {
	root := requestCorpusRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "examples", "observed-host-deferred-key.json"))
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	var ex map[string]any
	if err := json.Unmarshal(raw, &ex); err != nil {
		t.Fatalf("unmarshal example: %v", err)
	}

	label := strings.Repeat("collector<a&b>", 36) // 504 bytes (<= 512 schema limit)
	makeReportWithItems := func(count int) map[string]any {
		var exCopy map[string]any
		if err := json.Unmarshal(raw, &exCopy); err != nil {
			t.Fatalf("unmarshal copy: %v", err)
		}
		rep := exCopy["evidence"].(map[string]any)["report"].(map[string]any)
		baseItem := rep["evidence"].([]any)[0].(map[string]any)
		items := make([]any, 0, count)
		for i := 0; i < count; i++ {
			item := make(map[string]any, len(baseItem))
			for k, v := range baseItem {
				item[k] = v
			}
			item["id"] = fmt.Sprintf("ev-host-%04d", i)
			item["source"] = label
			item["collector"] = label
			items = append(items, item)
		}
		rep["evidence"] = items
		return rep
	}
	report := makeReportWithItems(166)

	fvMap := ex["fresh_value"].(map[string]any)
	toolMap := ex["tool"].(map[string]any)
	audience := parsePrincipal(ex["audience"])
	fv := evidence.FreshValue{
		Value:     fvMap["value"].(string),
		Issuer:    parsePrincipal(fvMap["issuer"]),
		IssuedAt:  fvMap["issued_at"].(string),
		ExpiresAt: fvMap["expires_at"].(string),
	}
	tool := evidence.RequestTool{
		Name:    toolMap["name"].(string),
		Version: toolMap["version"].(string),
	}

	built, err := evidence.BuildIdentityEvidenceRequest(evidence.RequestBuildInput{
		RequestID:      ex["request_id"].(string),
		CreatedAt:      ex["created_at"].(string),
		Audience:       audience,
		FreshValue:     fv,
		Report:         report,
		Tool:           tool,
		SessionKeyMode: evidence.SessionKeyDeferred,
	})
	if err != nil {
		t.Fatalf("BuildIdentityEvidenceRequest failed for large valid HTML-char payload: %v", err)
	}
	if len(built.CanonicalBytes) <= 200_000 || len(built.CanonicalBytes) > evidence.MaxRequestBytes {
		t.Fatalf("unexpected canonical request len: %d", len(built.CanonicalBytes))
	}
	innerCanon, err := evidence.MarshalCanonicalJSON(built.Value.(map[string]any)["evidence"].(map[string]any)["report"])
	if err != nil || len(innerCanon) <= 200_000 || len(innerCanon) > evidence.MaxReportBytes {
		t.Fatalf("unexpected inner report canonical len=%d err=%v", len(innerCanon), err)
	}
	// Confirm HTML-escaping json.Marshal would have bloated past MaxRequestBytes.
	htmlEscaped, err := json.Marshal(built.Value)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if len(htmlEscaped) <= evidence.MaxRequestBytes {
		t.Fatalf("expected HTML-escaped json.Marshal len (%d) > MaxRequestBytes (%d)", len(htmlEscaped), evidence.MaxRequestBytes)
	}

	rawWire, err := evidence.AdmitRequestBytes(built.CanonicalBytes)
	if err != nil {
		t.Fatalf("AdmitRequestBytes: %v", err)
	}
	if rawWire.Digest != built.Digest {
		t.Fatalf("raw wire digest %s != built %s", rawWire.Digest, built.Digest)
	}

	makeCtx := func(store evidence.RequestReplayStore) evidence.RequestAdmissionContext {
		return evidence.RequestAdmissionContext{
			ExpectedAudience: audience,
			ExpectedIssuer:   fv.Issuer,
			IssuedFreshValues: []evidence.IssuedFreshValue{
				{FreshValue: fv, Audience: audience},
			},
			NowUTC: "2026-11-30T12:00:15Z",
			ProfileMethods: map[evidence.ProfileRef]string{
				{
					ID:       "urn:3leaps:identity-evidence:host-identifier:v0",
					Revision: "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076",
				}: "os-observation",
			},
			CryptoProfileStatus: evidence.CryptoProfileNotSelected,
			ReplayStore:         store,
		}
	}

	byBytes, err := evidence.AdmitIdentityEvidenceRequest(built.CanonicalBytes, makeCtx(evidence.NewInMemoryReplayStore()))
	if err != nil {
		t.Fatalf("AdmitIdentityEvidenceRequest failed: %v", err)
	}
	if byBytes.EnvelopeDigest != built.Digest {
		t.Fatalf("bytes envelope digest %s != %s", byBytes.EnvelopeDigest, built.Digest)
	}

	byVal, err := evidence.AdmitIdentityEvidenceRequestValue(built.Value, makeCtx(evidence.NewInMemoryReplayStore()))
	if err != nil {
		t.Fatalf("AdmitIdentityEvidenceRequestValue failed: %v", err)
	}
	if byVal.EnvelopeDigest != byBytes.EnvelopeDigest || byVal.RequestDigest != byBytes.RequestDigest {
		t.Fatalf("value vs bytes mismatch: %+v vs %+v", byVal, byBytes)
	}

	// Inner report exceeding 256 KiB must still be refused everywhere.
	overReport := makeReportWithItems(205)

	if _, err := evidence.BuildIdentityEvidenceRequest(evidence.RequestBuildInput{
		RequestID:      ex["request_id"].(string),
		CreatedAt:      ex["created_at"].(string),
		Audience:       audience,
		FreshValue:     fv,
		Report:         overReport,
		Tool:           tool,
		SessionKeyMode: evidence.SessionKeyDeferred,
	}); err == nil {
		t.Fatalf("oversized inner report unexpectedly built")
	} else if code, _ := evidence.RefusalCode(err); code != "request-wire-invalid" {
		t.Fatalf("oversized build got %q, want request-wire-invalid", code)
	}

	overReq := make(map[string]any, len(built.Value.(map[string]any)))
	for k, v := range built.Value.(map[string]any) {
		overReq[k] = v
	}
	overEv := make(map[string]any)
	for k, v := range built.Value.(map[string]any)["evidence"].(map[string]any) {
		overEv[k] = v
	}
	overEv["report"] = overReport
	overReq["evidence"] = overEv
	if _, err := evidence.AdmitIdentityEvidenceRequestValue(overReq, makeCtx(evidence.NewInMemoryReplayStore())); err == nil {
		t.Fatalf("oversized inner report value unexpectedly admitted")
	} else if code, _ := evidence.RefusalCode(err); code != "request-wire-invalid" {
		t.Fatalf("oversized value got %q, want request-wire-invalid", code)
	}
	var overBuf bytes.Buffer
	overEnc := json.NewEncoder(&overBuf)
	overEnc.SetEscapeHTML(false)
	if err := overEnc.Encode(overReq); err != nil {
		t.Fatalf("encode overReq: %v", err)
	}
	if _, err := evidence.AdmitIdentityEvidenceRequest(bytes.TrimSuffix(overBuf.Bytes(), []byte{'\n'}), makeCtx(evidence.NewInMemoryReplayStore())); err == nil {
		t.Fatalf("oversized inner report bytes unexpectedly admitted")
	} else if code, _ := evidence.RefusalCode(err); code != "request-wire-invalid" {
		t.Fatalf("oversized bytes got %q, want request-wire-invalid", code)
	}
}
