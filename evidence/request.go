// SPDX-License-Identifier: MIT OR Apache-2.0

package evidence

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"
	"unicode/utf8"

	"github.com/3leaps/canonprims/canon"
)

const (
	// IdentityEvidenceRequestContract is the closed contract identifier for identity-evidence-request/v0 envelopes.
	IdentityEvidenceRequestContract = "identity-evidence-request/v0"
	// IdentityEvidenceRequestProfileID is the pinned profile URN for identity-evidence-request/v0.
	IdentityEvidenceRequestProfileID = "urn:3leaps:identity-evidence-request:v0"
	// IdentityEvidenceRequestSchemaRevision is the pinned SHA-256 of request.schema.json.
	IdentityEvidenceRequestSchemaRevision = "sha256:2dd2539d8f9aeaa3c97ed7c784fadc297d885f9cc02f4e28d32c19f3cd981746"
	// IdentityEvidenceRequestSpecRevision is the pinned SHA-256 of identity-evidence-request-contract.md.
	IdentityEvidenceRequestSpecRevision = "sha256:89c2bde8c830a2d22ea1275452f06b822ae6cfbf886097991cc3d734c810921a"
	// IdentityEvidenceRequestReadmeRevision is the pinned SHA-256 of schemas/identity-evidence-request/v0/README.md.
	IdentityEvidenceRequestReadmeRevision = "sha256:5bf01b156a2d87ce1384f4ed34985684e76852f0865701d1d05da3414706ee50"
	// RequestTranscriptDomain is the dedicated request-only possession-proof transcript domain tag.
	RequestTranscriptDomain = "3leaps.identity-evidence-request.possession-proof.v0"
	// PublicKeyDigestDomain is the domain separation prefix for session_key.public_key_digest.
	PublicKeyDigestDomain = "3leaps-public-key-digest-v0"

	// MaxRequestBytes is the maximum outer identity-evidence-request/v0 envelope size (320 KiB).
	MaxRequestBytes = 327_680
	// MaxRequestJSONDepth is the maximum outer JSON nesting depth (outermost object == 1).
	MaxRequestJSONDepth = 18
	// MaxInnerProvenanceRetrievals is the shared retrieval attempt ceiling across inner input_reports resolution.
	MaxInnerProvenanceRetrievals = 32
	// MaxFreshValueSeconds is the normative maximum fresh_value window duration in seconds.
	MaxFreshValueSeconds = 300
	// MaxFutureSkewSeconds is the normative maximum future skew tolerance for fresh_value.issued_at in seconds.
	MaxFutureSkewSeconds = 5
)

// Principal identifies an audience or issuer descriptor {namespace, value}.
type Principal struct {
	Namespace string `json:"namespace"`
	Value     string `json:"value"`
}

func principalFromValue(v any) (Principal, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		return Principal{}, false
	}
	ns, ok1 := strField(m, "namespace")
	val, ok2 := strField(m, "value")
	if !ok1 || !ok2 || !isNonEmpty512(ns) || !isNonEmpty512(val) {
		return Principal{}, false
	}
	return Principal{Namespace: ns, Value: val}, true
}

func (p Principal) toMap() map[string]any {
	return map[string]any{
		"namespace": p.Namespace,
		"value":     p.Value,
	}
}

// FreshValue represents an issuer-supplied freshness nonce descriptor.
type FreshValue struct {
	Value     string    `json:"value"`
	Issuer    Principal `json:"issuer"`
	IssuedAt  string    `json:"issued_at"`
	ExpiresAt string    `json:"expires_at"`
}

func freshValueFromMap(v any) (FreshValue, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 4 {
		return FreshValue{}, false
	}
	val, ok1 := strField(m, "value")
	issuer, ok2 := principalFromValue(m["issuer"])
	issuedAt, ok3 := strField(m, "issued_at")
	expiresAt, ok4 := strField(m, "expires_at")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return FreshValue{}, false
	}
	return FreshValue{
		Value:     val,
		Issuer:    issuer,
		IssuedAt:  issuedAt,
		ExpiresAt: expiresAt,
	}, true
}

func (f FreshValue) toMap() map[string]any {
	return map[string]any{
		"expires_at": f.ExpiresAt,
		"issued_at":  f.IssuedAt,
		"issuer":     f.Issuer.toMap(),
		"value":      f.Value,
	}
}

// IssuedFreshValue binds an issued FreshValue to its exact target Audience.
type IssuedFreshValue struct {
	FreshValue FreshValue `json:"fresh_value"`
	Audience   Principal  `json:"audience"`
}

// RequestTool describes producer software metadata (carries no release-signature field).
type RequestTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// SessionKeyBindingMode identifies bindings.session_key.
type SessionKeyBindingMode string

const (
	// SessionKeyPresent declares session_key and proof are present.
	SessionKeyPresent SessionKeyBindingMode = "present"
	// SessionKeyDeferred declares session_key and proof are absent by rollout deferral.
	SessionKeyDeferred SessionKeyBindingMode = "deferred"
	// SessionKeyNotPossible declares session_key and proof are absent / not possible (required for declarations).
	SessionKeyNotPossible SessionKeyBindingMode = "not-possible"
)

// RequestSessionKey holds session_key metadata when bindings.session_key == "present".
type RequestSessionKey struct {
	KeyRef                string     `json:"key_ref"`
	RepresentationProfile ProfileRef `json:"representation_profile"`
	PublicKeyDigest       string     `json:"public_key_digest"`
}

// RequestProof holds detached possession-proof metadata when bindings.session_key == "present".
type RequestProof struct {
	Suite            ProfileRef `json:"suite"`
	TranscriptDigest string     `json:"transcript_digest"`
	SignatureDigest  string     `json:"signature_digest"`
}

// CryptoProfileStatus records whether a concrete proof suite profile is selected.
type CryptoProfileStatus int

const (
	// CryptoProfileNotSelected is the default staged profile state ("not-selected").
	CryptoProfileNotSelected CryptoProfileStatus = iota
	// CryptoProfileSelected enables caller-registered suite verification.
	CryptoProfileSelected
)

// SignatureVerifyOutcome is the synchronous verdict returned by a SignatureVerifier.
type SignatureVerifyOutcome int

const (
	// SignatureVerifyUnavailable indicates the verifier is unavailable or errored (proof-verifier-unavailable).
	SignatureVerifyUnavailable SignatureVerifyOutcome = iota
	// SignatureVerifyValid indicates the detached signature verified over the canonical transcript.
	SignatureVerifyValid
	// SignatureVerifyInvalid indicates cryptographic verification failed (request-proof-invalid).
	SignatureVerifyInvalid
)

// SignatureVerifier is the synchronous verification seam supplied by callers when
// a concrete proof suite is selected. Implementations receive owned byte copies
// with no replay-store locks held across the call.
type SignatureVerifier interface {
	Verify(suite ProfileRef, keyRep ProfileRef, publicKeyBytes, transcriptBytes, signatureBytes []byte) SignatureVerifyOutcome
}

// SignatureVerifierFunc adapts a function to SignatureVerifier.
type SignatureVerifierFunc func(suite ProfileRef, keyRep ProfileRef, publicKeyBytes, transcriptBytes, signatureBytes []byte) SignatureVerifyOutcome

// Verify invokes f.
func (f SignatureVerifierFunc) Verify(suite ProfileRef, keyRep ProfileRef, publicKeyBytes, transcriptBytes, signatureBytes []byte) SignatureVerifyOutcome {
	return f(suite, keyRep, publicKeyBytes, transcriptBytes, signatureBytes)
}

// ReplayClaimOutcome is the result of the atomic replay-store commit point.
type ReplayClaimOutcome int

const (
	// ReplayClaimUnavailable indicates the replay store is unavailable/uncertain (fail-closed).
	ReplayClaimUnavailable ReplayClaimOutcome = iota
	// ReplayClaimed indicates both (issuer, fresh_value) and (issuer, request_id) were atomically claimed.
	ReplayClaimed
	// ReplayFreshValueExpired indicates commitNow >= expiresAt at commit time (no mutation).
	ReplayFreshValueExpired
	// ReplayFreshValueReplayed indicates (issuer, fresh_value) was already claimed (no mutation).
	ReplayFreshValueReplayed
	// ReplayRequestIDReplayed indicates (issuer, request_id) was already claimed (no mutation).
	ReplayRequestIDReplayed
)

// RequestReplayStore is the atomic single-use replay store seam for
// (issuer, fresh_value) and (issuer, request_id).
type RequestReplayStore interface {
	AtomicClaim(issuer Principal, freshValue, requestID string, expiresAtUnix, commitNowUnix int64) ReplayClaimOutcome
}

type replayKey struct {
	issuer Principal
	token  string
}

// InMemoryReplayStore is a concurrency-safe in-memory RequestReplayStore.
type InMemoryReplayStore struct {
	mu               sync.Mutex
	claimedFreshVals map[replayKey]struct{}
	claimedReqIDs    map[replayKey]struct{}
}

// NewInMemoryReplayStore creates an empty concurrency-safe replay store.
func NewInMemoryReplayStore() *InMemoryReplayStore {
	return &InMemoryReplayStore{
		claimedFreshVals: make(map[replayKey]struct{}),
		claimedReqIDs:    make(map[replayKey]struct{}),
	}
}

// AtomicClaim re-checks expiry at commit time and atomically claims both keys.
func (s *InMemoryReplayStore) AtomicClaim(issuer Principal, freshValue, requestID string, expiresAtUnix, commitNowUnix int64) ReplayClaimOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claimedFreshVals == nil {
		s.claimedFreshVals = make(map[replayKey]struct{})
	}
	if s.claimedReqIDs == nil {
		s.claimedReqIDs = make(map[replayKey]struct{})
	}
	if commitNowUnix >= expiresAtUnix {
		return ReplayFreshValueExpired
	}
	fvKey := replayKey{issuer: issuer, token: freshValue}
	if _, exists := s.claimedFreshVals[fvKey]; exists {
		return ReplayFreshValueReplayed
	}
	reqKey := replayKey{issuer: issuer, token: requestID}
	if _, exists := s.claimedReqIDs[reqKey]; exists {
		return ReplayRequestIDReplayed
	}
	s.claimedFreshVals[fvKey] = struct{}{}
	s.claimedReqIDs[reqKey] = struct{}{}
	return ReplayClaimed
}

// RequestInputReport holds a local bounded input report (either raw UTF-8 JSON
// bytes or a pre-parsed JSON object).
type RequestInputReport struct {
	RawBytes []byte
	Value    any
}

// RequestAdmissionContext supplies verifier policy, challenge registry, local
// input reports, optional verifier seam, and atomic replay store.
type RequestAdmissionContext struct {
	ExpectedAudience           Principal
	ExpectedIssuer             Principal
	IssuedFreshValues          []IssuedFreshValue
	NowUTC                     string
	CommitNowUTC               string
	ProfileMethods             map[ProfileRef]string
	InputReports               map[string]RequestInputReport
	CryptoProfileStatus        CryptoProfileStatus
	AcceptedSuites             []ProfileRef
	AcceptedKeyRepresentations []ProfileRef
	Verifier                   SignatureVerifier
	SuppliedPublicKey          []byte
	SuppliedSignature          []byte
	ReplayStore                RequestReplayStore
	MaxFreshValueSeconds       int64
	MaxFutureSkewSeconds       int64
	HasMaxFreshValueSeconds    bool
	HasMaxFutureSkewSeconds    bool
}

// AdmittedRequest is the receipt returned when an identity-evidence-request/v0
// submission passes every validation check and the atomic replay commit point.
type AdmittedRequest struct {
	CanonicalBytes []byte
	EnvelopeDigest string
	RequestDigest  string
	RequestID      string
	ReportID       string
	ReportDigest   string
	SessionKeyMode SessionKeyBindingMode
	Value          any
}

// RequestBuildInput supplies inputs for BuildIdentityEvidenceRequest.
type RequestBuildInput struct {
	RequestID      string
	CreatedAt      string
	Audience       Principal
	FreshValue     FreshValue
	Report         any
	Tool           RequestTool
	SessionKeyMode SessionKeyBindingMode
	SessionKey     *RequestSessionKey
	Proof          *RequestProof
}

func requestWireLimits() canon.Limits {
	l := canon.DefaultLimits()
	l.MaxBytes = MaxRequestBytes
	l.MaxDepth = MaxRequestJSONDepth
	return l
}

// maxInternalRequestEncodeBytes bounds the intermediate Go encoding/json buffer
// passed into the JCS canonicalizer when canonicalizing in-memory values. Even
// with HTML escaping disabled, encoding/json encodes \b/\f as 6-byte
// \u0008/\u000c (3x expansion vs RFC 8785) and \u2028/\u2029 (2x); a 4x bound
// accommodates any canonical-<=MaxRequestBytes envelope while keeping internal
// canonicalizer work strictly bounded.
const maxInternalRequestEncodeBytes = MaxRequestBytes * 4

func requestInternalEncodeLimits() canon.Limits {
	l := canon.DefaultLimits()
	l.MaxBytes = maxInternalRequestEncodeBytes
	l.MaxDepth = MaxRequestJSONDepth
	return l
}

func isSafeProfileID(s string) bool {
	if len(s) == 0 || len(s) > 512 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func isSafeProfileRefObj(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		return false
	}
	id, ok1 := strField(m, "id")
	rev, ok2 := strField(m, "revision")
	return ok1 && ok2 && isSafeProfileID(id) && isSHA256Digest(rev)
}

func profileRefFromValue(v any) (ProfileRef, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		return ProfileRef{}, false
	}
	id, ok1 := strField(m, "id")
	rev, ok2 := strField(m, "revision")
	if !ok1 || !ok2 {
		return ProfileRef{}, false
	}
	return ProfileRef{ID: id, Revision: rev}, true
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isRequestID(s string) bool {
	if len(s) == 0 || len(s) > 128 || !isASCIIAlphaNum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlphaNum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isToolStr(s string) bool {
	if len(s) == 0 || !utf8.ValidString(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= 128
}

func b64urlVal(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return c - 'a' + 26, true
	case c >= '0' && c <= '9':
		return c - '0' + 52, true
	case c == '-':
		return 62, true
	case c == '_':
		return 63, true
	default:
		return 0, false
	}
}

// IsValidFreshValueToken validates canonical unpadded URL-safe Base64 encoding
// decoding to at least 16 bytes (128 bits) with zero trailing padding bits.
func IsValidFreshValueToken(value string) bool {
	n := len(value)
	if n < 22 || n > 256 {
		return false
	}
	rem := n % 4
	if rem == 1 {
		return false
	}
	var last byte
	for i := 0; i < n; i++ {
		v, ok := b64urlVal(value[i])
		if !ok {
			return false
		}
		last = v
	}
	decodedLen := (n / 4) * 3
	switch rem {
	case 2:
		decodedLen++
	case 3:
		decodedLen += 2
	}
	if decodedLen < 16 {
		return false
	}
	switch rem {
	case 0:
		return true
	case 2:
		return (last & 0x0F) == 0
	case 3:
		return (last & 0x03) == 0
	default:
		return false
	}
}

func jsonNestingDepth(v any) int {
	type frame struct {
		node  any
		depth int
	}
	maxDepth := 0
	stack := []frame{{node: v, depth: 0}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x := cur.node.(type) {
		case map[string]any:
			nxt := cur.depth + 1
			if nxt > maxDepth {
				maxDepth = nxt
			}
			for _, child := range x {
				switch child.(type) {
				case map[string]any, []any:
					stack = append(stack, frame{node: child, depth: nxt})
				}
			}
		case []any:
			nxt := cur.depth + 1
			if nxt > maxDepth {
				maxDepth = nxt
			}
			for _, child := range x {
				switch child.(type) {
				case map[string]any, []any:
					stack = append(stack, frame{node: child, depth: nxt})
				}
			}
		}
	}
	return maxDepth
}

func extractReceivedInnerReportBytes(raw []byte) (int, bool) {
	n := len(raw)
	skipWS := func(i int) int {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n') {
			i++
		}
		return i
	}
	scanString := func(start int) (string, int, bool) {
		if start >= n || raw[start] != '"' {
			return "", 0, false
		}
		end := start + 1
		for end < n {
			c := raw[end]
			if c == '\\' {
				end += 2
				continue
			}
			if c == '"' {
				var s string
				if err := json.Unmarshal(raw[start:end+1], &s); err != nil {
					return "", 0, false
				}
				return s, end + 1, true
			}
			end++
		}
		return "", 0, false
	}
	skipValue := func(start int) (int, bool) {
		i := skipWS(start)
		if i >= n {
			return 0, false
		}
		switch raw[i] {
		case '"':
			_, nxt, ok := scanString(i)
			return nxt, ok
		case '{', '[':
			depth := 0
			inStr := false
			esc := false
			for j := i; j < n; j++ {
				c := raw[j]
				if inStr {
					if esc {
						esc = false
					} else if c == '\\' {
						esc = true
					} else if c == '"' {
						inStr = false
					}
				} else {
					switch c {
					case '"':
						inStr = true
					case '{', '[':
						depth++
					case '}', ']':
						depth--
						if depth < 0 {
							return 0, false
						}
						if depth == 0 {
							return j + 1, true
						}
					}
				}
			}
			return 0, false
		default:
			j := i
			for j < n && raw[j] != ' ' && raw[j] != '\t' && raw[j] != '\r' && raw[j] != '\n' && raw[j] != ',' && raw[j] != '}' && raw[j] != ']' {
				j++
			}
			return j, true
		}
	}
	findMemberSpan := func(objStart, objEnd int, targetKey string) (int, int, bool) {
		i := skipWS(objStart + 1)
		if i < objEnd && raw[i] == '}' {
			return 0, 0, false
		}
		for i < objEnd {
			i = skipWS(i)
			if i >= objEnd || raw[i] != '"' {
				return 0, 0, false
			}
			key, nextI, ok := scanString(i)
			if !ok {
				return 0, 0, false
			}
			i = skipWS(nextI)
			if i >= objEnd || raw[i] != ':' {
				return 0, 0, false
			}
			valStart := skipWS(i + 1)
			valEnd, ok := skipValue(valStart)
			if !ok {
				return 0, 0, false
			}
			if key == targetKey {
				return valStart, valEnd, true
			}
			i = skipWS(valEnd)
			if i < objEnd && raw[i] == ',' {
				i++
			} else {
				break
			}
		}
		return 0, 0, false
	}

	rootStart := skipWS(0)
	if rootStart >= n || raw[rootStart] != '{' {
		return 0, false
	}
	rootEnd, ok := skipValue(rootStart)
	if !ok {
		return 0, false
	}
	evStart, evEnd, ok := findMemberSpan(rootStart, rootEnd, "evidence")
	if !ok || evStart >= n || raw[evStart] != '{' {
		return 0, false
	}
	repStart, repEnd, ok := findMemberSpan(evStart, evEnd, "report")
	if !ok {
		return 0, false
	}
	return repEnd - repStart, true
}

func marshalCanonicalRequestJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, newRefusal("request-wire-invalid")
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	if len(raw) > maxInternalRequestEncodeBytes {
		return nil, newRefusal("request-wire-invalid")
	}
	canonicalBytes, err := canon.Canonicalize(canon.JCS, raw, requestInternalEncodeLimits())
	if err != nil {
		return nil, newRefusal("request-wire-invalid")
	}
	if len(canonicalBytes) > MaxRequestBytes {
		return nil, newRefusal("request-wire-invalid")
	}
	return canonicalBytes, nil
}

// AdmitRequestBytes enforces identity-evidence-request/v0 wire admission limits
// over raw UTF-8 JSON bytes (outer 320 KiB / depth 18, inner evidence.report
// 256 KiB / depth 16, strict UTF-8 / I-JSON / duplicate-key / lone-surrogate refusal).
func AdmitRequestBytes(raw []byte) (AdmittedWire, error) {
	if len(raw) > MaxRequestBytes {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	canonicalBytes, err := canon.Canonicalize(canon.JCS, raw, requestWireLimits())
	if err != nil {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	if len(canonicalBytes) > MaxRequestBytes {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	var val any
	if err := json.Unmarshal(canonicalBytes, &val); err != nil {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	rootObj, ok := val.(map[string]any)
	if !ok {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	if jsonNestingDepth(val) > MaxRequestJSONDepth {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	if recvInner, hasInner := extractReceivedInnerReportBytes(raw); hasInner && recvInner > MaxReportBytes {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	if evObj, ok := objField(rootObj, "evidence"); ok {
		if repObj, ok := objField(evObj, "report"); ok {
			if jsonNestingDepth(repObj) > MaxJSONDepth {
				return AdmittedWire{}, newRefusal("request-wire-invalid")
			}
			canonInner, err := MarshalCanonicalJSON(repObj)
			if err != nil || len(canonInner) > MaxCanonicalBytes {
				return AdmittedWire{}, newRefusal("request-wire-invalid")
			}
		}
	}
	return AdmittedWire{
		CanonicalBytes: canonicalBytes,
		Digest:         sha256Prefixed(canonicalBytes),
		Value:          val,
	}, nil
}

// AdmitRequestReader enforces identity-evidence-request/v0 wire admission over
// an io.Reader with bounded buffering (io.LimitReader(r, MaxRequestBytes+1)).
func AdmitRequestReader(r io.Reader) (AdmittedWire, error) {
	buf, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	if len(buf) > MaxRequestBytes {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	return AdmitRequestBytes(buf)
}

// ComputePublicKeyDigest derives the domain-separated session_key.public_key_digest.
func ComputePublicKeyDigest(repProfileID string, canonicalPubkeyBytes []byte) (string, error) {
	if !isSafeProfileID(repProfileID) {
		return "", newRefusal("request-shape-invalid")
	}
	preimage := make([]byte, 0, len(PublicKeyDigestDomain)+2+len(repProfileID)+len(canonicalPubkeyBytes))
	preimage = append(preimage, PublicKeyDigestDomain...)
	preimage = append(preimage, 0x00)
	preimage = append(preimage, repProfileID...)
	preimage = append(preimage, 0x00)
	preimage = append(preimage, canonicalPubkeyBytes...)
	return sha256Prefixed(preimage), nil
}

// ComputeRequestDigest computes sha256(JCS(unsigned_request_core)) with top-level "proof" removed.
func ComputeRequestDigest(req any) (string, error) {
	obj, ok := req.(map[string]any)
	if !ok {
		return "", newRefusal("request-shape-invalid")
	}
	core := make(map[string]any, len(obj))
	for k, v := range obj {
		if k == "proof" {
			continue
		}
		core[k] = v
	}
	canonicalBytes, err := marshalCanonicalRequestJSON(core)
	if err != nil {
		return "", err
	}
	return sha256Prefixed(canonicalBytes), nil
}

// BuildPossessionProofTranscript builds and canonicalizes the dedicated
// identity-evidence-request/v0 possession-proof transcript object.
func BuildPossessionProofTranscript(req any) (AdmittedWire, error) {
	obj, ok := req.(map[string]any)
	if !ok {
		return AdmittedWire{}, newRefusal("request-shape-invalid")
	}
	audience, ok1 := obj["audience"]
	contract, ok2 := obj["contract"]
	freshVal, ok3 := obj["fresh_value"]
	sessionKey, ok4 := obj["session_key"]
	proofObj, ok5 := objField(obj, "proof")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return AdmittedWire{}, newRefusal("request-shape-invalid")
	}
	proofSuite, ok6 := proofObj["suite"]
	if !ok6 {
		return AdmittedWire{}, newRefusal("request-shape-invalid")
	}
	reqDigest, err := ComputeRequestDigest(req)
	if err != nil {
		return AdmittedWire{}, err
	}
	transcript := map[string]any{
		"audience":       audience,
		"contract":       contract,
		"domain":         RequestTranscriptDomain,
		"fresh_value":    freshVal,
		"proof_suite":    proofSuite,
		"request_digest": reqDigest,
		"session_key":    sessionKey,
	}
	canonicalBytes, err := marshalCanonicalRequestJSON(transcript)
	if err != nil {
		return AdmittedWire{}, err
	}
	var parsed any
	if err := json.Unmarshal(canonicalBytes, &parsed); err != nil {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	return AdmittedWire{
		CanonicalBytes: canonicalBytes,
		Digest:         sha256Prefixed(canonicalBytes),
		Value:          parsed,
	}, nil
}

// ValidateRequestShape validates req against the closed request.schema.json outer schema.
func ValidateRequestShape(req any) error {
	obj, ok := req.(map[string]any)
	if !ok {
		return newRefusal("request-shape-invalid")
	}
	required := []string{
		"contract", "request_id", "created_at", "audience",
		"fresh_value", "evidence", "tool", "bindings",
	}
	optional := []string{"session_key", "proof"}
	if !checkAllowedKeys(obj, required, optional) {
		return newRefusal("request-shape-invalid")
	}
	if c, ok := strField(obj, "contract"); !ok || c != IdentityEvidenceRequestContract {
		return newRefusal("request-shape-invalid")
	}
	if reqID, ok := strField(obj, "request_id"); !ok || !isRequestID(reqID) {
		return newRefusal("request-shape-invalid")
	}
	if createdAt, ok := strField(obj, "created_at"); !ok {
		return newRefusal("request-shape-invalid")
	} else if _, ok := ParseStrictUTCUnix(createdAt); !ok {
		return newRefusal("request-shape-invalid")
	}
	if !isPrincipalObj(obj["audience"]) {
		return newRefusal("request-shape-invalid")
	}

	// fresh_value
	fv, ok := objField(obj, "fresh_value")
	if !ok || !checkAllowedKeys(fv, []string{"value", "issuer", "issued_at", "expires_at"}, nil) {
		return newRefusal("request-shape-invalid")
	}
	fvVal, ok := strField(fv, "value")
	if !ok || len(fvVal) < 22 || len(fvVal) > 256 {
		return newRefusal("request-shape-invalid")
	}
	for i := 0; i < len(fvVal); i++ {
		if _, valid := b64urlVal(fvVal[i]); !valid {
			return newRefusal("request-shape-invalid")
		}
	}
	if !isPrincipalObj(fv["issuer"]) {
		return newRefusal("request-shape-invalid")
	}
	if issuedAt, ok := strField(fv, "issued_at"); !ok {
		return newRefusal("request-shape-invalid")
	} else if _, ok := ParseStrictUTCUnix(issuedAt); !ok {
		return newRefusal("request-shape-invalid")
	}
	if expiresAt, ok := strField(fv, "expires_at"); !ok {
		return newRefusal("request-shape-invalid")
	} else if _, ok := ParseStrictUTCUnix(expiresAt); !ok {
		return newRefusal("request-shape-invalid")
	}

	// evidence
	ev, ok := objField(obj, "evidence")
	if !ok || !checkAllowedKeys(ev, []string{"report_id", "report_digest", "report"}, nil) {
		return newRefusal("request-shape-invalid")
	}
	if rid, ok := strField(ev, "report_id"); !ok || !isLocalID(rid) {
		return newRefusal("request-shape-invalid")
	}
	if rdig, ok := strField(ev, "report_digest"); !ok || !isSHA256Digest(rdig) {
		return newRefusal("request-shape-invalid")
	}
	if _, ok := objField(ev, "report"); !ok {
		return newRefusal("request-shape-invalid")
	}

	// tool (closed: name + version only)
	tool, ok := objField(obj, "tool")
	if !ok || !checkAllowedKeys(tool, []string{"name", "version"}, nil) {
		return newRefusal("request-shape-invalid")
	}
	if name, ok := strField(tool, "name"); !ok || !isToolStr(name) {
		return newRefusal("request-shape-invalid")
	}
	if ver, ok := strField(tool, "version"); !ok || !isToolStr(ver) {
		return newRefusal("request-shape-invalid")
	}

	// bindings
	bindings, ok := objField(obj, "bindings")
	if !ok || !checkAllowedKeys(bindings, []string{"fresh_value", "session_key"}, nil) {
		return newRefusal("request-shape-invalid")
	}
	if fvMode, ok := strField(bindings, "fresh_value"); !ok || fvMode != "issuer-supplied" {
		return newRefusal("request-shape-invalid")
	}
	skMode, ok := strField(bindings, "session_key")
	if !ok || (skMode != "present" && skMode != "deferred" && skMode != "not-possible") {
		return newRefusal("request-shape-invalid")
	}

	_, hasSK := obj["session_key"]
	_, hasProof := obj["proof"]
	if skMode == "present" {
		if !hasSK || !hasProof {
			return newRefusal("request-shape-invalid")
		}
	} else if hasSK || hasProof {
		return newRefusal("request-shape-invalid")
	}

	if hasSK {
		sk, ok := objField(obj, "session_key")
		if !ok || !checkAllowedKeys(sk, []string{"key_ref", "representation_profile", "public_key_digest"}, nil) {
			return newRefusal("request-shape-invalid")
		}
		if kr, ok := strField(sk, "key_ref"); !ok || !isLocalID(kr) {
			return newRefusal("request-shape-invalid")
		}
		if !isSafeProfileRefObj(sk["representation_profile"]) {
			return newRefusal("request-shape-invalid")
		}
		if pkd, ok := strField(sk, "public_key_digest"); !ok || !isSHA256Digest(pkd) {
			return newRefusal("request-shape-invalid")
		}
	}

	if hasProof {
		proof, ok := objField(obj, "proof")
		if !ok || !checkAllowedKeys(proof, []string{"suite", "transcript_digest", "signature_digest"}, nil) {
			return newRefusal("request-shape-invalid")
		}
		if !isSafeProfileRefObj(proof["suite"]) {
			return newRefusal("request-shape-invalid")
		}
		if td, ok := strField(proof, "transcript_digest"); !ok || !isSHA256Digest(td) {
			return newRefusal("request-shape-invalid")
		}
		if sd, ok := strField(proof, "signature_digest"); !ok || !isSHA256Digest(sd) {
			return newRefusal("request-shape-invalid")
		}
	}

	return nil
}

// BuildIdentityEvidenceRequest constructs a canonical identity-evidence-request/v0
// envelope wrapping an unmodified observation-only identity-evidence/v0 report.
func BuildIdentityEvidenceRequest(input RequestBuildInput) (AdmittedWire, error) {
	repObj, ok := input.Report.(map[string]any)
	if !ok {
		return AdmittedWire{}, newRefusal("request-shape-invalid")
	}
	if _, hasEval := repObj["evaluator"]; hasEval {
		return AdmittedWire{}, newRefusal("request-evidence-not-observation-only")
	}
	if assessments, ok := arrField(repObj, "assessments"); ok && len(assessments) > 0 {
		return AdmittedWire{}, newRefusal("request-evidence-not-observation-only")
	}
	if err := ValidateReportShape(input.Report); err != nil {
		return AdmittedWire{}, newRefusal("request-shape-invalid")
	}
	reportID, ok := strField(repObj, "report_id")
	if !ok {
		return AdmittedWire{}, newRefusal("request-shape-invalid")
	}
	reportDigest, err := CanonicalSHA256Value(input.Report)
	if err != nil {
		return AdmittedWire{}, newRefusal("request-wire-invalid")
	}
	if !IsValidFreshValueToken(input.FreshValue.Value) {
		return AdmittedWire{}, newRefusal("request-fresh-value-missing")
	}
	if evArr, ok := arrField(repObj, "evidence"); ok {
		for _, item := range evArr {
			if m, ok := item.(map[string]any); ok {
				if method, _ := strField(m, "method"); method == "declaration" && input.SessionKeyMode != SessionKeyNotPossible {
					return AdmittedWire{}, newRefusal("request-bindings-mismatch")
				}
			}
		}
	}

	req := map[string]any{
		"contract":    IdentityEvidenceRequestContract,
		"request_id":  input.RequestID,
		"created_at":  input.CreatedAt,
		"audience":    input.Audience.toMap(),
		"fresh_value": input.FreshValue.toMap(),
		"evidence": map[string]any{
			"report_id":     reportID,
			"report_digest": reportDigest,
			"report":        input.Report,
		},
		"tool": map[string]any{
			"name":    input.Tool.Name,
			"version": input.Tool.Version,
		},
		"bindings": map[string]any{
			"fresh_value": "issuer-supplied",
			"session_key": string(input.SessionKeyMode),
		},
	}
	if input.SessionKey != nil {
		req["session_key"] = map[string]any{
			"key_ref": input.SessionKey.KeyRef,
			"representation_profile": map[string]any{
				"id":       input.SessionKey.RepresentationProfile.ID,
				"revision": input.SessionKey.RepresentationProfile.Revision,
			},
			"public_key_digest": input.SessionKey.PublicKeyDigest,
		}
	}
	if input.Proof != nil {
		req["proof"] = map[string]any{
			"suite": map[string]any{
				"id":       input.Proof.Suite.ID,
				"revision": input.Proof.Suite.Revision,
			},
			"transcript_digest": input.Proof.TranscriptDigest,
			"signature_digest":  input.Proof.SignatureDigest,
		}
	}
	if err := ValidateRequestShape(req); err != nil {
		return AdmittedWire{}, err
	}
	canonicalBytes, err := marshalCanonicalRequestJSON(req)
	if err != nil {
		return AdmittedWire{}, err
	}
	return AdmitRequestBytes(canonicalBytes)
}

func deepCloneAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCloneAny(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = deepCloneAny(val)
		}
		return out
	default:
		return v
	}
}

func validateInnerReportDAG(report any, inputReports map[string]RequestInputReport) error {
	retrievalAttempts := 0

	var walk func(rep any, depth int, activeIDs map[string]struct{}) error
	walk = func(rep any, depth int, activeIDs map[string]struct{}) error {
		repObj, ok := rep.(map[string]any)
		if !ok {
			return newRefusal("request-evidence-invalid")
		}
		if depth > 0 {
			if jsonNestingDepth(rep) > MaxJSONDepth {
				return newRefusal("request-evidence-invalid")
			}
			canonBytes, err := MarshalCanonicalJSON(rep)
			if err != nil || len(canonBytes) > MaxCanonicalBytes {
				return newRefusal("request-evidence-invalid")
			}
			if err := ValidateReportShape(rep); err != nil {
				return newRefusal("request-evidence-invalid")
			}
		}

		inputs, ok := arrField(repObj, "input_reports")
		if !ok {
			return newRefusal("request-evidence-invalid")
		}
		seenLocal := make(map[string]struct{}, len(inputs))
		seenRIDs := make(map[string]struct{}, len(inputs))
		for _, srcItem := range inputs {
			srcObj, ok := srcItem.(map[string]any)
			if !ok {
				return newRefusal("request-evidence-invalid")
			}
			id, ok1 := strField(srcObj, "id")
			rid, ok2 := strField(srcObj, "report_id")
			if !ok1 || !ok2 {
				return newRefusal("request-evidence-invalid")
			}
			if _, dup := seenLocal[id]; dup {
				return newRefusal("request-evidence-invalid")
			}
			if _, dup := seenRIDs[rid]; dup {
				return newRefusal("request-evidence-invalid")
			}
			seenLocal[id] = struct{}{}
			seenRIDs[rid] = struct{}{}
		}

		localRep := deepCloneAny(repObj).(map[string]any)
		localRep["input_reports"] = []any{}
		for _, coll := range []string{"evidence", "capabilities"} {
			if arr, ok := arrField(localRep, coll); ok {
				for _, item := range arr {
					if m, ok := item.(map[string]any); ok {
						delete(m, "origin")
					}
				}
			}
		}
		if err := NecessaryConditions(localRep, nil); err != nil {
			return newRefusal("request-evidence-invalid")
		}

		indexes := make(map[string]map[string]any, 4)
		for _, coll := range []string{"subjects", "identifiers", "keys", "claims"} {
			idx := make(map[string]any)
			if arr, ok := arrField(repObj, coll); ok {
				for _, item := range arr {
					if m, ok := item.(map[string]any); ok {
						if id, ok := strField(m, "id"); ok {
							idx[id] = item
						}
					}
				}
			}
			indexes[coll] = idx
		}

		createdStr, ok := strField(repObj, "created_at")
		if !ok {
			return newRefusal("request-evidence-invalid")
		}
		created, ok := ParseStrictUTCUnix(createdStr)
		if !ok {
			return newRefusal("request-evidence-invalid")
		}
		repID, ok := strField(repObj, "report_id")
		if !ok {
			return newRefusal("request-evidence-invalid")
		}

		resolved := make(map[string]map[string]any, len(inputs))
		for _, srcItem := range inputs {
			retrievalAttempts++
			if retrievalAttempts > MaxInnerProvenanceRetrievals {
				return newRefusal("request-evidence-invalid")
			}
			srcObj, ok := srcItem.(map[string]any)
			if !ok {
				return newRefusal("request-evidence-invalid")
			}
			srcLocalID, ok1 := strField(srcObj, "id")
			srcRID, ok2 := strField(srcObj, "report_id")
			expectedDigest, ok3 := strField(srcObj, "digest")
			if !ok1 || !ok2 || !ok3 {
				return newRefusal("request-evidence-invalid")
			}
			if _, cyc := activeIDs[srcRID]; cyc || srcRID == repID {
				return newRefusal("request-evidence-invalid")
			}
			if depth+1 > MaxProvenanceDepth {
				return newRefusal("request-evidence-invalid")
			}
			entry, exists := inputReports[srcRID]
			if !exists {
				return newRefusal("request-evidence-invalid")
			}
			var original any
			var origDigest string
			if len(entry.RawBytes) > 0 {
				admitted, err := AdmitReportBytes(entry.RawBytes)
				if err != nil {
					return newRefusal("request-evidence-invalid")
				}
				original = admitted.Value
				origDigest = admitted.Digest
			} else if entry.Value != nil {
				if _, isObj := entry.Value.(map[string]any); !isObj || jsonNestingDepth(entry.Value) > MaxJSONDepth {
					return newRefusal("request-evidence-invalid")
				}
				dig, err := CanonicalSHA256Value(entry.Value)
				if err != nil {
					return newRefusal("request-evidence-invalid")
				}
				original = entry.Value
				origDigest = dig
			} else {
				return newRefusal("request-evidence-invalid")
			}
			origObj, ok := original.(map[string]any)
			if !ok {
				return newRefusal("request-evidence-invalid")
			}
			if gotRID, ok := strField(origObj, "report_id"); !ok || gotRID != srcRID {
				return newRefusal("request-evidence-invalid")
			}
			if origDigest != expectedDigest {
				return newRefusal("request-evidence-invalid")
			}
			origCreatedStr, ok := strField(origObj, "created_at")
			if !ok {
				return newRefusal("request-evidence-invalid")
			}
			origCreated, ok := ParseStrictUTCUnix(origCreatedStr)
			if !ok || origCreated > created {
				return newRefusal("request-evidence-invalid")
			}

			activeIDs[srcRID] = struct{}{}
			walkErr := walk(origObj, depth+1, activeIDs)
			delete(activeIDs, srcRID)
			if walkErr != nil {
				return walkErr
			}
			resolved[srcLocalID] = origObj
		}

		for _, coll := range []string{"evidence", "capabilities"} {
			arr, ok := arrField(repObj, coll)
			if !ok {
				return newRefusal("request-evidence-invalid")
			}
			for _, item := range arr {
				rObj, ok := item.(map[string]any)
				if !ok {
					return newRefusal("request-evidence-invalid")
				}
				origin, hasOrigin := objField(rObj, "origin")
				if !hasOrigin {
					continue
				}
				inputRef, ok1 := strField(origin, "input_ref")
				recordRef, ok2 := strField(origin, "record_ref")
				if !ok1 || !ok2 {
					return newRefusal("request-evidence-invalid")
				}
				source, ok := resolved[inputRef]
				if !ok {
					return newRefusal("request-evidence-invalid")
				}
				var oldRec map[string]any
				if sArr, ok := arrField(source, coll); ok {
					for _, cand := range sArr {
						if cm, ok := cand.(map[string]any); ok {
							if cid, _ := strField(cm, "id"); cid == recordRef {
								oldRec = cm
								break
							}
						}
					}
				}
				if oldRec == nil || !JSONEqual(stripOrigin(rObj), stripOrigin(oldRec)) {
					return newRefusal("request-evidence-invalid")
				}

				type refPair struct {
					coll string
					id   string
				}
				var refs []refPair
				if sr, ok := strField(rObj, "subject_ref"); ok {
					refs = append(refs, refPair{"subjects", sr})
				}
				if ir, ok := strField(rObj, "identifier_ref"); ok {
					refs = append(refs, refPair{"identifiers", ir})
				}
				if kr, ok := strField(rObj, "key_ref"); ok {
					refs = append(refs, refPair{"keys", kr})
				}
				if cRefs, ok := arrField(rObj, "claim_refs"); ok {
					for _, x := range cRefs {
						if s, ok := x.(string); ok {
							refs = append(refs, refPair{"claims", s})
						}
					}
				}
				if bObj, ok := objField(rObj, "boundary"); ok {
					if compRefs, ok := arrField(bObj, "comparison_subject_refs"); ok {
						for _, x := range compRefs {
							if s, ok := x.(string); ok {
								refs = append(refs, refPair{"subjects", s})
							}
						}
					}
				}

				for _, rp := range refs {
					var oldItem any
					if sArr, ok := arrField(source, rp.coll); ok {
						for _, cand := range sArr {
							if cm, ok := cand.(map[string]any); ok {
								if cid, _ := strField(cm, "id"); cid == rp.id {
									oldItem = cand
									break
								}
							}
						}
					}
					curItem, exists := indexes[rp.coll][rp.id]
					if oldItem == nil || !exists || !JSONEqual(oldItem, curItem) {
						return newRefusal("request-evidence-invalid")
					}
				}
			}
		}
		return nil
	}

	repObj, ok := report.(map[string]any)
	if !ok {
		return newRefusal("request-evidence-invalid")
	}
	rootID, ok := strField(repObj, "report_id")
	if !ok || rootID == "" {
		return newRefusal("request-evidence-invalid")
	}
	return walk(report, 0, map[string]struct{}{rootID: {}})
}

// AdmitIdentityEvidenceRequest evaluates and admits a raw UTF-8 JSON
// identity-evidence-request/v0 submission through the complete fail-closed
// pipeline, executing the atomic replay commit only after every check passes.
func AdmitIdentityEvidenceRequest(raw []byte, ctx RequestAdmissionContext) (AdmittedRequest, error) {
	wire, err := AdmitRequestBytes(raw)
	if err != nil {
		return AdmittedRequest{}, err
	}
	return admitAdmittedRequestWire(wire, ctx)
}

// AdmitIdentityEvidenceRequestValue evaluates and admits a pre-parsed JSON
// value through the exact same fail-closed admission pipeline.
func AdmitIdentityEvidenceRequestValue(req any, ctx RequestAdmissionContext) (AdmittedRequest, error) {
	obj, ok := req.(map[string]any)
	if !ok {
		return AdmittedRequest{}, newRefusal("request-wire-invalid")
	}
	if jsonNestingDepth(req) > MaxRequestJSONDepth {
		return AdmittedRequest{}, newRefusal("request-wire-invalid")
	}
	if evObj, ok := objField(obj, "evidence"); ok {
		if repObj, ok := objField(evObj, "report"); ok {
			if jsonNestingDepth(repObj) > MaxJSONDepth {
				return AdmittedRequest{}, newRefusal("request-wire-invalid")
			}
			canonInner, err := MarshalCanonicalJSON(repObj)
			if err != nil || len(canonInner) > MaxCanonicalBytes {
				return AdmittedRequest{}, newRefusal("request-wire-invalid")
			}
		}
	}
	canonicalBytes, err := marshalCanonicalRequestJSON(req)
	if err != nil {
		return AdmittedRequest{}, err
	}
	var parsed any
	if err := json.Unmarshal(canonicalBytes, &parsed); err != nil {
		return AdmittedRequest{}, newRefusal("request-wire-invalid")
	}
	return admitAdmittedRequestWire(AdmittedWire{
		CanonicalBytes: canonicalBytes,
		Digest:         sha256Prefixed(canonicalBytes),
		Value:          parsed,
	}, ctx)
}

func containsProfileRef(list []ProfileRef, target ProfileRef) bool {
	for _, entry := range list {
		if entry == target {
			return true
		}
	}
	return false
}

func containsIssuedFreshValue(list []IssuedFreshValue, target IssuedFreshValue) bool {
	for _, entry := range list {
		if entry == target {
			return true
		}
	}
	return false
}

func admitAdmittedRequestWire(wire AdmittedWire, ctx RequestAdmissionContext) (AdmittedRequest, error) {
	obj, ok := wire.Value.(map[string]any)
	if !ok {
		return AdmittedRequest{}, newRefusal("request-wire-invalid")
	}

	// 2. Closed tool shape
	tool, ok := objField(obj, "tool")
	if !ok || !checkAllowedKeys(tool, []string{"name", "version"}, nil) {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}

	// 3. Fresh value presence & canonical unpadded Base64url (>= 128 bits)
	fvObj, ok := objField(obj, "fresh_value")
	if !ok {
		return AdmittedRequest{}, newRefusal("request-fresh-value-missing")
	}
	fvToken, ok := strField(fvObj, "value")
	if !ok || !IsValidFreshValueToken(fvToken) {
		return AdmittedRequest{}, newRefusal("request-fresh-value-missing")
	}

	// 4. Bindings structural check (preserves request-bindings-mismatch precedence)
	bindings, ok := objField(obj, "bindings")
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	if fvMode, ok := strField(bindings, "fresh_value"); !ok || fvMode != "issuer-supplied" {
		return AdmittedRequest{}, newRefusal("request-bindings-mismatch")
	}
	skModeStr, _ := strField(bindings, "session_key")
	_, hasKey := obj["session_key"]
	_, hasProof := obj["proof"]
	var sessionKeyMode SessionKeyBindingMode
	switch skModeStr {
	case "present":
		if !hasKey || !hasProof {
			return AdmittedRequest{}, newRefusal("request-bindings-mismatch")
		}
		sessionKeyMode = SessionKeyPresent
	case "deferred":
		if hasKey || hasProof {
			return AdmittedRequest{}, newRefusal("request-bindings-mismatch")
		}
		sessionKeyMode = SessionKeyDeferred
	case "not-possible":
		if hasKey || hasProof {
			return AdmittedRequest{}, newRefusal("request-bindings-mismatch")
		}
		sessionKeyMode = SessionKeyNotPossible
	default:
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}

	// 5. Outer closed schema gate
	if err := ValidateRequestShape(wire.Value); err != nil {
		return AdmittedRequest{}, err
	}

	// 6. Audience match
	audience, ok := principalFromValue(obj["audience"])
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	if audience != ctx.ExpectedAudience {
		return AdmittedRequest{}, newRefusal("request-audience-mismatch")
	}

	// 7. Issuer and (issuer, audience)-bound fresh_value issuance
	freshVal, ok := freshValueFromMap(obj["fresh_value"])
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	if freshVal.Issuer != ctx.ExpectedIssuer {
		return AdmittedRequest{}, newRefusal("request-fresh-value-unknown")
	}
	if !containsIssuedFreshValue(ctx.IssuedFreshValues, IssuedFreshValue{FreshValue: freshVal, Audience: audience}) {
		return AdmittedRequest{}, newRefusal("request-fresh-value-unknown")
	}

	// 8. Fresh value time window, skew, and strictly-before expiry
	nowUnix, ok := ParseStrictUTCUnix(ctx.NowUTC)
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	issuedUnix, ok := ParseStrictUTCUnix(freshVal.IssuedAt)
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	expiresUnix, ok := ParseStrictUTCUnix(freshVal.ExpiresAt)
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}

	maxFVSecs := int64(MaxFreshValueSeconds)
	if ctx.HasMaxFreshValueSeconds && ctx.MaxFreshValueSeconds < maxFVSecs {
		maxFVSecs = ctx.MaxFreshValueSeconds
	}
	maxSkewSecs := int64(MaxFutureSkewSeconds)
	if ctx.HasMaxFutureSkewSeconds {
		if ctx.MaxFutureSkewSeconds < 0 {
			maxSkewSecs = 0
		} else if ctx.MaxFutureSkewSeconds < maxSkewSecs {
			maxSkewSecs = ctx.MaxFutureSkewSeconds
		}
	}

	delta := expiresUnix - issuedUnix
	if delta <= 0 || delta > maxFVSecs {
		return AdmittedRequest{}, newRefusal("request-fresh-value-expired")
	}
	if issuedUnix-nowUnix > maxSkewSecs {
		return AdmittedRequest{}, newRefusal("request-fresh-value-not-yet-valid")
	}
	if nowUnix >= expiresUnix {
		return AdmittedRequest{}, newRefusal("request-fresh-value-expired")
	}

	// 9. Evidence binding, digest, observation-only, inner schema, inner DAG, and profile-method pins
	evObj, ok := objField(obj, "evidence")
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	reportObj, ok := objField(evObj, "report")
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	reportID, ok := strField(evObj, "report_id")
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	reportDigest, ok := strField(evObj, "report_digest")
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	if innerID, ok := strField(reportObj, "report_id"); !ok || innerID != reportID {
		return AdmittedRequest{}, newRefusal("request-evidence-digest-mismatch")
	}
	computedReportDigest, err := CanonicalSHA256Value(reportObj)
	if err != nil {
		return AdmittedRequest{}, newRefusal("request-wire-invalid")
	}
	if reportDigest != computedReportDigest {
		return AdmittedRequest{}, newRefusal("request-evidence-digest-mismatch")
	}

	if _, hasEval := reportObj["evaluator"]; hasEval {
		return AdmittedRequest{}, newRefusal("request-evidence-not-observation-only")
	}
	if assessments, ok := arrField(reportObj, "assessments"); ok && len(assessments) > 0 {
		return AdmittedRequest{}, newRefusal("request-evidence-not-observation-only")
	}

	if err := ValidateReportShape(reportObj); err != nil {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	if err := validateInnerReportDAG(reportObj, ctx.InputReports); err != nil {
		return AdmittedRequest{}, err
	}

	hasDecl := false
	evArr, ok := arrField(reportObj, "evidence")
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}
	for _, item := range evArr {
		m, ok := item.(map[string]any)
		if !ok {
			return AdmittedRequest{}, newRefusal("request-evidence-method-mismatch")
		}
		method, ok := strField(m, "method")
		if !ok {
			return AdmittedRequest{}, newRefusal("request-evidence-method-mismatch")
		}
		if method == "declaration" {
			hasDecl = true
		}
		fp, ok := profileRefFromValue(m["format_profile"])
		if !ok {
			return AdmittedRequest{}, newRefusal("request-evidence-method-mismatch")
		}
		expectedMethod, exists := ctx.ProfileMethods[fp]
		if !exists || expectedMethod != method {
			return AdmittedRequest{}, newRefusal("request-evidence-method-mismatch")
		}
	}

	// 10. Declaration binding constraint (applies to declaration-only and mixed-method reports)
	if hasDecl && sessionKeyMode != SessionKeyNotPossible {
		return AdmittedRequest{}, newRefusal("request-bindings-mismatch")
	}

	// 11. Session key & possession proof verification
	requestDigest, err := ComputeRequestDigest(wire.Value)
	if err != nil {
		return AdmittedRequest{}, err
	}
	if sessionKeyMode == SessionKeyPresent {
		if ctx.CryptoProfileStatus == CryptoProfileNotSelected {
			return AdmittedRequest{}, newRefusal("request-session-key-unsupported")
		}
		proofObj, ok := objField(obj, "proof")
		if !ok {
			return AdmittedRequest{}, newRefusal("request-shape-invalid")
		}
		skObj, ok := objField(obj, "session_key")
		if !ok {
			return AdmittedRequest{}, newRefusal("request-shape-invalid")
		}
		suite, ok := profileRefFromValue(proofObj["suite"])
		if !ok {
			return AdmittedRequest{}, newRefusal("request-shape-invalid")
		}
		keyRep, ok := profileRefFromValue(skObj["representation_profile"])
		if !ok {
			return AdmittedRequest{}, newRefusal("request-shape-invalid")
		}
		if !containsProfileRef(ctx.AcceptedSuites, suite) {
			return AdmittedRequest{}, newRefusal("unsupported-crypto-suite")
		}
		if !containsProfileRef(ctx.AcceptedKeyRepresentations, keyRep) {
			return AdmittedRequest{}, newRefusal("unsupported-key-representation")
		}
		if ctx.Verifier == nil {
			return AdmittedRequest{}, newRefusal("proof-verifier-unavailable")
		}

		if len(ctx.SuppliedPublicKey) == 0 {
			return AdmittedRequest{}, newRefusal("request-key-digest-mismatch")
		}
		expectedPKDigest, err := ComputePublicKeyDigest(keyRep.ID, ctx.SuppliedPublicKey)
		if err != nil {
			return AdmittedRequest{}, err
		}
		if pkDigest, _ := strField(skObj, "public_key_digest"); pkDigest != expectedPKDigest {
			return AdmittedRequest{}, newRefusal("request-key-digest-mismatch")
		}

		if len(ctx.SuppliedSignature) == 0 {
			return AdmittedRequest{}, newRefusal("request-proof-malformed")
		}
		if sigDigest, _ := strField(proofObj, "signature_digest"); sigDigest != sha256Prefixed(ctx.SuppliedSignature) {
			return AdmittedRequest{}, newRefusal("request-proof-malformed")
		}

		transcript, err := BuildPossessionProofTranscript(wire.Value)
		if err != nil {
			return AdmittedRequest{}, err
		}
		if trDigest, _ := strField(proofObj, "transcript_digest"); trDigest != transcript.Digest {
			return AdmittedRequest{}, newRefusal("request-proof-malformed")
		}

		// Owned byte copies; no replay-store locks held across callback.
		pkCopy := append([]byte(nil), ctx.SuppliedPublicKey...)
		trCopy := append([]byte(nil), transcript.CanonicalBytes...)
		sigCopy := append([]byte(nil), ctx.SuppliedSignature...)
		switch ctx.Verifier.Verify(suite, keyRep, pkCopy, trCopy, sigCopy) {
		case SignatureVerifyValid:
		case SignatureVerifyInvalid:
			return AdmittedRequest{}, newRefusal("request-proof-invalid")
		default:
			return AdmittedRequest{}, newRefusal("proof-verifier-unavailable")
		}
	}

	// 12. Atomic replay commit point (fail-closed; ONLY after all side-effect-free checks pass)
	if ctx.ReplayStore == nil {
		return AdmittedRequest{}, newRefusal("request-replay-store-unavailable")
	}
	commitNowUnix := nowUnix
	if ctx.CommitNowUTC != "" {
		parsedCommit, ok := ParseStrictUTCUnix(ctx.CommitNowUTC)
		if !ok {
			return AdmittedRequest{}, newRefusal("request-shape-invalid")
		}
		commitNowUnix = parsedCommit
	}
	reqID, ok := strField(obj, "request_id")
	if !ok {
		return AdmittedRequest{}, newRefusal("request-shape-invalid")
	}

	switch ctx.ReplayStore.AtomicClaim(freshVal.Issuer, freshVal.Value, reqID, expiresUnix, commitNowUnix) {
	case ReplayClaimed:
		return AdmittedRequest{
			CanonicalBytes: wire.CanonicalBytes,
			EnvelopeDigest: wire.Digest,
			RequestDigest:  requestDigest,
			RequestID:      reqID,
			ReportID:       reportID,
			ReportDigest:   reportDigest,
			SessionKeyMode: sessionKeyMode,
			Value:          wire.Value,
		}, nil
	case ReplayFreshValueExpired:
		return AdmittedRequest{}, newRefusal("request-fresh-value-expired")
	case ReplayFreshValueReplayed:
		return AdmittedRequest{}, newRefusal("request-fresh-value-replayed")
	case ReplayRequestIDReplayed:
		return AdmittedRequest{}, newRefusal("request-id-replayed")
	default:
		return AdmittedRequest{}, newRefusal("request-replay-store-unavailable")
	}
}
