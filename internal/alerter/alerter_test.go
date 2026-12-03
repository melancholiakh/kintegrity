package alerter

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/melancholiakh/kintegrity/internal/verifier"
)

func TestAlerterSuppressionAndFormatting(t *testing.T) {
	var emitted []SIEMAlert
	al := NewAlerter(30*time.Second, func(ev SIEMAlert) {
		emitted = append(emitted, ev)
	})

	t0 := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)

	// Clean node produces no alert.
	if al.Dispatch(verifier.ComparisonResult{NodeName: "worker-01", Status: verifier.StatusOK, IntegrityValid: true}, t0) {
		t.Fatal("clean OK node must not emit alert")
	}

	bad := verifier.ComparisonResult{
		NodeName:            "worker-03",
		CohortID:            "cohort-a",
		Status:              verifier.StatusCompromised,
		MedianDeviation:     0.3003,
		QuorumRatio:         0.0,
		IntegrityValid:      true,
		Reason:              "sys_call_table modified",
		AnomalousComponents: []string{"sys_call_table[78]: pointer 0xffffffffc0991200 outside _stext.._etext and known modules"},
	}

	if !al.Dispatch(bad, t0) {
		t.Fatal("first compromised event must emit alert")
	}
	if al.Dispatch(bad, t0.Add(10*time.Second)) {
		t.Fatal("duplicate event inside suppression window must be suppressed")
	}
	if !al.Dispatch(bad, t0.Add(31*time.Second)) {
		t.Fatal("event after suppression window must re-emit")
	}

	if len(emitted) != 2 || emitted[0].Severity != "CRITICAL" {
		t.Fatalf("unexpected emitted alerts: %+v", emitted)
	}

	raw := FormatJSON(emitted[0])
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("invalid alert JSON %q: %v", raw, err)
	}
	if parsed["node"] != "worker-03" || parsed["severity"] != "CRITICAL" {
		t.Fatalf("unexpected alert JSON payload: %v", parsed)
	}
}

func TestWatchDeletedNodesReconcile(t *testing.T) {
	var watchQuery string
	var emittedUID string
	var createdName string
	var patchCount float64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/nodes" && r.URL.RawQuery == "" {
			_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"42"},"items":[{"metadata":{"name":"worker-01","uid":"uid-w1"}}]}`))
			return
		}
		if r.URL.Path == "/api/v1/namespaces/default/events" && r.Method == http.MethodPost {
			var ev map[string]any
			_ = json.NewDecoder(r.Body).Decode(&ev)
			if inv, ok := ev["involvedObject"].(map[string]any); ok {
				emittedUID, _ = inv["uid"].(string)
			}
			if meta, ok := ev["metadata"].(map[string]any); ok {
				createdName, _ = meta["name"].(string)
			}
			w.WriteHeader(http.StatusCreated)
			return
		}
		if createdName != "" && r.URL.Path == "/api/v1/namespaces/default/events/"+createdName && r.Method == http.MethodPatch {
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			patchCount, _ = patch["count"].(float64)
			w.WriteHeader(http.StatusOK)
			return
		}
		watchQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"type":"DELETED","object":{"metadata":{"name":"worker-02"}}}` + "\n"))
	}))
	defer srv.Close()

	em := &K8sEventEmitter{
		apiBase:  srv.URL,
		token:    "test-token",
		client:   srv.Client(),
		nodeUIDs: make(map[string]string),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	var reconciledActive map[string]struct{}
	var deleted []string
	em.WatchDeletedNodes(ctx, func(n string) {
		deleted = append(deleted, n)
		cancel()
	}, func(active map[string]struct{}) {
		reconciledActive = active
	})

	if watchQuery != "watch=true&timeoutSeconds=300&resourceVersion=42" {
		t.Fatalf("expected watch query with timeoutSeconds=300&resourceVersion=42, got %q", watchQuery)
	}
	if _, ok := reconciledActive["worker-01"]; !ok || len(reconciledActive) != 1 {
		t.Fatalf("unexpected reconciled active set: %v", reconciledActive)
	}
	if len(deleted) != 1 || deleted[0] != "worker-02" {
		t.Fatalf("expected DELETED worker-02 callback, got %v", deleted)
	}
	if err := em.Emit(SIEMAlert{Node: "worker-01", Severity: "CRITICAL", Cohort: "c1", Reason: "test"}); err != nil {
		t.Fatalf("Emit failed: %v", err)
	}
	if emittedUID != "uid-w1" {
		t.Fatalf("expected involvedObject.uid=uid-w1 in Kubernetes Event, got %q", emittedUID)
	}
	if err := em.Emit(SIEMAlert{Node: "worker-01", Severity: "CRITICAL", Cohort: "c1", Reason: "test"}); err != nil {
		t.Fatalf("repeat Emit PATCH failed: %v", err)
	}
	if patchCount != 2 {
		t.Fatalf("expected repeat Emit to PATCH deterministic Event %q with count=2, got %v", createdName, patchCount)
	}
}

func TestK8sEventDeduplicatesDynamicHeartbeatElapsed(t *testing.T) {
	var postCount int
	var patchCount int
	var postNames []string
	var lastPatchMsg string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/namespaces/default/events" && r.Method == http.MethodPost {
			postCount++
			var ev map[string]any
			_ = json.NewDecoder(r.Body).Decode(&ev)
			if meta, ok := ev["metadata"].(map[string]any); ok {
				if name, ok := meta["name"].(string); ok {
					postNames = append(postNames, name)
				}
			}
			w.WriteHeader(http.StatusCreated)
			return
		}
		if r.Method == http.MethodPatch {
			patchCount++
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			lastPatchMsg, _ = patch["message"].(string)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	em := &K8sEventEmitter{
		apiBase:     srv.URL,
		token:       "test-token",
		client:      srv.Client(),
		nodeUIDs:    map[string]string{"worker-03": "uid-w3"},
		eventCounts: make(map[string]int),
		eventFirst:  make(map[string]string),
	}

	a1 := SIEMAlert{
		Node:     "worker-03",
		Severity: "CRITICAL",
		Status:   "COMPROMISED",
		Cohort:   "cohort-a",
		Reason:   "agent heartbeat lost for 10h29m6.1s (> 7.5s): V_i(t)=0",
	}
	a2 := SIEMAlert{
		Node:     "worker-03",
		Severity: "CRITICAL",
		Status:   "COMPROMISED",
		Cohort:   "cohort-a",
		Reason:   "agent heartbeat lost for 10h30m7.1s (> 7.5s): V_i(t)=0",
	}
	if err := em.Emit(a1); err != nil {
		t.Fatalf("first Emit failed: %v", err)
	}
	if err := em.Emit(a2); err != nil {
		t.Fatalf("second Emit failed: %v", err)
	}
	if postCount != 1 || patchCount != 1 {
		t.Fatalf("expected 1 POST and 1 PATCH for ongoing heartbeat loss, got post=%d patch=%d names=%v", postCount, patchCount, postNames)
	}
	if len(em.eventCounts) != 1 || len(em.eventFirst) != 1 {
		t.Fatalf("expected 1 tracked incident entry in maps, got counts=%d first=%d", len(em.eventCounts), len(em.eventFirst))
	}
	if lastPatchMsg == "" || lastPatchMsg == a1.Reason || !containsSubstr(lastPatchMsg, "10h30m7.1s") {
		t.Fatalf("expected PATCH message to carry updated elapsed duration, got %q", lastPatchMsg)
	}

	em.ForgetNode("worker-03")
	em.mu.RLock()
	if len(em.eventCounts) != 0 || len(em.eventFirst) != 0 || len(em.nodeEvents) != 0 || len(em.nodeUIDs) != 0 {
		em.mu.RUnlock()
		t.Fatalf("expected ForgetNode to purge K8sEventEmitter maps, got counts=%v first=%v uids=%v", em.eventCounts, em.eventFirst, em.nodeUIDs)
	}
	em.mu.RUnlock()
}

func TestAlerterForgetNodeAndK8sConflictPreservesCount(t *testing.T) {
	al := NewAlerter(time.Hour, nil)
	t0 := time.Now()
	bad := verifier.ComparisonResult{NodeName: "worker-09", Status: verifier.StatusCompromised, IntegrityValid: true, Reason: "hook"}
	if !al.Dispatch(bad, t0) {
		t.Fatal("expected initial Dispatch=true")
	}
	if al.Dispatch(bad, t0.Add(time.Second)) {
		t.Fatal("expected suppressed Dispatch=false")
	}
	al.ForgetNode("worker-09")
	if !al.Dispatch(bad, t0.Add(2*time.Second)) {
		t.Fatal("expected Dispatch=true after ForgetNode evicted suppression key")
	}

	var conflictPatchedCount float64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/namespaces/default/events" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"count":7,"firstTimestamp":"2026-11-26T00:00:00Z"}`))
			return
		}
		if r.Method == http.MethodPatch {
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			conflictPatchedCount, _ = patch["count"].(float64)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	em := &K8sEventEmitter{
		apiBase:  srv.URL,
		token:    "test-token",
		client:   srv.Client(),
		nodeUIDs: map[string]string{"worker-09": "uid-w9"},
	}
	if err := em.Emit(SIEMAlert{Node: "worker-09", Severity: "CRITICAL", Cohort: "c1", Reason: "hook"}); err != nil {
		t.Fatalf("Emit after conflict failed: %v", err)
	}
	if conflictPatchedCount != 8 {
		t.Fatalf("expected 409 Conflict PATCH count to advance from existing 7 to 8, got %v", conflictPatchedCount)
	}
}

func TestK8sEventTokenRotationAndUnauthorizedRetry(t *testing.T) {
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("token-v1\n"), 0o600); err != nil {
		t.Fatalf("write initial token: %v", err)
	}

	var currentValidToken = "token-v2"
	var unauthorizedCount, postCount, patchCount, listCount, getNodeCount, getEventCount int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer "+currentValidToken {
			unauthorizedCount++
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/nodes" {
			listCount++
			_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"10"},"items":[{"metadata":{"name":"worker-01","uid":"uid-w1"}}]}`))
			return
		}
		if r.URL.Path == "/api/v1/nodes/worker-02" {
			getNodeCount++
			_, _ = w.Write([]byte(`{"metadata":{"name":"worker-02","uid":"uid-w2"}}`))
			return
		}
		if r.URL.Path == "/api/v1/namespaces/default/events" && r.Method == http.MethodPost {
			postCount++
			w.WriteHeader(http.StatusCreated)
			return
		}
		if r.Method == http.MethodGet {
			getEventCount++
			_, _ = w.Write([]byte(`{"count":3,"firstTimestamp":"2026-11-26T00:00:00Z"}`))
			return
		}
		if r.Method == http.MethodPatch {
			patchCount++
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	em := &K8sEventEmitter{
		apiBase:       srv.URL,
		token:         "token-v1",
		tokenPath:     tokFile,
		tokenLoadedAt: time.Now(),
		client:        srv.Client(),
		nodeUIDs:      map[string]string{"worker-01": "uid-w1"},
	}

	// Simulate Kubernetes rotating the projected ServiceAccount token on disk.
	if err := os.WriteFile(tokFile, []byte("token-v2\n"), 0o600); err != nil {
		t.Fatalf("write rotated token: %v", err)
	}

	// 1. Emit POST hits 401 with cached token-v1, refreshes token-v2 from disk, and succeeds on retry.
	if err := em.Emit(SIEMAlert{Node: "worker-01", Severity: "CRITICAL", Cohort: "c1", Reason: "hook"}); err != nil {
		t.Fatalf("Emit with 401 retry failed: %v", err)
	}
	if unauthorizedCount != 1 || postCount != 1 {
		t.Fatalf("expected 1 401 + 1 successful POST retry, got unauth=%d post=%d", unauthorizedCount, postCount)
	}

	// 2. Rotate again to token-v3 and verify PATCH retry after 401.
	currentValidToken = "token-v3"
	if err := os.WriteFile(tokFile, []byte("token-v3\n"), 0o600); err != nil {
		t.Fatalf("write token-v3: %v", err)
	}
	if err := em.Emit(SIEMAlert{Node: "worker-01", Severity: "CRITICAL", Cohort: "c1", Reason: "hook"}); err != nil {
		t.Fatalf("repeat Emit PATCH with 401 retry failed: %v", err)
	}
	if unauthorizedCount != 2 || patchCount != 1 {
		t.Fatalf("expected 2 total 401s + 1 PATCH retry, got unauth=%d patch=%d", unauthorizedCount, patchCount)
	}

	// 3. TTL expiry triggers proactive disk reload without 401.
	currentValidToken = "token-v4"
	if err := os.WriteFile(tokFile, []byte("token-v4\n"), 0o600); err != nil {
		t.Fatalf("write token-v4: %v", err)
	}
	em.mu.Lock()
	em.tokenLoadedAt = time.Now().Add(-2 * saTokenRefreshInterval)
	em.mu.Unlock()
	if _, active, err := em.listActiveNodes(context.Background()); err != nil || len(active) != 1 || listCount != 1 || unauthorizedCount != 2 {
		t.Fatalf("expected proactive TTL refresh for listActiveNodes without 401, got err=%v active=%v listCount=%d unauth=%d", err, active, listCount, unauthorizedCount)
	}

	// 4. Verify 401 retry also applies to resolveNodeUID and fetchEventState via doAuthedRequest.
	currentValidToken = "token-v5"
	if err := os.WriteFile(tokFile, []byte("token-v5\n"), 0o600); err != nil {
		t.Fatalf("write token-v5: %v", err)
	}
	if uid := em.resolveNodeUID("worker-02"); uid != "uid-w2" || getNodeCount != 1 || unauthorizedCount != 3 {
		t.Fatalf("expected resolveNodeUID 401 retry to return uid-w2, got uid=%q getNodeCount=%d unauth=%d", uid, getNodeCount, unauthorizedCount)
	}
	currentValidToken = "token-v6"
	if err := os.WriteFile(tokFile, []byte("token-v6\n"), 0o600); err != nil {
		t.Fatalf("write token-v6: %v", err)
	}
	if cnt, ts := em.fetchEventState("default", "kintegrity-worker-02-deadbeef"); cnt != 3 || ts == "" || getEventCount != 1 || unauthorizedCount != 4 {
		t.Fatalf("expected fetchEventState 401 retry to return count=3, got cnt=%d ts=%q getEventCount=%d unauth=%d", cnt, ts, getEventCount, unauthorizedCount)
	}
}

func containsSubstr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && func() bool {
		for i := 0; i <= len(s)-len(sub); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	}())
}

func TestAlerterSanitizesNonFiniteFloatsInJSON(t *testing.T) {
	var emitted []SIEMAlert
	al := NewAlerter(30*time.Second, func(ev SIEMAlert) {
		emitted = append(emitted, ev)
	})
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	res := verifier.ComparisonResult{
		NodeName:        "worker-nan",
		CohortID:        "cohort-test",
		Status:          verifier.StatusCompromised,
		MedianDeviation: math.NaN(),
		QuorumRatio:     math.Inf(1),
		IntegrityValid:  false,
		Reason:          "non-finite EDyn telemetry",
	}
	if !al.Dispatch(res, t0) || len(emitted) != 1 {
		t.Fatalf("expected Dispatch to emit sanitized alert, got len=%d", len(emitted))
	}

	checkValidJSON := func(raw string) {
		if raw == "{}" {
			t.Fatalf("FormatJSON degraded to {} on non-finite input")
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("expected valid JSON, got %q err=%v", raw, err)
		}
		if parsed["node"] != "worker-nan" || parsed["severity"] != "CRITICAL" {
			t.Fatalf("unexpected node/severity fields: %+v", parsed)
		}
		if parsed["delta_i"] != 1.0 || parsed["quorum_q"] != 0.0 {
			t.Fatalf("expected delta_i=1 and quorum_q=0 fallbacks, got delta_i=%v quorum_q=%v", parsed["delta_i"], parsed["quorum_q"])
		}
	}

	checkValidJSON(FormatJSON(emitted[0]))

	// Direct FormatJSON call with raw NaN/Inf must also sanitize instead of returning "{}".
	checkValidJSON(FormatJSON(SIEMAlert{
		Node:        "worker-nan",
		Severity:    "CRITICAL",
		Deviation:   math.Inf(-1),
		QuorumRatio: math.NaN(),
	}))
}

func TestEmitContextHonorsCancellation(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			w.WriteHeader(http.StatusCreated)
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	em := &K8sEventEmitter{
		apiBase:  srv.URL,
		token:    "test-token",
		client:   &http.Client{Timeout: 5 * time.Second},
		nodeUIDs: map[string]string{"worker-cancel": "uid-cancel"},
	}

	// 1. Pre-canceled context returns immediately without HTTP round-trip.
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	if err := em.EmitContext(preCtx, SIEMAlert{Node: "worker-cancel", Severity: "CRITICAL", Cohort: "c1", Reason: "hook"}); err == nil {
		t.Fatal("expected EmitContext with pre-canceled context to fail")
	}

	// 2. Canceling ctx while POST /events is in-flight aborts promptly before client timeout.
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- em.EmitContext(ctx, SIEMAlert{Node: "worker-cancel", Severity: "CRITICAL", Cohort: "c1", Reason: "hook"})
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for in-flight K8s POST request")
	}
	cancel()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected in-flight EmitContext to return cancellation error")
		}
	case <-time.After(time.Second):
		t.Fatal("EmitContext ignored context cancellation and blocked")
	}
}
