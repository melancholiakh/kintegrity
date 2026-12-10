package agent

import (
	"context"
	"crypto/hmac"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

type stubSource struct {
	events []fingerprint.KernelTelemetryEvent
	dyn    []float64
}

func (s stubSource) PollSnapshot(_ context.Context) ([]fingerprint.KernelTelemetryEvent, []float64, error) {
	return s.events, s.dyn, nil
}

type captureSender struct {
	reports chan SignedReport
}

func (s captureSender) Send(_ context.Context, rep SignedReport) error {
	s.reports <- rep
	return nil
}

func TestNodeAgentRunSignsAndIncrementsCounter(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	layout := fingerprint.KernelLayout{
		BaseAddr:   0xffffffff81000000,
		EndAddr:    0xffffffff82400000,
		ELFBuildID: "test-build",
		NodeName:   "worker-test-01",
		Arch:       "amd64",
	}
	src := stubSource{
		events: []fingerprint.KernelTelemetryEvent{{EventType: 1, Index: 78, PtrAddr: 0xffffffff813a4200}},
		dyn:    []float64{1.0, 200.0, 9.5},
	}
	ch := make(chan SignedReport, 16)
	ag, err := NewNodeAgent(layout, src, captureSender{reports: ch}, key, 15*time.Millisecond)
	if err != nil {
		t.Fatalf("NewNodeAgent error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_ = ag.Run(ctx)

	close(ch)
	var reps []SignedReport
	for r := range ch {
		reps = append(reps, r)
	}
	if len(reps) < 2 {
		t.Fatalf("expected >= 2 periodic signed reports, got %d", len(reps))
	}
	for i, r := range reps {
		if r.MonotonicCounter != uint64(i+1) {
			t.Fatalf("expected monotonic counter %d, got %d", i+1, r.MonotonicCounter)
		}
		wantHMAC := ComputeReportHMAC(r.Fingerprint, r.MonotonicCounter, key)
		if !hmac.Equal(wantHMAC, r.HMACSignature) {
			t.Fatalf("HMAC verification mismatch on report %d", i)
		}
	}

	// Verify framed slice lengths prevent ambiguous boundary concatenation across HText/DTables/PVFS.
	fpA := fingerprint.Fingerprint{NodeName: "n", CohortID: "c", HText: [][]byte{{1, 2}}, DTables: [][]byte{{3}}, EDyn: []float64{1, 2, 3}}
	fpB := fingerprint.Fingerprint{NodeName: "n", CohortID: "c", HText: [][]byte{{1}}, DTables: [][]byte{{2, 3}}, EDyn: []float64{1, 2, 3}}
	if hmac.Equal(ComputeReportHMAC(fpA, 1, key), ComputeReportHMAC(fpB, 1, key)) {
		t.Fatal("expected HMAC slice boundary framing to distinguish moved byte across HText/DTables")
	}
}

type flakySender struct {
	mu        sync.Mutex
	failFirst int
	calls     int
	delivered []uint64
}

func (f *flakySender) Send(_ context.Context, rep SignedReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls <= f.failFirst {
		return context.DeadlineExceeded
	}
	f.delivered = append(f.delivered, rep.MonotonicCounter)
	return nil
}

func (f *flakySender) stats() (calls int, delivered []uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, append([]uint64(nil), f.delivered...)
}

func TestNodeAgentBoundedFIFOQueueFlushesAfterOutage(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	layout := fingerprint.KernelLayout{NodeName: "worker-fifo", Arch: "amd64"}
	src := stubSource{events: []fingerprint.KernelTelemetryEvent{{EventType: 7, Index: 0, PtrAddr: 0}}}
	fs := &flakySender{failFirst: 2}
	ag, err := NewNodeAgent(layout, src, fs, key, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ag.maxQueue = 3

	fp := fingerprint.Fingerprint{NodeName: "worker-fifo", CohortID: "c1", TimestampMs: uint64(time.Now().UnixMilli())}
	_ = ag.enqueueAndFlush(context.Background(), ag.SignReport(fp)) // buffered (1)
	_ = ag.enqueueAndFlush(context.Background(), ag.SignReport(fp)) // buffered (1,2)
	if err := ag.enqueueAndFlush(context.Background(), ag.SignReport(fp)); err != nil {
		t.Fatalf("expected flush to succeed on 3rd attempt: %v", err)
	}
	_, delivered := fs.stats()
	if len(delivered) != 3 || delivered[0] != 1 || delivered[1] != 2 || delivered[2] != 3 {
		t.Fatalf("expected strict FIFO delivery [1 2 3], got %v", delivered)
	}
}

type triggeredStubSource struct {
	stubSource
	ch chan struct{}
}

func (s triggeredStubSource) TriggerCh() <-chan struct{} { return s.ch }

func TestNodeAgentRunWakesOnTriggerCh(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	layout := fingerprint.KernelLayout{NodeName: "worker-trig", Arch: "amd64"}
	trigCh := make(chan struct{}, 1)
	src := triggeredStubSource{
		stubSource: stubSource{events: []fingerprint.KernelTelemetryEvent{{EventType: 7, Index: 0, PtrAddr: 0}}},
		ch:         trigCh,
	}
	repCh := make(chan SignedReport, 2)
	ag, err := NewNodeAgent(layout, src, captureSender{reports: repCh}, key, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _ = ag.Run(ctx) }()

	trigCh <- struct{}{}
	select {
	case rep := <-repCh:
		if rep.MonotonicCounter != 1 {
			t.Fatalf("expected triggered report counter=1, got %d", rep.MonotonicCounter)
		}
	case <-time.After(time.Second):
		t.Fatal("agent did not wake up on TriggerCh before 10s period")
	}
}

func TestNodeAgentRunRetriesQueuedReportWithinJitterWindow(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	layout := fingerprint.KernelLayout{NodeName: "worker-retry", Arch: "amd64"}
	trigCh := make(chan struct{}, 1)
	src := triggeredStubSource{
		stubSource: stubSource{
			events: []fingerprint.KernelTelemetryEvent{{EventType: 7, Index: 0, PtrAddr: 0}},
			dyn:    []float64{1.0, 200.0, 9.5},
		},
		ch: trigCh,
	}
	fs := &flakySender{failFirst: 1}
	ag, err := NewNodeAgent(layout, src, fs, key, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ag.Run(ctx) }()

	// Trigger initial report immediately; first Send fails and buffers into queue,
	// then the 500ms retry timer must deliver it well before the 5s period or 2s expiry.
	trigCh <- struct{}{}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		_, delivered := fs.stats()
		if len(delivered) == 1 {
			cancel()
			<-done
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	<-done
	calls, delivered := fs.stats()
	t.Fatalf("expected buffered report to be delivered via 500ms retry within 1.5s, got delivered=%v calls=%d", delivered, calls)
}

func TestNodeAgentFlushQueuePrunesMidBurstExpiredReport(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	layout := fingerprint.KernelLayout{NodeName: "worker-prune", Arch: "amd64"}
	fs := &flakySender{}
	// period >= 150ms ensures 150ms pacing sleep between queued items inside flushQueue.
	ag, err := NewNodeAgent(layout, stubSource{}, fs, key, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	nowMs := uint64(time.Now().UnixMilli())
	// Item 1 is well inside maxQueueAgeMs; item 2 expires during the 150ms inter-item pacing sleep.
	r1 := ag.SignReport(fingerprint.Fingerprint{NodeName: "worker-prune", CohortID: "c1", TimestampMs: nowMs})
	r2 := ag.SignReport(fingerprint.Fingerprint{NodeName: "worker-prune", CohortID: "c1", TimestampMs: nowMs - (maxQueueAgeMs - 60)})
	ag.queue = []SignedReport{r1, r2}

	if err := ag.flushQueue(context.Background()); err != nil {
		t.Fatalf("expected flushQueue to complete cleanly after mid-burst prune, got %v", err)
	}
	calls, delivered := fs.stats()
	if calls != 1 || len(delivered) != 1 || delivered[0] != 1 {
		t.Fatalf("expected only r1 sent and r2 pruned mid-burst, got calls=%d delivered=%v", calls, delivered)
	}
	if len(ag.queue) != 0 {
		t.Fatalf("expected queue empty after flushQueue, got len=%d", len(ag.queue))
	}
}

func TestComputeReportHMACCoversAllKernelMetadata(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	base := fingerprint.Fingerprint{
		NodeName:                 "worker-01",
		CohortID:                 "cohort-fixed",
		ELFBuildID:               "6.8.0-149-buildA",
		KernelVer:                "6.8.0-149-generic",
		Arch:                     "amd64",
		NodePool:                 "general",
		LoadedWhitelistedModules: []string{"cilium", "overlay"},
		HText:                    [][]byte{{1}},
		DTables:                  [][]byte{{2}},
		PVFS:                     [][]byte{{3}, {4}},
		EDyn:                     []float64{1.0, 200.0, 9.5},
		TimestampMs:              1700000000000,
	}
	baseSig := ComputeReportHMAC(base, 1, key)

	mutateAndCheck := func(name string, mutate func(fp *fingerprint.Fingerprint)) {
		t.Helper()
		fp := base
		fp.LoadedWhitelistedModules = append([]string(nil), base.LoadedWhitelistedModules...)
		mutate(&fp)
		if hmac.Equal(baseSig, ComputeReportHMAC(fp, 1, key)) {
			t.Fatalf("expected HMAC to change when %s is mutated without changing CohortID", name)
		}
	}

	mutateAndCheck("ELFBuildID", func(fp *fingerprint.Fingerprint) { fp.ELFBuildID = "6.8.0-150-buildB" })
	mutateAndCheck("KernelVer", func(fp *fingerprint.Fingerprint) { fp.KernelVer = "6.8.0-150-generic" })
	mutateAndCheck("Arch", func(fp *fingerprint.Fingerprint) { fp.Arch = "arm64" })
	mutateAndCheck("NodePool", func(fp *fingerprint.Fingerprint) { fp.NodePool = "gpu" })
	mutateAndCheck("LoadedWhitelistedModules", func(fp *fingerprint.Fingerprint) {
		fp.LoadedWhitelistedModules = []string{"cilium", "evil_lkm"}
	})
	mutateAndCheck("LoadedWhitelistedModuleSrcVersions", func(fp *fingerprint.Fingerprint) {
		fp.LoadedWhitelistedModuleSrcVersions = map[string]string{"overlay": "DEADBEEF"}
	})
}

func TestNodeAgentSetKeyProviderHotRotation(t *testing.T) {
	keyV1 := []byte("v1-0123456789abcdef0123456789abc")
	keyV2 := []byte("v2-0123456789abcdef0123456789abc")
	ag, err := NewNodeAgent(fingerprint.KernelLayout{NodeName: "w1", Arch: "amd64"}, stubSource{}, &flakySender{}, keyV1, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	activeKey := keyV1
	var providerErr error
	ag.SetKeyProvider(func() ([]byte, error) {
		if providerErr != nil {
			return nil, providerErr
		}
		return activeKey, nil
	})

	fp := fingerprint.Fingerprint{NodeName: "w1", CohortID: "c1", TimestampMs: 1700000000000}
	r1 := ag.SignReport(fp)
	if !hmac.Equal(r1.HMACSignature, ComputeReportHMAC(fp, r1.MonotonicCounter, keyV1)) {
		t.Fatal("expected r1 signed with keyV1")
	}

	activeKey = keyV2
	r2 := ag.SignReport(fp)
	if !hmac.Equal(r2.HMACSignature, ComputeReportHMAC(fp, r2.MonotonicCounter, keyV2)) {
		t.Fatal("expected r2 signed with rotated keyV2")
	}

	providerErr = errors.New("secret mount temporarily unavailable")
	r3 := ag.SignReport(fp)
	if !hmac.Equal(r3.HMACSignature, ComputeReportHMAC(fp, r3.MonotonicCounter, keyV2)) {
		t.Fatal("expected r3 to fall back to last valid keyV2 on provider error")
	}
}
