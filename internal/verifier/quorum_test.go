package verifier

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/melancholiakh/kintegrity/internal/agent"
	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

func testConfig() Config {
	return Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
}

func makeCohortFingerprints(n int, compromisedIdx int) []fingerprint.Fingerprint {
	out := make([]fingerprint.Fingerprint, 0, n)
	for i := 0; i < n; i++ {
		base := uint64(0xffffffff81000000) + uint64(i)*0x2100000
		layout := fingerprint.KernelLayout{
			BaseAddr:   base,
			EndAddr:    base + 0x1400000,
			ELFBuildID: "6.8.0-45-buildA",
			KernelVer:  "6.8.0-45-generic",
			NodePool:   "general",
			NodeName:   fmt.Sprintf("worker-%02d", i+1),
			Arch:       "amd64",
		}
		sysPtr := base + 0x3a4200
		if i == compromisedIdx {
			sysPtr = 0xffffffffc0991200 // Rootkit module hook outside _stext
		}
		events := []fingerprint.KernelTelemetryEvent{
			{EventType: 1, Index: 78, PtrAddr: sysPtr},
			{EventType: 4, Index: 1, PtrAddr: base + 0x412100},
			{EventType: 5, Index: 2, PtrAddr: base + 0x518040},
		}
		out = append(out, fingerprint.BuildFingerprint(layout, events, []float64{2.0 + float64(i)*0.1, 1500.0 + float64(i)*25.0, 15.0 + float64(i)}, 1700000000000))
	}
	return out
}

func TestEvaluateCohortFiveNodesOneCompromised(t *testing.T) {
	cfg := testConfig()
	fps := makeCohortFingerprints(5, 2) // worker-03 compromised

	results := EvaluateCohort(fps, nil, cfg)
	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(results))
	}
	for i, res := range results {
		if i == 2 {
			if res.Status != StatusCompromised {
				t.Fatalf("expected worker-03 compromised, got status=%d delta=%.4f q=%.2f", res.Status, res.MedianDeviation, res.QuorumRatio)
			}
			if res.MedianDeviation < cfg.ThetaDelta {
				t.Fatalf("expected delta >= %.2f for compromised node, got %.4f", cfg.ThetaDelta, res.MedianDeviation)
			}
		} else if res.Status != StatusOK {
			t.Fatalf("expected clean node %s OK, got status=%d delta=%.4f", res.NodeName, res.Status, res.MedianDeviation)
		}
	}
}

func TestEvaluateSmallCohortsWithReferenceBaseline(t *testing.T) {
	cfg := testConfig()
	fps := makeCohortFingerprints(2, 1) // node 0 clean, node 1 has out-of-_stext pointer + signed AnomalyReasons
	ref := fps[0]

	// Pure symmetric N=2 divergence (no AnomalyReasons, no F_ref, no prevCohort) -> both StatusSuspicious
	pureDiv := makeCohortFingerprints(2, -1)
	pureDiv[1].DTables = [][]byte{append([]byte(nil), pureDiv[1].DTables[0]...)}
	pureDiv[1].DTables[0][0] ^= 0xff
	pureNoRef := EvaluateCohort(pureDiv, nil, cfg)
	if pureNoRef[0].Status != StatusSuspicious || pureNoRef[1].Status != StatusSuspicious {
		t.Fatalf("expected pure N=2 tie without F_ref/prevCohort/AnomalyReasons to escalate [Suspicious, Suspicious], got %+v", pureNoRef)
	}

	// Symmetric N=2 divergence WITHOUT F_ref, but WITH signed AnomalyReasons on node 1 -> [StatusSuspicious, StatusCompromised]
	noRef := EvaluateCohort(fps, nil, cfg)
	if noRef[0].Status != StatusSuspicious || noRef[1].Status != StatusCompromised {
		t.Fatalf("expected N=2 with signed AnomalyReasons on node 1 to give [Suspicious, Compromised], got %+v", noRef)
	}
	if noRef[1].QuorumRatio != 0.0 || noRef[1].MedianDeviation < cfg.ThetaDelta {
		t.Fatalf("expected compromised node 1 QuorumRatio=0 and MedianDeviation>=%.2f, got %+v", cfg.ThetaDelta, noRef[1])
	}

	// Divergent N=2 WITHOUT F_ref and WITHOUT AnomalyReasons, disambiguated via prevCohort for BOTH nodes -> [OK, COMPROMISED]
	cleanPair := makeCohortFingerprints(2, -1)
	prev := map[string]fingerprint.Fingerprint{
		cleanPair[0].NodeName: cleanPair[0],
		cleanPair[1].NodeName: cleanPair[1],
	}
	withPrev := EvaluateCohortWithHistory(pureDiv, prev, nil, cfg)
	if withPrev[0].Status != StatusOK || withPrev[0].QuorumRatio != 1.0 || withPrev[1].Status != StatusCompromised || withPrev[1].QuorumRatio != 0.0 {
		t.Fatalf("expected N=2 disambiguated via prevCohort [OK(q=1), COMPROMISED(q=0)], got %+v", withPrev)
	}
	hasDigestMismatch := false
	for _, r := range withPrev[1].AnomalousComponents {
		if strings.Contains(r, "digest_mismatch[DTables]") {
			hasDigestMismatch = true
			break
		}
	}
	if !hasDigestMismatch {
		t.Fatalf("expected digest_mismatch[DTables] in AnomalousComponents for drifted node 1, got %+v", withPrev[1].AnomalousComponents)
	}
	// Only one node having history (newly joined peer without history) keeps [StatusSuspicious, StatusSuspicious]
	partialPrev := EvaluateCohortWithHistory(pureDiv, map[string]fingerprint.Fingerprint{
		cleanPair[0].NodeName: cleanPair[0],
	}, nil, cfg)
	if partialPrev[0].Status != StatusSuspicious || partialPrev[1].Status != StatusSuspicious {
		t.Fatalf("expected N=2 with partial prevCohort history to stay [Suspicious, Suspicious], got %+v", partialPrev)
	}

	// With F_ref, verifier pinpoints modified node 1 as compromised and node 0 as OK (with clean dev/quorum)
	withRef := EvaluateCohort(fps, &ref, cfg)
	if withRef[0].Status != StatusOK || withRef[1].Status != StatusCompromised {
		t.Fatalf("expected F_ref disambiguation [OK, COMPROMISED], got [%d, %d]", withRef[0].Status, withRef[1].Status)
	}
	if withRef[0].MedianDeviation >= cfg.ThetaDelta || withRef[0].QuorumRatio != 1.0 {
		t.Fatalf("expected clean N=2 node disambiguated by F_ref to report clean dev (<ThetaDelta) and qRatio=1.0, got dev=%v qRatio=%v",
			withRef[0].MedianDeviation, withRef[0].QuorumRatio)
	}

	// Single node N=1 with F_ref
	single := EvaluateCohort([]fingerprint.Fingerprint{fps[1]}, &ref, cfg)
	if single[0].Status != StatusCompromised {
		t.Fatalf("expected N=1 compromised against F_ref, got %d", single[0].Status)
	}

	// Synchronous identical compromise of BOTH N=2 nodes (d <= Epsilon) caught by F_ref
	bothBad := []fingerprint.Fingerprint{
		makeCohortFingerprints(2, 0)[0],
		makeCohortFingerprints(2, 1)[1],
	}
	bothBad[0].DTables = bothBad[1].DTables
	bothBad[0].PVFS = bothBad[1].PVFS
	syncRef := EvaluateCohort(bothBad, &ref, cfg)
	for i := 0; i < 2; i++ {
		if syncRef[i].Status != StatusCompromised || syncRef[i].MedianDeviation < cfg.ThetaDelta {
			t.Fatalf("expected N=2 synchronous compromise node %d flagged Compromised against F_ref, got %+v", i, syncRef[i])
		}
	}

	// Synchronous identical compromise of BOTH N=2 nodes without F_ref caught via prevCohort temporal drift
	syncPrevPair := makeCohortFingerprints(2, -1)
	syncPrev := map[string]fingerprint.Fingerprint{
		syncPrevPair[0].NodeName: syncPrevPair[0],
		syncPrevPair[1].NodeName: syncPrevPair[1],
	}
	syncDrift := EvaluateCohortWithHistory(bothBad, syncPrev, nil, cfg)
	for i := 0; i < 2; i++ {
		if syncDrift[i].Status != StatusCompromised || syncDrift[i].MedianDeviation < cfg.ThetaDelta {
			t.Fatalf("expected N=2 synchronous drift node %d flagged Compromised against prevCohort, got %+v", i, syncDrift[i])
		}
	}
}

func TestEvaluateMassCompromiseRescuedByBaseline(t *testing.T) {
	cfg := testConfig()
	clean := makeCohortFingerprints(5, -1)
	ref := clean[0]

	// Compromise 4 out of 5 nodes simultaneously (M > N/2).
	var mass []fingerprint.Fingerprint
	for i := 0; i < 5; i++ {
		if i == 0 {
			mass = append(mass, clean[0])
		} else {
			bad := makeCohortFingerprints(5, i)[i]
			mass = append(mass, bad)
		}
	}

	res := EvaluateCohort(mass, &ref, cfg)
	if res[0].Status != StatusOK {
		t.Fatalf("expected clean minority worker-01 rescued by F_ref, got status=%d", res[0].Status)
	}
	if res[0].MedianDeviation >= cfg.ThetaDelta || res[0].QuorumRatio != 1.0 {
		t.Fatalf("expected rescued clean minority worker-01 telemetry synced (medDev < %.2f, qRatio == 1.0), got medDev=%.4f qRatio=%.2f", cfg.ThetaDelta, res[0].MedianDeviation, res[0].QuorumRatio)
	}
	for i := 1; i < 5; i++ {
		if res[i].Status != StatusCompromised {
			t.Fatalf("expected compromised worker-%02d flagged by F_ref, got status=%d", i+1, res[i].Status)
		}
		if res[i].MedianDeviation < cfg.ThetaDelta || res[i].QuorumRatio != 0.0 {
			t.Fatalf("expected worker-%02d telemetry synced (medDev >= %.2f, qRatio == 0.0), got medDev=%.4f qRatio=%.2f", i+1, cfg.ThetaDelta, res[i].MedianDeviation, res[i].QuorumRatio)
		}
	}
}

func TestEvaluateMassCompromiseWithoutBaselineCaughtByTemporalDrift(t *testing.T) {
	cfg := testConfig()
	clean := makeCohortFingerprints(5, -1)
	prev := make(map[string]fingerprint.Fingerprint, len(clean))
	for _, fp := range clean {
		prev[fp.NodeName] = fp
	}

	// Compromise 4 out of 5 nodes simultaneously without F_ref.
	var mass []fingerprint.Fingerprint
	for i := 0; i < 5; i++ {
		if i == 0 {
			mass = append(mass, clean[0])
		} else {
			mass = append(mass, makeCohortFingerprints(5, i)[i])
		}
	}

	res := EvaluateCohortWithHistory(mass, prev, nil, cfg)
	if res[0].Status != StatusOK {
		t.Fatalf("expected minority clean node worker-01 preserved during mass drift, got status=%d", res[0].Status)
	}
	if res[0].MedianDeviation >= cfg.ThetaDelta || res[0].QuorumRatio != 1.0 {
		t.Fatalf("expected rescued clean minority worker-01 telemetry synced (medDev < %.2f, qRatio == 1.0), got medDev=%.4f qRatio=%.2f", cfg.ThetaDelta, res[0].MedianDeviation, res[0].QuorumRatio)
	}
	for i := 1; i < 5; i++ {
		if res[i].Status != StatusCompromised {
			t.Fatalf("expected drifted worker-%02d flagged StatusCompromised, got status=%d", i+1, res[i].Status)
		}
		if res[i].MedianDeviation < cfg.ThetaDelta || res[i].QuorumRatio != 0.0 {
			t.Fatalf("expected drifted worker-%02d MedianDeviation >= %.2f and QuorumRatio == 0.0, got medDev=%.4f qRatio=%.2f", i+1, cfg.ThetaDelta, res[i].MedianDeviation, res[i].QuorumRatio)
		}
	}
	if len(res[1].AnomalousComponents) == 0 {
		t.Fatal("expected AnomalousComponents propagated into ComparisonResult")
	}
}

func TestInlinePatchPopulatesAnomalousComponentsForCleanPointer(t *testing.T) {
	cfg := testConfig()
	fps := makeCohortFingerprints(5, -1)
	// Pure inline code patch in HText and PVFS[0] with zero local pointer AnomalyReasons.
	fps[2].HText[0][0] ^= 0xff
	fps[2].PVFS[0][0] ^= 0xff

	res := EvaluateCohort(fps, nil, cfg)
	if res[2].Status != StatusCompromised {
		t.Fatalf("expected inline-patched node compromised, got status=%d", res[2].Status)
	}
	joined := fmt.Sprintf("%v", res[2].AnomalousComponents)
	if !strings.Contains(joined, "digest_mismatch[HText]") || !strings.Contains(joined, "digest_mismatch[PVFS[0]]") {
		t.Fatalf("expected HText and PVFS[0] plane diagnostics in AnomalousComponents, got %v", res[2].AnomalousComponents)
	}

	// When local AnomalyReasons are already present (e.g. DKOM), digest_mismatch[...] must NOT be duplicated.
	fpsDKOM := makeCohortFingerprints(5, -1)
	fpsDKOM[2].DTables[0][0] ^= 0xff
	fpsDKOM[2].AnomalyReasons = []string{"modules_list[diamorphine]: DKOM hidden module load absent from active module list"}
	resDKOM := EvaluateCohort(fpsDKOM, nil, cfg)
	if resDKOM[2].Status != StatusCompromised || len(resDKOM[2].AnomalousComponents) != 1 || strings.Contains(fmt.Sprintf("%v", resDKOM[2].AnomalousComponents), "digest_mismatch") {
		t.Fatalf("expected existing local AnomalyReasons without duplicate digest_mismatch, got %v", resDKOM[2].AnomalousComponents)
	}
}

func TestValidateReportIntegrityDefenses(t *testing.T) {
	cfg := testConfig()
	key := []byte("0123456789abcdef0123456789abcdef")
	fps := makeCohortFingerprints(1, -1)
	ag, err := agent.NewNodeAgent(fingerprint.KernelLayout{NodeName: "worker-01"}, nil, nil, key, 1000)
	if err != nil {
		t.Fatalf("init agent: %v", err)
	}

	fp := fps[0]
	rep := ag.SignReport(fp)
	state := &NodeState{HMACKey: key, LastCounter: 0}

	if !ValidateReportIntegrity(rep, fp.TimestampMs+20, fp.TimestampMs, state, cfg) {
		t.Fatal("expected valid signed report to pass V_i(t)")
	}

	// 1. Replay attack (counter does not advance and timestamp is not newer)
	if ValidateReportIntegrity(rep, fp.TimestampMs+30, fp.TimestampMs, &NodeState{HMACKey: key, LastCounter: 1, LastReport: &fp}, cfg) {
		t.Fatal("replay counter must fail validation")
	}

	// 1b. Clean DaemonSet pod restart (counter resets to 1 with strictly newer TimestampMs and valid HMAC)
	newerFP := fp
	newerFP.TimestampMs = fp.TimestampMs + 5000
	restartRep := agent.SignedReport{
		Fingerprint:      newerFP,
		MonotonicCounter: 1,
		HMACSignature:    agent.ComputeReportHMAC(newerFP, 1, key),
	}
	if !ValidateReportIntegrity(restartRep, newerFP.TimestampMs+20, newerFP.TimestampMs, &NodeState{HMACKey: key, LastCounter: 24, LastReport: &fp}, cfg) {
		t.Fatal("fresh pod restart at seq=1 with advancing timestamp and valid HMAC must be admitted")
	}

	// 2. Arrival jitter > tau_max
	if ValidateReportIntegrity(rep, fp.TimestampMs+cfg.MaxJitterMs+10, fp.TimestampMs, state, cfg) {
		t.Fatal("excessive arrival jitter must fail validation")
	}

	// 3. Invalid HMAC
	badSig := rep
	badSig.HMACSignature = append([]byte(nil), rep.HMACSignature...)
	badSig.HMACSignature[0] ^= 0xff
	if ValidateReportIntegrity(badSig, fp.TimestampMs+10, fp.TimestampMs, state, cfg) {
		t.Fatal("tampered HMAC must fail validation")
	}

	// 4. Legitimate full-idle EDyn=[0,0,0] on initial boot must pass; sustained constant telemetry over sliding window must fail
	idleFP := fp
	idleFP.EDyn = []float64{0.0, 0.0, 0.0}
	idleRep := ag.SignReport(idleFP)
	if !ValidateReportIntegrity(idleRep, idleFP.TimestampMs+10, idleFP.TimestampMs, &NodeState{HMACKey: key, LastCounter: 1}, cfg) {
		t.Fatal("legitimate initial idle EDyn=[0,0,0] must not be rejected before sliding window fills")
	}

	constFP := fp
	constFP.EDyn = []float64{5.0, 5.0, 5.0, 5.0}
	constState := &NodeState{
		HMACKey:     key,
		LastCounter: 3,
		DynHistory: [][]float64{
			{5.0, 5.0, 5.0, 5.0},
			{5.0, 5.0, 5.0, 5.0},
			{5.0, 5.0, 5.0, 5.0},
		},
	}
	constRep := ag.SignReport(constFP)
	if ValidateReportIntegrity(constRep, constFP.TimestampMs+10, constFP.TimestampMs, constState, cfg) {
		t.Fatal("zero-entropy constant dynamic vector repeated across sliding window must fail validation")
	}

	// 5. Temporally frozen distinct-element vector [0.0, 100.0, 5.0] repeated over sliding window
	frozenFP := fp
	frozenFP.EDyn = []float64{0.0, 100.0, 5.0}
	frozenState := &NodeState{
		HMACKey:     key,
		LastCounter: 3,
		DynHistory: [][]float64{
			{0.0, 100.0, 5.0},
			{0.0, 100.0, 5.0},
			{0.0, 100.0, 5.0},
		},
	}
	frozenRep := ag.SignReport(frozenFP)
	if ValidateReportIntegrity(frozenRep, frozenFP.TimestampMs+10, frozenFP.TimestampMs, frozenState, cfg) {
		t.Fatal("temporally frozen distinct-element EDyn series must fail entropy validation")
	}

	// 6. Empty or truncated EDyn vector must be rejected
	emptyFP := fp
	emptyFP.EDyn = nil
	emptyRep := ag.SignReport(emptyFP)
	if ValidateReportIntegrity(emptyRep, emptyFP.TimestampMs+10, emptyFP.TimestampMs, &NodeState{HMACKey: key, LastCounter: 1}, cfg) {
		t.Fatal("empty EDyn vector must fail validation")
	}

	// 7. Empty or malformed static digest slices must be rejected by ValidateReportIntegrity AND penalized in PairwiseDistance
	strippedFP := fp
	strippedFP.HText = nil
	strippedFP.DTables = nil
	strippedFP.PVFS = nil
	strippedRep := ag.SignReport(strippedFP)
	if ValidateReportIntegrity(strippedRep, strippedFP.TimestampMs+10, strippedFP.TimestampMs, &NodeState{HMACKey: key, LastCounter: 1}, cfg) {
		t.Fatal("stripped empty HText/DTables/PVFS must fail V_i(t) schema validation")
	}
	if d := PairwiseDistance(strippedFP, fp, cfg); d < cfg.ThetaDelta {
		t.Fatalf("expected stripped static digests compared to clean baseline to yield full penalty >= ThetaDelta, got %.4f", d)
	}
}

func TestEvenCohortN4Split5050WithoutRefSuspicious(t *testing.T) {
	cfg := testConfig()
	fps := makeCohortFingerprints(4, -1)
	// Simulate 2/4 compromised nodes sharing an identical rootkit hook without F_ref
	fps[2].DTables[0][0] ^= 0x55
	fps[3].DTables[0] = append([]byte(nil), fps[2].DTables[0]...)
	res := EvaluateCohortWithHistory(fps, nil, nil, cfg)
	for i := 0; i < 4; i++ {
		if res[i].Status != StatusSuspicious {
			t.Fatalf("expected N=4 50/50 split without F_ref to classify node %d as StatusSuspicious (2), got status=%d reason=%s", i, res[i].Status, res[i].Reason)
		}
	}
}

func TestSmallCohortN3MajorityClean(t *testing.T) {
	cfg := testConfig()
	fps := makeCohortFingerprints(3, 2) // worker-01, worker-02 clean; worker-03 compromised
	res := EvaluateCohortWithHistory(fps, nil, nil, cfg)
	if res[0].Status != StatusOK || res[1].Status != StatusOK {
		t.Fatalf("expected clean majority nodes in N=3 cohort to remain StatusOK, got [%d, %d]", res[0].Status, res[1].Status)
	}
	if res[2].Status != StatusCompromised {
		t.Fatalf("expected compromised worker-03 flagged StatusCompromised, got %d", res[2].Status)
	}
}

func TestPairwiseDistanceBehavioralClampedBelowEpsilon(t *testing.T) {
	cfg := testConfig()
	fps := makeCohortFingerprints(3, -1)
	// Simulate legitimate heavy Kubernetes workload spike (80k ctxt switches, 800 bpf syscalls, 99% CPU)
	fps[2].EDyn = []float64{800.0, 80000.0, 99.0}
	d := PairwiseDistance(fps[0], fps[2], cfg)
	if d > 0.050001 || d >= cfg.Epsilon {
		t.Fatalf("expected clamped behavioral distance <= 0.05 < Epsilon (%.2f), got %.4f", cfg.Epsilon, d)
	}
	res := EvaluateCohort(fps, nil, cfg)
	if res[2].Status != StatusOK {
		t.Fatalf("expected heavy-load clean node with matching static digests to stay StatusOK, got status=%d reason=%s", res[2].Status, res[2].Reason)
	}
}

func benchmarkEvaluateN(b *testing.B, n int) {
	cfg := testConfig()
	fps := makeCohortFingerprints(n, -1)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = EvaluateCohort(fps, nil, cfg)
	}
}

func BenchmarkEvaluateCohort_N3(b *testing.B)  { benchmarkEvaluateN(b, 3) }
func BenchmarkEvaluateCohort_N6(b *testing.B)  { benchmarkEvaluateN(b, 6) }
func BenchmarkEvaluateCohort_N12(b *testing.B) { benchmarkEvaluateN(b, 12) }
func BenchmarkEvaluateCohort_N24(b *testing.B) { benchmarkEvaluateN(b, 24) }
func BenchmarkEvaluateCohort_N36(b *testing.B) { benchmarkEvaluateN(b, 36) }
func BenchmarkEvaluateCohort_N50(b *testing.B) { benchmarkEvaluateN(b, 50) }

func TestSingleNodeCohortQuorumRatio(t *testing.T) {
	cfg := testConfig()
	fps := makeCohortFingerprints(2, 1) // 0 clean, 1 compromised
	ref := fps[0]

	noRef := EvaluateCohort([]fingerprint.Fingerprint{fps[0]}, nil, cfg)
	if noRef[0].Status != StatusSuspicious || noRef[0].QuorumRatio != 0.0 {
		t.Fatalf("expected N=1 without F_ref to have StatusSuspicious and QuorumRatio=0.0, got %+v", noRef[0])
	}

	okRef := EvaluateCohort([]fingerprint.Fingerprint{fps[0]}, &ref, cfg)
	if okRef[0].Status != StatusOK || okRef[0].QuorumRatio != 1.0 {
		t.Fatalf("expected N=1 matching F_ref to have StatusOK and QuorumRatio=1.0, got %+v", okRef[0])
	}

	badRef := EvaluateCohort([]fingerprint.Fingerprint{fps[1]}, &ref, cfg)
	if badRef[0].Status != StatusCompromised || badRef[0].QuorumRatio != 0.0 {
		t.Fatalf("expected N=1 diverging from F_ref to have StatusCompromised and QuorumRatio=0.0, got %+v", badRef[0])
	}
}

func TestCohortN5TwoInfectedSinglePlaneCleanMajorityStaysOK(t *testing.T) {
	cfg := testConfig()
	cohort := make([]fingerprint.Fingerprint, 5)
	for i := 0; i < 5; i++ {
		base := uint64(0xffffffff81000000) + uint64(i)*0x200000
		rk := ""
		if i < 2 {
			rk = "Suterusu" // PVFS[0] inline patch (weight 0.20): clean nodes get medDev=0.10 < ThetaDelta and qRatio=0.50 < 0.75
		}
		cohort[i] = buildScenarioFingerprint(
			fmt.Sprintf("worker-%02d", i+1),
			"6.8.0-149-buildA",
			base,
			rk,
			false,
			nil,
			0,
			0.01+0.002*float64(i),
		)
	}
	res := EvaluateCohortWithHistory(cohort, nil, nil, cfg)
	for i := 0; i < 2; i++ {
		if res[i].Status != StatusCompromised {
			t.Fatalf("expected infected node %s to be StatusCompromised, got %+v", res[i].NodeName, res[i])
		}
	}
	for i := 2; i < 5; i++ {
		if res[i].Status != StatusOK {
			t.Fatalf("expected clean majority node %s to stay StatusOK, got %+v", res[i].NodeName, res[i])
		}
	}
}

func TestValidateReportIntegrityRejectsNonFiniteEDyn(t *testing.T) {
	cfg := testConfig()
	key := []byte("w1-secret-key-0123456789abcdefgh")
	fps := makeCohortFingerprints(1, -1)
	nowMs := uint64(1700000005000)

	cases := []struct {
		name string
		slot int
		val  float64
	}{
		{name: "NaN_slot0", slot: 0, val: math.NaN()},
		{name: "PosInf_slot1", slot: 1, val: math.Inf(1)},
		{name: "NegInf_slot2", slot: 2, val: math.Inf(-1)},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fp := fps[0]
			// Provide rich DynHistory so sliding-window entropy exceeds cfg.MinEntropy on finite dimensions.
			st := &NodeState{
				HMACKey:     key,
				LastCounter: 3,
				DynHistory: [][]float64{
					{1.0, 1400.0, 12.0},
					{2.5, 1650.0, 18.0},
					{4.2, 1900.0, 24.0},
				},
			}
			fp.EDyn = []float64{3.1 + float64(idx), 1750.0 + float64(idx)*10, 20.5 + float64(idx)}
			fp.EDyn[tc.slot] = tc.val
			fp.TimestampMs = nowMs
			seq := uint64(4)
			rep := agent.SignedReport{
				Fingerprint:      fp,
				MonotonicCounter: seq,
				HMACSignature:    agent.ComputeReportHMAC(fp, seq, key),
			}
			if ValidateReportIntegrity(rep, nowMs, nowMs, st, cfg) {
				t.Fatalf("expected ValidateReportIntegrity to fail closed on %s", tc.name)
			}
		})
	}
}

func TestPairwiseDistanceHandlesNonFiniteEDyn(t *testing.T) {
	cfg := testConfig()
	fps := makeCohortFingerprints(2, 1) // 0 clean, 1 static mismatch (0.35 >= ThetaDelta)
	clean := fps[0]
	bad := fps[1]

	bad.EDyn = []float64{math.NaN(), math.Inf(1), math.Inf(-1)}
	d := PairwiseDistance(clean, bad, cfg)
	if math.IsNaN(d) || math.IsInf(d, 0) {
		t.Fatalf("expected finite PairwiseDistance even with NaN/±Inf EDyn, got %v", d)
	}
	if d < cfg.ThetaDelta {
		t.Fatalf("expected static distance preserved (>= %.2f) and not overwritten by NaN, got %v", cfg.ThetaDelta, d)
	}
}

func TestEvaluateColdStartMassCompromiseWithSignedAnomalyReasons(t *testing.T) {
	cfg := testConfig()

	// 1. N=1 without F_ref carrying signed AnomalyReasons -> StatusCompromised, MedianDeviation >= ThetaDelta, QuorumRatio == 0.
	singleInf := makeCohortFingerprints(1, 0)
	resSingle := EvaluateCohortWithHistory(singleInf, nil, nil, cfg)
	if len(resSingle) != 1 || resSingle[0].Status != StatusCompromised || resSingle[0].MedianDeviation < cfg.ThetaDelta || resSingle[0].QuorumRatio != 0.0 {
		t.Fatalf("expected N=1 cold start with AnomalyReasons to escalate to StatusCompromised, got %+v", resSingle)
	}

	// 2. N=2 without F_ref and prevCohort, both identically infected with AnomalyReasons (d <= Epsilon) -> both StatusCompromised.
	pairInf := make([]fingerprint.Fingerprint, 2)
	for i := 0; i < 2; i++ {
		base := uint64(0xffffffff81000000) + uint64(i)*0x2100000
		layout := fingerprint.KernelLayout{
			BaseAddr: base, EndAddr: base + 0x1400000,
			ELFBuildID: "6.8.0-45-buildA", KernelVer: "6.8.0-45-generic",
			NodePool: "general", NodeName: fmt.Sprintf("worker-%02d", i+1), Arch: "amd64",
		}
		events := []fingerprint.KernelTelemetryEvent{
			{EventType: 1, Index: 78, PtrAddr: 0xffffffffc0991200},
			{EventType: 4, Index: 1, PtrAddr: base + 0x412100},
			{EventType: 5, Index: 2, PtrAddr: base + 0x518040},
		}
		pairInf[i] = fingerprint.BuildFingerprint(layout, events, []float64{2.0 + float64(i)*0.1, 1500.0, 15.0}, 1700000000000)
	}
	resPair := EvaluateCohortWithHistory(pairInf, nil, nil, cfg)
	for i, r := range resPair {
		if r.Status != StatusCompromised || r.MedianDeviation < cfg.ThetaDelta || r.QuorumRatio != 0.0 {
			t.Fatalf("expected N=2 cold start identical compromised node %d to be StatusCompromised, got %+v", i, r)
		}
	}

	// 3. N=5 without F_ref and prevCohort: 3/5 identically infected with AnomalyReasons, 2/5 clean.
	//    -> 3 infected must get StatusCompromised (Q == 0, MedianDeviation >= ThetaDelta),
	//    -> 2 clean minority must get StatusSuspicious (never inverted to StatusCompromised).
	cleanCohort := makeCohortFingerprints(5, -1)
	mixed := make([]fingerprint.Fingerprint, 5)
	for i := 0; i < 5; i++ {
		base := uint64(0xffffffff81000000) + uint64(i)*0x2100000
		layout := fingerprint.KernelLayout{
			BaseAddr: base, EndAddr: base + 0x1400000,
			ELFBuildID: "6.8.0-45-buildA", KernelVer: "6.8.0-45-generic",
			NodePool: "general", NodeName: fmt.Sprintf("worker-%02d", i+1), Arch: "amd64",
		}
		if i < 3 {
			events := []fingerprint.KernelTelemetryEvent{
				{EventType: 1, Index: 78, PtrAddr: 0xffffffffc0991200},
				{EventType: 4, Index: 1, PtrAddr: base + 0x412100},
				{EventType: 5, Index: 2, PtrAddr: base + 0x518040},
			}
			mixed[i] = fingerprint.BuildFingerprint(layout, events, []float64{2.0 + float64(i)*0.05, 1500.0, 15.0}, 1700000000000)
		} else {
			mixed[i] = cleanCohort[i]
		}
	}
	resMixed := EvaluateCohortWithHistory(mixed, nil, nil, cfg)
	for i := 0; i < 3; i++ {
		if resMixed[i].Status != StatusCompromised || resMixed[i].QuorumRatio != 0.0 || resMixed[i].MedianDeviation < cfg.ThetaDelta {
			t.Fatalf("expected infected majority node %s compromised with Q=0 medDev>=ThetaDelta, got %+v", resMixed[i].NodeName, resMixed[i])
		}
	}
	for i := 3; i < 5; i++ {
		if resMixed[i].Status != StatusSuspicious {
			t.Fatalf("expected clean minority node %s escalated to StatusSuspicious (not inverted to Compromised), got %+v", resMixed[i].NodeName, resMixed[i])
		}
	}

	// 4. N=5 without F_ref and prevCohort, all 5 identically infected with AnomalyReasons -> all 5 StatusCompromised.
	allInf := make([]fingerprint.Fingerprint, 5)
	for i := 0; i < 5; i++ {
		base := uint64(0xffffffff81000000) + uint64(i)*0x2100000
		layout := fingerprint.KernelLayout{
			BaseAddr: base, EndAddr: base + 0x1400000,
			ELFBuildID: "6.8.0-45-buildA", KernelVer: "6.8.0-45-generic",
			NodePool: "general", NodeName: fmt.Sprintf("worker-%02d", i+1), Arch: "amd64",
		}
		events := []fingerprint.KernelTelemetryEvent{
			{EventType: 1, Index: 78, PtrAddr: 0xffffffffc0991200},
			{EventType: 4, Index: 1, PtrAddr: base + 0x412100},
			{EventType: 5, Index: 2, PtrAddr: base + 0x518040},
		}
		allInf[i] = fingerprint.BuildFingerprint(layout, events, []float64{2.0 + float64(i)*0.05, 1500.0, 15.0}, 1700000000000)
	}
	resAll := EvaluateCohortWithHistory(allInf, nil, nil, cfg)
	for i, r := range resAll {
		if r.Status != StatusCompromised || r.MedianDeviation < cfg.ThetaDelta || r.QuorumRatio != 0.0 {
			t.Fatalf("expected N=5 5/5 infected node %d to be StatusCompromised, got %+v", i, r)
		}
	}
}

func TestEvenCohortN4Split5050WithPrevCohortDisambiguated(t *testing.T) {
	cfg := testConfig()
	clean := makeCohortFingerprints(4, -1)
	prev := make(map[string]fingerprint.Fingerprint, 4)
	for _, fp := range clean {
		prev[fp.NodeName] = fp
	}

	// Mutate DTables on 2 of 4 nodes (50/50 split without AnomalyReasons and without F_ref).
	split := make([]fingerprint.Fingerprint, 4)
	copy(split, clean)
	for i := 2; i < 4; i++ {
		split[i].DTables = [][]byte{append([]byte(nil), split[i].DTables[0]...)}
		split[i].DTables[0][0] ^= 0xff
	}

	res := EvaluateCohortWithHistory(split, prev, nil, cfg)
	for i := 0; i < 2; i++ {
		if res[i].Status != StatusOK || res[i].QuorumRatio != 1.0 {
			t.Fatalf("expected unchanged node %d preserved StatusOK/Q=1.0 on 50/50 drift split, got %+v", i, res[i])
		}
	}
	for i := 2; i < 4; i++ {
		if res[i].Status != StatusCompromised || res[i].QuorumRatio != 0.0 {
			t.Fatalf("expected drifted node %d flagged StatusCompromised/Q=0.0 on 50/50 split, got %+v", i, res[i])
		}
	}

	// Partial prevCohort (missing node 0) cannot safely resolve 50/50 split -> all 4 remain StatusSuspicious
	delete(prev, clean[0].NodeName)
	partialRes := EvaluateCohortWithHistory(split, prev, nil, cfg)
	for i, r := range partialRes {
		if r.Status != StatusSuspicious {
			t.Fatalf("expected node %d StatusSuspicious when prevCohort incomplete, got %+v", i, r)
		}
	}
}

func TestReviewerScenariosR1ToR11(t *testing.T) {
	t.Run("R3_UnifiedQuorumThreshold_N3_N4_N5_N6", func(t *testing.T) {
		cfg := testConfig()

		// N=3, 1 compromised -> qMin = 1/2 = 0.50; clean nodes have qRatio=0.50 -> StatusOK
		resN3 := EvaluateCohort(makeCohortFingerprints(3, 2), nil, cfg)
		if resN3[0].Status != StatusOK || resN3[1].Status != StatusOK || resN3[2].Status != StatusCompromised {
			t.Fatalf("R3 N=3 failed: %+v", resN3)
		}

		// N=4, 1 compromised -> qMin = 2/3; clean nodes have qRatio=2/3 -> StatusOK
		resN4One := EvaluateCohort(makeCohortFingerprints(4, 3), nil, cfg)
		if resN4One[0].Status != StatusOK || resN4One[1].Status != StatusOK || resN4One[2].Status != StatusOK || resN4One[3].Status != StatusCompromised {
			t.Fatalf("R3 N=4 (1 compromised) failed: %+v", resN4One)
		}

		// N=4, 2/4 identical split without F_ref -> StatusSuspicious
		fpsN4Split := makeCohortFingerprints(4, -1)
		fpsN4Split[2].DTables[0][0] ^= 0x55
		fpsN4Split[3].DTables[0] = append([]byte(nil), fpsN4Split[2].DTables[0]...)
		for i, r := range EvaluateCohort(fpsN4Split, nil, cfg) {
			if r.Status != StatusSuspicious {
				t.Fatalf("R3 N=4 50/50 split node %d expected Suspicious, got %+v", i, r)
			}
		}

		// N=5, 2 compromised -> qMin = 2/4 = 0.50; 3 clean nodes have qRatio=0.50 -> StatusOK
		fpsN5 := makeCohortFingerprints(5, -1)
		fpsN5[3].HText[0][0] ^= 0x11
		fpsN5[4].HText[0][0] ^= 0x22
		resN5 := EvaluateCohort(fpsN5, nil, cfg)
		for i := 0; i < 3; i++ {
			if resN5[i].Status != StatusOK {
				t.Fatalf("R3 N=5 clean node %d expected OK, got %+v", i, resN5[i])
			}
		}
		for i := 3; i < 5; i++ {
			if resN5[i].Status != StatusCompromised {
				t.Fatalf("R3 N=5 compromised node %d expected Compromised, got %+v", i, resN5[i])
			}
		}

		// N=6, 3/6 identical split without F_ref -> qMin = 3/5 = 0.60, agree=2 (2*(2+1)==6) -> StatusSuspicious
		fpsN6Split := makeCohortFingerprints(6, -1)
		for i := 3; i < 6; i++ {
			fpsN6Split[i].DTables[0] = append([]byte(nil), fpsN6Split[3].DTables[0]...)
			if i == 3 {
				fpsN6Split[i].DTables[0][0] ^= 0x77
			}
		}
		for i, r := range EvaluateCohort(fpsN6Split, nil, cfg) {
			if r.Status != StatusSuspicious {
				t.Fatalf("R3 N=6 50/50 split node %d expected Suspicious, got %+v", i, r)
			}
		}
	})

	t.Run("R5_RequireBaselineColdStart", func(t *testing.T) {
		// 3/5 nodes have identical inline patch (no AnomalyReasons), 2/5 clean, cold start (no F_ref, no prevCohort).
		cohort := makeCohortFingerprints(5, -1)
		for i := 0; i < 3; i++ {
			cohort[i].DTables[0] = append([]byte(nil), cohort[0].DTables[0]...)
			if i == 0 {
				cohort[i].DTables[0][0] ^= 0xAA
			}
		}

		// Without RequireBaselineColdStart: clean minority gets inverted to StatusCompromised.
		cfgNoGuard := testConfig()
		cfgNoGuard.RequireBaselineColdStart = false
		resNoGuard := EvaluateCohortWithHistory(cohort, nil, nil, cfgNoGuard)
		if resNoGuard[3].Status != StatusCompromised || resNoGuard[4].Status != StatusCompromised {
			t.Fatalf("expected minority inverted to StatusCompromised without R5 guard, got %+v", resNoGuard[3:5])
		}

		// With RequireBaselineColdStart: clean minority downgrades safely to StatusSuspicious.
		cfgGuard := testConfig()
		cfgGuard.RequireBaselineColdStart = true
		resGuard := EvaluateCohortWithHistory(cohort, nil, nil, cfgGuard)
		for i := 3; i < 5; i++ {
			if resGuard[i].Status != StatusSuspicious {
				t.Fatalf("expected R5 cold-start guard to downgrade minority node %d to StatusSuspicious, got %+v", i, resGuard[i])
			}
			if !strings.Contains(resGuard[i].Reason, "cold-start divergence") {
				t.Fatalf("expected cold-start reason on node %d, got %q", i, resGuard[i].Reason)
			}
		}

		// Node carrying signed AnomalyReasons MUST remain StatusCompromised even under RequireBaselineColdStart.
		cohortAnom := makeCohortFingerprints(5, 4)
		resAnom := EvaluateCohortWithHistory(cohortAnom, nil, nil, cfgGuard)
		if resAnom[4].Status != StatusCompromised {
			t.Fatalf("expected node with signed AnomalyReasons to stay StatusCompromised under R5 guard, got %+v", resAnom[4])
		}
	})

	t.Run("R6_SignedAutoloadExemptVsDKOM", func(t *testing.T) {
		cfg := testConfig()
		base := uint64(0xffffffff81000000)
		mkFP := func(name string, extra *fingerprint.ModuleRange) fingerprint.Fingerprint {
			mods := []fingerprint.ModuleRange{
				{ID: "overlay", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true},
			}
			evs := []fingerprint.KernelTelemetryEvent{
				{EventType: 1, Index: 78, PtrAddr: base + 0x3a4200},
				{EventType: 2, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0100000},
			}
			if extra != nil {
				mods = append(mods, *extra)
				evs = append(evs, fingerprint.KernelTelemetryEvent{EventType: 2, Index: 1, Name: extra.ID, PtrAddr: extra.Base})
			}
			lay := fingerprint.KernelLayout{
				BaseAddr: base, EndAddr: base + 0x1400000, StaticBase: base,
				ELFBuildID: "6.8.0-149", NodePool: "general", NodeName: name, Arch: "amd64",
				Modules: mods, Whitelist: map[string]struct{}{"overlay": {}},
				AllowSignedAutoload: true,
			}
			return fingerprint.BuildFingerprint(lay, evs, []float64{2.0, 1500.0, 15.0}, 1700000000000)
		}

		cohort := []fingerprint.Fingerprint{
			mkFP("w1", nil),
			mkFP("w2", nil),
			mkFP("w3", &fingerprint.ModuleRange{ID: "ip6_tables", Base: 0xffffffffc0200000, Size: 0x10000, Signed: true, InSysfs: true}),
			mkFP("w4", &fingerprint.ModuleRange{ID: "evil_unsigned", Base: 0xffffffffc0300000, Size: 0x10000, Signed: false, InSysfs: true}),
		}
		res := EvaluateCohort(cohort, nil, cfg)
		if res[0].Status != StatusOK || res[1].Status != StatusOK || res[2].Status != StatusOK {
			t.Fatalf("expected signed autoloaded node w3 and peers OK, got %+v", res[:3])
		}
		if res[3].Status != StatusCompromised {
			t.Fatalf("expected unsigned module w4 Compromised even with AllowSignedAutoload, got %+v", res[3])
		}
	})

	t.Run("R7_MaintenanceWindowLivepatch", func(t *testing.T) {
		clean := makeCohortFingerprints(5, -1)
		prev := make(map[string]fingerprint.Fingerprint, 5)
		for _, fp := range clean {
			prev[fp.NodeName] = fp
		}

		// All 5 nodes apply identical livepatch to HText (no AnomalyReasons).
		patched := makeCohortFingerprints(5, -1)
		for i := range patched {
			patched[i].HText[0][0] ^= 0x42
		}

		// Without MaintenanceActive -> massDrift flags all 5 StatusCompromised.
		cfgNoMaint := testConfig()
		resNoMaint := EvaluateCohortWithHistory(patched, prev, nil, cfgNoMaint)
		for i, r := range resNoMaint {
			if r.Status != StatusCompromised {
				t.Fatalf("expected drifted node %d Compromised without MaintenanceActive, got %+v", i, r)
			}
		}

		// With MaintenanceActive -> all 5 StatusOK with expected reason, qRatio=1.0, medDev=0.0.
		cfgMaint := testConfig()
		cfgMaint.MaintenanceActive = true
		resMaint := EvaluateCohortWithHistory(patched, prev, nil, cfgMaint)
		for i, r := range resMaint {
			if r.Status != StatusOK || r.QuorumRatio != 1.0 || r.MedianDeviation != 0.0 ||
				r.Reason != "legitimate static kernel update within declared maintenance window" {
				t.Fatalf("expected livepatched node %d StatusOK within maintenance window, got %+v", i, r)
			}
		}

		// Rolling update: 4/5 patched identically, 1/5 unchanged -> all 5 StatusOK.
		rolling := make([]fingerprint.Fingerprint, 5)
		copy(rolling, patched)
		rolling[4] = clean[4]
		resRolling := EvaluateCohortWithHistory(rolling, prev, nil, cfgMaint)
		for i, r := range resRolling {
			if r.Status != StatusOK {
				t.Fatalf("expected rolling update node %d StatusOK, got %+v", i, r)
			}
		}

		// Adversarial tamper during maintenance: 4/5 patched identically, 1/5 patched differently (rootkit).
		tampered := make([]fingerprint.Fingerprint, 5)
		copy(tampered, patched)
		tampered[4].HText[0] = append([]byte(nil), patched[4].HText[0]...)
		tampered[4].HText[0][0] ^= 0x99
		resTamper := EvaluateCohortWithHistory(tampered, prev, nil, cfgMaint)
		for i := 0; i < 4; i++ {
			if resTamper[i].Status != StatusOK {
				t.Fatalf("expected agreed updated majority node %d StatusOK, got %+v", i, resTamper[i])
			}
		}
		if resTamper[4].Status != StatusCompromised {
			t.Fatalf("expected rogue node 4 deviating from updated majority Compromised, got %+v", resTamper[4])
		}

		// Adversarial AnomalyReasons during maintenance: 4/5 patched identically, 1/5 has AnomalyReasons -> node 4 Compromised.
		anomMaint := make([]fingerprint.Fingerprint, 5)
		copy(anomMaint, patched)
		anomMaint[4].AnomalyReasons = []string{"sys_call_table[78]: pointer outside _stext"}
		resAnom := EvaluateCohortWithHistory(anomMaint, prev, nil, cfgMaint)
		for i := 0; i < 4; i++ {
			if resAnom[i].Status != StatusOK {
				t.Fatalf("expected clean updated majority node %d StatusOK, got %+v", i, resAnom[i])
			}
		}
		if resAnom[4].Status != StatusCompromised {
			t.Fatalf("expected anomalous node 4 Compromised during maintenance, got %+v", resAnom[4])
		}
	})

	t.Run("R9_IdleZeroEDynAllowedVsFrozenNonZeroRejected", func(t *testing.T) {
		cfg := testConfig()
		key := []byte("0123456789abcdef0123456789abcdef")
		fps := makeCohortFingerprints(1, -1)

		mkRep := func(edyn []float64, seq uint64) agent.SignedReport {
			fp := fps[0]
			fp.EDyn = edyn
			return agent.SignedReport{
				Fingerprint:      fp,
				MonotonicCounter: seq,
				HMACSignature:    agent.ComputeReportHMAC(fp, seq, key),
			}
		}

		idleRep := mkRep([]float64{0.0, 0.0, 0.0}, 5)
		idleState := &NodeState{
			HMACKey:     key,
			LastCounter: 4,
			DynHistory: [][]float64{
				{0.0, 0.0, 0.0},
				{0.0, 0.0, 0.0},
				{0.0, 0.0, 0.0},
				{0.0, 0.0, 0.0},
			},
		}
		if !ValidateReportIntegrity(idleRep, idleRep.Fingerprint.TimestampMs+10, idleRep.Fingerprint.TimestampMs, idleState, cfg) {
			t.Fatal("R9: sustained all-zero idle EDyn=[0,0,0] across 4+ cycles must pass ValidateReportIntegrity")
		}

		frozenConstRep := mkRep([]float64{5.0, 5.0, 5.0, 5.0}, 5)
		frozenConstState := &NodeState{
			HMACKey:     key,
			LastCounter: 4,
			DynHistory: [][]float64{
				{5.0, 5.0, 5.0, 5.0},
				{5.0, 5.0, 5.0, 5.0},
				{5.0, 5.0, 5.0, 5.0},
			},
		}
		if ValidateReportIntegrity(frozenConstRep, frozenConstRep.Fingerprint.TimestampMs+10, frozenConstRep.Fingerprint.TimestampMs, frozenConstState, cfg) {
			t.Fatal("R9: frozen non-zero [5,5,5,5] must still fail ValidateReportIntegrity")
		}

		frozenDistinctRep := mkRep([]float64{0.0, 100.0, 5.0}, 5)
		frozenDistinctState := &NodeState{
			HMACKey:     key,
			LastCounter: 4,
			DynHistory: [][]float64{
				{0.0, 100.0, 5.0},
				{0.0, 100.0, 5.0},
				{0.0, 100.0, 5.0},
			},
		}
		if ValidateReportIntegrity(frozenDistinctRep, frozenDistinctRep.Fingerprint.TimestampMs+10, frozenDistinctRep.Fingerprint.TimestampMs, frozenDistinctState, cfg) {
			t.Fatal("R9: frozen non-zero [0,100,5] must still fail ValidateReportIntegrity")
		}
	})

	t.Run("R10_GSDisp32TamperTriggersQuorumDetection", func(t *testing.T) {
		cfg := testConfig()
		mkNode := func(name string, base uint64, tamper bool) fingerprint.Fingerprint {
			var p [32]byte
			copy(p[26:], []byte{0x65, 0x8b, 0x05, 0xab, 0xa2, 0x70})
			delta := uint32(base - 0xffffffff8e800000)
			// Adjust runtime disp32 by -delta so all clean KASLR boots normalize identically.
			raw := uint32(0x70a2ab) - delta
			p[29] = byte(raw)
			p[30] = byte(raw >> 8)
			p[31] = byte(raw >> 16)
			if tamper {
				p[30] ^= 0x01
			}
			lay := fingerprint.KernelLayout{
				BaseAddr: base, EndAddr: base + 0x1400000, StaticBase: 0xffffffff81000000,
				ELFBuildID: "6.8.0-149", NodePool: "general", NodeName: name, Arch: "amd64",
			}
			return fingerprint.BuildFingerprint(lay, []fingerprint.KernelTelemetryEvent{
				{EventType: 1, Index: 309, PtrAddr: base + 0x12a080, Prologue: p},
			}, []float64{2.0, 1500.0, 15.0}, 1700000000000)
		}
		cohort := []fingerprint.Fingerprint{
			mkNode("w1", 0xffffffff8e800000, false),
			mkNode("w2", 0xffffffffb1c00000, false),
			mkNode("w3", 0xffffffff95000000, true),
		}
		res := EvaluateCohort(cohort, nil, cfg)
		if res[0].Status != StatusOK || res[1].Status != StatusOK || res[2].Status != StatusCompromised {
			t.Fatalf("R10: expected disp32 tamper on w3 caught by quorum, got %+v", res)
		}
	})

	t.Run("AblationModes_LocalOnly_vs_QuorumOnly_vs_Full", func(t *testing.T) {
		// 1. Inline patch without AnomalyReasons (Suterusu): local-only misses it, quorum-only & full catch it.
		inlineCohort := make([]fingerprint.Fingerprint, 3)
		for i := 0; i < 3; i++ {
			rk := ""
			if i == 2 {
				rk = "Suterusu"
			}
			inlineCohort[i] = buildScenarioFingerprint(fmt.Sprintf("worker-%02d", i+1), "6.8.0-149-buildA",
				0xffffffff81000000+uint64(i)*0x200000, rk, false, nil, 0, 0.01)
		}
		cfgLocal := testConfig()
		cfgLocal.EvalMode = EvalModeLocalOnly
		resLocal := EvaluateCohort(inlineCohort, nil, cfgLocal)
		if resLocal[2].Status != StatusOK {
			t.Fatalf("EvalModeLocalOnly should miss Suterusu inline patch without AnomalyReasons, got %+v", resLocal[2])
		}

		cfgQuorum := testConfig()
		cfgQuorum.EvalMode = EvalModeQuorumOnly
		resQuorum := EvaluateCohort(inlineCohort, nil, cfgQuorum)
		if resQuorum[2].Status != StatusCompromised {
			t.Fatalf("EvalModeQuorumOnly should catch Suterusu inline patch via quorum, got %+v", resQuorum[2])
		}

		cfgFull := testConfig()
		cfgFull.EvalMode = EvalModeFull
		resFull := EvaluateCohort(inlineCohort, nil, cfgFull)
		if resFull[2].Status != StatusCompromised {
			t.Fatalf("EvalModeFull should catch Suterusu inline patch, got %+v", resFull[2])
		}

		// 2. Synchronous cold-start compromise with identical digests + AnomalyReasons across all nodes:
		//    quorum-only ignores AnomalyReasons and reports StatusOK; local-only & full catch all Compromised.
		allAnom := make([]fingerprint.Fingerprint, 3)
		for i := 0; i < 3; i++ {
			allAnom[i] = makeCohortFingerprints(3, 0)[0]
			allAnom[i].NodeName = fmt.Sprintf("worker-%02d", i+1)
		}
		resQAnom := EvaluateCohort(allAnom, nil, cfgQuorum)
		for i, r := range resQAnom {
			if r.Status != StatusOK {
				t.Fatalf("EvalModeQuorumOnly should ignore AnomalyReasons on synchronous consensus node %d, got %+v", i, r)
			}
		}
		resLAnom := EvaluateCohort(allAnom, nil, cfgLocal)
		for i, r := range resLAnom {
			if r.Status != StatusCompromised || r.Deviation != cfgLocal.ThetaDelta || r.QuorumRatio != 0.0 {
				t.Fatalf("EvalModeLocalOnly should flag node %d Compromised with Deviation=ThetaDelta and Q=0, got %+v", i, r)
			}
		}
		resFAnom := EvaluateCohort(allAnom, nil, cfgFull)
		for i, r := range resFAnom {
			if r.Status != StatusCompromised {
				t.Fatalf("EvalModeFull should flag node %d Compromised, got %+v", i, r)
			}
		}

		// Empty EvalMode behaves identically to EvalModeFull.
		cfgEmpty := testConfig()
		resEmpty := EvaluateCohort(allAnom, nil, cfgEmpty)
		for i, r := range resEmpty {
			if r.Status != StatusCompromised {
				t.Fatalf("empty EvalMode should behave as EvalModeFull for node %d, got %+v", i, r)
			}
		}
	})
}

func TestR7_MaintenanceWindowWithFRef(t *testing.T) {
	// N=5 with registered F_ref and MaintenanceActive=true:
	// 1) Agreed clean livepatch across all 5 nodes -> all StatusOK (not overridden by stale F_ref).
	cfg := testConfig()
	cfg.MaintenanceActive = true

	oldCohort := makeCohortFingerprints(5, -1)
	ref := oldCohort[0]

	updatedCohort := makeCohortFingerprints(5, -1)
	for i := range updatedCohort {
		updatedCohort[i].HText[0][0] ^= 0x55
	}
	resAllUpdated := EvaluateCohortWithHistory(updatedCohort, nil, &ref, cfg)
	for i, r := range resAllUpdated {
		if r.Status != StatusOK || r.MedianDeviation != 0.0 || r.QuorumRatio != 1.0 {
			t.Fatalf("N=5 R7+F_ref: expected updated clean node %d StatusOK(medDev=0,q=1), got %+v", i, r)
		}
	}

	// 2) 4 nodes livepatched cleanly, 1 node has a rootkit during maintenance -> 4 StatusOK, 1 StatusCompromised.
	mixedCohort := makeCohortFingerprints(5, 4) // worker-05 has rootkit
	for i := 0; i < 4; i++ {
		mixedCohort[i].HText[0][0] ^= 0x55
	}
	resMixed := EvaluateCohortWithHistory(mixedCohort, nil, &ref, cfg)
	for i := 0; i < 4; i++ {
		if resMixed[i].Status != StatusOK {
			t.Fatalf("N=5 R7+F_ref mixed: expected clean updated node %d StatusOK, got %+v", i, resMixed[i])
		}
	}
	if resMixed[4].Status != StatusCompromised {
		t.Fatalf("N=5 R7+F_ref mixed: expected rootkit node 4 StatusCompromised, got %+v", resMixed[4])
	}

	// 3) N=5 with MaintenanceActive=true, F_ref registered, and ONLY 1 node has a rootkit (no livepatch) -> StatusCompromised.
	loneRootkit := makeCohortFingerprints(5, 2)
	resLone := EvaluateCohortWithHistory(loneRootkit, nil, &ref, cfg)
	if resLone[2].Status != StatusCompromised {
		t.Fatalf("N=5 R7+F_ref lone rootkit: expected node 2 StatusCompromised, got %+v", resLone[2])
	}

	// 4) N=2 with registered F_ref and MaintenanceActive=true:
	//    both nodes cleanly livepatched together -> both StatusOK;
	//    one node rootkitted -> StatusCompromised.
	pairUpdated := makeCohortFingerprints(2, -1)
	pairUpdated[0].HText[0][0] ^= 0x55
	pairUpdated[1].HText[0][0] ^= 0x55
	resPairOK := EvaluateCohortWithHistory(pairUpdated, nil, &ref, cfg)
	for i, r := range resPairOK {
		if r.Status != StatusOK || r.MedianDeviation != 0.0 || r.QuorumRatio != 1.0 {
			t.Fatalf("N=2 R7+F_ref: expected updated clean node %d StatusOK(dev=0,q=1), got %+v", i, r)
		}
	}

	pairRootkit := makeCohortFingerprints(2, 1)
	pairRootkit[0].HText[0][0] ^= 0x55
	resPairBad := EvaluateCohortWithHistory(pairRootkit, nil, &ref, cfg)
	if resPairBad[0].Status != StatusCompromised || resPairBad[1].Status != StatusCompromised {
		t.Fatalf("N=2 R7+F_ref divergent: expected both StatusCompromised against stale F_ref, got %+v", resPairBad)
	}
}

func TestIsRestartedSession(t *testing.T) {
	cfg := testConfig()
	baseFP := makeCohortFingerprints(1, -1)[0]
	baseFP.TimestampMs = 100_000
	st := &NodeState{
		LastCounter: 10,
		LastReport:  &baseFP,
	}

	// Nil state or nil LastReport -> false
	if IsRestartedSession(agent.SignedReport{MonotonicCounter: 1}, nil, cfg) {
		t.Fatal("expected false for nil state")
	}
	if IsRestartedSession(agent.SignedReport{MonotonicCounter: 1}, &NodeState{LastCounter: 10}, cfg) {
		t.Fatal("expected false for nil LastReport")
	}

	// Clean restart: seq=1 with strictly advancing timestamp -> true
	cleanRestart := agent.SignedReport{
		MonotonicCounter: 1,
		Fingerprint:      baseFP,
	}
	cleanRestart.Fingerprint.TimestampMs = 100_001
	if !IsRestartedSession(cleanRestart, st, cfg) {
		t.Fatal("expected true for clean restart seq=1 with advancing timestamp")
	}

	// Dropped seq=1 (seq=2..16) during MaintenanceActive with TimestampMs > LastReport + 2*MaxJitterMs -> true
	maintCfg := cfg
	maintCfg.MaintenanceActive = true
	droppedSeq1 := agent.SignedReport{
		MonotonicCounter: 2,
		Fingerprint:      baseFP,
	}
	droppedSeq1.Fingerprint.TimestampMs = 100_000 + 2*cfg.MaxJitterMs + 1
	if !IsRestartedSession(droppedSeq1, st, maintCfg) {
		t.Fatal("expected true for dropped seq=1 (seq=2) during MaintenanceActive beyond 2*MaxJitterMs")
	}

	// Dropped seq=1 (seq=16) with IntegrityFailed=true -> true
	failedSt := &NodeState{
		LastCounter:     10,
		LastReport:      &baseFP,
		IntegrityFailed: true,
	}
	droppedSeq16 := droppedSeq1
	droppedSeq16.MonotonicCounter = 16
	if !IsRestartedSession(droppedSeq16, failedSt, cfg) {
		t.Fatal("expected true for seq=16 when IntegrityFailed=true beyond 2*MaxJitterMs")
	}

	// Replay attack: seq=2 without MaintenanceActive and without IntegrityFailed -> false
	if IsRestartedSession(droppedSeq1, st, cfg) {
		t.Fatal("expected false for seq=2 when MaintenanceActive=false and IntegrityFailed=false")
	}

	// Replay jitter window: seq=2 within <= 2*MaxJitterMs even with MaintenanceActive -> false
	withinJitter := droppedSeq1
	withinJitter.Fingerprint.TimestampMs = 100_000 + 1700
	if IsRestartedSession(withinJitter, st, maintCfg) {
		t.Fatal("expected false for seq=2 within 2*MaxJitterMs replay window")
	}
	if IsRestartedSession(withinJitter, failedSt, cfg) {
		t.Fatal("expected false for seq=2 within 2*MaxJitterMs even when IntegrityFailed=true")
	}

	// Counter > 16 -> false
	tooHigh := droppedSeq1
	tooHigh.MonotonicCounter = 17
	if IsRestartedSession(tooHigh, maintCfgState(st), maintCfg) {
		t.Fatal("expected false for counter > 16")
	}
}

func maintCfgState(st *NodeState) *NodeState {
	c := *st
	return &c
}

func TestR5_PartialPrevCohortColdStart(t *testing.T) {
	cfg := testConfig()
	cfg.RequireBaselineColdStart = true

	// Case 1: 3 infected nodes joined first and entered prevCohort, then 2 clean nodes join (N=5).
	// Clean minority (nodes 3, 4) have !hasNodePrev, len(prevCohort)=3 < 5, agree=1 >= 1 -> StatusSuspicious (not inverted).
	cohort := makeCohortFingerprints(5, -1)
	for i := 0; i < 3; i++ {
		cohort[i].HText[0][0] ^= 0xaa
	}
	prevInfected := map[string]fingerprint.Fingerprint{
		cohort[0].NodeName: cohort[0],
		cohort[1].NodeName: cohort[1],
		cohort[2].NodeName: cohort[2],
	}
	res1 := EvaluateCohortWithHistory(cohort, prevInfected, nil, cfg)
	for _, idx := range []int{3, 4} {
		if res1[idx].Status != StatusSuspicious {
			t.Fatalf("expected clean minority node %d StatusSuspicious under R5 partial prevCohort, got %+v", idx, res1[idx])
		}
	}

	// Case 2: Ablation B — 4 clean nodes in prevCohort, 1 infected node joins (N=5).
	// Infected node has agree == 0 -> coldStartUnverified == false -> StatusCompromised.
	cohortAbl := makeCohortFingerprints(5, 4)
	prevClean := map[string]fingerprint.Fingerprint{
		cohortAbl[0].NodeName: cohortAbl[0],
		cohortAbl[1].NodeName: cohortAbl[1],
		cohortAbl[2].NodeName: cohortAbl[2],
		cohortAbl[3].NodeName: cohortAbl[3],
	}
	res2 := EvaluateCohortWithHistory(cohortAbl, prevClean, nil, cfg)
	if res2[4].Status != StatusCompromised {
		t.Fatalf("expected lone infected node 4 StatusCompromised against 4 clean prevCohort, got %+v", res2[4])
	}
}

func TestR7_RollingUpdateEarlyPhases(t *testing.T) {
	cfg := testConfig()
	cfg.MaintenanceActive = true

	base := makeCohortFingerprints(5, -1)
	ref := base[0]
	prev := make(map[string]fingerprint.Fingerprint, 5)
	for _, fp := range base {
		prev[fp.NodeName] = fp
	}

	// 1) N=5 with 1/5 cleanly updated (with F_ref and with prevCohort) -> updated=StatusSuspicious(ReasonRollingUpdateInProgress), rest=StatusOK.
	wave1 := makeCohortFingerprints(5, -1)
	wave1[0].HText[0][0] ^= 0x55
	for _, useRef := range []*fingerprint.Fingerprint{&ref, nil} {
		res := EvaluateCohortWithHistory(wave1, prev, useRef, cfg)
		if res[0].Status != StatusSuspicious || res[0].Reason != ReasonRollingUpdateInProgress {
			t.Fatalf("1/5 rolling update (ref=%v): expected node 0 StatusSuspicious(%q), got %+v", useRef != nil, ReasonRollingUpdateInProgress, res[0])
		}
		for i := 1; i < 5; i++ {
			if res[i].Status != StatusOK {
				t.Fatalf("1/5 rolling update (ref=%v): expected unchanged node %d StatusOK, got %+v", useRef != nil, i, res[i])
			}
		}
	}

	// 2) N=5 with 2/5 cleanly updated -> both updated=StatusSuspicious(ReasonRollingUpdateInProgress), rest=StatusOK.
	wave2 := makeCohortFingerprints(5, -1)
	wave2[0].HText[0][0] ^= 0x55
	wave2[1].HText[0][0] ^= 0x55
	for _, useRef := range []*fingerprint.Fingerprint{&ref, nil} {
		res := EvaluateCohortWithHistory(wave2, prev, useRef, cfg)
		for i := 0; i < 2; i++ {
			if res[i].Status != StatusSuspicious || res[i].Reason != ReasonRollingUpdateInProgress {
				t.Fatalf("2/5 rolling update (ref=%v): expected node %d StatusSuspicious(%q), got %+v", useRef != nil, i, ReasonRollingUpdateInProgress, res[i])
			}
		}
		for i := 2; i < 5; i++ {
			if res[i].Status != StatusOK {
				t.Fatalf("2/5 rolling update (ref=%v): expected unchanged node %d StatusOK, got %+v", useRef != nil, i, res[i])
			}
		}
	}

	// 3) N=5 with 2 drifted nodes having DIFFERENT digests (livepatch + inline rootkit without AnomalyReasons) -> StatusCompromised.
	divergent := makeCohortFingerprints(5, -1)
	divergent[0].HText[0][0] ^= 0x55
	divergent[1].HText[0][0] ^= 0xaa
	resDiv := EvaluateCohortWithHistory(divergent, prev, &ref, cfg)
	for i := 0; i < 2; i++ {
		if resDiv[i].Status != StatusCompromised {
			t.Fatalf("divergent rogue patch during maintenance: expected node %d StatusCompromised, got %+v", i, resDiv[i])
		}
	}

	// 4) N=2 with 1/2 cleanly updated (both with F_ref and with prevCohort) -> [StatusSuspicious, StatusOK].
	pairBase := makeCohortFingerprints(2, -1)
	pairPrev := map[string]fingerprint.Fingerprint{
		pairBase[0].NodeName: pairBase[0],
		pairBase[1].NodeName: pairBase[1],
	}
	pair := makeCohortFingerprints(2, -1)
	pair[0].HText[0][0] ^= 0x55
	for _, useRef := range []*fingerprint.Fingerprint{&ref, nil} {
		resPair := EvaluateCohortWithHistory(pair, pairPrev, useRef, cfg)
		if resPair[0].Status != StatusSuspicious || resPair[0].Reason != ReasonRollingUpdateInProgress {
			t.Fatalf("N=2 1/2 rolling update (ref=%v): expected node 0 StatusSuspicious(%q), got %+v", useRef != nil, ReasonRollingUpdateInProgress, resPair[0])
		}
		if resPair[1].Status != StatusOK {
			t.Fatalf("N=2 1/2 rolling update (ref=%v): expected node 1 StatusOK, got %+v", useRef != nil, resPair[1])
		}
	}

	// 5) N=1 with F_ref and clean update -> StatusSuspicious(ReasonRollingUpdateInProgress).
	single := makeCohortFingerprints(1, -1)
	single[0].HText[0][0] ^= 0x55
	resSingle := EvaluateCohortWithHistory(single, nil, &ref, cfg)
	if resSingle[0].Status != StatusSuspicious || resSingle[0].Reason != ReasonRollingUpdateInProgress {
		t.Fatalf("N=1 rolling update with F_ref: expected StatusSuspicious(%q), got %+v", ReasonRollingUpdateInProgress, resSingle[0])
	}

	// 6) N=4 with 2/4 clean livepatch (both with F_ref and with prevCohort) -> 2 StatusSuspicious + 2 StatusOK.
	n4Base := makeCohortFingerprints(4, -1)
	n4Ref := n4Base[0]
	n4Prev := make(map[string]fingerprint.Fingerprint, 4)
	for _, fp := range n4Base {
		n4Prev[fp.NodeName] = fp
	}
	n4Wave2 := makeCohortFingerprints(4, -1)
	n4Wave2[0].HText[0][0] ^= 0x55
	n4Wave2[1].HText[0][0] ^= 0x55
	for _, useRef := range []*fingerprint.Fingerprint{&n4Ref, nil} {
		resN4 := EvaluateCohortWithHistory(n4Wave2, n4Prev, useRef, cfg)
		for i := 0; i < 2; i++ {
			if resN4[i].Status != StatusSuspicious || resN4[i].Reason != ReasonRollingUpdateInProgress {
				t.Fatalf("N=4 2/4 rolling update (ref=%v): expected node %d StatusSuspicious(%q), got %+v", useRef != nil, i, ReasonRollingUpdateInProgress, resN4[i])
			}
		}
		for i := 2; i < 4; i++ {
			if resN4[i].Status != StatusOK {
				t.Fatalf("N=4 2/4 rolling update (ref=%v): expected unchanged node %d StatusOK, got %+v", useRef != nil, i, resN4[i])
			}
		}
	}

	// 7) N=4 with 2/4 divergent drift (livepatch + inline rootkit without AnomalyReasons) -> 2 StatusCompromised + 2 StatusOK.
	n4Div := makeCohortFingerprints(4, -1)
	n4Div[0].HText[0][0] ^= 0x55
	n4Div[1].HText[0][0] ^= 0xaa
	resN4Div := EvaluateCohortWithHistory(n4Div, n4Prev, &n4Ref, cfg)
	for i := 0; i < 2; i++ {
		if resN4Div[i].Status != StatusCompromised {
			t.Fatalf("N=4 divergent drift: expected node %d StatusCompromised, got %+v", i, resN4Div[i])
		}
	}
	for i := 2; i < 4; i++ {
		if resN4Div[i].Status != StatusOK {
			t.Fatalf("N=4 divergent drift: expected unchanged node %d StatusOK, got %+v", i, resN4Div[i])
		}
	}

	// 8) N=4 with 3/4 clean livepatch -> all 4 StatusOK.
	n4Wave3 := makeCohortFingerprints(4, -1)
	for i := 0; i < 3; i++ {
		n4Wave3[i].HText[0][0] ^= 0x55
	}
	resN4Wave3 := EvaluateCohortWithHistory(n4Wave3, n4Prev, &n4Ref, cfg)
	for i := 0; i < 4; i++ {
		if resN4Wave3[i].Status != StatusOK {
			t.Fatalf("N=4 3/4 rolling update: expected node %d StatusOK, got %+v", i, resN4Wave3[i])
		}
	}

	// 9) N=6 with 3/6 clean livepatch (both with F_ref and with prevCohort) -> 3 StatusSuspicious + 3 StatusOK.
	n6Base := makeCohortFingerprints(6, -1)
	n6Ref := n6Base[0]
	n6Prev := make(map[string]fingerprint.Fingerprint, 6)
	for _, fp := range n6Base {
		n6Prev[fp.NodeName] = fp
	}
	n6Wave3 := makeCohortFingerprints(6, -1)
	for i := 0; i < 3; i++ {
		n6Wave3[i].HText[0][0] ^= 0x55
	}
	for _, useRef := range []*fingerprint.Fingerprint{&n6Ref, nil} {
		resN6 := EvaluateCohortWithHistory(n6Wave3, n6Prev, useRef, cfg)
		for i := 0; i < 3; i++ {
			if resN6[i].Status != StatusSuspicious || resN6[i].Reason != ReasonRollingUpdateInProgress {
				t.Fatalf("N=6 3/6 rolling update (ref=%v): expected node %d StatusSuspicious(%q), got %+v", useRef != nil, i, ReasonRollingUpdateInProgress, resN6[i])
			}
		}
		for i := 3; i < 6; i++ {
			if resN6[i].Status != StatusOK {
				t.Fatalf("N=6 3/6 rolling update (ref=%v): expected unchanged node %d StatusOK, got %+v", useRef != nil, i, resN6[i])
			}
		}
	}
}

func TestR7_MaintenanceTargetBaselineRejectsInlineTamper(t *testing.T) {
	base5 := makeCohortFingerprints(5, -1)
	ref := base5[0]
	target := base5[0]
	target.HText = append([][]byte(nil), base5[0].HText...)
	target.HText[0] = append([]byte(nil), base5[0].HText[0]...)
	target.HText[0][0] ^= 0x55

	cfg := testConfig()
	cfg.MaintenanceActive = true
	cfg.MaintenanceTarget = &target

	// 1) N=1: target match -> StatusOK; F_ref unchanged -> StatusOK; rogue inline patch -> StatusCompromised.
	n1Match := makeCohortFingerprints(1, -1)
	n1Match[0].HText[0][0] ^= 0x55
	resN1Match := EvaluateCohortWithHistory(n1Match, nil, &ref, cfg)
	if resN1Match[0].Status != StatusOK || resN1Match[0].QuorumRatio != 1.0 {
		t.Fatalf("N=1 matching target_baseline: expected StatusOK, got %+v", resN1Match[0])
	}

	n1Unchanged := makeCohortFingerprints(1, -1)
	resN1Unchanged := EvaluateCohortWithHistory(n1Unchanged, nil, &ref, cfg)
	if resN1Unchanged[0].Status != StatusOK {
		t.Fatalf("N=1 unchanged F_ref: expected StatusOK, got %+v", resN1Unchanged[0])
	}

	n1Rogue := makeCohortFingerprints(1, -1)
	n1Rogue[0].HText[0][0] ^= 0xaa
	resN1Rogue := EvaluateCohortWithHistory(n1Rogue, nil, &ref, cfg)
	if resN1Rogue[0].Status != StatusCompromised || len(resN1Rogue[0].AnomalousComponents) == 0 {
		t.Fatalf("N=1 rogue inline patch: expected StatusCompromised with AnomalousComponents, got %+v", resN1Rogue[0])
	}

	// 2) N=2: 1 matching target + 1 unchanged -> both StatusOK; 1 matching + 1 rogue -> [StatusOK, StatusCompromised].
	n2Base := makeCohortFingerprints(2, -1)
	n2Prev := map[string]fingerprint.Fingerprint{
		n2Base[0].NodeName: n2Base[0],
		n2Base[1].NodeName: n2Base[1],
	}
	n2Clean := makeCohortFingerprints(2, -1)
	n2Clean[0].HText[0][0] ^= 0x55
	resN2Clean := EvaluateCohortWithHistory(n2Clean, n2Prev, nil, cfg)
	if resN2Clean[0].Status != StatusOK || resN2Clean[1].Status != StatusOK {
		t.Fatalf("N=2 clean rolling update with target_baseline: expected both StatusOK, got %+v", resN2Clean)
	}

	n2Rogue := makeCohortFingerprints(2, -1)
	n2Rogue[0].HText[0][0] ^= 0x55
	n2Rogue[1].HText[0][0] ^= 0xaa
	resN2Rogue := EvaluateCohortWithHistory(n2Rogue, n2Prev, nil, cfg)
	if resN2Rogue[0].Status != StatusOK || resN2Rogue[1].Status != StatusCompromised {
		t.Fatalf("N=2 rogue inline patch with target_baseline: expected [OK, COMPROMISED], got %+v", resN2Rogue)
	}

	// 3) N=5: 1/5 matching target -> all OK; 1/5 rogue inline patch without AnomalyReasons -> node 0 COMPROMISED;
	//    1/5 matching target + AnomalyReasons -> node 0 COMPROMISED.
	prev5 := make(map[string]fingerprint.Fingerprint, 5)
	for _, fp := range base5 {
		prev5[fp.NodeName] = fp
	}
	wave5Clean := makeCohortFingerprints(5, -1)
	wave5Clean[0].HText[0][0] ^= 0x55
	resN5Clean := EvaluateCohortWithHistory(wave5Clean, prev5, &ref, cfg)
	for i := 0; i < 5; i++ {
		if resN5Clean[i].Status != StatusOK {
			t.Fatalf("N=5 clean rolling update with target_baseline: expected node %d StatusOK, got %+v", i, resN5Clean[i])
		}
	}

	wave5Rogue := makeCohortFingerprints(5, -1)
	wave5Rogue[0].HText[0][0] ^= 0xaa
	resN5Rogue := EvaluateCohortWithHistory(wave5Rogue, prev5, nil, cfg)
	if resN5Rogue[0].Status != StatusCompromised || resN5Rogue[0].QuorumRatio != 0.0 {
		t.Fatalf("N=5 rogue inline patch without AnomalyReasons: expected node 0 StatusCompromised, got %+v", resN5Rogue[0])
	}
	for i := 1; i < 5; i++ {
		if resN5Rogue[i].Status != StatusOK {
			t.Fatalf("N=5 rogue inline patch: expected unchanged node %d StatusOK, got %+v", i, resN5Rogue[i])
		}
	}

	wave5Anom := makeCohortFingerprints(5, -1)
	wave5Anom[0].HText[0][0] ^= 0x55
	wave5Anom[0].AnomalyReasons = []string{"ebpf_kprobe_hook"}
	resN5Anom := EvaluateCohortWithHistory(wave5Anom, prev5, &ref, cfg)
	if resN5Anom[0].Status != StatusCompromised {
		t.Fatalf("N=5 matching target_baseline with AnomalyReasons: expected StatusCompromised, got %+v", resN5Anom[0])
	}
}

type sensitivityCase struct {
	name             string
	epsilon          float64
	thetaDelta       float64
	expectCleanOK    bool // clean node under peak load EDyn=[800, 80000, 99] -> StatusOK
	expectPVFS1Alert bool // single mutation of smallest plane PVFS[1] (w=0.15) -> StatusCompromised
}

func TestParameterSensitivitySweepAndMajorityVoteComparison(t *testing.T) {
	cases := []sensitivityCase{
		{name: "too_tight_eps_0.03", epsilon: 0.03, thetaDelta: 0.15, expectCleanOK: false, expectPVFS1Alert: true},
		{name: "baseline_eps_0.08_theta_0.15", epsilon: 0.08, thetaDelta: 0.15, expectCleanOK: true, expectPVFS1Alert: true},
		{name: "too_wide_eps_0.15", epsilon: 0.15, thetaDelta: 0.15, expectCleanOK: true, expectPVFS1Alert: false},
		{name: "too_high_theta_0.20", epsilon: 0.08, thetaDelta: 0.20, expectCleanOK: true, expectPVFS1Alert: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Epsilon = tc.epsilon
			cfg.ThetaDelta = tc.thetaDelta

			// 1. Clean node under peak behavioral load EDyn=[800, 80000, 99]
			peakCohort := makeCohortFingerprints(5, -1)
			for i := range peakCohort {
				peakCohort[i].EDyn = []float64{2.0, 1500.0, 15.0}
			}
			peakCohort[0].EDyn = []float64{800.0, 80000.0, 99.0}
			resPeak := EvaluateCohort(peakCohort, nil, cfg)
			gotCleanOK := resPeak[0].Status == StatusOK
			if gotCleanOK != tc.expectCleanOK {
				t.Fatalf("%s peak load: got Status=%d (cleanOK=%v), want cleanOK=%v (medDev=%.4f q=%.2f)",
					tc.name, resPeak[0].Status, gotCleanOK, tc.expectCleanOK, resPeak[0].MedianDeviation, resPeak[0].QuorumRatio)
			}

			// 2. Single mutation of smallest static plane PVFS[1] (w=0.15)
			pvfsCohort := makeCohortFingerprints(5, -1)
			for i := range pvfsCohort {
				pvfsCohort[i].EDyn = []float64{2.0, 1500.0, 15.0}
			}
			pvfsCohort[0].PVFS[1][0] ^= 0x55
			resPVFS := EvaluateCohort(pvfsCohort, nil, cfg)
			gotPVFSAlert := resPVFS[0].Status == StatusCompromised
			if gotPVFSAlert != tc.expectPVFS1Alert {
				t.Fatalf("%s PVFS[1] mutation: got Status=%d (alert=%v), want alert=%v (medDev=%.4f q=%.2f)",
					tc.name, resPVFS[0].Status, gotPVFSAlert, tc.expectPVFS1Alert, resPVFS[0].MedianDeviation, resPVFS[0].QuorumRatio)
			}
		})
	}

	t.Run("WeightedSeverityRanking_vs_UnweightedMajorityVote", func(t *testing.T) {
		base := makeCohortFingerprints(5, -1)
		for i := range base {
			base[i].EDyn = []float64{2.0, 1500.0, 15.0}
		}

		// Unweighted 4-plane voting (0.25 each): HText and PVFS[1] produce identical deviation 0.25.
		unweightedCfg := testConfig()
		unweightedCfg.StaticWeights = []float64{0.25, 0.25, 0.25, 0.25}

		htextMut := append([]fingerprint.Fingerprint(nil), base...)
		htextMut[0].HText = append([][]byte(nil), base[0].HText...)
		htextMut[0].HText[0] = append([]byte(nil), base[0].HText[0]...)
		htextMut[0].HText[0][0] ^= 0x55

		pvfs1Mut := append([]fingerprint.Fingerprint(nil), base...)
		pvfs1Mut[0].PVFS = append([][]byte(nil), base[0].PVFS...)
		pvfs1Mut[0].PVFS[1] = append([]byte(nil), base[0].PVFS[1]...)
		pvfs1Mut[0].PVFS[1][0] ^= 0x55

		dUnwHText := EvaluateCohort(htextMut, nil, unweightedCfg)[0].MedianDeviation
		dUnwPVFS1 := EvaluateCohort(pvfs1Mut, nil, unweightedCfg)[0].MedianDeviation
		if math.Abs(dUnwHText-dUnwPVFS1) > 1e-9 {
			t.Fatalf("expected unweighted plane voting to tie HText (%.4f) and PVFS[1] (%.4f)", dUnwHText, dUnwPVFS1)
		}

		// Weighted metric (3.5) strictly ranks risk: PVFS[1] (0.15) < PVFS[0] (0.20) < DTables (0.30) < HText (0.35) < Diamorphine (0.65).
		wCfg := testConfig()
		pvfs0Mut := append([]fingerprint.Fingerprint(nil), base...)
		pvfs0Mut[0].PVFS = append([][]byte(nil), base[0].PVFS...)
		pvfs0Mut[0].PVFS[0] = append([]byte(nil), base[0].PVFS[0]...)
		pvfs0Mut[0].PVFS[0][0] ^= 0x55

		dtablesMut := append([]fingerprint.Fingerprint(nil), base...)
		dtablesMut[0].DTables = append([][]byte(nil), base[0].DTables...)
		dtablesMut[0].DTables[0] = append([]byte(nil), base[0].DTables[0]...)
		dtablesMut[0].DTables[0][0] ^= 0x55

		diamMut := append([]fingerprint.Fingerprint(nil), htextMut...)
		diamMut[0].DTables = append([][]byte(nil), base[0].DTables...)
		diamMut[0].DTables[0] = append([]byte(nil), base[0].DTables[0]...)
		diamMut[0].DTables[0][0] ^= 0x55

		dPVFS1 := EvaluateCohort(pvfs1Mut, nil, wCfg)[0].MedianDeviation
		dPVFS0 := EvaluateCohort(pvfs0Mut, nil, wCfg)[0].MedianDeviation
		dDTables := EvaluateCohort(dtablesMut, nil, wCfg)[0].MedianDeviation
		dHText := EvaluateCohort(htextMut, nil, wCfg)[0].MedianDeviation
		dDiam := EvaluateCohort(diamMut, nil, wCfg)[0].MedianDeviation

		if !(dPVFS1 < dPVFS0 && dPVFS0 < dDTables && dDTables < dHText && dHText < dDiam) {
			t.Fatalf("expected strict monotonic severity ranking PVFS1(%.2f) < PVFS0(%.2f) < DTables(%.2f) < HText(%.2f) < Diamorphine(%.2f)",
				dPVFS1, dPVFS0, dDTables, dHText, dDiam)
		}
	})
}
