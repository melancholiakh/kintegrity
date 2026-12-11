// Package verifier implements the central inter-node quorum comparison engine,
// report authenticity validation V_i(t), and edge-case cohort escalation rules.
package verifier

import (
	"bytes"
	"crypto/hmac"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/melancholiakh/kintegrity/internal/agent"
	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

// DecisionStatus encodes D(u_i, t) per Eq. (3.8).
type DecisionStatus int

const (
	StatusOK          DecisionStatus = 0 // Normal state
	StatusCompromised DecisionStatus = 1 // Confirmed node compromise
	StatusSuspicious  DecisionStatus = 2 // Suspicious / escalation
)

// EvalMode selects the evaluation strategy for cohort verification and ablation studies.
type EvalMode string

const (
	EvalModeFull       EvalMode = "full"
	EvalModeLocalOnly  EvalMode = "local-only"
	EvalModeQuorumOnly EvalMode = "quorum-only"
)

func effectiveEvalMode(mode EvalMode) EvalMode {
	if mode == "" {
		return EvalModeFull
	}
	return mode
}

// Config holds calibration parameters for quorum verification.
type Config struct {
	StaticWeights            []float64 // w_k^s (sum to <= 1)
	BehavWeights             []float64 // w_r^b
	MaxDynSpread             []float64 // Delta z_r^max
	Epsilon                  float64   // Tolerance epsilon for quorum indicator I(d <= eps)
	ThetaDelta               float64   // Critical deviation threshold theta_Delta
	MaxJitterMs              uint64    // tau_max for report arrival validation
	MinEntropy               float64   // eta_min for dynamic metric entropy check
	MaintenanceActive        bool                     // R7: declared kernel update / livepatch window
	MaintenanceTarget        *fingerprint.Fingerprint // Expected F_ref_new for current cohort during R7 (nil = no declared target)
	RequireBaselineColdStart bool                     // R5: fail-safe without F_ref and prevCohort -> StatusSuspicious instead of inversion
	EvalMode                 EvalMode                 // "" is treated as EvalModeFull
}

// MaxDynHistoryWindow defines how many recent snapshots are evaluated for temporal EDyn entropy.
const MaxDynHistoryWindow = 8

// NodeState tracks monotonic counters, HMAC keys, last accepted signature, heartbeat, and prior snapshots per node.
type NodeState struct {
	HMACKey              []byte
	LastHMAC             []byte
	LastCounter          uint64
	LastSeen             time.Time
	LastReport           *fingerprint.Fingerprint
	DynHistory           [][]float64
	IntegrityFailed      bool
	UnexpectedCohortFrom string // Non-empty if node changed CohortID outside MaintenanceActive
	UnexpectedCohortTo   string
}

// ComparisonResult holds the full evaluation outcome for a node.
type ComparisonResult struct {
	NodeName            string
	CohortID            string
	Status              DecisionStatus
	Deviation           float64
	MedianDeviation     float64
	QuorumRatio         float64
	IntegrityValid      bool
	Reason              string
	AnomalousComponents []string
}

// IsIdempotentRetry checks whether rep is an exact at-least-once retry of the last accepted report
// for state (same MonotonicCounter, matching LastHMAC, valid HMAC under current key, and timestamp within MaxJitterMs).
func IsIdempotentRetry(rep agent.SignedReport, recvMs uint64, state *NodeState, cfg Config) bool {
	if state == nil || state.IntegrityFailed || rep.MonotonicCounter == 0 || rep.MonotonicCounter != state.LastCounter {
		return false
	}
	if len(state.LastHMAC) == 0 || !hmac.Equal(rep.HMACSignature, state.LastHMAC) {
		return false
	}
	var diff uint64
	if recvMs > rep.Fingerprint.TimestampMs {
		diff = recvMs - rep.Fingerprint.TimestampMs
	} else {
		diff = rep.Fingerprint.TimestampMs - recvMs
	}
	if diff > cfg.MaxJitterMs {
		return false
	}
	expectedSig := agent.ComputeReportHMAC(rep.Fingerprint, rep.MonotonicCounter, state.HMACKey)
	return hmac.Equal(expectedSig, rep.HMACSignature)
}

// IsRestartedSession returns true when a restarted DaemonSet agent resets its monotonic counter.
// Admits counter == 1 with strictly advancing timestamp, or counter in [1..16] after a verified
// heartbeat/maintenance disruption when TimestampMs advanced beyond replay jitter (2 * MaxJitterMs).
func IsRestartedSession(rep agent.SignedReport, state *NodeState, cfg Config) bool {
	if state == nil || state.LastReport == nil {
		return false
	}
	if rep.MonotonicCounter == 1 && rep.Fingerprint.TimestampMs > state.LastReport.TimestampMs {
		return true
	}
	if (cfg.MaintenanceActive || state.IntegrityFailed) &&
		rep.MonotonicCounter >= 1 && rep.MonotonicCounter <= 16 &&
		rep.Fingerprint.TimestampMs > state.LastReport.TimestampMs+2*cfg.MaxJitterMs {
		return true
	}
	return false
}

// ValidateReportIntegrity implements Eq. (3.9):
// V_i(t) = I(|t_recv - t_exp| <= tau_max) * I(VerifyHMAC) * I(c_i > prev) * I(H_dyn > eta_min).
func ValidateReportIntegrity(rep agent.SignedReport, recvMs, expectedMs uint64, state *NodeState, cfg Config) bool {
	diff := uint64(0)
	if recvMs > expectedMs {
		diff = recvMs - expectedMs
	} else {
		diff = expectedMs - recvMs
	}
	if diff > cfg.MaxJitterMs {
		return false
	}
	if state == nil {
		return false
	}
	restartedSession := IsRestartedSession(rep, state, cfg)
	if rep.MonotonicCounter <= state.LastCounter && !restartedSession {
		return false
	}
	if state.LastReport != nil && !restartedSession && rep.Fingerprint.TimestampMs < state.LastReport.TimestampMs {
		return false
	}

	expectedSig := agent.ComputeReportHMAC(rep.Fingerprint, rep.MonotonicCounter, state.HMACKey)
	if !hmac.Equal(expectedSig, rep.HMACSignature) {
		return false
	}

	if !HasValidDigestSchema(rep.Fingerprint) {
		return false
	}

	if len(rep.Fingerprint.EDyn) == 0 || len(rep.Fingerprint.EDyn) < len(cfg.BehavWeights) {
		return false
	}
	if hasNonFiniteFloat(rep.Fingerprint.EDyn) {
		return false
	}
	// Allow zero-activity/constant initial vectors (e.g. completely idle EDyn=[0,0,0]) for the first 3 ticks,
	// and allow sustained all-zero idle vectors while still rejecting frozen non-zero vectors over 4+ samples.
	if len(state.DynHistory) >= 3 {
		window := make([][]float64, 0, len(state.DynHistory)+1)
		window = append(window, state.DynHistory...)
		window = append(window, rep.Fingerprint.EDyn)
		if hasNonZeroActivity(window) && temporalSeriesEntropy(window) <= cfg.MinEntropy {
			return false
		}
	}
	return true
}

func hasNonZeroActivity(window [][]float64) bool {
	for _, vec := range window {
		for _, v := range vec {
			if math.Abs(v) > 1e-9 {
				return true
			}
		}
	}
	return false
}

// temporalSeriesEntropy evaluates Shannon entropy per EDyn dimension across recent snapshots
// and returns the maximum column entropy so frozen synthetic vectors like [0, 100, 5] fail.
func temporalSeriesEntropy(window [][]float64) float64 {
	if len(window) == 0 {
		return 1.0
	}
	maxCols := len(window[0])
	if maxCols == 0 {
		return 1.0
	}
	best := 0.0
	for col := 0; col < maxCols; col++ {
		counts := make(map[int64]int, len(window))
		total := 0
		for _, vec := range window {
			if col >= len(vec) {
				continue
			}
			bucket := int64(math.Round(vec[col] * 10000.0))
			counts[bucket]++
			total++
		}
		if total == 0 {
			continue
		}
		var h float64
		n := float64(total)
		for _, c := range counts {
			p := float64(c) / n
			if p > 0 {
				h -= p * math.Log2(p)
			}
		}
		if h > best {
			best = h
		}
	}
	return best
}

// HasValidDigestSchema enforces fail-closed BLAKE3 fingerprint structure:
// HText (1 digest), DTables (1 digest), PVFS (2 digests), each strictly 32 bytes.
func HasValidDigestSchema(fp fingerprint.Fingerprint) bool {
	if len(fp.HText) != 1 || len(fp.DTables) != 1 || len(fp.PVFS) != 2 {
		return false
	}
	for _, group := range [][][]byte{fp.HText, fp.DTables, fp.PVFS} {
		for _, d := range group {
			if len(d) != 32 {
				return false
			}
		}
	}
	return true
}

// PairwiseDistance implements Eq. (3.5): weighted static hash mismatch + normalized behavioral drift.
func PairwiseDistance(a, b fingerprint.Fingerprint, cfg Config) float64 {
	dist := staticDigestDistance(a, b, cfg)

	dynLimit := len(a.EDyn)
	if len(b.EDyn) < dynLimit {
		dynLimit = len(b.EDyn)
	}
	for r := 0; r < dynLimit; r++ {
		wb := 0.02
		if r < len(cfg.BehavWeights) {
			wb = cfg.BehavWeights[r]
		}
		zMax := 1.0
		if r < len(cfg.MaxDynSpread) && cfg.MaxDynSpread[r] > 0 {
			zMax = cfg.MaxDynSpread[r]
		}
		var normDiff float64
		if math.IsNaN(a.EDyn[r]) || math.IsInf(a.EDyn[r], 0) || math.IsNaN(b.EDyn[r]) || math.IsInf(b.EDyn[r], 0) {
			normDiff = 1.0
		} else {
			normDiff = math.Abs(a.EDyn[r]-b.EDyn[r]) / zMax
			if math.IsNaN(normDiff) || math.IsInf(normDiff, 0) || normDiff > 1.0 {
				normDiff = 1.0
			}
		}
		dist += wb * normDiff
	}
	return dist
}

func flattenDigests(fp fingerprint.Fingerprint) [][]byte {
	var out [][]byte
	out = append(out, fp.HText...)
	out = append(out, fp.DTables...)
	out = append(out, fp.PVFS...)
	return out
}

var staticDigestPlaneNames = [4]string{"HText", "DTables", "PVFS[0]", "PVFS[1]"}

func appendUniqueReason(reasons []string, r string) []string {
	for _, existing := range reasons {
		if existing == r {
			return reasons
		}
	}
	return append(reasons, r)
}

func appendDigestMismatchesAgainstBaseline(reasons []string, fp, base fingerprint.Fingerprint, source string) []string {
	sa := flattenDigests(fp)
	sb := flattenDigests(base)
	for k := 0; k < len(staticDigestPlaneNames); k++ {
		if k >= len(sa) || k >= len(sb) || !bytes.Equal(sa[k], sb[k]) {
			reasons = appendUniqueReason(reasons, fmt.Sprintf("digest_mismatch[%s]: static digest diverged from %s", staticDigestPlaneNames[k], source))
		}
	}
	return reasons
}

func staticDigestDistance(a, b fingerprint.Fingerprint, cfg Config) float64 {
	staticA := flattenDigests(a)
	staticB := flattenDigests(b)
	maxLen := len(staticA)
	if len(staticB) > maxLen {
		maxLen = len(staticB)
	}
	if maxLen == 0 {
		return 1.0
	}

	var dist float64
	for k := 0; k < maxLen; k++ {
		w := 0.25
		if k < len(cfg.StaticWeights) {
			w = cfg.StaticWeights[k]
		}
		if k >= len(staticA) || k >= len(staticB) || !bytes.Equal(staticA[k], staticB[k]) {
			dist += w
		}
	}
	return dist
}

// ReasonRollingUpdateInProgress identifies a legitimate intermediate phase of a rolling update (1..floor(N/2) nodes).
const ReasonRollingUpdateInProgress = "rolling kernel update in progress within declared maintenance window (awaiting cohort majority)"

// isSingleCleanUpdateWave returns true when among all nodes with drifted[i]==true:
// 1) no node has len(AnomalyReasons) > 0;
// 2) every pair (a, b) with drifted[a] && drifted[b] satisfies PairwiseDistance(cohort[a], cohort[b], cfg) <= cfg.Epsilon.
func isSingleCleanUpdateWave(cohort []fingerprint.Fingerprint, drifted []bool, cfg Config) bool {
	driftedIdx := make([]int, 0, len(cohort))
	for i, d := range drifted {
		if !d {
			continue
		}
		if len(cohort[i].AnomalyReasons) > 0 {
			return false
		}
		driftedIdx = append(driftedIdx, i)
	}
	for a := 0; a < len(driftedIdx); a++ {
		for b := a + 1; b < len(driftedIdx); b++ {
			if PairwiseDistance(cohort[driftedIdx[a]], cohort[driftedIdx[b]], cfg) > cfg.Epsilon {
				return false
			}
		}
	}
	return len(driftedIdx) > 0
}

// evaluateMaintenanceTarget evaluates a single node when MaintenanceActive && MaintenanceTarget != nil.
func evaluateMaintenanceTarget(fp fingerprint.Fingerprint, prevCohort map[string]fingerprint.Fingerprint, ref *fingerprint.Fingerprint, cfg Config, baseMedDev float64, baseStatus DecisionStatus) (DecisionStatus, float64, float64, string, []string) {
	dTarget := PairwiseDistance(fp, *cfg.MaintenanceTarget, cfg)
	anomReasons := append([]string(nil), fp.AnomalyReasons...)
	if len(fp.AnomalyReasons) > 0 {
		dev := sanitizeFloat(math.Max(baseMedDev, math.Max(dTarget, cfg.ThetaDelta)), 1.0)
		return StatusCompromised, dev, 0.0, "signed local kernel integrity anomaly detected", anomReasons
	}
	if dTarget <= cfg.Epsilon {
		return StatusOK, sanitizeFloat(dTarget, 0.0), 1.0, "matches declared maintenance target_baseline", nil
	}
	if ref != nil {
		dRef := PairwiseDistance(fp, *ref, cfg)
		if dRef < cfg.ThetaDelta {
			return StatusOK, sanitizeFloat(dRef, 0.0), 1.0, "unchanged clean node preserved during rolling update", nil
		}
	} else if prev, ok := prevCohort[fp.NodeName]; ok {
		if staticDigestDistance(fp, prev, cfg) < cfg.ThetaDelta {
			return StatusOK, sanitizeFloat(PairwiseDistance(fp, prev, cfg), 0.0), 1.0, "unchanged clean node preserved during rolling update", nil
		}
	} else if baseStatus == StatusOK {
		return StatusOK, sanitizeFloat(baseMedDev, 0.0), 1.0, "unchanged clean node preserved during rolling update", nil
	}
	dev := sanitizeFloat(math.Max(baseMedDev, dTarget), 1.0)
	anomReasons = appendDigestMismatchesAgainstBaseline(anomReasons, fp, *cfg.MaintenanceTarget, "target_baseline")
	return StatusCompromised, dev, 0.0, "node deviated from declared maintenance target_baseline", anomReasons
}

// EvaluateCohort computes Eqs. (3.6)-(3.8) across all N nodes in an equivalence cohort,
// handling N=2 small cohorts and reference-baseline fallback F_ref.
func EvaluateCohort(cohort []fingerprint.Fingerprint, ref *fingerprint.Fingerprint, cfg Config) []ComparisonResult {
	return EvaluateCohortWithHistory(cohort, nil, ref, cfg)
}

// EvaluateCohortWithHistory extends EvaluateCohort with inter-tick temporal drift delta_i(t)
// detection to catch mass simultaneous compromises (M > N/2) even when F_ref is absent.
func EvaluateCohortWithHistory(cohort []fingerprint.Fingerprint, prevCohort map[string]fingerprint.Fingerprint, ref *fingerprint.Fingerprint, cfg Config) []ComparisonResult {
	n := len(cohort)
	results := make([]ComparisonResult, 0, n)
	if n == 0 {
		return results
	}

	mode := effectiveEvalMode(cfg.EvalMode)
	if mode == EvalModeLocalOnly {
		for _, fp := range cohort {
			if len(fp.AnomalyReasons) > 0 {
				dev := sanitizeFloat(cfg.ThetaDelta, 1.0)
				results = append(results, ComparisonResult{
					NodeName:            fp.NodeName,
					CohortID:            fp.CohortID,
					Status:              StatusCompromised,
					Deviation:           dev,
					MedianDeviation:     dev,
					QuorumRatio:         0.0,
					IntegrityValid:      true,
					Reason:              "local-only mode: signed local kernel integrity anomaly detected",
					AnomalousComponents: append([]string(nil), fp.AnomalyReasons...),
				})
			} else {
				results = append(results, ComparisonResult{
					NodeName:        fp.NodeName,
					CohortID:        fp.CohortID,
					Status:          StatusOK,
					Deviation:       0.0,
					MedianDeviation: 0.0,
					QuorumRatio:     0.0,
					IntegrityValid:  true,
					Reason:          "local-only mode: no local kernel integrity anomalies",
				})
			}
		}
		return results
	}

	evalCohort := cohort
	if mode == EvalModeQuorumOnly {
		evalCohort = make([]fingerprint.Fingerprint, n)
		copy(evalCohort, cohort)
		for i := range evalCohort {
			evalCohort[i].AnomalyReasons = nil
		}
	}

	if n == 1 {
		if cfg.MaintenanceActive && cfg.MaintenanceTarget != nil {
			status, dev, qRatio, reason, anomReasons := evaluateMaintenanceTarget(evalCohort[0], prevCohort, ref, cfg, 0.0, StatusSuspicious)
			return []ComparisonResult{{
				NodeName:            evalCohort[0].NodeName,
				CohortID:            evalCohort[0].CohortID,
				Status:              status,
				Deviation:           dev,
				MedianDeviation:     dev,
				QuorumRatio:         qRatio,
				IntegrityValid:      true,
				Reason:              reason,
				AnomalousComponents: anomReasons,
			}}
		}
		status := StatusSuspicious
		reason := "single-node cohort without peers"
		dev := 0.0
		if ref != nil {
			dev = PairwiseDistance(evalCohort[0], *ref, cfg)
			if dev >= cfg.ThetaDelta {
				if cfg.MaintenanceActive && len(evalCohort[0].AnomalyReasons) == 0 {
					status = StatusSuspicious
					reason = ReasonRollingUpdateInProgress
				} else {
					status = StatusCompromised
					reason = "deviation from trusted F_ref baseline"
				}
			} else {
				status = StatusOK
				reason = "matches F_ref baseline"
			}
		}
		if len(evalCohort[0].AnomalyReasons) > 0 {
			if status != StatusCompromised {
				status = StatusCompromised
				reason = "signed local kernel integrity anomaly detected"
			}
			dev = math.Max(dev, cfg.ThetaDelta)
		}
		dev = sanitizeFloat(dev, 1.0)
		anomReasons := append([]string(nil), evalCohort[0].AnomalyReasons...)
		if status == StatusCompromised && ref != nil && len(anomReasons) == 0 {
			anomReasons = appendDigestMismatchesAgainstBaseline(anomReasons, evalCohort[0], *ref, "F_ref")
		}
		return []ComparisonResult{{
			NodeName:            evalCohort[0].NodeName,
			CohortID:            evalCohort[0].CohortID,
			Status:              status,
			Deviation:           dev,
			MedianDeviation:     dev,
			QuorumRatio:         boolToFloat(status == StatusOK),
			IntegrityValid:      true,
			Reason:              reason,
			AnomalousComponents: anomReasons,
		}}
	}

	if n == 2 {
		d := PairwiseDistance(evalCohort[0], evalCohort[1], cfg)
		var hasPrev [2]bool
		var prevFP [2]fingerprint.Fingerprint
		var drifted [2]bool
		var driftDist [2]float64
		if ref == nil && len(prevCohort) > 0 {
			for k := 0; k < 2; k++ {
				if prev, ok := prevCohort[evalCohort[k].NodeName]; ok {
					hasPrev[k] = true
					prevFP[k] = prev
					driftDist[k] = staticDigestDistance(evalCohort[k], prev, cfg)
					drifted[k] = driftDist[k] >= cfg.ThetaDelta
				}
			}
		}

		for i := 0; i < 2; i++ {
			if cfg.MaintenanceActive && cfg.MaintenanceTarget != nil {
				status, dev, qRatio, reason, anomReasons := evaluateMaintenanceTarget(evalCohort[i], prevCohort, ref, cfg, d, StatusSuspicious)
				results = append(results, ComparisonResult{
					NodeName:            evalCohort[i].NodeName,
					CohortID:            evalCohort[i].CohortID,
					Status:              status,
					Deviation:           dev,
					MedianDeviation:     dev,
					QuorumRatio:         qRatio,
					IntegrityValid:      true,
					Reason:              reason,
					AnomalousComponents: anomReasons,
				})
				continue
			}
			status := StatusOK
			reason := "pair consensus confirmed"
			dev := d
			qRatio := boolToFloat(d <= cfg.Epsilon)

			if ref != nil {
				dRef := PairwiseDistance(evalCohort[i], *ref, cfg)
				if dRef >= cfg.ThetaDelta {
					if cfg.MaintenanceActive && d <= cfg.Epsilon &&
						len(evalCohort[0].AnomalyReasons) == 0 && len(evalCohort[1].AnomalyReasons) == 0 &&
						PairwiseDistance(evalCohort[1-i], *ref, cfg) >= cfg.ThetaDelta {
						status = StatusOK
						dev = 0.0
						qRatio = 1.0
						reason = "legitimate static kernel update within declared maintenance window"
					} else if cfg.MaintenanceActive && len(evalCohort[i].AnomalyReasons) == 0 &&
						PairwiseDistance(evalCohort[1-i], *ref, cfg) < cfg.ThetaDelta {
						status = StatusSuspicious
						dev = dRef
						qRatio = 0.0
						reason = ReasonRollingUpdateInProgress
					} else {
						status = StatusCompromised
						dev = dRef
						qRatio = 0.0
						if d > cfg.Epsilon {
							reason = "disambiguated against F_ref: node modified"
						} else {
							reason = "synchronous N=2 compromise detected against F_ref baseline"
						}
					}
				} else if d > cfg.Epsilon {
					status = StatusOK
					dev = dRef
					qRatio = 1.0
					reason = "disambiguated against F_ref: node clean"
				}
			} else if d > cfg.Epsilon {
				status = StatusSuspicious
				reason = "symmetric N=2 divergence requires F_ref disambiguation"
				if hasPrev[i] && drifted[i] {
					if cfg.MaintenanceActive && !drifted[1-i] && len(evalCohort[i].AnomalyReasons) == 0 {
						status = StatusSuspicious
						dev = math.Max(dev, driftDist[i])
						qRatio = 0.0
						reason = ReasonRollingUpdateInProgress
					} else {
						status = StatusCompromised
						dev = math.Max(dev, driftDist[i])
						qRatio = 0.0
						reason = "disambiguated against previous verified snapshot: node drifted"
					}
				} else if hasPrev[i] && !drifted[i] && hasPrev[1-i] && drifted[1-i] {
					status = StatusOK
					dev = PairwiseDistance(evalCohort[i], prevFP[i], cfg)
					qRatio = 1.0
					reason = "disambiguated against previous verified snapshot: node clean"
				}
			} else if hasPrev[i] && drifted[i] {
				if cfg.MaintenanceActive && hasPrev[1-i] && drifted[1-i] &&
					len(evalCohort[0].AnomalyReasons) == 0 && len(evalCohort[1].AnomalyReasons) == 0 {
					status = StatusOK
					dev = 0.0
					qRatio = 1.0
					reason = "legitimate static kernel update within declared maintenance window"
				} else {
					status = StatusCompromised
					dev = driftDist[i]
					qRatio = 0.0
					reason = "synchronous N=2 temporal drift relative to previous verified snapshot"
				}
			}
			if status != StatusCompromised && len(evalCohort[i].AnomalyReasons) > 0 {
				status = StatusCompromised
				dev = math.Max(dev, cfg.ThetaDelta)
				qRatio = 0.0
				reason = "signed local kernel integrity anomaly overrides pair consensus"
			}
			dev = sanitizeFloat(dev, 1.0)
			qRatio = sanitizeFloat(qRatio, 0.0)
			anomReasons := append([]string(nil), evalCohort[i].AnomalyReasons...)
			if status == StatusCompromised && len(anomReasons) == 0 {
				if ref != nil {
					anomReasons = appendDigestMismatchesAgainstBaseline(anomReasons, evalCohort[i], *ref, "F_ref")
				} else if prev, ok := prevCohort[evalCohort[i].NodeName]; ok {
					anomReasons = appendDigestMismatchesAgainstBaseline(anomReasons, evalCohort[i], prev, "previous snapshot")
				}
			}
			results = append(results, ComparisonResult{
				NodeName:            evalCohort[i].NodeName,
				CohortID:            evalCohort[i].CohortID,
				Status:              status,
				Deviation:           dev,
				MedianDeviation:     dev,
				QuorumRatio:         qRatio,
				IntegrityValid:      true,
				Reason:              reason,
				AnomalousComponents: anomReasons,
			})
		}
		return results
	}

	drifted := make([]bool, n)
	driftDist := make([]float64, n)
	driftedCount := 0
	allHavePrev := (ref == nil || cfg.MaintenanceActive) && (len(prevCohort) >= n || (ref != nil && cfg.MaintenanceActive))
	if (ref == nil || cfg.MaintenanceActive) && (len(prevCohort) > 0 || (ref != nil && cfg.MaintenanceActive)) {
		for i, fp := range evalCohort {
			base, hasBase := prevCohort[fp.NodeName]
			if ref != nil && cfg.MaintenanceActive {
				base = *ref
				hasBase = true
			}
			if hasBase {
				if d := staticDigestDistance(fp, base, cfg); d >= cfg.ThetaDelta {
					drifted[i] = true
					driftDist[i] = d
					driftedCount++
				}
			} else {
				allHavePrev = false
			}
		}
	}
	isCleanHalfWave := cfg.MaintenanceActive && n >= 4 && driftedCount > 0 && 2*driftedCount == n && isSingleCleanUpdateWave(evalCohort, drifted, cfg)
	massDrift := (ref == nil || cfg.MaintenanceActive) &&
		(2*driftedCount > n || (n >= 4 && allHavePrev && driftedCount > 0 && 2*driftedCount == n && !isCleanHalfWave))
	inUpdatedMajority := make([]bool, n)
	if massDrift && cfg.MaintenanceActive {
		inUpdatedMajority = computeMaintenanceUpdatedMajority(evalCohort, drifted, driftedCount, cfg)
	}
	singleWave := false
	if cfg.MaintenanceActive && !massDrift && driftedCount > 0 {
		singleWave = isSingleCleanUpdateWave(evalCohort, drifted, cfg)
	}

	localAnomCount := 0
	for _, fp := range evalCohort {
		if len(fp.AnomalyReasons) > 0 {
			localAnomCount++
		}
	}
	anomalousMajority := ref == nil && !massDrift && 2*localAnomCount > n

	qMin := float64(n/2) / float64(n-1)
	for i := 0; i < n; i++ {
		dists := make([]float64, 0, n-1)
		var sum float64
		agree := 0
		for j := 0; j < n; j++ {
			if i == j {
				continue
			}
			d := PairwiseDistance(evalCohort[i], evalCohort[j], cfg)
			dists = append(dists, d)
			sum += d
			if d <= cfg.Epsilon {
				agree++
			}
		}
		sort.Float64s(dists)
		meanDev := sum / float64(n-1)
		medDev := median(dists)
		qRatio := float64(agree) / float64(n-1)

		// (a) Unified base quorum classification (R3).
		var status DecisionStatus
		var reason string
		if qRatio >= qMin {
			status = StatusOK
			reason = "strict majority consensus confirmed"
		} else if n%2 == 0 && 2*(agree+1) == n {
			status = StatusSuspicious
			reason = "symmetric cohort split requires F_ref disambiguation"
		} else if medDev >= cfg.ThetaDelta && qRatio < qMin {
			status = StatusCompromised
			reason = "kernel fingerprint diverged from cohort quorum"
		} else {
			status = StatusSuspicious
			reason = "ambiguous intermediate quorum state"
		}

		if cfg.MaintenanceActive && cfg.MaintenanceTarget != nil {
			tStatus, tMedDev, tQRatio, tReason, tAnom := evaluateMaintenanceTarget(evalCohort[i], prevCohort, ref, cfg, medDev, status)
			results = append(results, ComparisonResult{
				NodeName:            evalCohort[i].NodeName,
				CohortID:            evalCohort[i].CohortID,
				Status:              tStatus,
				Deviation:           sanitizeFloat(meanDev, 1.0),
				MedianDeviation:     tMedDev,
				QuorumRatio:         tQRatio,
				IntegrityValid:      true,
				Reason:              tReason,
				AnomalousComponents: tAnom,
			})
			continue
		}

		// (b) R5 cold-start guard: fail-safe to StatusSuspicious without F_ref/prevCohort.
		_, hasNodePrev := prevCohort[evalCohort[i].NodeName]
		coldStartUnverified := len(prevCohort) == 0 || (len(prevCohort) < n && !hasNodePrev && agree >= 1)
		if cfg.RequireBaselineColdStart && ref == nil && coldStartUnverified && status == StatusCompromised && len(evalCohort[i].AnomalyReasons) == 0 {
			status = StatusSuspicious
			reason = "cold-start divergence without F_ref/history requires baseline verification"
		}

		// (c) Mass simultaneous drift / R7 declared maintenance window.
		if massDrift {
			if cfg.MaintenanceActive {
				if inUpdatedMajority[i] {
					status = StatusOK
					reason = "legitimate static kernel update within declared maintenance window"
					medDev = 0.0
					qRatio = 1.0
				} else if !drifted[i] && len(evalCohort[i].AnomalyReasons) == 0 && status != StatusOK {
					status = StatusOK
					reason = "minority unchanged node preserved during mass simultaneous drift"
					if prev, ok := prevCohort[evalCohort[i].NodeName]; ok {
						medDev = PairwiseDistance(evalCohort[i], prev, cfg)
					} else {
						medDev = 0.0
					}
					qRatio = 1.0
				} else if drifted[i] || len(evalCohort[i].AnomalyReasons) > 0 {
					status = StatusCompromised
					reason = "node deviated from updated cohort majority or reported anomaly during maintenance window"
					if drifted[i] {
						medDev = math.Max(medDev, driftDist[i])
					} else {
						medDev = math.Max(medDev, cfg.ThetaDelta)
					}
					qRatio = 0.0
				}
			} else {
				if drifted[i] {
					status = StatusCompromised
					reason = "mass simultaneous static kernel drift delta_i(t) detected across cohort majority"
					medDev = math.Max(medDev, driftDist[i])
					qRatio = 0.0
				} else if len(evalCohort[i].AnomalyReasons) == 0 && status != StatusOK {
					status = StatusOK
					reason = "minority unchanged node preserved during mass simultaneous drift"
					if prev, ok := prevCohort[evalCohort[i].NodeName]; ok {
						medDev = PairwiseDistance(evalCohort[i], prev, cfg)
					} else {
						medDev = 0.0
					}
					qRatio = 1.0
				}
			}
		}

		// (c2) Early rolling update phase (1..floor(N/2) clean nodes) within MaintenanceActive.
		if cfg.MaintenanceActive && !massDrift && drifted[i] && singleWave && len(evalCohort[i].AnomalyReasons) == 0 && status != StatusOK {
			status = StatusSuspicious
			reason = ReasonRollingUpdateInProgress
		}
		if cfg.MaintenanceActive && !massDrift && singleWave && !drifted[i] && allHavePrev && len(evalCohort[i].AnomalyReasons) == 0 && status != StatusOK {
			status = StatusOK
			reason = "unchanged clean node preserved during rolling update"
			if prev, ok := prevCohort[evalCohort[i].NodeName]; ok {
				medDev = PairwiseDistance(evalCohort[i], prev, cfg)
			} else {
				medDev = 0.0
			}
			qRatio = 1.0
		}

		// (d) Trusted F_ref baseline disambiguation.
		if ref != nil {
			if cfg.MaintenanceActive && inUpdatedMajority[i] && len(evalCohort[i].AnomalyReasons) == 0 {
				// Preserve StatusOK, medDev=0.0, qRatio=1.0 for agreed clean nodes updated during maintenance.
			} else if cfg.MaintenanceActive && !massDrift && drifted[i] && singleWave && len(evalCohort[i].AnomalyReasons) == 0 {
				// Preserve StatusSuspicious (ReasonRollingUpdateInProgress) until rolling update reaches majority.
			} else if cfg.MaintenanceActive && !inUpdatedMajority[i] && drifted[i] {
				status = StatusCompromised
				reason = "node deviated from updated cohort majority or reported anomaly during maintenance window"
				medDev = math.Max(medDev, driftDist[i])
				qRatio = 0.0
			} else {
				dRef := PairwiseDistance(evalCohort[i], *ref, cfg)
				if dRef >= cfg.ThetaDelta {
					status = StatusCompromised
					reason = "kernel fingerprint diverged from trusted F_ref baseline"
					medDev = math.Max(medDev, dRef)
					qRatio = 0.0
				} else if status != StatusOK {
					status = StatusOK
					reason = "disambiguated against F_ref: node clean"
					medDev = dRef
					qRatio = 1.0
				}
			}
		}

		// (e) Local signed integrity anomalies override consensus (and anomalous majority protects remaining nodes).
		if len(evalCohort[i].AnomalyReasons) > 0 {
			if status != StatusCompromised {
				status = StatusCompromised
				reason = "signed local kernel integrity anomaly overrides cohort consensus"
			}
			medDev = math.Max(medDev, cfg.ThetaDelta)
			qRatio = 0.0
		} else if anomalousMajority && status == StatusCompromised {
			status = StatusSuspicious
			reason = "cohort majority reports local kernel anomalies; F_ref required to verify remaining nodes"
		}

		meanDev = sanitizeFloat(meanDev, 1.0)
		medDev = sanitizeFloat(medDev, 1.0)
		qRatio = sanitizeFloat(qRatio, 0.0)

		anomReasons := append([]string(nil), evalCohort[i].AnomalyReasons...)
		if status == StatusCompromised && len(anomReasons) == 0 {
			if ref != nil && PairwiseDistance(evalCohort[i], *ref, cfg) >= cfg.ThetaDelta {
				anomReasons = appendDigestMismatchesAgainstBaseline(anomReasons, evalCohort[i], *ref, "F_ref")
			} else if massDrift && drifted[i] && !(cfg.MaintenanceActive && inUpdatedMajority[i]) {
				if prev, ok := prevCohort[evalCohort[i].NodeName]; ok {
					anomReasons = appendDigestMismatchesAgainstBaseline(anomReasons, evalCohort[i], prev, "previous snapshot")
				}
			} else {
				staticI := flattenDigests(evalCohort[i])
				for k := 0; k < len(staticDigestPlaneNames); k++ {
					matchPeers := 0
					mismatchPeers := 0
					for j := 0; j < n; j++ {
						if j == i {
							continue
						}
						staticJ := flattenDigests(evalCohort[j])
						if k < len(staticI) && k < len(staticJ) && bytes.Equal(staticI[k], staticJ[k]) {
							matchPeers++
						} else {
							mismatchPeers++
						}
					}
					if mismatchPeers > matchPeers {
						anomReasons = appendUniqueReason(anomReasons, fmt.Sprintf("digest_mismatch[%s]: static digest diverged from cohort majority", staticDigestPlaneNames[k]))
					}
				}
			}
		}

		results = append(results, ComparisonResult{
			NodeName:            evalCohort[i].NodeName,
			CohortID:            evalCohort[i].CohortID,
			Status:              status,
			Deviation:           meanDev,
			MedianDeviation:     medDev,
			QuorumRatio:         qRatio,
			IntegrityValid:      true,
			Reason:              reason,
			AnomalousComponents: anomReasons,
		})
	}
	return results
}

func computeMaintenanceUpdatedMajority(cohort []fingerprint.Fingerprint, drifted []bool, driftedCount int, cfg Config) []bool {
	n := len(cohort)
	inMajority := make([]bool, n)
	allDriftedCleanAndAgreed := true
	for a := 0; a < n; a++ {
		if !drifted[a] {
			continue
		}
		if len(cohort[a].AnomalyReasons) > 0 {
			allDriftedCleanAndAgreed = false
			break
		}
		for b := a + 1; b < n; b++ {
			if !drifted[b] {
				continue
			}
			if len(cohort[b].AnomalyReasons) > 0 || PairwiseDistance(cohort[a], cohort[b], cfg) > cfg.Epsilon {
				allDriftedCleanAndAgreed = false
				break
			}
		}
		if !allDriftedCleanAndAgreed {
			break
		}
	}
	for a := 0; a < n; a++ {
		if !drifted[a] || len(cohort[a].AnomalyReasons) > 0 {
			continue
		}
		agreedClean := 0
		for b := 0; b < n; b++ {
			if drifted[b] && len(cohort[b].AnomalyReasons) == 0 && PairwiseDistance(cohort[a], cohort[b], cfg) <= cfg.Epsilon {
				agreedClean++
			}
		}
		if (allDriftedCleanAndAgreed && driftedCount == n) || 2*agreedClean > n {
			inMajority[a] = true
		}
	}
	return inMajority
}

func boolToFloat(v bool) float64 {
	if v {
		return 1.0
	}
	return 0.0
}

func median(sorted []float64) float64 {
	m := len(sorted)
	if m == 0 {
		return 0
	}
	if m%2 == 1 {
		return sorted[m/2]
	}
	return 0.5 * (sorted[m/2-1] + sorted[m/2])
}

func hasNonFiniteFloat(vals []float64) bool {
	for _, v := range vals {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return true
		}
	}
	return false
}

func sanitizeFloat(v, fallback float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fallback
	}
	return v
}
