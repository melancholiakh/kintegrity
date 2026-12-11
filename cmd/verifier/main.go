package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/melancholiakh/kintegrity/internal/agent"
	"github.com/melancholiakh/kintegrity/internal/alerter"
	"github.com/melancholiakh/kintegrity/internal/fingerprint"
	"github.com/melancholiakh/kintegrity/internal/transport"
	"github.com/melancholiakh/kintegrity/internal/verifier"
	telemetrypb "github.com/melancholiakh/kintegrity/proto"
)

const unverifiedMetricLabel = "unverified"

type keyStoreReloader struct {
	mu             sync.RWMutex
	dir            string
	ttl            time.Duration
	missCooldown   time.Duration
	loadedAt       time.Time
	lastMissReload time.Time
	nodeKeys       map[string][]byte
	dirDefaultKey  []byte
	explicitDef    bool
}

// KeyStore manages per-node HMAC keys K_i and an optional cluster fallback key.
type KeyStore struct {
	DefaultKey []byte
	NodeKeys   map[string][]byte
	reloader   *keyStoreReloader
}

func copyKeyMap(src map[string][]byte) map[string][]byte {
	dst := make(map[string][]byte, len(src))
	for k, v := range src {
		dst[k] = append([]byte(nil), v...)
	}
	return dst
}

// KeyForNode returns the isolated HMAC key K_i for node, or DefaultKey if configured.
func (ks KeyStore) KeyForNode(node string) ([]byte, bool) {
	if ks.reloader == nil {
		if k, ok := ks.NodeKeys[node]; ok && len(k) >= 16 {
			return k, true
		}
		if len(ks.DefaultKey) >= 16 {
			return ks.DefaultKey, true
		}
		return nil, false
	}

	r := ks.reloader
	now := time.Now()
	r.mu.RLock()
	ttlFresh := !r.loadedAt.IsZero() && now.Sub(r.loadedAt) < r.ttl
	if ttlFresh {
		if k, ok := r.nodeKeys[node]; ok && len(k) >= 16 {
			cp := append([]byte(nil), k...)
			r.mu.RUnlock()
			return cp, true
		}
		if !r.lastMissReload.IsZero() && now.Sub(r.lastMissReload) < r.missCooldown {
			var fallback []byte
			if r.explicitDef && len(ks.DefaultKey) >= 16 {
				fallback = append([]byte(nil), ks.DefaultKey...)
			} else if !r.explicitDef && len(r.dirDefaultKey) >= 16 {
				fallback = append([]byte(nil), r.dirDefaultKey...)
			}
			r.mu.RUnlock()
			if len(fallback) >= 16 {
				return fallback, true
			}
			return nil, false
		}
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	now = time.Now()
	ttlExpired := r.loadedAt.IsZero() || now.Sub(r.loadedAt) >= r.ttl
	_, presentNow := r.nodeKeys[node]
	missAllowed := !presentNow && (r.lastMissReload.IsZero() || now.Sub(r.lastMissReload) >= r.missCooldown)

	if ttlExpired || missAllowed {
		nodeKeys, dirDefaultKey, err := readKeysDir(r.dir)
		if err != nil {
			log.Printf("warning: failed to reload hmac keys dir %s (keeping previous cache): %v", r.dir, err)
		} else {
			r.nodeKeys = nodeKeys
			if !r.explicitDef {
				r.dirDefaultKey = dirDefaultKey
			}
			r.loadedAt = now
		}
		if _, exists := r.nodeKeys[node]; !exists {
			r.lastMissReload = now
		}
	}

	if k, ok := r.nodeKeys[node]; ok && len(k) >= 16 {
		return append([]byte(nil), k...), true
	}
	if r.explicitDef && len(ks.DefaultKey) >= 16 {
		return append([]byte(nil), ks.DefaultKey...), true
	}
	if !r.explicitDef && len(r.dirDefaultKey) >= 16 {
		return append([]byte(nil), r.dirDefaultKey...), true
	}
	return nil, false
}

// Server hosts the gRPC mTLS ingest service, heartbeat watchdog, baseline registry, and Prometheus metrics.
type Server struct {
	telemetrypb.UnimplementedTelemetryIngestServiceServer

	cfg         verifier.Config
	period      time.Duration
	warmup      time.Duration
	startTime   time.Time
	keys        KeyStore
	alerter     *alerter.Alerter
	k8sEvents   *alerter.K8sEventEmitter
	insecureDev bool
	whitelist           map[string]struct{} // nil = disabled (unit tests without explicit policy); non-nil = strict Control-Plane policy
	whitelistSrcVersion map[string]string

	mu                 sync.Mutex
	maintenanceUntil   time.Time
	maintenanceTargets map[string]*fingerprint.Fingerprint
	cohorts            map[string]map[string]fingerprint.Fingerprint
	prevCohorts      map[string]map[string]fingerprint.Fingerprint
	cohortEvalGen    map[string]uint64
	baselines        map[string]*fingerprint.Fingerprint
	states           map[string]*verifier.NodeState
	nodeCohort       map[string]string
	latest           map[string][]verifier.ComparisonResult

	registry         *prometheus.Registry
	reportsTotal     *prometheus.CounterVec
	nodeDev          *prometheus.GaugeVec
	nodeQuorum       *prometheus.GaugeVec
	nodeStatus       *prometheus.GaugeVec
	alertsTotal      *prometheus.CounterVec
	cycleDur         prometheus.Histogram
	k8sEventCh       chan alerter.SIEMAlert
	k8sEventsDropped prometheus.Counter
}

// NewServer constructs a fully wired kintegrity verifier gRPC/metrics server.
func NewServer(cfg verifier.Config, period time.Duration, keys KeyStore, suppression time.Duration, sink func(alerter.SIEMAlert), k8s *alerter.K8sEventEmitter) *Server {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	reportsTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kintegrity_ingest_reports_total",
		Help: "Total signed telemetry reports received from node agents",
	}, []string{"node", "integrity_valid"})
	nodeDev := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kintegrity_node_deviation",
		Help: "Median pairwise fingerprint deviation Delta_i for each node",
	}, []string{"node", "cohort"})
	nodeQuorum := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kintegrity_node_quorum_ratio",
		Help: "Agreement quorum ratio Q_i within epsilon for each node",
	}, []string{"node", "cohort"})
	nodeStatus := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kintegrity_node_status",
		Help: "Decision verdict status (0=OK, 1=COMPROMISED, 2=SUSPICIOUS)",
	}, []string{"node", "cohort"})
	alertsTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kintegrity_alerts_total",
		Help: "Total emitted SIEM/Kubernetes security alerts",
	}, []string{"severity", "node"})
	cycleDur := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "kintegrity_verify_cycle_duration_seconds",
		Help:    "Duration of pairwise cohort comparison cycles",
		Buckets: []float64{0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05},
	})
	k8sEventsDropped := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "kintegrity_k8s_events_dropped_total",
		Help: "Total Kubernetes Event alerts dropped because async worker queue is full",
	})
	reg.MustRegister(reportsTotal, nodeDev, nodeQuorum, nodeStatus, alertsTotal, cycleDur, k8sEventsDropped)

	var eventCh chan alerter.SIEMAlert
	if k8s != nil {
		eventCh = make(chan alerter.SIEMAlert, 256)
	}

	s := &Server{
		cfg:              cfg,
		period:           period,
		startTime:        time.Now(),
		keys:             keys,
		k8sEvents:        k8s,
		k8sEventCh:       eventCh,
		k8sEventsDropped: k8sEventsDropped,
		cohorts:            make(map[string]map[string]fingerprint.Fingerprint),
		prevCohorts:        make(map[string]map[string]fingerprint.Fingerprint),
		cohortEvalGen:      make(map[string]uint64),
		baselines:          make(map[string]*fingerprint.Fingerprint),
		maintenanceTargets: make(map[string]*fingerprint.Fingerprint),
		states:             make(map[string]*verifier.NodeState),
		nodeCohort:       make(map[string]string),
		latest:           make(map[string][]verifier.ComparisonResult),
		registry:         reg,
		reportsTotal:     reportsTotal,
		nodeDev:          nodeDev,
		nodeQuorum:       nodeQuorum,
		nodeStatus:       nodeStatus,
		alertsTotal:      alertsTotal,
		cycleDur:         cycleDur,
	}

	s.alerter = alerter.NewAlerter(suppression, func(ev alerter.SIEMAlert) {
		s.alertsTotal.WithLabelValues(ev.Severity, ev.Node).Inc()
		if sink != nil {
			sink(ev)
		}
		if s.k8sEvents != nil && s.k8sEventCh != nil {
			select {
			case s.k8sEventCh <- ev:
			default:
				s.k8sEventsDropped.Inc()
				log.Printf("warning: k8s event queue full (cap=%d), dropping alert for node=%s", cap(s.k8sEventCh), ev.Node)
			}
		}
	})
	return s
}

// StartEventWorker drains async Kubernetes Event emissions until ctx is canceled.
func (s *Server) StartEventWorker(ctx context.Context) {
	if s.k8sEvents == nil || s.k8sEventCh == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.k8sEventCh:
			if err := s.k8sEvents.EmitContext(ctx, ev); err != nil && ctx.Err() == nil {
				log.Printf("k8s event emit error: %v", err)
			}
		}
	}
}

// SetWhitelist configures the authoritative Control-Plane whitelist for CohortID & LoadedWhitelistedModules validation.
func (s *Server) SetWhitelist(wl map[string]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if wl == nil {
		s.whitelist = nil
		return
	}
	cp := make(map[string]struct{}, len(wl))
	for k := range wl {
		cp[k] = struct{}{}
	}
	s.whitelist = cp
}

// SetWhitelistSrcVersions configures authoritative Control-Plane name@srcversion pinning.
func (s *Server) SetWhitelistSrcVersions(src map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(src) == 0 {
		s.whitelistSrcVersion = nil
		return
	}
	cp := make(map[string]string, len(src))
	for k, v := range src {
		cp[k] = v
	}
	s.whitelistSrcVersion = cp
}

// SubmitReport handles unary gRPC SignedReport ingestion.
func (s *Server) SubmitReport(ctx context.Context, req *telemetrypb.SignedReport) (*telemetrypb.IngestAck, error) {
	rep, err := transport.ProtoToReport(req)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "decode SignedReport: %v", err)
	}
	if rep.Fingerprint.NodeName == "" || rep.Fingerprint.CohortID == "" {
		return nil, status.Error(codes.InvalidArgument, "missing node name or cohort id")
	}
	s.mu.Lock()
	allowShared := s.insecureDev
	s.mu.Unlock()
	if verifiedCN, err := verifyPeerNodeIdentity(ctx, rep.Fingerprint.NodeName, allowShared); err != nil {
		log.Printf("rejected report node=%s peerCN=%q: %v", rep.Fingerprint.NodeName, verifiedCN, err)
		metricNode := verifiedCN
		if metricNode == "" {
			metricNode = unverifiedMetricLabel
		}
		s.reportsTotal.WithLabelValues(metricNode, "false").Inc()
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	results, ok := s.ingestReport(ctx, rep, time.Now())
	if !ok {
		return &telemetrypb.IngestAck{Accepted: false}, nil
	}
	return buildAck(rep.Fingerprint.NodeName, results, time.Now()), nil
}

// StreamReports handles bidirectional streaming gRPC SignedReport ingestion.
func (s *Server) StreamReports(stream grpc.BidiStreamingServer[telemetrypb.SignedReport, telemetrypb.IngestAck]) error {
	ctx := stream.Context()
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		rep, perr := transport.ProtoToReport(req)
		if perr != nil || rep.Fingerprint.NodeName == "" || rep.Fingerprint.CohortID == "" {
			return status.Errorf(codes.InvalidArgument, "invalid SignedReport in stream: %v", perr)
		}
		s.mu.Lock()
		allowShared := s.insecureDev
		s.mu.Unlock()
		if verifiedCN, err := verifyPeerNodeIdentity(ctx, rep.Fingerprint.NodeName, allowShared); err != nil {
			log.Printf("rejected stream report node=%s peerCN=%q: %v", rep.Fingerprint.NodeName, verifiedCN, err)
			metricNode := verifiedCN
			if metricNode == "" {
				metricNode = unverifiedMetricLabel
			}
			s.reportsTotal.WithLabelValues(metricNode, "false").Inc()
			return status.Error(codes.PermissionDenied, err.Error())
		}
		now := time.Now()
		results, ok := s.ingestReport(ctx, rep, now)
		ack := &telemetrypb.IngestAck{Accepted: ok}
		if ok {
			ack = buildAck(rep.Fingerprint.NodeName, results, now)
		}
		if err := stream.Send(ack); err != nil {
			return err
		}
	}
}

func buildAck(node string, results []verifier.ComparisonResult, now time.Time) *telemetrypb.IngestAck {
	ack := &telemetrypb.IngestAck{Accepted: true}
	nowMs := uint64(now.UnixMilli())
	for _, r := range results {
		if r.NodeName == node {
			ack.Verdict = transport.VerdictToProto(r, nowMs)
			break
		}
	}
	return ack
}

// SetInsecureDev toggles acceptance of shared DaemonSet client CNs ("kintegrity-agent"/"agent") for local dev only.
func (s *Server) SetInsecureDev(v bool) {
	s.mu.Lock()
	s.insecureDev = v
	s.mu.Unlock()
}

// SetWarmup sets a cold-start grace window suppressing N<3 StatusSuspicious escalations while workers join.
func (s *Server) SetWarmup(d time.Duration) {
	s.mu.Lock()
	s.warmup = d
	s.mu.Unlock()
}

// SetMaintenanceWindow activates or clears the declared maintenance/livepatch window relative to time.Now().
func (s *Server) SetMaintenanceWindow(d time.Duration) {
	s.mu.Lock()
	if d <= 0 {
		s.maintenanceUntil = time.Time{}
		s.maintenanceTargets = make(map[string]*fingerprint.Fingerprint)
	} else {
		s.maintenanceUntil = time.Now().Add(d)
		s.clearUnexpectedCohortLocked("")
	}
	s.mu.Unlock()
}

type unauthMigration struct {
	from string
	to   string
}

func appendUniqueComponent(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

func (s *Server) clearUnexpectedCohortLocked(targetCohort string) {
	for _, st := range s.states {
		if targetCohort == "" || st.UnexpectedCohortTo == targetCohort {
			st.UnexpectedCohortFrom = ""
			st.UnexpectedCohortTo = ""
		}
	}
}

// verifyPeerNodeIdentity returns the verified client certificate CommonName (or "" if unavailable in insecure-dev)
// alongside any identity mismatch error so callers never emit untrusted claimedNode strings into Prometheus labels.
func verifyPeerNodeIdentity(ctx context.Context, claimedNode string, allowSharedAgentCN bool) (verifiedCN string, err error) {
	if ctx == nil {
		if allowSharedAgentCN {
			return "", nil
		}
		return "", errors.New("missing gRPC peer context for mTLS verification")
	}
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		if allowSharedAgentCN {
			return "", nil
		}
		return "", errors.New("missing mTLS peer AuthInfo (fail-closed)")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		if allowSharedAgentCN {
			return "", nil
		}
		return "", errors.New("missing verified X.509 client certificate chain (fail-closed)")
	}
	cn := tlsInfo.State.VerifiedChains[0][0].Subject.CommonName
	if cn != "" && cn == claimedNode {
		return cn, nil
	}
	if allowSharedAgentCN && (cn == "kintegrity-agent" || cn == "agent") {
		return cn, nil
	}
	return cn, fmt.Errorf("mTLS certificate CN %q cannot submit reports for node %q", cn, claimedNode)
}

func (s *Server) ingestReport(_ context.Context, rep agent.SignedReport, now time.Time) ([]verifier.ComparisonResult, bool) {
	node := rep.Fingerprint.NodeName
	cohortID := rep.Fingerprint.CohortID

	key, hasKey := s.keys.KeyForNode(node)
	if !hasKey {
		log.Printf("rejected report from unprovisioned node=%s (no HMAC key K_i configured)", node)
		s.reportsTotal.WithLabelValues(unverifiedMetricLabel, "false").Inc()
		return nil, false
	}

	s.mu.Lock()
	evalCfg := s.cfg
	if !s.maintenanceUntil.IsZero() && !now.Before(s.maintenanceUntil) {
		s.maintenanceUntil = time.Time{}
		s.maintenanceTargets = make(map[string]*fingerprint.Fingerprint)
	}
	evalCfg.MaintenanceActive = s.cfg.MaintenanceActive || (!s.maintenanceUntil.IsZero() && now.Before(s.maintenanceUntil))
	if evalCfg.MaintenanceActive {
		evalCfg.MaintenanceTarget = s.maintenanceTargets[cohortID]
	}
	existingSt, hasState := s.states[node]
	if hasState && verifier.IsIdempotentRetry(rep, uint64(now.UnixMilli()), existingSt, evalCfg) {
		cohortKey := s.nodeCohort[node]
		var curResults []verifier.ComparisonResult
		if cohortKey != "" {
			curResults = append([]verifier.ComparisonResult(nil), s.latest[cohortKey]...)
		}
		if len(curResults) == 0 {
			curResults = []verifier.ComparisonResult{{
				NodeName:       node,
				CohortID:       cohortID,
				Status:         verifier.StatusOK,
				IntegrityValid: true,
				QuorumRatio:    1.0,
				Reason:         "idempotent retry acknowledged",
			}}
		}
		s.mu.Unlock()
		return curResults, true
	}
	var stForCheck *verifier.NodeState
	if hasState {
		candidate := *existingSt
		candidate.HMACKey = key
		stForCheck = &candidate
	} else {
		initialCounter := uint64(0)
		if rep.MonotonicCounter > 0 {
			initialCounter = rep.MonotonicCounter - 1
		}
		// Validate against an ephemeral candidate state so unauthenticated first packets
		// cannot pre-create or poison s.states[node].LastCounter.
		stForCheck = &verifier.NodeState{HMACKey: key, LastCounter: initialCounter}
	}

	restartedSession := verifier.IsRestartedSession(rep, stForCheck, evalCfg)
	if restartedSession {
		log.Printf("WARNING: session counter reset to %d node=%s prevCounter=%d lastSeen=%s",
			rep.MonotonicCounter, node, stForCheck.LastCounter, stForCheck.LastSeen.Format(time.RFC3339))
	}

	expectedMs := rep.Fingerprint.TimestampMs
	intervalViolation := false
	if stForCheck.LastReport != nil && !stForCheck.LastSeen.IsZero() && s.period > 0 {
		sinceLast := now.Sub(stForCheck.LastSeen)
		maxWindow := s.period + time.Duration(s.cfg.MaxJitterMs)*time.Millisecond
		// Compute signed generation spacing aligned with the 150ms agent coalesce window so legitimate
		// triggers / FIFO catch-ups (>= 150ms at capture time) are admitted, while sub-100ms floods fail.
		signedSpacingMs := int64(rep.Fingerprint.TimestampMs) - int64(stForCheck.LastReport.TimestampMs)
		rapidSubPeriodFlood := sinceLast < 100*time.Millisecond && len(rep.Fingerprint.AnomalyReasons) == 0 && signedSpacingMs < 150
		if (!restartedSession && sinceLast > maxWindow) || rapidSubPeriodFlood {
			intervalViolation = true
			expectedMs = uint64(stForCheck.LastSeen.Add(s.period).UnixMilli())
		}
	}

	cohortPolicyViolation := strings.TrimSpace(rep.Fingerprint.ELFBuildID) == ""
	if !cohortPolicyViolation {
		if s.whitelist != nil {
			for _, m := range rep.Fingerprint.LoadedWhitelistedModules {
				if _, ok := s.whitelist[m]; !ok {
					cohortPolicyViolation = true
					break
				}
				if expected, pinned := s.whitelistSrcVersion[m]; pinned && expected != "" {
					got := rep.Fingerprint.LoadedWhitelistedModuleSrcVersions[m]
					if got == "" || !strings.EqualFold(got, expected) {
						cohortPolicyViolation = true
						break
					}
				}
			}
		}
		expectedCohort := fingerprint.ComputeCohortIDFromMeta(
			rep.Fingerprint.ELFBuildID,
			rep.Fingerprint.Arch,
			rep.Fingerprint.NodePool,
			rep.Fingerprint.LoadedWhitelistedModules,
		)
		if cohortID != expectedCohort {
			cohortPolicyViolation = true
		}
	}

	// Validate packet authenticity, monotonic counter, entropy, and self-reported timestamp freshness independently
	// of delivery schedule so a transient >7.5s pause emits a one-time V_i(t)=0 alert without permanent lockout.
	packetValid := verifier.ValidateReportIntegrity(rep, uint64(now.UnixMilli()), rep.Fingerprint.TimestampMs, stForCheck, evalCfg)
	valid := packetValid && !intervalViolation && !cohortPolicyViolation
	clockSkewOnlyDuringMaint := false
	if evalCfg.MaintenanceActive && !packetValid && !cohortPolicyViolation {
		clockSkewOnlyDuringMaint = verifier.ValidateReportIntegrity(
			rep,
			rep.Fingerprint.TimestampMs, // isolates check from |t_recv - TimestampMs| > MaxJitterMs
			rep.Fingerprint.TimestampMs,
			stForCheck,
			evalCfg,
		)
	}
	if !valid {
		log.Printf("integrity check failed node=%s seq=%d expectedSeq=%d jitterMs=%d hmacLen=%d policyViolation=%v dyn=%v",
			node, rep.MonotonicCounter, stForCheck.LastCounter+1, now.UnixMilli()-int64(expectedMs), len(rep.HMACSignature), cohortPolicyViolation, rep.Fingerprint.EDyn)
	}
	if valid {
		if !hasState {
			existingSt = &verifier.NodeState{HMACKey: append([]byte(nil), key...)}
			s.states[node] = existingSt
		} else {
			existingSt.HMACKey = append([]byte(nil), key...)
		}
		existingSt.LastCounter = rep.MonotonicCounter
		existingSt.LastHMAC = append([]byte(nil), rep.HMACSignature...)
		existingSt.LastSeen = now
		existingSt.IntegrityFailed = false
		fpCopy := rep.Fingerprint
		existingSt.LastReport = &fpCopy
		dynCopy := append([]float64(nil), rep.Fingerprint.EDyn...)
		existingSt.DynHistory = append(existingSt.DynHistory, dynCopy)
		if len(existingSt.DynHistory) > verifier.MaxDynHistoryWindow {
			existingSt.DynHistory = existingSt.DynHistory[len(existingSt.DynHistory)-verifier.MaxDynHistoryWindow:]
		}
	} else if hasState {
		existingSt.IntegrityFailed = true
		if packetValid && intervalViolation && !cohortPolicyViolation {
			// Advance LastSeen/LastCounter after a genuine overdue packet so subsequent on-time reports recover.
			existingSt.HMACKey = append([]byte(nil), key...)
			existingSt.LastCounter = rep.MonotonicCounter
			existingSt.LastSeen = now
			fpCopy := rep.Fingerprint
			existingSt.LastReport = &fpCopy
		}
	}

	if !valid {
		// Unverified report (even on first registration) never mutates s.states or cohort state
		// and never trusts the incoming CohortID as a Prometheus label (prevents label cardinality DoS).
		knownCohort := s.nodeCohort[node]
		metricCohort := knownCohort
		if metricCohort == "" {
			metricCohort = "unverified"
		}
		status := verifier.StatusCompromised
		reason := "report integrity/authenticity check V_i(t)=0 failed"
		suppressAlert := false
		if cohortPolicyViolation {
			reason = "report failed Control-Plane cohort_id / whitelist validation: V_i(t)=0"
		} else if evalCfg.MaintenanceActive && packetValid && intervalViolation && !cohortPolicyViolation {
			status = verifier.StatusSuspicious
			reason = "report arrived after maintenance restart pause (V_i(t)=0 suppressed during maintenance window)"
			suppressAlert = true
		} else if clockSkewOnlyDuringMaint {
			status = verifier.StatusSuspicious
			reason = "report rejected during maintenance due to node clock skew (> tau_max; awaiting NTP sync)"
			suppressAlert = true
		}
		res := verifier.ComparisonResult{
			NodeName:       node,
			CohortID:       metricCohort,
			Status:         status,
			IntegrityValid: false,
			Reason:         reason,
		}
		if hasState && knownCohort != "" {
			s.upsertLatestNodeResultLocked(knownCohort, res)
			s.cohortEvalGen[knownCohort]++
		}
		s.nodeStatus.WithLabelValues(res.NodeName, metricCohort).Set(float64(res.Status))
		s.nodeQuorum.WithLabelValues(res.NodeName, metricCohort).Set(0)
		s.nodeDev.WithLabelValues(res.NodeName, metricCohort).Set(res.MedianDeviation)
		s.mu.Unlock()
		s.reportsTotal.WithLabelValues(node, "false").Inc()
		if !suppressAlert {
			s.alerter.Dispatch(res, now)
		}
		return []verifier.ComparisonResult{res}, true
	}

	oldCohort, hasOld := s.nodeCohort[node]
	if hasOld && oldCohort != cohortID {
		s.evictFromCohortLocked(node, oldCohort)
		if !evalCfg.MaintenanceActive {
			existingSt.UnexpectedCohortFrom = oldCohort
			existingSt.UnexpectedCohortTo = cohortID
		} else {
			existingSt.UnexpectedCohortFrom = ""
			existingSt.UnexpectedCohortTo = ""
		}
	} else {
		if !hasOld {
			s.nodeStatus.DeleteLabelValues(node, "unverified")
			s.nodeQuorum.DeleteLabelValues(node, "unverified")
			s.nodeDev.DeleteLabelValues(node, "unverified")
		}
		if evalCfg.MaintenanceActive {
			existingSt.UnexpectedCohortFrom = ""
			existingSt.UnexpectedCohortTo = ""
		}
	}
	if evalCfg.MaintenanceActive {
		s.clearUnexpectedCohortLocked("")
	}
	s.nodeCohort[node] = cohortID

	if _, exists := s.cohorts[cohortID]; !exists {
		s.cohorts[cohortID] = make(map[string]fingerprint.Fingerprint)
	}
	if _, exists := s.prevCohorts[cohortID]; !exists {
		s.prevCohorts[cohortID] = make(map[string]fingerprint.Fingerprint)
	}

	prevSnapshot := make(map[string]fingerprint.Fingerprint, len(s.prevCohorts[cohortID]))
	for k, v := range s.prevCohorts[cohortID] {
		prevSnapshot[k] = v
	}

	s.cohorts[cohortID][node] = rep.Fingerprint

	deadline := s.period + time.Duration(s.cfg.MaxJitterMs)*time.Millisecond
	snapshot := make([]fingerprint.Fingerprint, 0, len(s.cohorts[cohortID]))
	snapshotByNode := make(map[string]fingerprint.Fingerprint, len(s.cohorts[cohortID]))
	unauthMigs := make(map[string]unauthMigration)
	for n, fp := range s.cohorts[cohortID] {
		if n != node {
			if peerSt, ok := s.states[n]; ok {
				if peerSt.IntegrityFailed {
					// Exclude nodes whose latest report failed V_i(t)=0 so peer ticks cannot flap status 1 -> 0.
					continue
				}
				if deadline > 0 && !peerSt.LastSeen.IsZero() && now.Sub(peerSt.LastSeen) > deadline {
					// Exclude watchdog-expired nodes so stale clean snapshots never participate or flap back to OK.
					continue
				}
			}
		}
		if st := s.states[n]; st != nil && st.UnexpectedCohortFrom != "" && !evalCfg.MaintenanceActive {
			unauthMigs[n] = unauthMigration{from: st.UnexpectedCohortFrom, to: st.UnexpectedCohortTo}
		}
		snapshot = append(snapshot, fp)
		snapshotByNode[n] = fp
	}
	ref := s.baselines[cohortID]
	coldStartWarmup := s.warmup > 0 && now.Sub(s.startTime) < s.warmup
	warmupActive := coldStartWarmup && len(snapshot) < 3
	allowSeedPrev := !warmupActive && !(evalCfg.RequireBaselineColdStart && ref == nil && (len(snapshotByNode) < 3 || coldStartWarmup))
	s.cohortEvalGen[cohortID]++
	evalGen := s.cohortEvalGen[cohortID]
	s.mu.Unlock()

	s.reportsTotal.WithLabelValues(node, "true").Inc()

	t0 := time.Now()
	results := verifier.EvaluateCohortWithHistory(snapshot, prevSnapshot, ref, evalCfg)
	s.cycleDur.Observe(time.Since(t0).Seconds())

	cleanNodes := make(map[string]struct{})
	var toDispatch []verifier.ComparisonResult
	for i := range results {
		if results[i].NodeName == node {
			results[i].IntegrityValid = true
		}
		if !evalCfg.MaintenanceActive {
			if mig, flagged := unauthMigs[results[i].NodeName]; flagged {
				wasOK := results[i].Status == verifier.StatusOK
				results[i].AnomalousComponents = appendUniqueComponent(results[i].AnomalousComponents, "cohort_migration")
				results[i].Status = verifier.StatusCompromised
				results[i].MedianDeviation = math.Max(results[i].MedianDeviation, evalCfg.ThetaDelta)
				results[i].QuorumRatio = 0.0
				migMsg := fmt.Sprintf("unexpected cohort change outside maintenance window (%s -> %s)", mig.from, mig.to)
				if results[i].Reason == "" || wasOK {
					results[i].Reason = migMsg
				} else {
					results[i].Reason = results[i].Reason + "; " + migMsg
				}
			}
		}
		res := results[i]
		if res.Status == verifier.StatusOK {
			cleanNodes[res.NodeName] = struct{}{}
		}
		if warmupActive && res.Status == verifier.StatusSuspicious {
			continue
		}
		if evalCfg.MaintenanceActive && res.Status == verifier.StatusSuspicious && res.Reason == verifier.ReasonRollingUpdateInProgress {
			continue
		}
		toDispatch = append(toDispatch, res)
	}

	s.mu.Lock()
	activeToDispatch := s.commitCohortResultsLocked(cohortID, evalGen, now, allowSeedPrev, results, toDispatch, cleanNodes, snapshotByNode)
	s.mu.Unlock()

	for _, res := range activeToDispatch {
		s.alerter.Dispatch(res, now)
	}
	return results, true
}

func (s *Server) isNodeEligibleForCommitLocked(node, cohortID string, now time.Time, deadline time.Duration) bool {
	st, exists := s.states[node]
	if !exists || s.nodeCohort[node] != cohortID {
		return false
	}
	if st.IntegrityFailed {
		return false
	}
	if deadline > 0 && !st.LastSeen.IsZero() && now.Sub(st.LastSeen) > deadline {
		return false
	}
	return true
}

func (s *Server) commitCohortResultsLocked(
	cohortID string,
	evalGen uint64,
	now time.Time,
	allowSeedPrev bool,
	results []verifier.ComparisonResult,
	toDispatch []verifier.ComparisonResult,
	cleanNodes map[string]struct{},
	snapshotByNode map[string]fingerprint.Fingerprint,
) []verifier.ComparisonResult {
	if evalGen != s.cohortEvalGen[cohortID] {
		return nil
	}
	deadline := s.period + time.Duration(s.cfg.MaxJitterMs)*time.Millisecond
	var activeResults []verifier.ComparisonResult
	for _, res := range results {
		if !s.isNodeEligibleForCommitLocked(res.NodeName, res.CohortID, now, deadline) {
			continue
		}
		activeResults = append(activeResults, res)
	}
	var activeToDispatch []verifier.ComparisonResult
	for _, res := range toDispatch {
		if !s.isNodeEligibleForCommitLocked(res.NodeName, res.CohortID, now, deadline) {
			continue
		}
		s.nodeDev.WithLabelValues(res.NodeName, res.CohortID).Set(res.MedianDeviation)
		s.nodeQuorum.WithLabelValues(res.NodeName, res.CohortID).Set(res.QuorumRatio)
		s.nodeStatus.WithLabelValues(res.NodeName, res.CohortID).Set(float64(res.Status))
		activeToDispatch = append(activeToDispatch, res)
	}
	if allowSeedPrev {
		for n := range cleanNodes {
			if !s.isNodeEligibleForCommitLocked(n, cohortID, now, deadline) {
				continue
			}
			if fp, ok := snapshotByNode[n]; ok && len(fp.AnomalyReasons) == 0 {
				if s.prevCohorts[cohortID] == nil {
					s.prevCohorts[cohortID] = make(map[string]fingerprint.Fingerprint)
				}
				s.prevCohorts[cohortID][n] = fp
			}
		}
	}
	pruned := make([]verifier.ComparisonResult, 0, len(s.latest[cohortID]))
	for _, existing := range s.latest[cohortID] {
		if _, exists := s.states[existing.NodeName]; exists && s.nodeCohort[existing.NodeName] == cohortID {
			pruned = append(pruned, existing)
		}
	}
	s.latest[cohortID] = pruned
	for _, res := range activeResults {
		s.upsertLatestNodeResultLocked(cohortID, res)
	}
	if len(s.latest[cohortID]) == 0 {
		delete(s.latest, cohortID)
	}
	return activeToDispatch
}

// upsertLatestNodeResultLocked updates or inserts res into s.latest[cohortID] while s.mu is held.
func (s *Server) upsertLatestNodeResultLocked(cohortID string, res verifier.ComparisonResult) {
	if cohortID == "" {
		return
	}
	cur := s.latest[cohortID]
	updated := make([]verifier.ComparisonResult, len(cur))
	copy(updated, cur)
	for i, existing := range updated {
		if existing.NodeName == res.NodeName {
			updated[i] = res
			s.latest[cohortID] = updated
			return
		}
	}
	s.latest[cohortID] = append(updated, res)
}

// evictFromCohortLocked removes node state from cohortID maps and Prometheus gauges while s.mu is held.
func (s *Server) evictFromCohortLocked(node, cohortID string) {
	if cohortID == "" {
		return
	}
	if m := s.cohorts[cohortID]; m != nil {
		delete(m, node)
	}
	if pm := s.prevCohorts[cohortID]; pm != nil {
		delete(pm, node)
	}
	if l := s.latest[cohortID]; len(l) > 0 {
		filtered := l[:0]
		for _, res := range l {
			if res.NodeName != node {
				filtered = append(filtered, res)
			}
		}
		if len(filtered) == 0 {
			delete(s.latest, cohortID)
		} else {
			s.latest[cohortID] = filtered
		}
	}
	if len(s.cohorts[cohortID]) == 0 {
		delete(s.cohorts, cohortID)
		delete(s.prevCohorts, cohortID)
		delete(s.latest, cohortID)
		delete(s.cohortEvalGen, cohortID)
	}
	s.nodeDev.DeleteLabelValues(node, cohortID)
	s.nodeQuorum.DeleteLabelValues(node, cohortID)
	s.nodeStatus.DeleteLabelValues(node, cohortID)
}

// RemoveNode evicts a deleted Kubernetes worker node from quorum cohorts, heartbeat state,
// and Prometheus gauge series so scale-down does not trigger phantom alerts or leak memory.
func (s *Server) RemoveNode(node string) {
	if node == "" {
		return
	}
	s.mu.Lock()
	cohortID := s.nodeCohort[node]
	delete(s.states, node)
	delete(s.nodeCohort, node)
	s.evictFromCohortLocked(node, cohortID)
	s.nodeStatus.DeleteLabelValues(node, "unverified")
	s.nodeQuorum.DeleteLabelValues(node, "unverified")
	s.nodeDev.DeleteLabelValues(node, "unverified")
	s.reportsTotal.DeletePartialMatch(prometheus.Labels{"node": node})
	s.alertsTotal.DeletePartialMatch(prometheus.Labels{"node": node})
	s.mu.Unlock()

	if s.alerter != nil {
		s.alerter.ForgetNode(node)
	}
	if s.k8sEvents != nil {
		s.k8sEvents.ForgetNode(node)
	}
	log.Printf("evicted deleted node=%s cohort=%s from verifier state", node, cohortID)
}

// ReconcileNodes evicts any tracked node absent from the latest Kubernetes API LIST snapshot.
func (s *Server) ReconcileNodes(active map[string]struct{}) {
	s.mu.Lock()
	var missing []string
	for n := range s.states {
		if _, ok := active[n]; !ok {
			missing = append(missing, n)
		}
	}
	s.mu.Unlock()
	for _, n := range missing {
		s.RemoveNode(n)
	}
}

// CheckHeartbeats flags any registered node whose telemetry silence exceeds period + maxJitter (Eq. 3.9).
func (s *Server) CheckHeartbeats(now time.Time) []verifier.ComparisonResult {
	deadline := s.period + time.Duration(s.cfg.MaxJitterMs)*time.Millisecond
	if deadline <= 0 {
		return nil
	}

	type staleNode struct {
		node     string
		cohortID string
		elapsed  time.Duration
	}
	var stale []staleNode

	s.mu.Lock()
	for node, st := range s.states {
		if st.LastSeen.IsZero() {
			continue
		}
		elapsed := now.Sub(st.LastSeen)
		if elapsed > deadline {
			stale = append(stale, staleNode{
				node:     node,
				cohortID: s.nodeCohort[node],
				elapsed:  elapsed,
			})
		}
	}
	s.mu.Unlock()

	var violations []verifier.ComparisonResult
	for _, item := range stale {
		res := verifier.ComparisonResult{
			NodeName:       item.node,
			CohortID:       item.cohortID,
			Status:         verifier.StatusCompromised,
			IntegrityValid: false,
			// Include live downtime in Reason for SIEM/Event.message; K8sEventEmitter.Emit keys eventName by stable category.
			Reason: fmt.Sprintf("agent heartbeat lost for %s (> %s): V_i(t)=0", item.elapsed.Round(time.Millisecond), deadline),
		}
		s.mu.Lock()
		st, exists := s.states[item.node]
		stillStale := exists && !st.LastSeen.IsZero() && now.Sub(st.LastSeen) > deadline
		maintActive := s.cfg.MaintenanceActive || (!s.maintenanceUntil.IsZero() && now.Before(s.maintenanceUntil))
		if stillStale {
			wasFailed := st.IntegrityFailed
			st.IntegrityFailed = true
			res.CohortID = s.nodeCohort[item.node]
			if maintActive {
				res.Status = verifier.StatusSuspicious
				res.Reason = fmt.Sprintf("agent heartbeat paused during declared maintenance window for %s (> %s)", now.Sub(st.LastSeen).Round(time.Millisecond), deadline)
			} else {
				res.Status = verifier.StatusCompromised
				res.Reason = fmt.Sprintf("agent heartbeat lost for %s (> %s): V_i(t)=0", now.Sub(st.LastSeen).Round(time.Millisecond), deadline)
			}
			s.nodeStatus.WithLabelValues(res.NodeName, res.CohortID).Set(float64(res.Status))
			s.nodeQuorum.WithLabelValues(res.NodeName, res.CohortID).Set(0)
			s.nodeDev.WithLabelValues(res.NodeName, res.CohortID).Set(res.MedianDeviation)
			s.upsertLatestNodeResultLocked(res.CohortID, res)
			if !wasFailed && res.CohortID != "" {
				s.cohortEvalGen[res.CohortID]++
			}
		}
		s.mu.Unlock()
		if !stillStale {
			continue
		}
		if !maintActive {
			s.alerter.Dispatch(res, now)
		}
		violations = append(violations, res)
	}
	return violations
}

// StartWatchdog periodically checks node heartbeats until ctx is canceled.
func (s *Server) StartWatchdog(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.CheckHeartbeats(now)
		}
	}
}

// MetricsHandler returns the read-only Prometheus /metrics and /healthz HTTP handler.
func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(s.registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", handleHealthz)
	return mux
}

// AdminHandler returns the restricted baseline/status/fingerprint administration HTTP handler.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/api/v1/baseline", s.handleBaseline)
	mux.HandleFunc("/api/v1/fingerprint", s.handleLatestFingerprint)
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	mux.HandleFunc("/api/v1/maintenance", s.handleMaintenance)
	return mux
}

// LoadBaselineFile loads an immutable JSON baseline Fingerprint (or array) from disk.
func (s *Server) LoadBaselineFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	var list []fingerprint.Fingerprint
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return fmt.Errorf("decode baseline array: %w", err)
		}
	} else {
		var single fingerprint.Fingerprint
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return fmt.Errorf("decode baseline object: %w", err)
		}
		list = []fingerprint.Fingerprint{single}
	}
	for i, fp := range list {
		if fp.CohortID == "" {
			return fmt.Errorf("baseline entry %d missing cohort_id", i)
		}
		if !verifier.HasValidDigestSchema(fp) {
			return fmt.Errorf("baseline entry %d (cohort=%s) has invalid digest schema", i, fp.CohortID)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, fp := range list {
		cp := fp
		s.baselines[fp.CohortID] = &cp
		s.clearUnexpectedCohortLocked(fp.CohortID)
	}
	return nil
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleBaseline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var fp fingerprint.Fingerprint
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&fp); err != nil {
		http.Error(w, "invalid baseline fingerprint", http.StatusBadRequest)
		return
	}
	if fp.CohortID == "" {
		http.Error(w, "cohort_id is required", http.StatusBadRequest)
		return
	}
	if !verifier.HasValidDigestSchema(fp) {
		http.Error(w, "invalid baseline digest schema: expected HText(1), DTables(1), PVFS(2) of 32-byte digests", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	fpCopy := fp
	s.baselines[fp.CohortID] = &fpCopy
	s.clearUnexpectedCohortLocked(fp.CohortID)
	s.mu.Unlock()

	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "registered", "cohort": fp.CohortID})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	snapshot := make(map[string][]verifier.ComparisonResult, len(s.latest))
	for k, v := range s.latest {
		cp := make([]verifier.ComparisonResult, len(v))
		copy(cp, v)
		snapshot[k] = cp
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(snapshot)
}

func (s *Server) handleLatestFingerprint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	node := r.URL.Query().Get("node")
	s.mu.Lock()
	st, ok := s.states[node]
	var fpCopy *fingerprint.Fingerprint
	if ok && st.LastReport != nil {
		cp := *st.LastReport
		fpCopy = &cp
	}
	s.mu.Unlock()
	if fpCopy == nil {
		http.Error(w, "fingerprint not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(fpCopy)
}

type maintenanceRequest struct {
	DurationS       int64                    `json:"duration_s"`
	PromoteBaseline bool                     `json:"promote_baseline,omitempty"`
	TargetBaseline  *fingerprint.Fingerprint `json:"target_baseline,omitempty"`
}

type maintenanceResponse struct {
	MaintenanceActive bool     `json:"maintenance_active"`
	DurationS         int64    `json:"duration_s"`
	MaintenanceUntil  string   `json:"maintenance_until,omitempty"`
	PromotedCohorts   []string `json:"promoted_cohorts,omitempty"`
}

func (s *Server) handleMaintenance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req maintenanceRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid maintenance payload", http.StatusBadRequest)
		return
	}
	if req.DurationS < 0 {
		http.Error(w, "duration_s must be non-negative", http.StatusBadRequest)
		return
	}
	if req.DurationS > 0 && req.PromoteBaseline {
		http.Error(w, "promote_baseline is only valid when closing maintenance with duration_s=0", http.StatusBadRequest)
		return
	}
	if req.DurationS == 0 && req.TargetBaseline != nil {
		http.Error(w, "target_baseline is only valid when opening maintenance with duration_s > 0", http.StatusBadRequest)
		return
	}
	if req.TargetBaseline != nil {
		if strings.TrimSpace(req.TargetBaseline.CohortID) == "" || !verifier.HasValidDigestSchema(*req.TargetBaseline) {
			http.Error(w, "invalid target_baseline: cohort_id and valid digest schema required", http.StatusBadRequest)
			return
		}
	}
	now := time.Now()
	s.mu.Lock()
	var promotedCohorts []string
	if req.DurationS == 0 && req.PromoteBaseline {
		deadline := s.period + time.Duration(s.cfg.MaxJitterMs)*time.Millisecond
		cohortSet := make(map[string]struct{}, len(s.baselines)+len(s.maintenanceTargets))
		for cid := range s.baselines {
			cohortSet[cid] = struct{}{}
		}
		for cid := range s.maintenanceTargets {
			cohortSet[cid] = struct{}{}
		}
		cohortIDs := make([]string, 0, len(cohortSet))
		for cid := range cohortSet {
			cohortIDs = append(cohortIDs, cid)
		}
		sort.Strings(cohortIDs)
		for _, cid := range cohortIDs {
			cohortNodes := s.cohorts[cid]
			if len(cohortNodes) == 0 {
				continue
			}
			latestByNode := make(map[string]verifier.ComparisonResult, len(s.latest[cid]))
			for _, lr := range s.latest[cid] {
				latestByNode[lr.NodeName] = lr
			}
			activeNames := make([]string, 0, len(cohortNodes))
			for nodeName := range cohortNodes {
				if s.isNodeEligibleForCommitLocked(nodeName, cid, now, deadline) {
					activeNames = append(activeNames, nodeName)
				}
			}
			if len(activeNames) != len(cohortNodes) {
				continue
			}
			sort.Strings(activeNames)
			validCohort := true
			activeFPs := make([]fingerprint.Fingerprint, 0, len(activeNames))
			target := s.maintenanceTargets[cid]
			for _, nodeName := range activeNames {
				fp := cohortNodes[nodeName]
				lr, hasLatest := latestByNode[nodeName]
				if !hasLatest || lr.Status != verifier.StatusOK || len(fp.AnomalyReasons) > 0 || !verifier.HasValidDigestSchema(fp) {
					validCohort = false
					break
				}
				if target != nil && verifier.PairwiseDistance(fp, *target, s.cfg) > s.cfg.Epsilon {
					validCohort = false
					break
				}
				activeFPs = append(activeFPs, fp)
			}
			if validCohort {
				for a := 0; a < len(activeFPs) && validCohort; a++ {
					for b := a + 1; b < len(activeFPs); b++ {
						if verifier.PairwiseDistance(activeFPs[a], activeFPs[b], s.cfg) > s.cfg.Epsilon {
							validCohort = false
							break
						}
					}
				}
			}
			if validCohort {
				canon := activeFPs[0]
				s.baselines[cid] = &canon
				promotedCohorts = append(promotedCohorts, cid)
			}
		}
		if len(promotedCohorts) == 0 {
			s.mu.Unlock()
			http.Error(w, "cannot promote baseline: no registered cohort has all nodes active and unanimously StatusOK within epsilon", http.StatusConflict)
			return
		}
	}
	if req.DurationS == 0 {
		s.maintenanceUntil = time.Time{}
		s.maintenanceTargets = make(map[string]*fingerprint.Fingerprint)
	} else {
		s.maintenanceUntil = now.Add(time.Duration(req.DurationS) * time.Second)
		s.clearUnexpectedCohortLocked("")
		if req.TargetBaseline != nil {
			targetCopy := *req.TargetBaseline
			s.maintenanceTargets[targetCopy.CohortID] = &targetCopy
		} else {
			s.maintenanceTargets = make(map[string]*fingerprint.Fingerprint)
		}
	}
	until := s.maintenanceUntil
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	resp := maintenanceResponse{
		MaintenanceActive: req.DurationS > 0,
		DurationS:         req.DurationS,
		PromotedCohorts:   promotedCohorts,
	}
	if !until.IsZero() {
		resp.MaintenanceUntil = until.UTC().Format(time.RFC3339)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func resolvePath(dir, name string) string {
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

func readKeysDir(keysDir string) (map[string][]byte, []byte, error) {
	entries, err := os.ReadDir(keysDir)
	if err != nil {
		return nil, nil, fmt.Errorf("read hmac keys dir %s: %w", keysDir, err)
	}
	nodeKeys := make(map[string][]byte)
	var defaultKey []byte
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".key") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(keysDir, entry.Name()))
		if rerr != nil {
			return nil, nil, fmt.Errorf("read hmac key %s: %w", entry.Name(), rerr)
		}
		val := bytes.TrimSpace(raw)
		if len(val) < 16 {
			continue
		}
		nodeName := strings.TrimSuffix(entry.Name(), ".key")
		if nodeName == "default" || nodeName == "hmac" {
			defaultKey = val
		} else {
			nodeKeys[nodeName] = val
		}
	}
	return nodeKeys, defaultKey, nil
}

func loadKeyStore(flagKey, keyFile, keysDir string) (KeyStore, error) {
	ks := KeyStore{NodeKeys: make(map[string][]byte)}
	var dirDefaultKey []byte

	if keysDir != "" {
		nodeKeys, dirDef, err := readKeysDir(keysDir)
		if err != nil {
			return KeyStore{}, err
		}
		ks.NodeKeys = nodeKeys
		dirDefaultKey = dirDef
		if len(dirDefaultKey) >= 16 {
			ks.DefaultKey = append([]byte(nil), dirDefaultKey...)
		}
	}

	explicitDef := false
	if keyFile != "" {
		raw, err := os.ReadFile(keyFile)
		if err != nil {
			return KeyStore{}, fmt.Errorf("read hmac key file: %w", err)
		}
		val := bytes.TrimSpace(raw)
		if len(val) < 16 {
			return KeyStore{}, errors.New("hmac key file must contain at least 16 bytes")
		}
		ks.DefaultKey = val
		explicitDef = true
	} else if flagKey != "" {
		if len(flagKey) < 16 {
			return KeyStore{}, errors.New("hmac key flag must be at least 16 bytes")
		}
		ks.DefaultKey = []byte(flagKey)
		explicitDef = true
	} else if env := os.Getenv("KINTEGRITY_HMAC_KEY"); env != "" {
		if len(env) < 16 {
			return KeyStore{}, errors.New("KINTEGRITY_HMAC_KEY must be at least 16 bytes")
		}
		ks.DefaultKey = []byte(env)
		explicitDef = true
	}

	if len(ks.DefaultKey) == 0 && len(ks.NodeKeys) == 0 {
		return KeyStore{}, errors.New("HMAC key material is required (--hmac-keys-dir, --hmac-key-file, or KINTEGRITY_HMAC_KEY)")
	}
	if keysDir != "" {
		ks.reloader = &keyStoreReloader{
			dir:           keysDir,
			ttl:           30 * time.Second,
			missCooldown:  1 * time.Second,
			loadedAt:      time.Now(),
			nodeKeys:      copyKeyMap(ks.NodeKeys),
			dirDefaultKey: append([]byte(nil), dirDefaultKey...),
			explicitDef:   explicitDef,
		}
	}
	return ks, nil
}

func main() {
	grpcAddr := flag.String("grpc-addr", ":8443", "gRPC TLS 1.3 mTLS ingest listen address")
	metricsAddr := flag.String("metrics-addr", ":9090", "Read-only Prometheus metrics HTTP address")
	adminAddr := flag.String("admin-addr", "127.0.0.1:9091", "Loopback-restricted baseline/status admin HTTP address (empty disables)")
	baselineFile := flag.String("baseline-file", resolvePath("/etc/kintegrity/baseline", "baseline.json"), "Read-only immutable JSON baseline F_ref file")
	period := flag.Duration("period", 5*time.Second, "Expected agent telemetry heartbeat interval")
	warmup := flag.Duration("warmup", 15*time.Second, "Cold-start warmup window suppressing N<3 StatusSuspicious warnings")
	suppression := flag.Duration("suppress", 60*time.Second, "Alert suppression window")
	hmacKeyFlag := flag.String("hmac-key", "", "Default HMAC key (prefer --hmac-keys-dir or --hmac-key-file)")
	hmacKeyFile := flag.String("hmac-key-file", resolvePath("/etc/kintegrity/hmac", "hmac.key"), "Path to default HMAC key file")
	hmacKeysDir := flag.String("hmac-keys-dir", func() string {
		if st, err := os.Stat("/etc/kintegrity/hmac"); err == nil && st.IsDir() {
			return "/etc/kintegrity/hmac"
		}
		return ""
	}(), "Directory containing per-node <node>.key HMAC files")
	tlsCert := flag.String("tls-cert", resolvePath("/etc/kintegrity/certs", "tls.crt"), "Server TLS certificate path")
	tlsKey := flag.String("tls-key", resolvePath("/etc/kintegrity/certs", "tls.key"), "Server TLS private key path")
	tlsCA := flag.String("tls-ca", resolvePath("/etc/kintegrity/certs", "ca.crt"), "Client CA path for mutual TLS verification")
	insecureDev := flag.Bool("insecure-dev", false, "Allow plaintext gRPC for local non-production testing only")
	whitelistCSV := flag.String("whitelist", "overlay", "Comma-separated authoritative Control-Plane whitelisted kernel modules (name or name@srcversion)")
	evalModeFlag := flag.String("eval-mode", string(verifier.EvalModeFull), "Cohort evaluation mode (full|local-only|quorum-only)")
	requireBaselineColdStart := flag.Bool("require-baseline-coldstart", true, "Fail-safe cold-start divergence without F_ref/prevCohort to StatusSuspicious instead of inversion")
	maintenanceDuration := flag.Duration("maintenance-duration", 0, "Initial declared kernel maintenance/livepatch window duration (0s = inactive)")
	flag.Parse()

	evalMode := verifier.EvalMode(strings.TrimSpace(*evalModeFlag))
	switch evalMode {
	case verifier.EvalModeFull, verifier.EvalModeLocalOnly, verifier.EvalModeQuorumOnly:
	default:
		log.Fatalf("invalid --eval-mode %q: must be full, local-only, or quorum-only", *evalModeFlag)
	}

	keys, err := loadKeyStore(*hmacKeyFlag, *hmacKeyFile, *hmacKeysDir)
	if err != nil {
		log.Fatalf("load HMAC keys: %v", err)
	}

	k8sEmitter, err := alerter.NewK8sEventEmitterFromEnv()
	if err != nil {
		log.Printf("warning: k8s event emitter disabled: %v", err)
	}

	cfg := verifier.Config{
		StaticWeights:            []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:             []float64{0.02, 0.02, 0.01},
		MaxDynSpread:             []float64{100.0, 10000.0, 100.0},
		Epsilon:                  0.08,
		ThetaDelta:               0.15,
		MaxJitterMs:              2500,
		MinEntropy:               0.15,
		RequireBaselineColdStart: *requireBaselineColdStart,
		EvalMode:                 evalMode,
	}

	srv := NewServer(cfg, *period, keys, *suppression, func(ev alerter.SIEMAlert) {
		fmt.Println(alerter.FormatJSON(ev))
	}, k8sEmitter)
	srv.SetInsecureDev(*insecureDev)
	srv.SetWarmup(*warmup)
	if *maintenanceDuration > 0 {
		srv.SetMaintenanceWindow(*maintenanceDuration)
	}
	// Control Plane independently enforces both module names and pinned name@srcversion
	// against HMAC-authenticated KernelMetadata.whitelisted_module_srcversions;
	// full adaptive Ring 0 protection against /sys/module forgery still requires TPM 2.0 / Keylime.
	wl, wlSrc := fingerprint.ParseWhitelist(*whitelistCSV)
	srv.SetWhitelist(wl)
	srv.SetWhitelistSrcVersions(wlSrc)
	if *baselineFile != "" {
		if err := srv.LoadBaselineFile(*baselineFile); err != nil {
			log.Fatalf("load baseline file %s: %v", *baselineFile, err)
		}
		log.Printf("loaded read-only baseline file %s", *baselineFile)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.StartWatchdog(ctx, time.Second)
	if k8sEmitter != nil {
		go srv.StartEventWorker(ctx)
		go k8sEmitter.WatchDeletedNodes(ctx, srv.RemoveNode, srv.ReconcileNodes)
	}

	lis, err := net.Listen("tcp", *grpcAddr)
	if err != nil {
		log.Fatalf("listen gRPC %s: %v", *grpcAddr, err)
	}

	opts := []grpc.ServerOption{
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    30 * time.Second,
			Timeout: 10 * time.Second,
		}),
	}
	if !*insecureDev {
		tlsCfg, err := transport.BuildServerTLS(*tlsCert, *tlsKey, *tlsCA)
		if err != nil {
			log.Fatalf("configure TLS 1.3 mTLS server: %v", err)
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
	}
	grpcSrv := grpc.NewServer(opts...)
	telemetrypb.RegisterTelemetryIngestServiceServer(grpcSrv, srv)

	go func() {
		log.Printf("kintegrity-verifier gRPC listening addr=%s mtls_tls13=%v per_node_keys=%d",
			*grpcAddr, !*insecureDev, len(keys.NodeKeys))
		if err := grpcSrv.Serve(lis); err != nil {
			log.Fatalf("gRPC server error: %v", err)
		}
	}()

	var adminSrv *http.Server
	if *adminAddr != "" {
		adminSrv = &http.Server{
			Addr:              *adminAddr,
			Handler:           srv.AdminHandler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			log.Printf("kintegrity-verifier admin listening addr=%s", *adminAddr)
			if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("admin server error: %v", err)
			}
		}()
	}

	log.Printf("kintegrity-verifier metrics listening addr=%s", *metricsAddr)
	metricsSrv := &http.Server{
		Addr:              *metricsAddr,
		Handler:           srv.MetricsHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		if stopGRPCWithTimeout(grpcSrv, defaultGRPCShutdownTimeout) {
			log.Printf("warning: gRPC GracefulStop timed out after %s; forced Stop()", defaultGRPCShutdownTimeout)
		}
		if adminSrv != nil {
			_ = adminSrv.Close()
		}
		_ = metricsSrv.Close()
	}()
	if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("metrics server error: %v", err)
	}
}

const defaultGRPCShutdownTimeout = 5 * time.Second

// stopGRPCWithTimeout runs grpcSrv.GracefulStop() within timeout before falling back to
// grpcSrv.Stop() so long-lived StreamReports connections cannot stall process termination.
func stopGRPCWithTimeout(grpcSrv *grpc.Server, timeout time.Duration) (forced bool) {
	if grpcSrv == nil {
		return false
	}
	done := make(chan struct{})
	go func() {
		grpcSrv.GracefulStop()
		close(done)
	}()
	if timeout <= 0 {
		grpcSrv.Stop()
		<-done
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return false
	case <-timer.C:
		grpcSrv.Stop()
		<-done
		return true
	}
}
