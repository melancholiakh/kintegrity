package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/melancholiakh/kintegrity/internal/agent"
	"github.com/melancholiakh/kintegrity/internal/alerter"
	"github.com/melancholiakh/kintegrity/internal/fingerprint"
	"github.com/melancholiakh/kintegrity/internal/transport"
	"github.com/melancholiakh/kintegrity/internal/verifier"
	telemetrypb "github.com/melancholiakh/kintegrity/proto"
)

func buildNodePayload(nodeName string, kaslrBase uint64, compromised bool, seq uint64, key []byte) agent.SignedReport {
	layout := fingerprint.KernelLayout{
		BaseAddr:   kaslrBase,
		EndAddr:    kaslrBase + 0x1400000,
		ELFBuildID: "6.8.0-149-buildA",
		KernelVer:  "6.8.0-149-generic",
		NodePool:   "general",
		NodeName:   nodeName,
		Arch:       "amd64",
	}
	sysPtr := kaslrBase + 0x3a4200
	if compromised {
		sysPtr = 0xffffffffc0991200
	}
	events := []fingerprint.KernelTelemetryEvent{
		{EventType: 7, Index: 0, PtrAddr: kaslrBase + 0x148930},
		{EventType: 1, Index: 78, PtrAddr: sysPtr},
		{EventType: 4, Index: 1, PtrAddr: kaslrBase + 0x412100},
		{EventType: 5, Index: 2, PtrAddr: kaslrBase + 0x518040},
	}
	nowMs := uint64(time.Now().UnixMilli())
	fp := fingerprint.BuildFingerprint(layout, events, []float64{2.0, 1500.0, 18.5}, nowMs)
	return agent.SignedReport{
		Fingerprint:      fp,
		MonotonicCounter: seq,
		HMACSignature:    agent.ComputeReportHMAC(fp, seq, key),
	}
}

func generateTestMTLS(t *testing.T) (caPath, srvCertPath, srvKeyPath, cliCertPath, cliKeyPath string) {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kintegrity-test-ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(dir, "ca.crt")
	writePEM(t, caPath, "CERTIFICATE", caDER)

	issue := func(name string, eku x509.ExtKeyUsage, ips []net.IP) (string, string) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cPath := filepath.Join(dir, name+".crt")
		kPath := filepath.Join(dir, name+".key")
		writePEM(t, cPath, "CERTIFICATE", der)
		writePEM(t, kPath, "EC PRIVATE KEY", kDER)
		return cPath, kPath
	}

	srvCertPath, srvKeyPath = issue("verifier", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	cliCertPath, cliKeyPath = issue("agent", x509.ExtKeyUsageClientAuth, nil)
	return
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: typ, Bytes: der}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEndToEndGRPCTLS13QuorumAlertAndWatchdog(t *testing.T) {
	key1 := []byte("node1-secret-key-0123456789abcdef")
	key2 := []byte("node2-secret-key-0123456789abcdef")
	key3 := []byte("node3-secret-key-0123456789abcdef")
	keys := KeyStore{
		NodeKeys: map[string][]byte{
			"worker-01": key1,
			"worker-02": key2,
			"worker-03": key3,
		},
	}

	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}

	var mu sync.Mutex
	var alerts []alerter.SIEMAlert
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, func(ev alerter.SIEMAlert) {
		mu.Lock()
		alerts = append(alerts, ev)
		mu.Unlock()
	}, nil)
	srv.SetInsecureDev(true)

	metricsTS := httptest.NewServer(srv.MetricsHandler())
	defer metricsTS.Close()
	adminTS := httptest.NewServer(srv.AdminHandler())
	defer adminTS.Close()

	caPath, srvCert, srvKey, cliCert, cliKey := generateTestMTLS(t)
	srvTLS, err := transport.BuildServerTLS(srvCert, srvKey, caPath)
	if err != nil {
		t.Fatalf("BuildServerTLS: %v", err)
	}
	cliTLS, err := transport.BuildClientTLS(cliCert, cliKey, caPath)
	if err != nil {
		t.Fatalf("BuildClientTLS: %v", err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(srvTLS)))
	telemetrypb.RegisterTelemetryIngestServiceServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cliTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := telemetrypb.NewTelemetryIngestServiceClient(conn)

	// Public :9090 metrics endpoint must NOT expose baseline/status admin routes.
	clean1 := buildNodePayload("worker-01", 0xffffffff81000000, false, 1, key1)
	baseRaw, _ := json.Marshal(clean1.Fingerprint)
	unauthResp, err := http.Post(metricsTS.URL+"/api/v1/baseline", "application/json", bytes.NewReader(baseRaw))
	if err != nil || unauthResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /api/v1/baseline on MetricsHandler, got err=%v resp=%v", err, unauthResp)
	}
	if unauthResp != nil {
		unauthResp.Body.Close()
	}

	// Register baseline F_ref on isolated admin handler.
	baseResp, err := http.Post(adminTS.URL+"/api/v1/baseline", "application/json", bytes.NewReader(baseRaw))
	if err != nil || baseResp.StatusCode != http.StatusCreated {
		t.Fatalf("register baseline on AdminHandler failed: err=%v resp=%v", err, baseResp)
	}
	baseResp.Body.Close()

	// Send clean nodes via gRPC StreamReports over TLS 1.3 mTLS
	stream, err := client.StreamReports(context.Background())
	if err != nil {
		t.Fatalf("StreamReports: %v", err)
	}
	for _, rep := range []agent.SignedReport{
		clean1,
		buildNodePayload("worker-02", 0xffffffff85200000, false, 1, key2),
	} {
		if err := stream.Send(transport.ReportToProto(rep)); err != nil {
			t.Fatalf("stream.Send: %v", err)
		}
		ack, err := stream.Recv()
		if err != nil || !ack.Accepted || ack.Verdict.Status != telemetrypb.VerdictStatus_VERDICT_OK {
			t.Fatalf("expected clean ACK VERDICT_OK, got ack=%+v err=%v", ack, err)
		}
	}

	// Send compromised worker-03 via unary SubmitReport
	ack3, err := client.SubmitReport(context.Background(), transport.ReportToProto(buildNodePayload("worker-03", 0xffffffff89400000, true, 1, key3)))
	if err != nil || !ack3.Accepted {
		t.Fatalf("SubmitReport worker-03 failed: ack=%+v err=%v", ack3, err)
	}
	if ack3.Verdict.Status != telemetrypb.VerdictStatus_VERDICT_COMPROMISED || len(ack3.Verdict.AnomalousComponents) == 0 {
		t.Fatalf("expected VERDICT_COMPROMISED with anomalous_components, got %+v", ack3.Verdict)
	}

	mu.Lock()
	alertCount := len(alerts)
	firstAlert := alerts[0]
	mu.Unlock()
	if alertCount != 1 || len(firstAlert.AnomalousComponents) == 0 {
		t.Fatalf("expected 1 CRITICAL SIEM alert with AnomalousComponents, got count=%d alert=%+v", alertCount, firstAlert)
	}

	// Verify heartbeat watchdog detects silent agent kill (> period + maxJitter)
	violations := srv.CheckHeartbeats(time.Now().Add(9 * time.Second))
	if len(violations) != 3 {
		t.Fatalf("expected watchdog to flag 3 silent nodes, got %d", len(violations))
	}

	// Verify /metrics exports custom kintegrity Prometheus metrics
	mResp, err := http.Get(metricsTS.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics error: %v", err)
	}
	defer mResp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(mResp.Body)
	metricsBody := buf.String()
	for _, want := range []string{
		"kintegrity_ingest_reports_total",
		"kintegrity_node_deviation",
		"kintegrity_node_status",
		"kintegrity_alerts_total",
	} {
		if !strings.Contains(metricsBody, want) {
			t.Fatalf("missing Prometheus metric %q in /metrics output", want)
		}
	}
}

func TestLoadKeyStorePerNodeAndFailClosed(t *testing.T) {
	t.Setenv("KINTEGRITY_HMAC_KEY", "")
	if _, err := loadKeyStore("", "", ""); err == nil {
		t.Fatal("expected loadKeyStore to fail closed without key material")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "worker-01.key"), []byte("worker01-hmac-key-256bit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := loadKeyStore("", "", dir)
	if err != nil {
		t.Fatalf("loadKeyStore dir: %v", err)
	}
	if k, ok := ks.KeyForNode("worker-01"); !ok || string(k) != "worker01-hmac-key-256bit" {
		t.Fatalf("unexpected key for worker-01: %q ok=%v", string(k), ok)
	}
	if _, ok := ks.KeyForNode("worker-99"); ok {
		t.Fatal("unprovisioned node must not have key without default fallback")
	}
}

func TestFirstInvalidReportDoesNotPoisonCohortAndBaselineFileLoads(t *testing.T) {
	key1 := []byte("node1-secret-key-0123456789abcdef")
	keys := KeyStore{NodeKeys: map[string][]byte{"worker-01": key1}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, nil, nil)

	badRep := buildNodePayload("worker-01", 0xffffffff81000000, true, 99, key1)
	spoofedCohort := "spoofed-cardinality-flood"
	badRep.Fingerprint.CohortID = spoofedCohort
	badRep.HMACSignature[0] ^= 0xff // invalid V_i(t)=0 on very first report must not poison LastCounter=98 or Prometheus labels
	results, accepted := srv.ingestReport(context.Background(), badRep, time.Now())
	if !accepted || len(results) != 1 || results[0].Status != verifier.StatusCompromised || results[0].IntegrityValid {
		t.Fatalf("expected invalid first report to return StatusCompromised with IntegrityValid=false, got %+v accepted=%v", results, accepted)
	}
	if results[0].CohortID != "unverified" {
		t.Fatalf("expected unverified first report CohortID normalized to \"unverified\", got %q", results[0].CohortID)
	}
	if len(srv.cohorts[spoofedCohort]) != 0 {
		t.Fatalf("expected unverified first report NOT to populate s.cohorts, got %d entries", len(srv.cohorts[spoofedCohort]))
	}
	if _, poisoned := srv.states["worker-01"]; poisoned {
		t.Fatal("expected unverified first report NOT to create/poison s.states[worker-01]")
	}
	if mfs, err := srv.registry.Gather(); err == nil {
		for _, mf := range mfs {
			if mf.GetName() == "kintegrity_node_status" {
				for _, m := range mf.GetMetric() {
					for _, lp := range m.GetLabel() {
						if lp.GetName() == "cohort" && lp.GetValue() == spoofedCohort {
							t.Fatalf("unverified report leaked spoofed CohortID %q into Prometheus metric labels", spoofedCohort)
						}
					}
				}
			}
		}
	}

	// Legitimate seq=1 start must pass IntegrityValid (V_i=1, not blocked by spoofed seq=99) even with N=1 before baseline load.
	legitStart := buildNodePayload("worker-01", 0xffffffff81000000, false, 1, key1)
	if okRes, okAccepted := srv.ingestReport(context.Background(), legitStart, time.Now()); !okAccepted || len(okRes) != 1 || !okRes[0].IntegrityValid || okRes[0].Status == verifier.StatusCompromised {
		t.Fatalf("expected legitimate seq=1 report after spoofed first packet to pass V_i(t)=1, got %+v accepted=%v", okRes, okAccepted)
	}

	// Subsequent invalid report from known worker-01 with spoofed CohortID must record metric under known nodeCohort, never "spoofed-cohort".
	badKnown := buildNodePayload("worker-01", 0xffffffff81000000, true, 2, key1)
	badKnown.Fingerprint.CohortID = "spoofed-cohort"
	badKnown.HMACSignature[0] ^= 0xff
	if badRes, badAccepted := srv.ingestReport(context.Background(), badKnown, time.Now().Add(5*time.Second)); !badAccepted || len(badRes) != 1 || badRes[0].IntegrityValid || badRes[0].CohortID != legitStart.Fingerprint.CohortID {
		t.Fatalf("expected known-node invalid report to keep known CohortID %q, got %+v accepted=%v", legitStart.Fingerprint.CohortID, badRes, badAccepted)
	}
	mRec := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if strings.Contains(mRec.Body.String(), `cohort="spoofed-cohort"`) {
		t.Fatalf("spoofed CohortID leaked into /metrics output:\n%s", mRec.Body.String())
	}
	statusRec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(statusRec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if statusRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/v1/status, got %d", statusRec.Code)
	}
	var statusMap map[string][]verifier.ComparisonResult
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusMap); err != nil {
		t.Fatalf("decode /api/v1/status: %v", err)
	}
	foundCompromised := false
	for _, r := range statusMap[legitStart.Fingerprint.CohortID] {
		if r.NodeName == "worker-01" && r.Status == verifier.StatusCompromised && !r.IntegrityValid {
			foundCompromised = true
		}
	}
	if !foundCompromised {
		t.Fatalf("expected /api/v1/status to report StatusCompromised and IntegrityValid=false after V_i(t)=0, got %+v", statusMap)
	}

	// Verify LoadBaselineFile
	clean := buildNodePayload("worker-01", 0xffffffff81000000, false, 1, key1)
	bPath := filepath.Join(t.TempDir(), "baseline.json")
	raw, _ := json.Marshal(clean.Fingerprint)
	if err := os.WriteFile(bPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.LoadBaselineFile(bPath); err != nil {
		t.Fatalf("LoadBaselineFile failed: %v", err)
	}
	if srv.baselines[clean.Fingerprint.CohortID] == nil {
		t.Fatalf("expected baseline loaded for cohort %s", clean.Fingerprint.CohortID)
	}

	// Verify peer mTLS certificate CN impersonation guard
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "worker-02"}}
	badPeerCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}},
		},
	})
	if cn, err := verifyPeerNodeIdentity(badPeerCtx, "worker-03", false); err == nil || cn != "worker-02" {
		t.Fatalf("expected CN=worker-02 impersonating worker-03 to be rejected with cn=worker-02, got cn=%q err=%v", cn, err)
	}
	if cn, err := verifyPeerNodeIdentity(badPeerCtx, "worker-02", false); err != nil || cn != "worker-02" {
		t.Fatalf("expected matching CN=worker-02 to be accepted, got cn=%q err=%v", cn, err)
	}
	sharedLeaf := &x509.Certificate{Subject: pkix.Name{CommonName: "kintegrity-agent"}}
	sharedPeerCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{sharedLeaf}}},
		},
	})
	if cn, err := verifyPeerNodeIdentity(sharedPeerCtx, "worker-02", false); err == nil || cn != "kintegrity-agent" {
		t.Fatalf("expected shared CN=kintegrity-agent to be rejected in production mode, got cn=%q err=%v", cn, err)
	}
	if cn, err := verifyPeerNodeIdentity(sharedPeerCtx, "worker-02", true); err != nil || cn != "kintegrity-agent" {
		t.Fatalf("expected shared CN=kintegrity-agent to be accepted in insecure-dev mode, got cn=%q err=%v", cn, err)
	}
	if cn, err := verifyPeerNodeIdentity(context.Background(), "worker-02", false); err == nil || cn != "" {
		t.Fatalf("expected missing TLSInfo to fail closed in production mode, got cn=%q err=%v", cn, err)
	}

	// Verify legitimate early EVT_MODULE_LOAD trigger (200ms after prior tick) passes V_i(t)=1
	key2 := []byte("node2-secret-key-0123456789abcdef")
	srv2 := NewServer(cfg, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"worker-02": key2}}, 60*time.Second, nil, nil)
	t0 := time.Now()
	r1 := buildNodePayload("worker-02", 0xffffffff81000000, false, 1, key2)
	_, ok1 := srv2.ingestReport(context.Background(), r1, t0)
	r2 := buildNodePayload("worker-02", 0xffffffff81000000, false, 2, key2)
	r2.Fingerprint.EDyn = []float64{3.0, 1520.0, 19.0}
	r2.HMACSignature = agent.ComputeReportHMAC(r2.Fingerprint, 2, key2)
	res2, ok2 := srv2.ingestReport(context.Background(), r2, t0.Add(200*time.Millisecond))
	if !ok1 || !ok2 || len(res2) != 1 || !res2[0].IntegrityValid {
		t.Fatalf("expected legitimate early module-load report (200ms) to pass V_i(t), got ok2=%v res=%+v", ok2, res2)
	}

	// Trigger arriving 40ms after a delayed periodic packet with 160ms capture spacing (>= 150ms coalesce window) must pass V_i(t)=1
	r3 := buildNodePayload("worker-02", 0xffffffff81000000, false, 3, key2)
	r3.Fingerprint.EDyn = []float64{3.6, 1545.0, 19.6}
	r3.Fingerprint.TimestampMs = r2.Fingerprint.TimestampMs + 160
	r3.HMACSignature = agent.ComputeReportHMAC(r3.Fingerprint, 3, key2)
	res3, ok3 := srv2.ingestReport(context.Background(), r3, t0.Add(240*time.Millisecond))
	if !ok3 || len(res3) != 1 || !res3[0].IntegrityValid {
		t.Fatalf("expected 160ms-spaced trigger report (sinceLast=40ms) to pass V_i(t), got ok3=%v res=%+v", ok3, res3)
	}

	// Verify RemoveNode evicts deleted Kubernetes nodes cleanly
	srv2.RemoveNode("worker-02")
	if len(srv2.states) != 0 || len(srv2.cohorts[r1.Fingerprint.CohortID]) != 0 {
		t.Fatalf("expected RemoveNode to clean states and cohort maps")
	}
	if viols := srv2.CheckHeartbeats(t0.Add(30 * time.Second)); len(viols) != 0 {
		t.Fatalf("expected zero watchdog alerts after node deletion, got %d", len(viols))
	}

	// Verify M > N/2 mass compromise without F_ref persists across multiple ticks (prevCohorts preserved cleanly)
	massKeys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
		"w4": []byte("w4-secret-key-0123456789abcdefgh"),
	}}
	srvM := NewServer(cfg, 5*time.Second, massKeys, 60*time.Second, nil, nil)
	tm := time.Now()
	for _, n := range []string{"w1", "w2", "w3", "w4"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, massKeys.NodeKeys[n])
		srvM.ingestReport(context.Background(), rep, tm)
	}
	// Now compromise w2, w3, w4 simultaneously for 2 consecutive ticks without F_ref
	var tick2Res []verifier.ComparisonResult
	for tick := uint64(2); tick <= 3; tick++ {
		tm = tm.Add(5 * time.Second)
		for idx, n := range []string{"w1", "w2", "w3", "w4"} {
			rep := buildNodePayload(n, 0xffffffff81000000, idx > 0, tick, massKeys.NodeKeys[n])
			rep.Fingerprint.EDyn = []float64{2.0 + float64(tick), 1500.0 + float64(tick)*10, 18.5}
			rep.Fingerprint.TimestampMs = uint64(tm.UnixMilli())
			rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, tick, massKeys.NodeKeys[n])
			tick2Res, _ = srvM.ingestReport(context.Background(), rep, tm)
		}
	}
	for _, r := range tick2Res {
		if r.NodeName == "w1" && r.Status != verifier.StatusOK {
			t.Fatalf("expected minority clean node w1 preserved across tick 2 & 3, got status=%d", r.Status)
		}
		if r.NodeName != "w1" && r.Status != verifier.StatusCompromised {
			t.Fatalf("expected mass-compromised node %s to stay StatusCompromised on tick 3, got status=%d", r.NodeName, r.Status)
		}
	}

	// Verify recovery after transient network pause > 7.5s (no permanent lockout) and cohort migration eviction
	srvRec := NewServer(cfg, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"worker-02": key2}}, 60*time.Second, nil, nil)
	tRec := time.Now()
	p1 := buildNodePayload("worker-02", 0xffffffff81000000, false, 1, key2)
	p1.Fingerprint.TimestampMs = uint64(tRec.UnixMilli())
	p1.HMACSignature = agent.ComputeReportHMAC(p1.Fingerprint, 1, key2)
	if res, ok := srvRec.ingestReport(context.Background(), p1, tRec); !ok || !res[0].IntegrityValid {
		t.Fatalf("initial report failed: ok=%v res=%+v", ok, res)
	}
	// Pause 10s (> 7.5s maxWindow): overdue report flags V_i(t)=0 once, then next on-time report recovers
	tLate := tRec.Add(10 * time.Second)
	p2 := buildNodePayload("worker-02", 0xffffffff81000000, false, 2, key2)
	p2.Fingerprint.EDyn = []float64{3.1, 1540.0, 19.2}
	p2.Fingerprint.TimestampMs = uint64(tLate.UnixMilli())
	p2.HMACSignature = agent.ComputeReportHMAC(p2.Fingerprint, 2, key2)
	if res, ok := srvRec.ingestReport(context.Background(), p2, tLate); !ok || res[0].IntegrityValid {
		t.Fatalf("expected overdue report to fail V_i(t)=0 once, got ok=%v res=%+v", ok, res)
	}
	tRecover := tLate.Add(5 * time.Second)
	p3 := buildNodePayload("worker-02", 0xffffffff81000000, false, 3, key2)
	p3.Fingerprint.EDyn = []float64{4.2, 1590.0, 20.1}
	p3.Fingerprint.TimestampMs = uint64(tRecover.UnixMilli())
	p3.HMACSignature = agent.ComputeReportHMAC(p3.Fingerprint, 3, key2)
	if res, ok := srvRec.ingestReport(context.Background(), p3, tRecover); !ok || !res[0].IntegrityValid {
		t.Fatalf("expected node to recover after transient pause without permanent lockout, got ok=%v res=%+v", ok, res)
	}
	// Migrate worker-02 to a new cohort via NodePool change and recomputed CohortID
	oldCohort := p3.Fingerprint.CohortID
	tMig := tRecover.Add(5 * time.Second)
	p4 := buildNodePayload("worker-02", 0xffffffff81000000, false, 4, key2)
	p4.Fingerprint.NodePool = "gpu"
	p4.Fingerprint.CohortID = fingerprint.ComputeCohortIDFromMeta(p4.Fingerprint.ELFBuildID, p4.Fingerprint.Arch, p4.Fingerprint.NodePool, p4.Fingerprint.LoadedWhitelistedModules)
	p4.Fingerprint.EDyn = []float64{5.3, 1610.0, 21.0}
	p4.Fingerprint.TimestampMs = uint64(tMig.UnixMilli())
	p4.HMACSignature = agent.ComputeReportHMAC(p4.Fingerprint, 4, key2)
	if res, ok := srvRec.ingestReport(context.Background(), p4, tMig); !ok || !res[0].IntegrityValid {
		t.Fatalf("cohort migration report failed: ok=%v res=%+v", ok, res)
	}
	if _, ghost := srvRec.cohorts[oldCohort]["worker-02"]; ghost {
		t.Fatalf("expected worker-02 evicted from old cohort %s after CohortID change", oldCohort)
	}

	// Verify watchdog-expired node does not flap back to 0 when other cohort peers report
	wdKeys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
	}}
	srvWD := NewServer(cfg, 5*time.Second, wdKeys, 60*time.Second, nil, nil)
	// Seed w1 at capture time t0 = now - 1500ms, then replay a FIFO-buffered w1 report captured at t0 + 1500ms arriving 20ms later.
	tStart := time.Now()
	tCapture1 := tStart.Add(-1500 * time.Millisecond)
	rep1 := buildNodePayload("w1", 0xffffffff81000000, false, 1, wdKeys.NodeKeys["w1"])
	rep1.Fingerprint.TimestampMs = uint64(tCapture1.UnixMilli())
	rep1.HMACSignature = agent.ComputeReportHMAC(rep1.Fingerprint, 1, wdKeys.NodeKeys["w1"])
	if initRes, ok := srvWD.ingestReport(context.Background(), rep1, tStart); !ok || !initRes[0].IntegrityValid {
		t.Fatalf("expected initial w1 report admitted cleanly, got ok=%v res=%+v", ok, initRes)
	}
	catchUp := buildNodePayload("w1", 0xffffffff81000000, false, 2, wdKeys.NodeKeys["w1"])
	catchUp.Fingerprint.EDyn = []float64{2.4, 1520.0, 19.3}
	catchUp.Fingerprint.TimestampMs = uint64(tStart.UnixMilli())
	catchUp.HMACSignature = agent.ComputeReportHMAC(catchUp.Fingerprint, 2, wdKeys.NodeKeys["w1"])
	if cuRes, ok := srvWD.ingestReport(context.Background(), catchUp, tStart.Add(20*time.Millisecond)); !ok || !cuRes[0].IntegrityValid {
		t.Fatalf("expected FIFO catch-up packet with spaced TimestampMs admitted cleanly, got ok=%v res=%+v", ok, cuRes)
	}
	flood := buildNodePayload("w1", 0xffffffff81000000, false, 3, wdKeys.NodeKeys["w1"])
	flood.Fingerprint.EDyn = []float64{2.5, 1530.0, 19.4}
	flood.Fingerprint.TimestampMs = uint64(tStart.Add(15 * time.Millisecond).UnixMilli())
	flood.HMACSignature = agent.ComputeReportHMAC(flood.Fingerprint, 3, wdKeys.NodeKeys["w1"])
	if flRes, ok := srvWD.ingestReport(context.Background(), flood, tStart.Add(35*time.Millisecond)); !ok || flRes[0].IntegrityValid {
		t.Fatalf("expected sub-100ms unspaced flood to fail V_i(t)=0, got ok=%v res=%+v", ok, flRes)
	}
	for _, n := range []string{"w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, wdKeys.NodeKeys[n])
		rep.Fingerprint.TimestampMs = uint64(tStart.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, wdKeys.NodeKeys[n])
		srvWD.ingestReport(context.Background(), rep, tStart)
	}
	// Advance 9s without w2 reporting: CheckHeartbeats flags w2 compromised
	tLater := tStart.Add(9 * time.Second)
	viols := srvWD.CheckHeartbeats(tLater)
	if len(viols) != 3 { // w1, w2, w3 all silent for 9s
		t.Fatalf("expected 3 silent nodes, got %d", len(viols))
	}
	// GET /api/v1/status must reflect StatusCompromised & IntegrityValid=false immediately after CheckHeartbeats
	wdStatusRec := httptest.NewRecorder()
	srvWD.AdminHandler().ServeHTTP(wdStatusRec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if wdStatusRec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 from /api/v1/status, got %d", wdStatusRec.Code)
	}
	var wdStatusMap map[string][]verifier.ComparisonResult
	if err := json.Unmarshal(wdStatusRec.Body.Bytes(), &wdStatusMap); err != nil {
		t.Fatalf("decode /api/v1/status response: %v", err)
	}
	checkedNodes := 0
	for _, list := range wdStatusMap {
		for _, r := range list {
			if r.NodeName == "w1" || r.NodeName == "w2" || r.NodeName == "w3" {
				checkedNodes++
				if r.Status != verifier.StatusCompromised || r.IntegrityValid {
					t.Fatalf("expected /api/v1/status node %s compromised with IntegrityValid=false after CheckHeartbeats, got %+v", r.NodeName, r)
				}
			}
		}
	}
	if checkedNodes != 3 {
		t.Fatalf("expected 3 watchdog-flagged nodes in /api/v1/status, got %d (%+v)", checkedNodes, wdStatusMap)
	}
	// Now w1 and w3 report on time, w2 stays silent; w2 must NOT be re-evaluated into StatusOK
	for _, n := range []string{"w1", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 2, wdKeys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{3.5, 1600.0, 21.0}
		rep.Fingerprint.TimestampMs = uint64(tLater.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 2, wdKeys.NodeKeys[n])
		res, _ := srvWD.ingestReport(context.Background(), rep, tLater)
		for _, r := range res {
			if r.NodeName == "w2" {
				t.Fatalf("expected watchdog-expired w2 excluded from active cohort snapshot, got %+v", r)
			}
		}
	}

	// Verify V_i(t)=0 failure BEFORE watchdog expiry still excludes peer from next peer tick (no 1 -> 0 flapping)
	flKeys := KeyStore{NodeKeys: map[string][]byte{
		"n1": []byte("n1-secret-key-0123456789abcdefgh"),
		"n2": []byte("n2-secret-key-0123456789abcdefgh"),
		"n3": []byte("n3-secret-key-0123456789abcdefgh"),
	}}
	srvFl := NewServer(cfg, 5*time.Second, flKeys, 60*time.Second, nil, nil)
	tFl := time.Now()
	for _, n := range []string{"n1", "n2", "n3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, flKeys.NodeKeys[n])
		rep.Fingerprint.TimestampMs = uint64(tFl.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, flKeys.NodeKeys[n])
		srvFl.ingestReport(context.Background(), rep, tFl)
	}
	// n2 sends forged HMAC (V_i=0), then 500ms later n1 sends valid tick: n2 must NOT be included or flap to OK.
	badN2 := buildNodePayload("n2", 0xffffffff81000000, false, 2, flKeys.NodeKeys["n2"])
	badN2.Fingerprint.EDyn = []float64{2.9, 1540.0, 19.8}
	badN2.Fingerprint.TimestampMs = uint64(tFl.Add(500 * time.Millisecond).UnixMilli())
	badN2.HMACSignature[0] ^= 0xff
	srvFl.ingestReport(context.Background(), badN2, tFl.Add(500*time.Millisecond))

	nextN1 := buildNodePayload("n1", 0xffffffff81000000, false, 2, flKeys.NodeKeys["n1"])
	nextN1.Fingerprint.EDyn = []float64{3.2, 1560.0, 20.1}
	nextN1.Fingerprint.TimestampMs = uint64(tFl.Add(1 * time.Second).UnixMilli())
	nextN1.HMACSignature = agent.ComputeReportHMAC(nextN1.Fingerprint, 2, flKeys.NodeKeys["n1"])
	resFl, _ := srvFl.ingestReport(context.Background(), nextN1, tFl.Add(1*time.Second))
	for _, r := range resFl {
		if r.NodeName == "n2" {
			t.Fatalf("expected IntegrityFailed node n2 excluded from active cohort snapshot to avoid 1->0 flap, got %+v", r)
		}
	}

	// Verify session-reset counter=1 flood (<100ms, spacing<500ms) is caught by rapidSubPeriodFlood
	resetFlood := buildNodePayload("n1", 0xffffffff81000000, false, 1, flKeys.NodeKeys["n1"])
	resetFlood.Fingerprint.EDyn = []float64{4.1, 1580.0, 20.4}
	resetFlood.Fingerprint.TimestampMs = uint64(tFl.Add(1020 * time.Millisecond).UnixMilli())
	resetFlood.HMACSignature = agent.ComputeReportHMAC(resetFlood.Fingerprint, 1, flKeys.NodeKeys["n1"])
	rfRes, _ := srvFl.ingestReport(context.Background(), resetFlood, tFl.Add(1020*time.Millisecond))
	if len(rfRes) != 1 || rfRes[0].IntegrityValid {
		t.Fatalf("expected sub-100ms restartedSession reset flood to fail V_i(t)=0, got %+v", rfRes)
	}
}

func TestRemoveNodePreventsGhostHeartbeatMetricAndCleansAlerter(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w-del": []byte("w-del-secret-key-0123456789abcd"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, time.Hour, nil, nil)
	t0 := time.Now()
	rep := buildNodePayload("w-del", 0xffffffff81000000, false, 1, keys.NodeKeys["w-del"])
	rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys["w-del"])
	if _, ok := srv.ingestReport(context.Background(), rep, t0); !ok {
		t.Fatal("expected w-del report accepted")
	}

	srv.RemoveNode("w-del")
	srv.mu.Lock()
	if len(srv.cohorts) != 0 || len(srv.prevCohorts) != 0 || len(srv.latest) != 0 || len(srv.cohortEvalGen) != 0 {
		srv.mu.Unlock()
		t.Fatalf("expected empty cohort maps evicted on RemoveNode, got cohorts=%d prev=%d latest=%d gen=%d",
			len(srv.cohorts), len(srv.prevCohorts), len(srv.latest), len(srv.cohortEvalGen))
	}
	srv.mu.Unlock()
	viols := srv.CheckHeartbeats(t0.Add(15 * time.Second))
	if len(viols) != 0 {
		t.Fatalf("expected 0 heartbeat violations for removed node, got %+v", viols)
	}

	rec := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, metric := range []string{"kintegrity_node_status", "kintegrity_node_deviation", "kintegrity_node_quorum_ratio"} {
		if strings.Contains(body, metric+`{`) && strings.Contains(body, `node="w-del"`) {
			for _, line := range strings.Split(body, "\n") {
				if strings.HasPrefix(line, metric+"{") && strings.Contains(line, `node="w-del"`) {
					t.Fatalf("expected no ghost Prometheus gauge %s for removed node w-del, got:\n%s", metric, line)
				}
			}
		}
	}
}

func TestCohortEvalGenSkipsStaleEvalOverwrite(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, time.Hour, nil, nil)
	t0 := time.Now()

	rep1 := buildNodePayload("w1", 0xffffffff81000000, false, 1, keys.NodeKeys["w1"])
	rep1.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	rep1.HMACSignature = agent.ComputeReportHMAC(rep1.Fingerprint, 1, keys.NodeKeys["w1"])
	res1, ok := srv.ingestReport(context.Background(), rep1, t0)
	if !ok || len(res1) != 1 {
		t.Fatalf("expected w1 report accepted, got ok=%v res=%+v", ok, res1)
	}
	cohortID := res1[0].CohortID

	srv.mu.Lock()
	genAfter1 := srv.cohortEvalGen[cohortID]
	srv.mu.Unlock()
	if genAfter1 != 1 {
		t.Fatalf("expected cohortEvalGen=1 after first ingest, got %d", genAfter1)
	}

	rep2 := buildNodePayload("w2", 0xffffffff84200000, false, 1, keys.NodeKeys["w2"])
	rep2.Fingerprint.TimestampMs = uint64(t0.Add(10 * time.Millisecond).UnixMilli())
	rep2.HMACSignature = agent.ComputeReportHMAC(rep2.Fingerprint, 1, keys.NodeKeys["w2"])
	res2, ok := srv.ingestReport(context.Background(), rep2, t0.Add(10*time.Millisecond))
	if !ok || len(res2) != 2 {
		t.Fatalf("expected 2-node cohort result, got ok=%v res=%+v", ok, res2)
	}
	srv.mu.Lock()
	genAfter2 := srv.cohortEvalGen[cohortID]
	latestLen := len(srv.latest[cohortID])
	srv.mu.Unlock()
	if genAfter2 != 2 || latestLen != 2 {
		t.Fatalf("expected cohortEvalGen=2 and latestLen=2, got gen=%d len=%d", genAfter2, latestLen)
	}
}

func TestCohortMigrationEvictsEmptyOldCohort(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w-mig": []byte("wmig-secret-key-0123456789abcdef"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, time.Hour, nil, nil)
	t0 := time.Now()

	rep1 := buildNodePayload("w-mig", 0xffffffff81000000, false, 1, keys.NodeKeys["w-mig"])
	rep1.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	rep1.HMACSignature = agent.ComputeReportHMAC(rep1.Fingerprint, 1, keys.NodeKeys["w-mig"])
	res1, ok := srv.ingestReport(context.Background(), rep1, t0)
	if !ok || len(res1) != 1 {
		t.Fatalf("expected first report accepted, got ok=%v res=%+v", ok, res1)
	}
	oldCohort := res1[0].CohortID

	rep2 := buildNodePayload("w-mig", 0xffffffff81000000, false, 2, keys.NodeKeys["w-mig"])
	rep2.Fingerprint.NodePool = "gpu-pool"
	rep2.Fingerprint.ELFBuildID = "6.8.0-150-buildB"
	migratedCohort := fingerprint.ComputeCohortIDFromMeta(rep2.Fingerprint.ELFBuildID, rep2.Fingerprint.Arch, rep2.Fingerprint.NodePool, rep2.Fingerprint.LoadedWhitelistedModules)
	rep2.Fingerprint.CohortID = migratedCohort
	rep2.Fingerprint.TimestampMs = uint64(t0.Add(5 * time.Second).UnixMilli())
	rep2.HMACSignature = agent.ComputeReportHMAC(rep2.Fingerprint, 2, keys.NodeKeys["w-mig"])
	res2, ok := srv.ingestReport(context.Background(), rep2, t0.Add(5*time.Second))
	if !ok || len(res2) != 1 || res2[0].CohortID != migratedCohort {
		t.Fatalf("expected migrated report accepted in new cohort %s, got ok=%v res=%+v", migratedCohort, ok, res2)
	}

	srv.mu.Lock()
	_, inCohorts := srv.cohorts[oldCohort]
	_, inPrev := srv.prevCohorts[oldCohort]
	_, inLatest := srv.latest[oldCohort]
	_, inGen := srv.cohortEvalGen[oldCohort]
	srv.mu.Unlock()
	if inCohorts || inPrev || inLatest || inGen {
		t.Fatalf("expected oldCohort %s evicted from all maps, got cohorts=%v prev=%v latest=%v gen=%v",
			oldCohort, inCohorts, inPrev, inLatest, inGen)
	}
}

func TestHandleBaselineRejectsOversizedBody(t *testing.T) {
	srv := NewServer(verifier.Config{}, 5*time.Second, KeyStore{}, time.Hour, nil, nil)
	oversized := `{"cohort_id":"c1","padding":"` + strings.Repeat("a", (1<<20)+1024) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/baseline", strings.NewReader(oversized))
	rec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for oversized baseline body, got %d", rec.Code)
	}
}

func TestHandleBaselineAcceptsSnakeCaseCohortID(t *testing.T) {
	srv := NewServer(verifier.Config{}, 5*time.Second, KeyStore{}, time.Hour, nil, nil)

	validFP := buildNodePayload("w1", 0xffffffff81000000, false, 1, []byte("w1-secret-key-0123456789abcdefgh")).Fingerprint
	validFP.CohortID = "cohort-test"
	validRaw, err := json.Marshal(validFP)
	if err != nil {
		t.Fatalf("marshal valid baseline: %v", err)
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/baseline", bytes.NewReader(validRaw))
	recOK := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for snake_case cohort_id with valid schema, got %d body=%s", recOK.Code, recOK.Body.String())
	}

	// Missing digest schema must be rejected with 400 Bad Request
	reqBadSchema := httptest.NewRequest(http.MethodPost, "/api/v1/baseline", strings.NewReader(`{"cohort_id":"cohort-bad-schema"}`))
	recBadSchema := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recBadSchema, reqBadSchema)
	if recBadSchema.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for incomplete baseline digest schema, got %d body=%s", recBadSchema.Code, recBadSchema.Body.String())
	}

	reqEmpty := httptest.NewRequest(http.MethodPost, "/api/v1/baseline", strings.NewReader(`{}`))
	recEmpty := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusBadRequest || !strings.Contains(recEmpty.Body.String(), "cohort_id is required") {
		t.Fatalf("expected 400 'cohort_id is required', got %d body=%s", recEmpty.Code, recEmpty.Body.String())
	}
}

func TestCommitCohortResultsLockedSkipsStaleGenAlertDispatch(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
	}}
	srv := NewServer(verifier.Config{}, 5*time.Second, keys, time.Hour, nil, nil)
	cohortID := "cohort-stale-gen"

	srv.mu.Lock()
	srv.states["w1"] = &verifier.NodeState{HMACKey: keys.NodeKeys["w1"]}
	srv.nodeCohort["w1"] = cohortID
	srv.cohortEvalGen[cohortID] = 2

	toDispatch := []verifier.ComparisonResult{
		{NodeName: "w1", CohortID: cohortID, Status: verifier.StatusCompromised, Deviation: 0.65, MedianDeviation: 0.65},
		{NodeName: "w-removed", CohortID: cohortID, Status: verifier.StatusCompromised, Deviation: 0.65, MedianDeviation: 0.65},
	}
	cleanNodes := map[string]struct{}{"w1": {}}
	snaps := map[string]fingerprint.Fingerprint{"w1": {NodeName: "w1", CohortID: cohortID}}

	if stale := srv.commitCohortResultsLocked(cohortID, 1, time.Now(), true, toDispatch, toDispatch, cleanNodes, snaps); stale != nil {
		srv.mu.Unlock()
		t.Fatalf("expected nil activeToDispatch for stale evalGen=1 (current=2), got %+v", stale)
	}
	if len(srv.latest[cohortID]) != 0 || len(srv.prevCohorts[cohortID]) != 0 {
		srv.mu.Unlock()
		t.Fatalf("expected stale evalGen not to mutate latest or prevCohorts")
	}

	active := srv.commitCohortResultsLocked(cohortID, 2, time.Now(), true, toDispatch, toDispatch, cleanNodes, snaps)
	srv.mu.Unlock()
	if len(active) != 1 || active[0].NodeName != "w1" {
		t.Fatalf("expected only active node w1 in activeToDispatch, got %+v", active)
	}
}

func TestControlPlaneCohortIDAndWhitelistValidation(t *testing.T) {
	key1 := []byte("w1-secret-key-0123456789abcdefgh")
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"w1": key1}}, 60*time.Second, nil, nil)
	srv.SetWhitelist(map[string]struct{}{"cilium": {}, "overlay": {}})

	// 1. Register trusted F_ref baseline and verify authorized baseline report passes with StatusOK
	t0 := time.Now()
	clean := buildNodePayload("w1", 0xffffffff81000000, false, 1, key1)
	clean.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
	clean.Fingerprint.CohortID = fingerprint.ComputeCohortIDFromMeta(clean.Fingerprint.ELFBuildID, clean.Fingerprint.Arch, clean.Fingerprint.NodePool, clean.Fingerprint.LoadedWhitelistedModules)
	clean.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	clean.HMACSignature = agent.ComputeReportHMAC(clean.Fingerprint, 1, key1)
	srv.mu.Lock()
	refCopy := clean.Fingerprint
	srv.baselines[clean.Fingerprint.CohortID] = &refCopy
	srv.mu.Unlock()
	resOK, ok := srv.ingestReport(context.Background(), clean, t0)
	if !ok || len(resOK) != 1 || !resOK[0].IntegrityValid || resOK[0].Status != verifier.StatusOK {
		t.Fatalf("expected valid report accepted, got ok=%v res=%+v", ok, resOK)
	}

	// 2. Spoofed CohortID (even with valid HMAC) is rejected as V_i(t)=0 and updates /api/v1/status to StatusCompromised
	spoofCohort := buildNodePayload("w1", 0xffffffff81000000, false, 2, key1)
	spoofCohort.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
	spoofCohort.Fingerprint.CohortID = "cohort-spoofed"
	spoofCohort.Fingerprint.EDyn = []float64{2.3, 1510.0, 18.8}
	spoofCohort.Fingerprint.TimestampMs = uint64(t0.Add(5 * time.Second).UnixMilli())
	spoofCohort.HMACSignature = agent.ComputeReportHMAC(spoofCohort.Fingerprint, 2, key1)
	resSpoof, ok := srv.ingestReport(context.Background(), spoofCohort, t0.Add(5*time.Second))
	if !ok || len(resSpoof) != 1 || resSpoof[0].IntegrityValid || resSpoof[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected spoofed CohortID flagged V_i=0, got ok=%v res=%+v", ok, resSpoof)
	}
	if _, forgedCreated := srv.cohorts["cohort-spoofed"]; forgedCreated {
		t.Fatal("spoofed CohortID must not create entry in s.cohorts")
	}

	rec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	var stMap map[string][]verifier.ComparisonResult
	if err := json.Unmarshal(rec.Body.Bytes(), &stMap); err != nil {
		t.Fatalf("decode /api/v1/status: %v", err)
	}
	if got := stMap[clean.Fingerprint.CohortID]; len(got) != 1 || got[0].Status != verifier.StatusCompromised || got[0].IntegrityValid {
		t.Fatalf("expected /api/v1/status updated to StatusCompromised / IntegrityValid=false, got %+v", stMap)
	}

	// 3. Unauthorized module in LoadedWhitelistedModules with matching HMAC and CohortID is rejected by server whitelist
	evil := buildNodePayload("w1", 0xffffffff81000000, false, 3, key1)
	evil.Fingerprint.LoadedWhitelistedModules = []string{"evil_lkm"}
	evil.Fingerprint.CohortID = fingerprint.ComputeCohortIDFromMeta(evil.Fingerprint.ELFBuildID, evil.Fingerprint.Arch, evil.Fingerprint.NodePool, evil.Fingerprint.LoadedWhitelistedModules)
	evil.Fingerprint.EDyn = []float64{2.7, 1525.0, 19.1}
	evil.Fingerprint.TimestampMs = uint64(t0.Add(10 * time.Second).UnixMilli())
	evil.HMACSignature = agent.ComputeReportHMAC(evil.Fingerprint, 3, key1)
	resEvil, ok := srv.ingestReport(context.Background(), evil, t0.Add(10*time.Second))
	if !ok || len(resEvil) != 1 || resEvil[0].IntegrityValid || resEvil[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected unauthorized LoadedWhitelistedModules rejected V_i=0, got ok=%v res=%+v", ok, resEvil)
	}
	if _, evilCohort := srv.cohorts[evil.Fingerprint.CohortID]; evilCohort {
		t.Fatal("unauthorized whitelist claim must not create cohort")
	}
}

func TestIngestReportEnforcesWhitelistSrcVersion(t *testing.T) {
	key1 := []byte("0123456789abcdef0123456789abcdef")
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"w1": key1}}, 60*time.Second, nil, nil)

	wl, wlSrc := fingerprint.ParseWhitelist("overlay@ABCD1234")
	srv.SetWhitelist(wl)
	srv.SetWhitelistSrcVersions(wlSrc)

	t0 := time.Now()
	clean := buildNodePayload("w1", 0xffffffff81000000, false, 1, key1)
	clean.Fingerprint.LoadedWhitelistedModules = []string{"overlay"}
	clean.Fingerprint.LoadedWhitelistedModuleSrcVersions = map[string]string{"overlay": "abcd1234"}
	clean.Fingerprint.CohortID = fingerprint.ComputeCohortIDFromMeta(clean.Fingerprint.ELFBuildID, clean.Fingerprint.Arch, clean.Fingerprint.NodePool, clean.Fingerprint.LoadedWhitelistedModules)
	clean.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	clean.HMACSignature = agent.ComputeReportHMAC(clean.Fingerprint, 1, key1)
	srv.mu.Lock()
	refCopy := clean.Fingerprint
	srv.baselines[clean.Fingerprint.CohortID] = &refCopy
	srv.mu.Unlock()

	resOK, ok := srv.ingestReport(context.Background(), clean, t0)
	if !ok || len(resOK) != 1 || !resOK[0].IntegrityValid || resOK[0].Status != verifier.StatusOK {
		t.Fatalf("expected matching srcversion report accepted, got ok=%v res=%+v", ok, resOK)
	}

	missing := buildNodePayload("w1", 0xffffffff81000000, false, 2, key1)
	missing.Fingerprint.LoadedWhitelistedModules = []string{"overlay"}
	missing.Fingerprint.LoadedWhitelistedModuleSrcVersions = nil
	missing.Fingerprint.CohortID = clean.Fingerprint.CohortID
	missing.Fingerprint.EDyn = []float64{2.4, 1510.0, 18.5}
	missing.Fingerprint.TimestampMs = uint64(t0.Add(5 * time.Second).UnixMilli())
	missing.HMACSignature = agent.ComputeReportHMAC(missing.Fingerprint, 2, key1)
	resMissing, ok := srv.ingestReport(context.Background(), missing, t0.Add(5*time.Second))
	if !ok || len(resMissing) != 1 || resMissing[0].IntegrityValid || resMissing[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected missing srcversion rejected, got ok=%v res=%+v", ok, resMissing)
	}

	mismatch := buildNodePayload("w1", 0xffffffff81000000, false, 3, key1)
	mismatch.Fingerprint.LoadedWhitelistedModules = []string{"overlay"}
	mismatch.Fingerprint.LoadedWhitelistedModuleSrcVersions = map[string]string{"overlay": "BAD99999"}
	mismatch.Fingerprint.CohortID = clean.Fingerprint.CohortID
	mismatch.Fingerprint.EDyn = []float64{2.8, 1525.0, 19.0}
	mismatch.Fingerprint.TimestampMs = uint64(t0.Add(10 * time.Second).UnixMilli())
	mismatch.HMACSignature = agent.ComputeReportHMAC(mismatch.Fingerprint, 3, key1)
	resMismatch, ok := srv.ingestReport(context.Background(), mismatch, t0.Add(10*time.Second))
	if !ok || len(resMismatch) != 1 || resMismatch[0].IntegrityValid || resMismatch[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected mismatched srcversion rejected, got ok=%v res=%+v", ok, resMismatch)
	}
}

type mockBidiStream struct {
	grpc.ServerStream
	ctx  context.Context
	reqs []*telemetrypb.SignedReport
	idx  int
	acks []*telemetrypb.IngestAck
}

func (m *mockBidiStream) Context() context.Context { return m.ctx }
func (m *mockBidiStream) Send(ack *telemetrypb.IngestAck) error {
	m.acks = append(m.acks, ack)
	return nil
}
func (m *mockBidiStream) Recv() (*telemetrypb.SignedReport, error) {
	if m.idx >= len(m.reqs) {
		return nil, io.EOF
	}
	req := m.reqs[m.idx]
	m.idx++
	return req, nil
}

func TestBoundedPrometheusLabelsOnRejectedAndUnprovisionedReports(t *testing.T) {
	key := []byte("w2-secret-key-0123456789abcdefgh")
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"worker-02": key}}, 60*time.Second, nil, nil)

	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "worker-02"}}
	peerCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}},
		},
	})

	spoofed := buildNodePayload("spoof-cardinality-001", 0xffffffff81000000, false, 1, key)
	if _, err := srv.SubmitReport(peerCtx, transport.ReportToProto(spoofed)); err == nil {
		t.Fatal("expected SubmitReport with spoofed NodeName to fail mTLS CN check")
	}

	spoofedStream := buildNodePayload("spoof-cardinality-002", 0xffffffff81000000, false, 2, key)
	stream := &mockBidiStream{
		ctx:  peerCtx,
		reqs: []*telemetrypb.SignedReport{transport.ReportToProto(spoofedStream)},
	}
	if err := srv.StreamReports(stream); err == nil {
		t.Fatal("expected StreamReports with spoofed NodeName to fail mTLS CN check")
	}

	noTLSSpoof := buildNodePayload("spoof-cardinality-003", 0xffffffff81000000, false, 3, key)
	if _, err := srv.SubmitReport(context.Background(), transport.ReportToProto(noTLSSpoof)); err == nil {
		t.Fatal("expected SubmitReport without TLS peer context to fail")
	}

	unprovisioned := buildNodePayload("spoof-cardinality-004", 0xffffffff81000000, false, 4, key)
	if _, ok := srv.ingestReport(context.Background(), unprovisioned, time.Now()); ok {
		t.Fatal("expected unprovisioned node without HMAC key to be rejected")
	}

	rec := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	for _, forbidden := range []string{"spoof-cardinality-001", "spoof-cardinality-002", "spoof-cardinality-003", "spoof-cardinality-004"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("Prometheus /metrics leaked unverified spoofed node label %q:\n%s", forbidden, body)
		}
	}
	if !strings.Contains(body, `kintegrity_ingest_reports_total{integrity_valid="false",node="worker-02"} 2`) {
		t.Fatalf("expected verified CN label worker-02 recorded twice on auth rejection, got:\n%s", body)
	}
	if !strings.Contains(body, `kintegrity_ingest_reports_total{integrity_valid="false",node="unverified"} 2`) {
		t.Fatalf("expected unverified label recorded twice for missing TLS and missing key, got:\n%s", body)
	}
}

func TestEmptyELFBuildIDFailClosed(t *testing.T) {
	key := []byte("w1-secret-key-0123456789abcdefgh")
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"w1": key}}, 60*time.Second, nil, nil)

	t0 := time.Now()
	for idx, buildID := range []string{"", "   "} {
		seq := uint64(idx + 1)
		rep := buildNodePayload("w1", 0xffffffff81000000, false, seq, key)
		rep.Fingerprint.ELFBuildID = buildID
		rep.Fingerprint.CohortID = fingerprint.ComputeCohortIDFromMeta(buildID, rep.Fingerprint.Arch, rep.Fingerprint.NodePool, rep.Fingerprint.LoadedWhitelistedModules)
		rep.Fingerprint.TimestampMs = uint64(t0.Add(time.Duration(idx) * time.Second).UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, seq, key)

		res, ok := srv.ingestReport(context.Background(), rep, t0.Add(time.Duration(idx)*time.Second))
		if !ok || len(res) != 1 || res[0].IntegrityValid || res[0].Status != verifier.StatusCompromised {
			t.Fatalf("expected empty ELFBuildID (%q) rejected with V_i=0, got ok=%v res=%+v", buildID, ok, res)
		}
		if _, created := srv.cohorts[rep.Fingerprint.CohortID]; created {
			t.Fatalf("empty ELFBuildID (%q) must not create cohort %s", buildID, rep.Fingerprint.CohortID)
		}
	}
}

func TestStatusRetainsWatchdogAndIntegrityFailedNodesAcrossPeerTicks(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, nil, nil)

	t0 := time.Now()
	for _, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		if res, ok := srv.ingestReport(context.Background(), rep, t0); !ok || len(res) == 0 {
			t.Fatalf("expected initial report for %s accepted", n)
		}
	}
	cohortID := ""
	srv.mu.Lock()
	cohortID = srv.nodeCohort["w1"]
	srv.mu.Unlock()

	fetchStatus := func() map[string]verifier.ComparisonResult {
		rec := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 from /api/v1/status, got %d", rec.Code)
		}
		var stMap map[string][]verifier.ComparisonResult
		if err := json.Unmarshal(rec.Body.Bytes(), &stMap); err != nil {
			t.Fatalf("decode /api/v1/status: %v", err)
		}
		byNode := make(map[string]verifier.ComparisonResult)
		for _, r := range stMap[cohortID] {
			byNode[r.NodeName] = r
		}
		return byNode
	}

	// 1. Keep w1/w3 on schedule at t0+5s, trigger watchdog expiry for w2 at t0+9s.
	tKeep := t0.Add(5 * time.Second)
	for idx, n := range []string{"w1", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 2, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.3 + float64(idx)*0.1, 1510.0, 18.8}
		rep.Fingerprint.TimestampMs = uint64(tKeep.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 2, keys.NodeKeys[n])
		srv.ingestReport(context.Background(), rep, tKeep)
	}
	viols := srv.CheckHeartbeats(t0.Add(9 * time.Second))
	if len(viols) != 1 || viols[0].NodeName != "w2" {
		t.Fatalf("expected only w2 expired on CheckHeartbeats, got %+v", viols)
	}

	// Healthy peer ticks from w1 and w3 at t0+10s must NOT drop w2 from /api/v1/status.
	tPeer := t0.Add(10 * time.Second)
	for idx, n := range []string{"w1", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 3, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.5 + float64(idx)*0.1, 1520.0, 19.0}
		rep.Fingerprint.TimestampMs = uint64(tPeer.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 3, keys.NodeKeys[n])
		srv.ingestReport(context.Background(), rep, tPeer)
	}
	st := fetchStatus()
	if gotW2, ok := st["w2"]; !ok || gotW2.Status != verifier.StatusCompromised || gotW2.IntegrityValid {
		t.Fatalf("expected watchdog-failed w2 retained in /api/v1/status as StatusCompromised/IntegrityValid=false, got ok=%v res=%+v (all=%+v)", ok, gotW2, st)
	}
	if st["w1"].Status != verifier.StatusOK || st["w3"].Status != verifier.StatusOK {
		t.Fatalf("expected healthy w1/w3 StatusOK alongside retained w2, got %+v", st)
	}

	// 2. Overdue valid catch-up from w2 advances LastSeen (intervalViolation once), then on-time tick restores StatusOK.
	tCatchUp := t0.Add(14 * time.Second)
	catchW2 := buildNodePayload("w2", 0xffffffff81000000, false, 2, keys.NodeKeys["w2"])
	catchW2.Fingerprint.EDyn = []float64{2.55, 1520.0, 19.0}
	catchW2.Fingerprint.TimestampMs = uint64(tCatchUp.UnixMilli())
	catchW2.HMACSignature = agent.ComputeReportHMAC(catchW2.Fingerprint, 2, keys.NodeKeys["w2"])
	srv.ingestReport(context.Background(), catchW2, tCatchUp)

	tPeerMid := t0.Add(15 * time.Second)
	for idx, n := range []string{"w1", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 4, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.6 + float64(idx)*0.1, 1525.0, 19.1}
		rep.Fingerprint.TimestampMs = uint64(tPeerMid.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 4, keys.NodeKeys[n])
		srv.ingestReport(context.Background(), rep, tPeerMid)
	}

	tRec := t0.Add(19 * time.Second)
	recW2 := buildNodePayload("w2", 0xffffffff81000000, false, 3, keys.NodeKeys["w2"])
	recW2.Fingerprint.EDyn = []float64{2.65, 1525.0, 19.1}
	recW2.Fingerprint.TimestampMs = uint64(tRec.UnixMilli())
	recW2.HMACSignature = agent.ComputeReportHMAC(recW2.Fingerprint, 3, keys.NodeKeys["w2"])
	srv.ingestReport(context.Background(), recW2, tRec)
	st = fetchStatus()
	if gotW2, ok := st["w2"]; !ok || gotW2.Status != verifier.StatusOK || !gotW2.IntegrityValid {
		t.Fatalf("expected recovered w2 restored to StatusOK/IntegrityValid=true, got ok=%v res=%+v", ok, gotW2)
	}

	// 3. IntegrityFailed (forged HMAC V_i(t)=0) on w2 also persists across subsequent peer ticks.
	tBad := t0.Add(24 * time.Second)
	badW2 := buildNodePayload("w2", 0xffffffff81000000, false, 4, keys.NodeKeys["w2"])
	badW2.Fingerprint.EDyn = []float64{2.7, 1530.0, 19.2}
	badW2.Fingerprint.TimestampMs = uint64(tBad.UnixMilli())
	badW2.HMACSignature = agent.ComputeReportHMAC(badW2.Fingerprint, 4, keys.NodeKeys["w2"])
	badW2.HMACSignature[0] ^= 0xff
	srv.ingestReport(context.Background(), badW2, tBad)

	tPeer2 := t0.Add(20 * time.Second)
	for idx, n := range []string{"w1", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 5, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.75 + float64(idx)*0.05, 1532.0, 19.3}
		rep.Fingerprint.TimestampMs = uint64(tPeer2.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 5, keys.NodeKeys[n])
		srv.ingestReport(context.Background(), rep, tPeer2)
	}
	st = fetchStatus()
	if gotW2, ok := st["w2"]; !ok || gotW2.Status != verifier.StatusCompromised || gotW2.IntegrityValid {
		t.Fatalf("expected HMAC-failed w2 retained in /api/v1/status after peer ticks, got ok=%v res=%+v", ok, gotW2)
	}

	// 4. RemoveNode("w2") prunes w2 from /api/v1/status immediately (including across next peer tick).
	srv.RemoveNode("w2")
	st = fetchStatus()
	if _, stillPresent := st["w2"]; stillPresent {
		t.Fatalf("expected removed node w2 evicted from /api/v1/status, got %+v", st["w2"])
	}
}

func TestIngestRejectsNonFiniteEDynAndPreservesStatusJSON(t *testing.T) {
	key1 := []byte("w1-secret-key-0123456789abcdefgh")
	key2 := []byte("w2-secret-key-0123456789abcdefgh")
	keys := KeyStore{NodeKeys: map[string][]byte{"w1": key1, "w2": key2}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}

	var emitted []alerter.SIEMAlert
	var sinkMu sync.Mutex
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, func(ev alerter.SIEMAlert) {
		sinkMu.Lock()
		emitted = append(emitted, ev)
		sinkMu.Unlock()
	}, nil)

	t0 := time.Now()
	// Register w1 cleanly first so /api/v1/status tracks its cohort.
	initW1 := buildNodePayload("w1", 0xffffffff81000000, false, 1, key1)
	initW1.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	initW1.HMACSignature = agent.ComputeReportHMAC(initW1.Fingerprint, 1, key1)
	if res, ok := srv.ingestReport(context.Background(), initW1, t0); !ok || len(res) != 1 || !res[0].IntegrityValid {
		t.Fatalf("expected initial w1 report valid, got ok=%v res=%+v", ok, res)
	}

	// Submit signed report for w1 with NaN in EDyn[0].
	t1 := t0.Add(5 * time.Second)
	nanW1 := buildNodePayload("w1", 0xffffffff81000000, false, 2, key1)
	nanW1.Fingerprint.EDyn = []float64{math.NaN(), 1500.0, 18.5}
	nanW1.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
	nanW1.HMACSignature = agent.ComputeReportHMAC(nanW1.Fingerprint, 2, key1)
	resNaN, ok := srv.ingestReport(context.Background(), nanW1, t1)
	if !ok || len(resNaN) != 1 || resNaN[0].IntegrityValid || resNaN[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected NaN EDyn rejected as V_i(t)=0 / StatusCompromised, got ok=%v res=%+v", ok, resNaN)
	}

	// Submit signed report for w2 with +Inf in EDyn[1].
	infW2 := buildNodePayload("w2", 0xffffffff81000000, false, 1, key2)
	infW2.Fingerprint.EDyn = []float64{2.0, math.Inf(1), 18.5}
	infW2.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
	infW2.HMACSignature = agent.ComputeReportHMAC(infW2.Fingerprint, 1, key2)
	resInf, ok := srv.ingestReport(context.Background(), infW2, t1)
	if !ok || len(resInf) != 1 || resInf[0].IntegrityValid || resInf[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected +Inf EDyn rejected as V_i(t)=0 / StatusCompromised, got ok=%v res=%+v", ok, resInf)
	}

	sinkMu.Lock()
	alertsCopy := append([]alerter.SIEMAlert(nil), emitted...)
	sinkMu.Unlock()
	if len(alertsCopy) < 2 {
		t.Fatalf("expected SIEM alerts for both NaN and +Inf rejections, got %d", len(alertsCopy))
	}
	for _, ev := range alertsCopy {
		raw := alerter.FormatJSON(ev)
		if raw == "{}" {
			t.Fatalf("expected valid SIEM JSON, got {} for %+v", ev)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("invalid SIEM JSON %q: %v", raw, err)
		}
	}

	rec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 on /api/v1/status, got %d", rec.Code)
	}
	var stMap map[string][]verifier.ComparisonResult
	if err := json.Unmarshal(rec.Body.Bytes(), &stMap); err != nil {
		t.Fatalf("expected valid JSON from /api/v1/status, got %q err=%v", rec.Body.String(), err)
	}
	if len(stMap[initW1.Fingerprint.CohortID]) == 0 {
		t.Fatalf("expected cohort status entry preserved on /api/v1/status, got %+v", stMap)
	}
}

func TestColdStartAllCompromisedWithAnomalyReasonsDoesNotPoisonPrevCohorts(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, nil, nil)

	t0 := time.Now()
	var cohortID string
	var lastRes []verifier.ComparisonResult
	for i, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000+uint64(i)*0x2100000, true, 1, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.0 + float64(i)*0.05, 1500.0, 18.5}
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		cohortID = rep.Fingerprint.CohortID

		res, ok := srv.ingestReport(context.Background(), rep, t0)
		if !ok || len(res) == 0 {
			t.Fatalf("expected cold-start report for %s evaluated, got ok=%v res=%+v", n, ok, res)
		}
		lastRes = res
	}

	if len(lastRes) != 3 {
		t.Fatalf("expected 3 cohort results on final report, got %d (%+v)", len(lastRes), lastRes)
	}
	for _, r := range lastRes {
		if r.Status != verifier.StatusCompromised {
			t.Fatalf("expected all 3 cold-start compromised nodes with AnomalyReasons to get StatusCompromised, got %+v", r)
		}
	}

	srv.mu.Lock()
	prevLen := len(srv.prevCohorts[cohortID])
	srv.mu.Unlock()
	if prevLen != 0 {
		t.Fatalf("expected srv.prevCohorts[%s] NOT poisoned by nodes with AnomalyReasons, got len=%d", cohortID, prevLen)
	}
}

func TestConcurrentIntegrityFailureAndWatchdogNotOverwrittenByInFlightEval(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, nil, nil)

	t0 := time.Now()
	var cohortID string
	for _, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		if _, ok := srv.ingestReport(context.Background(), rep, t0); !ok {
			t.Fatalf("expected initial report for %s accepted", n)
		}
		cohortID = rep.Fingerprint.CohortID
	}

	// Simulate an in-flight EvaluateCohortWithHistory snapshot computed before w2 fails V_i(t)=0.
	srv.mu.Lock()
	inFlightGen := srv.cohortEvalGen[cohortID]
	snaps := map[string]fingerprint.Fingerprint{
		"w1": {NodeName: "w1", CohortID: cohortID},
		"w2": {NodeName: "w2", CohortID: cohortID},
		"w3": {NodeName: "w3", CohortID: cohortID},
	}
	srv.mu.Unlock()

	staleResults := []verifier.ComparisonResult{
		{NodeName: "w1", CohortID: cohortID, Status: verifier.StatusOK, IntegrityValid: true},
		{NodeName: "w2", CohortID: cohortID, Status: verifier.StatusOK, IntegrityValid: true},
		{NodeName: "w3", CohortID: cohortID, Status: verifier.StatusOK, IntegrityValid: true},
	}
	cleanNodes := map[string]struct{}{"w1": {}, "w2": {}, "w3": {}}

	// 1. Concurrent forged HMAC on w2 sets IntegrityFailed=true, increments cohortEvalGen, and flags StatusCompromised.
	tBad := t0.Add(5 * time.Second)
	badW2 := buildNodePayload("w2", 0xffffffff81000000, false, 2, keys.NodeKeys["w2"])
	badW2.Fingerprint.EDyn = []float64{2.4, 1515.0, 19.0}
	badW2.Fingerprint.TimestampMs = uint64(tBad.UnixMilli())
	badW2.HMACSignature = agent.ComputeReportHMAC(badW2.Fingerprint, 2, keys.NodeKeys["w2"])
	badW2.HMACSignature[0] ^= 0xff
	srv.ingestReport(context.Background(), badW2, tBad)

	// Even if commitCohortResultsLocked is invoked with the pre-failure generation OR with current generation
	// while w2 has IntegrityFailed=true, w2 must NEVER be overwritten back to StatusOK.
	srv.mu.Lock()
	if act := srv.commitCohortResultsLocked(cohortID, inFlightGen, tBad, true, staleResults, staleResults, cleanNodes, snaps); act != nil {
		srv.mu.Unlock()
		t.Fatalf("expected pre-failure evalGen=%d to be skipped after !valid report, got %+v", inFlightGen, act)
	}
	currentGen := srv.cohortEvalGen[cohortID]
	delete(srv.prevCohorts[cohortID], "w2")
	active := srv.commitCohortResultsLocked(cohortID, currentGen, tBad, true, staleResults, staleResults, cleanNodes, snaps)
	_, w2InPrev := srv.prevCohorts[cohortID]["w2"]
	var w2Latest verifier.ComparisonResult
	for _, r := range srv.latest[cohortID] {
		if r.NodeName == "w2" {
			w2Latest = r
		}
	}
	srv.mu.Unlock()

	if w2InPrev {
		t.Fatal("expected w2 with IntegrityFailed=true excluded from prevCohorts commit")
	}
	for _, r := range active {
		if r.NodeName == "w2" {
			t.Fatalf("expected w2 excluded from activeToDispatch, got %+v", r)
		}
	}
	if w2Latest.Status != verifier.StatusCompromised || w2Latest.IntegrityValid {
		t.Fatalf("expected w2 retained as StatusCompromised/IntegrityValid=false, got %+v", w2Latest)
	}

	// 2. Watchdog CheckHeartbeats marks w3 IntegrityFailed=true, increments cohortEvalGen, and rejects deadline-expired commits.
	tKeep := t0.Add(5 * time.Second)
	repW1 := buildNodePayload("w1", 0xffffffff81000000, false, 2, keys.NodeKeys["w1"])
	repW1.Fingerprint.EDyn = []float64{2.3, 1510.0, 18.9}
	repW1.Fingerprint.TimestampMs = uint64(tKeep.UnixMilli())
	repW1.HMACSignature = agent.ComputeReportHMAC(repW1.Fingerprint, 2, keys.NodeKeys["w1"])
	srv.ingestReport(context.Background(), repW1, tKeep)

	srv.mu.Lock()
	genBeforeWD := srv.cohortEvalGen[cohortID]
	srv.mu.Unlock()

	tWatchdog := t0.Add(9 * time.Second) // w3 LastSeen=t0 (>7.5s deadline), w1 LastSeen=t0+5s (fresh)
	viols := srv.CheckHeartbeats(tWatchdog)
	foundW3 := false
	for _, v := range viols {
		if v.NodeName == "w3" {
			foundW3 = true
		}
	}
	if !foundW3 {
		t.Fatalf("expected w3 flagged by CheckHeartbeats, got %+v", viols)
	}

	srv.mu.Lock()
	w3Failed := srv.states["w3"].IntegrityFailed
	genAfterWD := srv.cohortEvalGen[cohortID]
	staleWD := srv.commitCohortResultsLocked(cohortID, genBeforeWD, tWatchdog, true, staleResults, staleResults, cleanNodes, snaps)
	// Even with matching generation and IntegrityFailed forcibly cleared, now.Sub(LastSeen) > deadline blocks commit.
	srv.states["w3"].IntegrityFailed = false
	actAfterWD := srv.commitCohortResultsLocked(cohortID, genAfterWD, tWatchdog, true, staleResults, staleResults, cleanNodes, snaps)
	srv.mu.Unlock()

	if !w3Failed || genAfterWD <= genBeforeWD {
		t.Fatalf("expected CheckHeartbeats to set w3 IntegrityFailed=true and bump evalGen (%d -> %d)", genBeforeWD, genAfterWD)
	}
	if staleWD != nil {
		t.Fatalf("expected pre-watchdog evalGen commit rejected, got %+v", staleWD)
	}
	for _, r := range actAfterWD {
		if r.NodeName == "w3" {
			t.Fatalf("expected deadline-expired w3 excluded from commitCohortResultsLocked, got %+v", r)
		}
	}
}

func TestAsyncK8sEventWorkerNonBlockingAndDropCounter(t *testing.T) {
	reqStarted := make(chan struct{}, 1)
	releaseHTTP := make(chan struct{})
	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case reqStarted <- struct{}{}:
		default:
		}
		select {
		case <-releaseHTTP:
			w.WriteHeader(http.StatusCreated)
		case <-r.Context().Done():
		}
	}))
	defer func() {
		select {
		case <-releaseHTTP:
		default:
			close(releaseHTTP)
		}
		k8sSrv.Close()
	}()

	emitter := alerter.NewK8sEventEmitter(k8sSrv.URL, "tok", &http.Client{Timeout: 5 * time.Second})
	srv := NewServer(verifier.Config{}, 5*time.Second, KeyStore{DefaultKey: []byte("default-hmac-key-0123456789abcde")}, 0, nil, emitter)

	ctx, cancel := context.WithCancel(context.Background())
	workerDone := make(chan struct{})
	go func() {
		srv.StartEventWorker(ctx)
		close(workerDone)
	}()

	t0 := time.Now()
	// 1st alert enters worker and blocks in HTTP handler.
	srv.alerter.Dispatch(verifier.ComparisonResult{
		NodeName: "worker-0", CohortID: "c1", Status: verifier.StatusCompromised, Reason: "hook-0",
	}, t0)

	select {
	case <-reqStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for StartEventWorker to start first K8s EmitContext")
	}

	// Next 256 alerts fill k8sEventCh capacity; the 257th additional alert must drop without blocking.
	start := time.Now()
	for i := 1; i <= 257; i++ {
		srv.alerter.Dispatch(verifier.ComparisonResult{
			NodeName: fmt.Sprintf("worker-%d", i),
			CohortID: "c1",
			Status:   verifier.StatusCompromised,
			Reason:   "hook-burst",
		}, t0.Add(time.Duration(i)*time.Millisecond))
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected non-blocking alert dispatch under blocked K8s API, took %v", elapsed)
	}

	rec := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if body := rec.Body.String(); !strings.Contains(body, "kintegrity_k8s_events_dropped_total 1") {
		t.Fatalf("expected kintegrity_k8s_events_dropped_total 1 in /metrics, got:\n%s", body)
	}

	cancel()
	select {
	case <-workerDone:
	case <-time.After(time.Second):
		t.Fatal("StartEventWorker did not stop promptly on context cancel")
	}
}

func TestKeyStoreHotReloadAndMissCooldown(t *testing.T) {
	dir := t.TempDir()
	key1V1 := []byte("w1-secret-v1-0123456789abcdefghi")
	if err := os.WriteFile(filepath.Join(dir, "w1.key"), key1V1, 0o600); err != nil {
		t.Fatal(err)
	}

	ks, err := loadKeyStore("", "", dir)
	if err != nil {
		t.Fatalf("loadKeyStore: %v", err)
	}
	if k, ok := ks.KeyForNode("w1"); !ok || !bytes.Equal(k, key1V1) {
		t.Fatalf("expected initial key for w1, got ok=%v k=%q", ok, k)
	}

	// Write w2.key dynamically while cache TTL is still fresh; miss cooldown allows one immediate reload.
	key2 := []byte("w2-secret-v1-0123456789abcdefghi")
	if err := os.WriteFile(filepath.Join(dir, "w2.key"), key2, 0o600); err != nil {
		t.Fatal(err)
	}
	if k, ok := ks.KeyForNode("w2"); !ok || !bytes.Equal(k, key2) {
		t.Fatalf("expected cache-miss reload to discover new w2.key, got ok=%v", ok)
	}

	// Trigger a miss to arm missCooldown, then verify w3.key written immediately is rate-limited until cooldown elapses.
	ks.reloader.mu.Lock()
	ks.reloader.missCooldown = 40 * time.Millisecond
	ks.reloader.mu.Unlock()

	if _, ok := ks.KeyForNode("unknown-spoof"); ok {
		t.Fatal("expected unknown-spoof miss")
	}
	key3 := []byte("w3-secret-v1-0123456789abcdefghi")
	if err := os.WriteFile(filepath.Join(dir, "w3.key"), key3, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ks.KeyForNode("w3"); ok {
		t.Fatal("expected missCooldown to suppress immediate re-read on spoofed miss burst")
	}
	time.Sleep(55 * time.Millisecond)
	if k, ok := ks.KeyForNode("w3"); !ok || !bytes.Equal(k, key3) {
		t.Fatalf("expected w3.key discovered once missCooldown elapsed, got ok=%v", ok)
	}

	// Rotate w1.key on disk and verify TTL expiration reloads updated key.
	key1V2 := []byte("w1-secret-v2-0123456789abcdefghi")
	if err := os.WriteFile(filepath.Join(dir, "w1.key"), key1V2, 0o600); err != nil {
		t.Fatal(err)
	}
	if k, ok := ks.KeyForNode("w1"); !ok || !bytes.Equal(k, key1V1) {
		t.Fatalf("expected cached w1 v1 before TTL expiry, got %q", k)
	}
	ks.reloader.mu.Lock()
	ks.reloader.loadedAt = time.Now().Add(-ks.reloader.ttl - time.Second)
	ks.reloader.mu.Unlock()
	if k, ok := ks.KeyForNode("w1"); !ok || !bytes.Equal(k, key1V2) {
		t.Fatalf("expected w1 v2 after TTL expiry, got ok=%v k=%q", ok, k)
	}

	// On ReadDir error (removed directory), reloader preserves previously cached keys.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	ks.reloader.mu.Lock()
	ks.reloader.loadedAt = time.Now().Add(-ks.reloader.ttl - time.Second)
	ks.reloader.mu.Unlock()
	if k, ok := ks.KeyForNode("w1"); !ok || !bytes.Equal(k, key1V2) {
		t.Fatalf("expected cached w1 v2 preserved on dir read error, got ok=%v", ok)
	}
}

func TestActiveNodeHotHMACKeyRotation(t *testing.T) {
	dir := t.TempDir()
	keyV1 := []byte("w1-secret-v1-0123456789abcdefghi")
	keyV2 := []byte("w1-secret-v2-0123456789abcdefghi")
	if err := os.WriteFile(filepath.Join(dir, "w1.key"), keyV1, 0o600); err != nil {
		t.Fatal(err)
	}

	ks, err := loadKeyStore("", "", dir)
	if err != nil {
		t.Fatalf("loadKeyStore: %v", err)
	}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, ks, 60*time.Second, nil, nil)

	// 1. Register reference baseline F_ref and active node w1 with keyV1.
	t0 := time.Now()
	rep1 := buildNodePayload("w1", 0xffffffff81000000, false, 1, keyV1)
	rep1.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	rep1.HMACSignature = agent.ComputeReportHMAC(rep1.Fingerprint, 1, keyV1)
	srv.mu.Lock()
	refCopy := rep1.Fingerprint
	srv.baselines[rep1.Fingerprint.CohortID] = &refCopy
	srv.mu.Unlock()
	res1, ok := srv.ingestReport(context.Background(), rep1, t0)
	if !ok || len(res1) != 1 || !res1[0].IntegrityValid || res1[0].Status != verifier.StatusOK {
		t.Fatalf("expected initial w1 report with keyV1 accepted (StatusOK), got ok=%v res=%+v", ok, res1)
	}

	// 2. Rotate w1.key on disk to keyV2 and expire KeyStore cache TTL.
	if err := os.WriteFile(filepath.Join(dir, "w1.key"), keyV2, 0o600); err != nil {
		t.Fatal(err)
	}
	ks.reloader.mu.Lock()
	ks.reloader.loadedAt = time.Now().Add(-ks.reloader.ttl - time.Second)
	ks.reloader.mu.Unlock()

	// 3. Report still signed with old keyV1 must now fail V_i(t)=0 without mutating stored key to keyV2.
	t1 := t0.Add(5 * time.Second)
	staleRep := buildNodePayload("w1", 0xffffffff81000000, false, 2, keyV1)
	staleRep.Fingerprint.EDyn = []float64{2.4, 1515.0, 18.9}
	staleRep.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
	staleRep.HMACSignature = agent.ComputeReportHMAC(staleRep.Fingerprint, 2, keyV1)
	resStale, ok := srv.ingestReport(context.Background(), staleRep, t1)
	if !ok || len(resStale) != 1 || resStale[0].IntegrityValid || resStale[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected stale keyV1 report rejected with V_i=0 / StatusCompromised, got ok=%v res=%+v", ok, resStale)
	}

	srv.mu.Lock()
	storedAfterFail := append([]byte(nil), srv.states["w1"].HMACKey...)
	srv.mu.Unlock()
	if !bytes.Equal(storedAfterFail, keyV1) {
		t.Fatalf("expected existingSt.HMACKey unchanged (%q) after rejected packet, got %q", keyV1, storedAfterFail)
	}

	// 4. Subsequent report signed with rotated keyV2 succeeds (V_i=1, StatusOK) without restart.
	t2 := t1.Add(100 * time.Millisecond)
	rotRep := buildNodePayload("w1", 0xffffffff81000000, false, 2, keyV2)
	rotRep.Fingerprint.EDyn = []float64{2.5, 1520.0, 19.0}
	rotRep.Fingerprint.TimestampMs = uint64(t2.UnixMilli())
	rotRep.HMACSignature = agent.ComputeReportHMAC(rotRep.Fingerprint, 2, keyV2)
	resRot, ok := srv.ingestReport(context.Background(), rotRep, t2)
	if !ok || len(resRot) != 1 || !resRot[0].IntegrityValid || resRot[0].Status != verifier.StatusOK {
		t.Fatalf("expected rotated keyV2 report accepted (IntegrityValid=true, StatusOK), got ok=%v res=%+v", ok, resRot)
	}

	srv.mu.Lock()
	storedAfterOK := append([]byte(nil), srv.states["w1"].HMACKey...)
	srv.mu.Unlock()
	if !bytes.Equal(storedAfterOK, keyV2) {
		t.Fatalf("expected existingSt.HMACKey updated to keyV2, got %q", storedAfterOK)
	}
}

func TestStopGRPCWithTimeoutUnblocksActiveStream(t *testing.T) {
	if stopGRPCWithTimeout(nil, time.Millisecond) {
		t.Fatal("expected nil grpcSrv stopGRPCWithTimeout to return forced=false")
	}

	key := []byte("w1-secret-key-0123456789abcdefgh")
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"w1": key}}, 60*time.Second, nil, nil)
	srv.SetInsecureDev(true)

	caPath, srvCert, srvKey, cliCert, cliKey := generateTestMTLS(t)
	srvTLS, err := transport.BuildServerTLS(srvCert, srvKey, caPath)
	if err != nil {
		t.Fatalf("BuildServerTLS: %v", err)
	}
	cliTLS, err := transport.BuildClientTLS(cliCert, cliKey, caPath)
	if err != nil {
		t.Fatalf("BuildClientTLS: %v", err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(srvTLS)))
	telemetrypb.RegisterTelemetryIngestServiceServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cliTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	client := telemetrypb.NewTelemetryIngestServiceClient(conn)
	stream, err := client.StreamReports(context.Background())
	if err != nil {
		t.Fatalf("StreamReports open: %v", err)
	}

	// Send one report and read ack so server StreamReports is actively blocked in stream.Recv().
	rep := buildNodePayload("w1", 0xffffffff81000000, false, 1, key)
	if err := stream.Send(transport.ReportToProto(rep)); err != nil {
		t.Fatalf("stream.Send: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("initial stream.Recv ack: %v", err)
	}

	start := time.Now()
	forced := stopGRPCWithTimeout(grpcSrv, 100*time.Millisecond)
	elapsed := time.Since(start)
	if !forced {
		t.Fatal("expected forced=true when bidirectional StreamReports stays open")
	}
	if elapsed >= time.Second {
		t.Fatalf("expected stopGRPCWithTimeout to unblock in <1s, took %v", elapsed)
	}
	if _, err := stream.Recv(); err == nil {
		t.Fatal("expected client stream.Recv() error after forced Stop()")
	}
}

func TestHardeningBaselineSchemaEvalGenStabilityMetricSyncAndCounterCleanup(t *testing.T) {
	key := []byte("w1-secret-key-0123456789abcdefgh")
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"w1": key}}, 0, nil, nil)

	// 1. LoadBaselineFile rejects missing cohort_id and invalid digest schema without mutating s.baselines
	dir := t.TempDir()
	missingCohortPath := filepath.Join(dir, "missing_cohort.json")
	_ = os.WriteFile(missingCohortPath, []byte(`{"node_name":"w1"}`), 0o600)
	if err := srv.LoadBaselineFile(missingCohortPath); err == nil {
		t.Fatal("expected LoadBaselineFile to fail on empty cohort_id")
	}

	badSchemaPath := filepath.Join(dir, "bad_schema.json")
	_ = os.WriteFile(badSchemaPath, []byte(`{"cohort_id":"c1","htext":["AAAA"]}`), 0o600)
	if err := srv.LoadBaselineFile(badSchemaPath); err == nil {
		t.Fatal("expected LoadBaselineFile to fail on invalid digest schema")
	}

	// 2. Sync metrics on !valid (quorum_ratio=0, deviation=0) and repeated CheckHeartbeats does not re-bump cohortEvalGen
	t0 := time.Now()
	clean := buildNodePayload("w1", 0xffffffff81000000, false, 1, key)
	clean.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	clean.HMACSignature = agent.ComputeReportHMAC(clean.Fingerprint, 1, key)
	_, _ = srv.ingestReport(context.Background(), clean, t0)
	cohortID := clean.Fingerprint.CohortID

	srv.mu.Lock()
	srv.nodeQuorum.WithLabelValues("w1", cohortID).Set(1.0)
	srv.nodeDev.WithLabelValues("w1", cohortID).Set(0.0005)
	srv.mu.Unlock()

	viols1 := srv.CheckHeartbeats(t0.Add(9 * time.Second))
	if len(viols1) != 1 {
		t.Fatalf("expected 1 stale violation on first CheckHeartbeats, got %d", len(viols1))
	}
	srv.mu.Lock()
	genAfterFirstWD := srv.cohortEvalGen[cohortID]
	srv.mu.Unlock()

	viols2 := srv.CheckHeartbeats(t0.Add(10 * time.Second))
	if len(viols2) != 1 {
		t.Fatalf("expected 1 stale violation on repeat CheckHeartbeats, got %d", len(viols2))
	}
	srv.mu.Lock()
	genAfterSecondWD := srv.cohortEvalGen[cohortID]
	srv.mu.Unlock()
	if genAfterSecondWD != genAfterFirstWD {
		t.Fatalf("expected repeat CheckHeartbeats not to increment cohortEvalGen (%d -> %d)", genAfterFirstWD, genAfterSecondWD)
	}

	rec := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	wantQuorumZero := fmt.Sprintf(`kintegrity_node_quorum_ratio{cohort="%s",node="w1"} 0`, cohortID)
	if !strings.Contains(body, wantQuorumZero) {
		t.Fatalf("expected %s after heartbeat failure, got:\n%s", wantQuorumZero, body)
	}

	// 3. RemoveNode purges CounterVec series (reportsTotal, alertsTotal) for deleted node
	srv.RemoveNode("w1")
	recAfter := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(recAfter, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	bodyAfter := recAfter.Body.String()
	for _, metric := range []string{"kintegrity_ingest_reports_total", "kintegrity_alerts_total", "kintegrity_node_status", "kintegrity_node_quorum_ratio"} {
		for _, line := range strings.Split(bodyAfter, "\n") {
			if strings.HasPrefix(line, metric+"{") && strings.Contains(line, `node="w1"`) {
				t.Fatalf("expected metric %s series for removed node w1 deleted, got:\n%s", metric, line)
			}
		}
	}
}

func TestIdempotentRetryAcknowledgesWithoutFalseAlert(t *testing.T) {
	key := []byte("w1-secret-key-0123456789abcdefgh")
	var alerts []alerter.SIEMAlert
	var mu sync.Mutex
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"w1": key}}, 60*time.Second, func(ev alerter.SIEMAlert) {
		mu.Lock()
		alerts = append(alerts, ev)
		mu.Unlock()
	}, nil)

	t0 := time.Now()
	rep1 := buildNodePayload("w1", 0xffffffff81000000, false, 1, key)
	rep1.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	rep1.HMACSignature = agent.ComputeReportHMAC(rep1.Fingerprint, 1, key)

	srv.mu.Lock()
	refCopy := rep1.Fingerprint
	srv.baselines[rep1.Fingerprint.CohortID] = &refCopy
	srv.mu.Unlock()

	res1, ok := srv.ingestReport(context.Background(), rep1, t0)
	if !ok || len(res1) != 1 || !res1[0].IntegrityValid || res1[0].Status != verifier.StatusOK {
		t.Fatalf("expected initial report accepted StatusOK, got ok=%v res=%+v", ok, res1)
	}

	// Send seq=2 cleanly at t0+5s, then retry exact seq=2 after simulated Ack loss at t0+6.5s.
	t2 := t0.Add(5 * time.Second)
	rep2 := buildNodePayload("w1", 0xffffffff81000000, false, 2, key)
	rep2.Fingerprint.EDyn = []float64{2.3, 1510.0, 18.8}
	rep2.Fingerprint.TimestampMs = uint64(t2.UnixMilli())
	rep2.HMACSignature = agent.ComputeReportHMAC(rep2.Fingerprint, 2, key)
	res2, ok := srv.ingestReport(context.Background(), rep2, t2)
	if !ok || len(res2) != 1 || !res2[0].IntegrityValid || res2[0].Status != verifier.StatusOK {
		t.Fatalf("expected seq=2 accepted StatusOK, got ok=%v res=%+v", ok, res2)
	}

	// Retry exact same signed seq=2 packet within MaxJitterMs after Ack loss -> idempotent ACK, no V_i(t)=0 or alert
	tRetry := t2.Add(1500 * time.Millisecond)
	resRetry, ok := srv.ingestReport(context.Background(), rep2, tRetry)
	if !ok || len(resRetry) != 1 || !resRetry[0].IntegrityValid || resRetry[0].Status != verifier.StatusOK {
		t.Fatalf("expected idempotent retry to preserve StatusOK/IntegrityValid=true, got ok=%v res=%+v", ok, resRetry)
	}

	srv.mu.Lock()
	failedAfterRetry := srv.states["w1"].IntegrityFailed
	srv.mu.Unlock()
	if failedAfterRetry {
		t.Fatal("idempotent retry must NOT set IntegrityFailed=true")
	}

	mu.Lock()
	alertCount := len(alerts)
	mu.Unlock()
	if alertCount != 0 {
		t.Fatalf("expected 0 SIEM alerts on idempotent retry, got %d (%+v)", alertCount, alerts)
	}

	// Reusing seq=2 with different payload/HMAC must still fail V_i(t)=0
	forgedSameSeq := buildNodePayload("w1", 0xffffffff81000000, false, 2, key)
	forgedSameSeq.Fingerprint.EDyn = []float64{9.9, 1800.0, 22.0}
	forgedSameSeq.Fingerprint.TimestampMs = uint64(t2.Add(1700 * time.Millisecond).UnixMilli())
	forgedSameSeq.HMACSignature = agent.ComputeReportHMAC(forgedSameSeq.Fingerprint, 2, key)
	resForged, ok := srv.ingestReport(context.Background(), forgedSameSeq, t2.Add(1700*time.Millisecond))
	if !ok || len(resForged) != 1 || resForged[0].IntegrityValid || resForged[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected modified payload with reused counter rejected as V_i(t)=0, got ok=%v res=%+v", ok, resForged)
	}
}

func TestMaintenanceAdminEndpointAndLifecycle(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, nil, nil)

	// 1. MetricsHandler MUST return 404 for /api/v1/maintenance.
	mRec := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(mRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":600}`)))
	if mRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on MetricsHandler for /api/v1/maintenance, got %d", mRec.Code)
	}

	// 2. AdminHandler validation: GET -> 405, bad JSON -> 400, negative duration -> 400.
	getRec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/v1/maintenance", nil))
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /api/v1/maintenance, got %d", getRec.Code)
	}
	badRec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{invalid`)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", badRec.Code)
	}
	negRec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(negRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":-5}`)))
	if negRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative duration_s, got %d", negRec.Code)
	}

	// 3. Seed clean cohort (tick 1).
	t0 := time.Now()
	var cohortID string
	for _, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		cohortID = rep.Fingerprint.CohortID
		if res, ok := srv.ingestReport(context.Background(), rep, t0); !ok || len(res) == 0 {
			t.Fatalf("expected initial report for %s accepted", n)
		}
	}

	// 4. Enable maintenance window via POST /api/v1/maintenance {"duration_s": 600}.
	enableRec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(enableRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":600}`)))
	if enableRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK enabling maintenance window, got %d body=%s", enableRec.Code, enableRec.Body.String())
	}

	// Simulate synchronous kernel livepatch across all 3 nodes (HText mutated identically, no AnomalyReasons).
	t1 := t0.Add(5 * time.Second)
	var resLivepatch []verifier.ComparisonResult
	for idx, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 2, keys.NodeKeys[n])
		rep.Fingerprint.HText[0][0] ^= 0x33
		rep.Fingerprint.EDyn = []float64{2.5 + float64(idx)*0.1, 1520.0, 19.0}
		rep.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 2, keys.NodeKeys[n])
		resLivepatch, _ = srv.ingestReport(context.Background(), rep, t1)
	}
	if len(resLivepatch) != 3 {
		t.Fatalf("expected 3 results after synchronous livepatch, got %d", len(resLivepatch))
	}
	for _, r := range resLivepatch {
		if r.Status != verifier.StatusOK {
			t.Fatalf("expected node %s StatusOK during maintenance window, got %+v", r.NodeName, r)
		}
	}

	// Verify prevCohorts updated to the new livepatched HText digest.
	srv.mu.Lock()
	prevH0 := srv.prevCohorts[cohortID]["w1"].HText[0][0]
	srv.mu.Unlock()
	baseClean := buildNodePayload("w1", 0xffffffff81000000, false, 1, keys.NodeKeys["w1"])
	if prevH0 != (baseClean.Fingerprint.HText[0][0] ^ 0x33) {
		t.Fatalf("expected prevCohorts updated to livepatched HText digest, got 0x%x", prevH0)
	}

	// 5. Disable maintenance window via POST /api/v1/maintenance {"duration_s": 0}.
	disableRec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(disableRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":0}`)))
	if disableRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK disabling maintenance window, got %d", disableRec.Code)
	}

	// Unannounced synchronous drift after maintenance disabled must flag StatusCompromised.
	t2 := t1.Add(5 * time.Second)
	var resAfter []verifier.ComparisonResult
	for idx, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 3, keys.NodeKeys[n])
		rep.Fingerprint.HText[0][0] ^= 0x77
		rep.Fingerprint.EDyn = []float64{3.1 + float64(idx)*0.1, 1550.0, 19.5}
		rep.Fingerprint.TimestampMs = uint64(t2.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 3, keys.NodeKeys[n])
		resAfter, _ = srv.ingestReport(context.Background(), rep, t2)
	}
	for _, r := range resAfter {
		if r.Status != verifier.StatusCompromised {
			t.Fatalf("expected node %s StatusCompromised after maintenance window disabled, got %+v", r.NodeName, r)
		}
	}
}

func TestStaggeredColdStartR5DoesNotInvertMinority(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
		"w4": []byte("w4-secret-key-0123456789abcdefgh"),
		"w5": []byte("w5-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights:            []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:             []float64{0.02, 0.02, 0.01},
		MaxDynSpread:             []float64{100.0, 10000.0, 100.0},
		Epsilon:                  0.08,
		ThetaDelta:               0.15,
		MaxJitterMs:              2500,
		MinEntropy:               0.15,
		RequireBaselineColdStart: true,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 0, nil, nil)

	t0 := time.Now()
	var cohortID string
	// 1. Two synchronously infected nodes (inline HText patch, no local AnomalyReasons) join first (N=2) without F_ref.
	for idx, n := range []string{"w1", "w2"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		cohortID = rep.Fingerprint.CohortID
		rep.Fingerprint.HText[0][0] ^= 0xaa
		rep.Fingerprint.EDyn = []float64{2.0 + float64(idx)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		srv.ingestReport(context.Background(), rep, t0)
	}

	// Verify prevCohorts was NOT seeded while N < 3 and F_ref == nil with RequireBaselineColdStart=true.
	srv.mu.Lock()
	prevLen := len(srv.prevCohorts[cohortID])
	srv.mu.Unlock()
	if prevLen != 0 {
		t.Fatalf("expected prevCohorts to remain empty during staggered cold start (N < 3, no F_ref), got %d entries", prevLen)
	}

	// 2. Now 3 clean nodes join (total N=5, clean majority 3 vs 2 infected).
	var res []verifier.ComparisonResult
	for idx, n := range []string{"w3", "w4", "w5"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.0 + float64(idx+2)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		res, _ = srv.ingestReport(context.Background(), rep, t0)
	}
	for _, r := range res {
		if r.NodeName == "w3" || r.NodeName == "w4" || r.NodeName == "w5" {
			if r.Status != verifier.StatusOK {
				t.Fatalf("expected clean node %s StatusOK, got %+v", r.NodeName, r)
			}
		} else if r.Status == verifier.StatusOK {
			t.Fatalf("expected infected node %s not StatusOK, got %+v", r.NodeName, r)
		}
	}
}

func TestCheckHeartbeatsSuppressedDuringMaintenanceWindow(t *testing.T) {
	var emitted []alerter.SIEMAlert

	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 0, func(a alerter.SIEMAlert) {
		emitted = append(emitted, a)
	}, nil)

	t0 := time.Now()
	rep := buildNodePayload("w1", 0xffffffff81000000, false, 1, keys.NodeKeys["w1"])
	rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys["w1"])
	srv.ingestReport(context.Background(), rep, t0)
	emitted = nil

	// Enable maintenance window for 60s.
	srv.mu.Lock()
	srv.maintenanceUntil = t0.Add(60 * time.Second)
	srv.mu.Unlock()

	// Heartbeat lost during maintenance window -> StatusSuspicious, IntegrityValid=false, NO CRITICAL alert dispatched.
	violsMaint := srv.CheckHeartbeats(t0.Add(15 * time.Second))
	if len(violsMaint) != 1 || violsMaint[0].Status != verifier.StatusSuspicious || violsMaint[0].IntegrityValid {
		t.Fatalf("expected 1 StatusSuspicious (IntegrityValid=false) during maintenance, got %+v", violsMaint)
	}
	if len(emitted) != 0 {
		t.Fatalf("expected zero CRITICAL alerts emitted during maintenance window, got %d (%+v)", len(emitted), emitted)
	}

	// After maintenance window expires, next CheckHeartbeats emits standard CRITICAL alert.
	violsAfter := srv.CheckHeartbeats(t0.Add(70 * time.Second))
	if len(violsAfter) != 1 || violsAfter[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected StatusCompromised after maintenance window expired, got %+v", violsAfter)
	}
	if len(emitted) != 1 || emitted[0].Severity != "CRITICAL" {
		t.Fatalf("expected 1 CRITICAL alert emitted after maintenance window expired, got %+v", emitted)
	}
}

func TestStaggeredColdStart3InfectedFirstDoesNotInvertCleanMinority(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
		"w4": []byte("w4-secret-key-0123456789abcdefgh"),
		"w5": []byte("w5-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights:            []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:             []float64{0.02, 0.02, 0.01},
		MaxDynSpread:             []float64{100.0, 10000.0, 100.0},
		Epsilon:                  0.08,
		ThetaDelta:               0.15,
		MaxJitterMs:              2500,
		MinEntropy:               0.15,
		RequireBaselineColdStart: true,
	}

	for _, tc := range []struct {
		name   string
		warmup time.Duration
	}{
		{name: "warmup_15s", warmup: 15 * time.Second},
		{name: "warmup_0", warmup: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(cfg, 5*time.Second, keys, tc.warmup, nil, nil)
			t0 := time.Now()
			srv.mu.Lock()
			srv.startTime = t0
			srv.mu.Unlock()

			// 1. 3 infected nodes join first without F_ref.
			for idx, n := range []string{"w1", "w2", "w3"} {
				rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
				rep.Fingerprint.HText[0][0] ^= 0xaa
				rep.Fingerprint.EDyn = []float64{2.0 + float64(idx)*0.1, 1500.0, 15.0}
				rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
				rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
				srv.ingestReport(context.Background(), rep, t0)
			}

			// 2. 2 clean nodes join next (total N=5). Neither clean node may be inverted to StatusCompromised.
			var res []verifier.ComparisonResult
			for idx, n := range []string{"w4", "w5"} {
				rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
				rep.Fingerprint.EDyn = []float64{2.0 + float64(idx+3)*0.1, 1500.0, 15.0}
				rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
				rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
				res, _ = srv.ingestReport(context.Background(), rep, t0)
			}
			for _, r := range res {
				if r.NodeName == "w4" || r.NodeName == "w5" {
					if r.Status == verifier.StatusCompromised {
						t.Fatalf("%s: clean minority node %s must NOT be inverted to StatusCompromised, got %+v", tc.name, r.NodeName, r)
					}
				}
			}
		})
	}
}

func TestRestartedPodDroppedSeq1RecoversWithoutLockout(t *testing.T) {
	key := []byte("w1-secret-key-0123456789abcdefgh")
	var alerts []alerter.SIEMAlert
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, KeyStore{NodeKeys: map[string][]byte{"w1": key}}, 0, func(a alerter.SIEMAlert) {
		alerts = append(alerts, a)
	}, nil)

	t0 := time.Now()
	// Register F_ref so single-node cohort evaluates to StatusOK.
	baseRep := buildNodePayload("w1", 0xffffffff81000000, false, 1, key)
	srv.mu.Lock()
	refCopy := baseRep.Fingerprint
	srv.baselines[baseRep.Fingerprint.CohortID] = &refCopy
	srv.mu.Unlock()

	// Establish session up to LastCounter=10.
	for seq := uint64(1); seq <= 10; seq++ {
		ts := t0.Add(time.Duration(seq-1) * 5 * time.Second)
		rep := buildNodePayload("w1", 0xffffffff81000000, false, seq, key)
		rep.Fingerprint.EDyn = []float64{2.0 + float64(seq)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(ts.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, seq, key)
		res, ok := srv.ingestReport(context.Background(), rep, ts)
		if !ok || len(res) != 1 || !res[0].IntegrityValid || res[0].Status != verifier.StatusOK {
			t.Fatalf("seq=%d failed: ok=%v res=%+v", seq, ok, res)
		}
	}
	alerts = nil

	// Activate maintenance window; pod restarts and seq=1 is dropped, so first arriving packet is seq=2 after 12s.
	tRestart := t0.Add(45*time.Second + 12*time.Second)
	srv.mu.Lock()
	srv.maintenanceUntil = tRestart.Add(60 * time.Second)
	srv.mu.Unlock()

	repRestart := buildNodePayload("w1", 0xffffffff81000000, false, 2, key)
	repRestart.Fingerprint.EDyn = []float64{3.2, 1500.0, 15.0}
	repRestart.Fingerprint.TimestampMs = uint64(tRestart.UnixMilli())
	repRestart.HMACSignature = agent.ComputeReportHMAC(repRestart.Fingerprint, 2, key)
	resRestart, ok := srv.ingestReport(context.Background(), repRestart, tRestart)
	if !ok || len(resRestart) != 1 || !resRestart[0].IntegrityValid || resRestart[0].Status != verifier.StatusOK {
		t.Fatalf("expected immediate recovery on seq=2 during MaintenanceActive without lockout, got ok=%v res=%+v", ok, resRestart)
	}
	if len(alerts) != 0 {
		t.Fatalf("expected 0 CRITICAL alerts on restarted pod seq=2 during maintenance, got %d (%+v)", len(alerts), alerts)
	}
}

func TestRollingUpdateFullLifecycleAndBaselinePromotion(t *testing.T) {
	nodes := []string{"w1", "w2", "w3", "w4", "w5"}
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
		"w4": []byte("w4-secret-key-0123456789abcdefgh"),
		"w5": []byte("w5-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights:            []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:             []float64{0.02, 0.02, 0.01},
		MaxDynSpread:             []float64{100.0, 10000.0, 100.0},
		Epsilon:                  0.08,
		ThetaDelta:               0.15,
		MaxJitterMs:              2500,
		MinEntropy:               0.15,
		RequireBaselineColdStart: true,
	}

	var alerts []alerter.SIEMAlert
	var alertsMu sync.Mutex
	srv := NewServer(cfg, 5*time.Second, keys, 0, func(a alerter.SIEMAlert) {
		alertsMu.Lock()
		alerts = append(alerts, a)
		alertsMu.Unlock()
	}, nil)

	t0 := time.Now()
	var cohortID string
	// Initial clean cohort (5/5) + register F_ref.
	for idx, n := range nodes {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		cohortID = rep.Fingerprint.CohortID
		if idx == 0 {
			refCopy := rep.Fingerprint
			srv.mu.Lock()
			srv.baselines[cohortID] = &refCopy
			srv.mu.Unlock()
		}
		rep.Fingerprint.EDyn = []float64{2.0 + float64(idx)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		srv.ingestReport(context.Background(), rep, t0)
	}
	alertsMu.Lock()
	alerts = nil
	alertsMu.Unlock()

	// Open maintenance window via POST /api/v1/maintenance.
	openReq := httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":120}`))
	openRec := httptest.NewRecorder()
	srv.handleMaintenance(openRec, openReq)
	if openRec.Code != http.StatusOK {
		t.Fatalf("expected 200 opening maintenance, got %d: %s", openRec.Code, openRec.Body.String())
	}

	// Rolling update step by step: w1 -> w2 -> w3 -> w4 -> w5.
	// Note: w1, w2 are early phases (StatusSuspicious, suppressed alerts); w3..w5 cross majority (StatusOK).
	for step, updNode := range nodes {
		ts := t0.Add(time.Duration(step+1) * 2 * time.Second)
		seq := uint64(step + 2)
		for idx, n := range nodes {
			rep := buildNodePayload(n, 0xffffffff81000000, false, seq, keys.NodeKeys[n])
			if idx <= step {
				rep.Fingerprint.HText[0][0] ^= 0x55
			}
			rep.Fingerprint.EDyn = []float64{2.1 + float64(idx)*0.1 + float64(step)*0.05, 1500.0, 15.0}
			rep.Fingerprint.TimestampMs = uint64(ts.UnixMilli())
			rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, seq, keys.NodeKeys[n])
			res, ok := srv.ingestReport(context.Background(), rep, ts)
			if !ok {
				t.Fatalf("step %s node %s rejected", updNode, n)
			}
			_ = res
		}
		// While split (step == 0 or 1, i.e., 1/5 or 2/5 updated), promote_baseline must fail-closed with HTTP 409.
		if step == 1 {
			badCloseReq := httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":0,"promote_baseline":true}`))
			badCloseRec := httptest.NewRecorder()
			srv.handleMaintenance(badCloseRec, badCloseReq)
			if badCloseRec.Code != http.StatusConflict {
				t.Fatalf("expected HTTP 409 when promote_baseline=true on split cohort, got %d: %s", badCloseRec.Code, badCloseRec.Body.String())
			}
		}
	}

	// Verify zero CRITICAL (or any) alerts emitted during the entire rolling update.
	alertsMu.Lock()
	alertCount := len(alerts)
	alertsMu.Unlock()
	if alertCount != 0 {
		t.Fatalf("expected 0 alerts during rolling update lifecycle, got %d (%+v)", alertCount, alerts)
	}

	// Close maintenance with promote_baseline: true -> HTTP 200 and promoted_cohorts contains cohortID.
	closeReq := httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":0,"promote_baseline":true}`))
	closeRec := httptest.NewRecorder()
	srv.handleMaintenance(closeRec, closeReq)
	if closeRec.Code != http.StatusOK {
		t.Fatalf("expected 200 closing maintenance with promote_baseline, got %d: %s", closeRec.Code, closeRec.Body.String())
	}
	var closeResp maintenanceResponse
	if err := json.Unmarshal(closeRec.Body.Bytes(), &closeResp); err != nil {
		t.Fatalf("decode close maintenance response: %v", err)
	}
	if closeResp.MaintenanceActive || len(closeResp.PromotedCohorts) != 1 || closeResp.PromotedCohorts[0] != cohortID {
		t.Fatalf("unexpected close maintenance response: %+v", closeResp)
	}

	// Next tick after maintenance window closed -> 5/5 StatusOK with 0 alerts against promoted F_ref.
	tsAfter := t0.Add(15 * time.Second)
	var finalRes []verifier.ComparisonResult
	for idx, n := range nodes {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 7, keys.NodeKeys[n])
		rep.Fingerprint.HText[0][0] ^= 0x55
		rep.Fingerprint.EDyn = []float64{2.4 + float64(idx)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(tsAfter.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 7, keys.NodeKeys[n])
		finalRes, _ = srv.ingestReport(context.Background(), rep, tsAfter)
	}
	for _, r := range finalRes {
		if r.Status != verifier.StatusOK {
			t.Fatalf("post-promotion tick: expected %s StatusOK, got %+v", r.NodeName, r)
		}
	}
	alertsMu.Lock()
	finalAlerts := len(alerts)
	alertsMu.Unlock()
	if finalAlerts != 0 {
		t.Fatalf("expected 0 alerts after baseline promotion, got %d", finalAlerts)
	}
}

func TestMaintenanceTargetBaselineAPIAndEnforcement(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, nil, nil)

	// Seed clean cohort (tick 1).
	t0 := time.Now()
	for idx, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.0 + float64(idx)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		if res, ok := srv.ingestReport(context.Background(), rep, t0); !ok || len(res) == 0 {
			t.Fatalf("expected initial report for %s accepted", n)
		}
	}

	targetRep := buildNodePayload("target", 0xffffffff81000000, false, 1, keys.NodeKeys["w1"])
	targetRep.Fingerprint.HText[0][0] ^= 0x55
	targetJSON, err := json.Marshal(maintenanceRequest{
		DurationS:      600,
		TargetBaseline: &targetRep.Fingerprint,
	})
	if err != nil {
		t.Fatalf("marshal valid maintenanceRequest: %v", err)
	}

	// 1. Invalid combination: duration_s=0 with target_baseline -> 400 Bad Request.
	zeroWithTarget, _ := json.Marshal(maintenanceRequest{
		DurationS:      0,
		TargetBaseline: &targetRep.Fingerprint,
	})
	recZero := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recZero, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", bytes.NewReader(zeroWithTarget)))
	if recZero.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duration_s=0 with target_baseline, got %d", recZero.Code)
	}

	// 2. Invalid schema: empty HText in target_baseline -> 400 Bad Request.
	badTarget := targetRep.Fingerprint
	badTarget.HText = nil
	badJSON, _ := json.Marshal(maintenanceRequest{
		DurationS:      600,
		TargetBaseline: &badTarget,
	})
	recBad := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", bytes.NewReader(badJSON)))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid target_baseline schema, got %d", recBad.Code)
	}

	// 3. Valid POST /api/v1/maintenance with target_baseline -> 200 OK.
	recOK := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recOK, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", bytes.NewReader(targetJSON)))
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for valid target_baseline, got %d: %s", recOK.Code, recOK.Body.String())
	}

	// 4. Rolling update: w1 matches target_baseline (StatusOK), w2 gets rogue inline patch (StatusCompromised), w3 unchanged (StatusOK).
	t1 := t0.Add(5 * time.Second)
	repW1 := buildNodePayload("w1", 0xffffffff81000000, false, 2, keys.NodeKeys["w1"])
	repW1.Fingerprint.HText[0][0] ^= 0x55
	repW1.Fingerprint.EDyn = []float64{2.1, 1500.0, 15.0}
	repW1.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
	repW1.HMACSignature = agent.ComputeReportHMAC(repW1.Fingerprint, 2, keys.NodeKeys["w1"])
	srv.ingestReport(context.Background(), repW1, t1)

	repW2 := buildNodePayload("w2", 0xffffffff81000000, false, 2, keys.NodeKeys["w2"])
	repW2.Fingerprint.HText[0][0] ^= 0xaa // Rogue inline patch without AnomalyReasons
	repW2.Fingerprint.EDyn = []float64{2.2, 1500.0, 15.0}
	repW2.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
	repW2.HMACSignature = agent.ComputeReportHMAC(repW2.Fingerprint, 2, keys.NodeKeys["w2"])
	srv.ingestReport(context.Background(), repW2, t1)

	repW3 := buildNodePayload("w3", 0xffffffff81000000, false, 2, keys.NodeKeys["w3"])
	repW3.Fingerprint.EDyn = []float64{2.3, 1500.0, 15.0}
	repW3.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
	repW3.HMACSignature = agent.ComputeReportHMAC(repW3.Fingerprint, 2, keys.NodeKeys["w3"])
	resT1, _ := srv.ingestReport(context.Background(), repW3, t1)

	statusByNode := make(map[string]verifier.DecisionStatus, len(resT1))
	for _, r := range resT1 {
		statusByNode[r.NodeName] = r.Status
	}
	if statusByNode["w1"] != verifier.StatusOK || statusByNode["w2"] != verifier.StatusCompromised || statusByNode["w3"] != verifier.StatusOK {
		t.Fatalf("unexpected verdicts during target_baseline rolling update: %+v", resT1)
	}

	// 5. Closing maintenance window clears maintenanceTargets.
	recClose := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(recClose, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":0}`)))
	if recClose.Code != http.StatusOK {
		t.Fatalf("expected 200 OK closing maintenance, got %d", recClose.Code)
	}
	srv.mu.Lock()
	targetCount := len(srv.maintenanceTargets)
	srv.mu.Unlock()
	if targetCount != 0 {
		t.Fatalf("expected maintenanceTargets cleared after closing window, got %d", targetCount)
	}
}

func TestPromoteBaselineRejectsIncompleteOrFailedCohort(t *testing.T) {
	setupCohort := func(t *testing.T) (*Server, string, fingerprint.Fingerprint, time.Time) {
		t.Helper()
		keys := KeyStore{NodeKeys: map[string][]byte{
			"w1": []byte("w1-secret-key-0123456789abcdefgh"),
			"w2": []byte("w2-secret-key-0123456789abcdefgh"),
			"w3": []byte("w3-secret-key-0123456789abcdefgh"),
		}}
		cfg := verifier.Config{
			StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
			BehavWeights:  []float64{0.02, 0.02, 0.01},
			MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
			Epsilon:       0.08,
			ThetaDelta:    0.15,
			MaxJitterMs:   2500,
			MinEntropy:    0.15,
		}
		srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, nil, nil)
		t0 := time.Now()
		var cohortID string
		var oldRef fingerprint.Fingerprint
		for idx, n := range []string{"w1", "w2", "w3"} {
			rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
			rep.Fingerprint.EDyn = []float64{2.0 + float64(idx)*0.1, 1500.0, 15.0}
			rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
			rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
			cohortID = rep.Fingerprint.CohortID
			if idx == 0 {
				oldRef = rep.Fingerprint
			}
			if res, ok := srv.ingestReport(context.Background(), rep, t0); !ok || len(res) == 0 {
				t.Fatalf("expected initial report for %s accepted", n)
			}
		}
		srv.mu.Lock()
		refCopy := oldRef
		srv.baselines[cohortID] = &refCopy
		srv.mu.Unlock()

		// Open maintenance window and update all 3 nodes cleanly first.
		openRec := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(openRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":600}`)))
		if openRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK opening maintenance, got %d", openRec.Code)
		}
		t1 := t0.Add(5 * time.Second)
		for idx, n := range []string{"w1", "w2", "w3"} {
			rep := buildNodePayload(n, 0xffffffff81000000, false, 2, keys.NodeKeys[n])
			rep.Fingerprint.HText[0][0] ^= 0x55
			rep.Fingerprint.EDyn = []float64{2.1 + float64(idx)*0.1, 1500.0, 15.0}
			rep.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
			rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 2, keys.NodeKeys[n])
			srv.ingestReport(context.Background(), rep, t1)
		}
		return srv, cohortID, oldRef, t1
	}

	t.Run("IntegrityFailedNodeRejectsPromotion", func(t *testing.T) {
		srv, cohortID, oldRef, _ := setupCohort(t)
		srv.mu.Lock()
		srv.states["w3"].IntegrityFailed = true
		srv.mu.Unlock()

		closeRec := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(closeRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":0,"promote_baseline":true}`)))
		if closeRec.Code != http.StatusConflict {
			t.Fatalf("expected 409 Conflict when w3 has IntegrityFailed=true, got %d: %s", closeRec.Code, closeRec.Body.String())
		}
		srv.mu.Lock()
		gotH0 := srv.baselines[cohortID].HText[0][0]
		untilZero := srv.maintenanceUntil.IsZero()
		srv.mu.Unlock()
		if gotH0 != oldRef.HText[0][0] || untilZero {
			t.Fatalf("expected old F_ref and maintenanceUntil preserved on 409, got H0=0x%x untilZero=%v", gotH0, untilZero)
		}
	})

	t.Run("HeartbeatExpiredNodeRejectsPromotion", func(t *testing.T) {
		srv, cohortID, oldRef, t1 := setupCohort(t)
		srv.mu.Lock()
		srv.states["w3"].LastSeen = t1.Add(-60 * time.Second)
		srv.mu.Unlock()
		srv.CheckHeartbeats(t1)

		closeRec := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(closeRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":0,"promote_baseline":true}`)))
		if closeRec.Code != http.StatusConflict {
			t.Fatalf("expected 409 Conflict when w3 heartbeat expired, got %d: %s", closeRec.Code, closeRec.Body.String())
		}
		srv.mu.Lock()
		gotH0 := srv.baselines[cohortID].HText[0][0]
		untilZero := srv.maintenanceUntil.IsZero()
		srv.mu.Unlock()
		if gotH0 != oldRef.HText[0][0] || untilZero {
			t.Fatalf("expected old F_ref and maintenanceUntil preserved on 409, got H0=0x%x untilZero=%v", gotH0, untilZero)
		}
	})
}

func TestMaintenanceReopenWithoutTargetClearsStaleTarget(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
	}}
	srv := NewServer(verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}, 5*time.Second, keys, 60*time.Second, nil, nil)

	targetRep := buildNodePayload("target", 0xffffffff81000000, false, 1, keys.NodeKeys["w1"])
	targetRep.Fingerprint.HText[0][0] ^= 0x55
	openWithTarget, err := json.Marshal(maintenanceRequest{
		DurationS:      600,
		TargetBaseline: &targetRep.Fingerprint,
	})
	if err != nil {
		t.Fatalf("marshal maintenanceRequest: %v", err)
	}
	rec1 := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", bytes.NewReader(openWithTarget)))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 OK opening maintenance with target_baseline, got %d: %s", rec1.Code, rec1.Body.String())
	}
	srv.mu.Lock()
	if len(srv.maintenanceTargets) != 1 {
		srv.mu.Unlock()
		t.Fatalf("expected 1 maintenanceTarget after opening with target_baseline, got %d", len(srv.maintenanceTargets))
	}
	srv.mu.Unlock()

	rec2 := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":300}`)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK reopening maintenance without target_baseline, got %d: %s", rec2.Code, rec2.Body.String())
	}
	srv.mu.Lock()
	targetCount := len(srv.maintenanceTargets)
	untilZero := srv.maintenanceUntil.IsZero()
	srv.mu.Unlock()
	if targetCount != 0 {
		t.Fatalf("expected stale maintenanceTargets cleared when reopening without target_baseline, got %d", targetCount)
	}
	if untilZero {
		t.Fatalf("expected maintenanceUntil to remain active after reopening with duration_s=300")
	}
}

func TestMaintenanceSuppressesRebootClockSkewAlertButBlocksQuorum(t *testing.T) {
	var mu sync.Mutex
	var emitted []alerter.SIEMAlert
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 0, func(a alerter.SIEMAlert) {
		mu.Lock()
		emitted = append(emitted, a)
		mu.Unlock()
	}, nil)

	// Open maintenance window.
	t0 := time.Now()
	srv.mu.Lock()
	srv.maintenanceUntil = t0.Add(120 * time.Second)
	srv.mu.Unlock()

	// 1. Authentic report with +60s clock skew (> MaxJitterMs=2500) during MaintenanceActive:
	//    must return StatusSuspicious, IntegrityValid=false, suppress CRITICAL alert, and stay out of s.cohorts.
	skewRep := buildNodePayload("w1", 0xffffffff81000000, false, 1, keys.NodeKeys["w1"])
	skewRep.Fingerprint.TimestampMs = uint64(t0.Add(60 * time.Second).UnixMilli())
	skewRep.HMACSignature = agent.ComputeReportHMAC(skewRep.Fingerprint, 1, keys.NodeKeys["w1"])

	resSkew, okSkew := srv.ingestReport(context.Background(), skewRep, t0)
	if !okSkew || len(resSkew) != 1 {
		t.Fatalf("expected single result for clock-skewed report, got ok=%v res=%+v", okSkew, resSkew)
	}
	if resSkew[0].Status != verifier.StatusSuspicious || resSkew[0].IntegrityValid {
		t.Fatalf("expected StatusSuspicious and IntegrityValid=false for reboot clock skew in maintenance, got %+v", resSkew[0])
	}
	mu.Lock()
	alertCountAfterSkew := len(emitted)
	mu.Unlock()
	if alertCountAfterSkew != 0 {
		t.Fatalf("expected 0 CRITICAL alerts for clock skew during maintenance, got %d", alertCountAfterSkew)
	}
	srv.mu.Lock()
	cohortMembers := srv.cohorts[skewRep.Fingerprint.CohortID]
	_, inCohort := cohortMembers["w1"]
	srv.mu.Unlock()
	if inCohort {
		t.Fatalf("expected clock-skewed node w1 NOT admitted to s.cohorts")
	}

	// 2. Bad HMAC during MaintenanceActive must still fail closed: StatusCompromised + CRITICAL alert.
	badHMACRep := buildNodePayload("w2", 0xffffffff81000000, false, 1, keys.NodeKeys["w2"])
	badHMACRep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	badHMACRep.HMACSignature = make([]byte, 32) // zeroed invalid HMAC
	resBad, okBad := srv.ingestReport(context.Background(), badHMACRep, t0)
	if !okBad || len(resBad) != 1 {
		t.Fatalf("expected single result for bad HMAC report, got ok=%v res=%+v", okBad, resBad)
	}
	if resBad[0].Status != verifier.StatusCompromised || resBad[0].IntegrityValid {
		t.Fatalf("expected StatusCompromised and IntegrityValid=false for bad HMAC during maintenance, got %+v", resBad[0])
	}
	mu.Lock()
	alertCountAfterBad := len(emitted)
	var lastAlert alerter.SIEMAlert
	if alertCountAfterBad > 0 {
		lastAlert = emitted[alertCountAfterBad-1]
	}
	mu.Unlock()
	if alertCountAfterBad != 1 || lastAlert.Severity != "CRITICAL" {
		t.Fatalf("expected 1 CRITICAL alert for bad HMAC during maintenance, got count=%d last=%+v", alertCountAfterBad, lastAlert)
	}
}

func TestPromoteBaselineWithTargetBaselineWithoutPriorFRef(t *testing.T) {
	keys := KeyStore{NodeKeys: map[string][]byte{
		"w1": []byte("w1-secret-key-0123456789abcdefgh"),
		"w2": []byte("w2-secret-key-0123456789abcdefgh"),
		"w3": []byte("w3-secret-key-0123456789abcdefgh"),
	}}
	cfg := verifier.Config{
		StaticWeights: []float64{0.35, 0.30, 0.20, 0.15},
		BehavWeights:  []float64{0.02, 0.02, 0.01},
		MaxDynSpread:  []float64{100.0, 10000.0, 100.0},
		Epsilon:       0.08,
		ThetaDelta:    0.15,
		MaxJitterMs:   2500,
		MinEntropy:    0.15,
	}
	srv := NewServer(cfg, 5*time.Second, keys, 60*time.Second, nil, nil)

	// Seed clean 3-node cohort WITHOUT registering F_ref in s.baselines.
	t0 := time.Now()
	var cohortID string
	for idx, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.0 + float64(idx)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		cohortID = rep.Fingerprint.CohortID
		if res, ok := srv.ingestReport(context.Background(), rep, t0); !ok || len(res) == 0 {
			t.Fatalf("expected initial report for %s accepted", n)
		}
	}
	srv.mu.Lock()
	if _, hasBaseline := srv.baselines[cohortID]; hasBaseline {
		srv.mu.Unlock()
		t.Fatalf("expected no prior F_ref in s.baselines for %s", cohortID)
	}
	srv.mu.Unlock()

	// Open maintenance with target_baseline (different HText[0][0]).
	targetRep := buildNodePayload("target", 0xffffffff81000000, false, 1, keys.NodeKeys["w1"])
	targetRep.Fingerprint.HText[0][0] ^= 0x55
	openReq, err := json.Marshal(maintenanceRequest{
		DurationS:      600,
		TargetBaseline: &targetRep.Fingerprint,
	})
	if err != nil {
		t.Fatalf("marshal maintenanceRequest: %v", err)
	}
	openRec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(openRec, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", bytes.NewReader(openReq)))
	if openRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK opening maintenance, got %d: %s", openRec.Code, openRec.Body.String())
	}

	// Sub-scenario 1: 3/3 nodes stay on old fingerprint (unchanged clean nodes, StatusOK, but != target_baseline) -> 409 Conflict.
	t1 := t0.Add(5 * time.Second)
	for idx, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 2, keys.NodeKeys[n])
		rep.Fingerprint.EDyn = []float64{2.1 + float64(idx)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 2, keys.NodeKeys[n])
		srv.ingestReport(context.Background(), rep, t1)
	}
	closeRec1 := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(closeRec1, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":0,"promote_baseline":true}`)))
	if closeRec1.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when nodes stayed on old fingerprint, got %d: %s", closeRec1.Code, closeRec1.Body.String())
	}
	srv.mu.Lock()
	_, stillNoBaseline := srv.baselines[cohortID]
	untilZero1 := srv.maintenanceUntil.IsZero()
	srv.mu.Unlock()
	if stillNoBaseline || untilZero1 {
		t.Fatalf("expected s.baselines[%s] absent and maintenanceUntil active after 409, got hasBaseline=%v untilZero=%v", cohortID, stillNoBaseline, untilZero1)
	}

	// Sub-scenario 2: 3/3 nodes transition to target_baseline -> 200 OK, promoted_cohorts == [cohortID], s.baselines[cohortID] matches target_baseline.
	t2 := t1.Add(5 * time.Second)
	for idx, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 3, keys.NodeKeys[n])
		rep.Fingerprint.HText[0][0] ^= 0x55
		rep.Fingerprint.EDyn = []float64{2.2 + float64(idx)*0.1, 1500.0, 15.0}
		rep.Fingerprint.TimestampMs = uint64(t2.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 3, keys.NodeKeys[n])
		srv.ingestReport(context.Background(), rep, t2)
	}
	closeRec2 := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(closeRec2, httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", strings.NewReader(`{"duration_s":0,"promote_baseline":true}`)))
	if closeRec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK when 3/3 nodes match target_baseline, got %d: %s", closeRec2.Code, closeRec2.Body.String())
	}
	var resp maintenanceResponse
	if err := json.Unmarshal(closeRec2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal maintenanceResponse: %v", err)
	}
	if len(resp.PromotedCohorts) != 1 || resp.PromotedCohorts[0] != cohortID {
		t.Fatalf("expected promoted_cohorts == [%s], got %+v", cohortID, resp.PromotedCohorts)
	}
	srv.mu.Lock()
	promotedFP, hasPromoted := srv.baselines[cohortID]
	untilZero2 := srv.maintenanceUntil.IsZero()
	srv.mu.Unlock()
	if !hasPromoted || promotedFP.HText[0][0] != targetRep.Fingerprint.HText[0][0] {
		t.Fatalf("expected s.baselines[%s] promoted to target_baseline (0x%x), got has=%v fp=%+v", cohortID, targetRep.Fingerprint.HText[0][0], hasPromoted, promotedFP)
	}
	if !untilZero2 {
		t.Fatalf("expected maintenanceUntil cleared after 200 OK promotion")
	}
}

func TestUnexpectedCohortChangeOutsideMaintenanceEmitsAlert(t *testing.T) {
	keys := KeyStore{
		NodeKeys: map[string][]byte{
			"w1":    []byte("w1-secret-key-0123456789abcdefgh"),
			"w2":    []byte("w2-secret-key-0123456789abcdefgh"),
			"w-coh": []byte("w-coh-secret-key-0123456789abcde"),
		},
	}
	var alerts []alerter.SIEMAlert
	srv := NewServer(verifier.Config{Epsilon: 0.08, ThetaDelta: 0.15}, 5*time.Second, keys, time.Second, func(ev alerter.SIEMAlert) {
		alerts = append(alerts, ev)
	}, nil)
	srv.SetWarmup(time.Minute)
	t0 := time.Now()

	for _, n := range []string{"w1", "w2", "w-coh"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		if _, ok := srv.ingestReport(context.Background(), rep, t0); !ok {
			t.Fatalf("expected initial report for %s accepted", n)
		}
	}
	if len(alerts) != 0 {
		t.Fatalf("expected no alerts on initial 3-node cohort, got %+v", alerts)
	}

	// Cohort change outside maintenance window -> must emit CRITICAL StatusCompromised with cohort_migration.
	t1 := t0.Add(5 * time.Second)
	rep2 := buildNodePayload("w-coh", 0xffffffff81000000, false, 2, keys.NodeKeys["w-coh"])
	rep2.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
	rep2.Fingerprint.CohortID = fingerprint.ComputeCohortIDFromMeta(rep2.Fingerprint.ELFBuildID, rep2.Fingerprint.Arch, rep2.Fingerprint.NodePool, rep2.Fingerprint.LoadedWhitelistedModules)
	rep2.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
	rep2.HMACSignature = agent.ComputeReportHMAC(rep2.Fingerprint, 2, keys.NodeKeys["w-coh"])
	res2, ok := srv.ingestReport(context.Background(), rep2, t1)
	if !ok || len(res2) != 1 || res2[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected StatusCompromised on unexpected cohort change, got ok=%v res=%+v", ok, res2)
	}
	if len(alerts) != 1 || alerts[0].Severity != "CRITICAL" || !strings.Contains(alerts[0].Reason, "unexpected cohort change") {
		t.Fatalf("expected CRITICAL SIEM alert for unexpected cohort change, got %+v", alerts)
	}
	if _, poisoned := srv.prevCohorts[rep2.Fingerprint.CohortID]["w-coh"]; poisoned {
		t.Fatalf("expected compromised node NOT to poison prevCohorts")
	}

	// Second tick outside maintenance window -> must persist StatusCompromised and cohort_migration.
	alerts = nil
	t1b := t1.Add(5 * time.Second)
	rep2b := buildNodePayload("w-coh", 0xffffffff81000000, false, 3, keys.NodeKeys["w-coh"])
	rep2b.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
	rep2b.Fingerprint.CohortID = rep2.Fingerprint.CohortID
	rep2b.Fingerprint.EDyn = []float64{2.1, 1505, 18.6}
	rep2b.Fingerprint.TimestampMs = uint64(t1b.UnixMilli())
	rep2b.HMACSignature = agent.ComputeReportHMAC(rep2b.Fingerprint, 3, keys.NodeKeys["w-coh"])
	res2b, ok2b := srv.ingestReport(context.Background(), rep2b, t1b)
	if !ok2b || len(res2b) != 1 || res2b[0].Status != verifier.StatusCompromised {
		t.Fatalf("expected persistent StatusCompromised on 2nd tick, got ok=%v res=%+v", ok2b, res2b)
	}
	hasMig := false
	for _, c := range res2b[0].AnomalousComponents {
		if c == "cohort_migration" {
			hasMig = true
		}
	}
	if !hasMig {
		t.Fatalf("expected cohort_migration component on 2nd tick, got %+v", res2b[0].AnomalousComponents)
	}
	if _, poisoned := srv.prevCohorts[rep2b.Fingerprint.CohortID]["w-coh"]; poisoned {
		t.Fatalf("expected persistent compromised node NOT to poison prevCohorts on 2nd tick")
	}

	// Registering trusted F_ref via POST /api/v1/baseline clears the migration lock.
	baseBody, _ := json.Marshal(rep2b.Fingerprint)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/baseline", bytes.NewReader(baseBody))
	rec := httptest.NewRecorder()
	srv.handleBaseline(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 from handleBaseline, got %d: %s", rec.Code, rec.Body.String())
	}
	t1c := t1b.Add(5 * time.Second)
	rep2c := buildNodePayload("w-coh", 0xffffffff81000000, false, 4, keys.NodeKeys["w-coh"])
	rep2c.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
	rep2c.Fingerprint.CohortID = rep2.Fingerprint.CohortID
	rep2c.Fingerprint.EDyn = []float64{2.1, 1505, 18.6}
	rep2c.Fingerprint.TimestampMs = uint64(t1c.UnixMilli())
	rep2c.HMACSignature = agent.ComputeReportHMAC(rep2c.Fingerprint, 4, keys.NodeKeys["w-coh"])
	res2c, ok2c := srv.ingestReport(context.Background(), rep2c, t1c)
	if !ok2c || len(res2c) != 1 || res2c[0].Status != verifier.StatusOK {
		t.Fatalf("expected StatusOK after baseline registration, got ok=%v res=%+v", ok2c, res2c)
	}

	// Cohort change INSIDE maintenance window -> clears flag and no unexpected cohort change alert.
	alerts = nil
	srv.SetMaintenanceWindow(2 * time.Minute)
	t2 := t1c.Add(5 * time.Second)
	rep3 := buildNodePayload("w-coh", 0xffffffff81000000, false, 5, keys.NodeKeys["w-coh"])
	rep3.Fingerprint.ELFBuildID = "6.8.0-151-new"
	rep3.Fingerprint.CohortID = fingerprint.ComputeCohortIDFromMeta(rep3.Fingerprint.ELFBuildID, rep3.Fingerprint.Arch, rep3.Fingerprint.NodePool, rep3.Fingerprint.LoadedWhitelistedModules)
	rep3.Fingerprint.EDyn = []float64{2.3, 1515, 18.8}
	rep3.Fingerprint.TimestampMs = uint64(t2.UnixMilli())
	rep3.HMACSignature = agent.ComputeReportHMAC(rep3.Fingerprint, 5, keys.NodeKeys["w-coh"])
	if _, ok := srv.ingestReport(context.Background(), rep3, t2); !ok {
		t.Fatal("expected maintenance cohort migration accepted")
	}
	for _, a := range alerts {
		if strings.Contains(a.Reason, "unexpected cohort change") {
			t.Fatalf("did not expect unexpected-cohort-change alert during maintenance: %+v", a)
		}
	}
}

func TestUnexpectedCohortChangePersistsAcrossPeerTicks(t *testing.T) {
	keys := KeyStore{
		NodeKeys: map[string][]byte{
			"w1":    []byte("w1-secret-key-0123456789abcdefgh"),
			"w2":    []byte("w2-secret-key-0123456789abcdefgh"),
			"w3":    []byte("w3-secret-key-0123456789abcdefgh"),
			"w-mig": []byte("w-mig-secret-key-0123456789abcde"),
		},
	}
	srv := NewServer(verifier.Config{Epsilon: 0.08, ThetaDelta: 0.15}, 5*time.Second, keys, time.Second, nil, nil)
	srv.SetWarmup(time.Minute)
	t0 := time.Now()

	// w1, w2, w3 start in cohort B (with cilium); w-mig starts in cohort A (without cilium).
	var cohortB string
	for _, n := range []string{"w1", "w2", "w3"} {
		rep := buildNodePayload(n, 0xffffffff81000000, false, 1, keys.NodeKeys[n])
		rep.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
		rep.Fingerprint.CohortID = fingerprint.ComputeCohortIDFromMeta(rep.Fingerprint.ELFBuildID, rep.Fingerprint.Arch, rep.Fingerprint.NodePool, rep.Fingerprint.LoadedWhitelistedModules)
		cohortB = rep.Fingerprint.CohortID
		rep.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
		rep.HMACSignature = agent.ComputeReportHMAC(rep.Fingerprint, 1, keys.NodeKeys[n])
		if _, ok := srv.ingestReport(context.Background(), rep, t0); !ok {
			t.Fatalf("expected initial report for %s accepted", n)
		}
	}
	repMigA := buildNodePayload("w-mig", 0xffffffff81000000, false, 1, keys.NodeKeys["w-mig"])
	repMigA.Fingerprint.TimestampMs = uint64(t0.UnixMilli())
	repMigA.HMACSignature = agent.ComputeReportHMAC(repMigA.Fingerprint, 1, keys.NodeKeys["w-mig"])
	if _, ok := srv.ingestReport(context.Background(), repMigA, t0); !ok {
		t.Fatal("expected initial report for w-mig accepted")
	}

	// w-mig migrates into cohort B outside maintenance window with clean digests matching w1..w3.
	t1 := t0.Add(2 * time.Second)
	repMigB := buildNodePayload("w-mig", 0xffffffff81000000, false, 2, keys.NodeKeys["w-mig"])
	repMigB.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
	repMigB.Fingerprint.CohortID = cohortB
	repMigB.Fingerprint.EDyn = []float64{2.1, 1505, 18.6}
	repMigB.Fingerprint.TimestampMs = uint64(t1.UnixMilli())
	repMigB.HMACSignature = agent.ComputeReportHMAC(repMigB.Fingerprint, 2, keys.NodeKeys["w-mig"])
	resMig, okMig := srv.ingestReport(context.Background(), repMigB, t1)
	if !okMig {
		t.Fatal("expected w-mig migration report accepted")
	}
	byNode1 := map[string]verifier.ComparisonResult{}
	for _, r := range resMig {
		byNode1[r.NodeName] = r
	}
	if byNode1["w-mig"].Status != verifier.StatusCompromised {
		t.Fatalf("expected w-mig StatusCompromised on migration, got %+v", byNode1["w-mig"])
	}
	for _, peer := range []string{"w1", "w2", "w3"} {
		if byNode1[peer].Status != verifier.StatusOK {
			t.Fatalf("expected peer %s StatusOK, got %+v", peer, byNode1[peer])
		}
	}

	// Clean peer w1 sends its next tick in cohort B -> w-mig MUST stay StatusCompromised + cohort_migration!
	t2 := t0.Add(5 * time.Second)
	repW1 := buildNodePayload("w1", 0xffffffff81000000, false, 2, keys.NodeKeys["w1"])
	repW1.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
	repW1.Fingerprint.CohortID = cohortB
	repW1.Fingerprint.EDyn = []float64{2.1, 1505, 18.6}
	repW1.Fingerprint.TimestampMs = uint64(t2.UnixMilli())
	repW1.HMACSignature = agent.ComputeReportHMAC(repW1.Fingerprint, 2, keys.NodeKeys["w1"])
	resW1, okW1 := srv.ingestReport(context.Background(), repW1, t2)
	if !okW1 {
		t.Fatal("expected peer w1 tick accepted")
	}
	byNode2 := map[string]verifier.ComparisonResult{}
	for _, r := range resW1 {
		byNode2[r.NodeName] = r
	}
	migRes := byNode2["w-mig"]
	if migRes.Status != verifier.StatusCompromised || migRes.QuorumRatio != 0.0 {
		t.Fatalf("expected w-mig to remain StatusCompromised with QuorumRatio=0 after peer tick, got %+v", migRes)
	}
	hasMigComp := false
	for _, c := range migRes.AnomalousComponents {
		if c == "cohort_migration" {
			hasMigComp = true
		}
	}
	if !hasMigComp {
		t.Fatalf("expected cohort_migration on w-mig after peer tick, got %+v", migRes.AnomalousComponents)
	}
	if _, poisoned := srv.prevCohorts[cohortB]["w-mig"]; poisoned {
		t.Fatal("expected w-mig NOT to enter srv.prevCohorts[cohortB] after peer tick")
	}

	// Check /api/v1/status and /metrics preserve StatusCompromised (1) for w-mig.
	stRec := httptest.NewRecorder()
	srv.handleStatus(stRec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	var stMap map[string][]verifier.ComparisonResult
	if err := json.Unmarshal(stRec.Body.Bytes(), &stMap); err != nil {
		t.Fatalf("unmarshal /api/v1/status failed: %v", err)
	}
	foundInStatus := false
	for _, r := range stMap[cohortB] {
		if r.NodeName == "w-mig" {
			foundInStatus = true
			if r.Status != verifier.StatusCompromised {
				t.Fatalf("expected /api/v1/status w-mig StatusCompromised, got %+v", r)
			}
		}
	}
	if !foundInStatus {
		t.Fatalf("w-mig missing from /api/v1/status[%s]", cohortB)
	}

	mRec := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	wantMetric := fmt.Sprintf(`kintegrity_node_status{cohort="%s",node="w-mig"} 1`, cohortB)
	if !strings.Contains(mRec.Body.String(), wantMetric) {
		t.Fatalf("expected metric %q in /metrics output", wantMetric)
	}

	// Register trusted baseline for cohortB via POST /api/v1/baseline -> next tick clears w-mig to StatusOK.
	baseBody, _ := json.Marshal(repMigB.Fingerprint)
	bRec := httptest.NewRecorder()
	srv.handleBaseline(bRec, httptest.NewRequest(http.MethodPost, "/api/v1/baseline", bytes.NewReader(baseBody)))
	if bRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 from handleBaseline, got %d", bRec.Code)
	}
	t3 := t1.Add(5 * time.Second)
	repMigB2 := buildNodePayload("w-mig", 0xffffffff81000000, false, 3, keys.NodeKeys["w-mig"])
	repMigB2.Fingerprint.LoadedWhitelistedModules = []string{"cilium"}
	repMigB2.Fingerprint.CohortID = cohortB
	repMigB2.Fingerprint.EDyn = []float64{2.1, 1505, 18.6}
	repMigB2.Fingerprint.TimestampMs = uint64(t3.UnixMilli())
	repMigB2.HMACSignature = agent.ComputeReportHMAC(repMigB2.Fingerprint, 3, keys.NodeKeys["w-mig"])
	resAfter, okAfter := srv.ingestReport(context.Background(), repMigB2, t3)
	if !okAfter {
		t.Fatal("expected w-mig post-baseline tick accepted")
	}
	for _, r := range resAfter {
		if r.NodeName == "w-mig" && r.Status != verifier.StatusOK {
			t.Fatalf("expected w-mig StatusOK after baseline registration, got %+v", r)
		}
	}
}
