package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"

	"github.com/melancholiakh/kintegrity/internal/agent"
	"github.com/melancholiakh/kintegrity/internal/ebpfcollector"
	"github.com/melancholiakh/kintegrity/internal/fingerprint"
	"github.com/melancholiakh/kintegrity/internal/transport"
	telemetrypb "github.com/melancholiakh/kintegrity/proto"
)

type grpcIngestSender struct {
	client telemetrypb.TelemetryIngestServiceClient

	mu           sync.Mutex
	stream       telemetrypb.TelemetryIngestService_StreamReportsClient
	streamCancel context.CancelFunc
}

func (s *grpcIngestSender) resetLocked() {
	if s.stream != nil {
		_ = s.stream.CloseSend()
		s.stream = nil
	}
	if s.streamCancel != nil {
		s.streamCancel()
		s.streamCancel = nil
	}
}

// cancelStreamLocked aborts an in-flight stream via context cancellation without calling CloseSend
// concurrently with a blocked Send/Recv goroutine (required by grpc.ClientStream contract).
func (s *grpcIngestSender) cancelStreamLocked() {
	if s.streamCancel != nil {
		s.streamCancel()
		s.streamCancel = nil
	}
	s.stream = nil
}

const rpcAttemptTimeout = 1300 * time.Millisecond

func (s *grpcIngestSender) Send(ctx context.Context, rep agent.SignedReport) error {
	pbRep := transport.ReportToProto(rep)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stream == nil {
		sCtx, sCancel := context.WithCancel(ctx)
		st, err := s.client.StreamReports(sCtx)
		if err != nil {
			sCancel()
			// Fall back to unary SubmitReport with explicit RPC deadline bounded inside maxQueueAgeMs = 2000ms.
			rpcCtx, cancel := context.WithTimeout(ctx, rpcAttemptTimeout)
			defer cancel()
			ack, uerr := s.client.SubmitReport(rpcCtx, pbRep)
			if uerr != nil {
				return uerr
			}
			if !ack.GetAccepted() {
				return fmt.Errorf("verifier rejected unary report for node=%s", rep.Fingerprint.NodeName)
			}
			return nil
		}
		s.stream = st
		s.streamCancel = sCancel
	}

	type recvRes struct {
		ack *telemetrypb.IngestAck
		err error
	}
	done := make(chan recvRes, 1)
	st := s.stream
	go func() {
		if err := st.Send(pbRep); err != nil {
			done <- recvRes{err: err}
			return
		}
		ack, err := st.Recv()
		done <- recvRes{ack: ack, err: err}
	}()

	timer := time.NewTimer(rpcAttemptTimeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		s.cancelStreamLocked()
		return ctx.Err()
	case <-timer.C:
		s.cancelStreamLocked()
		return context.DeadlineExceeded
	case r := <-done:
		if r.err != nil {
			s.resetLocked()
			return r.err
		}
		if !r.ack.GetAccepted() {
			return fmt.Errorf("verifier rejected stream report for node=%s", rep.Fingerprint.NodeName)
		}
		return nil
	}
}

func (s *grpcIngestSender) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetLocked()
}

func normalizeGRPCTarget(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "https://")
	trimmed = strings.TrimPrefix(trimmed, "http://")
	trimmed = strings.TrimSuffix(trimmed, "/api/v1/ingest")
	trimmed = strings.TrimRight(trimmed, "/")
	return trimmed
}

func loadHMACKey(flagKey, keyFile string) ([]byte, error) {
	if keyFile != "" {
		raw, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read hmac key file: %w", err)
		}
		key := bytes.TrimSpace(raw)
		if len(key) < 16 {
			return nil, errors.New("hmac key file must contain at least 16 bytes")
		}
		return key, nil
	}
	if flagKey != "" {
		if len(flagKey) < 16 {
			return nil, errors.New("hmac key flag must be at least 16 bytes")
		}
		return []byte(flagKey), nil
	}
	if env := os.Getenv("KINTEGRITY_HMAC_KEY"); env != "" {
		if len(env) < 16 {
			return nil, errors.New("KINTEGRITY_HMAC_KEY must be at least 16 bytes")
		}
		return []byte(env), nil
	}
	return nil, errors.New("HMAC signing key is required (--hmac-key-file or KINTEGRITY_HMAC_KEY)")
}

const hmacKeyReloadTTL = 60 * time.Second

type hmacKeyReloader struct {
	keyFile  string
	ttl      time.Duration
	mu       sync.RWMutex
	key      []byte
	mtime    time.Time
	loadedAt time.Time
}

func newHMACKeyReloader(flagKey, keyFile string) (*hmacKeyReloader, error) {
	initial, err := loadHMACKey(flagKey, keyFile)
	if err != nil {
		return nil, err
	}
	r := &hmacKeyReloader{
		keyFile:  keyFile,
		ttl:      hmacKeyReloadTTL,
		key:      append([]byte(nil), initial...),
		loadedAt: time.Now(),
	}
	if keyFile != "" {
		if st, serr := os.Stat(keyFile); serr == nil {
			r.mtime = st.ModTime()
		}
	}
	return r, nil
}

func (r *hmacKeyReloader) get() ([]byte, error) {
	if r.keyFile == "" {
		r.mu.RLock()
		defer r.mu.RUnlock()
		return append([]byte(nil), r.key...), nil
	}

	now := time.Now()
	st, statErr := os.Stat(r.keyFile)

	r.mu.RLock()
	cached := append([]byte(nil), r.key...)
	ttlFresh := !r.loadedAt.IsZero() && now.Sub(r.loadedAt) < r.ttl
	mtimeSame := statErr == nil && st.ModTime().Equal(r.mtime)
	r.mu.RUnlock()

	if len(cached) >= 16 && ((ttlFresh && mtimeSame) || (statErr != nil && ttlFresh)) {
		return cached, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	st, statErr = os.Stat(r.keyFile)
	if len(r.key) >= 16 && !r.loadedAt.IsZero() && now.Sub(r.loadedAt) < r.ttl &&
		statErr == nil && st.ModTime().Equal(r.mtime) {
		return append([]byte(nil), r.key...), nil
	}

	fresh, err := loadHMACKey("", r.keyFile)
	if err != nil {
		if len(r.key) >= 16 {
			r.loadedAt = now
			log.Printf("warning: failed to reload HMAC key file %s (keeping previous valid key): %v", r.keyFile, err)
			return append([]byte(nil), r.key...), nil
		}
		return nil, err
	}
	r.key = append([]byte(nil), fresh...)
	r.loadedAt = now
	if statErr == nil {
		r.mtime = st.ModTime()
	}
	return append([]byte(nil), r.key...), nil
}

func loadAltMasksFile(path string) (map[string][]byte, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read alt-masks file %s: %w", path, err)
	}
	var hexMap map[string]string
	if err := json.Unmarshal(raw, &hexMap); err != nil {
		return nil, fmt.Errorf("decode alt-masks JSON: %w", err)
	}
	out := make(map[string][]byte, len(hexMap))
	for key, h := range hexMap {
		tag, slotStr, ok := strings.Cut(key, ":")
		if !ok || strings.TrimSpace(tag) == "" || strings.TrimSpace(slotStr) == "" {
			return nil, fmt.Errorf("invalid alt-mask key %q: expected <table_tag>:<slot_index>", key)
		}
		if _, perr := strconv.ParseUint(slotStr, 10, 32); perr != nil {
			return nil, fmt.Errorf("invalid alt-mask slot index in key %q: %w", key, perr)
		}
		b, derr := hex.DecodeString(strings.TrimSpace(h))
		if derr != nil {
			return nil, fmt.Errorf("decode alt-mask hex for %s: %w", key, derr)
		}
		out[key] = b
	}
	return out, nil
}

func resolveDefaultPath(dir, name string) string {
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

func main() {
	nodeName := flag.String("node", os.Getenv("NODE_NAME"), "Kubernetes node name")
	nodePool := flag.String("pool", os.Getenv("NODE_POOL"), "Kubernetes node pool")
	period := flag.Duration("period", 5*time.Second, "Snapshot collection interval")
	verifierAddr := flag.String("verifier", "kintegrity-verifier.kintegrity-system.svc.cluster.local:8443", "Verifier gRPC host:port")
	bpfObj := flag.String("bpf-obj", "/opt/kintegrity/kintegrity.bpf.o", "Compiled CO-RE eBPF ELF object path")
	whitelistCSV := flag.String("whitelist", "overlay", "Comma-separated whitelisted kernel modules (name or name@srcversion)")
	altMasksFile := flag.String("alt-masks-file", resolveDefaultPath("/etc/kintegrity/config", "alt_masks.json"), "Optional JSON map[<tag>:<slot>]hex of per-slot altinstructions bitmasks")
	staticBaseFlag := flag.Uint64("static-base", 0, "Optional link-time _stext address A_static (0 = auto-detect per arch)")
	hmacKeyFlag := flag.String("hmac-key", "", "HMAC signing key (prefer --hmac-key-file or KINTEGRITY_HMAC_KEY)")
	hmacKeyFile := flag.String("hmac-key-file", resolveDefaultPath("/etc/kintegrity/hmac", "hmac.key"), "Path to sealed HMAC signing key")
	tlsCert := flag.String("tls-cert", resolveDefaultPath("/etc/kintegrity/certs", "tls.crt"), "mTLS client certificate path")
	tlsKey := flag.String("tls-key", resolveDefaultPath("/etc/kintegrity/certs", "tls.key"), "mTLS client private key path")
	tlsCA := flag.String("tls-ca", resolveDefaultPath("/etc/kintegrity/certs", "ca.crt"), "Verifier CA certificate path")
	insecureDev := flag.Bool("insecure-dev", false, "Allow insecure plaintext gRPC for local non-production testing only")
	dumpSnap := flag.Bool("dump-snapshot", false, "Collect one normalized snapshot, print slot hashes, and exit")
	allowSignedAutoload := flag.Bool("allow-signed-autoload", true, "Exempt signed in-sysfs kernel modules without anomalies from dMod")
	disableAsyncTrigger := flag.Bool("disable-async-trigger", false, "Disable asynchronous EVT_MODULE_LOAD ringbuf trigger pushes (ablation mode)")
	flag.Parse()

	if *nodeName == "" {
		host, err := os.Hostname()
		if err != nil || host == "" {
			host = "worker-node-01"
		}
		*nodeName = host
	}
	if *nodePool == "" {
		*nodePool = "general-compute"
	}

	if _, err := os.Stat(*bpfObj); err != nil {
		localFallback := filepath.Join("bpf", "kintegrity.bpf.o")
		if _, ferr := os.Stat(localFallback); ferr == nil {
			*bpfObj = localFallback
		}
	}

	whitelist, whitelistSrcVersion := fingerprint.ParseWhitelist(*whitelistCSV)

	altMasks, err := loadAltMasksFile(*altMasksFile)
	if err != nil {
		log.Fatalf("load alt-masks: %v", err)
	}

	collector, err := ebpfcollector.NewLinuxCollector(ebpfcollector.Config{
		BPFObjectPath:       *bpfObj,
		NodeName:            *nodeName,
		NodePool:            *nodePool,
		StaticBase:          *staticBaseFlag,
		Whitelist:           whitelist,
		WhitelistSrcVersion: whitelistSrcVersion,
		AltMasks:            altMasks,
		AllowSignedAutoload: *allowSignedAutoload,
		DisableAsyncTrigger: *disableAsyncTrigger,
	})
	if err != nil {
		log.Fatalf("initialize live eBPF collector: %v", err)
	}
	defer collector.Close()

	if *dumpSnap {
		events, dyn, err := collector.PollSnapshot(context.Background())
		if err != nil {
			log.Fatalf("poll snapshot: %v", err)
		}
		formatSnapshotDump(os.Stdout, collector.Layout(), events, dyn)
		return
	}

	keyReloader, err := newHMACKeyReloader(*hmacKeyFlag, *hmacKeyFile)
	if err != nil {
		log.Fatalf("load HMAC key: %v", err)
	}
	key, err := keyReloader.get()
	if err != nil {
		log.Fatalf("load initial HMAC key: %v", err)
	}

	var dialCreds credentials.TransportCredentials
	if *insecureDev {
		dialCreds = insecure.NewCredentials()
	} else {
		tlsCfg, err := transport.BuildClientTLS(*tlsCert, *tlsKey, *tlsCA)
		if err != nil {
			log.Fatalf("configure TLS 1.3 mTLS client: %v", err)
		}
		dialCreds = credentials.NewTLS(tlsCfg)
	}

	target := normalizeGRPCTarget(*verifierAddr)
	conn, err := grpc.NewClient(target,
		grpc.WithTransportCredentials(dialCreds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                15 * time.Second,
			Timeout:             5 * time.Second,
			PermitWithoutStream: true,
		}),
	)
	if err != nil {
		log.Fatalf("create gRPC client for %s: %v", target, err)
	}
	defer conn.Close()

	sender := &grpcIngestSender{client: telemetrypb.NewTelemetryIngestServiceClient(conn)}
	defer sender.Close()

	ag, err := agent.NewNodeAgent(collector.Layout(), collector, sender, key, *period)
	if err != nil {
		log.Fatalf("init agent: %v", err)
	}
	ag.SetKeyProvider(keyReloader.get)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	lay := collector.Layout()
	kaslrDelta := fingerprint.ComputeKASLROffset(lay.BaseAddr, lay.StaticBase)
	log.Printf("kintegrity-agent started node=%s period=%s kaslr_delta=0x%x grpc_target=%s mtls_tls13=%v bpf=%s",
		*nodeName, *period, uint64(kaslrDelta), target, !*insecureDev, *bpfObj)
	if err := ag.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("agent stopped with error: %v", err)
	}
}

func formatSnapshotDump(w io.Writer, lay fingerprint.KernelLayout, events []fingerprint.KernelTelemetryEvent, dyn []float64) {
	sorted := append([]fingerprint.KernelTelemetryEvent(nil), events...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].EventType != sorted[j].EventType {
			return sorted[i].EventType < sorted[j].EventType
		}
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		return sorted[i].Index < sorted[j].Index
	})
	byModID := make(map[string]fingerprint.ModuleRange, len(lay.Modules))
	for _, m := range lay.Modules {
		byModID[m.ID] = m
	}
	fmt.Fprintf(w, "NODE=%s COHORT=%s STEXT=0x%x ETEXT=0x%x STATIC=0x%x DYN=%v\n",
		lay.NodeName, fingerprint.ComputeCohortID(lay), lay.BaseAddr, lay.EndAddr, lay.StaticBase, dyn)
	for _, ev := range sorted {
		if ev.EventType == 6 {
			continue
		}
		var norm fingerprint.NormalizedPointer
		if ev.EventType == 2 && ev.Name != "" {
			if m, ok := byModID[ev.Name]; ok && ev.PtrAddr >= m.Base && ev.PtrAddr < m.Base+m.Size {
				norm = fingerprint.NormalizedPointer{Scope: m.ID, Offset: ev.PtrAddr - m.Base}
			} else {
				norm = fingerprint.NormalizePointer(ev.PtrAddr, lay)
			}
		} else {
			norm = fingerprint.NormalizePointer(ev.PtrAddr, lay)
		}
		fmt.Fprintf(w, "T=%d I=%d NAME=%s SCOPE=%s OFF=0x%x AUX=0x%x PROLOGUE=%s\n",
			ev.EventType, ev.Index, ev.Name, norm.Scope, norm.Offset, ev.AuxAddr, hex.EncodeToString(ev.Prologue[:]))
	}
	fp := fingerprint.BuildFingerprint(lay, sorted, dyn, uint64(time.Now().UnixMilli()))
	for _, reason := range fp.AnomalyReasons {
		fmt.Fprintf(w, "ANOMALY=%s\n", reason)
	}
}
