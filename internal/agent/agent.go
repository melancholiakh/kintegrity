// Package agent implements the node-level DaemonSet agent managing eBPF programs,
// ring-buffer reads, KASLR-normalized fingerprint creation, and HMAC-signed mTLS reporting.
package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

// SignedReport corresponds to R_i(t) = <F_i(t), c_i(t), sigma_i>.
type SignedReport struct {
	Fingerprint      fingerprint.Fingerprint
	MonotonicCounter uint64
	HMACSignature    []byte
}

// TelemetrySource abstracts the cilium/ebpf ringbuf reader for testability.
type TelemetrySource interface {
	PollSnapshot(ctx context.Context) ([]fingerprint.KernelTelemetryEvent, []float64, error)
}

// ReportSender abstracts the gRPC mTLS stream client.
type ReportSender interface {
	Send(ctx context.Context, report SignedReport) error
}

const defaultQueueCapacity = 64

// NodeAgent periodically collects kernel telemetry snapshots, constructs normalized
// fingerprints, signs them with a hardware-backed/isolated key, and ships them.
type NodeAgent struct {
	layout      fingerprint.KernelLayout
	source      TelemetrySource
	sender      ReportSender
	keyMu       sync.Mutex
	hmacKey     []byte
	keyProvider func() ([]byte, error)
	period      time.Duration
	counter     atomic.Uint64
	maxQueue    int
	queue       []SignedReport
}

// SetKeyProvider configures an optional dynamic HMAC key loader invoked before signing each report.
// When the provider returns an error or an undersized key (< 16B), NodeAgent falls back to its last valid key.
func (a *NodeAgent) SetKeyProvider(provider func() ([]byte, error)) {
	a.keyMu.Lock()
	a.keyProvider = provider
	a.keyMu.Unlock()
}

// NewNodeAgent initializes an agent with the configured check period Delta_t.
func NewNodeAgent(layout fingerprint.KernelLayout, source TelemetrySource, sender ReportSender, hmacKey []byte, period time.Duration) (*NodeAgent, error) {
	if period <= 0 {
		return nil, errors.New("check period must be positive")
	}
	if len(hmacKey) < 16 {
		return nil, errors.New("HMAC signing key must be at least 128 bits")
	}
	return &NodeAgent{
		layout:   layout,
		source:   source,
		sender:   sender,
		hmacKey:  append([]byte(nil), hmacKey...),
		period:   period,
		maxQueue: defaultQueueCapacity,
	}, nil
}

// writeFramedDigests writes a 4-byte slice count followed by each digest's 4-byte length and bytes
// so HMAC input boundaries across variable-length digest groups are unambiguous.
func writeFramedDigests(w interface{ Write([]byte) (int, error) }, slices [][]byte) {
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(slices)))
	_, _ = w.Write(lenBuf[:])
	for _, d := range slices {
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(d)))
		_, _ = w.Write(lenBuf[:])
		_, _ = w.Write(d)
	}
}

func writeLengthPrefixedString(w interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write([]byte(s))
}

// ComputeReportHMAC computes sigma_i = HMAC-SHA256(key, canonical_report_fields).
func ComputeReportHMAC(fp fingerprint.Fingerprint, counter uint64, hmacKey []byte) []byte {
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(fp.NodeName))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(fp.CohortID))
	writeLengthPrefixedString(mac, fp.ELFBuildID)
	writeLengthPrefixedString(mac, fp.KernelVer)
	writeLengthPrefixedString(mac, fp.Arch)
	writeLengthPrefixedString(mac, fp.NodePool)
	var cntBuf [4]byte
	binary.LittleEndian.PutUint32(cntBuf[:], uint32(len(fp.LoadedWhitelistedModules)))
	_, _ = mac.Write(cntBuf[:])
	for _, mod := range fp.LoadedWhitelistedModules {
		writeLengthPrefixedString(mac, mod)
	}
	binary.LittleEndian.PutUint32(cntBuf[:], uint32(len(fp.LoadedWhitelistedModuleSrcVersions)))
	_, _ = mac.Write(cntBuf[:])
	if len(fp.LoadedWhitelistedModuleSrcVersions) > 0 {
		srcKeys := make([]string, 0, len(fp.LoadedWhitelistedModuleSrcVersions))
		for k := range fp.LoadedWhitelistedModuleSrcVersions {
			srcKeys = append(srcKeys, k)
		}
		sort.Strings(srcKeys)
		for _, k := range srcKeys {
			writeLengthPrefixedString(mac, k)
			writeLengthPrefixedString(mac, fp.LoadedWhitelistedModuleSrcVersions[k])
		}
	}
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], counter)
	_, _ = mac.Write(buf[:])
	binary.LittleEndian.PutUint64(buf[:], fp.TimestampMs)
	_, _ = mac.Write(buf[:])
	writeFramedDigests(mac, fp.HText)
	writeFramedDigests(mac, fp.DTables)
	writeFramedDigests(mac, fp.PVFS)
	binary.LittleEndian.PutUint32(cntBuf[:], uint32(len(fp.EDyn)))
	_, _ = mac.Write(cntBuf[:])
	for _, z := range fp.EDyn {
		binary.LittleEndian.PutUint64(buf[:], math.Float64bits(z))
		_, _ = mac.Write(buf[:])
	}
	binary.LittleEndian.PutUint64(buf[:], uint64(len(fp.AnomalyReasons)))
	_, _ = mac.Write(buf[:])
	for _, reason := range fp.AnomalyReasons {
		_, _ = mac.Write([]byte(reason))
		_, _ = mac.Write([]byte{0})
	}
	return mac.Sum(nil)
}

// SignReport attaches a strictly monotonic sequence counter and computes sigma_i.
func (a *NodeAgent) SignReport(fp fingerprint.Fingerprint) SignedReport {
	a.keyMu.Lock()
	key := append([]byte(nil), a.hmacKey...)
	provider := a.keyProvider
	a.keyMu.Unlock()
	if provider != nil {
		if fresh, err := provider(); err == nil && len(fresh) >= 16 {
			a.keyMu.Lock()
			a.hmacKey = append([]byte(nil), fresh...)
			key = append([]byte(nil), a.hmacKey...)
			a.keyMu.Unlock()
		} else if err != nil {
			log.Printf("warning: failed to refresh HMAC signing key (keeping previous key): %v", err)
		}
	}
	seq := a.counter.Add(1)
	return SignedReport{
		Fingerprint:      fp,
		MonotonicCounter: seq,
		HMACSignature:    ComputeReportHMAC(fp, seq, key),
	}
}

// Run executes the continuous collection loop until ctx is canceled.
func (a *NodeAgent) Run(ctx context.Context) error {
	ticker := time.NewTicker(a.period)
	defer ticker.Stop()

	var triggerCh <-chan struct{}
	if trig, ok := a.source.(interface{ TriggerCh() <-chan struct{} }); ok {
		triggerCh = trig.TriggerCh()
	}

	var retryTimer *time.Timer
	var retryCh <-chan time.Time
	stopRetry := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
		}
		retryCh = nil
	}
	defer stopRetry()

	scheduleRetry := func() {
		if len(a.queue) == 0 {
			stopRetry()
			return
		}
		retryDelay := 200 * time.Millisecond
		if retryTimer == nil {
			retryTimer = time.NewTimer(retryDelay)
		} else {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer.Reset(retryDelay)
		}
		retryCh = retryTimer.C
	}

	collectAndSend := func() {
		events, dyn, err := a.source.PollSnapshot(ctx)
		if err != nil {
			log.Printf("poll snapshot error: %v", err)
			return
		}
		layout := a.layout
		if lp, ok := a.source.(interface {
			Layout() fingerprint.KernelLayout
		}); ok {
			layout = lp.Layout()
		}
		fp := fingerprint.BuildFingerprint(layout, events, dyn, uint64(time.Now().UnixMilli()))
		report := a.SignReport(fp)
		if a.counter.Load() == 1 {
			log.Printf("initial telemetry snapshot collected node=%s cohort=%s events=%d modules=%d anomalies=%d dyn=%v",
				fp.NodeName, fp.CohortID, len(events), len(layout.Modules), len(fp.AnomalyReasons), dyn)
			for idx, reason := range fp.AnomalyReasons {
				if idx >= 10 {
					break
				}
				log.Printf("  anomaly[%d]: %s", idx, reason)
			}
		}
		if err := a.enqueueAndFlush(ctx, report); err != nil {
			log.Printf("send report buffered (queued=%d): %v", len(a.queue), err)
		}
		scheduleRetry()
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			collectAndSend()
		case <-retryCh:
			retryCh = nil
			if err := a.flushQueue(ctx); err != nil {
				log.Printf("retry flush buffered (queued=%d): %v", len(a.queue), err)
			}
			scheduleRetry()
		case <-triggerCh:
			// Brief coalesce lets in-kernel module init complete before snapshot sweep.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
			collectAndSend()
			ticker.Reset(a.period)
		}
	}
}

// enqueueAndFlush maintains a bounded FIFO ring buffer so transient network outages
// preserve report ordering without replaying reports already past tau_max on reconnect.
func (a *NodeAgent) enqueueAndFlush(ctx context.Context, report SignedReport) error {
	if a.maxQueue <= 0 {
		a.maxQueue = defaultQueueCapacity
	}
	a.pruneExpiredQueue()
	if len(a.queue) >= a.maxQueue {
		copy(a.queue, a.queue[1:])
		a.queue[len(a.queue)-1] = report
	} else {
		a.queue = append(a.queue, report)
	}
	return a.flushQueue(ctx)
}

// maxQueueAgeMs keeps buffered reports strictly below the verifier's tau_max = 2500ms jitter window
// so stale reconnect leftovers that would fail V_i(t) are dropped locally before transmission.
const maxQueueAgeMs uint64 = 2000

func (a *NodeAgent) pruneExpiredQueue() {
	nowMs := uint64(time.Now().UnixMilli())
	for len(a.queue) > 0 && nowMs > a.queue[0].Fingerprint.TimestampMs+maxQueueAgeMs {
		a.queue = a.queue[1:]
	}
}

func (a *NodeAgent) flushQueue(ctx context.Context) error {
	for len(a.queue) > 0 {
		a.pruneExpiredQueue()
		if len(a.queue) == 0 {
			return nil
		}
		if err := a.sender.Send(ctx, a.queue[0]); err != nil {
			return err
		}
		a.queue = a.queue[1:]
		if len(a.queue) > 0 {
			// Pace FIFO catch-up flushes (>= 150ms when period permits) so reconnect bursts never appear sub-millisecond.
			pacing := 150 * time.Millisecond
			if a.period < pacing {
				pacing = a.period
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(pacing):
			}
		}
	}
	return nil
}
