// Package transport converts domain telemetry types to/from generated Protobuf
// messages and constructs strict TLS 1.3 mTLS configurations for gRPC.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/melancholiakh/kintegrity/internal/agent"
	"github.com/melancholiakh/kintegrity/internal/fingerprint"
	"github.com/melancholiakh/kintegrity/internal/verifier"
	telemetrypb "github.com/melancholiakh/kintegrity/proto"
)

// ReportToProto encodes a SignedReport into the Protobuf wire representation.
func ReportToProto(rep agent.SignedReport) *telemetrypb.SignedReport {
	fp := rep.Fingerprint
	return &telemetrypb.SignedReport{
		Fingerprint: &telemetrypb.KernelFingerprint{
			Meta: &telemetrypb.KernelMetadata{
				NodeName:                 fp.NodeName,
				KernelRelease:            fp.KernelVer,
				ElfBuildId:               fp.ELFBuildID,
				Arch:                     fp.Arch,
				NodePool:                   fp.NodePool,
				LoadedWhitelistedModules:   append([]string(nil), fp.LoadedWhitelistedModules...),
				WhitelistedModuleSrcversions: cloneStringMap(fp.LoadedWhitelistedModuleSrcVersions),
			},
			HText:           cloneSlices(fp.HText),
			DTables:         cloneSlices(fp.DTables),
			PVfs:            cloneSlices(fp.PVFS),
			EDyn:            append([]float64(nil), fp.EDyn...),
			UnixTimestampMs: fp.TimestampMs,
			CohortId:        fp.CohortID,
			AnomalyReasons:  append([]string(nil), fp.AnomalyReasons...),
		},
		MonotonicCounter: rep.MonotonicCounter,
		HmacSignature:    append([]byte(nil), rep.HMACSignature...),
	}
}

// ProtoToReport decodes a Protobuf SignedReport back into the domain SignedReport.
func ProtoToReport(pb *telemetrypb.SignedReport) (agent.SignedReport, error) {
	if pb == nil || pb.Fingerprint == nil || pb.Fingerprint.Meta == nil {
		return agent.SignedReport{}, errors.New("missing fingerprint or metadata in SignedReport")
	}
	pfp := pb.Fingerprint
	meta := pfp.Meta
	return agent.SignedReport{
		Fingerprint: fingerprint.Fingerprint{
			NodeName:                 meta.NodeName,
			CohortID:                 pfp.CohortId,
			ELFBuildID:               meta.ElfBuildId,
			KernelVer:                meta.KernelRelease,
			Arch:                     meta.Arch,
			NodePool:                           meta.NodePool,
			LoadedWhitelistedModules:           append([]string(nil), meta.LoadedWhitelistedModules...),
			LoadedWhitelistedModuleSrcVersions: cloneStringMap(meta.WhitelistedModuleSrcversions),
			HText:                    cloneSlices(pfp.HText),
			DTables:        cloneSlices(pfp.DTables),
			PVFS:           cloneSlices(pfp.PVfs),
			EDyn:           append([]float64(nil), pfp.EDyn...),
			TimestampMs:    pfp.UnixTimestampMs,
			AnomalyReasons: append([]string(nil), pfp.AnomalyReasons...),
		},
		MonotonicCounter: pb.MonotonicCounter,
		HMACSignature:    append([]byte(nil), pb.HmacSignature...),
	}, nil
}

// VerdictToProto converts a ComparisonResult into a Protobuf AnomalyVerdict.
func VerdictToProto(res verifier.ComparisonResult, evaluatedAtMs uint64) *telemetrypb.AnomalyVerdict {
	status := telemetrypb.VerdictStatus_VERDICT_OK
	switch res.Status {
	case verifier.StatusCompromised:
		status = telemetrypb.VerdictStatus_VERDICT_COMPROMISED
	case verifier.StatusSuspicious:
		status = telemetrypb.VerdictStatus_VERDICT_SUSPICIOUS
	}
	return &telemetrypb.AnomalyVerdict{
		NodeName:            res.NodeName,
		CohortId:            res.CohortID,
		Status:              status,
		MedianDeviation:     res.MedianDeviation,
		QuorumRatio:         res.QuorumRatio,
		IntegrityValid:      res.IntegrityValid,
		Reason:              res.Reason,
		AnomalousComponents: append([]string(nil), res.AnomalousComponents...),
		EvaluatedAtMs:       evaluatedAtMs,
	}
}

const tlsCertReloadTTL = 60 * time.Second

type cachedKeyPairReloader struct {
	certPath  string
	keyPath   string
	ttl       time.Duration
	mu        sync.RWMutex
	cert      *tls.Certificate
	certMtime time.Time
	keyMtime  time.Time
	loadedAt  time.Time
}

func newCachedKeyPairReloader(certPath, keyPath string) (*cachedKeyPairReloader, error) {
	r := &cachedKeyPairReloader{
		certPath: certPath,
		keyPath:  keyPath,
		ttl:      tlsCertReloadTTL,
	}
	if err := r.reload(time.Now(), false); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *cachedKeyPairReloader) get() (*tls.Certificate, error) {
	now := time.Now()
	cInfo, cErr := os.Stat(r.certPath)
	kInfo, kErr := os.Stat(r.keyPath)

	r.mu.RLock()
	cached := r.cert
	ttlFresh := !r.loadedAt.IsZero() && now.Sub(r.loadedAt) < r.ttl
	mtimeSame := cErr == nil && kErr == nil && cInfo.ModTime().Equal(r.certMtime) && kInfo.ModTime().Equal(r.keyMtime)
	r.mu.RUnlock()

	if cached != nil && ((ttlFresh && mtimeSame) || ((cErr != nil || kErr != nil) && ttlFresh)) {
		return cached, nil
	}

	if err := r.reload(now, true); err != nil {
		r.mu.RLock()
		fallback := r.cert
		r.mu.RUnlock()
		if fallback != nil {
			return fallback, nil
		}
		return nil, err
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert, nil
}

func (r *cachedKeyPairReloader) reload(now time.Time, keepOnErr bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	cInfo, cErr := os.Stat(r.certPath)
	kInfo, kErr := os.Stat(r.keyPath)
	if r.cert != nil && !r.loadedAt.IsZero() && now.Sub(r.loadedAt) < r.ttl &&
		cErr == nil && kErr == nil && cInfo.ModTime().Equal(r.certMtime) && kInfo.ModTime().Equal(r.keyMtime) {
		return nil
	}

	loaded, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		if keepOnErr && r.cert != nil {
			r.loadedAt = now
			log.Printf("warning: failed to reload TLS keypair (%s, %s); keeping previous certificate: %v", r.certPath, r.keyPath, err)
			return nil
		}
		return err
	}

	r.cert = &loaded
	r.loadedAt = now
	if cErr == nil {
		r.certMtime = cInfo.ModTime()
	}
	if kErr == nil {
		r.keyMtime = kInfo.ModTime()
	}
	return nil
}

// BuildClientTLS creates a strict TLS 1.3 mTLS configuration for gRPC agents with hot certificate reload.
func BuildClientTLS(certPath, keyPath, caPath string) (*tls.Config, error) {
	if certPath == "" || keyPath == "" || caPath == "" {
		return nil, errors.New("mTLS requires tls-cert, tls-key, and tls-ca")
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read tls CA %s: %w", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse tls CA %s", caPath)
	}
	reloader, err := newCachedKeyPairReloader(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load client cert/key: %w", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return reloader.get()
		},
	}, nil
}

// BuildServerTLS creates a strict TLS 1.3 mTLS configuration for the gRPC verifier with hot certificate reload.
func BuildServerTLS(certPath, keyPath, caPath string) (*tls.Config, error) {
	if certPath == "" || keyPath == "" || caPath == "" {
		return nil, errors.New("mTLS requires tls-cert, tls-key, and tls-ca")
	}
	reloader, err := newCachedKeyPairReloader(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load server cert/key: %w", err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read mTLS client CA %s: %w", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse mTLS client CA %s", caPath)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return reloader.get()
		},
		ClientCAs:  pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}, nil
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneSlices(in [][]byte) [][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make([][]byte, len(in))
	for i, s := range in {
		out[i] = append([]byte(nil), s...)
	}
	return out
}
