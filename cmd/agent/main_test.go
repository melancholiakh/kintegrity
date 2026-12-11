package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

func TestNormalizeGRPCTarget(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"kintegrity-verifier.kintegrity-system.svc.cluster.local:8443", "kintegrity-verifier.kintegrity-system.svc.cluster.local:8443"},
		{"https://verifier.local:8443/api/v1/ingest", "verifier.local:8443"},
		{"http://127.0.0.1:8443/", "127.0.0.1:8443"},
	}
	for _, tc := range cases {
		if got := normalizeGRPCTarget(tc.raw); got != tc.want {
			t.Fatalf("normalizeGRPCTarget(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestLoadHMACKeyPrecedenceAndFailClosed(t *testing.T) {
	t.Setenv("KINTEGRITY_HMAC_KEY", "")
	if _, err := loadHMACKey("", ""); err == nil {
		t.Fatal("expected missing HMAC key to fail closed without hardcoded fallback")
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "hmac.key")
	if err := os.WriteFile(keyPath, []byte("file-secret-key-123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadHMACKey("flag-secret-key-123456", keyPath)
	if err != nil || string(got) != "file-secret-key-123456" {
		t.Fatalf("expected file key, got (%q, %v)", string(got), err)
	}
}

func TestHMACKeyReloaderHotRotationAndFallback(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "hmac.key")
	keyV1 := []byte("agent-hmac-key-v1-0123456789abcd")
	keyV2 := []byte("agent-hmac-key-v2-0123456789abcd")

	if err := os.WriteFile(keyPath, append(keyV1, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := newHMACKeyReloader("", keyPath)
	if err != nil {
		t.Fatalf("newHMACKeyReloader: %v", err)
	}
	if got, err := r.get(); err != nil || !bytes.Equal(got, keyV1) {
		t.Fatalf("expected initial keyV1, got (%q, %v)", got, err)
	}

	// Rotate file on disk with explicit future mtime
	if err := os.WriteFile(keyPath, append(keyV2, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(keyPath, future, future)

	if got, err := r.get(); err != nil || !bytes.Equal(got, keyV2) {
		t.Fatalf("expected rotated keyV2 after mtime update, got (%q, %v)", got, err)
	}

	// Corrupt/undersized key on disk must preserve previous valid keyV2
	if err := os.WriteFile(keyPath, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	future2 := time.Now().Add(4 * time.Second)
	_ = os.Chtimes(keyPath, future2, future2)
	if got, err := r.get(); err != nil || !bytes.Equal(got, keyV2) {
		t.Fatalf("expected fallback to previous keyV2 on invalid reload, got (%q, %v)", got, err)
	}
}

func TestFormatSnapshotDumpIncludesAuxAndAnomalies(t *testing.T) {
	base := uint64(0xffffffff81000000)
	lay := fingerprint.KernelLayout{
		NodeName:   "worker-03",
		BaseAddr:   base,
		EndAddr:    base + 0x1400000,
		StaticBase: base,
		ELFBuildID: "6.8.0-149-generic",
		Arch:       "amd64",
		Modules: []fingerprint.ModuleRange{
			{ID: "overlay", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true},
		},
	}
	events := []fingerprint.KernelTelemetryEvent{
		{EventType: 2, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0100000, AuxAddr: 0xffffffffc0105000},
		{EventType: 11, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0100000, AuxAddr: 0xffffffffc0105000},
		{EventType: 11, Index: 1, Name: "diamorphine", PtrAddr: 0xffffffffc0e00000, AuxAddr: 0xffffffffc0e12140},
	}
	var buf bytes.Buffer
	formatSnapshotDump(&buf, lay, events, []float64{1.0, 100.0, 2.0})
	out := buf.String()
	if !strings.Contains(out, "NODE=worker-03 COHORT=") {
		t.Fatalf("expected NODE= header, got:\n%s", out)
	}
	if !strings.Contains(out, "T=11 I=1 NAME=diamorphine") || !strings.Contains(out, "AUX=0xffffffffc0e12140") {
		t.Fatalf("expected T=11 diamorphine with AUX=0x..., got:\n%s", out)
	}
	if !strings.Contains(out, "ANOMALY=") || !strings.Contains(out, "preloaded DKOM") {
		t.Fatalf("expected ANOMALY=... preloaded DKOM line, got:\n%s", out)
	}
}
