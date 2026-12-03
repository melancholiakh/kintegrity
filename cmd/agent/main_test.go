package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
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
