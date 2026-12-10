package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/melancholiakh/kintegrity/internal/agent"
	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

func writeSignedLeafPair(t *testing.T, dir, prefix, cn string, serial int64, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestMTLSConfigHotCertificateRotationAndFallback(t *testing.T) {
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
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := BuildClientTLS(filepath.Join(dir, "missing.crt"), filepath.Join(dir, "missing.key"), caPath); err == nil {
		t.Fatal("expected BuildClientTLS error for missing cert/key")
	}

	srvCert, srvKey := writeSignedLeafPair(t, dir, "server", "verifier", 10, caCert, caKey)
	cliCert, cliKey := writeSignedLeafPair(t, dir, "client", "worker-01", 20, caCert, caKey)

	srvTLS, err := BuildServerTLS(srvCert, srvKey, caPath)
	if err != nil {
		t.Fatalf("BuildServerTLS: %v", err)
	}
	cliTLS, err := BuildClientTLS(cliCert, cliKey, caPath)
	if err != nil {
		t.Fatalf("BuildClientTLS: %v", err)
	}

	if len(srvTLS.Certificates) != 0 || srvTLS.GetCertificate == nil {
		t.Fatal("expected BuildServerTLS to use dynamic GetCertificate callback instead of static Certificates")
	}
	if len(cliTLS.Certificates) != 0 || cliTLS.GetClientCertificate == nil {
		t.Fatal("expected BuildClientTLS to use dynamic GetClientCertificate callback instead of static Certificates")
	}

	handshake := func() (srvSerial, cliSerial int64) {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		defer ln.Close()

		cliSeen := make(chan int64, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				cliSeen <- -1
				return
			}
			defer conn.Close()
			tconn := conn.(*tls.Conn)
			if err := tconn.Handshake(); err != nil {
				cliSeen <- -2
				return
			}
			cliSeen <- tconn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
		}()

		d := &tls.Dialer{Config: cliTLS}
		cconn, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer cconn.Close()
		srvSerial = cconn.(*tls.Conn).ConnectionState().PeerCertificates[0].SerialNumber.Int64()
		cliSerial = <-cliSeen
		return srvSerial, cliSerial
	}

	// 1. Initial handshake uses v1 serials (10, 20).
	if ss, cs := handshake(); ss != 10 || cs != 20 {
		t.Fatalf("expected initial cert serials (10, 20), got (%d, %d)", ss, cs)
	}

	// 2. Rotate cert/key pairs on disk with explicit future mtime -> new handshakes see v2 (11, 21) without restart.
	newSrvCert, newSrvKey := writeSignedLeafPair(t, dir, "server-new", "verifier", 11, caCert, caKey)
	newCliCert, newCliKey := writeSignedLeafPair(t, dir, "client-new", "worker-01", 21, caCert, caKey)
	copyWithFutureMtime := func(src, dst string) {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(2 * time.Second)
		_ = os.Chtimes(dst, future, future)
	}
	copyWithFutureMtime(newSrvCert, srvCert)
	copyWithFutureMtime(newSrvKey, srvKey)
	copyWithFutureMtime(newCliCert, cliCert)
	copyWithFutureMtime(newCliKey, cliKey)

	if ss, cs := handshake(); ss != 11 || cs != 21 {
		t.Fatalf("expected rotated cert serials (11, 21), got (%d, %d)", ss, cs)
	}

	// 3. Corrupt cert/key files on disk -> cached v2 certs (11, 21) are preserved gracefully.
	if err := os.WriteFile(srvCert, []byte("corrupt-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliCert, []byte("corrupt-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(4 * time.Second)
	_ = os.Chtimes(srvCert, future, future)
	_ = os.Chtimes(cliCert, future, future)

	if ss, cs := handshake(); ss != 11 || cs != 21 {
		t.Fatalf("expected cached cert serials (11, 21) retained on corrupt reload, got (%d, %d)", ss, cs)
	}
}

func TestReportProtoRoundTripWhitelistedSrcVersions(t *testing.T) {
	in := agent.SignedReport{
		Fingerprint: fingerprint.Fingerprint{
			NodeName:                           "worker-01",
			CohortID:                           "cohort-abc",
			ELFBuildID:                         "build-1",
			KernelVer:                          "6.8.0-149-generic",
			Arch:                               "amd64",
			NodePool:                           "general",
			LoadedWhitelistedModules:           []string{"overlay"},
			LoadedWhitelistedModuleSrcVersions: map[string]string{"overlay": "ABCD1234"},
			HText:                              [][]byte{{1, 2}},
			DTables:                            [][]byte{{3, 4}},
			PVFS:                               [][]byte{{5, 6}},
			EDyn:                               []float64{1.0, 2.0, 3.0},
			TimestampMs:                        1700000000000,
		},
		MonotonicCounter: 7,
		HMACSignature:    []byte("sig"),
	}
	pb := ReportToProto(in)
	out, err := ProtoToReport(pb)
	if err != nil {
		t.Fatalf("ProtoToReport failed: %v", err)
	}
	if !reflect.DeepEqual(out.Fingerprint.LoadedWhitelistedModuleSrcVersions, in.Fingerprint.LoadedWhitelistedModuleSrcVersions) {
		t.Fatalf("srcversions mismatch: got %v want %v", out.Fingerprint.LoadedWhitelistedModuleSrcVersions, in.Fingerprint.LoadedWhitelistedModuleSrcVersions)
	}
}
