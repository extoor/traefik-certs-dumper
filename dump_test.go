package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCert struct {
	main     string
	sans     []string
	notAfter time.Time
	serial   int64
	certPEM  []byte
	keyPEM   []byte
}

// newTestCert issues a self-signed certificate for main + sans that expires at notAfter.
func newTestCert(t *testing.T, serial int64, notAfter time.Time, main string, sans ...string) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: main},
		DNSNames:  append([]string{main}, sans...),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{main: main, sans: sans, notAfter: notAfter, serial: serial,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})}
}

const accountKey = "ACCOUNT-PRIVATE-KEY-MUST-NOT-LEAK"

// acmeJSON builds a Traefik ACME storage with the given certificates per resolver and an account with a key.
func acmeJSON(t *testing.T, resolvers map[string][]testCert) []byte {
	t.Helper()
	out := map[string]any{}
	for name, certs := range resolvers {
		list := []map[string]any{}
		for _, c := range certs {
			list = append(list, map[string]any{
				"domain":      map[string]any{"main": c.main, "sans": c.sans},
				"certificate": c.certPEM, "key": c.keyPEM, "Store": "default",
			})
		}
		out[name] = map[string]any{
			"Account":      map[string]any{"Email": "", "PrivateKey": accountKey, "KeyType": "4096"},
			"Certificates": list,
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMatchName(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"mail.example.org", "mail.example.org", true},
		{"Mail.Example.org.", "mail.example.org", true},
		{"*.example.org", "mail.example.org", true},
		{"*.example.org", "a.b.example.org", false},
		{"*.example.org", "example.org", false},
		{"*.example.org", ".example.org", false},
		{"example.org", "mail.example.org", false},
	}
	for _, c := range cases {
		if got := matchName(c.pattern, c.name); got != c.want {
			t.Errorf("matchName(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

func TestFindCert(t *testing.T) {
	now := time.Now()
	old := newTestCert(t, 1, now.Add(10*24*time.Hour), "mail.example.org")
	newer := newTestCert(t, 2, now.Add(80*24*time.Hour), "example.org", "mail.example.org")
	wild := newTestCert(t, 3, now.Add(40*24*time.Hour), "*.example.org")
	other := newTestCert(t, 4, now.Add(90*24*time.Hour), "other.example.net")
	data := acmeJSON(t, map[string][]testCert{"le": {old, other}, "zerossl": {newer, wild}})

	p, err := FindCert(data, "", "mail.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if p.Leaf.SerialNumber.Int64() != 2 || p.Resolver != "zerossl" || !bytes.Equal(p.Key, newer.keyPEM) {
		t.Fatalf("got serial %d from %s, want the one that expires last (2, zerossl)", p.Leaf.SerialNumber.Int64(), p.Resolver)
	}
	if p, err = FindCert(data, "le", "mail.example.org"); err != nil || p.Leaf.SerialNumber.Int64() != 1 {
		t.Fatalf("resolver le: %v %v", p.Leaf, err)
	}
	if p, err = FindCert(data, "", "www.example.org"); err != nil || p.Leaf.SerialNumber.Int64() != 3 {
		t.Fatalf("wildcard: %v %v", p.Leaf, err)
	}
	if _, err = FindCert(data, "", "absent.example.net"); err == nil || !strings.Contains(err.Error(), "no usable certificate") {
		t.Fatalf("absent domain: %v", err)
	}
	if _, err = FindCert(data, "nope", "mail.example.org"); err == nil || !strings.Contains(err.Error(), "not in the ACME storage") {
		t.Fatalf("unknown resolver: %v", err)
	}
	if _, err = FindCert([]byte("{"), "", "mail.example.org"); err == nil {
		t.Fatal("broken JSON: want an error")
	}
}

func TestFindCertSkipsBadPairs(t *testing.T) {
	now := time.Now()
	a := newTestCert(t, 1, now.Add(30*24*time.Hour), "mail.example.org")
	b := newTestCert(t, 2, now.Add(60*24*time.Hour), "mail.example.org")
	mixed := a
	mixed.serial, mixed.notAfter, mixed.keyPEM = 9, b.notAfter, b.keyPEM // key of another certificate
	// listed for a domain the certificate does not cover
	liar := newTestCert(t, 5, now.Add(99*24*time.Hour), "evil.example.net")
	liar.main = "mail.example.org"
	data := acmeJSON(t, map[string][]testCert{"r": {mixed, liar, a}})
	p, err := FindCert(data, "", "mail.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if p.Leaf.SerialNumber.Int64() != 1 {
		t.Fatalf("serial %d, want 1 (the only consistent pair)", p.Leaf.SerialNumber.Int64())
	}
	if _, err = FindCert(acmeJSON(t, map[string][]testCert{"r": {mixed}}), "", "mail.example.org"); err == nil ||
		!strings.Contains(err.Error(), "skipped") {
		t.Fatalf("only a mismatched pair: %v", err)
	}
}

func TestWriteIfChanged(t *testing.T) {
	dir := t.TempDir()
	changed, err := WriteIfChanged(dir, "key.pem", []byte("one"), 0o600)
	if err != nil || !changed {
		t.Fatalf("first write: %v %v", changed, err)
	}
	if changed, err = WriteIfChanged(dir, "key.pem", []byte("one"), 0o600); err != nil || changed {
		t.Fatalf("same content: %v %v", changed, err)
	}
	if err := os.Chmod(filepath.Join(dir, "key.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if changed, err = WriteIfChanged(dir, "key.pem", []byte("one"), 0o600); err != nil || !changed {
		t.Fatalf("wrong mode is fixed: %v %v", changed, err)
	}
	if changed, err = WriteIfChanged(dir, "key.pem", []byte("two"), 0o600); err != nil || !changed {
		t.Fatalf("new content: %v %v", changed, err)
	}
	st, _ := os.Stat(filepath.Join(dir, "key.pem"))
	b, _ := os.ReadFile(filepath.Join(dir, "key.pem"))
	if st.Mode().Perm() != 0o600 || string(b) != "two" {
		t.Fatalf("mode %v, content %q", st.Mode().Perm(), b)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
}

func TestDumperOnce(t *testing.T) {
	if err := SetupLogging(io.Discard, LogSpec{Default: slog.LevelDebug, Comp: map[string]slog.Level{}}, "text"); err != nil {
		t.Fatal(err)
	}
	dir, out := t.TempDir(), t.TempDir()
	now := time.Now()
	c1 := newTestCert(t, 1, now.Add(60*24*time.Hour), "mail.example.org")
	acme := filepath.Join(dir, "acme.json")
	if err := os.WriteFile(acme, acmeJSON(t, map[string][]testCert{"zerossl": {c1}}), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Dumper{ACMEFile: acme, Domain: "mail.example.org", OutDir: out, CertName: "cert.pem", KeyName: "key.pem",
		ExpiryWarning: 14 * 24 * time.Hour}
	if err := d.Once(now); err != nil {
		t.Fatal(err)
	}
	certB, _ := os.ReadFile(filepath.Join(out, "cert.pem"))
	keyB, _ := os.ReadFile(filepath.Join(out, "key.pem"))
	if !bytes.Equal(certB, c1.certPEM) || !bytes.Equal(keyB, c1.keyPEM) {
		t.Fatal("written files differ from the storage")
	}
	for _, f := range []string{"cert.pem", "key.pem"} {
		b, _ := os.ReadFile(filepath.Join(out, f))
		if bytes.Contains(b, []byte(accountKey)) {
			t.Fatalf("%s contains the account key", f)
		}
	}
	if st, _ := os.Stat(filepath.Join(out, "key.pem")); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Join(out, "cert.pem")); st.Mode().Perm() != 0o644 {
		t.Fatalf("cert mode %v", st.Mode().Perm())
	}

	// renewal
	c2 := newTestCert(t, 2, now.Add(90*24*time.Hour), "mail.example.org")
	if err := os.WriteFile(acme, acmeJSON(t, map[string][]testCert{"zerossl": {c2}}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Once(now); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "cert.pem")); !bytes.Equal(b, c2.certPEM) {
		t.Fatal("renewed certificate not written")
	}

	// a deleted output file comes back although the storage did not change
	os.Remove(filepath.Join(out, "key.pem"))
	if err := d.Once(now); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "key.pem")); !bytes.Equal(b, c2.keyPEM) {
		t.Fatal("deleted key not written again")
	}

	// a broken storage keeps the files
	if err := os.WriteFile(acme, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Once(now); err == nil {
		t.Fatal("broken storage: want an error")
	}
	if b, _ := os.ReadFile(filepath.Join(out, "cert.pem")); !bytes.Equal(b, c2.certPEM) {
		t.Fatal("files changed after a failed check")
	}
}

func TestExpiryWarningRepeat(t *testing.T) {
	var buf bytes.Buffer
	if err := SetupLogging(&buf, LogSpec{Default: slog.LevelInfo, Comp: map[string]slog.Level{}}, "text"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetupLogging(io.Discard, LogSpec{Comp: map[string]slog.Level{}}, "text") })
	dir, out := t.TempDir(), t.TempDir()
	now := time.Now()
	c := newTestCert(t, 1, now.Add(5*24*time.Hour), "mail.example.org")
	acme := filepath.Join(dir, "acme.json")
	if err := os.WriteFile(acme, acmeJSON(t, map[string][]testCert{"r": {c}}), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Dumper{ACMEFile: acme, Domain: "mail.example.org", OutDir: out, CertName: "cert.pem", KeyName: "key.pem",
		ExpiryWarning: 14 * 24 * time.Hour}
	for _, at := range []time.Duration{0, time.Minute, 30 * time.Minute, 61 * time.Minute} {
		if err := d.Once(now.Add(at)); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(buf.String(), "expires soon"); n != 2 {
		t.Fatalf("%d warnings in 61 minutes, want 2 (start, after an hour):\n%s", n, buf.String())
	}
}

func TestReadLimited(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	os.WriteFile(p, []byte("12345"), 0o600)
	if _, err := readLimited(p, 4); err == nil {
		t.Fatal("over the limit: want an error")
	}
	if b, err := readLimited(p, 5); err != nil || string(b) != "12345" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := readLimited(dir, 5); err == nil {
		t.Fatal("directory: want an error")
	}
}
