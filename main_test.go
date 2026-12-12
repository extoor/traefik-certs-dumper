package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunArgs(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--version"}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "traefik-certs-dumper ") {
		t.Fatalf("--version: %d %q", code, out.String())
	}
	dir := t.TempDir()
	bad := [][]string{
		{"--domain", ""},
		{"--domain", "a.example.org", "--out-dir", filepath.Join(dir, "none")},
		{"--domain", "a.example.org", "--out-dir", dir, "--cert-name", "../x"},
		{"--domain", "a.example.org", "--out-dir", dir, "--key-name", "cert.pem"},
		{"--domain", "a.example.org", "--out-dir", dir, "--interval", "10ms"},
		{"--domain", "a.example.org", "--out-dir", dir, "--log-level", "loud"},
		{"--domain", "a.example.org", "--out-dir", dir, "extra"},
	}
	for _, a := range bad {
		if code := run(a, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d, want 2", a, code)
		}
	}
}

func TestRunOnceAndHealth(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	c := newTestCert(t, 7, time.Now().Add(60*24*time.Hour), "mail.example.org")
	acme := filepath.Join(dir, "acme.json")
	if err := os.WriteFile(acme, acmeJSON(t, map[string][]testCert{"zerossl": {c}}), 0o600); err != nil {
		t.Fatal(err)
	}
	health := filepath.Join(dir, "health")
	var o, e bytes.Buffer
	args := []string{"--acme-file", acme, "--domain", "mail.example.org", "--out-dir", out, "--once", "--health-file", health}
	if code := run(args, &o, &e); code != 0 {
		t.Fatalf("--once: exit %d, log:\n%s", code, e.String())
	}
	if !strings.Contains(e.String(), "certificate written") || strings.Contains(e.String(), "PRIVATE KEY") {
		t.Fatalf("log:\n%s", e.String())
	}
	if code := run([]string{"--healthcheck", "--health-file", health}, &o, &e); code != 0 {
		t.Fatalf("healthcheck after a good run: %d %s", code, e.String())
	}
	if code := checkHealth(health, time.Minute, time.Now().Add(2*time.Minute), &e); code != 1 {
		t.Fatal("stale health file: want 1")
	}
	if code := run([]string{"--healthcheck", "--health-file", filepath.Join(dir, "none")}, &o, &e); code != 1 {
		t.Fatal("missing health file: want 1")
	}

	// a domain without certificate: --once fails, the files stay
	args[3] = "absent.example.org"
	if code := run(args, &o, &e); code != 1 {
		t.Fatalf("absent domain --once: exit %d", code)
	}
}
