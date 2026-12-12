package main

// Reading Traefik's ACME storage and writing one certificate and its key as PEM files.
//
// The storage (acme.json, one file per resolver or shared) of Traefik v2 and v3 looks like
//
//	{"<resolver>": {"Account": {...}, "Certificates": [
//	    {"domain": {"main": "example.org", "sans": ["www.example.org"]},
//	     "certificate": "<base64 of the PEM chain>", "key": "<base64 of the PEM key>", "Store": "default"}]}}
//
// Only "Certificates" is read: the ACME account and its private key are never decoded or written anywhere.

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// maxACMEFile: a larger storage file is refused (a Traefik storage with hundreds of certificates is a few MiB).
const maxACMEFile = 64 << 20

type acmeCert struct {
	Domain struct {
		Main string   `json:"main"`
		SANs []string `json:"sans"`
	} `json:"domain"`
	Certificate []byte `json:"certificate"` // base64 in the file, decoded by encoding/json
	Key         []byte `json:"key"`
}

type acmeResolver struct {
	Certificates []acmeCert `json:"Certificates"`
}

// Pair is the chosen certificate: PEM chain and PEM key as stored by Traefik, and the parsed leaf.
type Pair struct {
	Cert, Key []byte
	Leaf      *x509.Certificate
	Resolver  string
}

// matchName: name equals pattern, or pattern is *.<parent> and name is one label below parent (case-insensitive).
func matchName(pattern, name string) bool {
	pattern, name = strings.ToLower(strings.TrimSuffix(pattern, ".")), strings.ToLower(strings.TrimSuffix(name, "."))
	if pattern == name {
		return true
	}
	if parent, ok := strings.CutPrefix(pattern, "*."); ok {
		label, rest, found := strings.Cut(name, ".")
		return found && label != "" && rest == parent
	}
	return false
}

// readLimited reads a regular file of at most limit bytes.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return data, nil
}

// FindCert returns the certificate for domain from the ACME storage data: of all certificates whose main domain or
// SANs match (wildcards included) and whose key belongs to the certificate, the one that expires last. resolver
// limits the search to one resolver ("" = all).
func FindCert(data []byte, resolver, domain string) (Pair, error) {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return Pair{}, fmt.Errorf("ACME storage is not valid JSON: %w", err)
	}
	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	sort.Strings(names) // the same choice on every run when two certificates expire at the same time
	if resolver != "" {
		if _, ok := all[resolver]; !ok {
			return Pair{}, fmt.Errorf("resolver %q not in the ACME storage (found: %s)", resolver, strings.Join(names, ", "))
		}
		names = []string{resolver}
	}
	var best Pair
	var skipped []string
	for _, n := range names {
		var r acmeResolver
		if err := json.Unmarshal(all[n], &r); err != nil {
			if resolver != "" {
				return Pair{}, fmt.Errorf("resolver %q: %w", n, err)
			}
			continue // not a resolver object (an unrelated key)
		}
		for i, c := range r.Certificates {
			if !certNamesMatch(c, domain) {
				continue
			}
			p, err := checkPair(c, domain)
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("%s #%d: %v", n, i, err))
				continue
			}
			p.Resolver = n
			if best.Leaf == nil || p.Leaf.NotAfter.After(best.Leaf.NotAfter) {
				best = p
			}
		}
	}
	if best.Leaf == nil {
		msg := fmt.Sprintf("no usable certificate for %q", domain)
		if len(skipped) > 0 {
			msg += " (skipped: " + strings.Join(skipped, "; ") + ")"
		}
		return Pair{}, errors.New(msg)
	}
	return best, nil
}

func certNamesMatch(c acmeCert, domain string) bool {
	if matchName(c.Domain.Main, domain) {
		return true
	}
	for _, s := range c.Domain.SANs {
		if matchName(s, domain) {
			return true
		}
	}
	return false
}

// checkPair: the key belongs to the certificate, and the certificate itself is valid for domain.
func checkPair(c acmeCert, domain string) (Pair, error) {
	kp, err := tls.X509KeyPair(c.Certificate, c.Key)
	if err != nil {
		return Pair{}, fmt.Errorf("certificate / key: %w", err)
	}
	leaf := kp.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(kp.Certificate[0]); err != nil {
			return Pair{}, fmt.Errorf("certificate: %w", err)
		}
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return Pair{}, err
	}
	return Pair{Cert: c.Certificate, Key: c.Key, Leaf: leaf}, nil
}

// WriteIfChanged writes data to dir/name with mode unless the file already has exactly that content and mode. The
// new file is written next to it and renamed over it, so a reader never sees half a file.
func WriteIfChanged(dir, name string, data []byte, mode os.FileMode) (bool, error) {
	path := filepath.Join(dir, name)
	if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() && st.Mode().Perm() == mode {
		if old, err := readLimited(path, int64(len(data))+1); err == nil && bytes.Equal(old, data) {
			return false, nil
		}
	}
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	return true, nil
}

// Dumper keeps the PEM files of one domain in step with the ACME storage.
type Dumper struct {
	ACMEFile, Resolver, Domain string
	OutDir, CertName, KeyName  string
	ExpiryWarning              time.Duration

	lastSum   [32]byte
	lastLeaf  *x509.Certificate
	haveFiles bool
	warnedAt  time.Time // last expiry message; repeated at most every expiryRepeat
}

// expiryRepeat: how often the expiry warning / error is repeated while the certificate stays the same.
const expiryRepeat = time.Hour

// Once reads the storage and writes the files if the certificate changed. An unchanged storage file is not parsed
// again.
func (d *Dumper) Once(now time.Time) error {
	log := lg("dump")
	data, err := readLimited(d.ACMEFile, maxACMEFile)
	if err != nil {
		return fmt.Errorf("read ACME storage: %w", err)
	}
	sum := sha256.Sum256(data)
	if d.haveFiles && sum == d.lastSum && d.filesPresent() {
		log.Debug("ACME storage unchanged", "file", d.ACMEFile)
		d.checkExpiry(now)
		return nil
	}
	p, err := FindCert(data, d.Resolver, d.Domain)
	if err != nil {
		return err
	}
	keyChanged, err := WriteIfChanged(d.OutDir, d.KeyName, p.Key, 0o600)
	if err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	certChanged, err := WriteIfChanged(d.OutDir, d.CertName, p.Cert, 0o644)
	if err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}
	attrs := []any{"domain", d.Domain, "resolver", p.Resolver, "subject", p.Leaf.Subject.CommonName,
		"serial", p.Leaf.SerialNumber.Text(16), "not_after", p.Leaf.NotAfter.UTC().Format(time.RFC3339),
		"dir", d.OutDir}
	if keyChanged || certChanged {
		log.Info("certificate written", attrs...)
	} else {
		log.Debug("certificate unchanged", attrs...)
	}
	if d.lastLeaf == nil || !d.lastLeaf.Equal(p.Leaf) {
		d.warnedAt = time.Time{}
	}
	d.lastSum, d.lastLeaf, d.haveFiles = sum, p.Leaf, true
	d.checkExpiry(now)
	return nil
}

func (d *Dumper) filesPresent() bool {
	for _, n := range []string{d.CertName, d.KeyName} {
		if st, err := os.Stat(filepath.Join(d.OutDir, n)); err != nil || !st.Mode().IsRegular() {
			return false
		}
	}
	return true
}

func (d *Dumper) checkExpiry(now time.Time) {
	if d.lastLeaf == nil || (!d.warnedAt.IsZero() && now.Sub(d.warnedAt) < expiryRepeat) {
		return
	}
	left := d.lastLeaf.NotAfter.Sub(now)
	if left < d.ExpiryWarning {
		d.warnedAt = now
	}
	switch {
	case left <= 0:
		lg("dump").Error("certificate has expired; is Traefik renewing it?", "domain", d.Domain,
			"not_after", d.lastLeaf.NotAfter.UTC().Format(time.RFC3339))
	case left < d.ExpiryWarning:
		lg("dump").Warn("certificate expires soon; is Traefik renewing it?", "domain", d.Domain,
			"not_after", d.lastLeaf.NotAfter.UTC().Format(time.RFC3339), "left", left.Round(time.Hour).String())
	}
}
