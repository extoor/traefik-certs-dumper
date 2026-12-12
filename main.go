// traefik-certs-dumper: writes the certificate and key of one domain from Traefik's ACME storage (acme.json) as
// PEM files, for a service that needs the same certificate as plain files (a mail server, a database). It checks the
// storage at an interval and rewrites the files only when the certificate changed, atomically. The ACME account key
// in the storage is never read out. A static binary without dependencies; the image is scratch.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func env(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}

func envBool(name string, def bool) bool {
	if v, ok := os.LookupEnv(name); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func envDuration(name string, def time.Duration) time.Duration {
	if v, ok := os.LookupEnv(name); ok {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// validFileName: a plain file name, no directory part.
func validFileName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, `/\`) && !strings.HasPrefix(n, ".")
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("traefik-certs-dumper", flag.ContinueOnError)
	fs.SetOutput(stderr)
	acmeFile := fs.String("acme-file", env("TCD_ACME_FILE", "/traefik/acme.json"), "Traefik's ACME storage file ($TCD_ACME_FILE)")
	resolver := fs.String("resolver", env("TCD_RESOLVER", ""), "only this certificate resolver of the storage; empty: all ($TCD_RESOLVER)")
	domain := fs.String("domain", env("TCD_DOMAIN", ""), "domain whose certificate is written, required ($TCD_DOMAIN)")
	outDir := fs.String("out-dir", env("TCD_OUT_DIR", "/output"), "directory of the PEM files ($TCD_OUT_DIR)")
	certName := fs.String("cert-name", env("TCD_CERT_NAME", "cert.pem"), "file name of the certificate chain, mode 644 ($TCD_CERT_NAME)")
	keyName := fs.String("key-name", env("TCD_KEY_NAME", "key.pem"), "file name of the private key, mode 600 ($TCD_KEY_NAME)")
	interval := fs.Duration("interval", envDuration("TCD_INTERVAL", 30*time.Second), "how often the storage is checked ($TCD_INTERVAL)")
	expiryWarning := fs.Duration("expiry-warning", envDuration("TCD_EXPIRY_WARNING", 14*24*time.Hour),
		"warn when the certificate expires within this time ($TCD_EXPIRY_WARNING)")
	healthFile := fs.String("health-file", env("TCD_HEALTH_FILE", "/tmp/traefik-certs-dumper.health"),
		"time of the last successful check, for --healthcheck; empty: none ($TCD_HEALTH_FILE)")
	once := fs.Bool("once", envBool("TCD_ONCE", false), "check once and exit: 0 written or unchanged, 1 failed ($TCD_ONCE)")
	logLevel := fs.String("log-level", env(EnvLogLevel, "info"), "debug, info, warn, error; per component: info,dump=debug ($"+EnvLogLevel+")")
	logFormat := fs.String("log-format", env(EnvLogFormat, "text"), "text or json ($"+EnvLogFormat+")")
	healthcheck := fs.Bool("healthcheck", false, "exit 0 if the running dumper checked successfully within 3 intervals (for HEALTHCHECK)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "traefik-certs-dumper %s (commit %s, %s)\n", version, commit, date)
		return 0
	}
	if *healthcheck {
		return checkHealth(*healthFile, 3**interval, time.Now(), stderr)
	}

	spec, err := ParseLogSpec(*logLevel)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := SetupLogging(stderr, spec, *logFormat); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	log := lg("main")
	switch {
	case *domain == "":
		log.Error("--domain / TCD_DOMAIN is required")
		return 2
	case *acmeFile == "":
		log.Error("--acme-file / TCD_ACME_FILE is empty")
		return 2
	case !validFileName(*certName) || !validFileName(*keyName) || *certName == *keyName:
		log.Error("--cert-name and --key-name must be two different plain file names", "cert", *certName, "key", *keyName)
		return 2
	case *interval < time.Second || *interval > 24*time.Hour:
		log.Error("bad --interval: want 1s..24h", "value", interval.String())
		return 2
	}
	if st, err := os.Stat(*outDir); err != nil || !st.IsDir() {
		log.Error("--out-dir is not a directory", "dir", *outDir, "err", err)
		return 2
	}

	d := &Dumper{ACMEFile: *acmeFile, Resolver: *resolver, Domain: *domain, OutDir: *outDir,
		CertName: *certName, KeyName: *keyName, ExpiryWarning: *expiryWarning}
	log.Info("traefik-certs-dumper starting", "version", version, "commit", commit, "acme_file", *acmeFile,
		"resolver", *resolver, "domain", *domain, "out_dir", *outDir, "cert", *certName, "key", *keyName,
		"interval", interval.String(), "once", *once, "log_level", spec.String())

	step := func() bool {
		if err := d.Once(time.Now()); err != nil {
			lg("dump").Error("check failed, files left as they are", "domain", *domain, "err", err)
			return false
		}
		markHealthy(*healthFile, time.Now())
		return true
	}
	if *once {
		if step() {
			return 0
		}
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	step()
	t := time.NewTicker(*interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info("stopping", "reason", context.Cause(ctx))
			return 0
		case <-t.C:
			step()
		}
	}
}

var healthWarned bool

// markHealthy writes the time of a successful check; a failure is logged once (the dumping goes on).
func markHealthy(path string, now time.Time) {
	if path == "" {
		return
	}
	err := os.WriteFile(path, []byte(strconv.FormatInt(now.Unix(), 10)+"\n"), 0o600)
	if err != nil && !healthWarned {
		healthWarned = true
		lg("main").Warn("cannot write the health file; --healthcheck will fail", "file", path, "err", err)
	}
}

func checkHealth(path string, maxAge time.Duration, now time.Time, stderr io.Writer) int {
	if path == "" {
		fmt.Fprintln(stderr, "unhealthy: no --health-file")
		return 1
	}
	b, err := readLimited(path, 64)
	if err != nil {
		fmt.Fprintln(stderr, "unhealthy:", err)
		return 1
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		fmt.Fprintln(stderr, "unhealthy: bad health file")
		return 1
	}
	if age := now.Sub(time.Unix(sec, 0)); age > maxAge {
		fmt.Fprintf(stderr, "unhealthy: last successful check %s ago\n", age.Round(time.Second))
		return 1
	}
	return 0
}
