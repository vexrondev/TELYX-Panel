package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	letsEncryptLive = "/etc/letsencrypt/live"
	certbotTimeout  = 6 * time.Minute
	aptTimeout      = 10 * time.Minute
)

// domainJob is the single background job that issues a certificate for a domain.
type domainJob struct {
	mu      sync.Mutex
	State   string // idle | running | done | failed
	Message string
	Domain  string
}

// jobStatus is the copy of the job state that is sent to the browser.
type jobStatus struct {
	State   string `json:"state"`
	Message string `json:"message"`
	Domain  string `json:"domain"`
}

func (j *domainJob) set(state, message, domain string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.State = state
	j.Message = message
	if domain != "" {
		j.Domain = domain
	}
}

func (j *domainJob) snapshot() jobStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	return jobStatus{State: j.State, Message: j.Message, Domain: j.Domain}
}

func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && !strings.Contains(s, ":")
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// ---------- HTTP handlers ----------

func (s *server) handleDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Address string `json:"address"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(body.Address))
	if !validAddress(domain) || isIPv4(domain) {
		writeError(w, http.StatusBadRequest, "Enter a valid domain name, for example panel.example.com.")
		return
	}
	s.job.mu.Lock()
	if s.job.State == "running" {
		s.job.mu.Unlock()
		writeError(w, http.StatusConflict, "A certificate request is already in progress.")
		return
	}
	s.job.mu.Unlock()
	if ln, err := net.Listen("tcp", ":80"); err != nil {
		writeError(w, http.StatusConflict, "Port 80 is in use. Free it, then try again.")
		return
	} else {
		_ = ln.Close()
	}

	s.job.mu.Lock()
	if s.job.State == "running" {
		s.job.mu.Unlock()
		writeError(w, http.StatusConflict, "A certificate request is already in progress.")
		return
	}
	s.job.State = "running"
	s.job.Domain = domain
	s.job.Message = "Checking the domain…"
	s.job.mu.Unlock()

	go s.guardDomain(domain)
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

func (s *server) handleDomainStatus(w http.ResponseWriter, r *http.Request) {
	st := s.job.snapshot()
	writeJSON(w, http.StatusOK, st)
}

func handleAppJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write(appJS)
}

func handleAppCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(appCSS)
}

// ---------- domain certificate job ----------

func (s *server) issueDomainCertificate(domain string) {
	fail := func(msg string) { s.job.set("failed", msg, "") }

	ip := publicIPv4()
	addrs, err := net.LookupHost(domain)
	if err != nil || len(addrs) == 0 {
		fail("The domain does not point to any address yet. Add an A record that points to this server, wait a few minutes, and try again.")
		return
	}
	if ip != "" && !containsString(addrs, ip) {
		fail(fmt.Sprintf("The domain points to %s, but this server is %s. Update the A record and try again.", addrs[0], ip))
		return
	}

	if _, err := exec.LookPath("certbot"); err != nil {
		s.job.set("running", "Installing the certificate tool…", "")
		// aptMu is shared with the tuning job: two apt runs at once would
		// fight over the dpkg lock and both fail.
		s.aptMu.Lock()
		_, _ = runCombined(aptTimeout, "apt-get", "update")
		out, aptErr := runCombined(aptTimeout, "apt-get", "install", "-y", "certbot")
		s.aptMu.Unlock()
		if aptErr != nil {
			log.Printf("certbot install failed: %s", out)
			fail("The certificate tool could not be installed. Check the server's internet connection and try again.")
			return
		}
	}

	s.job.set("running", "Requesting a trusted certificate. This takes about a minute…", "")
	s.aptMu.Lock()
	out, err := runCombined(certbotTimeout, "certbot", "certonly", "--standalone",
		"--non-interactive", "--agree-tos", "--register-unsafely-without-email",
		"--keep-until-expiring", "-d", domain)
	s.aptMu.Unlock()
	if err != nil {
		log.Printf("certbot failed: %s", out)
		fail("The certificate could not be issued. Make sure port 80 is free and reachable from the internet, then try again.")
		return
	}

	certPath := filepath.Join(letsEncryptLive, domain, "fullchain.pem")
	keyPath := filepath.Join(letsEncryptLive, domain, "privkey.pem")
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		log.Printf("issued certificate for %s does not load: %v", domain, err)
		fail("The issued certificate could not be loaded, so the panel address was not changed. Try again.")
		return
	}
	if err := s.updateConfig(func(c *Config) {
		c.Address = domain
		c.CertFile = certPath
		c.KeyFile = keyPath
	}); err != nil {
		fail("The new address could not be saved.")
		return
	}
	installRenewHook()
	s.mu.Lock()
	port := s.cfg.Port
	s.mu.Unlock()
	s.job.set("done", fmt.Sprintf("The panel now uses https://%s:%d. The certificate renews automatically.", domain, port), "")
	log.Printf("panel address set to %s with a trusted certificate", domain)
}

// installRenewHook makes certbot restart the panel after a renewal, so the
// renewed certificate is picked up even if the file watcher misses it.
func installRenewHook() {
	dir := "/etc/letsencrypt/renewal-hooks/deploy"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("could not create the renewal hook directory: %v", err)
		return
	}
	hook := "#!/usr/bin/env bash\n# Restart the panel after certbot renews its certificate.\nsystemctl try-restart hakhamaneh-tunnel-panel.service\n"
	if err := os.WriteFile(filepath.Join(dir, "hakhamaneh-tunnel.sh"), []byte(hook), 0o755); err != nil {
		log.Printf("could not write the renewal hook: %v", err)
	}
}

// publicIPv4 returns this server's public IPv4 address, or "" if it cannot be determined.
func publicIPv4() string {
	client := &http.Client{Timeout: 6 * time.Second}
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me/ip"} {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64))
		_ = resp.Body.Close()
		if rerr != nil {
			continue
		}
		if ip := strings.TrimSpace(string(body)); isIPv4(ip) {
			return ip
		}
	}
	return ""
}

// cappedBuffer keeps at most max bytes of command output, so a chatty or
// stuck command cannot exhaust memory. It is safe for concurrent use as
// both stdout and stderr.
type cappedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - len(b.buf); room > 0 {
		if len(p) > room {
			b.buf = append(b.buf, p[:room]...)
		} else {
			b.buf = append(b.buf, p...)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

const maxCommandOutput = 256 << 10

// runCombined runs a command with a hard time limit. On timeout the whole
// process group is killed, so children (apt's dpkg, certbot's helpers)
// cannot outlive the job and hold locks behind its back.
func runCombined(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 5 * time.Second
	out := &cappedBuffer{max: maxCommandOutput}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	return out.String(), err
}

// ---------- TLS certificates ----------

// getCertificate loads the certificate from disk and reloads it when the file changes,
// so renewals and address changes take effect without restarting the panel.
func (s *server) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	certFile, keyFile := s.cfg.CertFile, s.cfg.KeyFile
	s.mu.Unlock()

	info, err := os.Stat(certFile)
	if err != nil {
		s.certMu.Lock()
		defer s.certMu.Unlock()
		if s.certCache != nil {
			return s.certCache, nil
		}
		return nil, err
	}
	keyInfo, err := os.Stat(keyFile)
	if err != nil {
		s.certMu.Lock()
		defer s.certMu.Unlock()
		if s.certCache != nil {
			return s.certCache, nil
		}
		return nil, err
	}

	s.certMu.Lock()
	defer s.certMu.Unlock()
	if s.certCache != nil && s.certFiles == certFile+"|"+keyFile &&
		s.certMtime.Equal(info.ModTime()) && s.certKeyMtime.Equal(keyInfo.ModTime()) {
		return s.certCache, nil
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		// A renewal caught mid-write must not take the panel down: keep
		// serving the last good certificate.
		if s.certCache != nil {
			engineLog.logf("cert-load", time.Minute,
				"certificate reload failed, serving the previous certificate: %v", err)
			return s.certCache, nil
		}
		return nil, err
	}
	s.certCache = &pair
	s.certFiles = certFile + "|" + keyFile
	s.certMtime = info.ModTime()
	s.certKeyMtime = keyInfo.ModTime()
	return &pair, nil
}

// makeSelfSigned creates a certificate for an IP address and writes it to dir.
// Browsers will still show a warning for self-signed certificates; use a domain for a trusted one.
func makeSelfSigned(dir string, ip net.IP) (string, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: ip.String()},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{ip},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	// Unique filenames per generation: the config only points at the new
	// pair once both files are complete, so a handshake can never see a
	// mismatched cert/key from a half-finished regeneration.
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return "", "", err
	}
	base := "selfsigned-" + ip.String() + "-" + hex.EncodeToString(suffix)
	certPath := filepath.Join(dir, base+"-cert.pem")
	keyPath := filepath.Join(dir, base+"-key.pem")
	if err := writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		_ = os.Remove(keyPath)
		return "", "", err
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		_ = os.Remove(certPath)
		_ = os.Remove(keyPath)
		return "", "", fmt.Errorf("generated certificate does not load: %w", err)
	}
	return certPath, keyPath, nil
}
