package main

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "embed"
)

//go:embed web/index.html
var indexHTML []byte

// The three images are stored base64-encoded so the repository contains
// only UTF-8 text files; they are decoded once at startup and served
// byte-for-byte identical to the original images.
//
//go:embed web/logo.png.b64
var logoPNGB64 string

//go:embed web/bg.webp.b64
var bgWebPB64 string

//go:embed web/emblem.webp.b64
var emblemWebPB64 string

var (
	logoPNG    = decodeAsset(logoPNGB64)
	bgWebP     = decodeAsset(bgWebPB64)
	emblemWebP = decodeAsset(emblemWebPB64)
)

func decodeAsset(b64 string) []byte {
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(b64), ""))
	if err != nil {
		panic("embedded web asset is corrupt: " + err.Error())
	}
	return data
}

//go:embed web/app.js
var appJS []byte

//go:embed web/app.css
var appCSS []byte

const (
	sessionCookie = "__Host-ht_session"
	sessionIdle   = 30 * time.Minute
	sessionMax    = 12 * time.Hour
	maxFailures   = 5
	lockDuration  = 60 * time.Second
	sysctlFile    = "/etc/sysctl.d/99-hakhamaneh-tunnel.conf"
	sysctlBBR     = `# Hakhamaneh Tunnel - network tuning
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr

net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
`
	sysctlBuffers = `# Hakhamaneh Tunnel - network tuning (buffers only, kernel has no BBR)
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
`
)

// apiError carries an HTTP status with a message that is safe to show the user.
type apiError struct {
	code int
	msg  string
}

func (e *apiError) Error() string { return e.msg }

func apiErr(code int, msg string) error {
	return &apiError{code: code, msg: msg}
}

type session struct {
	created  time.Time
	lastSeen time.Time
}

type failRecord struct {
	count       int
	last        time.Time
	lockedUntil time.Time
}

type server struct {
	cfgPath  string
	mu       sync.Mutex
	cfg      *Config
	sessions map[string]*session
	fails    map[string]*failRecord
	tunnels  *Manager
	random   *RandomManager

	job          domainJob
	tuning       tuningJob
	aptMu        sync.Mutex // serialises apt/certbot between the domain and tuning jobs
	global       globalGuard
	certMu       sync.Mutex
	certCache    *tls.Certificate
	certFiles    string
	certMtime    time.Time
	certKeyMtime time.Time

	statusMu    sync.Mutex
	statusCache []byte
	statusAt    time.Time

	verifySem  chan struct{} // limits concurrent password hashing (CPU)
	actualPort int           // port this process is really listening on
}

func runServer(cfgPath string, cfg *Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if _, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile); err != nil {
		return fmt.Errorf("the TLS certificate and key cannot be loaded: %w", err)
	}

	s := &server{
		cfgPath:   cfgPath,
		cfg:       cfg,
		sessions:  map[string]*session{},
		fails:     map[string]*failRecord{},
		verifySem: make(chan struct{}, 4),
	}
	s.actualPort = cfg.Port
	s.job.State = "idle"
	s.tuning.state = "idle"
	s.tunnels = newManager(cfg.ProfilesDir, func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.cfg.Port
	})
	s.random = newRandomManager(cfg.ProfilesDir, s.tunnels, func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.cfg.Port
	})
	s.tunnels.extraUsed = func() map[int]string { return s.random.usedRandomPorts("") }
	go s.tunnels.ResumeMigrated(filepath.Dir(cfgPath))
	go s.watchdog()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /healthz", handleHealth)
	mux.HandleFunc("GET /logo.png", handleLogo)
	mux.HandleFunc("GET /bg.webp", handleBG)
	mux.HandleFunc("GET /emblem.webp", handleEmblem)
	mux.HandleFunc("GET /app.js", handleAppJS)
	mux.HandleFunc("GET /app.css", handleAppCSS)
	mux.HandleFunc("POST /api/domain", s.requireAuth(s.handleDomain))
	mux.HandleFunc("GET /api/domain/status", s.requireAuth(s.handleDomainStatus))
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/session", s.requireAuth(handleSession))
	mux.HandleFunc("GET /api/state", s.requireAuth(s.handleState))
	mux.HandleFunc("GET /api/status", s.requireAuth(s.handleStatus))
	mux.HandleFunc("PUT /api/profiles/{id}", s.requireAuth(s.handleSaveProfile))
	mux.HandleFunc("DELETE /api/profiles/{id}", s.requireAuth(s.handleDeleteProfile))
	mux.HandleFunc("POST /api/profiles/{id}/{action}", s.requireAuth(s.handleProfileAction))
	mux.HandleFunc("GET /api/profiles/{id}/logs", s.requireAuth(s.handleLogs))
	mux.HandleFunc("POST /api/settings", s.requireAuth(s.handleSettings))
	mux.HandleFunc("POST /api/account", s.requireAuth(s.handleAccount))
	mux.HandleFunc("GET /api/random", s.requireAuth(s.handleRandomList))
	mux.HandleFunc("POST /api/random", s.requireAuth(s.handleRandomCreate))
	mux.HandleFunc("PUT /api/random/{id}", s.requireAuth(s.handleRandomSave))
	mux.HandleFunc("DELETE /api/random/{id}", s.requireAuth(s.handleRandomDelete))
	mux.HandleFunc("POST /api/random/{id}/{action}", s.requireAuth(s.handleRandomAction))
	mux.HandleFunc("GET /api/random/{id}/logs", s.requireAuth(s.handleRandomLogs))
	mux.HandleFunc("POST /api/healthcheck", s.requireAuth(s.handleHealthcheck))
	mux.HandleFunc("POST /api/optimize", s.requireAuth(s.handleTuningStart))
	mux.HandleFunc("GET /api/optimize/status", s.requireAuth(s.handleTuningStatus))
	mux.HandleFunc("POST /api/optimize/disable", s.requireAuth(s.handleTuningDisable))

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: s.getCertificate},
	}
	log.Printf("panel listening on https://%s:%d", cfg.Address, cfg.Port)
	return srv.ListenAndServeTLS("", "")
}

// ---------- middleware ----------

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host {
				writeError(w, http.StatusForbidden, "Request blocked.")
				return
			}
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				writeError(w, http.StatusForbidden, "Request blocked.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil || !s.touchSession(c.Value) {
			writeError(w, http.StatusUnauthorized, "Your session has expired. Please sign in again.")
			return
		}
		next(w, r)
	}
}

// touchSession returns true for a valid session and refreshes its idle timer.
func (s *server) touchSession(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok {
		return false
	}
	now := time.Now()
	if now.Sub(sess.lastSeen) > sessionIdle || now.Sub(sess.created) > sessionMax {
		delete(s.sessions, token)
		return false
	}
	sess.lastSeen = now
	return true
}

func (s *server) pruneSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for token, sess := range s.sessions {
		if now.Sub(sess.lastSeen) > sessionIdle || now.Sub(sess.created) > sessionMax {
			delete(s.sessions, token)
		}
	}
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// writeErr maps known errors to their status code and hides everything else.
func writeErr(w http.ResponseWriter, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		writeError(w, ae.code, ae.msg)
		return
	}
	log.Printf("internal error: %v", err)
	writeError(w, http.StatusInternalServerError, "Internal error. See the panel logs.")
}

// readJSON decodes a JSON request body. It enforces the content type and a size limit.
func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	ct := r.Header.Get("Content-Type")
	if ct != "application/json" && !strings.HasPrefix(ct, "application/json;") {
		writeError(w, http.StatusUnsupportedMediaType, "Expected a JSON request.")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body.")
		return false
	}
	// Reject anything after the first JSON value (dec.More misses trailing
	// garbage that is not a well-formed value start).
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "Invalid request body.")
		return false
	}
	return true
}

// Outcomes of verifyPasswordLimited.
const (
	verifyDone    = iota // password was checked
	verifyBusy           // queue timeout: not checked
	verifyBlocked        // recheck failed after acquiring a slot: not checked
)

// verifyPasswordLimited checks a password with a length cap and a concurrency
// limit, so sign-in attempts cannot exhaust the CPU with hashing work. The
// optional recheck runs after a slot is acquired: without it, a burst of
// attempts queued before a lockout engaged would all be checked anyway.
func (s *server) verifyPasswordLimited(password, hash string, recheck func() bool) (bool, int) {
	if len(password) > maxPasswordLength {
		return false, verifyDone
	}
	select {
	case s.verifySem <- struct{}{}:
		defer func() { <-s.verifySem }()
	case <-time.After(10 * time.Second):
		return false, verifyBusy
	}
	if recheck != nil && !recheck() {
		return false, verifyBlocked
	}
	return verifyPassword(password, hash), verifyDone
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// updateConfig applies a change and saves it. The in-memory copy changes only
// if the save succeeds.
func (s *server) updateConfig(mutate func(c *Config)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := *s.cfg
	mutate(&next)
	if err := saveConfig(s.cfgPath, &next); err != nil {
		return err
	}
	s.cfg = &next
	return nil
}

// ---------- rate limiting ----------

func (s *server) locked(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.fails[ip]
	return ok && time.Now().Before(f.lockedUntil)
}

func (s *server) recordFailure(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.fails) >= 10000 {
		now := time.Now()
		for k, f := range s.fails {
			if now.After(f.lockedUntil) {
				delete(s.fails, k)
			}
		}
	}
	f := s.fails[ip]
	if f == nil {
		f = &failRecord{}
		s.fails[ip] = f
	}
	now := time.Now()
	if now.Sub(f.last) > 10*time.Minute {
		f.count = 0 // old failures decay; months-old typos must not lock out
	}
	f.count++
	f.last = now
	if f.count >= maxFailures {
		f.count = 0
		f.lockedUntil = now.Add(lockDuration)
	}
}

func (s *server) clearFailures(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.fails, ip)
}

// ---------- handlers: public ----------

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version})
}

func handleSession(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &body) {
		return
	}

	if ok, _ := s.global.allow(); !ok {
		writeError(w, http.StatusTooManyRequests, "Sign-in is temporarily paused. Try again later.")
		return
	}
	ip := clientIP(r)
	if s.locked(ip) {
		writeError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again in a minute.")
		return
	}

	s.mu.Lock()
	wantUser := s.cfg.Username
	hash := s.cfg.PasswordHash
	s.mu.Unlock()

	userOK := subtle.ConstantTimeCompare([]byte(body.Username), []byte(wantUser)) == 1
	passOK, outcome := s.verifyPasswordLimited(body.Password, hash, func() bool {
		if ok, _ := s.global.allow(); !ok {
			return false
		}
		return !s.locked(ip)
	})
	if outcome == verifyBusy {
		// Queue timeouts count as failures, so flooding the queue cannot
		// bypass the lockout accounting.
		s.recordFailure(ip)
		s.global.fail()
		writeError(w, http.StatusTooManyRequests, "Too many sign-in attempts. Try again in a moment.")
		return
	}
	if outcome == verifyBlocked {
		writeError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again in a minute.")
		return
	}
	if !userOK || !passOK {
		s.recordFailure(ip)
		s.global.fail()
		log.Printf("failed sign-in attempt from %s", ip)
		writeError(w, http.StatusUnauthorized, "Incorrect username or password.")
		return
	}
	s.clearFailures(ip)
	s.global.clear()
	log.Printf("signed in from %s", ip)

	token, err := newToken()
	if err != nil {
		writeErr(w, err)
		return
	}
	now := time.Now()
	s.mu.Lock()
	s.sessions[token] = &session{created: now, lastSeen: now}
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionMax.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.Header().Set("Clear-Site-Data", "\"cookies\", \"cache\"")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- handlers: authenticated ----------

func (s *server) handleState(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	cfg := *s.cfg
	s.mu.Unlock()

	list, err := s.tunnels.List()
	if err != nil {
		writeErr(w, err)
		return
	}
	available, active := kernelBBR()
	writeJSON(w, http.StatusOK, map[string]any{
		"meta": map[string]any{
			"version":       version,
			"panel_address": cfg.Address,
			"panel_port":    cfg.Port,
			"trusted_cert":  strings.HasPrefix(cfg.CertFile, letsEncryptLive+"/"),
			"username":      cfg.Username,
		},
		"profiles":    list,
		"random":      s.random.List(),
		"healthcheck": cfg.Healthcheck,
		"bbr":         map[string]bool{"available": available, "active": active},
	})
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	address := s.cfg.Address
	s.mu.Unlock()

	s.statusMu.Lock()
	if s.statusCache != nil && time.Since(s.statusAt) < 5*time.Second {
		cached := s.statusCache
		s.statusMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(cached)
		return
	}
	s.statusMu.Unlock()

	list, err := s.tunnels.List()
	if err != nil {
		writeErr(w, err)
		return
	}
	servers := []ServerStatus{localStatus(address)}
	servers = append(servers, peerStatuses(list)...)
	servers = append(servers, irPeerStatuses(list)...)
	body, err := json.Marshal(map[string]any{
		"servers":    servers,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.statusMu.Lock()
	s.statusCache = body
	s.statusAt = time.Now()
	s.statusMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (s *server) handleSaveProfile(w http.ResponseWriter, r *http.Request) {
	var in TunnelConfig
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.tunnels.Save(r.PathValue("id"), in); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if err := s.tunnels.Delete(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleProfileAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var err error
	switch r.PathValue("action") {
	case "start":
		err = s.tunnels.Start(id)
	case "stop":
		err = s.tunnels.Stop(id)
	case "restart":
		err = s.tunnels.Restart(id)
	default:
		writeError(w, http.StatusNotFound, "Unknown action.")
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleLogs(w http.ResponseWriter, r *http.Request) {
	text, err := s.tunnels.Logs(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": text})
}

func (s *server) handleSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
	}
	if !readJSON(w, r, &body) {
		return
	}

	s.mu.Lock()
	currentAddr := s.cfg.Address
	currentPort := s.cfg.Port
	s.mu.Unlock()

	addr := strings.ToLower(strings.TrimSpace(body.Address))
	if addr == "" {
		addr = currentAddr
	}
	port := body.Port
	if port == 0 {
		port = currentPort
	}
	if port < 1 || port > 65535 {
		writeError(w, http.StatusBadRequest, "Enter a port between 1 and 65535.")
		return
	}
	if port == 80 {
		writeError(w, http.StatusBadRequest, "Port 80 is reserved for certificate renewal. Choose another port.")
		return
	}

	addrChanged := addr != currentAddr
	var certPath, keyPath string
	if addrChanged {
		if !isIPv4(addr) {
			writeError(w, http.StatusBadRequest, "Enter an IPv4 address here. To use a domain, enter the domain instead.")
			return
		}
		if !isLocalIP(addr) {
			if pub := publicIPv4(); pub != "" && pub != addr {
				writeError(w, http.StatusBadRequest, "That IP address does not belong to this server. The panel address was not changed.")
				return
			}
		}
		var err error
		certPath, keyPath, err = makeSelfSigned(filepath.Join(filepath.Dir(s.cfgPath), "tls"), net.ParseIP(addr))
		if err != nil {
			writeErr(w, err)
			return
		}
	}

	// A restart is only needed when the new port differs from the port this
	// process is actually listening on. Saving the actual port back (after
	// a restart that never happened) must succeed without a restart, and
	// must not be refused as "in use" by the panel itself.
	portChanged := port != s.actualPort
	if portChanged {
		// A port reserved by any tunnel profile (running or stopped) must
		// not become the panel port: the tunnel could then never start, or
		// the panel would fight it for the bind.
		if label, taken := s.tunnels.PortConflict(port); taken {
			writeError(w, http.StatusConflict, fmt.Sprintf("Port %d is already used by tunnel %s. Choose another port.", port, label))
			return
		}
		if label, taken := s.random.usedRandomPorts("")[port]; taken {
			writeError(w, http.StatusConflict, fmt.Sprintf("Port %d is already used by %s. Choose another port.", port, label))
			return
		}
	}
	if portChanged {
		if err := checkRestartCapability(); err != nil {
			log.Printf("panel port change refused, restart not possible: %v", err)
			writeError(w, http.StatusInternalServerError, "The panel cannot restart itself on this server, so the port was not changed. Restart the hakhamaneh-tunnel-panel service manually after changing it in the config, or check the panel logs.")
			return
		}
		// Refuse a port that is already taken: saving it would restart the
		// panel into a bind failure and lock the administrator out.
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			writeError(w, http.StatusConflict, fmt.Sprintf("Port %d is already in use on this server. Choose another port.", port))
			return
		}
		_ = ln.Close()
	}
	s.mu.Lock()
	previous := *s.cfg
	s.mu.Unlock()
	if err := s.updateConfig(func(c *Config) {
		c.Address = addr
		c.Port = port
		if addrChanged {
			c.CertFile = certPath
			c.KeyFile = keyPath
		}
	}); err != nil {
		writeErr(w, err)
		return
	}

	if portChanged {
		// Restart running tunnels so their excluded-port list picks up the
		// new panel port (and drops the old one) right away.
		for id, rerr := range s.tunnels.RestartRunning() {
			log.Printf("restarting tunnel %s after panel port change failed: %v", id, rerr)
		}
		if err := scheduleRestart(); err != nil {
			// The restart could not be scheduled, so the new port would never
			// take effect. Roll back only the fields this request changed,
			// and only if they still hold this request's values (another
			// change in between must not be clobbered).
			rolledBack := false
			_ = s.updateConfig(func(c *Config) {
				if c.Address == addr && c.Port == port &&
					(!addrChanged || (c.CertFile == certPath && c.KeyFile == keyPath)) {
					c.Address = previous.Address
					c.Port = previous.Port
					c.CertFile = previous.CertFile
					c.KeyFile = previous.KeyFile
					rolledBack = true
				}
			})
			if rolledBack {
				for id, rerr := range s.tunnels.RestartRunning() {
					log.Printf("restarting tunnel %s after panel settings rollback failed: %v", id, rerr)
				}
			}
			log.Printf("could not schedule the panel restart: %v", err)
			writeError(w, http.StatusInternalServerError, "The panel restart could not be scheduled, so the settings were not changed. See the panel logs.")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "address": addr, "port": port, "restart": portChanged})
}

// isLocalIP reports whether addr is assigned to one of this server's interfaces.
func isLocalIP(addr string) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.String() == addr {
			return true
		}
	}
	return false
}

// scheduleRestart restarts the panel service two seconds from now. systemd-run
// runs the restart outside this service's control group, so it still happens
// after the panel stops itself.
// checkRestartCapability verifies, before any setting is saved, that the
// panel service is known to systemd and systemd-run exists. Without this a
// port change could be saved while the panel keeps listening on the old
// port, leaving config and reality permanently out of sync.
func checkRestartCapability() error {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return fmt.Errorf("systemd-run not found: %w", err)
	}
	out, err := runCombined(15*time.Second, "systemctl", "show", "hakhamaneh-tunnel-panel.service", "-p", "LoadState", "--value")
	if err != nil {
		return fmt.Errorf("systemctl show failed: %v: %s", err, strings.TrimSpace(out))
	}
	if strings.TrimSpace(out) != "loaded" {
		return fmt.Errorf("panel service LoadState is %q, not loaded", strings.TrimSpace(out))
	}
	return nil
}

func scheduleRestart() error {
	unit := fmt.Sprintf("hakhamaneh-tunnel-restart-%d", time.Now().UnixNano())
	out, err := runCombined(time.Minute, "systemd-run", "--unit="+unit, "--on-active=2",
		"systemctl", "restart", "hakhamaneh-tunnel-panel")
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func (s *server) handleAccount(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Current     string  `json:"current"`
		Username    string  `json:"username"`
		NewPassword *string `json:"new_password"`
	}
	if !readJSON(w, r, &body) {
		return
	}

	ip := clientIP(r)
	if ok, _ := s.global.allow(); !ok || s.locked(ip) {
		writeError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again in a minute.")
		return
	}
	s.mu.Lock()
	hash := s.cfg.PasswordHash
	s.mu.Unlock()
	currentOK, outcome := s.verifyPasswordLimited(body.Current, hash, func() bool {
		if ok, _ := s.global.allow(); !ok {
			return false
		}
		return !s.locked(ip)
	})
	if outcome == verifyBusy {
		s.recordFailure(ip)
		s.global.fail()
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Try again in a moment.")
		return
	}
	if outcome == verifyBlocked {
		writeError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again in a minute.")
		return
	}
	if !currentOK {
		// Same failure accounting as sign-in: a stolen session must not be
		// able to brute-force the current password without limit.
		s.recordFailure(ip)
		s.global.fail()
		log.Printf("failed current-password check from %s", ip)
		writeError(w, http.StatusUnauthorized, "Current password is incorrect.")
		return
	}
	s.clearFailures(ip)

	username := strings.TrimSpace(body.Username)
	if !usernameRe.MatchString(username) {
		writeError(w, http.StatusBadRequest, "Use 3 to 32 letters, digits, dot, dash or underscore.")
		return
	}

	newHash := hash
	if body.NewPassword != nil && *body.NewPassword != "" {
		if err := validatePassword(*body.NewPassword); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if *body.NewPassword == body.Current {
			writeError(w, http.StatusBadRequest, "The new password must differ from the current one.")
			return
		}
		// Hashing is as expensive as verifying: share the same semaphore
		// so parallel account posts cannot CPU-DoS the panel.
		select {
		case s.verifySem <- struct{}{}:
		default:
			writeError(w, http.StatusTooManyRequests, "Too many attempts. Try again in a minute.")
			return
		}
		h, err := hashPassword(*body.NewPassword)
		<-s.verifySem
		if err != nil {
			writeErr(w, err)
			return
		}
		newHash = h
	}

	if err := s.updateConfig(func(c *Config) {
		c.Username = username
		c.PasswordHash = newHash
	}); err != nil {
		writeErr(w, err)
		return
	}

	// Changing credentials signs out every session.
	s.mu.Lock()
	s.sessions = map[string]*session{}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleHealthcheck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Enabled == nil {
		writeError(w, http.StatusBadRequest, "Missing the enabled setting.")
		return
	}
	// Reconnect checks run every 20 seconds, so no interval is needed here.
	if err := s.updateConfig(func(c *Config) {
		c.Healthcheck = Healthcheck{Enabled: *body.Enabled, Interval: 1}
	}); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- auto-restart watchdog ----------

func (s *server) watchdog() {
	for {
		time.Sleep(20 * time.Second)
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("watchdog pass failed: %v", r)
				}
			}()
			s.pruneSessions()
			s.mu.Lock()
			enabled := s.cfg.Healthcheck.Enabled
			s.mu.Unlock()
			_ = s.tunnels.Maintain(enabled)
			s.random.Maintain(enabled)
		}()
	}
}

func handleLogo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(logoPNG)
}

func handleBG(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/webp")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(bgWebP)
}

func handleEmblem(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/webp")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(emblemWebP)
}
