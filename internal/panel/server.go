// Package panel provides the authenticated TELYX admin web server.
package panel

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	cookieName       = "telyx_session"
	defaultTTL       = 12 * time.Hour
	maxLoginBody     = 16 * 1024
	maxSessions      = 4096
	maxLoginWorkers  = 8
	maxLoginPeers    = 4096
	maxLoginFailures = 10
	loginWindow      = 5 * time.Minute
)

const contentPolicy = "default-src 'self'; " +
	"script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; " +
	"img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// Config supplies the web assets, credential state, protected API and optional session lifetime.
type Config struct {
	StateDir   string
	Assets     fs.FS
	API        http.Handler
	SessionTTL func() time.Duration
}

type actorKey struct{}

// Actor returns the authenticated administrator for a protected API request.
func Actor(ctx context.Context) string {
	actor, _ := ctx.Value(actorKey{}).(string)
	return actor
}

type session struct {
	username   string
	credential passwordRecord
	expires    time.Time
}

type attempts struct {
	started  time.Time
	active   int
	failures int
}

type server struct {
	config       Config
	store        authStore
	mutex        sync.Mutex
	sessions     map[string]session
	attempts     map[string]*attempts
	nextSweep    time.Time
	loginWorkers chan struct{}
}

// New builds a handler over the supplied embedded assets and protected API.
func New(config Config) (http.Handler, error) {
	if config.StateDir == "" || config.Assets == nil {
		return nil, errors.New("panel state directory and assets are required")
	}
	for _, name := range []string{"panel.html", "login.html"} {
		info, err := fs.Stat(config.Assets, name)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("panel page is not a regular file")
		}
	}
	if _, err := ensureStateDirectory(config.StateDir); err != nil {
		return nil, err
	}
	store := authStore{directory: config.StateDir}
	if _, _, err := store.load(); err != nil {
		return nil, err
	}
	return &server{
		config: config, store: store, sessions: make(map[string]session),
		attempts: make(map[string]*attempts), loginWorkers: make(chan struct{}, maxLoginWorkers),
	}, nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func allowed(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, method := range methods {
		if r.Method == method {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	fail(w, http.StatusMethodNotAllowed, "method_not_allowed")
	return false
}

func setHeaders(headers http.Header) {
	headers.Set("Cache-Control", "no-store")
	headers.Set("Content-Security-Policy", contentPolicy)
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("X-Frame-Options", "DENY")
	headers.Set("Referrer-Policy", "no-referrer")
}

func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if trustedProxyRequest(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return "https"
	}
	return "http"
}

// trustedProxyRequest reports whether the request came from a loopback peer. The panel only
// listens on loopback, so that peer is the local TLS reverse proxy, which alone may supply
// forwarding headers.
func trustedProxyRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// clientAddress returns the address used for login throttling. Behind the local proxy the
// real client is the last X-Forwarded-For entry, which the proxy appends itself.
func clientAddress(r *http.Request) string {
	if trustedProxyRequest(r) {
		if forwarded := r.Header.Values("X-Forwarded-For"); len(forwarded) > 0 {
			parts := strings.Split(forwarded[len(forwarded)-1], ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return peer
}

func explicitPort(address *url.URL) string {
	if port := address.Port(); port != "" {
		return port
	}
	if address.Scheme == "https" {
		return "443"
	}
	return "80"
}

func sameOrigin(r *http.Request) bool {
	fetch := r.Header.Values("Sec-Fetch-Site")
	if len(fetch) > 1 || (len(fetch) == 1 && fetch[0] != "same-origin") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return len(fetch) == 1
	}
	if len(origins) != 1 || strings.ContainsAny(origins[0], "\\\r\n\t") {
		return false
	}
	origin, err := url.Parse(origins[0])
	if err != nil || origin.User != nil || origin.Path != "" || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || origin.Hostname() == "" {
		return false
	}
	target, err := url.Parse(requestScheme(r) + "://" + r.Host)
	return err == nil && origin.Scheme == target.Scheme &&
		strings.EqualFold(origin.Hostname(), target.Hostname()) && explicitPort(origin) == explicitPort(target)
}

func makeCookie(w http.ResponseWriter, r *http.Request, value string, ttl time.Duration) {
	cookie := &http.Cookie{
		Name: cookieName, Value: value, Path: "/", HttpOnly: true, Secure: requestScheme(r) == "https",
		SameSite: http.SameSiteStrictMode,
	}
	if value == "" {
		cookie.MaxAge = -1
		cookie.Expires = time.Unix(1, 0)
	} else {
		cookie.MaxAge = int(ttl / time.Second)
		if ttl%time.Second != 0 {
			cookie.MaxAge++
		}
		cookie.Expires = time.Now().Add(ttl)
	}
	http.SetCookie(w, cookie)
}

func sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(cookieName)
	if err != nil || len(cookie.Value) != base64.RawURLEncoding.EncodedLen(32) {
		return ""
	}
	return cookie.Value
}

func (s *server) removeSession(token string) {
	if token == "" {
		return
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	delete(s.sessions, token)
}

func (s *server) currentActor(r *http.Request) string {
	token := sessionToken(r)
	if token == "" {
		return ""
	}
	s.mutex.Lock()
	entry, found := s.sessions[token]
	if found && !time.Now().Before(entry.expires) {
		delete(s.sessions, token)
		found = false
	}
	s.mutex.Unlock()
	if !found {
		return ""
	}
	auth, _, err := s.store.load()
	if err != nil {
		return ""
	}
	if record, ok := auth.Users[entry.username]; !ok || record != entry.credential {
		s.removeSession(token)
		return ""
	}
	return entry.username
}

func (s *server) createSession(w http.ResponseWriter, r *http.Request, username string, record passwordRecord) error {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(bytes)
	ttl := defaultTTL
	if s.config.SessionTTL != nil {
		if configured := s.config.SessionTTL(); configured > 0 {
			ttl = configured
		}
	}
	now := time.Now()
	s.mutex.Lock()
	delete(s.sessions, sessionToken(r))
	earliestToken, earliestExpiry := "", time.Time{}
	for key, existing := range s.sessions {
		if !now.Before(existing.expires) {
			delete(s.sessions, key)
			continue
		}
		if earliestToken == "" || existing.expires.Before(earliestExpiry) {
			earliestToken, earliestExpiry = key, existing.expires
		}
	}
	if len(s.sessions) >= maxSessions {
		delete(s.sessions, earliestToken)
	}
	s.sessions[token] = session{username: username, credential: record, expires: now.Add(ttl)}
	s.mutex.Unlock()
	makeCookie(w, r, token, ttl)
	return nil
}

func (s *server) tryLogin(peer string) bool {
	select {
	case s.loginWorkers <- struct{}{}:
	default:
		return false
	}
	now := time.Now()
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !now.Before(s.nextSweep) {
		for key, entry := range s.attempts {
			if entry.active == 0 && now.Sub(entry.started) >= loginWindow {
				delete(s.attempts, key)
			}
		}
		s.nextSweep = now.Add(time.Second)
	}
	entry := s.attempts[peer]
	if entry == nil {
		if len(s.attempts) >= maxLoginPeers {
			<-s.loginWorkers
			return false
		}
		entry = &attempts{started: now}
		s.attempts[peer] = entry
	}
	if now.Sub(entry.started) >= loginWindow {
		entry.started, entry.failures = now, 0
	}
	if entry.failures+entry.active >= maxLoginFailures {
		<-s.loginWorkers
		return false
	}
	entry.active++
	return true
}

func (s *server) finishLogin(peer string, success bool) {
	s.mutex.Lock()
	entry := s.attempts[peer]
	entry.active--
	if success {
		entry.failures = 0
	} else {
		entry.failures++
	}
	if entry.active == 0 && entry.failures == 0 {
		delete(s.attempts, peer)
	}
	s.mutex.Unlock()
	<-s.loginWorkers
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		fail(w, http.StatusForbidden, "cross_site_request")
		return
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	html := mediaType == "application/x-www-form-urlencoded"
	replyError := func(status int, code string) {
		if html {
			http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusSeeOther)
		} else {
			fail(w, status, code)
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	var request loginRequest
	switch {
	case html:
		if err := r.ParseForm(); err != nil {
			replyError(http.StatusBadRequest, "bad_request")
			return
		}
		request = loginRequest{Username: r.PostForm.Get("username"), Password: r.PostForm.Get("password")}
	case mediaType == "application/json":
		raw, err := io.ReadAll(r.Body)
		if err != nil || !utf8.Valid(raw) || json.Unmarshal(raw, &request) != nil {
			replyError(http.StatusBadRequest, "bad_request")
			return
		}
	default:
		replyError(http.StatusUnsupportedMediaType, "expected_json_or_form")
		return
	}
	if !usernamePattern.MatchString(request.Username) || request.Password == "" ||
		!utf8.ValidString(request.Password) || len(request.Password) > maximumPasswordBytes ||
		utf8.RuneCountInString(request.Password) > maximumPasswordRunes {
		replyError(http.StatusBadRequest, "bad_request")
		return
	}
	auth, _, err := s.store.load()
	if err != nil {
		replyError(http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	if len(auth.Users) == 0 {
		replyError(http.StatusServiceUnavailable, "no_users")
		return
	}
	peer := clientAddress(r)
	if !s.tryLogin(peer) {
		w.Header().Set("Retry-After", "300")
		replyError(http.StatusTooManyRequests, "rate_limited")
		return
	}
	record, exists := auth.Users[request.Username]
	ok := false
	if exists {
		ok = verifyPassword(request.Password, record)
	} else {
		pbkdf2.Key(sha256.New, request.Password, make([]byte, 16), passwordIterations, sha256.Size)
	}
	s.finishLogin(peer, ok)
	if !ok {
		replyError(http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err := s.createSession(w, r, request.Username, record); err != nil {
		replyError(http.StatusServiceUnavailable, "auth_unavailable")
		return
	}
	if html {
		http.Redirect(w, r, "/panel.html", http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": request.Username})
}

func (s *server) asset(w http.ResponseWriter, r *http.Request, name string) {
	if !fs.ValidPath(name) || name == "." {
		http.NotFound(w, r)
		return
	}
	info, err := fs.Stat(s.config.Assets, name)
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	http.ServeFileFS(w, r, s.config.Assets, name)
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setHeaders(w.Header())
	switch r.URL.Path {
	case "/login", "/login.html":
		if allowed(w, r, http.MethodGet, http.MethodHead) {
			s.asset(w, r, "login.html")
		}
		return
	case "/vendor/telyx-mark.png", "/vendor/panel-fonts.css", "/vendor/fonts/inter-latin.woff2",
		"/vendor/fonts/vazirmatn-arabic.woff2", "/vendor/fonts/vazirmatn-latin.woff2":
		if allowed(w, r, http.MethodGet, http.MethodHead) {
			s.asset(w, r, strings.TrimPrefix(r.URL.Path, "/"))
		}
		return
	case "/api/login":
		if allowed(w, r, http.MethodPost) {
			s.login(w, r)
		}
		return
	case "/api/logout":
		if allowed(w, r, http.MethodPost) {
			if !sameOrigin(r) {
				fail(w, http.StatusForbidden, "cross_site_request")
				return
			}
			s.removeSession(sessionToken(r))
			makeCookie(w, r, "", 0)
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		}
		return
	}

	actor := s.currentActor(r)
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
		if actor == "" {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !safeMethod(r.Method) && !sameOrigin(r) {
			fail(w, http.StatusForbidden, "cross_site_request")
			return
		}
		if r.URL.Path == "/api/session" {
			if allowed(w, r, http.MethodGet, http.MethodHead) {
				writeJSON(w, http.StatusOK, map[string]string{"user": actor})
			}
			return
		}
		if s.config.API == nil {
			fail(w, http.StatusNotFound, "not_found")
			return
		}
		s.config.API.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, actor)))
		return
	}

	if !allowed(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	if actor == "" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if r.URL.Path == "/" || r.URL.Path == "/panel.html" {
		s.asset(w, r, "panel.html")
		return
	}
	s.asset(w, r, strings.TrimPrefix(r.URL.Path, "/"))
}
