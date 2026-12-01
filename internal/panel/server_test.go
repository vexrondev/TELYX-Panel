package panel

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

const (
	testOrigin   = "http://127.0.0.1:8080"
	testPassword = "local-fixture-password"
)

func testHandler(t *testing.T, api http.Handler) (http.Handler, string) {
	t.Helper()
	state := t.TempDir()
	if err := SetPassword(state, "admin", testPassword); err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		StateDir: state,
		Assets: fstest.MapFS{
			"login.html":   {Data: []byte("<h1>Login</h1>")},
			"panel.html":   {Data: []byte("<h1>TELYX</h1>")},
			"vendor/qr.js": {Data: []byte("const fixture = true;")},
		},
		API:        api,
		SessionTTL: func() time.Duration { return 7 * time.Minute },
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler, state
}

func doRequest(handler http.Handler, method, path, body string, headers map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, testOrigin+path, strings.NewReader(body))
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, request)
	return result
}

func logIn(t *testing.T, handler http.Handler) *http.Cookie {
	t.Helper()
	w := doRequest(handler, http.MethodPost, "/api/login",
		`{"username":"admin","password":"`+testPassword+`"}`,
		map[string]string{"Content-Type": "application/json", "Origin": testOrigin}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login returned %d: %s", w.Code, w.Body)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("want one session cookie, got %d", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != cookieName || !cookie.HttpOnly || cookie.Path != "/" ||
		cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 420 {
		t.Fatalf("unexpected cookie attributes: %+v", *cookie)
	}
	return cookie
}

func TestAuthenticationAndAssets(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := Actor(r.Context()); got != "admin" {
			t.Errorf("API actor = %q", got)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handler, _ := testHandler(t, api)

	for path, status := range map[string]int{
		"/": http.StatusFound, "/login": http.StatusOK, "/api/session": http.StatusUnauthorized,
		"/api/users": http.StatusUnauthorized, "/vendor/qr.js": http.StatusFound,
	} {
		w := doRequest(handler, http.MethodGet, path, "", nil, nil)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s returned %d and cache %q", path, w.Code, w.Header().Get("Cache-Control"))
		}
	}

	cookie := logIn(t, handler)
	for path, expected := range map[string]string{
		"/": "<h1>TELYX</h1>", "/panel.html": "<h1>TELYX</h1>",
		"/vendor/qr.js": "const fixture = true;", "/api/session": `"user":"admin"`,
	} {
		w := doRequest(handler, http.MethodGet, path, "", nil, cookie)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), expected) {
			t.Errorf("%s returned %d, body %s", path, w.Code, w.Body)
		}
	}
	if w := doRequest(handler, http.MethodGet, "/api/users", "", nil, cookie); w.Code != http.StatusNoContent {
		t.Errorf("protected API returned %d", w.Code)
	}
	if w := doRequest(handler, http.MethodGet, "/vendor/", "", nil, cookie); w.Code != http.StatusNotFound {
		t.Errorf("no directory listings, got %d", w.Code)
	}
}

func TestSameOriginMutationsAndLogout(t *testing.T) {
	called := 0
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	})
	handler, _ := testHandler(t, api)
	cookie := logIn(t, handler)
	for _, headers := range []map[string]string{
		nil, {"Origin": "http://example.test"}, {"Origin": "https://127.0.0.1:8080"},
		{"Origin": testOrigin, "Sec-Fetch-Site": "same-site"},
	} {
		w := doRequest(handler, http.MethodPatch, "/api/users/admin", "{}", headers, cookie)
		if w.Code != http.StatusForbidden {
			t.Errorf("mutating request with headers %v returned %d", headers, w.Code)
		}
	}
	if called != 0 {
		t.Errorf("API received %d denied requests", called)
	}
	headers := map[string]string{"Origin": testOrigin, "Sec-Fetch-Site": "same-origin"}
	if w := doRequest(handler, http.MethodPatch, "/api/users/admin", "{}", headers, cookie); w.Code != http.StatusNoContent {
		t.Errorf("allowed mutation returned %d", w.Code)
	}
	if w := doRequest(handler, http.MethodPost, "/api/logout", "", headers, cookie); w.Code != http.StatusOK {
		t.Errorf("logout returned %d", w.Code)
	}
	if w := doRequest(handler, http.MethodGet, "/api/session", "", nil, cookie); w.Code != http.StatusUnauthorized {
		t.Errorf("logged out token accepted with status %d", w.Code)
	}
}

func TestNativeFormAndCredentialRotation(t *testing.T) {
	handler, state := testHandler(t, nil)
	form := url.Values{"username": {"admin"}, "password": {"wrong-local-password"}}
	headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": testOrigin}
	w := doRequest(handler, http.MethodPost, "/api/login", form.Encode(), headers, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?error=invalid_credentials" {
		t.Fatalf("login error fallback = %d, %q", w.Code, w.Header().Get("Location"))
	}
	form.Set("password", testPassword)
	w = doRequest(handler, http.MethodPost, "/api/login", form.Encode(), headers, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/panel.html" {
		t.Fatalf("login fallback = %d, %q", w.Code, w.Header().Get("Location"))
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected session cookie for native form")
	}
	if err := SetPassword(state, "admin", "new-local-password"); err != nil {
		t.Fatal(err)
	}
	if w := doRequest(handler, http.MethodGet, "/api/session", "", nil, cookies[0]); w.Code != http.StatusUnauthorized {
		t.Errorf("old session survived password rotation, status %d", w.Code)
	}
}

func TestAuthFileConcurrentSetAndSafePermissions(t *testing.T) {
	state := t.TempDir()
	var wg sync.WaitGroup
	for _, username := range []string{"alice", "bob"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			if err := SetPassword(state, name, testPassword); err != nil {
				t.Error(err)
			}
		}(username)
	}
	wg.Wait()
	store := authStore{directory: state}
	auth, info, err := store.load()
	if err != nil || len(auth.Users) != 2 || info.Mode().Perm() != 0o600 {
		t.Fatalf("auth state = %+v, info %v, error %v", auth, info, err)
	}
	path := filepath.Join(state, authName)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.load(); err == nil {
		t.Fatal("authentication state with broad permissions was accepted")
	}
	old := filepath.Join(state, "old-auth")
	if err := os.Rename(path, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(old, path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.load(); err == nil {
		t.Fatal("authentication state symlink was followed")
	}
}
