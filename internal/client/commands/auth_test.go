package commands

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/config"
	"github.com/paveltovchigrechko/goph-keeper/internal/crypto"
)

const (
	testLogin    = "alice"
	testPassword = "correct horse battery staple"
	testSalt     = "0123456789abcdef"
)

// newServer starts an httptest server whose handler receives each request body.
func newServer(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, body []byte)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		handle(w, r, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// receiveBody waits for a body delivered by a server handler. Channels give the test a
// happens-before edge with the handler goroutine, keeping the race detector quiet.
func receiveBody(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	select {
	case body := <-ch:
		return body
	case <-time.After(5 * time.Second):
		t.Fatalf("server did not receive the expected request")
	}
	return nil
}

// authSecretFor derives the expected auth secret for password and salt.
func authSecretFor(t *testing.T, password string, salt []byte) []byte {
	t.Helper()
	keys, err := crypto.DeriveKeys(password, salt)
	if err != nil {
		t.Fatalf("DeriveKeys: %v", err)
	}
	defer keys.Zero()
	return append([]byte(nil), keys.AuthSecret...)
}

func TestRegisterSendsDerivedSecretsAndSavesSession(t *testing.T) {
	bodies := make(chan []byte, 1)
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.URL.Path != "/api/v1/auth/register" {
			http.NotFound(w, r)
			return
		}
		bodies <- body
		writeJSON(w, http.StatusCreated, map[string]string{"token": "tok-123", "user_id": "user-1", "login": testLogin})
	})

	h := newHarness(t, []string{testLogin}, []string{testPassword, testPassword})
	if err := h.run("register", "--server", srv.URL); err != nil {
		t.Fatalf("register failed: %v", err)
	}

	raw := receiveBody(t, bodies)
	if bytes.Contains(raw, []byte(testPassword)) {
		t.Fatalf("plaintext master password was sent to the server")
	}

	var sent struct {
		Login      string `json:"login"`
		AuthSecret []byte `json:"auth_secret"`
		KDFSalt    []byte `json:"kdf_salt"`
	}
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatalf("decode sent body: %v", err)
	}
	if sent.Login != testLogin || len(sent.KDFSalt) != crypto.SaltLength {
		t.Fatalf("unexpected register body: login=%q salt=%d", sent.Login, len(sent.KDFSalt))
	}
	if !bytes.Equal(sent.AuthSecret, authSecretFor(t, testPassword, sent.KDFSalt)) {
		t.Fatalf("auth_secret does not match the derivation from password and salt")
	}

	cfg := h.savedConfig(t)
	if cfg.Token != "tok-123" || cfg.UserID != "user-1" || cfg.Login != testLogin || cfg.ServerURL != srv.URL {
		t.Fatalf("unexpected saved config: %+v", cfg)
	}
	assertPrivateFile(t, h.configPath)
	if !strings.Contains(h.out.String(), "Registered and logged in as alice") {
		t.Fatalf("unexpected output: %q", h.out.String())
	}
}

func TestRegisterRejectsMismatchedPasswordsWithoutNetworkCall(t *testing.T) {
	var hits atomic.Int32
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		hits.Add(1)
		writeJSON(w, http.StatusCreated, map[string]string{"token": "x"})
	})

	h := newHarness(t, []string{testLogin}, []string{testPassword, "different-password"})
	err := h.run("register", "--server", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("expected mismatch error, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("server must not be contacted on mismatch")
	}
}

func TestRegisterRejectsInvalidLoginAndEmptyPassword(t *testing.T) {
	h := newHarness(t, []string{"a"}, nil)
	if err := h.run("register", "--server", "http://127.0.0.1:1"); err == nil {
		t.Fatalf("expected error for too-short login")
	}

	h = newHarness(t, []string{testLogin}, []string{""})
	if err := h.run("register", "--server", "http://127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty password error, got %v", err)
	}
}

func TestRegisterDuplicateLoginReportsConflict(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "already exists"})
	})
	h := newHarness(t, []string{testLogin}, []string{testPassword, testPassword})
	err := h.run("register", "--server", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "already taken") {
		t.Fatalf("expected duplicate login error, got %v", err)
	}
	if _, statErr := config.NewStore(h.configPath).Load(); statErr == nil {
		t.Fatalf("config must not be written on failed registration")
	}
}

func TestRegisterServerErrorIsWrapped(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
	})
	h := newHarness(t, []string{testLogin}, []string{testPassword, testPassword})
	err := h.run("register", "--server", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "register:") {
		t.Fatalf("expected wrapped register error, got %v", err)
	}
}

func TestLoginDerivesKeysFromServerSalt(t *testing.T) {
	salt := []byte(testSalt)
	bodies := make(chan []byte, 1)
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch r.URL.Path {
		case "/api/v1/auth/salt":
			writeJSON(w, http.StatusOK, map[string][]byte{"kdf_salt": salt})
		case "/api/v1/auth/login":
			bodies <- body
			writeJSON(w, http.StatusOK, map[string]string{"token": "tok-login", "user_id": "user-9", "login": testLogin})
		default:
			http.NotFound(w, r)
		}
	})

	h := newHarness(t, []string{testLogin}, []string{testPassword})
	if err := h.run("login", "--server", srv.URL); err != nil {
		t.Fatalf("login failed: %v", err)
	}

	var sent struct {
		AuthSecret []byte `json:"auth_secret"`
	}
	if err := json.Unmarshal(receiveBody(t, bodies), &sent); err != nil {
		t.Fatalf("decode login body: %v", err)
	}
	if !bytes.Equal(sent.AuthSecret, authSecretFor(t, testPassword, salt)) {
		t.Fatalf("login auth_secret does not match derivation from server salt")
	}

	cfg := h.savedConfig(t)
	if cfg.Token != "tok-login" || cfg.UserID != "user-9" || cfg.ServerURL != srv.URL {
		t.Fatalf("unexpected saved config: %+v", cfg)
	}
	assertPrivateFile(t, h.configPath)
	if !strings.Contains(h.out.String(), "Logged in as alice") {
		t.Fatalf("unexpected output: %q", h.out.String())
	}
}

func TestLoginInvalidCredentialsAreIndistinguishable(t *testing.T) {
	// Unknown login: the salt lookup returns 404.
	unknown := newServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	})
	h := newHarness(t, []string{"nobody"}, []string{testPassword})
	errUnknown := h.run("login", "--server", unknown.URL)

	// Wrong password: salt succeeds but the login is rejected with 401.
	wrong := newServer(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if r.URL.Path == "/api/v1/auth/salt" {
			writeJSON(w, http.StatusOK, map[string][]byte{"kdf_salt": []byte(testSalt)})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	})
	h2 := newHarness(t, []string{testLogin}, []string{"wrong-password"})
	errWrong := h2.run("login", "--server", wrong.URL)

	for _, err := range []error{errUnknown, errWrong} {
		if err == nil || err.Error() != "invalid login or master password" {
			t.Fatalf("expected generic credentials error, got %v", err)
		}
	}
}

func TestLoginSaltServerErrorIsWrapped(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "boom"})
	})
	h := newHarness(t, []string{testLogin}, []string{testPassword})
	err := h.run("login", "--server", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "fetch key salt") {
		t.Fatalf("expected wrapped salt error, got %v", err)
	}
}

func TestLoginWithMalformedServerSaltFailsAsInvalidCredentials(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		// A salt shorter than crypto.SaltLength cannot derive keys.
		writeJSON(w, http.StatusOK, map[string][]byte{"kdf_salt": []byte("short")})
	})
	h := newHarness(t, []string{testLogin}, []string{testPassword})
	if err := h.run("login", "--server", srv.URL); err == nil || err.Error() != "invalid login or master password" {
		t.Fatalf("expected generic credentials error, got %v", err)
	}
}

func TestLoginTokenErrorIsWrapped(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if r.URL.Path == "/api/v1/auth/salt" {
			writeJSON(w, http.StatusOK, map[string][]byte{"kdf_salt": []byte(testSalt)})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "boom"})
	})
	h := newHarness(t, []string{testLogin}, []string{testPassword})
	err := h.run("login", "--server", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "login:") {
		t.Fatalf("expected wrapped login error, got %v", err)
	}
}

func TestServerURLPrecedence(t *testing.T) {
	// The saved server is unreachable; the --server flag must win over it.
	live := newServer(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if r.URL.Path == "/api/v1/auth/salt" {
			writeJSON(w, http.StatusOK, map[string][]byte{"kdf_salt": []byte(testSalt)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"token": "tok", "user_id": "u", "login": testLogin})
	})

	h := newHarness(t, []string{testLogin}, []string{testPassword})
	if err := config.NewStore(h.configPath).Save(config.Config{ServerURL: "http://127.0.0.1:1"}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if err := h.run("login", "--server", live.URL); err != nil {
		t.Fatalf("flag should override saved server: %v", err)
	}
	if cfg := h.savedConfig(t); cfg.ServerURL != live.URL {
		t.Fatalf("expected saved server to be updated to flag value, got %q", cfg.ServerURL)
	}

	// Without the flag, the saved server is used.
	h2 := newHarness(t, []string{testLogin}, []string{testPassword})
	if err := config.NewStore(h2.configPath).Save(config.Config{ServerURL: live.URL}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if err := h2.run("login"); err != nil {
		t.Fatalf("saved server should be used when no flag is given: %v", err)
	}
}

func TestLoginWithInvalidServerURLFails(t *testing.T) {
	h := newHarness(t, []string{testLogin}, []string{testPassword})
	if err := h.run("login", "--server", "not-a-url"); err == nil {
		t.Fatalf("expected error for invalid server URL")
	}
}

func TestSaveSessionFailureIsReported(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if r.URL.Path == "/api/v1/auth/salt" {
			writeJSON(w, http.StatusOK, map[string][]byte{"kdf_salt": []byte(testSalt)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"token": "tok", "user_id": "u", "login": testLogin})
	})

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory write permissions are not enforced on Windows or for root")
	}

	h := newHarness(t, []string{testLogin}, []string{testPassword})
	// A read-only config directory lets the load see "not found" but makes the save fail.
	dir := filepath.Dir(h.configPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("setup: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	err := h.run("login", "--server", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "save session") {
		t.Fatalf("expected save session error, got %v", err)
	}
}

func TestRegisterRequiresServerReachability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	url := srv.URL
	srv.Close()

	h := newHarness(t, []string{testLogin}, []string{testPassword, testPassword})
	if err := h.run("register", "--server", url); err == nil {
		t.Fatalf("expected connection error")
	}
}
