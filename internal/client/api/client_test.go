package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func TestNewValidateURL(t *testing.T) {
	valid := []string{"http://localhost:8080", "https://example.com", "https://example.com/prefix"}

	for _, raw := range valid {
		if _, err := New(raw, nil); err != nil {
			t.Fatalf("New(%q) unexpected error: %v", raw, err)
		}
	}

	invalid := []string{"", "localhost:8443", "ftp://example.com", "https://", "://bad"}
	for _, raw := range invalid {
		if _, err := New(raw, nil); err == nil {
			t.Fatalf("New(%q) expected error", raw)
		}
	}
}

func TestSaltSuccessAndNotFound(t *testing.T) {
	salt := []byte("0123456789abcdef")
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/auth/salt" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}

		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)

		if body["login"] == "missing" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}

		writeJSON(w, http.StatusOK, map[string][]byte{"kdf_salt": salt})
	})

	c, _ := New(srv.URL, nil)
	got, err := c.Salt(context.Background(), "alice")
	if err != nil || string(got) != string(salt) {
		t.Fatalf("Salt failed: got=%q, err=%v", got, err)
	}

	_, err = c.Salt(context.Background(), "missing")
	if !IsStatus(err, http.StatusNotFound) {
		t.Fatalf("expected 4044 APIError, got %v", err)
	}

	if !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected server message in error, got %v", err)
	}
}

func TestRegisterSendsBodyAndReturnsSession(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any

		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}

		if body["login"] != "alice" {
			t.Errorf("unexpected login:%v", body["login"])
		}

		writeJSON(w, http.StatusCreated, AuthResult{Token: "tok", UserID: "u1", Login: "alice"})
	})

	c, _ := New(srv.URL, nil)
	res, err := c.Register(context.Background(), "alice", []byte("auth"), []byte("salt"))
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	if res.Token != "tok" || res.UserID != "u1" || res.Login != "alice" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestLoginRejectsEmptyToken(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, AuthResult{UserID: "u1"})
	})

	c, _ := New(srv.URL, nil)

	if _, err := c.Login(context.Background(), "alice", []byte("auth")); err == nil {
		t.Fatalf("expected error for empty token")
	}
}

func TestRegisterRejectsEmptyToken(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, AuthResult{UserID: "u1"})
	})

	c, _ := New(srv.URL, nil)

	if _, err := c.Register(context.Background(), "alice", []byte("auth"), []byte("salt")); err == nil {
		t.Fatalf("expected error for empty token")
	}
}

func TestLoginUnauthorizedMapsToAPIError(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	})

	c, _ := New(srv.URL, nil)
	_, err := c.Login(context.Background(), "alice", []byte("auth"))
	if !IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("expected 401, got %v", err)
	}
}

func TestDoSendsBearerTokenAndHandlesNoContent(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer session-token" {
			t.Errorf("unexpected Authorization header: %q", got)
		}

		w.WriteHeader(http.StatusNoContent)
	})

	c, _ := New(srv.URL, nil)
	c.SetToken("session-token")

	if err := c.do(context.Background(), http.MethodDelete, "/api/v1/secrets/x", nil, nil); err != nil {
		t.Fatalf("do with 204 failed: %v", err)
	}
}

func TestDoWithoutTokenOmitsAuthorization(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("expected no Authorization header, got %q", got)
		}

		writeJSON(w, http.StatusOK, map[string]string{"ok": "yes"})
	})

	c, _ := New(srv.URL, nil)

	var out map[string]string
	if err := c.do(context.Background(), http.MethodGet, "/", nil, &out); err != nil {
		t.Fatalf("do failed: %v", err)
	}

	if out["ok"] != "yes" {
		t.Fatalf("unexpected bady: %v", out)
	}
}

func TestDoErrorWithNonJSONBody(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "<html>gateway</html>")
	})

	c, _ := New(srv.URL, nil)
	err := c.do(context.Background(), http.MethodGet, "/", nil, nil)
	if !IsStatus(err, http.StatusBadGateway) {
		t.Fatalf("expected 502 APIError, got %v", err)
	}

	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Message != "" {
		t.Fatalf("non-JSON error body must yield an empty message, got %+v", apiErr)
	}
}

func TestDoDecodeFailure(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "not json")
	})

	c, _ := New(srv.URL, nil)

	var out map[string]string
	if err := c.do(context.Background(), http.MethodGet, "/", nil, &out); err == nil {
		t.Fatalf("expected decode error")
	}
}

func TestDoUnreachableServerAndCanceledContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	url := srv.URL
	srv.Close()

	c, _ := New(url, &http.Client{Timeout: time.Second})
	if err := c.do(context.Background(), http.MethodGet, "/", nil, nil); err == nil {
		t.Fatalf("expected connection error")
	}

	live := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{})
	})

	c2, _ := New(live.URL, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := c2.do(ctx, http.MethodGet, "/", nil, nil); err == nil {
		t.Fatalf("expected error for canceled context")
	}
}

func TestDoEncodeFailure(t *testing.T) {
	c, _ := New("http://127.0.0.1:1", nil)
	// Channels cannot be JSON-encoded.
	if err := c.do(context.Background(), http.MethodGet, "/", make(chan int), nil); err == nil {
		t.Fatalf("expected encode error")
	}
}

func TestDoBuildRequestFailure(t *testing.T) {
	c, _ := New("http://127.0.0.1:1", nil)
	// A control cheracter in the path makes http.Request fail.
	if err := c.do(context.Background(), http.MethodGet, "/\x7f\n", nil, nil); err == nil {
		t.Fatalf("expected request build error")
	}
}

func TestAPIErrorMessage(t *testing.T) {
	withMsg := &APIError{StatusCode: 409, Message: "conflict"}

	if withMsg.Error() != "server responded with status 409: conflict" {
		t.Fatalf("unexpected message: %s", withMsg.Error())
	}

	noMsg := &APIError{StatusCode: 500}
	if noMsg.Error() != "server responded with status 500" {
		t.Fatalf("unexpectred message: %s", noMsg.Error())
	}

	if IsStatus(nil, 500) {
		t.Fatalf("nil error must not match a status")
	}
}
