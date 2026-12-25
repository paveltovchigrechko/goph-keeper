package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/paveltovchigrechko/goph-keeper/internal/crypto"
)

func TestHandlerRegisterSaltLoginFlow(t *testing.T) {
	svc, _ := newTestService(t)
	h := NewHandler(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	salt := bytes.Repeat([]byte{0x01}, crypto.SaltLength)
	secret := bytes.Repeat([]byte{0x02}, crypto.KeyLength)

	// Register returns 201 Created.
	body, _ := json.Marshal(RegisterRequest{
		Login:      "bob",
		AuthSecret: secret,
		KDFSalt:    salt,
	})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(body)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var regResp AuthResponse
	if err := json.NewDecoder(rec.Body).Decode(&regResp); err != nil {
		t.Fatalf("decode register response: %v", err)
	}

	if regResp.Token == "" || regResp.Login != "bob" {
		t.Fatalf("unexpected register response: %+v", regResp)
	}

	// Duplicate register returns 409 Conflict.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(body)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate register, got %d", rec.Code)
	}

	// Salt lookup returns 200 OK.
	saltBody, _ := json.Marshal(SaltRequest{Login: "bob"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/salt", bytes.NewReader(saltBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for salt, got %d", rec.Code)
	}

	var saltResp SaltResponse
	if err := json.NewDecoder(rec.Body).Decode(&saltResp); err != nil {
		t.Fatalf("decode salt response: %v", err)
	}
	if !bytes.Equal(saltResp.KDFSalt, salt) {
		t.Fatalf("salt mismatch: got %x, want %x", saltResp.KDFSalt, salt)
	}

	// Unknown user salt returns 404 Not Found.
	missingSaltBody, _ := json.Marshal(SaltRequest{Login: "nobody"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/salt", bytes.NewReader(missingSaltBody)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown user salt, got %d", rec.Code)
	}

	// Login returns 200 OK.
	loginBody, _ := json.Marshal(LoginRequest{Login: "bob", AuthSecret: secret})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for login, got %d", rec.Code)
	}

	// Wrong secret returns 401 Unauthorized.
	badLoginBody, _ := json.Marshal(LoginRequest{Login: "bob", AuthSecret: bytes.Repeat([]byte{0xff}, crypto.KeyLength)})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(badLoginBody)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong secret, got %d", rec.Code)
	}

	// Malformed JSON returns 400 Bad Request.
	for _, path := range []string{"/api/v1/auth/register", "/api/v1/auth/salt", "/api/v1/auth/login"} {
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString("{bad}")))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s expected 400 for malformed JSON, got %d", path, rec.Code)
		}
	}
}
