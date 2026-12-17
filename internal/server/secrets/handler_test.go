package secrets

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/server/auth"
)

const testJWTSecret = "secrets-handler-test-key-32bytes!"

func newTestRouter(t *testing.T) (http.Handler, *auth.TokenManager) {
	t.Helper()
	tm, err := auth.NewTokenManager([]byte(testJWTSecret), time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}
	mux := http.NewServeMux()
	NewHandler(NewService(newFakeRepo())).RegisterRoutes(mux, auth.Middleware(tm))
	return mux, tm
}

func tokenFor(t *testing.T, tm *auth.TokenManager, userID string) string {
	t.Helper()
	tok, err := tm.Generate(userID)
	if err != nil {
		t.Fatalf("Generate token failed: %v", err)
	}
	return tok
}

func jsonBody(t *testing.T, v any) io.Reader {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal body failed: %v", err)
	}
	return bytes.NewReader(raw)
}

func doRequest(h http.Handler, method, path, token string, body io.Reader) *httptest.ResponseRecorder {
	if body == nil {
		body = http.NoBody
	}
	req := httptest.NewRequest(method, path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeSecret(t *testing.T, rec *httptest.ResponseRecorder) SecretResponse {
	t.Helper()
	var resp SecretResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode secret response: %v (body=%s)", err, rec.Body.String())
	}
	return resp
}

func decodeList(t *testing.T, rec *httptest.ResponseRecorder) ListResponse {
	t.Helper()
	var resp ListResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode list response: %v (body=%s)", err, rec.Body.String())
	}
	return resp
}

func expectStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("expected status %d, got %d (body=%s)", want, rec.Code, rec.Body.String())
	}
}

func TestSecretsHTTPLifecycleAndIsolation(t *testing.T) {
	h, tm := newTestRouter(t)
	alice := tokenFor(t, tm, "user-alice")
	bob := tokenFor(t, tm, "user-bob")

	// Create.
	rec := doRequest(h, http.MethodPost, "/api/v1/secrets", alice,
		jsonBody(t, CreateRequest{Type: "credentials", Ciphertext: []byte("ct-v1")}))
	expectStatus(t, rec, http.StatusCreated)
	created := decodeSecret(t, rec)
	if created.ID == "" || created.Version != 1 || created.Type != "credentials" {
		t.Fatalf("unexpected created secret: %+v", created)
	}
	path := "/api/v1/secrets/" + created.ID

	// List shows the secret with ciphertext.
	rec = doRequest(h, http.MethodGet, "/api/v1/secrets", alice, nil)
	expectStatus(t, rec, http.StatusOK)
	list := decodeList(t, rec)
	if len(list.Secrets) != 1 || string(list.Secrets[0].Ciphertext) != "ct-v1" {
		t.Fatalf("unexpected list: %+v", list)
	}

	// Get own secret succeeds; another user gets 404.
	expectStatus(t, doRequest(h, http.MethodGet, path, alice, nil), http.StatusOK)
	expectStatus(t, doRequest(h, http.MethodGet, path, bob, nil), http.StatusNotFound)

	// Update with the current version succeeds and bumps the version.
	rec = doRequest(h, http.MethodPut, path, alice,
		jsonBody(t, UpdateRequest{Type: "credentials", Ciphertext: []byte("ct-v2"), Version: 1}))
	expectStatus(t, rec, http.StatusOK)
	if updated := decodeSecret(t, rec); updated.Version != 2 || string(updated.Ciphertext) != "ct-v2" {
		t.Fatalf("unexpected updated secret: %+v", updated)
	}

	// Stale update conflicts; another user's update is not found.
	expectStatus(t, doRequest(h, http.MethodPut, path, alice,
		jsonBody(t, UpdateRequest{Type: "credentials", Ciphertext: []byte("stale"), Version: 1})), http.StatusConflict)
	expectStatus(t, doRequest(h, http.MethodPut, path, bob,
		jsonBody(t, UpdateRequest{Type: "credentials", Ciphertext: []byte("x"), Version: 2})), http.StatusNotFound)

	// Delete requires a version; stale version conflicts; correct version returns 204.
	expectStatus(t, doRequest(h, http.MethodDelete, path, alice, nil), http.StatusBadRequest)
	expectStatus(t, doRequest(h, http.MethodDelete, path+"?version=1", alice, nil), http.StatusConflict)
	expectStatus(t, doRequest(h, http.MethodDelete, path+"?version=2", alice, nil), http.StatusNoContent)

	// Deleted secret is gone from Get and from the active list.
	expectStatus(t, doRequest(h, http.MethodGet, path, alice, nil), http.StatusNotFound)
	if list := decodeList(t, doRequest(h, http.MethodGet, "/api/v1/secrets", alice, nil)); len(list.Secrets) != 0 {
		t.Fatalf("expected empty active list, got %+v", list)
	}

	// Sync from the epoch returns the tombstone without ciphertext.
	since := time.Unix(0, 0).UTC().Format(time.RFC3339Nano)
	rec = doRequest(h, http.MethodGet, "/api/v1/secrets?since="+since, alice, nil)
	expectStatus(t, rec, http.StatusOK)
	synced := decodeList(t, rec)
	if len(synced.Secrets) != 1 || !synced.Secrets[0].Deleted || synced.Secrets[0].Ciphertext != nil {
		t.Fatalf("unexpected sync payload: %+v", synced)
	}

	// Unauthenticated requests are rejected by the middleware.
	expectStatus(t, doRequest(h, http.MethodGet, "/api/v1/secrets", "", nil), http.StatusUnauthorized)
}

func TestSecretsHTTPErrorCases(t *testing.T) {
	h, tm := newTestRouter(t)
	alice := tokenFor(t, tm, "user-alice")

	tests := []struct {
		name   string
		method string
		path   string
		body   io.Reader
		want   int
	}{
		{
			name:   "invalid secret type",
			method: http.MethodPost,
			path:   "/api/v1/secrets",
			body:   strings.NewReader(`{"type":"otp","ciphertext":"Y3Q="}`),
			want:   http.StatusBadRequest,
		},
		{
			name:   "malformed json",
			method: http.MethodPost,
			path:   "/api/v1/secrets",
			body:   strings.NewReader("{bad"),
			want:   http.StatusBadRequest,
		},
		{
			name:   "body too large",
			method: http.MethodPost,
			path:   "/api/v1/secrets",
			// A valid JSON string prefix keeps the decoder reading until the size limit trips.
			body: strings.NewReader(`"` + strings.Repeat("a", MaxRequestBytes+1) + `"`),
			want: http.StatusRequestEntityTooLarge,
		},
		{
			name:   "invalid id on get",
			method: http.MethodGet,
			path:   "/api/v1/secrets/not-a-uuid",
			want:   http.StatusBadRequest,
		},
		{
			name:   "invalid since timestamp",
			method: http.MethodGet,
			path:   "/api/v1/secrets?since=yesterday",
			want:   http.StatusBadRequest,
		},
		{
			name:   "non-integer delete version",
			method: http.MethodDelete,
			path:   "/api/v1/secrets/00000000-0000-4000-8000-000000000001?version=abc",
			want:   http.StatusBadRequest,
		},
		{
			name:   "zero delete version",
			method: http.MethodDelete,
			path:   "/api/v1/secrets/00000000-0000-4000-8000-000000000001?version=0",
			want:   http.StatusBadRequest,
		},
		{
			name:   "update malformed json",
			method: http.MethodPut,
			path:   "/api/v1/secrets/00000000-0000-4000-8000-000000000001",
			body:   strings.NewReader("{bad"),
			want:   http.StatusBadRequest,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := doRequest(h, tc.method, tc.path, alice, tc.body)
			expectStatus(t, rec, tc.want)
		})
	}
}
