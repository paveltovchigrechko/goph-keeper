package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/server/auth"
	"github.com/paveltovchigrechko/goph-keeper/internal/server/secrets"
)

func TestSecretsRoutesRequireAuthentication(t *testing.T) {
	tm, err := auth.NewTokenManager([]byte("router-test-secret-key-32-bytes!"), time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager failed: %v", err)
	}

	// The service has no repository; a request with without a token must never reach it.
	router := NewRouter(nil, secrets.NewHandler(secrets.NewService(nil)), auth.Middleware(tm))

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/secrets", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated secrets request, got %v", err)
	}
}
