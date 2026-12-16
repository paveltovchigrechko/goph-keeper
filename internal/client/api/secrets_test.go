package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

func TestSecretAPICRUDAndSync(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/secrets":
			var req createSecretRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			writeJSON(w, http.StatusCreated, Secret{
				ID: "s-1", Type: req.Type, Ciphertext: req.Ciphertext, Version: 1, UpdatedAt: now,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/secrets":
			if r.URL.Query().Get("since") != "" {
				writeJSON(w, http.StatusOK, listSecretsResponse{
					Secrets: []Secret{{ID: "s-1", Type: domain.SecretTypeText, Version: 2, UpdatedAt: now, Deleted: true}},
				})
				return
			}
			writeJSON(w, http.StatusOK, listSecretsResponse{
				Secrets: []Secret{{ID: "s-1", Type: domain.SecretTypeText, Ciphertext: []byte("ct"), Version: 1, UpdatedAt: now}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/secrets/s-1":
			writeJSON(w, http.StatusOK, Secret{
				ID: "s-1", Type: domain.SecretTypeText, Ciphertext: []byte("ct"), Version: 1, UpdatedAt: now,
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/secrets/s-1":
			var req updateSecretRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Version != 1 {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "version conflict"})
				return
			}
			writeJSON(w, http.StatusOK, Secret{
				ID: "s-1", Type: domain.SecretTypeText, Ciphertext: req.Ciphertext, Version: 2, UpdatedAt: now,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/secrets/s-1":
			if r.URL.Query().Get("version") != "2" {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "version conflict"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})

	c, err := New(srv.URL, nil)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	c.SetToken("tok")
	ctx := context.Background()

	created, err := c.CreateSecret(ctx, domain.SecretTypeText, []byte("ct"))
	if err != nil || created.ID != "s-1" || created.Version != 1 {
		t.Fatalf("CreateSecret failed: %+v, err=%v", created, err)
	}

	list, err := c.ListSecrets(ctx, nil)
	if err != nil || len(list) != 1 || list[0].ID != "s-1" {
		t.Fatalf("ListSecrets failed: %+v, err=%v", list, err)
	}

	since := now.Add(-time.Minute)
	synced, err := c.ListSecrets(ctx, &since)
	if err != nil || len(synced) != 1 || !synced[0].Deleted {
		t.Fatalf("ListSecrets(since) failed: %+v, err=%v", synced, err)
	}

	got, err := c.GetSecret(ctx, "s-1")
	if err != nil || string(got.Ciphertext) != "ct" {
		t.Fatalf("GetSecret failed: %+v, err=%v", got, err)
	}

	updated, err := c.UpdateSecret(ctx, "s-1", 1, domain.SecretTypeText, []byte("ct1"))
	if err != nil || updated.Version != 2 {
		t.Fatalf("UpdateSecret failed: %+v, err=%v", updated, err)
	}

	if _, err := c.UpdateSecret(ctx, "s-1", 99, domain.SecretTypeText, []byte("stale")); !IsStatus(err, http.StatusConflict) {
		t.Fatalf("expected 409 on stale update, got %v", err)
	}

	if err := c.DeleteSecret(ctx, "s-1", 1); !IsStatus(err, http.StatusConflict) {
		t.Fatalf("expected 409 on stale delete, got %v", err)
	}

	if err := c.DeleteSecret(ctx, "s-1", 2); err != nil {
		t.Fatalf("DeleteSecret failed: %v", err)
	}
}
