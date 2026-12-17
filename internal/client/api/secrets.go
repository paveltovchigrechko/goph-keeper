package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

// Secret is the wire representation of an encrypted secret record returned by the server.
type Secret struct {
	ID         string            `json:"id"`
	Type       domain.SecretType `json:"type"`
	Ciphertext []byte            `json:"ciphertext,omitempty"`
	Version    int64             `json:"version"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Deleted    bool              `json:"deleted"`
}

type createSecretRequest struct {
	Type       domain.SecretType `json:"type"`
	Ciphertext []byte            `json:"ciphertext"`
}

type updateSecretRequest struct {
	Type       domain.SecretType `json:"type"`
	Ciphertext []byte            `json:"ciphertext"`
	Version    int64             `json:"version"`
}

type listSecretsResponse struct {
	Secrets []Secret `json:"secrets"`
}

// CreateSecret uploads a new client-encrypted secret record and returbs the stored metadata.
func (c *Client) CreateSecret(ctx context.Context, secretType domain.SecretType, ciphertext []byte) (*Secret, error) {
	var out Secret
	req := createSecretRequest{Type: secretType, Ciphertext: ciphertext}

	if err := c.do(ctx, http.MethodPost, "/api/v1/secrets", req, &out); err != nil {
		return nil, err
	}

	return &out, nil
}

// ListSecrets returns all active secrets for the authorized user.
// If since is not nil, returns all records modified after since, including deletion marks.
func (c *Client) ListSecrets(ctx context.Context, since *time.Time) ([]Secret, error) {
	path := "/api/v1/secrets"
	if since != nil {
		q := url.Values{}
		q.Set("since", since.UTC().Format(time.RFC3339Nano))
		path += "?" + q.Encode()
	}

	var resp listSecretsResponse

	if err := c.do(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}

	return resp.Secrets, nil
}

// GetSecret retrieves a single active encrypted secret by ID.
func (c *Client) GetSecret(ctx context.Context, id string) (*Secret, error) {
	var out Secret
	path := "/api/v1/secrets/" + url.PathEscape(id)

	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}

	return &out, nil
}

// UpdateSecret replaces an existing secret's type and ciphertext if version matches the server-side version.
// Return an *APIError with status 409 on version conflict.
func (c *Client) UpdateSecret(ctx context.Context, id string, version int64, secretType domain.SecretType, ciphertext []byte) (*Secret, error) {
	var out Secret
	path := "/api/v1/secrets/" + url.PathEscape(id)
	req := updateSecretRequest{Type: secretType, Ciphertext: ciphertext, Version: version}

	if err := c.do(ctx, http.MethodPut, path, req, &out); err != nil {
		return nil, err
	}

	return &out, nil
}

// DeleteSecret deletes a secret if version matches the server-side current version.
// Returns an *APIError with status 409 on version conflict.
func (c *Client) DeleteSecret(ctx context.Context, id string, version int64) error {
	path := fmt.Sprintf("/api/v1/secrets/%s?version=%s", url.PathEscape(id), strconv.FormatInt(version, 10))
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}
