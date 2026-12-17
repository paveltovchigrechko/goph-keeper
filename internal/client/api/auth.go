package api

import (
	"context"
	"errors"
	"net/http"
)

// AuthResult is the session returned by the server after successful registration or login.
type AuthResult struct {
	Token  string `json:"token"`
	UserID string `json:"user_id"`
	Login  string `json:"login"`
}

type registerRequest struct {
	Login      string `json:"login"`
	AuthSecret []byte `json:"auth_secret"`
	KDFSalt    []byte `json:"kdf_salt"`
}

type saltRequest struct {
	Login string `json:"login"`
}

type saltResponse struct {
	KDFSalt []byte `json:"kdf_salt"`
}

type loginRequest struct {
	Login      string `json:"login"`
	AuthSecret []byte `json:"auth_secret"`
}

// Salt fetches the per-user-KDF salt for deriving login keys.
// Returns an *APIError with status 404 if the login is unknown.
func (c *Client) Salt(ctx context.Context, login string) ([]byte, error) {
	var resp saltResponse

	if err := c.do(ctx, http.MethodPost, "/api/v1/auth/salt", saltRequest{Login: login}, &resp); err != nil {
		return nil, err
	}

	return resp.KDFSalt, nil
}

// Register creates a new account with the derived authSecret and kdfSalt, returning the new session.
func (c *Client) Register(ctx context.Context, login string, authSecret, kdfSalt []byte) (*AuthResult, error) {
	var res AuthResult
	req := registerRequest{Login: login, AuthSecret: authSecret, KDFSalt: kdfSalt}

	if err := c.do(ctx, http.MethodPost, "/api/v1/auth/register", req, &res); err != nil {
		return nil, err
	}

	if res.Token == "" {
		return nil, errors.New("server returned an empty access token")
	}

	return &res, nil
}

// Login authenticates with the derived authSecret, returning a new session.
func (c *Client) Login(ctx context.Context, login string, authSecret []byte) (*AuthResult, error) {
	var res AuthResult
	req := loginRequest{Login: login, AuthSecret: authSecret}

	if err := c.do(ctx, http.MethodPost, "/api/v1/auth/login", req, &res); err != nil {
		return nil, err
	}

	if res.Token == "" {
		return nil, errors.New("server returned an empty access token")
	}

	return &res, nil
}
