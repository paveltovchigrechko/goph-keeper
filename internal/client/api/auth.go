package api

import (
	"context"
	"errors"
	"net/http"
)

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

func (c *Client) Salt(ctx context.Context, login string) ([]byte, error) {
	var resp saltResponse

	if err := c.do(ctx, http.MethodPost, "/api/v1/auth/salt", saltRequest{Login: login}, &resp); err != nil {
		return nil, err
	}

	return resp.KDFSalt, nil
}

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
