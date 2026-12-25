// Package api implements the HTTPS JSON client that the GophKeeper CLI uses to talk
// to the server. Wire types here intentionally mirror the server's JSON contract
// without importing server packages.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultTimeout   = 30 * time.Second
	maxResponseBytes = 16 << 20
)

// Client calls the GophKeeper server API. A bearer token set via SetToken method is sent with every request.
type Client struct {
	baseURL string
	http    *http.Client
	token   string
}

// APIError is returned when the server responds with a status code equal or greated than 400.
type APIError struct {
	StatusCode int
	Message    string
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("server responded with status %d", e.StatusCode)
	}

	return fmt.Sprintf("server responded with status %d: %s", e.StatusCode, e.Message)
}

// IsStatus reports whether err is an *APIError carrying the given HTTP status code.
func IsStatus(err error, code int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == code
}

// New constructs a Client for the server at baseURL (must be absolute HTTP or HTTPS URL).
// If httpClient is nil, an http.Client with 30-second timeout is used.
func New(baseURL string, httpClient *http.Client) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse server url: %w", err)
	}

	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("server url mnust be an absolute http or https URL, got %q", baseURL)
	}

	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultTimeout}
	}

	return &Client{baseURL: strings.TrimRight(u.String(), "/"), http: httpClient}, nil
}

// SetToken sets the bearer token uesd for subsequent requests.
func (c *Client) SetToken(token string) {
	c.token = token
}

// do performs a JSON request. reqBody and respBody may be nil. Responses with status
// equal or greater than 400 are returned as APIError.
func (c *Client) do(ctx context.Context, method, path string, reqBody, respBody any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}

		body = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)

	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	if req.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= http.StatusBadRequest {
		return &APIError{StatusCode: resp.StatusCode, Message: readErrorMessage(resp.Body)}
	}

	if resp.Body == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(respBody); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	return nil
}

// readErrorMessage extracts the "error" field of a server error body. It returns "" if the body is absent.
func readErrorMessage(r io.Reader) string {
	var body struct {
		Error string `json:"error"`
	}

	if err := json.NewDecoder(io.LimitReader(r, maxResponseBytes)).Decode(&body); err != nil {
		return ""
	}
	return body.Error
}
