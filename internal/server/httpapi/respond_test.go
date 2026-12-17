package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

func TestWriteDomainErrorMapping(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "invalid input", err: domain.ErrInvalidInput, want: http.StatusBadRequest},
		{name: "wrapped invalid input", err: fmt.Errorf("ctx: %w", domain.ErrInvalidInput), want: http.StatusBadRequest},
		{name: "unauthorized", err: domain.ErrUnauthorized, want: http.StatusUnauthorized},
		{name: "not found", err: domain.ErrNotFound, want: http.StatusNotFound},
		{name: "already exists", err: domain.ErrAlreadyExists, want: http.StatusConflict},
		{name: "version conflict", err: domain.ErrConflict, want: http.StatusConflict},
		{name: "unknown error", err: errors.New("db exploded"), want: http.StatusInternalServerError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			WriteDomainError(rec, tc.err)
			if rec.Code != tc.want {
				t.Fatalf("expected %d, got %d", tc.want, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "db exploded") {
				t.Fatalf("internal error details must not leak to clients: %s", rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("expected JSON content type, got %q", ct)
			}
		})
	}
}

func TestDecodeJSONAndWriteDecodeError(t *testing.T) {
	type payload struct {
		Name string `json:"name"`
	}

	// Valid body decodes.
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"ok"}`))
	var p payload
	if err := DecodeJSON(httptest.NewRecorder(), req, &p, 1024); err != nil || p.Name != "ok" {
		t.Fatalf("DecodeJSON valid body: p=%+v err=%v", p, err)
	}

	// Malformed body wraps ErrInvalidInput and maps to 400.
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{bad"))
	err := DecodeJSON(httptest.NewRecorder(), req, &p, 1024)
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	rec := httptest.NewRecorder()
	WriteDecodeError(rec, err)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}

	// Oversized body maps to 413.
	// A valid JSON string prefix keeps the decoder reading until the size limit trips.
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`"`+strings.Repeat("a", 2048)+`"`))
	err = DecodeJSON(httptest.NewRecorder(), req, &p, 16)
	rec = httptest.NewRecorder()
	WriteDecodeError(rec, err)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d (err=%v)", rec.Code, err)
	}
}
