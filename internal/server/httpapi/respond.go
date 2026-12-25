package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

// ErrorBody is the JSON payload returned for every failed API request.
type ErrorBody struct {
	Error string `json:"error"`
}

// WriteJSON serializes v as JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes an ErrorBody JSON response with the given HTTP status code and message.
func WriteError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, ErrorBody{Error: msg})
}

// WriteDomainError maps domain errors to HTTP status code.
func WriteDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		WriteError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrUnauthorized):
		WriteError(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, domain.ErrNotFound):
		WriteError(w, http.StatusNotFound, "not found")
	case errors.Is(err, domain.ErrAlreadyExists):
		WriteError(w, http.StatusConflict, "user already exists")
	case errors.Is(err, domain.ErrConflict):
		WriteError(w, http.StatusConflict, "version conflict: record was midified, refresh and retry")
	default:
		log.Printf("internal error: %v", err)
		WriteError(w, http.StatusInternalServerError, "internal server error")
	}
}

// DecodeJSON decodes the JSON request body into dst, rejecting bodies larger than maxBytes.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dest any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	if err := json.NewDecoder(r.Body).Decode(dest); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return err
		}

		return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}

	return nil
}

// WriteDecodeError writes the response for an error returned by DecodeJSON.
func WriteDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		WriteError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}

	WriteError(w, http.StatusBadRequest, "invalid request body")

}
