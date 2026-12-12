package auth

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

// RegisterRequest is the JSON accepted by POST /api/v1/auth/register.
type RegisterRequest struct {
	Login      string `json:"login"`
	AuthSecret []byte `json:"auth_secret"`
	KDFSalt    []byte `json:"kdf_salt"`
}

// SaltRequest is the JSON accepted by POST /api/v1/auth/salt.
type SaltRequest struct {
	Login string `json:"login"`
}

// SaltResponse is the JSON returned by POST /api/v1/auth/salt.
type SaltResponse struct {
	KDFSalt []byte `json:"kdf_salt"`
}

// LoginRequest is the JSON accepted by POST /api/v1/auth/login.
type LoginRequest struct {
	Login      string `json:"login"`
	AuthSecret []byte `json:"auth_secret"`
}

// AuthResponse is the JSON return for successful registration or login.
type AuthResponse struct {
	Token  string `json:"token"`
	UserID string `json:"user_id"`
	Login  string `json:"login"`
}

// Handler holds HTTP endpoints for user registration, salt retrieval, and login.
type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/register", h.handleRegister)
	mux.HandleFunc("POST /api/v1/auth/salt", h.handleSalt)
	mux.HandleFunc("POST /api/v1/auth/login", h.handleLogin)
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest

	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	res, err := h.service.Register(r.Context(), req.Login, req.AuthSecret, req.KDFSalt)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, AuthResponse{
		Token:  res.Token,
		UserID: res.UserID,
		Login:  res.Login,
	})
}

func (h *Handler) handleSalt(w http.ResponseWriter, r *http.Request) {
	var req SaltRequest

	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	salt, err := h.service.GetSalt(r.Context(), req.Login)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, SaltResponse{KDFSalt: salt})
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest

	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	res, err := h.service.Login(r.Context(), req.Login, req.AuthSecret)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, AuthResponse{
		Token:  res.Token,
		UserID: res.UserID,
		Login:  res.Login,
	})
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrUnauthorized):
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
	case errors.Is(err, domain.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "not found")
	case errors.Is(err, domain.ErrAlreadyExists):
		writeJSONError(w, http.StatusConflict, "user already exists")
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
