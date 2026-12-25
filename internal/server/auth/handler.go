package auth

import (
	"net/http"

	"github.com/paveltovchigrechko/goph-keeper/internal/server/httpapi"
)

// authMaxBodyBytes limits the size of authentication request bodies (1 MiB).
const authMaxBodyBytes = 1 << 20

// RegisterRequest is the JSON body accepted by POST /api/v1/auth/register.
type RegisterRequest struct {
	Login      string `json:"login"`
	AuthSecret []byte `json:"auth_secret"`
	KDFSalt    []byte `json:"kdf_salt"`
}

// SaltRequest is the JSON body accepted by POST /api/v1/auth/salt.
type SaltRequest struct {
	Login string `json:"login"`
}

// SaltResponse is the JSON body returned by POST /api/v1/auth/salt.
type SaltResponse struct {
	KDFSalt []byte `json:"kdf_salt"`
}

// LoginRequest is the JSON body accepted by POST /api/v1/auth/login.
type LoginRequest struct {
	Login      string `json:"login"`
	AuthSecret []byte `json:"auth_secret"`
}

// AuthResponse is the JSON body returned upon successful registration or login.
type AuthResponse struct {
	Token  string `json:"token"`
	UserID string `json:"user_id"`
	Login  string `json:"login"`
}

// Handler exposes HTTP endpoints for user registration, salt retrieval, and login.
type Handler struct {
	service *Service
}

// NewHandler constructs an auth HTTP Handler.
func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

// RegisterRoutes mounts the authentication routes onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/register", h.handleRegister)
	mux.HandleFunc("POST /api/v1/auth/salt", h.handleSalt)
	mux.HandleFunc("POST /api/v1/auth/login", h.handleLogin)
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := httpapi.DecodeJSON(w, r, &req, authMaxBodyBytes); err != nil {
		httpapi.WriteDecodeError(w, err)
		return
	}

	res, err := h.service.Register(r.Context(), req.Login, req.AuthSecret, req.KDFSalt)
	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	httpapi.WriteJSON(w, http.StatusCreated, AuthResponse{
		Token:  res.Token,
		UserID: res.UserID,
		Login:  res.Login,
	})
}

func (h *Handler) handleSalt(w http.ResponseWriter, r *http.Request) {
	var req SaltRequest
	if err := httpapi.DecodeJSON(w, r, &req, authMaxBodyBytes); err != nil {
		httpapi.WriteDecodeError(w, err)
		return
	}

	salt, err := h.service.GetSalt(r.Context(), req.Login)
	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	httpapi.WriteJSON(w, http.StatusOK, SaltResponse{KDFSalt: salt})
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := httpapi.DecodeJSON(w, r, &req, authMaxBodyBytes); err != nil {
		httpapi.WriteDecodeError(w, err)
		return
	}

	res, err := h.service.Login(r.Context(), req.Login, req.AuthSecret)
	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	httpapi.WriteJSON(w, http.StatusOK, AuthResponse{
		Token:  res.Token,
		UserID: res.UserID,
		Login:  res.Login,
	})
}
