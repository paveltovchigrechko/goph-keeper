package secrets

import (
	"net/http"
	"strconv"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
	"github.com/paveltovchigrechko/goph-keeper/internal/server/auth"
	"github.com/paveltovchigrechko/goph-keeper/internal/server/httpapi"
)

const MaxRequestBytes = MaxCiphertextBytes + 1<<20

type CreateRequest struct {
	Type       string `json:"type"`
	Ciphertext []byte `json:"ciphertext"`
}

type UpdateRequest struct {
	Type       string `json:"type"`
	Ciphertext []byte `json:"ciphertext"`
	Version    int64  `json:"version"`
}

type SecretResponse struct {
	ID         string            `json:"id"`
	Type       domain.SecretType `json:"type"`
	Ciphertext []byte            `json:"ciphertext"`
	Version    int64             `json:"version"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Deleted    bool              `json:"deleted"`
}

type ListResponse struct {
	Secrets []SecretResponse `json:"secrets"`
}

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{
		service: service,
	}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	mux.Handle("POST /api/v1/secrets", protect(http.HandlerFunc(h.handleCreate)))
	mux.Handle("GET /api/v1/secrets", protect(http.HandlerFunc(h.handleList)))
	mux.Handle("GET /api/v1/secrets/{id}", protect(http.HandlerFunc(h.handleGet)))
	mux.Handle("PUT /api/v1/secrets/{id}", protect(http.HandlerFunc(h.handleUpdate)))
	mux.Handle("DELETE /api/v1/secrets/{id}", protect(http.HandlerFunc(h.handleDelete)))
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := ownerFromRequest(w, r)
	if !ok {
		return
	}

	var req CreateRequest
	if err := httpapi.DecodeJSON(w, r, &req, MaxRequestBytes); err != nil {
		httpapi.WriteDecodeError(w, err)
		return
	}

	secretType, err := domain.ParseSecretType(req.Type)
	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	rec, err := h.service.Create(r.Context(), ownerID, secretType, req.Ciphertext)
	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	httpapi.WriteJSON(w, http.StatusCreated, toResponse(rec))
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := ownerFromRequest(w, r)
	if !ok {
		return
	}

	var (
		recs []*domain.SecretRecord
		err  error
	)

	if raw := r.URL.Query().Get("since"); raw != "" {
		since, parseErr := time.Parse(time.RFC3339Nano, raw)
		if parseErr != nil {
			httpapi.WriteError(w, http.StatusBadRequest, "since must be an RFC3339 timestamp")
			return
		}
		recs, err = h.service.ListUpdatedSince(r.Context(), ownerID, since)
	} else {
		recs, err = h.service.List(r.Context(), ownerID)
	}

	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	resp := ListResponse{Secrets: make([]SecretResponse, 0, len(recs))}
	for _, rec := range recs {
		resp.Secrets = append(resp.Secrets, toResponse(rec))
	}

	httpapi.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleGet(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := ownerFromRequest(w, r)
	if !ok {
		return
	}

	rec, err := h.service.Get(r.Context(), ownerID, r.PathValue("id"))
	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	httpapi.WriteJSON(w, http.StatusOK, rec)
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := ownerFromRequest(w, r)
	if !ok {
		return
	}

	var req UpdateRequest
	if err := httpapi.DecodeJSON(w, r, &req, MaxRequestBytes); err != nil {
		httpapi.WriteDecodeError(w, err)
		return
	}

	secretType, err := domain.ParseSecretType(req.Type)
	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	rec, err := h.service.Update(r.Context(), ownerID, r.PathValue("id"), req.Version, secretType, req.Ciphertext)
	if err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	httpapi.WriteJSON(w, http.StatusOK, toResponse(rec))
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := ownerFromRequest(w, r)
	if !ok {
		return
	}

	version, err := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
	if err != nil {
		httpapi.WriteError(w, http.StatusBadRequest, "version query parameter must be an integer")
		return
	}

	if err := h.service.Delete(r.Context(), ownerID, r.PathValue("id"), version); err != nil {
		httpapi.WriteDomainError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func ownerFromRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	ownerID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		httpapi.WriteDomainError(w, domain.ErrUnauthorized)
		return "", false
	}

	return ownerID, true
}

func toResponse(rec *domain.SecretRecord) SecretResponse {
	return SecretResponse{
		ID:         rec.ID,
		Type:       rec.Type,
		Ciphertext: rec.CipherText,
		Version:    rec.Version,
		UpdatedAt:  rec.UpdatedAt,
		Deleted:    rec.Deleted,
	}
}
