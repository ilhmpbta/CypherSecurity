package handlers

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/ilhmpbta/CypherSecurity/internal/httpapi/middleware"
	"github.com/ilhmpbta/CypherSecurity/internal/messages"
	"github.com/ilhmpbta/CypherSecurity/internal/repository"
)

type MessagesHandler struct {
	messageSvc MessageService
	sharingSvc SharingService
	userRepo   repository.UserRepo
}

func NewMessagesHandler(messageSvc MessageService, sharingSvc SharingService, userRepo repository.UserRepo) *MessagesHandler {
	return &MessagesHandler{messageSvc: messageSvc, sharingSvc: sharingSvc, userRepo: userRepo}
}

type sendMessagePayload struct {
	RecipientUsername string      `json:"recipient_username"`
	Subject           string      `json:"subject"`
	Body              string      `json:"body"`
	AttachFileIDs     []uuid.UUID `json:"attach_file_ids"`
}

func (h *MessagesHandler) Send(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	keysSess, _ := middleware.KeysSessionFromContext(r.Context())
	if len(keysSess.WrapKey) == 0 {
		respondError(w, http.StatusUnauthorized, "reauth_required")
		return
	}

	var payload sendMessagePayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		respondError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	recipient, err := h.userRepo.GetByUsername(r.Context(), payload.RecipientUsername)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			respondError(w, http.StatusNotFound, "recipient_not_found")
		} else {
			respondError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}

	msg, err := h.messageSvc.Send(r.Context(), user.ID, keysSess, recipient.ID, payload.Subject, payload.Body)
	if err != nil {
		switch {
		case errors.Is(err, messages.ErrSessionLocked):
			respondError(w, http.StatusUnauthorized, "reauth_required")
		case errors.Is(err, messages.ErrForbidden):
			respondError(w, http.StatusForbidden, "forbidden")
		default:
			respondError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}

	// Create share invitations for attached files.
	for _, fileID := range payload.AttachFileIDs {
		if _, inviteErr := h.sharingSvc.Invite(r.Context(), user.ID, fileID, recipient.ID, ""); inviteErr != nil {
			slog.Error("share invitation failed", "file_id", fileID, "recipient_id", recipient.ID, "err", inviteErr)
		}
	}

	respondJSON(w, http.StatusCreated, msg)
}

func (h *MessagesHandler) ListInbox(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	keysSess, _ := middleware.KeysSessionFromContext(r.Context())

	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}

	list, err := h.messageSvc.ListInbox(r.Context(), user.ID, keysSess, limit)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if list == nil {
		list = []messages.Message{}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"messages": list,
	})
}

func (h *MessagesHandler) ListSent(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	keysSess, _ := middleware.KeysSessionFromContext(r.Context())

	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}

	list, err := h.messageSvc.ListSent(r.Context(), user.ID, keysSess, limit)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if list == nil {
		list = []messages.Message{}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"messages": list,
	})
}

func (h *MessagesHandler) MarkRead(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	idStr := r.PathValue("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found")
		return
	}

	if err := h.messageSvc.MarkRead(r.Context(), id, user.ID); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			respondError(w, http.StatusNotFound, "not_found")
		} else {
			respondError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *MessagesHandler) SoftDelete(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	idStr := r.PathValue("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found")
		return
	}

	if err := h.messageSvc.SoftDelete(r.Context(), id, user.ID); err != nil {
		if errors.Is(err, messages.ErrForbidden) {
			respondError(w, http.StatusForbidden, "forbidden")
		} else {
			respondError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
