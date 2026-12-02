package handlers

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/ilhmpbta/CypherSecurity/internal/files"
	"github.com/ilhmpbta/CypherSecurity/internal/httpapi/middleware"
	"github.com/ilhmpbta/CypherSecurity/internal/keys"
	"github.com/ilhmpbta/CypherSecurity/internal/repository"
	"github.com/ilhmpbta/CypherSecurity/internal/sharing"
)

type FilesHandler struct {
	fileSvc   FileService
	maxMemory int64
}

// NewFilesHandler creates a handler. maxMemory is passed to ParseMultipartForm
// and controls how many bytes of the multipart body are buffered in RAM before
// spilling to temp files; it does NOT cap the total upload size — that is
// enforced upstream by middleware.MaxBodyBytes using Config.MaxUploadBytes.
func NewFilesHandler(fileSvc FileService, maxMemory int64) *FilesHandler {
	if maxMemory <= 0 {
		maxMemory = 4 << 20 // 4 MiB default; independent of MaxUploadBytes
	}
	return &FilesHandler{fileSvc: fileSvc, maxMemory: maxMemory}
}

func (h *FilesHandler) Upload(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(h.maxMemory); err != nil {
		if middleware.CheckMaxBytesError(w, err) {
			return
		}
		respondError(w, http.StatusBadRequest, "invalid multipart request")
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		respondError(w, http.StatusBadRequest, "missing file field")
		return
	}
	defer func() {
		_ = file.Close()
	}()

	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	contentType := header.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	savedFile, err := h.fileSvc.Upload(r.Context(), user.ID, file, contentType, header.Filename)
	if err != nil {
		switch {
		case errors.Is(err, files.ErrInvalidContentType):
			respondError(w, http.StatusBadRequest, "unsupported or mismatched file type")
		case isMaxBytesError(err):
			respondError(w, http.StatusRequestEntityTooLarge, "file exceeds size limit")
		default:
			respondError(w, http.StatusInternalServerError, "upload failed")
		}
		return
	}

	respondJSON(w, http.StatusCreated, map[string]any{
		"id":             savedFile.ID,
		"original_name":  savedFile.OriginalName,
		"content_type":   savedFile.ContentType,
		"plaintext_size": savedFile.PlaintextSize,
		"created_at":     savedFile.CreatedAt,
	})
}

func isMaxBytesError(err error) bool {
	var maxBytesErr *http.MaxBytesError
	return errors.As(err, &maxBytesErr)
}

func (h *FilesHandler) List(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	filesList, err := h.fileSvc.List(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "list failed")
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"files": filesList,
	})
}

func (h *FilesHandler) ListSharedWithMe(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	filesList, err := h.fileSvc.ListSharedWithMe(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "list failed")
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"files": filesList,
	})
}

func (h *FilesHandler) Get(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	idStr := r.PathValue("id")
	fileID, err := uuid.Parse(idStr)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found")
		return
	}

	lf, err := h.fileSvc.Get(r.Context(), fileID, user.ID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			respondError(w, http.StatusNotFound, "not_found")
		} else {
			respondError(w, http.StatusInternalServerError, "get failed")
		}
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"id":                     lf.ID,
		"original_name":          lf.OriginalName,
		"content_type":           lf.ContentType,
		"plaintext_size":         lf.PlaintextSize,
		"created_at":             lf.CreatedAt,
		"pending_requests_count": lf.PendingRequestsCount,
	})
}

func (h *FilesHandler) Download(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	idStr := r.PathValue("id")
	fileID, err := uuid.Parse(idStr)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found")
		return
	}

	keysSess, _ := middleware.KeysSessionFromContext(r.Context())

	reader, fileMeta, err := h.fileSvc.Download(r.Context(), fileID, user.ID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			sharedReader, sharedMeta, sharedErr := h.fileSvc.OpenShared(r.Context(), fileID, keysSess)
			if sharedErr != nil {
				switch {
				case errors.Is(sharedErr, keys.ErrSessionLocked):
					respondError(w, http.StatusUnauthorized, "reauth_required")
				case errors.Is(sharedErr, files.ErrForbidden) || errors.Is(sharedErr, sharing.ErrForbidden):
					respondError(w, http.StatusForbidden, "forbidden")
				case errors.Is(sharedErr, repository.ErrNotFound):
					respondError(w, http.StatusNotFound, "not_found")
				default:
					respondError(w, http.StatusInternalServerError, "download failed")
				}
				return
			}
			reader = sharedReader
			fileMeta = sharedMeta
		} else {
			respondError(w, http.StatusInternalServerError, "download failed")
			return
		}
	}

	if reader == nil {
		respondError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer func() {
		_ = reader.Close()
	}()

	// Sanitize filename for Content-Disposition
	filename := fileMeta.OriginalName
	filename = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 32 || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, filename)
	if filename == "" {
		filename = "download"
	}

	w.Header().Set("Content-Type", fileMeta.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if fileMeta.PlaintextSize > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(fileMeta.PlaintextSize, 10))
	}
	w.WriteHeader(http.StatusOK)

	_, _ = io.Copy(w, reader)
}

func (h *FilesHandler) Delete(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	idStr := r.PathValue("id")
	fileID, err := uuid.Parse(idStr)
	if err != nil {
		respondError(w, http.StatusNotFound, "not found")
		return
	}

	err = h.fileSvc.Delete(r.Context(), fileID, user.ID)
	switch {
	case errors.Is(err, repository.ErrNotFound):
		respondError(w, http.StatusNotFound, "not found")
		return
	case err != nil:
		respondError(w, http.StatusInternalServerError, "delete failed")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *FilesHandler) Sign(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	keysSess, ok := middleware.KeysSessionFromContext(r.Context())
	if !ok || len(keysSess.WrapKey) == 0 {
		respondError(w, http.StatusUnauthorized, "reauth_required")
		return
	}

	idStr := r.PathValue("id")
	fileID, err := uuid.Parse(idStr)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found")
		return
	}

	results, file, err := h.fileSvc.Sign(r.Context(), fileID, keysSess)
	switch {
	case errors.Is(err, keys.ErrSessionLocked):
		respondError(w, http.StatusUnauthorized, "reauth_required")
		return
	case errors.Is(err, repository.ErrNotFound):
		respondError(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, files.ErrInvalidContentType):
		respondError(w, http.StatusBadRequest, "invalid_content_type")
		return
	case err != nil:
		slog.Error("sign failed", "err", err, "file_id", fileID, "user_id", user.ID)
		respondError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	projected := make([]map[string]any, len(results))
	for i, res := range results {
		var certSub any
		var certExp any
		if res.Certificate != nil {
			certSub = res.Certificate.Subject.String()
			certExp = res.Certificate.NotAfter
		}
		projected[i] = map[string]any{
			"valid":                  res.Valid,
			"signer_id":              res.SignerID,
			"signed_at":              res.SignedAt,
			"reason":                 res.Reason,
			"certificate_subject":    certSub,
			"certificate_expires_at": certExp,
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"id":             file.ID,
		"original_name":  file.OriginalName,
		"content_type":   file.ContentType,
		"plaintext_size": file.PlaintextSize,
		"signatures":     projected,
	})
}

func (h *FilesHandler) Verify(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok || user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	idStr := r.PathValue("id")
	fileID, err := uuid.Parse(idStr)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found")
		return
	}

	results, file, err := h.fileSvc.Verify(r.Context(), fileID, user.ID)
	switch {
	case errors.Is(err, repository.ErrNotFound):
		respondError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		respondError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	signed := len(results) > 0
	valid := false
	var reason any = nil
	if signed {
		valid = results[0].Valid
		if results[0].Reason != "" {
			reason = results[0].Reason
		}
	} else {
		reason = "no_signature"
	}

	signatures := make([]map[string]any, len(results))
	for i, res := range results {
		var sigReason any = res.Reason
		if sigReason == "" {
			sigReason = nil
		}

		signer := map[string]any{
			"user_id":     res.SignerID,
			"username":    res.SignerUsername,
			"fingerprint": res.SignerFingerprint,
		}

		var cert map[string]any
		if res.Certificate != nil {
			cert = map[string]any{
				"subject":    res.Certificate.Subject.String(),
				"issuer":     res.Certificate.Issuer.String(),
				"serial":     res.Certificate.SerialNumber.String(),
				"not_before": res.Certificate.NotBefore,
				"not_after":  res.Certificate.NotAfter,
			}
		}

		signatures[i] = map[string]any{
			"valid":       res.Valid,
			"signer":      signer,
			"signed_at":   res.SignedAt,
			"reason":      sigReason,
			"certificate": cert,
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"file_id":    file.ID,
		"signed":     signed,
		"valid":      valid,
		"reason":     reason,
		"signatures": signatures,
	})
}
