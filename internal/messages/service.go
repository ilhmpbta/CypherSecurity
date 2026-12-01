package messages

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/ilhmpbta/CypherSecurity/internal/keys"
	"github.com/ilhmpbta/CypherSecurity/internal/repository"
)

var (
	ErrMessageNotFound = errors.New("message not found")
	ErrForbidden       = errors.New("forbidden")
	ErrSessionLocked   = errors.New("session locked")
)

// Repo is the interface the message service needs for persistence.
type Repo interface {
	Create(ctx context.Context, m repository.Message) (repository.Message, error)
	ListInbox(ctx context.Context, recipientID uuid.UUID, limit int) ([]repository.Message, error)
	ListSent(ctx context.Context, senderID uuid.UUID, limit int) ([]repository.Message, error)
	MarkRead(ctx context.Context, id, recipientID uuid.UUID) error
	SoftDeleteForSender(ctx context.Context, id, senderID uuid.UUID) error
	SoftDeleteForRecipient(ctx context.Context, id, recipientID uuid.UUID) error
}

// AuditLogger defines the interface for recording audit events.
type AuditLogger interface {
	Log(ctx context.Context, e repository.AuditEvent) error
}

// Service orchestrates message send, list, read, and soft-delete.
type Service struct {
	msgRepo     Repo
	keysSvc     keys.Service
	userRepo    repository.UserRepo
	auditLogger AuditLogger
	now         func() time.Time
}

type ServiceOption func(*Service)

func WithAuditLogger(l AuditLogger) ServiceOption {
	return func(s *Service) { s.auditLogger = l }
}

func WithNow(n func() time.Time) ServiceOption {
	return func(s *Service) { s.now = n }
}

func NewService(msgRepo Repo, keysSvc keys.Service, userRepo repository.UserRepo, opts ...ServiceOption) *Service {
	s := &Service{
		msgRepo:  msgRepo,
		keysSvc:  keysSvc,
		userRepo: userRepo,
		now:      time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Send encrypts the body twice (sender + recipient copies), wraps the AES key
// twice, and inserts the message row. Requires an unlocked sender session.
func (s *Service) Send(ctx context.Context, senderID uuid.UUID, senderSess keys.Session, recipientID uuid.UUID, subject, body string) (Message, error) {
	if len(senderSess.WrapKey) == 0 {
		return Message{}, ErrSessionLocked
	}

	// Generate a random 32-byte AES-256 key.
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return Message{}, fmt.Errorf("generate DEK: %w", err)
	}

	plaintext := []byte(body)

	// Encrypt for sender.
	senderCT, senderNonce, err := encryptAESGCM(dek, plaintext)
	if err != nil {
		return Message{}, fmt.Errorf("encrypt sender copy: %w", err)
	}

	// Encrypt for recipient (same plaintext, fresh nonce).
	recipientCT, recipientNonce, err := encryptAESGCM(dek, plaintext)
	if err != nil {
		return Message{}, fmt.Errorf("encrypt recipient copy: %w", err)
	}

	// Wrap the AES key for sender and recipient.
	senderWrappedKey, err := s.keysSvc.WrapForRequester(ctx, senderID, dek)
	if err != nil {
		return Message{}, fmt.Errorf("wrap key for sender: %w", err)
	}

	recipientWrappedKey, err := s.keysSvc.WrapForRequester(ctx, recipientID, dek)
	if err != nil {
		return Message{}, fmt.Errorf("wrap key for recipient: %w", err)
	}

	// Look up usernames for denormalized fields.
	senderUser, err := s.userRepo.GetByID(ctx, senderID)
	if err != nil {
		return Message{}, fmt.Errorf("get sender: %w", err)
	}
	recipientUser, err := s.userRepo.GetByID(ctx, recipientID)
	if err != nil {
		return Message{}, fmt.Errorf("get recipient: %w", err)
	}

	raw := repository.Message{
		SenderID:            senderID,
		RecipientID:         recipientID,
		SenderUsername:      senderUser.Username,
		RecipientUsername:   recipientUser.Username,
		Subject:             subject,
		SenderCiphertext:    senderCT,
		SenderWrappedKey:    senderWrappedKey,
		SenderNonce:         senderNonce,
		RecipientCiphertext: recipientCT,
		RecipientWrappedKey: recipientWrappedKey,
		RecipientNonce:      recipientNonce,
	}

	created, err := s.msgRepo.Create(ctx, raw)
	if err != nil {
		return Message{}, fmt.Errorf("create message: %w", err)
	}

	if s.auditLogger != nil {
		targetID := created.ID.String()
		_ = s.auditLogger.Log(ctx, repository.AuditEvent{
			ActorID:  &senderID,
			Action:   "message.send",
			TargetID: &targetID,
			Metadata: map[string]any{
				"recipient_id":       recipientID,
				"recipient_username": recipientUser.Username,
				"subject":            subject,
			},
		})
	}

	return s.projectMessage(ctx, created, senderSess)
}

// ListInbox returns messages addressed to the recipient, with decrypted bodies.
func (s *Service) ListInbox(ctx context.Context, recipientID uuid.UUID, recipientSess keys.Session, limit int) ([]Message, error) {
	rawList, err := s.msgRepo.ListInbox(ctx, recipientID, limit)
	if err != nil {
		return nil, err
	}
	return s.projectMessages(ctx, rawList, recipientSess)
}

// ListSent returns messages sent by the sender, with decrypted bodies.
func (s *Service) ListSent(ctx context.Context, senderID uuid.UUID, senderSess keys.Session, limit int) ([]Message, error) {
	rawList, err := s.msgRepo.ListSent(ctx, senderID, limit)
	if err != nil {
		return nil, err
	}
	return s.projectMessages(ctx, rawList, senderSess)
}

// MarkRead marks a message as read by the recipient.
func (s *Service) MarkRead(ctx context.Context, id, recipientID uuid.UUID) error {
	if err := s.msgRepo.MarkRead(ctx, id, recipientID); err != nil {
		return err
	}
	if s.auditLogger != nil {
		targetID := id.String()
		_ = s.auditLogger.Log(ctx, repository.AuditEvent{
			ActorID:  &recipientID,
			Action:   "message.read",
			TargetID: &targetID,
		})
	}
	return nil
}

// SoftDelete marks a message as deleted by the caller based on their role.
func (s *Service) SoftDelete(ctx context.Context, id, callerID uuid.UUID) error {
	// Try both soft-delete paths; the repo enforces role-based filtering.
	if err := s.msgRepo.SoftDeleteForSender(ctx, id, callerID); err == nil {
		if s.auditLogger != nil {
			targetID := id.String()
			_ = s.auditLogger.Log(ctx, repository.AuditEvent{
				ActorID:  &callerID,
				Action:   "message.soft_delete_sender",
				TargetID: &targetID,
			})
		}
		return nil
	}
	if err := s.msgRepo.SoftDeleteForRecipient(ctx, id, callerID); err == nil {
		if s.auditLogger != nil {
			targetID := id.String()
			_ = s.auditLogger.Log(ctx, repository.AuditEvent{
				ActorID:  &callerID,
				Action:   "message.soft_delete_recipient",
				TargetID: &targetID,
			})
		}
		return nil
	}
	return ErrForbidden
}

// encryptAESGCM encrypts plaintext with AES-256-GCM and returns (ciphertext, nonce).
func encryptAESGCM(dek []byte, plaintext []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	return ciphertext, nonce, nil
}

// decryptAESGCM decrypts ciphertext with AES-256-GCM.
func decryptAESGCM(dek []byte, ciphertext []byte, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// projectMessage converts a raw repository.Message to an API Message with
// decrypted body, using the caller's session to unwrap their wrapped key.
func (s *Service) projectMessage(ctx context.Context, raw repository.Message, sess keys.Session) (Message, error) {
	var dek []byte
	var err error

	// Determine which copy to decrypt based on the session's user.
	if sess.UserID == raw.SenderID {
		dek, err = s.keysSvc.UnwrapForRequester(ctx, sess, raw.SenderWrappedKey)
		if err != nil {
			return Message{}, fmt.Errorf("unwrap sender key: %w", err)
		}
		ciphertext := raw.SenderCiphertext
		nonce := raw.SenderNonce
		pt, err := decryptAESGCM(dek, ciphertext, nonce)
		if err != nil {
			return Message{}, fmt.Errorf("decrypt sender body: %w", err)
		}
		return s.buildMessage(raw, string(pt)), nil
	}

	if sess.UserID == raw.RecipientID {
		dek, err = s.keysSvc.UnwrapForRequester(ctx, sess, raw.RecipientWrappedKey)
		if err != nil {
			return Message{}, fmt.Errorf("unwrap recipient key: %w", err)
		}
		ciphertext := raw.RecipientCiphertext
		nonce := raw.RecipientNonce
		pt, err := decryptAESGCM(dek, ciphertext, nonce)
		if err != nil {
			return Message{}, fmt.Errorf("decrypt recipient body: %w", err)
		}
		return s.buildMessage(raw, string(pt)), nil
	}

	return Message{}, ErrForbidden
}

// projectMessages projects a list of raw messages.
func (s *Service) projectMessages(ctx context.Context, rawList []repository.Message, sess keys.Session) ([]Message, error) {
	out := make([]Message, 0, len(rawList))
	for _, raw := range rawList {
		m, err := s.projectMessage(ctx, raw, sess)
		if err != nil {
			// Skip messages we can't decrypt (e.g. session locked mid-list).
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// buildMessage constructs a Message from a raw row and decrypted body.
func (s *Service) buildMessage(raw repository.Message, body string) Message {
	m := Message{
		ID: raw.ID,
		Sender: MessageUser{
			ID:       raw.SenderID,
			Username: raw.SenderUsername,
		},
		Recipient: MessageUser{
			ID:       raw.RecipientID,
			Username: raw.RecipientUsername,
		},
		Subject:   raw.Subject,
		Body:      body,
		CreatedAt: raw.CreatedAt,
	}
	if raw.ReadAt != nil {
		m.ReadAt = raw.ReadAt
	}
	return m
}
