package repository

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
)

type User struct {
	ID           uuid.UUID
	Username     string
	PasswordHash string
	CreatedAt    time.Time
}

type File struct {
	ID             uuid.UUID
	OwnerID        uuid.UUID
	StorageKey     string
	OriginalName   string
	ContentType    string
	PlaintextSize  int64
	CiphertextSize int64
	AlgID          string
	WrappedDEK     []byte
	NoncePrefix    []byte
	CreatedAt      time.Time
}

type PersonalRecord struct {
	ID        uuid.UUID
	OwnerID   uuid.UUID
	DataType  string
	Payload   map[string]any
	CreatedAt time.Time
	UpdatedAt time.Time
}

type AuditEvent struct {
	ID        int64
	ActorID   *uuid.UUID
	Action    string
	TargetID  *string
	Metadata  map[string]any
	CreatedAt time.Time
}

type Session struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	ExpiresAt time.Time
	CreatedAt time.Time
}

type UserKeypair struct {
	UserID              uuid.UUID
	Algorithm           string
	PublicKey           []byte
	PrivateKeyEncrypted []byte
	PrivateKeyNonce     []byte
	Fingerprint         string
	Certificate         []byte
	CertExpiresAt       time.Time
	KDFSalt             []byte
	CreatedAt           time.Time
}

type UserRepo interface {
	Create(ctx context.Context, username, passwordHash string) (User, error)
	GetByUsername(ctx context.Context, username string) (User, error)
	GetByID(ctx context.Context, id uuid.UUID) (User, error)
}

// Every method that touches a stored_files row takes ownerID.
type FileRepo interface {
	Create(ctx context.Context, f File) (File, error)
	GetByIDForOwner(ctx context.Context, id, ownerID uuid.UUID) (File, error)
	GetByID(ctx context.Context, id uuid.UUID) (File, error)
	ListByOwner(ctx context.Context, ownerID uuid.UUID) ([]File, error)
	ListImportedShared(ctx context.Context, requesterID uuid.UUID) ([]File, error)
	DeleteByOwner(ctx context.Context, id, ownerID uuid.UUID) error
	UpdateForOwner(ctx context.Context, f File) (File, error)
}

type PersonalRecordRepo interface {
	Create(ctx context.Context, r PersonalRecord) (PersonalRecord, error)
	GetByIDForOwner(ctx context.Context, id, ownerID uuid.UUID) (PersonalRecord, error)
	ListByOwner(ctx context.Context, ownerID uuid.UUID) ([]PersonalRecord, error)
	UpdateForOwner(ctx context.Context, r PersonalRecord, ownerID uuid.UUID) (PersonalRecord, error)
	DeleteByOwner(ctx context.Context, id, ownerID uuid.UUID) error
}

type AuditRepo interface {
	Insert(ctx context.Context, e AuditEvent) error
	ListByActor(ctx context.Context, actorID uuid.UUID, limit int) ([]AuditEvent, error)
	ListAll(ctx context.Context, limit int) ([]AuditEvent, error)
}

type SessionRepo interface {
	Create(ctx context.Context, s Session) error
	GetByID(ctx context.Context, id uuid.UUID) (Session, error)
	Delete(ctx context.Context, id uuid.UUID) error
	DeleteExpired(ctx context.Context, before time.Time) (int64, error)
}

type UserKeypairRepo interface {
	Create(ctx context.Context, kp UserKeypair) (UserKeypair, error)
	GetByUserID(ctx context.Context, userID uuid.UUID) (UserKeypair, error)
	GetByFingerprint(ctx context.Context, fingerprint string) (UserKeypair, error)
}

type Message struct {
	ID                  uuid.UUID  `db:"id"`
	SenderID            uuid.UUID  `db:"sender_id"`
	RecipientID         uuid.UUID  `db:"recipient_id"`
	SenderUsername      string     `db:"sender_username"`
	RecipientUsername   string     `db:"recipient_username"`
	Subject             string     `db:"subject"`
	SenderCiphertext    []byte     `db:"sender_ciphertext"`
	SenderWrappedKey    []byte     `db:"sender_wrapped_key"`
	SenderNonce         []byte     `db:"sender_nonce"`
	RecipientCiphertext []byte     `db:"recipient_ciphertext"`
	RecipientWrappedKey []byte     `db:"recipient_wrapped_key"`
	RecipientNonce      []byte     `db:"recipient_nonce"`
	CreatedAt           time.Time  `db:"created_at"`
	ReadAt              *time.Time `db:"read_at"`
	DeletedBySender     bool       `db:"deleted_by_sender"`
	DeletedByRecipient  bool       `db:"deleted_by_recipient"`
}

type MessageRepo interface {
	Create(ctx context.Context, m Message) (Message, error)
	ListInbox(ctx context.Context, recipientID uuid.UUID, limit int) ([]Message, error)
	ListSent(ctx context.Context, senderID uuid.UUID, limit int) ([]Message, error)
	MarkRead(ctx context.Context, id, recipientID uuid.UUID) error
	SoftDeleteForSender(ctx context.Context, id, senderID uuid.UUID) error
	SoftDeleteForRecipient(ctx context.Context, id, recipientID uuid.UUID) error
}

type ShareRecord struct {
	ID                   uuid.UUID
	FileID               uuid.UUID
	FileName             string
	OwnerID              uuid.UUID
	OwnerUsername        string
	OwnerFingerprint     string
	RequesterID          uuid.UUID
	RequesterUsername    string
	RequesterFingerprint string
	Status               string
	Note                 *string
	RequestedAt          time.Time
	DecidedAt            *time.Time
	DecidedBy            *uuid.UUID
	DeliveredAt          *time.Time
	ImportedAt           *time.Time
	RevokedAt            *time.Time
	RecipientAcceptedAt  *time.Time
}

type ShareKey struct {
	ID             uuid.UUID
	ShareRequestID uuid.UUID
	FileID         uuid.UUID
	OwnerID        uuid.UUID
	RequesterID    uuid.UUID
	WrappedDEK     []byte
	WrapAlgorithm  string
	BlobVersion    int
	CreatedAt      time.Time
	DeliveredAt    *time.Time
	ImportedAt     *time.Time
	RevokedAt      *time.Time
}

type ShareRepo interface {
	CreateRequest(ctx context.Context, req ShareRecord) (ShareRecord, error)
	GetRequestByID(ctx context.Context, id uuid.UUID) (ShareRecord, error)
	GetPendingRequest(ctx context.Context, fileID, requesterID uuid.UUID) (ShareRecord, error)
	ListInbox(ctx context.Context, ownerID uuid.UUID, status string) ([]ShareRecord, error)
	ListOutgoing(ctx context.Context, requesterID uuid.UUID, status string) ([]ShareRecord, error)
	UpdateRequest(ctx context.Context, req ShareRecord) error
	ApproveShare(ctx context.Context, requestID uuid.UUID, decidedAt time.Time, decidedBy uuid.UUID, wrappedDEK []byte) (ShareRecord, error)
	GetKeyByRequestID(ctx context.Context, requestID uuid.UUID) (ShareKey, error)
	GetActiveShare(ctx context.Context, requesterID, fileID uuid.UUID) (ShareRecord, ShareKey, error)
	GetPendingCountsByOwner(ctx context.Context, ownerID uuid.UUID) (map[uuid.UUID]int, error)
	GetRequesterShares(ctx context.Context, requesterID uuid.UUID) ([]ShareRecord, error)
}
