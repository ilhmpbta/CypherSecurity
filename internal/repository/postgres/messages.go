package postgres

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/ilhmpbta/CypherSecurity/internal/repository"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type MessageRepo struct {
	pool *pgxpool.Pool
}

func NewMessageRepo(pool *pgxpool.Pool) *MessageRepo {
	return &MessageRepo{pool: pool}
}

func scanMessage(rows pgx.Rows) (repository.Message, error) {
	var (
		m                                        repository.Message
		id, senderID, recipientID                pgtype.UUID
		readAt                                   pgtype.Timestamptz
		senderCiphertext, senderWrappedKey       []byte
		senderNonce                              []byte
		recipientCiphertext, recipientWrappedKey []byte
		recipientNonce                           []byte
	)

	err := rows.Scan(
		&id, &senderID, &recipientID,
		&m.SenderUsername, &m.RecipientUsername,
		&m.Subject,
		&senderCiphertext, &senderWrappedKey, &senderNonce,
		&recipientCiphertext, &recipientWrappedKey, &recipientNonce,
		&m.CreatedAt, &readAt,
		&m.DeletedBySender, &m.DeletedByRecipient,
	)
	if err != nil {
		return repository.Message{}, err
	}

	m.ID = fromPgUUID(id)
	m.SenderID = fromPgUUID(senderID)
	m.RecipientID = fromPgUUID(recipientID)
	m.SenderCiphertext = senderCiphertext
	m.SenderWrappedKey = senderWrappedKey
	m.SenderNonce = senderNonce
	m.RecipientCiphertext = recipientCiphertext
	m.RecipientWrappedKey = recipientWrappedKey
	m.RecipientNonce = recipientNonce

	if readAt.Valid {
		t := readAt.Time
		m.ReadAt = &t
	}

	return m, nil
}

func (r *MessageRepo) Create(ctx context.Context, m repository.Message) (repository.Message, error) {
	var (
		id     pgtype.UUID
		readAt pgtype.Timestamptz
	)

	err := r.pool.QueryRow(ctx,
		`INSERT INTO messages
		    (sender_id, recipient_id, sender_username, recipient_username, subject,
		     sender_ciphertext, sender_wrapped_key, sender_nonce,
		     recipient_ciphertext, recipient_wrapped_key, recipient_nonce,
		     deleted_by_sender, deleted_by_recipient)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		 RETURNING id, sender_id, recipient_id, sender_username, recipient_username,
		            subject, sender_ciphertext, sender_wrapped_key, sender_nonce,
		            recipient_ciphertext, recipient_wrapped_key, recipient_nonce,
		            created_at, read_at, deleted_by_sender, deleted_by_recipient`,
		toPgUUID(m.SenderID), toPgUUID(m.RecipientID), m.SenderUsername, m.RecipientUsername,
		m.Subject, m.SenderCiphertext, m.SenderWrappedKey, m.SenderNonce,
		m.RecipientCiphertext, m.RecipientWrappedKey, m.RecipientNonce,
		m.DeletedBySender, m.DeletedByRecipient,
	).Scan(
		&id, &m.SenderID, &m.RecipientID, &m.SenderUsername, &m.RecipientUsername,
		&m.Subject, &m.SenderCiphertext, &m.SenderWrappedKey, &m.SenderNonce,
		&m.RecipientCiphertext, &m.RecipientWrappedKey, &m.RecipientNonce,
		&m.CreatedAt, &readAt, &m.DeletedBySender, &m.DeletedByRecipient,
	)
	if err != nil {
		return repository.Message{}, fmt.Errorf("create message: %w", err)
	}

	m.ID = fromPgUUID(id)
	if readAt.Valid {
		t := readAt.Time
		m.ReadAt = &t
	}
	return m, nil
}

func (r *MessageRepo) ListInbox(ctx context.Context, recipientID uuid.UUID, limit int) ([]repository.Message, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT id, sender_id, recipient_id, sender_username, recipient_username, subject,
		        sender_ciphertext, sender_wrapped_key, sender_nonce,
		        recipient_ciphertext, recipient_wrapped_key, recipient_nonce,
		        created_at, read_at, deleted_by_sender, deleted_by_recipient
		 FROM messages
		 WHERE recipient_id = $1 AND deleted_by_recipient = false
		 ORDER BY created_at DESC
		 LIMIT $2`,
		toPgUUID(recipientID), limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list inbox: %w", err)
	}
	defer rows.Close()

	var out []repository.Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, fmt.Errorf("scan inbox message: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *MessageRepo) ListSent(ctx context.Context, senderID uuid.UUID, limit int) ([]repository.Message, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT id, sender_id, recipient_id, sender_username, recipient_username, subject,
		        sender_ciphertext, sender_wrapped_key, sender_nonce,
		        recipient_ciphertext, recipient_wrapped_key, recipient_nonce,
		        created_at, read_at, deleted_by_sender, deleted_by_recipient
		 FROM messages
		 WHERE sender_id = $1 AND deleted_by_sender = false
		 ORDER BY created_at DESC
		 LIMIT $2`,
		toPgUUID(senderID), limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list sent: %w", err)
	}
	defer rows.Close()

	var out []repository.Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, fmt.Errorf("scan sent message: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *MessageRepo) MarkRead(ctx context.Context, id, recipientID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE messages SET read_at = now()
		 WHERE id = $1 AND recipient_id = $2 AND read_at IS NULL`,
		toPgUUID(id), toPgUUID(recipientID),
	)
	if err != nil {
		return fmt.Errorf("mark read: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return repository.ErrNotFound
	}
	return nil
}

func (r *MessageRepo) SoftDeleteForSender(ctx context.Context, id, senderID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE messages SET deleted_by_sender = true
		 WHERE id = $1 AND sender_id = $2`,
		toPgUUID(id), toPgUUID(senderID),
	)
	if err != nil {
		return fmt.Errorf("soft delete sender: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return repository.ErrNotFound
	}
	return nil
}

func (r *MessageRepo) SoftDeleteForRecipient(ctx context.Context, id, recipientID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE messages SET deleted_by_recipient = true
		 WHERE id = $1 AND recipient_id = $2`,
		toPgUUID(id), toPgUUID(recipientID),
	)
	if err != nil {
		return fmt.Errorf("soft delete recipient: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return repository.ErrNotFound
	}
	return nil
}
