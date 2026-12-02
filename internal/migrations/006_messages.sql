ALTER TABLE share_requests ADD COLUMN recipient_accepted_at TIMESTAMPTZ;

CREATE TABLE messages (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sender_id            UUID REFERENCES users(id) ON DELETE SET NULL,
    recipient_id         UUID REFERENCES users(id) ON DELETE SET NULL,
    sender_username      TEXT NOT NULL,
    recipient_username   TEXT NOT NULL,
    subject              TEXT NOT NULL,
    sender_ciphertext    BYTEA NOT NULL,
    sender_wrapped_key   BYTEA NOT NULL,
    sender_nonce         BYTEA NOT NULL,
    recipient_ciphertext BYTEA NOT NULL,
    recipient_wrapped_key BYTEA NOT NULL,
    recipient_nonce      BYTEA NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    read_at              TIMESTAMPTZ,
    deleted_by_sender    BOOLEAN NOT NULL DEFAULT false,
    deleted_by_recipient BOOLEAN NOT NULL DEFAULT false,
    CONSTRAINT check_message_not_self CHECK (sender_id <> recipient_id)
);
CREATE INDEX idx_messages_recipient ON messages(recipient_id, created_at DESC) WHERE deleted_by_recipient = false;
CREATE INDEX idx_messages_sender ON messages(sender_id, created_at DESC) WHERE deleted_by_sender = false;
CREATE INDEX idx_share_requests_recipient_accepted ON share_requests(requester_id, recipient_accepted_at) WHERE recipient_accepted_at IS NOT NULL;