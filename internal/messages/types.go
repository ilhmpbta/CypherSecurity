package messages

import (
	"time"

	"github.com/google/uuid"
)

// MessageUser is a minimal sender/recipient identity for message responses.
type MessageUser struct {
	ID       uuid.UUID `json:"id"`
	Username string    `json:"username"`
}

// Message is the projected message type returned to API clients.
// Body is decrypted by the server before being sent to the caller.
type Message struct {
	ID        uuid.UUID   `json:"id"`
	Sender    MessageUser `json:"sender"`
	Recipient MessageUser `json:"recipient"`
	Subject   string      `json:"subject"`
	Body      string      `json:"body"`
	CreatedAt time.Time   `json:"created_at"`
	ReadAt    *time.Time  `json:"read_at,omitempty"`
}
