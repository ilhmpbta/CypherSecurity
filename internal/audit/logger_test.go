package audit

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/ilhmpbta/CypherSecurity/internal/repository"
	"github.com/stretchr/testify/require"
)

type fakeAuditRepo struct {
	events []repository.AuditEvent
}

func (f *fakeAuditRepo) Insert(ctx context.Context, e repository.AuditEvent) error {
	f.events = append(f.events, e)
	return nil
}

func (f *fakeAuditRepo) ListByActor(ctx context.Context, actorID uuid.UUID, limit int) ([]repository.AuditEvent, error) {
	var results []repository.AuditEvent
	for _, e := range f.events {
		if e.ActorID != nil && *e.ActorID == actorID {
			results = append(results, e)
			if limit > 0 && len(results) >= limit {
				break
			}
		}
	}
	return results, nil
}

func (f *fakeAuditRepo) ListAll(ctx context.Context, limit int) ([]repository.AuditEvent, error) {
	return f.events, nil
}

func TestAuditLogger_SanitizeDesignKeys(t *testing.T) {
	repo := &fakeAuditRepo{}
	logger := NewLogger(repo)
	ctx := context.Background()
	actorID := uuid.New()

	// Each of the Design §8 keys must be stripped from metadata.
	for _, badKey := range []string{"wrapped", "dek", "private", "cert_der"} {
		repo.events = nil
		meta := map[string]any{
			"username": "alice",
			badKey:     []byte{0xde, 0xad, 0xbe, 0xef},
			"file_id":  "00000000-0000-0000-0000-000000000000",
		}

		err := logger.Log(ctx, repository.AuditEvent{
			ActorID:  &actorID,
			Action:   "share.test",
			Metadata: meta,
		})
		require.NoError(t, err)

		require.Len(t, repo.events, 1)
		savedMeta := repo.events[0].Metadata

		if _, exists := savedMeta[badKey]; exists {
			t.Errorf("Design §8 key %q was not stripped from metadata", badKey)
		}
	}

	// Benign keys must be retained.
	meta := map[string]any{
		"username":      "alice",
		"original_name": "report.pdf",
		"file_id":       "00000000-0000-0000-0000-000000000000",
		"action_status": "success",
	}
	repo.events = nil
	err := logger.Log(ctx, repository.AuditEvent{
		ActorID:  &actorID,
		Action:   "share.test",
		Metadata: meta,
	})
	require.NoError(t, err)

	require.Len(t, repo.events, 1)
	savedMeta := repo.events[0].Metadata
	for _, goodKey := range []string{"username", "original_name", "file_id", "action_status"} {
		if _, exists := savedMeta[goodKey]; !exists {
			t.Errorf("benign key %q was unexpectedly stripped from metadata", goodKey)
		}
	}
}

func TestAuditLogger_Sanitization(t *testing.T) {
	repo := &fakeAuditRepo{}
	logger := NewLogger(repo)
	ctx := context.Background()
	actorID := uuid.New()

	meta := map[string]any{
		"username":        "alice",
		"password":        "SuperSecret123!",
		"session_token":   "abc123xyz",
		"wrapped_dek":     []byte{1, 2, 3},
		"action_status":   "success",
		"plaintext_bytes": 1024,
	}

	err := logger.Log(ctx, repository.AuditEvent{
		ActorID:  &actorID,
		Action:   "auth.login_success",
		Metadata: meta,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(repo.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(repo.events))
	}

	savedMeta := repo.events[0].Metadata

	// Check that sensitive keys were stripped
	for _, badKey := range []string{"password", "session_token", "wrapped_dek", "plaintext_bytes"} {
		if _, exists := savedMeta[badKey]; exists {
			t.Errorf("sensitive key %q was not stripped from metadata", badKey)
		}
	}

	// Check that non-sensitive keys remain
	if savedMeta["username"] != "alice" {
		t.Errorf("expected username 'alice', got %v", savedMeta["username"])
	}
	if savedMeta["action_status"] != "success" {
		t.Errorf("expected action_status 'success', got %v", savedMeta["action_status"])
	}
}
