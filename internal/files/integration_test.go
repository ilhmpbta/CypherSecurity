package files

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ilhmpbta/CypherSecurity/internal/auth"
	"github.com/ilhmpbta/CypherSecurity/internal/crypto/production"
	"github.com/ilhmpbta/CypherSecurity/internal/keys"
	"github.com/ilhmpbta/CypherSecurity/internal/pdfsign"
	"github.com/ilhmpbta/CypherSecurity/internal/repository"
	"github.com/ilhmpbta/CypherSecurity/internal/storage"
	"github.com/stretchr/testify/require"
)

// mockUserRepo implements repository.UserRepo in memory.
type mockUserRepo struct {
	mu     sync.Mutex
	byName map[string]repository.User
	byID   map[uuid.UUID]repository.User
}

func newMockUserRepo() *mockUserRepo {
	return &mockUserRepo{
		byName: make(map[string]repository.User),
		byID:   make(map[uuid.UUID]repository.User),
	}
}

func (m *mockUserRepo) Create(ctx context.Context, username, passwordHash string) (repository.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byName[username]; exists {
		return repository.User{}, repository.ErrConflict
	}
	u := repository.User{
		ID:           uuid.New(),
		Username:     username,
		PasswordHash: passwordHash,
		CreatedAt:    time.Now(),
	}
	m.byName[username] = u
	m.byID[u.ID] = u
	return u, nil
}

func (m *mockUserRepo) GetByUsername(ctx context.Context, username string) (repository.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.byName[username]
	if !ok {
		return repository.User{}, repository.ErrNotFound
	}
	return u, nil
}

func (m *mockUserRepo) GetByID(ctx context.Context, id uuid.UUID) (repository.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.byID[id]
	if !ok {
		return repository.User{}, repository.ErrNotFound
	}
	return u, nil
}

// mockUserKeypairRepo implements repository.UserKeypairRepo in memory.
type mockUserKeypairRepo struct {
	mu            sync.Mutex
	byUserID      map[uuid.UUID]repository.UserKeypair
	byFingerprint map[string]repository.UserKeypair
}

func newMockUserKeypairRepo() *mockUserKeypairRepo {
	return &mockUserKeypairRepo{
		byUserID:      make(map[uuid.UUID]repository.UserKeypair),
		byFingerprint: make(map[string]repository.UserKeypair),
	}
}

func (m *mockUserKeypairRepo) Create(ctx context.Context, kp repository.UserKeypair) (repository.UserKeypair, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byUserID[kp.UserID]; exists {
		return repository.UserKeypair{}, repository.ErrConflict
	}
	m.byUserID[kp.UserID] = kp
	m.byFingerprint[kp.Fingerprint] = kp
	return kp, nil
}

func (m *mockUserKeypairRepo) GetByUserID(ctx context.Context, userID uuid.UUID) (repository.UserKeypair, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kp, ok := m.byUserID[userID]
	if !ok {
		return repository.UserKeypair{}, repository.ErrNotFound
	}
	return kp, nil
}

func (m *mockUserKeypairRepo) GetByFingerprint(ctx context.Context, fingerprint string) (repository.UserKeypair, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kp, ok := m.byFingerprint[fingerprint]
	if !ok {
		return repository.UserKeypair{}, repository.ErrNotFound
	}
	return kp, nil
}

// mockSessionRepo implements repository.SessionRepo in memory.
type mockSessionRepo struct {
	mu       sync.Mutex
	sessions map[uuid.UUID]repository.Session
}

func newMockSessionRepo() *mockSessionRepo {
	return &mockSessionRepo{
		sessions: make(map[uuid.UUID]repository.Session),
	}
}

func (m *mockSessionRepo) Create(ctx context.Context, s repository.Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}

func (m *mockSessionRepo) GetByID(ctx context.Context, id uuid.UUID) (repository.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return repository.Session{}, repository.ErrNotFound
	}
	return s, nil
}

func (m *mockSessionRepo) Delete(ctx context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}

func (m *mockSessionRepo) DeleteExpired(ctx context.Context, before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var deleted int64
	for id, s := range m.sessions {
		if s.ExpiresAt.Before(before) {
			delete(m.sessions, id)
			deleted++
		}
	}
	return deleted, nil
}

// testPDF returns a minimal valid PDF that IncrementalUpdate can process.
func testPDF() []byte {
	return []byte(`%PDF-1.4
1 0 obj
<<
  /Type /Catalog
  /Pages 2 0 R
>>
endobj
2 0 obj
<<
  /Type /Pages
  /Kids [3 0 R]
  /Count 1
>>
endobj
3 0 obj
<<
  /Type /Page
  /Parent 2 0 R
  /MediaBox [0 0 612 792]
>>
endobj
xref
0 4
0000000000 65535 f
0000000009 00000 n
0000000058 00000 n
0000000115 00000 n
trailer
<<
  /Size 4
  /Root 1 0 R
>>
startxref
185
%%EOF
`)
}

// TestIntegrationSignVerifyFlow tests the full end-to-end flow:
// Register -> Login -> Upload PDF -> Sign -> Verify.
func TestIntegrationSignVerifyFlow(t *testing.T) {
	ctx := context.Background()

	// Setup dependencies
	userRepo := newMockUserRepo()
	keypairRepo := newMockUserKeypairRepo()
	sessionRepo := newMockSessionRepo()
	sessionStore := auth.NewSessionStore(sessionRepo)

	auditLog := &fakeAuditLogger{}

	authSvc := auth.NewService(userRepo, sessionStore, auditLog, auth.WithKeypairRepo(keypairRepo))
	keysSvc := keys.NewDBService(keypairRepo, userRepo)

	tmpDir := t.TempDir()
	fs, err := storage.NewFS(tmpDir)
	require.NoError(t, err)

	kek := bytes.Repeat([]byte{0x42}, 32)
	km, err := production.New(map[int][]byte{1: kek})
	require.NoError(t, err)

	fileRepo := newFakeFileRepo()
	fileSvc := NewService(fileRepo, fs, km, auditLog,
		WithKeysService(keysSvc),
		WithUserRepo(userRepo))

	// 1. Register a user with password
	username := "alice"
	password := "SecretPassword123!"
	user, err := authSvc.Register(ctx, username, password)
	require.NoError(t, err, "Register should succeed")
	ownerID := user.ID
	require.NoError(t, err, "Register should succeed")

	// 2. Login with that password (creates session with wrapKey)
	token, err := authSvc.Login(ctx, username, password, "127.0.0.1")
	require.NoError(t, err, "Login should succeed")
	require.NotEmpty(t, token)

	// Retrieve the session and wrapKey
	sess, err := sessionStore.Lookup(ctx, token)
	require.NoError(t, err, "Session lookup should succeed")
	require.NotNil(t, sess)

	wrapKey := sessionStore.GetWrapKey(sess.ID)
	require.NotEmpty(t, wrapKey, "wrapKey should be stored in session")

	keysSess := keys.Session{
		UserID:  sess.UserID,
		WrapKey: wrapKey,
	}

	// 3. Upload a PDF
	pdfBytes := testPDF()
	file, err := fileSvc.Upload(ctx, ownerID, bytes.NewReader(pdfBytes), "application/pdf", "test.pdf")
	require.NoError(t, err, "Upload should succeed")
	require.NotEmpty(t, file.ID)

	// 4. Sign the PDF using the session's wrapKey
	results, signedFile, err := fileSvc.Sign(ctx, file.ID, keysSess)
	require.NoError(t, err, "Sign should succeed")
	require.NotEmpty(t, results, "Should have at least one signature result")
	require.True(t, results[0].Valid, "First signature should be valid")
	require.Empty(t, results[0].Reason, "Valid signature should have empty reason")
	require.NotNil(t, results[0].Certificate, "Signature should have certificate")
	require.Len(t, results[0].SignerFingerprint, 64, "Fingerprint should be 64-char hex")

	// Verify the file was updated
	require.NotEqual(t, file.StorageKey, signedFile.StorageKey, "Storage key should change after sign")

	// 5. Verify the signed PDF
	verifyResults, _, err := fileSvc.Verify(ctx, file.ID, ownerID)
	require.NoError(t, err, "Verify should succeed")
	require.Len(t, verifyResults, 1, "Should have one signature")
	require.True(t, verifyResults[0].Valid, "Verified signature should be valid")
	require.Empty(t, verifyResults[0].Reason, "Valid signature should have empty reason")
	require.NotNil(t, verifyResults[0].Certificate, "Verified signature should have certificate")
	require.NotEmpty(t, verifyResults[0].SignerFingerprint, "Verified signature should have fingerprint")

	// 6. Sign again (multiple signatures)
	results2, _, err := fileSvc.Sign(ctx, file.ID, keysSess)
	require.NoError(t, err, "Second sign should succeed")
	require.Len(t, results2, 2, "Should have two signatures after second sign")
	require.True(t, results2[0].Valid, "First signature should still be valid")
	require.True(t, results2[1].Valid, "Second signature should be valid")

	// 7. Verify both signatures
	verifyResults2, _, err := fileSvc.Verify(ctx, file.ID, ownerID)
	require.NoError(t, err, "Verify should succeed")
	require.Len(t, verifyResults2, 2, "Should have two signatures")
	require.True(t, verifyResults2[0].Valid, "First signature should be valid")
	require.True(t, verifyResults2[1].Valid, "Second signature should be valid")
}

// TestIntegrationReauthMismatch tests that signing with a different wrapKey fails
// (simulating a reauth scenario where the session wrapKey doesn't match).
func TestIntegrationReauthMismatch(t *testing.T) {
	ctx := context.Background()

	userRepo := newMockUserRepo()
	keypairRepo := newMockUserKeypairRepo()
	sessionRepo := newMockSessionRepo()
	sessionStore := auth.NewSessionStore(sessionRepo)

	auditLog := &fakeAuditLogger{}

	authSvc := auth.NewService(userRepo, sessionStore, auditLog, auth.WithKeypairRepo(keypairRepo))
	keysSvc := keys.NewDBService(keypairRepo, userRepo)

	tmpDir := t.TempDir()
	fs, err := storage.NewFS(tmpDir)
	require.NoError(t, err)

	kek := bytes.Repeat([]byte{0x42}, 32)
	km, err := production.New(map[int][]byte{1: kek})
	require.NoError(t, err)

	fileRepo := newFakeFileRepo()
	fileSvc := NewService(fileRepo, fs, km, auditLog,
		WithKeysService(keysSvc),
		WithUserRepo(userRepo))

	// Register and login
	user, err := authSvc.Register(ctx, "bob", "password123")
	require.NoError(t, err)
	ownerID := user.ID

	token, err := authSvc.Login(ctx, "bob", "password123", "127.0.0.1")
	require.NoError(t, err)

	sess, err := sessionStore.Lookup(ctx, token)
	require.NoError(t, err)
	wrapKey := sessionStore.GetWrapKey(sess.ID)
	require.NotEmpty(t, wrapKey)

	keysSess := keys.Session{
		UserID:  sess.UserID,
		WrapKey: wrapKey,
	}

	// Upload a PDF
	pdfBytes := testPDF()
	file, err := fileSvc.Upload(ctx, ownerID, bytes.NewReader(pdfBytes), "application/pdf", "test.pdf")
	require.NoError(t, err)

	// Sign with the correct wrapKey
	_, _, err = fileSvc.Sign(ctx, file.ID, keysSess)
	require.NoError(t, err, "First sign should succeed")

	// Now create a DIFFERENT session with a different wrapKey
	// (simulating re-login with different salt, which was the bug)
	otherWrapKey := make([]byte, 32)
	rand.Read(otherWrapKey)
	otherSess := keys.Session{
		UserID:  sess.UserID,
		WrapKey: otherWrapKey,
	}

	// Signing with wrong wrapKey should fail (AES-GCM auth failure)
	_, _, err = fileSvc.Sign(ctx, file.ID, otherSess)
	require.Error(t, err, "Sign with wrong wrapKey should fail")
}

// TestIntegrationVerifyUnknownSigner tests that verifying a PDF signed by an
// external/unregistered keypair returns unknown_signer with empty signer fields,
// and that the caller's user info is NOT leaked into the signature.
func TestIntegrationVerifyUnknownSigner(t *testing.T) {
	ctx := context.Background()

	userRepo := newMockUserRepo()
	keypairRepo := newMockUserKeypairRepo()
	sessionRepo := newMockSessionRepo()
	sessionStore := auth.NewSessionStore(sessionRepo)

	auditLog := &fakeAuditLogger{}

	authSvc := auth.NewService(userRepo, sessionStore, auditLog, auth.WithKeypairRepo(keypairRepo))
	keysSvc := keys.NewDBService(keypairRepo, userRepo)

	tmpDir := t.TempDir()
	fs, err := storage.NewFS(tmpDir)
	require.NoError(t, err)

	kek := bytes.Repeat([]byte{0x42}, 32)
	km, err := production.New(map[int][]byte{1: kek})
	require.NoError(t, err)

	fileRepo := newFakeFileRepo()
	fileSvc := NewService(fileRepo, fs, km, auditLog,
		WithKeysService(keysSvc),
		WithUserRepo(userRepo))

	// 1. Register alice
	_, err = authSvc.Register(ctx, "alice", "password123")
	require.NoError(t, err)

	// 2. Login as alice (creates session with wrapKey)
	token, err := authSvc.Login(ctx, "alice", "password123", "127.0.0.1")
	require.NoError(t, err)
	aliceSession, err := sessionStore.Lookup(ctx, token)
	require.NoError(t, err)
	aliceWrapKey := sessionStore.GetWrapKey(aliceSession.ID)
	require.NotEmpty(t, aliceWrapKey)
	aliceSess := keys.Session{UserID: aliceSession.UserID, WrapKey: aliceWrapKey}

	// 3. Upload a PDF as alice
	aliceUser, err := userRepo.GetByUsername(ctx, "alice")
	require.NoError(t, err)
	pdfBytes := testPDF()
	file, err := fileSvc.Upload(ctx, aliceUser.ID, bytes.NewReader(pdfBytes), "application/pdf", "test.pdf")
	require.NoError(t, err)

	// 4. Sign as alice (creates a valid signature)
	_, signedFile, err := fileSvc.Sign(ctx, file.ID, aliceSess)
	require.NoError(t, err)

	// 5. Register bob
	_, err = authSvc.Register(ctx, "bob", "password123")
	require.NoError(t, err)

	// 6. Login as bob
	bobToken, err := authSvc.Login(ctx, "bob", "password123", "127.0.0.1")
	require.NoError(t, err)
	bobSession, err := sessionStore.Lookup(ctx, bobToken)
	require.NoError(t, err)
	bobWrapKey := sessionStore.GetWrapKey(bobSession.ID)
	require.NotEmpty(t, bobWrapKey)
	bobSess := keys.Session{UserID: bobSession.UserID, WrapKey: bobWrapKey}

	// 7. Read the current signed PDF from storage
	reader, _, err := fileSvc.Download(ctx, signedFile.ID, aliceUser.ID)
	require.NoError(t, err)
	currentPDF, err := io.ReadAll(reader)
	require.NoError(t, err)
	_ = reader.Close()

	// 8. Sign the same PDF with bob's key (directly via pdfsign, bypassing ownership check)
	bobSignedPDF, err := pdfsign.SignPDF(ctx, currentPDF, keysSvc, bobSess)
	require.NoError(t, err)

	// 9. Write to storage and update repo
	newStorageKey, err := generateStorageKey()
	require.NoError(t, err)

	dek, err := fileSvc.km.Unwrap(signedFile.WrappedDEK, 1)
	require.NoError(t, err)

	pr, pw := io.Pipe()
	cw := &countingWriter{w: pw}
	scr := &sizeCountingReader{r: bytes.NewReader(bobSignedPDF), n: int64(len(bobSignedPDF))}

	go func() {
		ew, err := production.NewWriter(cw, dek)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(ew, scr); err != nil {
			_ = ew.Close()
			_ = pw.CloseWithError(err)
			return
		}
		if err := ew.Close(); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.Close()
	}()

	if err := fileSvc.fs.Write(newStorageKey, pr); err != nil {
		_ = pr.CloseWithError(err)
		require.NoError(t, err)
	}

	signedFile.StorageKey = newStorageKey
	signedFile.PlaintextSize = int64(len(bobSignedPDF))
	signedFile.CiphertextSize = cw.n

	updatedFile, err := fileSvc.repo.UpdateForOwner(ctx, signedFile)
	require.NoError(t, err)

	// 10. Verify as alice
	results, _, err := fileSvc.Verify(ctx, updatedFile.ID, aliceUser.ID)
	require.NoError(t, err)
	require.Len(t, results, 2, "Should have two signatures")

	// 11. Find bob's signature (unknown_signer) and assert empty signer fields
	var unknownSig pdfsign.SignatureVerificationResult
	found := false
	for _, r := range results {
		if r.Reason == "unknown_signer" {
			unknownSig = r
			found = true
			break
		}
	}
	require.True(t, found, "Should find an unknown_signer signature")
	require.False(t, unknownSig.Valid, "Unknown signer signature should not be valid")
	require.Empty(t, unknownSig.SignerID, "SignerID should be empty for unknown_signer")
	require.Empty(t, unknownSig.SignerUsername, "SignerUsername should be empty for unknown_signer (NOT the caller's user)")
	require.Empty(t, unknownSig.SignerFingerprint, "SignerFingerprint should be empty for unknown_signer")
}
