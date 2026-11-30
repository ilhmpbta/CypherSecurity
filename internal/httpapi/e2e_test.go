//go:build !contract

package httpapi_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ilhmpbta/CypherSecurity/internal/audit"
	"github.com/ilhmpbta/CypherSecurity/internal/auth"
	"github.com/ilhmpbta/CypherSecurity/internal/config"
	"github.com/ilhmpbta/CypherSecurity/internal/crypto/production"
	"github.com/ilhmpbta/CypherSecurity/internal/files"
	"github.com/ilhmpbta/CypherSecurity/internal/httpapi"
	"github.com/ilhmpbta/CypherSecurity/internal/keys"
	"github.com/ilhmpbta/CypherSecurity/internal/migrations"
	"github.com/ilhmpbta/CypherSecurity/internal/repository"
	"github.com/ilhmpbta/CypherSecurity/internal/repository/postgres"
	"github.com/ilhmpbta/CypherSecurity/internal/sharing"
	"github.com/ilhmpbta/CypherSecurity/internal/storage"
)

// e2eHarness holds everything needed to run the share lifecycle over real HTTP.
type e2eHarness struct {
	pool     *pgxpool.Pool
	server   *httptest.Server
	baseURL  string
	ctx      context.Context
	keysFake *keys.Fake
	km       *production.KeyManager
}

// setupE2E starts testcontainers Postgres, runs migrations, wires all services,
// and returns a harness with an httptest server. Skips if Docker is unavailable.
func setupE2E(t *testing.T) *e2eHarness {
	ctx := context.Background()

	pgc, err := tcpostgres.Run(ctx, "postgres:16-alpine",
		tcpostgres.WithDatabase("cypher"),
		tcpostgres.WithUsername("cypher"),
		tcpostgres.WithPassword("cypher"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skip("Docker unavailable: " + err.Error())
	}
	t.Cleanup(func() { _ = pgc.Terminate(context.Background()) })

	connStr, err := pgc.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)

	pool, err := pgxpool.New(ctx, connStr)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	require.NoError(t, migrations.Migrate(ctx, pool))

	// Storage
	tmpDir := t.TempDir()
	fs, err := storage.NewFS(tmpDir)
	require.NoError(t, err)

	// KEK
	kekBytes := bytes.Repeat([]byte{0x77}, 32)
	km, err := production.New(map[int][]byte{1: kekBytes})
	require.NoError(t, err)

	// Repos
	userRepo := postgres.NewUserRepo(pool)
	fileRepo := postgres.NewFileRepo(pool)
	auditRepo := postgres.NewAuditRepo(pool)
	sessionRepo := postgres.NewSessionRepo(pool)
	keypairRepo := postgres.NewUserKeypairRepo(pool)
	shareRepo := postgres.NewShareRepo(pool)

	// Services
	auditLogger := audit.NewLogger(auditRepo)
	sessionStore := auth.NewSessionStore(sessionRepo)
	keysFake := keys.NewFake()

	authSvc := auth.NewService(userRepo, sessionStore, auditLogger, auth.WithKeypairRepo(keypairRepo))
	sharingSvc := sharing.NewService(shareRepo, fileRepo, km, keysFake, auditLogger)
	fileSvc := files.NewService(fileRepo, fs, km, auditLogger,
		files.WithKeysService(keysFake),
		files.WithSharingService(sharingSvc),
	)

	cfg := &config.Config{
		DatabaseURL:      connStr,
		HTTPAddr:         ":0",
		KEKBase64:        base64.StdEncoding.EncodeToString(kekBytes),
		KEKBytes:         kekBytes,
		SecureCookies:    false,
		MaxJSONBodyBytes: 1 << 20,
		MaxUploadBytes:   32 << 20,
	}

	router := httpapi.NewRouter(httpapi.Deps{
		AuthSvc:      authSvc,
		FileSvc:      fileSvc,
		RecordSvc:    nil,
		AuditSvc:     auditLogger,
		SharingSvc:   sharingSvc,
		KeysSvc:      keysFake,
		UserRepo:     userRepo,
		SessionStore: sessionStore,
		Config:       cfg,
		HealthCheck:  func(ctx context.Context) error { return pool.Ping(ctx) },
	})

	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	return &e2eHarness{
		pool:     pool,
		server:   server,
		baseURL:  server.URL,
		ctx:      ctx,
		keysFake: keysFake,
		km:       km,
	}
}

// newClient returns an HTTP client with a fresh cookie jar.
func (h *e2eHarness) newClient(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return &http.Client{Jar: jar}
}

// ensureCSRF performs a GET to /api/auth/me (which sets the csrf_token cookie)
// and returns the token value.
func (h *e2eHarness) ensureCSRF(t *testing.T, cli *http.Client) string {
	req, err := http.NewRequest(http.MethodGet, h.baseURL+"/api/auth/me", nil)
	require.NoError(t, err)
	resp, err := cli.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	u, _ := url.Parse(h.baseURL)
	for _, c := range cli.Jar.Cookies(u) {
		if c.Name == "csrf_token" {
			return c.Value
		}
	}
	require.Fail(t, "no csrf_token cookie set")
	return ""
}

// register creates a user via POST /api/auth/register and returns the user ID.
func (h *e2eHarness) register(t *testing.T, cli *http.Client, username, password string) uuid.UUID {
	csrf := h.ensureCSRF(t, cli)
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req, err := http.NewRequest(http.MethodPost, h.baseURL+"/api/auth/register", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := cli.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var res map[string]any
	err = json.NewDecoder(resp.Body).Decode(&res)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return uuid.MustParse(res["id"].(string))
}

// login authenticates via POST /api/auth/login. The session_id cookie is stored
// in the client's jar for subsequent requests.
func (h *e2eHarness) login(t *testing.T, cli *http.Client, username, password string) {
	csrf := h.ensureCSRF(t, cli)
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req, err := http.NewRequest(http.MethodPost, h.baseURL+"/api/auth/login", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := cli.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
}

// ensureKeypair calls keys.Fake.EnsureForUser so the user's keypair exists in
// the fake's in-memory maps. Any non-empty wrapKey works because the fake only
// checks that WrapKey is non-empty; actual crypto uses the generated keys.
func (h *e2eHarness) ensureKeypair(t *testing.T, userID uuid.UUID) {
	_, err := h.keysFake.EnsureForUser(h.ctx, keys.Session{UserID: userID, WrapKey: []byte("e2e-test-wrap-key")})
	require.NoError(t, err)
}

// uploadFile posts a multipart file upload and returns the stored file ID.
func (h *e2eHarness) uploadFile(t *testing.T, cli *http.Client, filename string, content []byte) string {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	hdr := make(map[string][]string)
	hdr["Content-Disposition"] = []string{fmt.Sprintf(`form-data; name="file"; filename="%s"`, filename)}
	hdr["Content-Type"] = []string{"application/pdf"}
	part, err := writer.CreatePart(hdr)
	require.NoError(t, err)
	_, err = part.Write(content)
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	resp := h.doReq(t, cli, http.MethodPost, "/api/files", &body, writer.FormDataContentType())
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var res map[string]any
	err = json.NewDecoder(resp.Body).Decode(&res)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return res["id"].(string)
}

// doReq makes an authenticated HTTP request with CSRF handling.
func (h *e2eHarness) doReq(t *testing.T, cli *http.Client, method, path string, body io.Reader, contentType string) *http.Response {
	u, _ := url.Parse(h.baseURL)
	csrf := ""
	for _, c := range cli.Jar.Cookies(u) {
		if c.Name == "csrf_token" {
			csrf = c.Value
		}
	}
	req, err := http.NewRequest(method, h.baseURL+path, body)
	require.NoError(t, err)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if csrf != "" && method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := cli.Do(req)
	require.NoError(t, err)
	return resp
}

// queryAuditEvents fetches all audit_events rows ordered by id.
func (h *e2eHarness) queryAuditEvents(t *testing.T) []map[string]any {
	rows, err := h.pool.Query(h.ctx, `SELECT action, target_id, metadata FROM audit_events ORDER BY id`)
	require.NoError(t, err)
	defer rows.Close()

	var events []map[string]any
	for rows.Next() {
		var action string
		var targetID *string
		var metadata []byte
		err := rows.Scan(&action, &targetID, &metadata)
		require.NoError(t, err)

		var meta map[string]any
		if len(metadata) > 0 {
			err = json.Unmarshal(metadata, &meta)
			require.NoError(t, err)
		}

		entry := map[string]any{"action": action}
		if targetID != nil {
			entry["target_id"] = *targetID
		}
		entry["metadata"] = meta
		events = append(events, entry)
	}
	return events
}

// assertNoKeyMaterialInAudit checks that no audit event metadata contains any
// of the given byte values, encoded as raw, hex, or base64.
func assertNoKeyMaterialInAudit(t *testing.T, events []map[string]any, checkValues ...[]byte) {
	var checkStrings []string
	for _, v := range checkValues {
		checkStrings = append(checkStrings, hex.EncodeToString(v))
		checkStrings = append(checkStrings, base64.StdEncoding.EncodeToString(v))
	}

	for _, event := range events {
		meta, _ := event["metadata"].(map[string]any)
		checkMetaValue(t, event["action"].(string), meta, checkStrings, checkValues)
	}
}

func checkMetaValue(t *testing.T, action string, v any, checkStrings []string, checkValues [][]byte) {
	if v == nil {
		return
	}
	switch val := v.(type) {
	case string:
		for _, cs := range checkStrings {
			if strings.Contains(val, cs) {
				t.Errorf("key material leaked in audit event action=%q: metadata string contains %q", action, cs)
			}
		}
	case []byte:
		for _, cv := range checkValues {
			if bytes.Contains(val, cv) {
				t.Errorf("key material leaked in audit event action=%q: metadata raw bytes contain key material", action)
			}
		}
		// Also check hex/base64 of the raw bytes
		s := string(val)
		for _, cs := range checkStrings {
			if strings.Contains(s, cs) {
				t.Errorf("key material leaked in audit event action=%q: metadata string contains %q", action, cs)
			}
		}
	case map[string]any:
		for _, v2 := range val {
			checkMetaValue(t, action, v2, checkStrings, checkValues)
		}
	case []any:
		for _, v2 := range val {
			checkMetaValue(t, action, v2, checkStrings, checkValues)
		}
	}
}

// findAuditEvent returns the first event with the given action, or nil.
func findAuditEvent(events []map[string]any, action string) map[string]any {
	for _, e := range events {
		if e["action"] == action {
			return e
		}
	}
	return nil
}

// makeTestPDF returns a minimal valid PDF document for upload.
func makeTestPDF() []byte {
	return []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n158\n%%EOF\n")
}

// TestShareFlow covers the full request→approve→export→import→download lifecycle.
func TestShareFlow(t *testing.T) {
	h := setupE2E(t)

	// --- Setup users ---
	aliceCli := h.newClient(t)
	bobCli := h.newClient(t)

	aliceID := h.register(t, aliceCli, "alice", "password-alice")
	bobID := h.register(t, bobCli, "bob", "password-bob")

	// Ensure keypairs exist in keys.Fake for both users.
	h.ensureKeypair(t, aliceID)
	h.ensureKeypair(t, bobID)

	// --- Alice uploads a file ---
	h.login(t, aliceCli, "alice", "password-alice")
	originalBytes := makeTestPDF()
	fileID := h.uploadFile(t, aliceCli, "confidential.pdf", originalBytes)

	// --- Bob requests access ---
	h.login(t, bobCli, "bob", "password-bob")
	reqBody, _ := json.Marshal(map[string]string{"file_id": fileID, "note": "Please grant access"})
	resp := h.doReq(t, bobCli, http.MethodPost, "/api/shares", bytes.NewReader(reqBody), "application/json")
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var shareRes map[string]any
	err := json.NewDecoder(resp.Body).Decode(&shareRes)
	require.NoError(t, err)
	_ = resp.Body.Close()
	shareID := shareRes["id"].(string)
	require.Equal(t, "pending", shareRes["status"])

	// --- Alice approves ---
	h.login(t, aliceCli, "alice", "password-alice")
	resp = h.doReq(t, aliceCli, http.MethodPost, "/api/shares/"+shareID+"/approve", nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// --- Alice exports ---
	resp = h.doReq(t, aliceCli, http.MethodGet, "/api/shares/"+shareID+"/export", nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
	cskeyBlob, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.NotEmpty(t, cskeyBlob)
	assert.True(t, bytes.HasPrefix(cskeyBlob, []byte("CSKEY\x01")))

	// --- Bob imports ---
	h.login(t, bobCli, "bob", "password-bob")
	resp = h.doReq(t, bobCli, http.MethodPost, "/api/shares/import", bytes.NewReader(cskeyBlob), "application/octet-stream")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var importRes map[string]any
	err = json.NewDecoder(resp.Body).Decode(&importRes)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.NotNil(t, importRes["imported_at"], "imported_at must be set")

	// --- Bob downloads, bytes must match exactly ---
	resp = h.doReq(t, bobCli, http.MethodGet, "/api/files/"+fileID+"/download", nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	downloaded, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, originalBytes, downloaded, "downloaded bytes must equal original plaintext")

	// --- Audit assertions ---
	events := h.queryAuditEvents(t)

	requiredActions := []string{
		"share.requested",
		"share.approved",
		"share.key_exported",
		"share.key_imported",
		"share.downloaded",
	}
	for _, action := range requiredActions {
		ev := findAuditEvent(events, action)
		require.NotNil(t, ev, "expected audit event %q", action)
	}

	// --- wrapped_key never in audit ---
	// Extract wrapped DEK from the .cskey blob for the check.
	decoded, err := sharing.DecodeBlob(cskeyBlob)
	require.NoError(t, err)
	assertNoKeyMaterialInAudit(t, events, decoded.WrappedDEK)
}

// TestShareReject covers the reject path: download returns 403 after rejection.
func TestShareReject(t *testing.T) {
	h := setupE2E(t)

	aliceCli := h.newClient(t)
	bobCli := h.newClient(t)

	aliceID := h.register(t, aliceCli, "alice2", "password-alice2")
	bobID := h.register(t, bobCli, "bob2", "password-bob2")

	h.ensureKeypair(t, aliceID)
	h.ensureKeypair(t, bobID)

	h.login(t, aliceCli, "alice2", "password-alice2")
	originalBytes := makeTestPDF()
	fileID := h.uploadFile(t, aliceCli, "confidential2.pdf", originalBytes)

	h.login(t, bobCli, "bob2", "password-bob2")
	reqBody, _ := json.Marshal(map[string]string{"file_id": fileID})
	resp := h.doReq(t, bobCli, http.MethodPost, "/api/shares", bytes.NewReader(reqBody), "application/json")
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var shareRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&shareRes)
	_ = resp.Body.Close()
	shareID := shareRes["id"].(string)

	// Alice rejects
	h.login(t, aliceCli, "alice2", "password-alice2")
	resp = h.doReq(t, aliceCli, http.MethodPost, "/api/shares/"+shareID+"/reject", nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// Bob's download returns 403 (file exists, no active share)
	h.login(t, bobCli, "bob2", "password-bob2")
	resp = h.doReq(t, bobCli, http.MethodGet, "/api/files/"+fileID+"/download", nil, "")
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = resp.Body.Close()

	// Assert share.rejected audit event
	events := h.queryAuditEvents(t)
	ev := findAuditEvent(events, "share.rejected")
	require.NotNil(t, ev, "expected share.rejected audit event")

	// Assert GetActiveShare returns ErrNotFound
	shareRepo := postgres.NewShareRepo(h.pool)
	_, _, err := shareRepo.GetActiveShare(h.ctx, bobID, uuid.MustParse(fileID))
	require.Error(t, err)
	assert.True(t, errors.Is(err, repository.ErrNotFound) || errors.Is(err, sharing.ErrNoActiveShare),
		"expected ErrNotFound/ErrNoActiveShare, got %v", err)
}

// TestUnauthorizedAccess covers cross-user and invalid import scenarios.
func TestUnauthorizedAccess(t *testing.T) {
	h := setupE2E(t)

	aliceCli := h.newClient(t)
	bobCli := h.newClient(t)
	carolCli := h.newClient(t)

	aliceID := h.register(t, aliceCli, "alice3", "password-alice3")
	bobID := h.register(t, bobCli, "bob3", "password-bob3")
	carolID := h.register(t, carolCli, "carol3", "password-carol3")

	h.ensureKeypair(t, aliceID)
	h.ensureKeypair(t, bobID)
	h.ensureKeypair(t, carolID)

	// Alice uploads a file
	h.login(t, aliceCli, "alice3", "password-alice3")
	originalBytes := makeTestPDF()
	fileID := h.uploadFile(t, aliceCli, "confidential3.pdf", originalBytes)

	// Bob requests access
	h.login(t, bobCli, "bob3", "password-bob3")
	reqBody, _ := json.Marshal(map[string]string{"file_id": fileID, "note": "Please share"})
	resp := h.doReq(t, bobCli, http.MethodPost, "/api/shares", bytes.NewReader(reqBody), "application/json")
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var shareRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&shareRes)
	_ = resp.Body.Close()
	shareID := shareRes["id"].(string)

	// --- Carol (non-owner) tries to approve → 403 ---
	h.login(t, carolCli, "carol3", "password-carol3")
	resp = h.doReq(t, carolCli, http.MethodPost, "/api/shares/"+shareID+"/approve", nil, "")
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = resp.Body.Close()

	// --- Carol (non-owner) tries to export → 403 ---
	resp = h.doReq(t, carolCli, http.MethodGet, "/api/shares/"+shareID+"/export", nil, "")
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = resp.Body.Close()

	// --- Alice approves ---
	h.login(t, aliceCli, "alice3", "password-alice3")
	resp = h.doReq(t, aliceCli, http.MethodPost, "/api/shares/"+shareID+"/approve", nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// --- Alice exports ---
	resp = h.doReq(t, aliceCli, http.MethodGet, "/api/shares/"+shareID+"/export", nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	cskeyBlob, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()

	// --- Bob tries to import without pending/approved request → 404 ---
	// (This tests import with a blob for a request that doesn't exist.)
	fakeReq := sharing.ShareRequest{
		ID:     uuid.New(),
		FileID: uuid.MustParse(fileID),
		Owner: sharing.ShareIdentity{
			Fingerprint: "0000000000000000000000000000000000000000000000000000000000000000",
		},
		Requester: sharing.ShareIdentity{
			Fingerprint: "0000000000000000000000000000000000000000000000000000000000000000",
		},
	}
	dummyBlob, err := sharing.EncodeBlob(fakeReq, []byte("key"), func(d []byte) ([]byte, error) {
		return make([]byte, 256), nil
	})
	require.NoError(t, err)

	h.login(t, bobCli, "bob3", "password-bob3")
	resp = h.doReq(t, bobCli, http.MethodPost, "/api/shares/import", bytes.NewReader(dummyBlob), "application/octet-stream")
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	_ = resp.Body.Close()

	// --- Bob tries to import tampered .cskey → 400 validation_failed ---
	tampered := make([]byte, len(cskeyBlob))
	copy(tampered, cskeyBlob)
	tampered[len(tampered)-1] ^= 0xFF

	h.login(t, bobCli, "bob3", "password-bob3")
	resp = h.doReq(t, bobCli, http.MethodPost, "/api/shares/import", bytes.NewReader(tampered), "application/octet-stream")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errRes map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&errRes)
	_ = resp.Body.Close()
	require.Equal(t, "validation_failed", errRes["error"])

	// --- Alice revokes, then Bob tries to import → 409 invalid_transition ---
	h.login(t, aliceCli, "alice3", "password-alice3")
	resp = h.doReq(t, aliceCli, http.MethodPost, "/api/shares/"+shareID+"/revoke", nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	h.login(t, bobCli, "bob3", "password-bob3")
	resp = h.doReq(t, bobCli, http.MethodPost, "/api/shares/import", bytes.NewReader(cskeyBlob), "application/octet-stream")
	require.Equal(t, http.StatusConflict, resp.StatusCode)
	_ = resp.Body.Close()
}
