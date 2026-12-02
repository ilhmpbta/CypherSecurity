package httpapi_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ilhmpbta/CypherSecurity/internal/config"
	"github.com/ilhmpbta/CypherSecurity/internal/files"
	"github.com/ilhmpbta/CypherSecurity/internal/httpapi"
	"github.com/ilhmpbta/CypherSecurity/internal/keys"
	"github.com/ilhmpbta/CypherSecurity/internal/pdfsign"
	"github.com/ilhmpbta/CypherSecurity/internal/repository"
	"github.com/stretchr/testify/assert"
)

type fakeFileService struct {
	uploadFn     func(ctx context.Context, ownerID uuid.UUID, reader io.Reader, contentType, originalName string) (repository.File, error)
	listFn       func(ctx context.Context, ownerID uuid.UUID) ([]files.ListedFile, error)
	listSharedFn func(ctx context.Context, userID uuid.UUID) ([]files.SharedFile, error)
	getFn        func(ctx context.Context, id, userID uuid.UUID) (files.ListedFile, error)
	downloadFn   func(ctx context.Context, id, ownerID uuid.UUID) (io.ReadCloser, repository.File, error)
	openSharedFn func(ctx context.Context, id uuid.UUID, keysSess keys.Session) (io.ReadCloser, repository.File, error)
	deleteFn     func(ctx context.Context, id, ownerID uuid.UUID) error
}

func (f *fakeFileService) Upload(ctx context.Context, ownerID uuid.UUID, r io.Reader, ct, name string) (repository.File, error) {
	if f.uploadFn != nil {
		return f.uploadFn(ctx, ownerID, r, ct, name)
	}
	return repository.File{}, nil
}
func (f *fakeFileService) List(ctx context.Context, ownerID uuid.UUID) ([]files.ListedFile, error) {
	if f.listFn != nil {
		return f.listFn(ctx, ownerID)
	}
	return nil, nil
}
func (f *fakeFileService) ListSharedWithMe(ctx context.Context, userID uuid.UUID) ([]files.SharedFile, error) {
	if f.listSharedFn != nil {
		return f.listSharedFn(ctx, userID)
	}
	return nil, nil
}
func (f *fakeFileService) Get(ctx context.Context, id, userID uuid.UUID) (files.ListedFile, error) {
	if f.getFn != nil {
		return f.getFn(ctx, id, userID)
	}
	return files.ListedFile{}, nil
}
func (f *fakeFileService) Download(ctx context.Context, id, ownerID uuid.UUID) (io.ReadCloser, repository.File, error) {
	if f.downloadFn != nil {
		return f.downloadFn(ctx, id, ownerID)
	}
	return nil, repository.File{}, repository.ErrNotFound
}
func (f *fakeFileService) OpenShared(ctx context.Context, id uuid.UUID, keysSess keys.Session) (io.ReadCloser, repository.File, error) {
	if f.openSharedFn != nil {
		return f.openSharedFn(ctx, id, keysSess)
	}
	return nil, repository.File{}, repository.ErrNotFound
}
func (f *fakeFileService) Delete(ctx context.Context, id, ownerID uuid.UUID) error {
	if f.deleteFn != nil {
		return f.deleteFn(ctx, id, ownerID)
	}
	return nil
}
func (f *fakeFileService) Sign(ctx context.Context, id uuid.UUID, keysSess keys.Session) ([]pdfsign.SignatureVerificationResult, repository.File, error) {
	return nil, repository.File{}, nil
}
func (f *fakeFileService) Verify(ctx context.Context, id, userID uuid.UUID, keysSess keys.Session) ([]pdfsign.SignatureVerificationResult, repository.File, error) {
	return nil, repository.File{}, nil
}

type fakeRecordService struct {
	listFn   func(ctx context.Context, ownerID uuid.UUID) ([]repository.PersonalRecord, error)
	createFn func(ctx context.Context, ownerID uuid.UUID, dataType string, payload map[string]any) (repository.PersonalRecord, error)
}

func (f *fakeRecordService) List(ctx context.Context, ownerID uuid.UUID) ([]repository.PersonalRecord, error) {
	if f.listFn != nil {
		return f.listFn(ctx, ownerID)
	}
	return nil, nil
}
func (f *fakeRecordService) Create(ctx context.Context, ownerID uuid.UUID, dataType string, payload map[string]any) (repository.PersonalRecord, error) {
	if f.createFn != nil {
		return f.createFn(ctx, ownerID, dataType, payload)
	}
	return repository.PersonalRecord{}, nil
}
func (f *fakeRecordService) Update(ctx context.Context, id, ownerID uuid.UUID, dataType string, payload map[string]any) (repository.PersonalRecord, error) {
	return repository.PersonalRecord{}, nil
}
func (f *fakeRecordService) Delete(ctx context.Context, id, ownerID uuid.UUID) error {
	return nil
}

type fakeSessionStoreForFiles struct {
	sess *repository.Session
	err  error
}

func (f *fakeSessionStoreForFiles) Lookup(ctx context.Context, token string) (*repository.Session, error) {
	return f.sess, f.err
}

type fakeUserRepoForFiles struct {
	user repository.User
	err  error
}

func (f *fakeUserRepoForFiles) GetByUsername(ctx context.Context, username string) (repository.User, error) {
	return f.user, f.err
}
func (f *fakeUserRepoForFiles) GetByID(ctx context.Context, id uuid.UUID) (repository.User, error) {
	return f.user, f.err
}
func (f *fakeUserRepoForFiles) Create(ctx context.Context, u, h string) (repository.User, error) {
	return repository.User{}, nil
}

type fakeAuthService struct{}

func (f *fakeAuthService) Register(ctx context.Context, u, p string) (repository.User, error) {
	return repository.User{}, nil
}
func (f *fakeAuthService) Login(ctx context.Context, u, p, ip string) (string, error) {
	return "", nil
}
func (f *fakeAuthService) Logout(ctx context.Context, token string) error {
	return nil
}

func TestFilesDownloadExistenceLeakPrevention(t *testing.T) {
	svc := &fakeFileService{
		downloadFn: func(ctx context.Context, id, ownerID uuid.UUID) (io.ReadCloser, repository.File, error) {
			return nil, repository.File{}, repository.ErrNotFound
		},
	}

	userID := uuid.New()
	router := httpapi.NewRouter(httpapi.Deps{
		AuthSvc: &fakeAuthService{},
		FileSvc: svc,
		UserRepo: &fakeUserRepoForFiles{
			user: repository.User{ID: userID, Username: "test"},
		},
		SessionStore: &fakeSessionStoreForFiles{
			sess: &repository.Session{ID: uuid.New(), UserID: userID, ExpiresAt: time.Now().Add(time.Hour)},
		},
		Config: &config.Config{},
	})

	req, _ := http.NewRequest("GET", "/api/files/"+uuid.New().String()+"/download", nil)
	req.AddCookie(&http.Cookie{Name: "session_id", Value: "token"})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	// Assert 404 (NOT 403)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.NotEqual(t, http.StatusForbidden, rec.Code)
}

func TestFilesListUnauthenticated(t *testing.T) {
	router := httpapi.NewRouter(httpapi.Deps{
		AuthSvc:      &fakeAuthService{},
		FileSvc:      &fakeFileService{},
		UserRepo:     &fakeUserRepoForFiles{},
		SessionStore: &fakeSessionStoreForFiles{err: repository.ErrNotFound},
		Config:       &config.Config{},
	})

	req, _ := http.NewRequest("GET", "/api/files", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestRecordsListUnauthenticated(t *testing.T) {
	router := httpapi.NewRouter(httpapi.Deps{
		AuthSvc:      &fakeAuthService{},
		RecordSvc:    &fakeRecordService{},
		UserRepo:     &fakeUserRepoForFiles{},
		SessionStore: &fakeSessionStoreForFiles{err: repository.ErrNotFound},
		Config:       &config.Config{},
	})

	req, _ := http.NewRequest("GET", "/api/records", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}
