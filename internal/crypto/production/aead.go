package production

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var _ io.WriteCloser = (*streamWriter)(nil)
var _ io.Reader = (*streamReader)(nil)

const (
	chunkSize     = 1 << 20
	baseNonceSize = 12
	tagSize       = 16
)

func chunkNonce(base []byte, i uint64) []byte {
	nonce := make([]byte, baseNonceSize)
	copy(nonce, base)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], i)
	for j := range counter {
		nonce[4+j] ^= counter[j]
	}
	return nonce
}

func chunkAAD(i uint64) []byte {
	aad := make([]byte, 8)
	binary.BigEndian.PutUint64(aad, i)
	return aad
}

func newGCM(dek []byte, operation string) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("production: %s: AES-256: %w", operation, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("production: %s: create GCM: %w", operation, err)
	}
	if gcm.NonceSize() != baseNonceSize || gcm.Overhead() != tagSize {
		return nil, fmt.Errorf("production: %s: unexpected GCM parameters: nonce size %d, tag size %d", operation, gcm.NonceSize(), gcm.Overhead())
	}
	return gcm, nil
}

func NewWriter(w io.Writer, dek []byte) (io.WriteCloser, error) {
	if len(dek) != 32 {
		return nil, fmt.Errorf("production: NewWriter: DEK must be 32 bytes, got %d", len(dek))
	}
	if w == nil {
		return nil, errors.New("production: NewWriter: writer must not be nil")
	}
	gcm, err := newGCM(dek, "NewWriter")
	if err != nil {
		return nil, err
	}

	base := make([]byte, baseNonceSize)
	if _, err := io.ReadFull(rand.Reader, base); err != nil {
		return nil, fmt.Errorf("production: NewWriter: generate base nonce: %w", err)
	}
	if err := writeFull(w, base); err != nil {
		return nil, fmt.Errorf("production: NewWriter: write base nonce: %w", err)
	}

	return &streamWriter{
		w:    w,
		gcm:  gcm,
		base: base,
		buf:  make([]byte, 0, chunkSize),
	}, nil
}

type streamWriter struct {
	w       io.Writer
	gcm     cipher.AEAD
	base    []byte
	counter uint64
	buf     []byte
	closed  bool
	err     error
}

func (w *streamWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("production: write after Close")
	}
	if w.err != nil {
		return 0, w.err
	}

	consumed := 0
	for len(p) > 0 {
		toCopy := chunkSize - len(w.buf)
		if toCopy > len(p) {
			toCopy = len(p)
		}
		w.buf = append(w.buf, p[:toCopy]...)
		p = p[toCopy:]
		consumed += toCopy
		if len(w.buf) == chunkSize {
			ct := w.gcm.Seal(nil, chunkNonce(w.base, w.counter), w.buf, chunkAAD(w.counter))
			if err := writeFull(w.w, ct); err != nil {
				w.err = fmt.Errorf("production: write: %w", err)
				return consumed, w.err
			}
			w.buf = w.buf[:0]
			w.counter++
		}
	}
	return consumed, nil
}

func (w *streamWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.err != nil {
		return w.err
	}
	if len(w.buf) == 0 {
		return nil
	}

	ct := w.gcm.Seal(nil, chunkNonce(w.base, w.counter), w.buf, chunkAAD(w.counter))
	if err := writeFull(w.w, ct); err != nil {
		w.err = fmt.Errorf("production: close: %w", err)
		return w.err
	}
	w.buf = nil
	return nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return errors.New("invalid write count")
		}
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func NewReader(r io.Reader, dek []byte) (io.Reader, error) {
	if len(dek) != 32 {
		return nil, fmt.Errorf("production: NewReader: DEK must be 32 bytes, got %d", len(dek))
	}
	if r == nil {
		return nil, errors.New("production: NewReader: reader must not be nil")
	}
	gcm, err := newGCM(dek, "NewReader")
	if err != nil {
		return nil, err
	}

	base := make([]byte, baseNonceSize)
	if _, err := io.ReadFull(r, base); err != nil {
		return nil, fmt.Errorf("production: NewReader: reading base nonce: %w", err)
	}
	return &streamReader{
		r:    r,
		gcm:  gcm,
		base: base,
		buf:  make([]byte, chunkSize+tagSize),
	}, nil
}

type streamReader struct {
	r       io.Reader
	gcm     cipher.AEAD
	base    []byte
	counter uint64
	buf     []byte
	current []byte
	dead    bool
	err     error
}

func (r *streamReader) Read(p []byte) (int, error) {
	if r.dead {
		return 0, r.err
	}
	if len(p) == 0 {
		return 0, nil
	}

	for len(r.current) == 0 {
		n, err := io.ReadFull(r.r, r.buf)
		switch {
		case err == io.EOF && n == 0:
			r.dead = true
			r.err = io.EOF
			return 0, r.err
		case err == io.ErrUnexpectedEOF:
			if n < tagSize {
				r.dead = true
				r.err = fmt.Errorf("production: read: truncated chunk: %w", err)
				return 0, r.err
			}
		case err != nil:
			r.dead = true
			r.err = fmt.Errorf("production: read: %w", err)
			return 0, r.err
		}

		nonce := chunkNonce(r.base, r.counter)
		aad := chunkAAD(r.counter)
		plaintext, openErr := r.gcm.Open(nil, nonce, r.buf[:n], aad)
		if openErr != nil {
			r.dead = true
			r.err = fmt.Errorf("production: read: chunk %d authentication failed: %w", r.counter, openErr)
			return 0, r.err
		}
		r.counter++
		r.current = plaintext
	}

	n := copy(p, r.current)
	r.current = r.current[n:]
	if len(r.current) == 0 {
		r.current = nil
	}
	return n, nil
}
