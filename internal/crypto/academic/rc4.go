package academic

import (
	"crypto/rc4"
	"errors"
	"fmt"
)

func EncryptRC4(key, plaintext []byte) (iv, ct []byte, err error) {
	if len(key) == 0 {
		return nil, nil, errors.New("academic: RC4: empty key")
	}
	stream, err := rc4.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("academic: RC4: %w", err)
	}

	ct = make([]byte, len(plaintext))
	stream.XORKeyStream(ct, plaintext)
	return nil, ct, nil
}

func DecryptRC4(key, iv, ct []byte) ([]byte, error) {
	if iv != nil {
		return nil, errors.New("academic: RC4: IV must be nil")
	}
	if len(key) == 0 {
		return nil, errors.New("academic: RC4: empty key")
	}
	stream, err := rc4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("academic: RC4: %w", err)
	}

	plaintext := make([]byte, len(ct))
	stream.XORKeyStream(plaintext, ct)
	return plaintext, nil
}
