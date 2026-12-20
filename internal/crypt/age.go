package crypt

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
)

const (
	hybridKeyPrefix = "AGE-SECRET-KEY-PQ-1"
	x25519KeyPrefix = "AGE-SECRET-KEY-1"
)

var (
	// mocks for tests
	ageGenerateHybridIdentity = age.GenerateHybridIdentity
	ageEncrypt                = age.Encrypt
	ageDecrypt                = age.Decrypt
	ioWriteString             = io.WriteString
	ioCopy                    = io.Copy
)

// AgeInterface implement Age.
type AgeInterface interface {
	Encrypt(string) (string, error)
	Decrypt(string) (string, error)
	GetPrivateKey() string
	Kind() string
}

// Age stores age encryption identity.
type Age struct {
	identity   age.Identity
	recipient  age.Recipient
	privateKey string
}

// NewAge returns new instance of Age.
// If key is empty, new ML-KEM-768 + X25519 identity is generated, otherwise
// identity is parsed from key (ML-KEM-768 + X25519 or X25519).
func NewAge(key string) (AgeInterface, error) {
	if key == "" {
		generated, err := ageGenerateHybridIdentity()
		if err != nil {
			return nil, err
		}
		key = generated.String()
	}
	var identity age.Identity
	var err error
	switch {
	case strings.HasPrefix(key, hybridKeyPrefix):
		identity, err = age.ParseHybridIdentity(key)
	case strings.HasPrefix(key, x25519KeyPrefix):
		identity, err = age.ParseX25519Identity(key)
	default:
		err = fmt.Errorf("unsupported key format")
	}
	if err != nil {
		return nil, err
	}
	return &Age{identity: identity, recipient: recipient(identity), privateKey: key}, nil
}

// recipient returns age recipient (public key) of identity.
func recipient(identity age.Identity) age.Recipient {
	if hybrid, ok := identity.(*age.HybridIdentity); ok {
		return hybrid.Recipient()
	}
	return identity.(*age.X25519Identity).Recipient()
}

// Encrypt encrypts input data.
// Encrypt will return encrypted data and error.
// Encrypted data is base64 decoded.
func (c *Age) Encrypt(data string) (string, error) {
	if data == "" {
		return "", fmt.Errorf("empty data")
	}
	out := &bytes.Buffer{}
	w, err := ageEncrypt(out, c.recipient)
	if err != nil {
		return "", err
	}
	if _, err := ioWriteString(w, data); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(out.Bytes()), nil
}

// Decrypt decrypts input data.
// Decrypt will return plain text data and error.
// Decrypt expect that input data is base64 encoded.
func (c *Age) Decrypt(data string) (string, error) {
	if data == "" {
		return "", fmt.Errorf("empty data")
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return "", err
	}

	r, err := ageDecrypt(bytes.NewReader(decodedBytes), c.identity)
	if err != nil {
		return "", err
	}

	out := &bytes.Buffer{}
	if _, err := ioCopy(out, r); err != nil {
		return "", err
	}
	return out.String(), nil
}

// GetPrivateKey returns age private key.
func (c *Age) GetPrivateKey() string {
	return c.privateKey
}

// Kind returns encryption kind of the key, mlkem768x25519 (post-quantum) or X25519.
func (c *Age) Kind() string {
	if _, ok := c.identity.(*age.HybridIdentity); ok {
		return "mlkem768x25519"
	}
	return "X25519"
}
