package identity

import (
	"errors"
	"fmt"
	"os"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/pkg/secretbox"
)

// EncryptionKey is the device encryption key the server seals configuration secrets to (plan M22 decision 16). Private
// never leaves the device; Public is reported in the check-in.
type EncryptionKey struct {
	Private []byte
	Public  []byte
}

// LoadEncryptionKey reads the raw X25519 private key at path.
func LoadEncryptionKey(path string) (EncryptionKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path of the agent layout
	if err != nil {
		return EncryptionKey{}, fmt.Errorf("read encryption key: %w", err)
	}
	if len(data) != secretbox.KeySize {
		return EncryptionKey{}, fmt.Errorf("encryption key %s has %d bytes, want %d", path, len(data), secretbox.KeySize)
	}
	public, err := secretbox.PublicKey(data)
	if err != nil {
		return EncryptionKey{}, err
	}
	return EncryptionKey{Private: data, Public: public}, nil
}

// LoadOrCreateEncryptionKey loads the key at path or, if there is none, generates and stores a new one with mode 0600
// in a 0700 directory. A file that exists but is not a key is an error and is left alone: replacing it would hide a
// change of the identity directory.
func LoadOrCreateEncryptionKey(path string) (EncryptionKey, error) {
	k, err := LoadEncryptionKey(path)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return k, err
	}
	private, public, err := secretbox.GenerateKey()
	if err != nil {
		return EncryptionKey{}, err
	}
	if err := fsutil.WriteFile(path, private, 0o600, 0o700); err != nil {
		return EncryptionKey{}, fmt.Errorf("store encryption key: %w", err)
	}
	return EncryptionKey{Private: private, Public: public}, nil
}
