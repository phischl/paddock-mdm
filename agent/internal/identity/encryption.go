package identity

import (
	"errors"
	"fmt"
	"io"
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
	return parseEncryptionKey(path, data)
}

func parseEncryptionKey(path string, data []byte) (EncryptionKey, error) {
	if len(data) != secretbox.KeySize {
		return EncryptionKey{}, fmt.Errorf("encryption key %s has %d bytes, want %d", path, len(data), secretbox.KeySize)
	}
	public, err := secretbox.PublicKey(data)
	if err != nil {
		return EncryptionKey{}, err
	}
	return EncryptionKey{Private: data, Public: public}, nil
}

// ErrKeyFileRefused: the key file is a symlink, a special file or belongs to another user and is not used.
var ErrKeyFileRefused = errors.New("key file refused")

// LoadOrCreateGuardedEncryptionKey is LoadOrCreateEncryptionKey for the agent: the file is opened without following a
// symlink, judged and read through the same descriptor (OpenKeyFile), and a refused file is neither read nor replaced.
// The check is returned in every case so the caller can report a finding.
func LoadOrCreateGuardedEncryptionKey(path string) (EncryptionKey, KeyFileCheck, error) {
	c, f := OpenKeyFile(path)
	if c.Refuse {
		return EncryptionKey{}, c, fmt.Errorf("%w: %s is %s", ErrKeyFileRefused, path, c.Finding)
	}
	if f == nil {
		k, err := LoadOrCreateEncryptionKey(path)
		return k, c, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, secretbox.KeySize+1))
	if err != nil {
		return EncryptionKey{}, c, fmt.Errorf("read encryption key: %w", err)
	}
	k, err := parseEncryptionKey(path, data)
	return k, c, err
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
