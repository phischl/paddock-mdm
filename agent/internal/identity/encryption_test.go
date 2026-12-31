package identity

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/phischl/paddock-mdm/pkg/secretbox"
)

func TestLoadOrCreateEncryptionKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity", "enc.key")
	k1, err := LoadOrCreateEncryptionKey(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != secretbox.KeySize {
		t.Fatalf("key file %v; want mode 0600 and %d bytes", fi, secretbox.KeySize)
	}
	if di, _ := os.Stat(filepath.Dir(path)); di.Mode().Perm() != 0o700 {
		t.Fatalf("key directory mode %v; want 0700", di.Mode().Perm())
	}
	k2, err := LoadOrCreateEncryptionKey(path)
	if err != nil || !bytes.Equal(k1.Private, k2.Private) || !bytes.Equal(k1.Public, k2.Public) {
		t.Fatalf("reload changed the key: %v", err)
	}
	enc, ct, err := secretbox.Seal(k1.Public, "d", "s", 1, []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := secretbox.Open(k2.Private, "d", "s", 1, enc, ct); err != nil || string(got) != "v" {
		t.Fatalf("stored key does not open its own seal: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	k3, err := LoadOrCreateEncryptionKey(path)
	if err != nil || bytes.Equal(k3.Public, k1.Public) {
		t.Fatalf("a deleted key was not replaced by a new one: %v", err)
	}
}

func TestLoadEncryptionKeyRejects(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"empty": {},
		"short": bytes.Repeat([]byte{1}, secretbox.KeySize-1),
		"long":  bytes.Repeat([]byte{1}, secretbox.KeySize+1),
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateEncryptionKey(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
			t.Errorf("%s: the file was replaced", name)
		}
	}
}
