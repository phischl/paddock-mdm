package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCheckKeyFile covers both key files (sign.key and enc.key) with every case of the check.
func TestCheckKeyFile(t *testing.T) {
	for _, name := range []string{"sign.key", "enc.key"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			euid := os.Geteuid()

			if c := checkKeyFile(path, euid); c.Finding != "" || c.Refuse {
				t.Fatalf("missing file: %+v", c)
			}

			write := func(mode os.FileMode) {
				t.Helper()
				_ = os.Remove(path)
				if err := os.WriteFile(path, []byte("k"), mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
			}
			write(0o600)
			if c := checkKeyFile(path, euid); c.Finding != "" || c.Refuse || c.Repaired {
				t.Fatalf("clean file: %+v", c)
			}

			for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o666} {
				write(mode)
				c := checkKeyFile(path, euid)
				if c.Finding != KeyFileLooseMode || c.Refuse || !c.Repaired {
					t.Fatalf("mode %o: %+v", mode, c)
				}
				if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
					t.Fatalf("mode %o not repaired: %o", mode, fi.Mode().Perm())
				}
			}

			write(0o600)
			if c := checkKeyFile(path, euid+1); c.Finding != KeyFileWrongOwner || !c.Refuse || c.Repaired {
				t.Fatalf("wrong owner: %+v", c)
			}
			write(0o644)
			if c := checkKeyFile(path, euid+1); c.Finding != KeyFileWrongOwner || !c.Refuse {
				t.Fatalf("wrong owner and loose mode: %+v", c)
			}
			if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
				t.Fatalf("a refused file must be left untouched, mode %o", fi.Mode().Perm())
			}

			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("k"), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(path)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			if c := checkKeyFile(path, euid); c.Finding != KeyFileNotRegular || !c.Refuse {
				t.Fatalf("symlink: %+v", c)
			}

			_ = os.Remove(path)
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if c := checkKeyFile(path, euid); c.Finding != KeyFileNotRegular || !c.Refuse {
				t.Fatalf("directory: %+v", c)
			}
		})
	}
}
