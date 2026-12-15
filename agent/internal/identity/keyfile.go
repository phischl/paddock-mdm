package identity

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// Findings of CheckKeyFile.
const (
	// KeyFileNotRegular: the path is a symlink, directory or other special file.
	KeyFileNotRegular = "not_regular_file"
	// KeyFileWrongOwner: the file belongs to another user than the one the agent runs as.
	KeyFileWrongOwner = "wrong_owner"
	// KeyFileLooseMode: group or world bits are set.
	KeyFileLooseMode = "loose_mode"
)

// KeyFileCheck is the outcome of CheckKeyFile for one key file.
type KeyFileCheck struct {
	Path string
	// Finding is empty when the file is absent or as expected.
	Finding string
	// Refuse tells the caller not to use the file. A loose mode is repaired and never refused.
	Refuse bool
	// Repaired is set when the mode was reset to 0600.
	Repaired bool
	// RepairErr is the reason a repair of a loose mode failed; the file is then still used.
	RepairErr error
}

// CheckKeyFile inspects a private key file without following symlinks. A loose mode on a regular file of the
// effective user is repaired with chmod 0600: the content is unchanged and the file stays usable. A symlink, special
// file or file of another user is not repaired: whoever owns it or controls its target may have read or replaced the
// key, so a chown would only legitimize it.
func CheckKeyFile(path string) KeyFileCheck {
	return checkKeyFile(path, os.Geteuid())
}

func checkKeyFile(path string, euid int) KeyFileCheck {
	c := KeyFileCheck{Path: path}
	fi, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.Finding, c.Refuse = KeyFileNotRegular, true
		}
		return c
	}
	if !fi.Mode().IsRegular() {
		c.Finding, c.Refuse = KeyFileNotRegular, true
		return c
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != euid {
		c.Finding, c.Refuse = KeyFileWrongOwner, true
		return c
	}
	if fi.Mode().Perm()&0o077 != 0 {
		c.Finding = KeyFileLooseMode
		if err := os.Chmod(path, 0o600); err != nil {
			c.RepairErr = err
		} else {
			c.Repaired = true
		}
	}
	return c
}
