package identity

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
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

// CheckKeyFile inspects a private key file. See OpenKeyFile.
func CheckKeyFile(path string) KeyFileCheck {
	c, f := OpenKeyFile(path)
	if f != nil {
		_ = f.Close()
	}
	return c
}

// OpenKeyFile opens a private key file without following a symlink and judges the open descriptor, so that type,
// owner, mode and every later read refer to the same file (no check-then-use race). A loose mode on a regular file
// of the effective user is repaired with fchmod 0600: the content is unchanged and the file stays usable. A symlink,
// special file or file of another user is not repaired: whoever owns it or controls its target may have read or
// replaced the key, so a chown would only legitimize it. The file is returned for reading unless it is absent or
// refused; the caller closes it.
func OpenKeyFile(path string) (KeyFileCheck, *os.File) {
	return openKeyFile(path, os.Geteuid())
}

func openKeyFile(path string, euid int) (KeyFileCheck, *os.File) {
	c := KeyFileCheck{Path: path}
	// O_NONBLOCK keeps a FIFO from blocking the open; it has no effect on regular files.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.Finding, c.Refuse = KeyFileNotRegular, true
		}
		return c, nil
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = f.Close()
		c.Finding, c.Refuse = KeyFileNotRegular, true
		return c, nil
	}
	if int(st.Uid) != euid {
		_ = f.Close()
		c.Finding, c.Refuse = KeyFileWrongOwner, true
		return c, nil
	}
	if st.Mode&0o077 != 0 {
		c.Finding = KeyFileLooseMode
		if err := f.Chmod(0o600); err != nil {
			c.RepairErr = err
		} else {
			c.Repaired = true
		}
	}
	return c, f
}
