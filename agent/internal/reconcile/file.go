package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
)

// File reconciles file resources: content, mode, owner and group.
type File struct {
	Sys     System
	Managed *Managed
}

// Type implements Reconciler.
func (f *File) Type() string { return bundle.TypeFile }

// fileSpec is a validated file resource; data are its bytes (Content or the decoded ContentBase64).
type fileSpec struct {
	bundle.FileSpec
	data     []byte
	mode     fs.FileMode
	uid, gid int
}

func (f *File) spec(r bundle.Resource) (fileSpec, error) {
	var s fileSpec
	if err := json.Unmarshal(r.Spec, &s.FileSpec); err != nil {
		return s, fmt.Errorf("invalid file spec: %w", err)
	}
	// Defence in depth: the server enforces the same policy before it signs a bundle; the triggers are re-validated
	// with the same closed list (plan M22 decisions 8 and 71).
	if err := errors.Join(policy.ValidatePath(s.Path), policy.ValidateMode(s.Mode), policy.ValidateOwner(s.Owner),
		policy.ValidateOwner(s.Group), policy.ValidateCAFile(s.Path, s.Mode, s.Owner, s.Group),
		policy.ValidateTriggers(s.Triggers)); err != nil {
		return s, err
	}
	var err error
	if s.data, err = s.Bytes(); err != nil {
		return s, err
	}
	if sum := sha256.Sum256(s.data); hex.EncodeToString(sum[:]) != s.ContentSHA256 {
		return s, errors.New("content does not match content_sha256")
	}
	mode, _ := strconv.ParseUint(s.Mode, 8, 32) // validated above
	s.mode = fs.FileMode(mode)
	if s.uid, err = f.Sys.LookupUser(s.Owner); err != nil {
		return s, fmt.Errorf("owner %s: %w", s.Owner, err)
	}
	if s.gid, err = f.Sys.LookupGroup(s.Group); err != nil {
		return s, fmt.Errorf("group %s: %w", s.Group, err)
	}
	return s, nil
}

// Triggers returns the triggers of file resource r, nil if its spec is invalid.
func (f *File) Triggers(r bundle.Resource) []string {
	var s bundle.FileSpec
	if json.Unmarshal(r.Spec, &s) != nil || policy.ValidateTriggers(s.Triggers) != nil {
		return nil
	}
	return s.Triggers
}

// Plan implements Reconciler.
func (f *File) Plan(_ context.Context, r bundle.Resource) ([]string, error) {
	s, err := f.spec(r)
	if err != nil {
		return nil, err
	}
	return f.plan(s)
}

func (f *File) plan(s fileSpec) ([]string, error) {
	data, info, err := f.Sys.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{"create"}, nil
	}
	if err != nil {
		return nil, err
	}
	if data == nil {
		return []string{"replace " + info.Mode().Type().String()}, nil
	}
	var changes []string
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != s.ContentSHA256 {
		changes = append(changes, "content")
	}
	if info.Mode().Perm() != s.mode || info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		changes = append(changes, fmt.Sprintf("mode %04o → %04o", info.Mode().Perm(), s.mode))
	}
	uid, gid := f.Sys.Owner(info)
	if uid != s.uid {
		changes = append(changes, fmt.Sprintf("owner %d → %s", uid, s.Owner))
	}
	if gid != s.gid {
		changes = append(changes, fmt.Sprintf("group %d → %s", gid, s.Group))
	}
	return changes, nil
}

// Apply implements Reconciler. The file is always rewritten as a whole, so content, mode and owner change in one
// atomic rename. Its triggers become pending before the write, so that a crash after the write cannot lose them; a
// failed write takes back the ones it added (plan M22 decision 10).
func (f *File) Apply(ctx context.Context, r bundle.Resource) Result {
	s, err := f.spec(r)
	if err != nil {
		return errorResult(r.ID, err)
	}
	res := apply(ctx, r, func(context.Context, bundle.Resource) ([]string, error) { return f.plan(s) }, func([]string) error {
		added, err := f.Managed.AddPending(s.Triggers)
		if err != nil {
			return err
		}
		if err := f.Sys.WriteFileAtomic(s.Path, s.data, s.mode, s.uid, s.gid); err != nil {
			return errors.Join(err, f.Managed.RemovePending(added...))
		}
		return f.Managed.Record(s.Path, s.ContentSHA256, s.Triggers)
	})
	// An unchanged file whose trigger list changed: a later removal must run the triggers it names now.
	if _, managed := f.Managed.Files[s.Path]; res.Status == OK && managed {
		if err := f.Managed.Record(s.Path, s.ContentSHA256, s.Triggers); err != nil {
			return errorResult(r.ID, err)
		}
	}
	return res
}

// RemovalTriggers are the triggers a removal of the managed file at path runs: those it named when Paddock last
// wrote it, and update_ca_certificates for a file below the CA root (plan M22 decision 14).
func (f *File) RemovalTriggers(path string) []string {
	ts := slices.Clone(f.Managed.Triggers[path])
	if strings.HasPrefix(path, policy.CARoot) && !slices.Contains(ts, policy.TriggerUpdateCACertificates) {
		ts = append(ts, policy.TriggerUpdateCACertificates)
	}
	return ts
}

// Remove deletes a file that left the bundle if Paddock wrote it and nobody changed it since; its RemovalTriggers
// become pending and its removal record (plan M22 decision 74) is written before the deletion. It returns ErrModified (and keeps the file) if the content differs from what
// Paddock wrote, and ErrDenied (and keeps the file without reading it) if the policy now denies its path. Either way
// the file is no longer managed afterwards.
func (f *File) Remove(path string) error {
	sum, ok := f.Managed.Files[path]
	if !ok {
		return nil
	}
	if policy.ValidatePath(path) != nil {
		if err := f.Managed.Forget(path); err != nil {
			return err
		}
		return ErrDenied
	}
	data, _, err := f.Sys.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Deleted locally: what the triggers react to is gone all the same.
		if _, err := f.Managed.AddRemoval(path, f.RemovalTriggers(path)); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		cur := sha256.Sum256(data)
		if data == nil || hex.EncodeToString(cur[:]) != sum {
			if err := f.Managed.Forget(path); err != nil {
				return err
			}
			return ErrModified
		}
		triggers := f.RemovalTriggers(path)
		prev := f.Managed.removalState(path, triggers)
		added, err := f.Managed.AddRemoval(path, triggers)
		if err != nil {
			return err
		}
		if err := f.Sys.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(err, f.Managed.undoRemoval(path, prev, added))
		}
	}
	return f.Managed.Forget(path)
}

// ErrModified is the message of a removed file resource whose file was changed locally (plan M2b decision 10).
var ErrModified = errors.New("left_modified_file")

// ErrDenied is the message of a removed file resource whose path the policy now denies: the file stays as it is
// and is no longer managed (ADR 0034 decision 2).
var ErrDenied = errors.New("left_denied_file")
