// Package managedconfig holds the rules of managed files and systemd units (plan M2a decisions 7 and 8): content
// limits and which definition applies to a device. Which paths, modes, owners and units are allowed is decided by
// pkg/policy.
package managedconfig

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
)

// MaxContentBytes bounds the content of a managed file.
const MaxContentBytes = 64 << 10

// MaxBase64Bytes bounds the decoded content of a managed file with base64 content, MaxBase64Files the number of such
// files per organization (plan M22 decision 5).
const (
	MaxBase64Bytes = 512 << 10
	MaxBase64Files = 32
)

// MaxBase64BytesPerOrg bounds the decoded bytes of all managed files with base64 content of one organization (plan
// M22 decision 65): with the double base64 of payload and envelope (16/9) it keeps base64 content at about 7.1 MiB of
// the agent's 16 MiB bundle limit.
const MaxBase64BytesPerOrg = 4 << 20

// Base64DecodedSize is the decoded size of strict padded standard base64, the same formula as the SQL of
// Base64ManagedFileUsage.
func Base64DecodedSize(content string) int64 {
	return int64(len(content)/4*3 - (len(content) - len(strings.TrimRight(content, "="))))
}

// Content encodings of a managed file (managed_file.content_encoding): text is the file itself, base64 the standard
// base64 of its bytes.
const (
	EncodingText   = "text"
	EncodingBase64 = "base64"
)

// Content errors. The path, mode, owner and unit rules are in pkg/policy, shared with the agent.
var (
	ErrInvalidContent        = errors.New("content must be UTF-8 text without NUL characters")
	ErrContentTooLarge       = errors.New("content must be at most 64 KiB")
	ErrInvalidEncoding       = errors.New("content_encoding must be text or base64")
	ErrInvalidBase64         = errors.New("content must be standard base64 (RFC 4648 with padding) when content_encoding is base64")
	ErrBase64TooLarge        = errors.New("base64 content must decode to at most 512 KiB")
	ErrInvalidCACertificates = errors.New("a file below the CA root must contain one or more PEM CERTIFICATE blocks and nothing else")
)

// ValidateEncodedContent checks the content of a managed file under its encoding and returns its bytes: text content
// under ValidateContent, base64 content as strict standard base64 of at most MaxBase64Bytes.
func ValidateEncodedContent(content, encoding string) ([]byte, error) {
	switch encoding {
	case EncodingText:
		return []byte(content), ValidateContent(content)
	case EncodingBase64:
		// The decoded size bounds the encoded length; checking it first keeps a huge request from being decoded.
		if base64.StdEncoding.DecodedLen(len(content)) > MaxBase64Bytes+2 {
			return nil, ErrBase64TooLarge
		}
		// The decoder skips line breaks; refusing them keeps one stored form per file.
		data, err := base64.StdEncoding.Strict().DecodeString(content)
		if err != nil || strings.ContainsAny(content, "\r\n") {
			return nil, ErrInvalidBase64
		}
		if len(data) > MaxBase64Bytes {
			return nil, ErrBase64TooLarge
		}
		return data, nil
	}
	return nil, ErrInvalidEncoding
}

// ValidateCACertificates checks the bytes of a file below the CA root (plan M22 decision 5): one or more PEM
// CERTIFICATE blocks that crypto/x509 parses, with nothing but whitespace around them.
func ValidateCACertificates(data []byte) error {
	rest := data
	n := 0
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return ErrInvalidCACertificates
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return ErrInvalidCACertificates
		}
		n++
		rest = next
	}
	if n == 0 || len(bytes.TrimSpace(rest)) > 0 {
		return ErrInvalidCACertificates
	}
	return nil
}

// ValidateContent checks size and encoding of the file content.
func ValidateContent(c string) error {
	if len(c) > MaxContentBytes {
		return ErrContentTooLarge
	}
	if !utf8.ValidString(c) || strings.ContainsRune(c, 0) {
		return ErrInvalidContent
	}
	return nil
}

// File is a managed file definition. GroupID nil means every device of the organization. ContentEncoding is
// EncodingText or EncodingBase64 ("" counts as text); Triggers are validated by policy.ValidateTriggers.
type File struct {
	ID              uuid.UUID
	GroupID         *uuid.UUID
	Path            string
	Mode            string
	Owner           string
	Group           string
	Content         string
	ContentEncoding string
	Triggers        []string
}

// Unit is a managed systemd unit definition. GroupID nil means every device of the organization.
type Unit struct {
	ID      uuid.UUID
	GroupID *uuid.UUID
	Unit    string
	Enabled bool
	Active  bool
}

// NeedsTriggerAgent reports whether a file uses what agents before the trigger release cannot apply (ADR 0062
// decision 6, plan M22 decision 7): triggers, base64 content or a path below the CA root.
func NeedsTriggerAgent(f File) bool {
	return len(f.Triggers) > 0 || f.ContentEncoding == EncodingBase64 || strings.HasPrefix(f.Path, policy.CARoot)
}

// TriggerAgent is the first agent release that applies file triggers, base64 content and files below the CA root
// (ADR 0062 decision 6, plan M22 decision 7). An older agent would refuse such a file or write it without its
// reaction, so it does not get it. A development build counts as current (buildinfo.OlderRelease), so development
// stacks and the device simulator get the files.
const TriggerAgent = "0.1.0-alpha.13"

// GateFiles leaves out of e the files that an agent of version agentVersion cannot apply (NeedsTriggerAgent) and
// returns them. The compiler and the effective configuration of a device share it, so both show what the agent gets.
func GateFiles(e Effective, agentVersion string) (Effective, []File) {
	if !buildinfo.OlderRelease(agentVersion, TriggerAgent) {
		return e, nil
	}
	var omitted []File
	kept := make([]File, 0, len(e.Files))
	for _, f := range e.Files {
		if NeedsTriggerAgent(f) {
			omitted = append(omitted, f)
		} else {
			kept = append(kept, f)
		}
	}
	e.Files = kept
	return e, omitted
}

// RefusedTrigger is a stored file trigger that RefuseTriggers leaves out.
type RefusedTrigger struct {
	Path    string
	Trigger string
}

// RefuseTriggers leaves out the file triggers that fail policy.ValidateTrigger and keeps the file with its remaining
// triggers in stored order: a trigger stored before the check became stricter would make the agent refuse the whole
// file resource, and leaving the file out would make the agent delete a valid deployed file (plan M22 decision 123).
// It never writes to e.Files or a File.Triggers of its input: both back the definitions that every device of a
// compile shares.
func RefuseTriggers(e Effective) (Effective, []RefusedTrigger) {
	var refused []RefusedTrigger
	var files []File
	for i, f := range e.Files {
		kept := make([]string, 0, len(f.Triggers))
		for _, t := range f.Triggers {
			if policy.ValidateTrigger(t) == nil {
				kept = append(kept, t)
				continue
			}
			refused = append(refused, RefusedTrigger{Path: f.Path, Trigger: t})
		}
		if len(kept) == len(f.Triggers) {
			continue
		}
		if files == nil {
			files = slices.Clone(e.Files)
		}
		if len(kept) == 0 {
			kept = nil
		}
		files[i].Triggers = kept
	}
	if files != nil {
		e.Files = files
	}
	return e, refused
}

// RefuseUnits leaves out of e the managed units that fail policy.ValidateManagedUnit and returns them: a unit stored
// before the check became stricter never reaches an agent, which would refuse it (plan M22 decision 72).
func RefuseUnits(e Effective) (Effective, []Unit) {
	var refused []Unit
	kept := make([]Unit, 0, len(e.Units))
	for _, u := range e.Units {
		if policy.ValidateManagedUnit(u.Unit) != nil {
			refused = append(refused, u)
			continue
		}
		kept = append(kept, u)
	}
	e.Units = kept
	return e, refused
}

// Omitted is what Deliverable leaves out of an Effective, per step.
type Omitted struct {
	TooOld   []File // GateFiles
	Triggers []RefusedTrigger
	Units    []Unit
}

// Deliverable is the part of e that a device with agent version agentVersion receives: GateFiles, RefuseTriggers and
// RefuseUnits in this order. The compiler renders it and the effective configuration of a device shows it, so the
// view and the bundle cannot drift apart (PDK-1429).
func Deliverable(e Effective, agentVersion string) (Effective, Omitted) {
	var o Omitted
	e, o.TooOld = GateFiles(e, agentVersion)
	e, o.Triggers = RefuseTriggers(e)
	e, o.Units = RefuseUnits(e)
	return e, o
}

// Conflict reports definitions of several device groups for the same resource; Winner applies.
type Conflict struct {
	Resource string // "file:<path>" or "unit:<name>"
	Winner   uuid.UUID
	Losers   []uuid.UUID
}

// Effective is the managed configuration that applies to one device, sorted by resource ID.
type Effective struct {
	Files     []File
	Units     []Unit
	Conflicts []Conflict
}

// Resolve selects the definitions that apply to a device that is a member of groups. Per path or unit the most
// specific scope wins (device group over organization); among several device groups the definition with the
// lexicographically smallest ID wins and the others are reported as a conflict — never merged.
func Resolve(files []File, units []Unit, groups []uuid.UUID) Effective {
	var e Effective
	var fileConflicts, unitConflicts []Conflict
	e.Files, fileConflicts = resolve(files, groups, func(f File) (string, uuid.UUID, *uuid.UUID) {
		return "file:" + f.Path, f.ID, f.GroupID
	})
	e.Units, unitConflicts = resolve(units, groups, func(u Unit) (string, uuid.UUID, *uuid.UUID) {
		return "unit:" + u.Unit, u.ID, u.GroupID
	})
	e.Conflicts = append(e.Conflicts, fileConflicts...)
	e.Conflicts = append(e.Conflicts, unitConflicts...)
	return e
}

// ResolveBy applies the rules of Resolve to other definitions scoped to the organization or a device group (the network
// profiles, plan M22 decision 25): key returns a definition's resource key, its ID and its device group (nil for the
// organization).
func ResolveBy[T any](defs []T, groups []uuid.UUID, key func(T) (string, uuid.UUID, *uuid.UUID)) ([]T, []Conflict) {
	return resolve(defs, groups, key)
}

func resolve[T any](defs []T, groups []uuid.UUID, key func(T) (string, uuid.UUID, *uuid.UUID)) ([]T, []Conflict) {
	type candidates struct {
		org    []T
		scoped []T
	}
	byKey := map[string]*candidates{}
	for _, d := range defs {
		k, _, group := key(d)
		if group != nil && !slices.Contains(groups, *group) {
			continue
		}
		c := byKey[k]
		if c == nil {
			c = &candidates{}
			byKey[k] = c
		}
		if group == nil {
			c.org = append(c.org, d)
		} else {
			c.scoped = append(c.scoped, d)
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out []T
	var conflicts []Conflict
	for _, k := range keys {
		c := byKey[k]
		pool := c.org
		if len(c.scoped) > 0 {
			pool = c.scoped
		}
		slices.SortFunc(pool, func(a, b T) int {
			_, ia, _ := key(a)
			_, ib, _ := key(b)
			return strings.Compare(ia.String(), ib.String())
		})
		out = append(out, pool[0])
		if len(pool) > 1 {
			_, winner, _ := key(pool[0])
			conflict := Conflict{Resource: k, Winner: winner}
			for _, l := range pool[1:] {
				_, id, _ := key(l)
				conflict.Losers = append(conflict.Losers, id)
			}
			conflicts = append(conflicts, conflict)
		}
	}
	return out, conflicts
}

// Resources renders the bundle resources of an effective configuration: the fixed time resource (NTP enabled) and
// every file and unit, sorted by resource ID. Compiler and effective-config API share it, so both show the same.
func Resources(e Effective) ([]bundle.Resource, error) {
	tr, err := bundle.TimeResource(bundle.TimeSpec{NTP: true})
	if err != nil {
		return nil, err
	}
	out := []bundle.Resource{tr}
	for _, f := range e.Files {
		spec := bundle.FileSpec{Path: f.Path, Mode: f.Mode, Owner: f.Owner, Group: f.Group, Content: f.Content}
		if f.ContentEncoding == EncodingBase64 {
			spec.Content, spec.ContentBase64 = "", f.Content
		}
		if len(f.Triggers) > 0 {
			spec.Triggers = slices.Clone(f.Triggers)
		}
		r, err := bundle.FileResource(spec)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	for _, u := range e.Units {
		r, err := bundle.UnitResource(bundle.UnitSpec{Unit: u.Unit, Enabled: u.Enabled, Active: u.Active})
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	bundle.SortResources(out)
	return out, nil
}
