package inventory

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

//go:embed policies/baseline/*.sql
var baselineFiles embed.FS

// BaselinePrefix starts the key of every check that exists only as a baseline check (plan M21 §3.1).
const BaselinePrefix = "bl_"

// PolicyDiskEncrypted is the key of the root file system policy; it is a member of the baseline without a second
// policy (plan M21 §3.1 decision 4).
const PolicyDiskEncrypted = "disk_encrypted"

// BaselineCheck is one CIS- and BSI-oriented baseline check. CIS and BSI are "-" where the published source does not
// confirm a reference; Sets is "-" where no Paddock feature sets the state.
type BaselineCheck struct {
	Key, Title, Severity, ISO, CIS, BSI, Sets, Query string
}

// baselineHeader lists the comment lines every baseline file starts with, in this order.
var baselineHeader = []string{"title", "severity", "iso", "cis", "bsi", "sets"}

var diskEncryptedCheck = BaselineCheck{
	Key: PolicyDiskEncrypted, Title: "The root file system is encrypted", Severity: "high", ISO: "A.8.24",
	CIS: "-", BSI: "-", Sets: "disk encryption",
}

// Baseline returns the baseline catalog sorted by key: the checks of policies/baseline plus disk_encrypted, whose
// query stays in policies/disk_encrypted.sql. A file with a missing, misordered or empty header line is an error that
// names the file.
func Baseline() ([]BaselineCheck, error) {
	names, err := fs.Glob(baselineFiles, "policies/baseline/*.sql")
	if err != nil {
		return nil, err
	}
	out := make([]BaselineCheck, 0, len(names)+1)
	for _, name := range names {
		data, err := baselineFiles.ReadFile(name)
		if err != nil {
			return nil, err
		}
		check, err := parseBaselineFile(path.Base(name), string(data))
		if err != nil {
			return nil, err
		}
		out = append(out, check)
	}
	policies, err := Policies()
	if err != nil {
		return nil, err
	}
	disk := diskEncryptedCheck
	for _, p := range policies {
		if p.Key == PolicyDiskEncrypted {
			disk.Query = p.Query
		}
	}
	if disk.Query == "" {
		return nil, fmt.Errorf("baseline: policy %s has no query", PolicyDiskEncrypted)
	}
	out = append(out, disk)
	slices.SortFunc(out, func(a, b BaselineCheck) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

func parseBaselineFile(file, text string) (BaselineCheck, error) {
	key := strings.TrimSuffix(file, ".sql")
	if !strings.HasPrefix(key, BaselinePrefix) {
		return BaselineCheck{}, fmt.Errorf("baseline file %s: the key must start with %q", file, BaselinePrefix)
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	values := make([]string, len(baselineHeader))
	for i, field := range baselineHeader {
		prefix := "-- " + field + ": "
		if i >= len(lines) {
			return BaselineCheck{}, fmt.Errorf("baseline file %s: header line %d %q is missing", file, i+1, field)
		}
		v, ok := strings.CutPrefix(lines[i], prefix)
		if !ok {
			return BaselineCheck{}, fmt.Errorf("baseline file %s: header line %d must start with %q", file, i+1, prefix)
		}
		if values[i] = strings.TrimSpace(v); values[i] == "" {
			return BaselineCheck{}, fmt.Errorf("baseline file %s: header %q is empty", file, field)
		}
	}
	query := strings.TrimSpace(strings.Join(lines[len(baselineHeader):], "\n"))
	if query == "" || strings.HasPrefix(query, "--") {
		return BaselineCheck{}, fmt.Errorf("baseline file %s: no query after the header", file)
	}
	switch values[1] {
	case "high", "medium", "low":
	default:
		return BaselineCheck{}, fmt.Errorf("baseline file %s: severity %q is not high, medium or low", file, values[1])
	}
	return BaselineCheck{Key: key, Title: values[0], Severity: values[1], ISO: values[2], CIS: values[3], BSI: values[4],
		Sets: values[5], Query: query}, nil
}

// BaselineSelection is what an organization chose of the baseline (plan M21 decisions 6 to 8): whether it is on, and
// the checks that do not apply to it with their reasons.
type BaselineSelection struct {
	Enabled    bool
	Exceptions map[string]string
}

// Stores reports whether the worker keeps the result of the policy key for the organization: every key that is not a
// baseline-only check as before, a baseline check only while the baseline is on and the check has no exception.
func (s BaselineSelection) Stores(key string) bool {
	if !strings.HasPrefix(key, BaselinePrefix) {
		return true
	}
	_, excepted := s.Exceptions[key]
	return s.Enabled && !excepted
}

// Fingerprint identifies the selection, so that the worker purges stored results once per change.
func (s BaselineSelection) Fingerprint() string {
	keys := make([]string, 0, len(s.Exceptions))
	for k := range s.Exceptions {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return fmt.Sprintf("%t:%s", s.Enabled, strings.Join(keys, ","))
}
