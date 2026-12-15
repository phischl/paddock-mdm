package reconcile

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/pkg/policy"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
)

// Managed is managed.json: every file Paddock wrote, with the hex SHA-256 of the content it wrote (plan M2b
// decision 10). Only files listed here are ever deleted, and only while unchanged. Triggers are the triggers each
// file named when Paddock last wrote or confirmed it, PendingTriggers the triggers of changes that have not exited 0
// yet (plan M22 decisions 9 and 10), Removed the removal triggers of removed files that have not exited 0 yet
// (decision 74) and Retry the backoff of pending triggers that failed (decision 75).
type Managed struct {
	path            string
	Files           map[string]string       `json:"files"`
	Triggers        map[string][]string     `json:"triggers,omitempty"`
	PendingTriggers []string                `json:"pending_triggers,omitempty"`
	Removed         map[string][]string     `json:"removed_triggers,omitempty"`
	Retry           map[string]TriggerRetry `json:"trigger_retry,omitempty"`
}

// TriggerRetry is the backoff of a pending trigger that failed (plan M22 decision 75).
type TriggerRetry struct {
	Failures    int       `json:"failures"`
	NextAttempt time.Time `json:"next_attempt"`
}

// LoadManaged reads managed.json; a missing file is an empty record.
func LoadManaged(path string) (*Managed, error) {
	m := &Managed{path: path, Files: map[string]string{}}
	data, err := os.ReadFile(path) //nolint:gosec // path of the agent layout
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read managed files: %w", err)
	}
	if err := json.Unmarshal(data, m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if m.Files == nil {
		m.Files = map[string]string{}
	}
	return m, nil
}

// Record stores that Paddock wrote path with content hash sum and the file's triggers.
func (m *Managed) Record(path, sum string, triggers []string) error {
	if cur, ok := m.Files[path]; ok && cur == sum && slices.Equal(m.Triggers[path], triggers) {
		return nil
	}
	m.Files[path] = sum
	m.setTriggers(path, triggers)
	return m.save()
}

func (m *Managed) setTriggers(path string, triggers []string) {
	if len(triggers) == 0 {
		delete(m.Triggers, path)
		return
	}
	if m.Triggers == nil {
		m.Triggers = map[string][]string{}
	}
	m.Triggers[path] = slices.Clone(triggers)
}

// Forget removes path and its triggers from the record; a removal record of path (Removed) stays.
func (m *Managed) Forget(path string) error {
	if _, ok := m.Files[path]; !ok {
		return nil
	}
	delete(m.Files, path)
	delete(m.Triggers, path)
	return m.save()
}

// AddPending adds triggers to PendingTriggers and persists them; it returns the triggers that were not pending
// before.
func (m *Managed) AddPending(triggers []string) ([]string, error) {
	var added []string
	for _, t := range triggers {
		if !slices.Contains(m.PendingTriggers, t) && !slices.Contains(added, t) {
			added = append(added, t)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	m.PendingTriggers = append(m.PendingTriggers, added...)
	sort.Strings(m.PendingTriggers)
	return added, m.save()
}

// RemovePending removes triggers from PendingTriggers, from every removal record and from Retry, deleting empty
// records, and persists the rest in one save.
func (m *Managed) RemovePending(triggers ...string) error {
	if !m.dropTriggers(triggers) {
		return nil
	}
	return m.save()
}

// dropTriggers removes triggers from PendingTriggers, Removed and Retry; it reports whether anything changed.
func (m *Managed) dropTriggers(triggers []string) bool {
	drop := func(t string) bool { return slices.Contains(triggers, t) }
	changed := false
	if n := len(m.PendingTriggers); n > 0 {
		m.PendingTriggers = slices.DeleteFunc(slices.Clone(m.PendingTriggers), drop)
		changed = len(m.PendingTriggers) != n
		if len(m.PendingTriggers) == 0 {
			m.PendingTriggers = nil
		}
	}
	for path, ts := range m.Removed {
		if rest := slices.DeleteFunc(slices.Clone(ts), drop); len(rest) != len(ts) {
			m.setRemoved(path, rest)
			changed = true
		}
	}
	for _, t := range triggers {
		if _, ok := m.Retry[t]; ok {
			delete(m.Retry, t)
			changed = true
		}
	}
	return changed
}

func (m *Managed) setRemoved(path string, triggers []string) {
	if len(triggers) == 0 {
		delete(m.Removed, path)
		return
	}
	if m.Removed == nil {
		m.Removed = map[string][]string{}
	}
	m.Removed[path] = triggers
}

// AddRemoval makes triggers pending and records them for path, merged with an existing record, in one save; it
// returns the triggers that were not pending before (plan M22 decision 74). The failures of a trigger it adds to the
// record are reset: only failures after the removal count toward the cap of decision 83.
func (m *Managed) AddRemoval(path string, triggers []string) ([]string, error) {
	if len(triggers) == 0 {
		return nil, nil
	}
	var added []string
	for _, t := range triggers {
		if !slices.Contains(m.PendingTriggers, t) && !slices.Contains(added, t) {
			added = append(added, t)
		}
	}
	m.PendingTriggers = append(m.PendingTriggers, added...)
	sort.Strings(m.PendingTriggers)
	record := slices.Clone(m.Removed[path])
	for _, t := range triggers {
		if !slices.Contains(record, t) {
			record = append(record, t)
			delete(m.Retry, t)
		}
	}
	sort.Strings(record)
	m.setRemoved(path, record)
	return added, m.save()
}

// removalState is what AddRemoval changes for one path, so that a failed deletion can restore it.
type removalState struct {
	record []string
	retry  map[string]TriggerRetry
}

func (m *Managed) removalState(path string, triggers []string) removalState {
	st := removalState{record: slices.Clone(m.Removed[path]), retry: map[string]TriggerRetry{}}
	for _, t := range triggers {
		if r, ok := m.Retry[t]; ok {
			st.retry[t] = r
		}
	}
	return st
}

// undoRemoval takes back an AddRemoval of path whose deletion failed, in one save: the triggers it made pending
// leave, and the previous record and backoff of path return.
func (m *Managed) undoRemoval(path string, prev removalState, added []string) error {
	m.dropTriggers(added)
	m.setRemoved(path, prev.record)
	if len(prev.retry) > 0 && m.Retry == nil {
		m.Retry = map[string]TriggerRetry{}
	}
	maps.Copy(m.Retry, prev.retry)
	return m.save()
}

// Failed records a failed run of t at now with the backoff of plan M22 decision 75 and saves: the n-th consecutive
// failure delays the next attempt by base × 2^(n−1), at most max.
func (m *Managed) Failed(t string, now time.Time, base, maxDelay time.Duration) error {
	if m.Retry == nil {
		m.Retry = map[string]TriggerRetry{}
	}
	r := m.Retry[t]
	r.Failures++
	delay := base
	for i := 1; i < r.Failures && delay < maxDelay; i++ {
		delay *= 2
	}
	r.NextAttempt = now.Add(min(delay, maxDelay))
	m.Retry[t] = r
	return m.save()
}

// Due reports whether pending trigger t may run in a drift pass at now (plan M22 decision 75): it never failed, its
// backoff ended, or its next attempt lies more than maxDelay ahead because the clock went back.
func (m *Managed) Due(t string, now time.Time, maxDelay time.Duration) bool {
	r, ok := m.Retry[t]
	return !ok || !r.NextAttempt.After(now) || r.NextAttempt.After(now.Add(maxDelay))
}

// PruneTriggers applies plan M22 decision 76 in one save: it ends the records of the paths in bundlePaths and removes
// from every record the triggers in named, replaces orphaned reloads whose unit has a named restart, and removes
// every remaining orphan from PendingTriggers and Retry. It returns the dropped triggers, sorted.
func (m *Managed) PruneTriggers(named []string, bundlePaths []string) ([]string, error) {
	changed := false
	for _, p := range bundlePaths {
		if _, ok := m.Removed[p]; ok {
			delete(m.Removed, p)
			changed = true
		}
	}
	for path, ts := range m.Removed {
		if rest := slices.DeleteFunc(slices.Clone(ts), func(t string) bool { return slices.Contains(named, t) }); len(rest) != len(ts) {
			m.setRemoved(path, rest)
			changed = true
		}
	}
	keep := slices.Clone(named)
	for _, ts := range m.Removed {
		keep = append(keep, ts...)
	}
	var pending, dropped []string
	for _, t := range m.PendingTriggers {
		switch unit, isReload := strings.CutPrefix(t, policy.TriggerReloadUnit); {
		case slices.Contains(keep, t):
			pending = append(pending, t)
		case isReload && slices.Contains(keep, policy.TriggerRestartUnit+unit):
			pending = append(pending, policy.TriggerRestartUnit+unit)
			delete(m.Retry, t)
			changed = true
		default:
			dropped = append(dropped, t)
			delete(m.Retry, t)
			changed = true
		}
	}
	slices.Sort(pending)
	m.PendingTriggers = slices.Compact(pending)
	for t := range m.Retry {
		if !slices.Contains(m.PendingTriggers, t) {
			delete(m.Retry, t)
			changed = true
		}
	}
	if !changed {
		return nil, nil
	}
	slices.Sort(dropped)
	return dropped, m.save()
}

// Paths returns the recorded paths, sorted.
func (m *Managed) Paths() []string {
	out := make([]string, 0, len(m.Files))
	for p := range m.Files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (m *Managed) save() error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFile(m.path, append(data, '\n'), 0o600, 0o700)
}
