package reconcile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
)

// Managed is managed.json: every file Paddock wrote, with the hex SHA-256 of the content it wrote (plan M2b
// decision 10). Only files listed here are ever deleted, and only while unchanged. Triggers are the triggers each
// file named when Paddock last wrote or confirmed it, PendingTriggers the triggers of changes that have not exited 0
// yet (plan M22 decisions 9 and 10).
type Managed struct {
	path            string
	Files           map[string]string   `json:"files"`
	Triggers        map[string][]string `json:"triggers,omitempty"`
	PendingTriggers []string            `json:"pending_triggers,omitempty"`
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

// Forget removes path and its triggers from the record.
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

// RemovePending removes triggers from PendingTriggers and persists the rest.
func (m *Managed) RemovePending(triggers ...string) error {
	n := len(m.PendingTriggers)
	m.PendingTriggers = slices.DeleteFunc(m.PendingTriggers, func(t string) bool { return slices.Contains(triggers, t) })
	if len(m.PendingTriggers) == n {
		return nil
	}
	if len(m.PendingTriggers) == 0 {
		m.PendingTriggers = nil
	}
	return m.save()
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
