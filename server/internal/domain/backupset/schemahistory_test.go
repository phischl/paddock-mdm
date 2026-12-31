package backupset_test

import (
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/domain/backupset"
)

var (
	t0 = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	t1 = time.Date(2026, 11, 13, 9, 12, 44, 0, time.UTC)
	t2 = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
)

func entry(since time.Time, paddock int) backupset.SchemaEntry {
	return backupset.SchemaEntry{Since: since, Versions: map[string]int{"paddock": paddock}}
}

// TestAppendSchemaOnChangeOnly: equal versions leave the history as it is; a change appends an entry from the
// migration's apply time.
func TestAppendSchemaOnChangeOnly(t *testing.T) {
	h := []backupset.SchemaEntry{entry(t0, 120)}
	if got := backupset.AppendSchema(h, map[string]int{"paddock": 120}, t2, t1); len(got) != 1 || !got[0].Since.Equal(t0) {
		t.Fatalf("unchanged schema appended: %+v", got)
	}
	got := backupset.AppendSchema(h, map[string]int{"paddock": 125}, t1, t0.Add(time.Hour))
	if len(got) != 2 || !got[1].Since.Equal(t1) || got[1].Versions["paddock"] != 125 || got[0].Versions["paddock"] != 120 {
		t.Fatalf("history %+v", got)
	}
	if len(h) != 1 {
		t.Fatalf("the input history was changed: %+v", h)
	}
}

// TestEntrySinceUpgradeStartsAtFirstNewMigration: an upgrade 164→166 whose migrations were applied at t1 < t2 starts
// the new entry at t1, so a point between the two migrations reports 166, exact (amendment 2026-12-08 point 2).
func TestEntrySinceUpgradeStartsAtFirstNewMigration(t *testing.T) {
	h := []backupset.SchemaEntry{entry(t0, 164)}
	applied := map[int]time.Time{165: t1, 166: t2}
	var asked []int
	since := backupset.EntrySince(h, map[string]int{"paddock": 166}, t2.Add(time.Hour),
		func(name string, previous int) time.Time {
			asked = append(asked, previous)
			start := time.Time{}
			for v, at := range applied {
				if v > previous && (start.IsZero() || at.Before(start)) {
					start = at
				}
			}
			return start
		})
	if !since.Equal(t1) || len(asked) != 1 || asked[0] != 164 {
		t.Fatalf("since %s, asked %v; want %s for previous 164", since, asked, t1)
	}
	got := backupset.AppendSchema(h, map[string]int{"paddock": 166}, since, t0.Add(time.Hour))
	versions, exact := backupset.SchemaAt(got, t1.Add(time.Hour))
	if versions["paddock"] != 166 || !exact {
		t.Fatalf("schema between the migrations %v exact=%v, want 166 exact", versions, exact)
	}
}

// TestEntrySinceDowngradeUsesGeneratedAt: a version lower than the last entry starts at the current manifest's time
// and does not read an apply time.
func TestEntrySinceDowngradeUsesGeneratedAt(t *testing.T) {
	h := []backupset.SchemaEntry{entry(t0, 120), entry(t1, 125)}
	generated := t2.Add(time.Hour)
	since := backupset.EntrySince(h, map[string]int{"paddock": 120}, generated, func(string, int) time.Time {
		t.Fatal("apply time read for a lower version")
		return time.Time{}
	})
	if !since.Equal(generated) {
		t.Fatalf("since %s, want %s", since, generated)
	}
	got := backupset.AppendSchema(h, map[string]int{"paddock": 120}, since, t2)
	if len(got) != 3 || !got[2].Since.Equal(generated) || got[2].Versions["paddock"] != 120 {
		t.Fatalf("history %+v", got)
	}
}

// TestEntrySinceEarliestKnown: with several changed databases the earliest known start wins; unchanged databases are
// not read; a database missing from the last entry counts as version 0; nothing known gives zero.
func TestEntrySinceEarliestKnown(t *testing.T) {
	h := []backupset.SchemaEntry{{Since: t0, Versions: map[string]int{"paddock": 120, "audit": 30, "same": 7}}}
	asked := map[string]int{}
	starts := map[string]time.Time{"paddock": t2, "extra": t1}
	since := backupset.EntrySince(h, map[string]int{"paddock": 125, "audit": 20, "same": 7, "extra": 3},
		t2.Add(2*time.Hour), func(name string, previous int) time.Time {
			asked[name] = previous
			return starts[name]
		})
	if !since.Equal(t1) {
		t.Errorf("since %s, want the earliest known %s", since, t1)
	}
	if want := map[string]int{"paddock": 120, "extra": 0}; !maps.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
	if since := backupset.EntrySince(nil, map[string]int{"paddock": 1}, t2, func(string, int) time.Time {
		return time.Time{}
	}); !since.IsZero() {
		t.Errorf("nothing known: since %s, want zero", since)
	}
}

// TestAppendSchemaFallback: without the apply time, or with one not after the last entry, the previous manifest's
// time is used; when that is not after the last entry either, one second after it.
func TestAppendSchemaFallback(t *testing.T) {
	h := []backupset.SchemaEntry{entry(t1, 120)}
	prev := t1.Add(time.Hour)
	for name, since := range map[string]time.Time{"unknown": {}, "before the last entry": t0, "equal": t1} {
		got := backupset.AppendSchema(h, map[string]int{"paddock": 125}, since, prev)
		if len(got) != 2 || !got[1].Since.Equal(prev) {
			t.Errorf("%s: history %+v, want the new entry from %s", name, got, prev)
		}
	}
	got := backupset.AppendSchema(h, map[string]int{"paddock": 125}, time.Time{}, t0)
	if len(got) != 2 || !got[1].Since.Equal(t1.Add(time.Second)) {
		t.Errorf("clock went back: history %+v", got)
	}
	if got := backupset.AppendSchema(nil, map[string]int{"paddock": 1}, time.Time{}, t2); len(got) != 1 ||
		!got[0].Since.Equal(t2) {
		t.Errorf("first entry without an apply time: %+v", got)
	}
}

// TestAppendSchemaKeepsAtMost64: the oldest entries are dropped.
func TestAppendSchemaKeepsAtMost64(t *testing.T) {
	var h []backupset.SchemaEntry
	for i := range backupset.MaxSchemaHistory + 3 {
		h = backupset.AppendSchema(h, map[string]int{"paddock": i}, t0.Add(time.Duration(i)*time.Hour), time.Time{})
	}
	if len(h) != backupset.MaxSchemaHistory || h[0].Versions["paddock"] != 3 ||
		h[len(h)-1].Versions["paddock"] != backupset.MaxSchemaHistory+2 {
		t.Fatalf("%d entries, first %v, last %v", len(h), h[0].Versions, h[len(h)-1].Versions)
	}
}

// TestHistoryOfMigratesAlpha10Manifest: a manifest without history proves its schema only from its own generated_at
// on, so a point before it reports an inexact schema; a history is returned as it is (plan M19 amendment 2026-12-15 b
// point 1).
func TestHistoryOfMigratesAlpha10Manifest(t *testing.T) {
	m := validManifest()
	h := backupset.HistoryOf(m)
	if len(h) != 1 || !h[0].Since.Equal(m.GeneratedAt) || !maps.Equal(h[0].Versions, m.SchemaVersions) {
		t.Fatalf("migrated history %+v", h)
	}
	if _, exact := backupset.SchemaAt(h, m.GeneratedAt.Add(-time.Second)); exact {
		t.Error("a point before generated_at of a manifest without history is exact")
	}
	if v, exact := backupset.SchemaAt(h, m.GeneratedAt); !exact || !maps.Equal(v, m.SchemaVersions) {
		t.Errorf("at generated_at: %v exact %t", v, exact)
	}
	m.SchemaHistory = []backupset.SchemaEntry{entry(t0, 90), {Since: t1, Versions: m.SchemaVersions}}
	if h := backupset.HistoryOf(m); len(h) != 2 || !h[0].Since.Equal(t0) {
		t.Fatalf("existing history %+v", h)
	}
}

// TestSchemaAt: before, at, between and after the entries.
func TestSchemaAt(t *testing.T) {
	h := []backupset.SchemaEntry{entry(t1, 120), entry(t2, 125)}
	for _, c := range []struct {
		at    time.Time
		want  int
		exact bool
	}{
		{t0, 120, false},
		{t1, 120, true},
		{t1.Add(time.Hour), 120, true},
		{t2.Add(-time.Second), 120, true},
		{t2, 125, true},
		{t2.Add(24 * time.Hour), 125, true},
	} {
		v, exact := backupset.SchemaAt(h, c.at)
		if v["paddock"] != c.want || exact != c.exact {
			t.Errorf("SchemaAt(%s) = %v, %t; want %d, %t", c.at, v, exact, c.want, c.exact)
		}
	}
}

// TestManifestSchemaHistoryRoundTrip: the history is written and read back; schema_versions stays.
func TestManifestSchemaHistoryRoundTrip(t *testing.T) {
	m := validManifest()
	m.SchemaHistory = []backupset.SchemaEntry{entry(t0, 90), {Since: t1, Versions: maps.Clone(m.SchemaVersions)}}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"schema_history": [`, `"since": "2026-11-13T09:12:44Z"`, `"schema_versions": {`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("manifest.json lacks %s:\n%s", want, b)
		}
	}
	got, err := backupset.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.SchemaHistory) != 2 || !got.SchemaHistory[1].Since.Equal(t1) || got.SchemaHistory[0].Versions["paddock"] != 90 {
		t.Fatalf("history %+v", got.SchemaHistory)
	}
	m.SchemaHistory = nil
	if b, _ := m.Marshal(); strings.Contains(string(b), "schema_history") {
		t.Errorf("a manifest without history writes the field:\n%s", b)
	}
}

// TestManifestValidateSchemaHistory: unsorted, repeated, unknown-time, oversized, invalid or inconsistent histories
// are refused.
func TestManifestValidateSchemaHistory(t *testing.T) {
	last := func(m backupset.Manifest) backupset.SchemaEntry {
		return backupset.SchemaEntry{Since: t2, Versions: maps.Clone(m.SchemaVersions)}
	}
	for name, mut := range map[string]func(*backupset.Manifest){
		"unsorted": func(m *backupset.Manifest) {
			m.SchemaHistory = []backupset.SchemaEntry{entry(t1, 90), entry(t0, 95), last(*m)}
		},
		"repeated since": func(m *backupset.Manifest) {
			m.SchemaHistory = []backupset.SchemaEntry{entry(t1, 90), {Since: t1, Versions: maps.Clone(m.SchemaVersions)}}
		},
		"zero since": func(m *backupset.Manifest) { m.SchemaHistory = []backupset.SchemaEntry{{Versions: m.SchemaVersions}} },
		"invalid key": func(m *backupset.Manifest) {
			m.SchemaHistory = []backupset.SchemaEntry{entry(t0, 1), last(*m)}
			m.SchemaHistory[0].Versions["../x"] = 1
		},
		"negative":     func(m *backupset.Manifest) { m.SchemaHistory = []backupset.SchemaEntry{entry(t0, -1), last(*m)} },
		"last differs": func(m *backupset.Manifest) { m.SchemaHistory = []backupset.SchemaEntry{entry(t0, 90)} },
		"more than 64": func(m *backupset.Manifest) {
			m.SchemaHistory = nil
			for i := range backupset.MaxSchemaHistory {
				m.SchemaHistory = append(m.SchemaHistory, entry(t0.Add(time.Duration(i)*time.Hour), i))
			}
			m.SchemaHistory = append(m.SchemaHistory, last(*m))
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := validManifest()
			mut(&m)
			if err := m.Validate(); !errors.Is(err, backupset.ErrInvalidManifest) {
				t.Fatalf("Validate = %v, want ErrInvalidManifest", err)
			}
		})
	}
}

// alpha10Manifest is the manifest struct of 0.1.0-alpha.10, copied: it knows no schema_history.
type alpha10Manifest struct {
	Schema         string         `json:"schema"`
	InstallationID string         `json:"installation_id"`
	ServerVersion  string         `json:"server_version"`
	GeneratedAt    time.Time      `json:"generated_at"`
	KeyID          string         `json:"key_id"`
	KeyFingerprint string         `json:"key_fingerprint"`
	SchemaVersions map[string]int `json:"schema_versions"`
	Contents       struct {
		PgBackRest struct {
			Path    string `json:"path"`
			Stanzas []struct {
				Name       string    `json:"name"`
				LastFull   string    `json:"last_full,omitempty"`
				LastFullAt time.Time `json:"last_full_at,omitzero"`
				WALMax     string    `json:"wal_max,omitempty"`
			} `json:"stanzas"`
		} `json:"pgbackrest"`
		OpenBao []alpha10File `json:"openbao"`
		Fleet   []alpha10File `json:"fleet"`
		Escrow  []alpha10File `json:"escrow"`
	} `json:"contents"`
}

type alpha10File struct {
	Path   string    `json:"path"`
	Bytes  int64     `json:"bytes"`
	SHA256 string    `json:"sha256,omitempty"`
	At     time.Time `json:"at,omitzero"`
}

// TestAlpha10ReaderParsesHistory: an alpha.10 reader still parses a manifest with history and sees the newest schema
// in schema_versions (the field is additive, the schema stays v1).
func TestAlpha10ReaderParsesHistory(t *testing.T) {
	m := validManifest()
	m.SchemaHistory = []backupset.SchemaEntry{entry(t0, 90), {Since: t1, Versions: maps.Clone(m.SchemaVersions)}}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var old alpha10Manifest
	if err := json.Unmarshal(b, &old); err != nil {
		t.Fatal(err)
	}
	if old.Schema != backupset.ManifestSchema || !maps.Equal(old.SchemaVersions, m.SchemaVersions) ||
		old.KeyID != m.KeyID || len(old.Contents.PgBackRest.Stanzas) != 2 || len(old.Contents.OpenBao) != 1 {
		t.Fatalf("alpha.10 reader got %+v", old)
	}
}
