package backupset

import (
	"maps"
	"time"
)

// MaxSchemaHistory is the most entries schema_history keeps; the oldest are dropped first, which only makes points
// before the remaining history report an inexact schema (plan M19 D2).
const MaxSchemaHistory = 64

// SchemaEntry is one entry of the manifest's schema_history: the schema versions in force from Since on.
type SchemaEntry struct {
	Since    time.Time      `json:"since"`
	Versions map[string]int `json:"versions"`
}

// SchemaChanged reports whether versions differ from the last entry of history; an empty history always changes.
func SchemaChanged(history []SchemaEntry, versions map[string]int) bool {
	return len(history) == 0 || !maps.Equal(history[len(history)-1].Versions, versions)
}

// EntrySince returns the start of the entry AppendSchema appends when versions differ from the last entry of history
// (plan M19 D2, amendment 2026-12-08 point 2). For every database of versions whose version differs from the last
// entry's (0 when the entry or the database is missing): a higher version starts at applied(name, previous), the
// apply time of its earliest migration newer than previous (zero when unknown); a lower version starts at
// generatedAt, the current manifest's time, because the time of the change is unknown and a later start keeps the
// newer schema in force longer, so an older restorer refuses rather than accepts. The result is the earliest known
// start, zero when none is known (AppendSchema then uses its fallback). applied is not called for a lower version.
func EntrySince(history []SchemaEntry, versions map[string]int, generatedAt time.Time,
	applied func(name string, previous int) time.Time) time.Time {
	var last map[string]int
	if n := len(history); n > 0 {
		last = history[n-1].Versions
	}
	var since time.Time
	for name, cur := range versions {
		previous := last[name]
		var start time.Time
		switch {
		case cur > previous:
			start = applied(name, previous)
		case cur < previous:
			start = generatedAt
		}
		if !start.IsZero() && (since.IsZero() || start.Before(since)) {
			since = start
		}
	}
	return since
}

// AppendSchema returns history with versions in force from since when they differ from the last entry, else history
// unchanged (plan M19 D2). since is the start EntrySince determined for the change; when it is zero or not
// after the last entry, fallback (the previous manifest's generated_at) is used: it is earlier than the real change,
// so a restore of a point in between sees the newer schema and an older bundle refuses rather than accepts. When
// neither is after the last entry (a clock that went back), the entry starts one second after the last one, so the
// history stays strictly ascending.
func AppendSchema(history []SchemaEntry, versions map[string]int, since, fallback time.Time) []SchemaEntry {
	if !SchemaChanged(history, versions) {
		return history
	}
	if n := len(history); n > 0 {
		last := history[n-1].Since
		switch {
		case since.After(last):
		case fallback.After(last):
			since = fallback
		default:
			since = last.Add(time.Second)
		}
	} else if since.IsZero() {
		since = fallback
	}
	out := append(cloneHistory(history), SchemaEntry{Since: since.UTC(), Versions: maps.Clone(versions)})
	if len(out) > MaxSchemaHistory {
		out = out[len(out)-MaxSchemaHistory:]
	}
	return out
}

// HistoryOf returns m's schema history. A manifest without schema_history (written before 0.1.0-alpha.12) proves its
// schema_versions only at its own generated_at: points before it report an inexact schema, because a set can hold an
// abandoned newer-schema period the manifest does not record (plan M19 amendment 2026-12-15 b point 1).
func HistoryOf(m Manifest) []SchemaEntry {
	if len(m.SchemaHistory) > 0 {
		return m.SchemaHistory
	}
	return []SchemaEntry{{Since: m.GeneratedAt.UTC(), Versions: maps.Clone(m.SchemaVersions)}}
}

// SchemaAt returns the schema versions in force at t: those of the last entry with since <= t, exact. When t is
// earlier than every entry it returns the first entry's versions, not exact: the restore preflight refuses that
// (plan M19 D2), because the schema at t is unknown. history must not be empty.
func SchemaAt(history []SchemaEntry, t time.Time) (map[string]int, bool) {
	for i := len(history) - 1; i >= 0; i-- {
		if !history[i].Since.After(t) {
			return history[i].Versions, true
		}
	}
	return history[0].Versions, false
}

func cloneHistory(h []SchemaEntry) []SchemaEntry {
	out := make([]SchemaEntry, len(h), len(h)+1)
	copy(out, h)
	return out
}

func validateSchemaHistory(m Manifest) error {
	if len(m.SchemaHistory) == 0 {
		return nil
	}
	if len(m.SchemaHistory) > MaxSchemaHistory {
		return invalidManifest("schema_history holds more than 64 entries")
	}
	for i, e := range m.SchemaHistory {
		if e.Since.IsZero() || (i > 0 && !e.Since.After(m.SchemaHistory[i-1].Since)) {
			return invalidManifest("schema_history must be sorted strictly ascending by since")
		}
		if err := validateSchemaVersions("schema_history", e.Versions); err != nil {
			return err
		}
	}
	if !maps.Equal(m.SchemaHistory[len(m.SchemaHistory)-1].Versions, m.SchemaVersions) {
		return invalidManifest("schema_versions must equal the last schema_history entry")
	}
	return nil
}

func validateSchemaVersions(field string, versions map[string]int) error {
	for name, v := range versions {
		if !schemaKeyPattern.MatchString(name) || v < 0 {
			return invalidManifest(field + " holds an invalid entry")
		}
	}
	return nil
}
