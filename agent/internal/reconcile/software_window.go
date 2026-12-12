package reconcile

import (
	"slices"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
)

// windowState is what a pass found of the maintenance windows (plan M13c decision 6): whether the policy's package
// operations wait for a window, and the timezones the device does not know, evaluated in UTC instead (§3.8 L3).
type windowState struct {
	outside      bool
	unknownZones []string
}

// evaluateWindows reports whether now is outside every window of the section. No window means no restriction. A zone
// the device cannot load falls back to UTC: the window still opens once a day in UTC, so the device never waits for
// good (design contract 8).
func evaluateWindows(windows []bundle.SoftwareWindow, now time.Time) windowState {
	if len(windows) == 0 {
		return windowState{}
	}
	st := windowState{outside: true}
	for _, w := range windows {
		loc, err := time.LoadLocation(w.Timezone)
		if err != nil {
			loc = time.UTC
			if !slices.Contains(st.unknownZones, w.Timezone) {
				st.unknownZones = append(st.unknownZones, w.Timezone)
			}
		}
		if windowOpen(w, loc, now) {
			st.outside = false
		}
	}
	return st
}

// windowOpen reports whether w is open at now in loc. A window opens StartMinute minutes after local midnight of each
// of its days and stays open DurationMinutes of elapsed time, so it may reach into the next day; the opening of the
// previous day is checked for that. On a day with a DST change the local start is the zone's: a start inside the
// skipped hour moves forward by the gap, and the window still opens that day; one inside the repeated hour opens once,
// at the zone's second occurrence of that time.
func windowOpen(w bundle.SoftwareWindow, loc *time.Location, now time.Time) bool {
	_, ok := openingAt(w, loc, now)
	return ok
}

// openingAt returns the start of the opening of w in loc that contains now, the earlier one when two overlap.
func openingAt(w bundle.SoftwareWindow, loc *time.Location, now time.Time) (time.Time, bool) {
	for _, back := range []int{1, 0} {
		start, ok := dayStart(w, loc, now, -back)
		if ok && !now.Before(start) && now.Before(start.Add(time.Duration(w.DurationMinutes)*time.Minute)) {
			return start, true
		}
	}
	return time.Time{}, false
}

// dayStart returns the opening of w on the local date of t in loc moved by offset days, if w opens on that weekday.
func dayStart(w bundle.SoftwareWindow, loc *time.Location, t time.Time, offset int) (time.Time, bool) {
	y, m, d := t.In(loc).Date()
	// Noon is never inside a DST gap, so the weekday of the date is safe to read there.
	day := time.Date(y, m, d+offset, 12, 0, 0, 0, loc)
	if !slices.Contains(w.Days, isoWeekday(day.Weekday())) {
		return time.Time{}, false
	}
	dy, dm, dd := day.Date()
	return time.Date(dy, dm, dd, 0, w.StartMinute, 0, 0, loc), true
}

// windowLocation is the zone of w, UTC when the device does not know it (evaluateWindows).
func windowLocation(w bundle.SoftwareWindow) *time.Location {
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

// WindowOpening returns the start of the earliest opening of windows that contains t; false when t is outside every
// window or there is none. The reboot manager uses it to keep one restart target while a window is open (plan M20
// decision 8).
func WindowOpening(windows []bundle.SoftwareWindow, t time.Time) (time.Time, bool) {
	var first time.Time
	for _, w := range windows {
		if start, ok := openingAt(w, windowLocation(w), t); ok && (first.IsZero() || start.Before(first)) {
			first = start
		}
	}
	return first, !first.IsZero()
}

// NextWindowOpening returns the first opening of windows that starts after t; false when there is none (no windows).
func NextWindowOpening(windows []bundle.SoftwareWindow, t time.Time) (time.Time, bool) {
	var next time.Time
	for _, w := range windows {
		loc := windowLocation(w)
		// Every window opens at least once a week, so eight days ahead always find its next opening.
		for offset := 0; offset <= 8; offset++ {
			if start, ok := dayStart(w, loc, t, offset); ok && start.After(t) {
				if next.IsZero() || start.Before(next) {
					next = start
				}
				break
			}
		}
	}
	return next, !next.IsZero()
}

// isoWeekday is the ISO number of a weekday: 1 = Monday to 7 = Sunday.
func isoWeekday(d time.Weekday) int {
	if d == time.Sunday {
		return 7
	}
	return int(d)
}
