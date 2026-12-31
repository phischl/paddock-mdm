package acceptance

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/timeticket"
	"github.com/phischl/paddock-mdm/test/acceptance/devicesim"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/stack"
)

// The development settings of the ladder gates. The database accepts periods from 7 days only, so the gates use 7-day
// periods whose warnings give the ladder the plan's development spacing (switch days are minutes in development):
//   - ladderPeriod/ladderWarn 7/[4]: rung spacing 1 min, organization horizon 7 min (ADR 0065).
//   - noLadderWarn 7/[6]: one switch day from a ticket to the first warning, too short for a rung: no ladder.
const (
	ladderPeriod = 7
	ladderWarn   = 4
	noLadderWarn = 6
	// firstWarning is when the agent's first warning comes: (period − largest warning) switch days of 1 min.
	firstWarning = (ladderPeriod - ladderWarn) * time.Minute
	// stallLoop is one check-in loop during a stall: longer than the period, so a lock would have been due.
	stallLoop = (ladderPeriod + 1) * time.Minute
)

// setLadderDMS turns acme's dead man's switch on with period and warn as alice after a step-up; the cleanup turns it
// off again with the defaults.
func setLadderDMS(t *testing.T, period int, warn []int) *env.Portal {
	t.Helper()
	alice := login(t, env.Alice)
	stepUp(t, alice, env.Alice, true)
	expectStatus(t, call(t, alice, http.MethodPut, "/api/v1/settings/dms",
		map[string]any{"enabled": true, "period_days": period, "warn_days": warn}), http.StatusOK, "")
	t.Cleanup(func() { turnDMSOff(t, login(t, env.Alice)) })
	return alice
}

func turnDMSOff(t *testing.T, alice *env.Portal) {
	t.Helper()
	expectStatus(t, call(t, alice, http.MethodPut, "/api/v1/settings/dms",
		map[string]any{"enabled": false, "period_days": 30, "warn_days": []int{3, 1}}), http.StatusOK, "")
}

// ticketKeys returns the time-ticket keys of the device's bundle, the keys its agent verifies tickets with.
func ticketKeys(t *testing.T, d *devicesim.Device) map[string]ed25519.PublicKey {
	t.Helper()
	// The bundle offered before the device has reported the schema versions it reads is schema v1 without keys.
	b := latestBundle(t, d, time.Minute, func(b *bundle.Bundle) bool { return b.Keys != nil && len(b.Keys.TimeTicket) > 0 })
	keys := map[string]ed25519.PublicKey{}
	for _, k := range b.Keys.TimeTicket {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		keys[k.KeyID] = pub
	}
	if len(keys) == 0 {
		t.Fatal("the bundle carries no time-ticket key")
	}
	return keys
}

// unverifiedIssuedAt reads issued_at of a time ticket without verifying it.
func unverifiedIssuedAt(t *testing.T, env []byte) time.Time {
	t.Helper()
	_, payload, err := dsse.Decode(env)
	if err != nil {
		t.Fatal(err)
	}
	var tk timeticket.Ticket
	if err := json.Unmarshal(payload, &tk); err != nil {
		t.Fatal(err)
	}
	return tk.IssuedAt
}

func ladderKey(org string) string { return "tt:" + org + ":ladder" }

// waitCompleteLadder waits until acme's ladder is complete for the 1-minute spacing and one more ticket round has
// begun, so the top-up of the round before is complete and at most about 35 s old.
func waitCompleteLadder(t *testing.T, org string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for {
		rs := valkeyCLI(t, "acceptance", "HGET "+ladderKey(org)+" rs")
		n, _ := strconv.Atoi(valkeyCLI(t, "acceptance", "HLEN "+ladderKey(org)))
		if rs == "60" && n >= 11 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no complete ladder within 90 s: rs %q, %d fields (want rs 60 and 8 slots plus kv, kid, rs)", rs, n)
		}
		time.Sleep(2 * time.Second)
	}
	issued := valkeyCLI(t, "acceptance", "HGET tts:"+org+" issued_at")
	for deadline := time.Now().Add(60 * time.Second); valkeyCLI(t, "acceptance", "HGET tts:"+org+" issued_at") == issued; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("no further ticket round within 60 s")
		}
	}
}

// wantSealedAtRest reads one slot value of acme's ladder as stored and fails if the envelope is in clear.
func wantSealedAtRest(t *testing.T, org string) {
	t.Helper()
	for _, f := range strings.Fields(valkeyCLI(t, "acceptance", "HKEYS "+ladderKey(org))) {
		if _, err := strconv.ParseInt(f, 10, 64); err != nil {
			continue
		}
		if v := valkeyCLI(t, "acceptance", "HGET "+ladderKey(org)+" "+f); v == "" || strings.Contains(v, "payloadType") {
			t.Fatalf("slot %s is not sealed at rest (%d bytes)", f, len(v))
		}
		return
	}
	t.Fatal("the ladder has no slot")
}

// stallLoopFrom checks in every 15 s until stallLoop after start and applies the agent's rule: a verified ticket newer
// than the held one resets the count. The count never reaches the first warning, served tickets are never ahead of
// the server, and at least 3 distinct pre-signed tickets newer than the last regular one arrive.
func stallLoopFrom(t *testing.T, d *devicesim.Device, keys map[string]ed25519.PublicKey, org string, start time.Time, lastRegular, held time.Time, accepted time.Time) {
	t.Helper()
	ctx := testContext(t, stallLoop+2*time.Minute)
	rungs := map[int64]bool{}
	var maxCount time.Duration
	for now := time.Now(); now.Before(start.Add(stallLoop)); now = time.Now() {
		out, res, err := d.Checkin(ctx)
		if err != nil || res.Status != http.StatusOK {
			t.Fatalf("checkin: %v HTTP %d %s", err, res.Status, res.Body)
		}
		maxCount = max(maxCount, now.Sub(accepted))
		if out.TimeTicket != nil {
			tk, err := timeticket.Verify(out.TimeTicket, keys, org)
			if err != nil {
				t.Fatalf("the served ticket does not verify: %v", err)
			}
			if tk.IssuedAt.After(out.ServerTime) {
				t.Fatalf("served a ticket issued at %v, after the server time %v", tk.IssuedAt, out.ServerTime)
			}
			if tk.IssuedAt.After(lastRegular) {
				if tk.IssuedAt.Unix()%60 != 0 {
					t.Fatalf("a ticket newer than the last regular one is not on a whole minute: %v", tk.IssuedAt)
				}
				rungs[tk.IssuedAt.Unix()] = true
			}
			if tk.IssuedAt.After(held) {
				held, accepted = tk.IssuedAt, now
			}
		}
		time.Sleep(15 * time.Second)
	}
	maxCount = max(maxCount, time.Since(accepted))
	t.Logf("%d pre-signed tickets during the stall; longest time without a newer ticket %v", len(rungs), maxCount.Round(time.Second))
	if len(rungs) < 3 {
		t.Fatalf("%d distinct pre-signed tickets during the stall, want at least 3 (organization horizon 7 min)", len(rungs))
	}
	if maxCount >= firstWarning {
		t.Fatalf("a device in contact went %v without a newer ticket; its first warning comes after %v", maxCount, firstWarning)
	}
}

// ladderStallSetup turns the switch on with the 1-minute spacing, enrolls a device, and waits for a complete, recent
// ladder; it returns the device, its keys, acme's ID and the newest ticket the device accepted with its time.
func ladderStallSetup(t *testing.T, name string) (*devicesim.Device, map[string]ed25519.PublicKey, string, time.Time, time.Time) {
	t.Helper()
	alice := setLadderDMS(t, ladderPeriod, []int{ladderWarn})
	d := activeDevice(t, alice, "", name)
	// Only a schema v2 bundle carries the time-ticket keys the device verifies its tickets with.
	d.SchemaVersions = []int{1, 2}
	org := d.Config.OrganizationID
	keys := ticketKeys(t, d)
	waitCompleteLadder(t, org)
	out, res, err := d.Checkin(testContext(t, time.Minute))
	if err != nil || res.Status != http.StatusOK || out.TimeTicket == nil {
		t.Fatalf("checkin: %v HTTP %d %s", err, res.Status, res.Body)
	}
	tk, err := timeticket.Verify(out.TimeTicket, keys, org)
	if err != nil {
		t.Fatal(err)
	}
	return d, keys, org, tk.IssuedAt, time.Now()
}

// lastRegular is the issued_at of acme's newest regular ticket from its metadata.
func lastRegular(t *testing.T, org string) time.Time {
	t.Helper()
	s, err := strconv.ParseInt(valkeyCLI(t, "acceptance", "HGET tts:"+org+" issued_at"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return time.Unix(s, 0)
}

// TestTimeTicketLadderStall is gates TT1 and TT2 (plan M4c.2): while the compiler is stopped, and while OpenBao is
// sealed, a device that keeps checking in for longer than the period keeps receiving newer time tickets, never one
// ahead of the server, and never comes near its first warning. It stops the compiler and restarts OpenBao, so it runs
// only with PADDOCK_ACCEPTANCE_DISRUPTIVE=1.
func TestTimeTicketLadderStall(t *testing.T) {
	if os.Getenv("PADDOCK_ACCEPTANCE_DISRUPTIVE") != "1" {
		t.Skip("stops the compiler and restarts OpenBao; set PADDOCK_ACCEPTANCE_DISRUPTIVE=1")
	}
	t.Run("TT1 compiler stopped", func(t *testing.T) {
		d, keys, org, held, accepted := ladderStallSetup(t, "ladder-tt1")
		wantSealedAtRest(t, org)
		if out, err := stack.Compose(testContext(t, 2*time.Minute), nil, "stop", "paddock-compiler"); err != nil {
			t.Fatalf("stop the compiler: %v: %s", err, out)
		}
		t.Cleanup(func() {
			if out, err := stack.Compose(testContext(t, 2*time.Minute), nil, "start", "paddock-compiler"); err != nil {
				t.Errorf("start the compiler: %v: %s", err, out)
			}
			// 3 min still covers the restart: the compiler is healthy at its first passing check (interval 10 s,
			// unhealthy only after 6 retries, so at most ~80 s with start_period 20 s), plus the 30 s stability
			// window of wait-healthy.sh (PDK-1385), plus margin; every other service stayed up.
			if err := stack.WaitHealthy(testContext(t, 3*time.Minute)); err != nil {
				t.Errorf("stack not healthy after the compiler restart: %v", err)
			}
		})
		stopped := time.Now()
		stallLoopFrom(t, d, keys, org, stopped, lastRegular(t, org), held, accepted)
	})
	t.Run("TT2 OpenBao sealed", func(t *testing.T) {
		root := login(t, env.PlatformAdmin)
		found := getAutoUnseal(t, root)
		t.Cleanup(func() { restoreAutoUnseal(t, found.State) })
		if found.State != "disabled" {
			restoreAutoUnseal(t, "disabled")
		}
		d, keys, org, held, accepted := ladderStallSetup(t, "ladder-tt2")
		// Registered after the switch's cleanup, so it runs before it: turning the switch off needs an unsealed OpenBao.
		t.Cleanup(func() { unsealDevelopment(t) })
		wantSealedAtRest(t, org)
		restarted := time.Now()
		restartOpenBao(t)
		if s, ok := waitAutoUnseal(t, root, 90*time.Second, func(s autoUnsealStatus) bool { return s.Seal.Reachable && s.Seal.Sealed }); !ok {
			t.Fatalf("OpenBao is not sealed after the restart: %+v", s)
		}
		if late := time.Since(restarted); late > 2*time.Minute {
			t.Fatalf("the check-in loop would start %v after the OpenBao restart; the organization horizon of 7 min "+
				"needs it within 2 min", late.Round(time.Second))
		}
		stallLoopFrom(t, d, keys, org, restarted, lastRegular(t, org), held, accepted)
	})
}

// TestTimeTicketLadderSwitchOff is gate TT3 (plan M4c.2): turning the switch off deletes acme's ladder within 30 s,
// and the ticket rounds do not re-create it.
func TestTimeTicketLadderSwitchOff(t *testing.T) {
	alice := setLadderDMS(t, 30, []int{3, 1})
	d := activeDevice(t, alice, "", "ladder-tt3")
	key := ladderKey(d.Config.OrganizationID)
	for deadline := time.Now().Add(90 * time.Second); valkeyCLI(t, "acceptance", "EXISTS "+key) != "1"; time.Sleep(2 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("no ladder within 90 s of turning the switch on")
		}
	}
	turnDMSOff(t, alice)
	off := time.Now()
	for valkeyCLI(t, "acceptance", "EXISTS "+key) != "0" {
		if time.Since(off) > 30*time.Second {
			t.Fatal("the ladder still exists 30 s after the switch was turned off")
		}
		time.Sleep(time.Second)
	}
	t.Logf("ladder deleted %v after the switch was turned off", time.Since(off).Round(time.Second))
	for i := 0; i < 3; i++ {
		time.Sleep(31 * time.Second)
		if valkeyCLI(t, "acceptance", "EXISTS "+key) != "0" {
			t.Fatal("a ticket round re-created the ladder of a switch that is off")
		}
	}
}

// TestTimeTicketLadderNone is gate TT4 (plan M4c.2, documented limit): settings that leave no room for a rung
// before the first warning get no ladder, while regular tickets keep flowing.
func TestTimeTicketLadderNone(t *testing.T) {
	alice := setLadderDMS(t, ladderPeriod, []int{noLadderWarn})
	d := activeDevice(t, alice, "", "ladder-tt4")
	key := ladderKey(d.Config.OrganizationID)
	ticket := func() time.Time {
		out, res, err := d.Checkin(testContext(t, time.Minute))
		if err != nil || res.Status != http.StatusOK || out.TimeTicket == nil {
			t.Fatalf("checkin: %v HTTP %d %s", err, res.Status, res.Body)
		}
		return unverifiedIssuedAt(t, out.TimeTicket)
	}
	first := ticket()
	for i := 0; i < 4; i++ {
		if i > 0 {
			time.Sleep(31 * time.Second)
		}
		if valkeyCLI(t, "acceptance", "EXISTS "+key) != "0" {
			t.Fatal("settings without room for a rung got a ladder")
		}
	}
	if last := ticket(); !last.After(first) {
		t.Fatalf("the regular ticket did not advance in 93 s: %v", last)
	}
}
