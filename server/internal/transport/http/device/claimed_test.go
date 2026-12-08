package device_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	vk "github.com/valkey-io/valkey-go"

	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/platform/mq"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/device"
)

// lookupSpy counts the pipelined cres: lookups (devicecache.Cache.Claimed) the gateway sends. Its client is set once the
// env started Valkey.
type lookupSpy struct {
	vk.Client
	lookups atomic.Int64
}

func (s *lookupSpy) DoMulti(ctx context.Context, cmds ...vk.Completed) []vk.ValkeyResult {
	for _, c := range cmds {
		if args := c.Commands(); len(args) == 2 && args[0] == "GET" && strings.HasPrefix(args[1], "cres:") {
			s.lookups.Add(1)
		}
	}
	return s.Client.DoMulti(ctx, cmds...)
}

// newClaimedEnv is newEnv whose gateway counts its cres: lookups.
func newClaimedEnv(t *testing.T) (*env, *atomic.Int64) {
	t.Helper()
	spy := &lookupSpy{}
	e := newEnvTrusting(t, 0, 0, nil, func(d *device.Deps) { d.Cache = devicecache.New(spy) })
	spy.Client = e.valkey
	return e, &spy.lookups
}

func (e *env) putCommand(dev, id uuid.UUID, env json.RawMessage) {
	e.t.Helper()
	if err := e.cache.PutCommand(context.Background(), dev, id, devicecache.Command{ExpiresAt: e.now.Add(time.Hour), Envelope: env}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) claim(dev, id uuid.UUID, status string) {
	e.t.Helper()
	if _, _, err := e.cache.ClaimResult(context.Background(), dev, id, status); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) checkinCommands(c client, dev uuid.UUID) ([]json.RawMessage, result) {
	e.t.Helper()
	r := e.send(c, request{method: "POST", path: "/v1/checkin", device: dev.String(), body: checkinBody(0)})
	var out protocol.CheckinResponse
	if r.status == http.StatusOK {
		if err := json.Unmarshal(r.body, &out); err != nil {
			e.t.Fatal(err)
		}
	}
	return out.Commands, r
}

// TestCheckinSkipsClaimedCommands (plan M17 amendment y decision 2, PDK-1151): the check-in of an active key does not
// serve a command whose result is claimed, whatever its status, and does not report it as delivered; a claimed command
// takes no slot of the response. Without an unexpired command nothing is looked up, and a failed lookup fails the
// check-in.
func TestCheckinSkipsClaimedCommands(t *testing.T) {
	e, lookups := newClaimedEnv(t)
	c := newClient(t)
	id := e.enrolled(c, "active")

	t.Run("no commands", func(t *testing.T) {
		expired := uuid.Must(uuid.NewV7())
		if err := e.cache.PutCommand(context.Background(), id, expired, devicecache.Command{ExpiresAt: e.now, Envelope: envelope(expired)}); err != nil {
			t.Fatal(err)
		}
		e.claim(id, expired, "succeeded")
		if cmds, r := e.checkinCommands(c, id); r.status != http.StatusOK || len(cmds) != 0 {
			t.Fatalf("checkin: %d %s", r.status, r.body)
		}
		if n := lookups.Load(); n != 0 {
			t.Fatalf("%d cres: lookups without an unexpired command", n)
		}
		if err := e.cache.DeleteCommand(context.Background(), id, expired); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("claimed commands are not served", func(t *testing.T) {
		succeeded, failed, open := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
		for _, cmd := range []uuid.UUID{succeeded, failed, open} {
			e.putCommand(id, cmd, commandEnvelope(t, cmd, id, command.TypeUninstall))
		}
		e.claim(id, succeeded, "succeeded")
		e.claim(id, failed, "failed")
		lookups.Store(0)
		cmds, r := e.checkinCommands(c, id)
		if r.status != http.StatusOK || len(cmds) != 1 || commandID(t, cmds[0]) != open {
			t.Fatalf("checkin: %d %s", r.status, r.body)
		}
		var hb ingest.Heartbeat
		_ = json.Unmarshal(e.pub.last(t).Body, &hb)
		if !slices.Equal(hb.DeliveredCommands, []uuid.UUID{open}) {
			t.Fatalf("delivered %v", hb.DeliveredCommands)
		}
		if n := lookups.Load(); n != 3 {
			t.Fatalf("%d cres: lookups, want 3 in one pipeline", n)
		}
		for _, cmd := range []uuid.UUID{succeeded, failed, open} {
			if err := e.cache.DeleteCommand(context.Background(), id, cmd); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("a claimed command takes no slot", func(t *testing.T) {
		const maxCommandsPerCheckin = 20 // the gateway's cap per check-in response
		for range maxCommandsPerCheckin {
			cmd := uuid.Must(uuid.NewV7())
			e.putCommand(id, cmd, envelope(cmd))
			e.claim(id, cmd, "succeeded")
		}
		var want []uuid.UUID
		for range 2 {
			cmd := uuid.Must(uuid.NewV7())
			e.putCommand(id, cmd, envelope(cmd))
			want = append(want, cmd)
		}
		cmds, r := e.checkinCommands(c, id)
		if r.status != http.StatusOK || len(cmds) != 2 || string(cmds[0]) != string(envelope(want[0])) || string(cmds[1]) != string(envelope(want[1])) {
			t.Fatalf("checkin behind %d claimed commands: %d %s", maxCommandsPerCheckin, r.status, r.body)
		}
	})

	t.Run("a failed lookup fails the check-in", func(t *testing.T) {
		broken := uuid.Must(uuid.NewV7())
		e.putCommand(id, broken, envelope(broken))
		// A hash under cres: makes GET fail with WRONGTYPE.
		if err := e.valkey.Do(context.Background(), e.valkey.B().Hset().Key("cres:"+broken.String()).FieldValue().FieldValue("f", "v").Build()).Error(); err != nil {
			t.Fatal(err)
		}
		published := len(e.pub.msgs[mq.ExchangeIngest])
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), skipRespCheck: true})
		if r.status != http.StatusInternalServerError {
			t.Fatalf("checkin with a failed lookup: %d %s", r.status, r.body)
		}
		if len(e.pub.msgs[mq.ExchangeIngest]) != published {
			t.Fatal("a failed check-in published")
		}
	})
}

// commandID reads the command ID of an envelope made by commandEnvelope.
func commandID(t *testing.T, env json.RawMessage) uuid.UUID {
	t.Helper()
	var e struct {
		Payload []byte `json:"payload"`
	}
	var c struct {
		CommandID string `json:"command_id"`
	}
	if err := json.Unmarshal(env, &e); err != nil || json.Unmarshal(e.Payload, &c) != nil {
		t.Fatalf("envelope %s", env)
	}
	return uuid.MustParse(c.CommandID)
}

// TestCheckinAfterResultInWorkerLag (PDK-1150 review 1, PDK-1151): an active device reports its uninstall failed, and
// before the worker deleted the command from cmd: it checks in again, having forgotten the command ID. The uninstall is
// not served again, so the device cannot run it after the request ended.
func TestCheckinAfterResultInWorkerLag(t *testing.T) {
	e, _ := newClaimedEnv(t)
	c := newClient(t)
	id := e.enrolled(c, "active")
	uninstall := uuid.Must(uuid.NewV7())
	e.putCommand(id, uninstall, commandEnvelope(t, uninstall, id, command.TypeUninstall))
	if cmds, r := e.checkinCommands(c, id); r.status != http.StatusOK || len(cmds) != 1 {
		t.Fatalf("first checkin: %d %s", r.status, r.body)
	}
	r := e.send(c, request{method: "POST", path: "/v1/commands/" + uninstall.String() + "/result", device: id.String(),
		body: protocol.CommandResult{Status: "failed", Result: json.RawMessage(`{"reason":"helper_failed"}`)}})
	if r.status != http.StatusAccepted {
		t.Fatalf("result: %d %s", r.status, r.body)
	}
	if pending, err := e.cache.HasCommand(context.Background(), id, uninstall); err != nil || !pending {
		t.Fatalf("the worker's lag is not modelled: %v %v", pending, err)
	}
	if cmds, r := e.checkinCommands(c, id); r.status != http.StatusOK || len(cmds) != 0 {
		t.Fatalf("the uninstall was served again: %d %s", r.status, r.body)
	}
}

// TestOffboardedCheckinServesClaimedCommands (plan M17 amendments v and y decision 2, PDK-1151): an offboarded device
// still gets its claimed disarm and uninstall, so it can retry a refused removal; nothing is looked up.
func TestOffboardedCheckinServesClaimedCommands(t *testing.T) {
	e, lookups := newClaimedEnv(t)
	c := newClient(t)
	id := e.enrolled(c, devicecache.KeyOffboarded)
	uninstall, disarm := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	uninstallEnv, disarmEnv := commandEnvelope(t, uninstall, id, command.TypeUninstall), commandEnvelope(t, disarm, id, command.TypeDeleteSelfLock)
	e.putCommand(id, uninstall, uninstallEnv)
	e.putCommand(id, disarm, disarmEnv)
	e.claim(id, uninstall, "succeeded")
	e.claim(id, disarm, "failed")
	cmds, r := e.checkinCommands(c, id)
	if r.status != http.StatusOK || len(cmds) != 2 || string(cmds[0]) != string(disarmEnv) || string(cmds[1]) != string(uninstallEnv) {
		t.Fatalf("an offboarded device's check-in: %d %s", r.status, r.body)
	}
	if n := lookups.Load(); n != 0 {
		t.Fatalf("%d cres: lookups for an offboarded device", n)
	}
}
