package commands_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/commands"
	"github.com/phischl/paddock-mdm/agent/internal/testgw"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

func TestRunMarksBeforeExecutingAndPrunes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ran := false
	e := commands.New(map[string]commands.Handler{"test": func(context.Context, *command.Command) (string, map[string]any) {
		ran = true
		return protocol.CommandSucceeded, nil
	}}, func() time.Time { return now })
	env := testgw.SignedCommand(t, command.Command{CommandID: "0190f000-0000-7000-8000-0000000000c1", DeviceID: testgw.DeviceID,
		OrganizationID: testgw.OrgID, Type: "test", IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
	executed := map[string]time.Time{"old": now.Add(-commands.Retention - time.Hour), "recent": now.Add(-time.Hour)}

	// The record of the command cannot be saved: the handler does not run, the command stays unexecuted.
	res, err := commands.New(nil, func() time.Time { return now }).Run(context.Background(), []json.RawMessage{env}, testgw.CommandKeys(),
		testgw.DeviceID, testgw.OrgID, executed, func() error { return errors.New("disk full") })
	if err == nil || len(res) != 0 || ran {
		t.Fatalf("mark failure: %v %v", res, err)
	}
	if _, ok := executed["0190f000-0000-7000-8000-0000000000c1"]; ok {
		t.Fatal("unsaved command recorded as executed")
	}
	if _, ok := executed["old"]; ok {
		t.Fatal("entries older than 60 days are kept")
	}

	marked := 0
	res, err = e.Run(context.Background(), []json.RawMessage{env, env}, testgw.CommandKeys(), testgw.DeviceID, testgw.OrgID, executed,
		func() error { marked++; return nil })
	if err != nil || len(res) != 1 || !ran || marked != 1 || res[0].Status != "succeeded" || string(res[0].Result) != "{}" ||
		res[0].Type != "test" {
		t.Fatalf("run: %+v %v, marked %d", res, err, marked)
	}
	if _, err := e.Run(context.Background(), []json.RawMessage{env}, nil, testgw.DeviceID, testgw.OrgID, executed, nil); !errors.Is(err, commands.ErrNoKeys) {
		t.Fatalf("without keys: %v", err)
	}
}

// TestRunRelease (plan M20 decisions 38 and §8): a release file's envelope is verified like a delivered one; wrong
// device, wrong type, expired, bad signature and an executed ID are refused without running the handler; a valid one
// runs once, and the same command delivered online afterwards is skipped.
func TestRunRelease(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	runs := 0
	e := commands.New(map[string]commands.Handler{command.TypeUninstall: func(context.Context, *command.Command) (string, map[string]any) {
		runs++
		return protocol.CommandSucceeded, map[string]any{"accepted": true}
	}}, func() time.Time { return now })
	signed := func(id, device, typ string, expires time.Time) []byte {
		return testgw.SignedCommand(t, command.Command{CommandID: id, DeviceID: device, OrganizationID: testgw.OrgID, Type: typ,
			Params: json.RawMessage(`{"mode":"leave","delivery":"release_file"}`), IssuedAt: now.Add(-time.Hour), ExpiresAt: expires})
	}
	valid := signed("0190f000-0000-7000-8000-0000000000d1", testgw.DeviceID, command.TypeUninstall, now.Add(time.Hour))
	tampered := append([]byte(nil), valid...)
	tampered[len(tampered)-5] ^= 0x01
	executed := map[string]time.Time{}
	mark := func() error { return nil }
	for name, tc := range map[string]struct {
		env  []byte
		want error
	}{
		"other device": {signed("0190f000-0000-7000-8000-0000000000d2", "0190f000-0000-7000-8000-00000000ffff", command.TypeUninstall,
			now.Add(time.Hour)), command.ErrWrongDevice},
		"wrong type": {signed("0190f000-0000-7000-8000-0000000000d3", testgw.DeviceID, command.TypeRotateAdminPassword,
			now.Add(time.Hour)), commands.ErrNotUninstall},
		"expired": {signed("0190f000-0000-7000-8000-0000000000d4", testgw.DeviceID, command.TypeUninstall,
			now.Add(-time.Hour+time.Second)), command.ErrExpired},
		"tampered": {tampered, nil},
	} {
		_, err := e.RunRelease(context.Background(), tc.env, testgw.CommandKeys(), testgw.DeviceID, testgw.OrgID, executed, mark)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if _, err := e.RunRelease(context.Background(), valid, nil, testgw.DeviceID, testgw.OrgID, executed, mark); !errors.Is(err, commands.ErrNoKeys) {
		t.Fatalf("without keys: %v", err)
	}
	if runs != 0 || len(executed) != 0 {
		t.Fatalf("a refused file ran the handler (%d) or was recorded: %v", runs, executed)
	}
	res, err := e.RunRelease(context.Background(), valid, testgw.CommandKeys(), testgw.DeviceID, testgw.OrgID, executed, mark)
	if err != nil || res.Status != protocol.CommandSucceeded || runs != 1 {
		t.Fatalf("valid: %+v %v, runs %d", res, err, runs)
	}
	if _, err := e.RunRelease(context.Background(), valid, testgw.CommandKeys(), testgw.DeviceID, testgw.OrgID, executed, mark); !errors.Is(err, commands.ErrExecuted) {
		t.Fatalf("replayed: %v", err)
	}
	online, err := e.Run(context.Background(), []json.RawMessage{valid}, testgw.CommandKeys(), testgw.DeviceID, testgw.OrgID, executed, mark)
	if err != nil || len(online) != 0 || runs != 1 {
		t.Fatalf("delivered online after the file: %+v %v, runs %d", online, err, runs)
	}
}
