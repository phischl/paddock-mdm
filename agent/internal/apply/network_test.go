package apply_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/phischl/paddock-mdm/agent/internal/apply"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

const (
	netDeviceID = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"
	netWGID     = "30000000-0000-4000-8000-000000000004"
	netKeyfile  = "/etc/NetworkManager/system-connections/paddock-vpn.nmconnection"
)

func networkBundle(t *testing.T, address string, units ...bundle.UnitSpec) *bundle.Bundle {
	t.Helper()
	b := newBundle(t, 1, map[string]string{"/etc/a.conf": "a\n"}, units...)
	b.DeviceID = netDeviceID
	b.Network = &bundle.Network{WireGuard: []bundle.NetworkWireGuard{{ID: netWGID, Name: "vpn", Address: address, KeyEpoch: 1,
		Peer: bundle.NetworkWireGuardPeer{PublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", Endpoint: "vpn.example.com:51820",
			AllowedIPs: []string{"10.20.0.0/16"}}}}}
	return b
}

// TestNetworkApplyOrder (plan M22 §6.1): the network resource follows the file resources and their triggers and
// precedes the units; without a section and without residue there is no network resource.
func TestNetworkApplyOrder(t *testing.T) {
	sys := fakesys.New()
	a := apply.New(sys, &reconcile.Managed{Files: map[string]string{}}, nil)
	b := networkBundle(t, "10.20.0.7/22", bundle.UnitSpec{Unit: "x.service", Enabled: true})
	var ids []string
	for _, p := range a.Plan(context.Background(), b) {
		ids = append(ids, p.ID)
	}
	file, network, unit := slices.Index(ids, "file:/etc/a.conf"), slices.Index(ids, reconcile.NetworkID), slices.Index(ids, "unit:x.service")
	if file < 0 || network != file+1 || unit != network+1 {
		t.Fatalf("plan order %v", ids)
	}
	b.Network = nil
	for _, p := range a.Plan(context.Background(), b) {
		if p.ID == reconcile.NetworkID {
			t.Fatal("network resource without a section and without residue")
		}
	}
}

// TestNetworkPrivateKeyNeverReported (plan M22 decision 32, ADR 0066 decision 1): the generated WireGuard private key
// appears in no log line, no event, no report, no plan line and no reported key, only in the key file and the
// keyfile.
func TestNetworkPrivateKeyNeverReported(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	sys := fakesys.New()
	var events []string
	ev := &reconcile.Events{Emit: func(typ string, data any) {
		d, _ := json.Marshal(data)
		events = append(events, typ+string(d))
	}}
	var priv string
	net := &reconcile.Network{Sys: sys, NewKey: func() (*ecdh.PrivateKey, error) {
		k, err := ecdh.X25519().GenerateKey(nil)
		if err == nil {
			priv = base64.StdEncoding.EncodeToString(k.Bytes())
		}
		return k, err
	}}
	a := apply.New(sys, &reconcile.Managed{Files: map[string]string{}}, ev).WithNetwork(net)
	b := networkBundle(t, "10.20.0.7/22")
	ro := *b
	ro.Mode = bundle.ModeReportOnly
	roRep := a.Apply(context.Background(), &ro)
	if len(sys.Files) != 0 {
		t.Fatalf("report-only wrote %v", sys.Files)
	}
	rep := a.Apply(context.Background(), b)
	if priv == "" || !slices.Contains(rep.ChangedIDs, reconcile.NetworkID) {
		t.Fatalf("report %+v", rep)
	}
	sys.Files[netKeyfile].Data = append(sys.Files[netKeyfile].Data, "# edited\n"...)
	plan := a.Plan(context.Background(), b)
	drift := a.ApplyResources(context.Background(), b, apply.Drifted(plan))
	if !slices.Equal(drift.ChangedIDs, []string{reconcile.NetworkID}) {
		t.Fatalf("drift %+v", drift)
	}
	if !strings.Contains(string(sys.Files[netKeyfile].Data), priv) {
		t.Fatal("keyfile without the private key")
	}
	keys, _ := json.Marshal(protocol.NetworkHealth{WireGuard: net.WireGuardKeys()})
	for name, out := range map[string]any{"report": rep, "report-only": roRep, "drift": drift, "plan": plan, "events": events,
		"keys": string(keys), "logs": logs.String(), "calls": sys.Calls} {
		data, _ := json.Marshal(out)
		if strings.Contains(string(data), priv) {
			t.Fatalf("%s carries the private key: %s", name, data)
		}
	}
}
