package device_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/pkg/timeticket"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/device"
)

// counterValue reads one labelled series of a counter from the default registry.
func counterValue(t *testing.T, name, label, value string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == label && l.GetValue() == value {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func signedTicket(t *testing.T, priv ed25519.PrivateKey, org uuid.UUID, at time.Time) []byte {
	t.Helper()
	payload, err := timeticket.Encode(timeticket.Ticket{OrganizationID: org.String(), IssuedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	env, err := dsse.New(timeticket.PayloadType, payload, dsse.SignEd25519(priv, "time-ticket:v1", timeticket.PayloadType, payload)).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// TestCheckinServesDueRung (plan M4c.2 decision 7): while the regular ticket is older than the due pre-signed one, the
// check-in carries the rung and counts it; a ladder that cannot be read still answers 200 with the regular ticket.
func TestCheckinServesDueRung(t *testing.T) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	keyring, err := devicecache.ParseLadderKeyring(base64.RawURLEncoding.EncodeToString(b))
	if err != nil {
		t.Fatal(err)
	}
	l := devicecache.LadderFor(false, keyring)
	e := newEnvTrusting(t, 0, 0, nil, func(d *device.Deps) { d.TicketLadder = l })
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c := newClient(t)
	id := e.enrolled(c, "active")
	slot := l.Slot(e.now)
	regularAt := e.now.Add(-2 * time.Hour)
	if regularAt.After(slot) {
		regularAt = slot.Add(-time.Hour)
	}
	regular := signedTicket(t, priv, e.org, regularAt)
	if err := e.cache.PutTimeTicket(ctx, e.org, regular, regularAt, e.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rung := signedTicket(t, priv, e.org, slot)
	if err := e.cache.WriteTicketLadder(ctx, e.org, l, devicecache.LadderWrite{KeyVersion: 1, RungSpacing: 6 * time.Hour,
		Slots: map[time.Time][]byte{slot: rung}, End: slot.Add(6 * time.Hour), MetaExpiry: e.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	checkin := func() protocol.CheckinResponse {
		t.Helper()
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0)})
		var out protocol.CheckinResponse
		if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK {
			t.Fatalf("checkin: %d %s", r.status, r.body)
		}
		return out
	}
	const served, ladderErrors = "paddock_gateway_time_tickets_served_total", "paddock_gateway_time_ticket_ladder_errors_total"
	before := counterValue(t, served, "source", "ladder")
	if out := checkin(); string(out.TimeTicket) != string(rung) {
		t.Fatalf("served %s, want the due rung", out.TimeTicket)
	}
	if got := counterValue(t, served, "source", "ladder") - before; got != 1 {
		t.Fatalf("source=ladder rose by %v, want 1", got)
	}

	if err := e.valkey.Do(ctx, e.valkey.B().Set().Key("tt:"+e.org.String()+":ladder").Value("x").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	readBefore, issuedBefore := counterValue(t, ladderErrors, "reason", "read"), counterValue(t, served, "source", "issued")
	if out := checkin(); string(out.TimeTicket) != string(regular) {
		t.Fatalf("served %s, want the regular ticket", out.TimeTicket)
	}
	if got := counterValue(t, ladderErrors, "reason", "read") - readBefore; got != 1 {
		t.Fatalf("reason=read rose by %v, want 1", got)
	}
	if got := counterValue(t, served, "source", "issued") - issuedBefore; got != 1 {
		t.Fatalf("source=issued rose by %v, want 1", got)
	}
}
