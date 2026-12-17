package compiler_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
)

// timedSigner and timedPublisher add up the time a compile spends in OpenBao and in the bundle store.
type timedSigner struct {
	*bao.Client
	ns *atomic.Int64
}

func (s timedSigner) SignBatch(ctx context.Context, key string, messages [][]byte) ([]bao.RawSignature, error) {
	start := time.Now()
	defer func() { s.ns.Add(int64(time.Since(start))) }()
	return s.Client.SignBatch(ctx, key, messages)
}

type timedPublisher struct {
	*flakyStore
	ns *atomic.Int64
}

func (p timedPublisher) Put(ctx context.Context, key, contentType, cacheControl string, body []byte) error {
	start := time.Now()
	defer func() { p.ns.Add(int64(time.Since(start))) }()
	return p.flakyStore.Put(ctx, key, contentType, cacheControl, body)
}

type noopAcks struct{}

func (noopAcks) Ack(uint64, bool) error        { return nil }
func (noopAcks) Nack(uint64, bool, bool) error { return nil }
func (noopAcks) Reject(uint64, bool) error     { return nil }

func percentile(sorted []time.Duration, p float64) time.Duration {
	return sorted[min(len(sorted)-1, int(p*float64(len(sorted))))]
}

func report(name string, samples []time.Duration) string {
	s := slices.Clone(samples)
	slices.Sort(s)
	return fmt.Sprintf("%-22s median %7.0f ms   p95 %7.0f ms   max %7.0f ms", name,
		float64(percentile(s, 0.5).Microseconds())/1000, float64(percentile(s, 0.95).Microseconds())/1000,
		float64(s[len(s)-1].Microseconds())/1000)
}

// TestFirstBundleLatency measures how long a newly enrolled device waits for its first bundle (PDK-1411). It runs only
// with PADDOCK_FIRST_BUNDLE_N set to the number of devices: it needs a quiet host, and the numbers depend on it.
// PADDOCK_FIRST_BUNDLE_ORG_DEVICES sets the size of the organization (default 300).
func TestFirstBundleLatency(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("PADDOCK_FIRST_BUNDLE_N"))
	if n <= 0 {
		t.Skip("set PADDOCK_FIRST_BUNDLE_N to measure")
	}
	orgDevices := 300
	if v, err := strconv.Atoi(os.Getenv("PADDOCK_FIRST_BUNDLE_ORG_DEVICES")); err == nil && v > 0 {
		orgDevices = v
	}
	ctx := context.Background()
	w := newWorld(t)
	role := w.bao.AppRole(t, "paddock-compiler")
	client, err := bao.New(w.bao.Addr, role.RoleID, role.SecretID)
	if err != nil {
		t.Fatal(err)
	}
	var signNS, putNS atomic.Int64
	cfg := compiler.Config{
		AuthentikURL: "https://auth.test/", HimmelblauVersion: "4.0.4", Sudoers: w.validator,
		Runner: app.NewActionRunner(w.pool, nil, func(context.Context) string { return "compiler-test" }),
		Keys:   client,
	}
	comp := compiler.New(w.pool, timedSigner{client, &signNS}, timedPublisher{w.store, &putNS}, w.cache, cfg)

	seedFirstBundleOrg(w, orgDevices)
	if err := comp.Compile(ctx, []statechange.Event{{OrganizationID: w.org, Scope: statechange.ScopeOrg, ID: w.org}}); err != nil {
		t.Fatal(err)
	}

	measureFirstBundle(t, w, comp, &signNS, &putNS, n, func() uuid.UUID { return w.v2Device("{1,2}", w.g1) }, orgDevices)
}

// measureFirstBundle adds n devices made by newDevice, one at a time, and times the first bundle of each: by a direct
// compile, then through the consumer with its debounce.
func measureFirstBundle(t *testing.T, w *world, comp *compiler.Compiler, signNS, putNS *atomic.Int64, n int,
	newDevice func() uuid.UUID, orgDevices int,
) {
	t.Helper()
	ctx := context.Background()
	var total, sign, put, other, e2e []time.Duration
	for range n {
		d := newDevice()
		signNS.Store(0)
		putNS.Store(0)
		start := time.Now()
		if err := comp.Compile(ctx, []statechange.Event{{OrganizationID: w.org, Scope: statechange.ScopeDevice, ID: d}}); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		if w.version(d) != 1 {
			t.Fatalf("device %s not compiled", d)
		}
		total = append(total, elapsed)
		sign = append(sign, time.Duration(signNS.Load()))
		put = append(put, time.Duration(putNS.Load()))
		other = append(other, elapsed-time.Duration(signNS.Load())-time.Duration(putNS.Load()))
	}

	// The consumer path adds the debounce a state change waits in the queue.
	deliveries := make(chan amqp.Delivery, 8)
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = comp.Handle(cctx, nil, deliveries) }()
	for range n {
		d := newDevice()
		body, _ := json.Marshal(statechange.Event{OrganizationID: w.org, Scope: statechange.ScopeDevice, ID: d})
		start := time.Now()
		deliveries <- amqp.Delivery{Acknowledger: noopAcks{}, Body: body, Timestamp: start}
		for {
			if _, ok, err := w.cache.BundlePointer(ctx, d); err == nil && ok {
				break
			}
			if time.Since(start) > time.Minute {
				t.Fatalf("no bundle for %s within a minute", d)
			}
			time.Sleep(5 * time.Millisecond)
		}
		e2e = append(e2e, time.Since(start))
	}
	cancel()
	<-done

	t.Logf("organization of %d devices, n=%d, 1-min load at start of report: %s", orgDevices, n, loadAvg())
	t.Log("\n" + report("compile (total)", total) + "\n" + report("  sign (OpenBao)", sign) + "\n" +
		report("  publish (Put)", put) + "\n" + report("  read+render+commit", other) + "\n" +
		report("enrollment->bundle", e2e))
	t.Logf("RAW total_ms=%v", ms(total))
	t.Logf("RAW e2e_ms=%v", ms(e2e))
}

func ms(d []time.Duration) []int64 {
	out := make([]int64, len(d))
	for i, v := range d {
		out[i] = v.Milliseconds()
	}
	return out
}

func loadAvg() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "?"
	}
	return string(b)
}

// seedFirstBundleOrg fills the world's organization with orgDevices active schema-2 devices in two groups, 20 users and
// one managed file.
func seedFirstBundleOrg(w *world, orgDevices int) {
	w.t.Helper()
	w.exec(`INSERT INTO device (id, organization_id, hostname, state)
		SELECT gen_random_uuid(), $1, 'h' || g, 'active' FROM generate_series(1, $2) g`, w.org, orgDevices)
	w.exec(`INSERT INTO device_status (device_id, organization_id, schema_versions)
		SELECT id, organization_id, '{1,2}'::int[] FROM device WHERE organization_id = $1`, w.org)
	w.exec(`INSERT INTO device_group_member (organization_id, device_group_id, device_id)
		SELECT $1, CASE WHEN row_number() OVER () % 2 = 0 THEN $2::uuid ELSE $3::uuid END, id FROM device WHERE organization_id = $1`,
		w.org, w.g1, w.g2)
	for i := range 20 {
		w.user(fmt.Sprintf("u%d", i), false)
	}
	w.exec("INSERT INTO managed_file (id, organization_id, device_group_id, path, mode, content) VALUES ($1, $2, $3, '/etc/motd', '0644', 'hello')",
		uuid.Must(uuid.NewV7()), w.org, w.g1)
}
