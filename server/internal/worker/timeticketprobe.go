package worker

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// TimeTicketProbeInterval is how often the probe reads the state of the time-ticket issuance.
const TimeTicketProbeInterval = time.Minute

var (
	metricTicketArmed = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_time_ticket_armed_organizations",
		Help: "Organizations with the dead man's switch on.",
	})
	metricTicketLaddered = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_time_ticket_laddered_organizations",
		Help: "Organizations with the dead man's switch on whose settings give them pre-signed time tickets (ADR 0065).",
	})
	metricTicketOldest = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_time_ticket_oldest_age_seconds",
		Help: "Age of the oldest newest-issued time ticket among organizations with the dead man's switch on; 0 if none.",
	})
	metricTicketMissing = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_time_ticket_missing_organizations",
		Help: "Organizations with the dead man's switch on that have no time ticket.",
	})
	metricTicketRatio = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_time_ticket_ladder_min_remaining_ratio",
		Help: "Smallest share of its organization horizon that any laddered organization's pre-signed time tickets still cover (ADR 0065).",
	})
	metricTicketOutdated = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_time_ticket_ladder_outdated_organizations",
		Help: "Laddered organizations whose pre-signed time tickets were made with another key version, ladder key or rung spacing than the current ones.",
	})
	metricTicketProbeSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_time_ticket_probe_last_success_timestamp_seconds",
		Help: "Unix time of the last time-ticket probe pass without error.",
	})
)

// TicketStatusReader reads the metadata of the time-ticket issuance (devicecache.Cache), never ticket content.
type TicketStatusReader interface {
	TimeTicketStatus(ctx context.Context, org uuid.UUID) (devicecache.TimeTicketStatus, error)
	TimeTicketKeys(ctx context.Context) (keyVersion int, keyID string, err error)
}

// SwitchReader reads the dead man's switch settings of the context's organization (app.DMS).
type SwitchReader interface {
	SwitchState(ctx context.Context) (app.DMSSettings, error)
}

// TimeTicketProbe exports the age, the ladder end and the key state of the time tickets of every organization with
// the dead man's switch on. It runs in every worker replica and reads from Valkey only metadata, independent of the
// compiler, which may be the failing part (plan M4c.2 decision 11).
type TimeTicketProbe struct {
	dms    SwitchReader
	pool   *db.OrgPool
	cache  TicketStatusReader
	ladder devicecache.TicketLadder
	now    func() time.Time
}

// NewTimeTicketProbe creates the probe; ladder needs only RungSpacing and OrgHorizon (devicecache.LadderFor).
func NewTimeTicketProbe(dms SwitchReader, pool *db.OrgPool, cache TicketStatusReader, ladder devicecache.TicketLadder) *TimeTicketProbe {
	return &TimeTicketProbe{dms: dms, pool: pool, cache: cache, ladder: ladder, now: time.Now}
}

// Run probes at start and then every TimeTicketProbeInterval until ctx ends.
func (p *TimeTicketProbe) Run(ctx context.Context) error {
	tick := time.NewTicker(TimeTicketProbeInterval)
	defer tick.Stop()
	for {
		if err := p.Probe(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "time-ticket probe failed; retrying next interval", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// Probe makes one pass over every organization and sets the gauges; after an error it leaves them, and the time of the
// last success, as they were.
func (p *TimeTicketProbe) Probe(ctx context.Context) error {
	sys := principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "worker"})
	orgs, err := p.pool.OrganizationIDs(sys)
	if err != nil {
		return fmt.Errorf("time-ticket probe: list organizations: %w", err)
	}
	curVersion, curKeyID, err := p.cache.TimeTicketKeys(ctx)
	if err != nil {
		return fmt.Errorf("time-ticket probe: %w", err)
	}
	now := p.now()
	var armed, laddered, missing, outdated int
	var oldest time.Duration
	minRatio := -1.0
	for _, org := range orgs {
		octx := systemContext(ctx, org, "time-ticket-probe")
		sw, err := p.dms.SwitchState(octx)
		if db.IsOrganizationUnavailable(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("time-ticket probe: organization %s: %w", org, err)
		}
		if !sw.Enabled {
			continue
		}
		armed++
		st, err := p.cache.TimeTicketStatus(ctx, org)
		if err != nil {
			return fmt.Errorf("time-ticket probe: organization %s: %w", org, err)
		}
		if st.IssuedAt.IsZero() {
			missing++
		} else if age := now.Sub(st.IssuedAt); age > oldest {
			oldest = age
		}
		spacing, ok := p.ladder.RungSpacing(sw.PeriodDays, sw.WarnDays)
		if !ok {
			continue
		}
		laddered++
		ratio := 0.0
		if !st.LadderEnd.IsZero() {
			ratio = max(0, float64(st.LadderEnd.Sub(now))) / float64(p.ladder.OrgHorizon(spacing))
			keyChanged := curVersion != 0 && (st.KeyVersion != curVersion || st.KeyID != curKeyID)
			if keyChanged || st.RungSpacing != spacing {
				outdated++
			}
		}
		if minRatio < 0 || ratio < minRatio {
			minRatio = ratio
		}
	}
	metricTicketArmed.Set(float64(armed))
	metricTicketLaddered.Set(float64(laddered))
	metricTicketOldest.Set(oldest.Seconds())
	metricTicketMissing.Set(float64(missing))
	metricTicketRatio.Set(max(0, minRatio))
	metricTicketOutdated.Set(float64(outdated))
	metricTicketProbeSuccess.Set(float64(now.Unix()))
	return nil
}
