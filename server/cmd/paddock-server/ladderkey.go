package main

import (
	"context"
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/phischl/paddock-mdm/server/internal/config"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
)

// ladderKeyFile names the secret file that seals the pre-signed time tickets at rest (ADR 0065 decision 7).
const ladderKeyFile = "PADDOCK_TIME_TICKET_LADDER_KEY_FILE"

// metricLadderEnabled is paddock_time_ticket_ladder_enabled (plan M4c.2 decision 25).
var metricLadderEnabled = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "paddock_time_ticket_ladder_enabled",
	Help: "1 when this role loaded the time-ticket ladder key, 0 when the ladder is off (ADR 0065).",
})

// loadLadderKeyring reads the ladder key file and parses it (plan M4c.2 decision 15); nil on any problem, after one
// error line that names the reason (unset, unreadable, empty or malformed) and never the content. The role starts
// anyway: a check-in must not depend on the ladder (contract point 8). It sets metricLadderEnabled.
func loadLadderKeyring(ctx context.Context, l *config.Loader) *devicecache.LadderKeyring {
	content, reason := l.OptionalSecretFileReason(ladderKeyFile)
	var keyring *devicecache.LadderKeyring
	if reason == "" {
		var err error
		if keyring, err = devicecache.ParseLadderKeyring(content); err != nil {
			reason = "malformed"
		}
	}
	if keyring == nil {
		metricLadderEnabled.Set(0)
		slog.ErrorContext(ctx, "time-ticket ladder key unavailable; the ladder is off", "reason", reason)
		return nil
	}
	metricLadderEnabled.Set(1)
	slog.InfoContext(ctx, "time-ticket ladder key loaded", "kid", keyring.KeyID(), "keys", keyring.Keys())
	return keyring
}
