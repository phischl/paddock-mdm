package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/config"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/platform/mq"
	"github.com/phischl/paddock-mdm/server/internal/platform/objectstore"
	"github.com/phischl/paddock-mdm/server/internal/platform/ops"
	"github.com/phischl/paddock-mdm/server/internal/platform/ratelimit"
	"github.com/phischl/paddock-mdm/server/internal/platform/valkey"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/device"
)

// gatewayPublishers is the number of broker connections a gateway publishes over: every check-in waits for its
// publisher confirm, and one connection held the measured N1 rate at about 800 check-ins/s.
const gatewayPublishers = 16

// serveGateway runs the device API. The gateway has no database credentials (plan M2a decision 1).
func serveGateway(ctx context.Context, l *config.Loader, common config.Common) error {
	httpAddr := l.String("PADDOCK_HTTP_ADDR", ":8081")
	amqpCfg := config.LoadAMQP(l)
	vkCfg := config.LoadValkey(l)
	deviceLimits := config.LoadDeviceRateLimits(l)
	bundlesURL := strings.TrimRight(l.Required("PADDOCK_BUNDLES_PUBLIC_URL"), "/")
	bucket := l.String("PADDOCK_BUNDLES_S3_BUCKET", "paddock-bundles")
	artifactsBucket := l.String("PADDOCK_ARTIFACTS_S3_BUCKET", "paddock-agent-artifacts")
	escrowBucket := l.String("PADDOCK_ESCROW_S3_BUCKET", "paddock-escrow")
	accessKey := l.SecretFile("PADDOCK_BUNDLES_S3_ACCESS_KEY_FILE")
	secretKey := l.SecretFile("PADDOCK_BUNDLES_S3_SECRET_KEY_FILE")
	if err := l.Err(); err != nil {
		return err
	}
	vk, err := valkey.New(valkey.Config{Addr: vkCfg.Addr, Username: vkCfg.Username, Password: vkCfg.Password})
	if err != nil {
		return err
	}
	defer vk.Close()
	pub := mq.NewPublisherPool(mq.Config{URL: amqpCfg.URL, User: amqpCfg.User, Password: amqpCfg.Password}, gatewayPublishers)
	defer pub.Close()
	window := buildinfo.Window(buildinfo.Current())
	ladder := devicecache.LadderFor(common.Development(), loadLadderKeyring(ctx, l))
	handler := device.NewHandler(device.Deps{
		Cache:         devicecache.New(vk),
		RateLimits:    ratelimit.NewValkeyStore(vk),
		PerIPLimit:    deviceLimits.PerIP,
		PerIPV6Prefix: deviceLimits.V6Prefix,
		Publisher:     pub,
		Presigner:     objectstore.NewPresigner(bundlesURL, accessKey, secretKey, bucket),
		// Agent artifacts are served through the same public host with the gateway's read-only credential.
		Artifacts: objectstore.NewPresigner(bundlesURL, accessKey, secretKey, artifactsBucket),
		// Header uploads too; the credential may write below org/*/devices/*/luks-header/ only (plan M4b decision 13).
		Escrow:             objectstore.NewPresigner(bundlesURL, accessKey, secretKey, escrowBucket),
		TrustedProxies:     common.TrustedProxies,
		AgentOutsideWindow: func(v string) bool { return buildinfo.Outside(window, v) },
		TicketLadder:       ladder,
	})
	srv := newHTTPServer(httpAddr, handler)
	slog.InfoContext(ctx, "gateway starting", "addr", httpAddr, "bundles_url", bundlesURL)

	return runAll(ctx,
		func(ctx context.Context) error {
			return ops.Serve(ctx, common.OpsAddr, func(ctx context.Context) error {
				return errors.Join(valkey.Ping(ctx, vk), pub.Ping())
			})
		},
		func(ctx context.Context) error { return listenAndServe(ctx, srv) },
	)
}

// listenAndServe runs srv until ctx ends, then shuts it down gracefully.
func listenAndServe(ctx context.Context, srv *http.Server) error {
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	case err := <-errCh:
		return err
	}
}
