package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/config"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/platform/mq"
	"github.com/phischl/paddock-mdm/server/internal/platform/objectstore"
	"github.com/phischl/paddock-mdm/server/internal/platform/ops"
	"github.com/phischl/paddock-mdm/server/internal/platform/valkey"
)

func serveCompiler(ctx context.Context, l *config.Loader, common config.Common) error {
	dsn := l.SecretFile("PADDOCK_DB_COMPILER_URL_FILE")
	amqpCfg := config.LoadAMQP(l)
	vkCfg := config.LoadValkey(l)
	baoCfg := config.LoadOpenBao(l)
	endpoint := l.Required("PADDOCK_BUNDLES_S3_ENDPOINT")
	bucket := l.String("PADDOCK_BUNDLES_S3_BUCKET", "paddock-bundles")
	accessKey := l.SecretFile("PADDOCK_BUNDLES_S3_ACCESS_KEY_FILE")
	secretKey := l.SecretFile("PADDOCK_BUNDLES_S3_SECRET_KEY_FILE")
	authentikURL := l.Required("PADDOCK_AUTHENTIK_URL")
	visudo := l.String("PADDOCK_VISUDO", "/usr/sbin/visudo")
	himmelblau := l.String("PADDOCK_HIMMELBLAU_VERSION", "4.0.11")
	revocationEnabled := config.RevocationEnabled(l)
	// fleetd enrollment of v2 bundles (plan M5a decision 4); without both, bundles have no inventory section.
	fleetURL := l.String("PADDOCK_FLEET_PUBLIC_URL", "")
	var fleetEnrollSecret string
	if fleetURL != "" {
		fleetEnrollSecret = l.SecretFile("PADDOCK_FLEET_ENROLL_SECRET_FILE")
	}
	// Development agents count the dead man's switch in minutes (plan M4c gate R6): tickets every 30 s.
	var ticketInterval time.Duration
	if common.Development() {
		ticketInterval = 30 * time.Second
	}
	if err := l.Err(); err != nil {
		return err
	}
	if !bundle.ValidHimmelblauVersion(himmelblau) {
		return fmt.Errorf("PADDOCK_HIMMELBLAU_VERSION %q is not a release number such as 4.0.11", himmelblau)
	}
	// Every sudo entry is checked with visudo before signing (plan M3a decision 16); without it the compiler must
	// not run.
	if _, err := os.Stat(visudo); err != nil {
		return fmt.Errorf("PADDOCK_VISUDO: %w", err)
	}
	pool, err := db.NewOrgPool(ctx, dsn, db.Options{ApplicationName: "paddock-compiler", MaxConns: 8})
	if err != nil {
		return err
	}
	defer pool.Close()
	vk, err := valkey.New(valkey.Config{Addr: vkCfg.Addr, Username: vkCfg.Username, Password: vkCfg.Password})
	if err != nil {
		return err
	}
	defer vk.Close()
	signer, err := bao.New(baoCfg.Addr, baoCfg.RoleID, baoCfg.SecretID)
	if err != nil {
		return err
	}
	store := objectstore.New(endpoint, accessKey, secretKey, bucket)
	ladder := devicecache.LadderFor(common.Development(), loadLadderKeyring(ctx, l))
	comp := compiler.New(pool, signer, store, devicecache.New(vk), compiler.Config{
		AuthentikURL: authentikURL, HimmelblauVersion: himmelblau, Sudoers: compiler.Visudo{Path: visudo},
		// The compiler records only organization events (device.bundle_render_failed): no platform pool.
		Runner:            app.NewActionRunner(pool, nil, httpx.RequestID),
		Keys:              signer,
		RevocationEnabled: revocationEnabled,
		TicketInterval:    ticketInterval,
		FleetURL:          fleetURL,
		FleetEnrollSecret: fleetEnrollSecret,
		// The read credentials of the Paddock repositories (plan M13c decision 15): decrypt on software-repo-credential.
		Credentials:  signer,
		TicketLadder: ladder,
		// The configuration secrets (plan M22 decision 19): decrypt on config-secrets, sealed to each device's key.
		Secrets: signer,
	})

	mqCfg := mq.Config{URL: amqpCfg.URL, User: amqpCfg.User, Password: amqpCfg.Password}
	var consumers []*mq.Consumer
	fns := []func(context.Context) error{
		func(ctx context.Context) error { comp.RunReconcile(ctx); return nil },
		func(ctx context.Context) error { comp.RunPrune(ctx); return nil },
		func(ctx context.Context) error { comp.RunTimeTickets(ctx); return nil },
	}
	for _, key := range mq.StateRoutingKeys() {
		consumer := mq.NewConsumer(mqCfg, mq.StateQueue(key), compiler.Prefetch)
		consumers = append(consumers, consumer)
		handle := comp.Handle
		if key == mq.StatePriority {
			handle = comp.HandlePriority
		}
		fns = append(fns, func(ctx context.Context) error { return consumer.Run(ctx, handle) })
	}
	fns = append(fns, func(ctx context.Context) error {
		return ops.Serve(ctx, common.OpsAddr, func(ctx context.Context) error {
			var notConnected error
			for _, c := range consumers {
				if !c.Connected() {
					notConnected = errors.New("rabbitmq consumers not connected")
				}
			}
			return errors.Join(pool.Ping(ctx), valkey.Ping(ctx, vk), signer.Ping(ctx), store.Ping(ctx), notConnected)
		})
	})
	slog.InfoContext(ctx, "compiler starting", "bucket", bucket, "partitions", len(consumers), "revocation_enabled", revocationEnabled)
	return runAll(ctx, fns...)
}
