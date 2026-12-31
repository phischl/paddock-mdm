package compiler_test

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/secretbox"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
)

// TestFirstBundleLatencyWithSecrets is TestFirstBundleLatency for an organization that uses configuration secrets and
// network profiles (PDK-1411): five secrets in real OpenBao Transit, two Wi-Fi profiles with a passphrase, one
// WireGuard profile with a preshared key, and a device key on every device, so each new device's bundle is sealed.
func TestFirstBundleLatencyWithSecrets(t *testing.T) {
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
	client := func(name string) *bao.Client {
		role := w.bao.AppRole(t, name)
		c, err := bao.New(w.bao.Addr, role.RoleID, role.SecretID)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	api, compClient := client("paddock-api"), client("paddock-compiler")
	var signNS, putNS atomic.Int64
	cfg := compiler.Config{
		AuthentikURL: "https://auth.test/", HimmelblauVersion: "4.0.4", Sudoers: w.validator,
		Runner:  app.NewActionRunner(w.pool, nil, func(context.Context) string { return "compiler-test" }),
		Keys:    compClient,
		Secrets: compClient,
	}
	comp := compiler.New(w.pool, timedSigner{compClient, &signNS}, timedPublisher{w.store, &putNS}, w.cache, cfg)

	seedFirstBundleOrg(w, orgDevices)
	_, public, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	w.exec("UPDATE device_status SET agent_version = $2 WHERE organization_id = $1", w.org, compiler.SecretsAgent)
	w.exec("UPDATE device SET secrets_public_key = $2, secrets_key_updated_at = now() WHERE organization_id = $1", w.org, public)

	secrets := make([]uuid.UUID, 5)
	for i := range secrets {
		secrets[i] = uuid.Must(uuid.NewV7())
		ct, err := api.Encrypt(ctx, app.ConfigSecretsKey, w.org, bao.ConfigSecretField(secrets[i]), []byte(fmt.Sprintf("value-%d-%s", i, secrets[i])))
		if err != nil {
			t.Fatal(err)
		}
		w.exec("INSERT INTO config_secret (id, organization_id, name, version, ciphertext) VALUES ($1, $2, $3, 1, $4)",
			secrets[i], w.org, fmt.Sprintf("s%d", i), ct)
	}
	for i, name := range []string{"office", "guest"} {
		w.exec(`INSERT INTO network_wifi_profile (id, organization_id, name, ssid, security, psk_secret_id)
			VALUES ($1, $2, $3, $3, 'wpa_psk', $4)`, uuid.Must(uuid.NewV7()), w.org, name, secrets[i])
	}
	w.exec(`INSERT INTO network_wireguard_profile (id, organization_id, name, address_pool, peer_public_key, peer_endpoint,
		peer_allowed_ips, preshared_key_secret_id) VALUES ($1, $2, 'vpn', '10.20.0.0/22', $3, 'vpn.example.org:51820', '{10.0.0.0/8}', $4)`,
		uuid.Must(uuid.NewV7()), w.org, wgGatewayPublic, secrets[2])
	if err := comp.Compile(ctx, []statechange.Event{{OrganizationID: w.org, Scope: statechange.ScopeOrg, ID: w.org}}); err != nil {
		t.Fatal(err)
	}

	keyed := func() uuid.UUID {
		d := w.v2Device("{1,2}", w.g1)
		w.exec("UPDATE device_status SET agent_version = $2 WHERE device_id = $1", d, compiler.SecretsAgent)
		w.exec("UPDATE device SET secrets_public_key = $2, secrets_key_updated_at = now() WHERE id = $1", d, public)
		return d
	}
	measureFirstBundle(t, w, comp, &signNS, &putNS, n, keyed, orgDevices)
	var sealed int
	if err := w.super.QueryRow(ctx, "SELECT count(*) FROM device_sealed_secret WHERE organization_id = $1", w.org).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	t.Logf("sealed values in the organization: %d (devices %d, secrets in use 3)", sealed, orgDevices+2*n)
}
