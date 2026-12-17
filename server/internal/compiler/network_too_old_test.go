package compiler_test

import (
	"fmt"
	"maps"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// leftOut are the agent_too_old and secrets_unsupported warnings of dev by resource: the code, and for agent_too_old
// the required version after a slash.
func (w *secretsWorld) leftOut(dev uuid.UUID) map[string]string {
	w.t.Helper()
	out := map[string]string{}
	for _, x := range w.warnings(dev) {
		switch x.code {
		case compiler.WarningAgentTooOld:
			out[fmt.Sprint(x.params["resource"])] = x.code + "/" + fmt.Sprint(x.params["required_version"])
		case compiler.WarningSecretsUnsupported:
			out[fmt.Sprint(x.params["resource_id"])] = x.code
		}
	}
	return out
}

func (w *secretsWorld) eapWiFi(name string, ca uuid.UUID) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec(`INSERT INTO network_wifi_profile (id, organization_id, name, ssid, security, eap)
		VALUES ($1, $2, $3, 'Corp', 'wpa_eap', $4::jsonb)`, id, w.org, name,
		fmt.Sprintf(`{"method":"peap","ca_certificate_id":%q,"domain_suffix_match":"radius.example.org"}`, ca.String()))
	return id
}

func (w *secretsWorld) enableDesktop() {
	w.t.Helper()
	w.exec(`INSERT INTO organization_desktop_policy (organization_id, enabled, idle_lock_minutes) VALUES ($1, true, 5)`, w.org)
	w.t.Cleanup(func() { w.exec("DELETE FROM organization_desktop_policy WHERE organization_id = $1", w.org) })
}

const required = compiler.WarningAgentTooOld + "/0.1.0-alpha.13"

// TestNetworkAgentTooOldWarnings is plan M22 decision 104: an agent older than alpha.13 gets one agent_too_old warning
// for every network entry and the desktop policy it is left without, and none for an entry that names a secret, which
// has secrets_unsupported alone.
func TestNetworkAgentTooOldWarnings(t *testing.T) {

	t.Run("all items", func(t *testing.T) {
		w := newNetworkWorld(t)
		w.enableDesktop()
		sid := uuid.New()
		w.store(sid, 1, "marker-one")
		ca := w.ca("corp-ca", nil)
		psk := w.pskWiFi("office", nil, sid)
		eap := w.eapWiFi("corp", ca)
		plain := w.wireguard("plain", "10.20.0.0/22", nil)
		withKey := w.wireguard("keyed", "10.30.0.0/22", nil)
		w.exec("UPDATE network_wireguard_profile SET preshared_key_secret_id = $2 WHERE id = $1", withKey, sid)
		old, _ := w.keyedDevice("0.1.0-alpha.12")
		current, _ := w.keyedDevice(compiler.SecretsAgent)
		w.mustCompile(statechange.ScopeOrg, w.org)

		if b := w.fetch(old); b.Network != nil || b.Desktop != nil || len(b.Secrets) != 0 {
			t.Fatalf("the older agent got network %+v, desktop %+v, %d secrets", b.Network, b.Desktop, len(b.Secrets))
		}
		want := map[string]string{
			"network:ca_certificate:" + ca.String(): required, wifiRes(eap): required, wireGuardRes(plain): required, "desktop": required,
			wifiRes(psk): compiler.WarningSecretsUnsupported, wireGuardRes(withKey): compiler.WarningSecretsUnsupported,
		}
		if got := w.leftOut(old); !maps.Equal(got, want) {
			t.Fatalf("older agent: %v, want %v", got, want)
		}
		if got := w.leftOut(current); len(got) != 0 {
			t.Fatalf("current agent: %v", got)
		}
	})

	t.Run("one item each", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			add  func(w *secretsWorld) map[string]string
		}{
			{"wireguard without a preshared key", func(w *secretsWorld) map[string]string {
				return map[string]string{wireGuardRes(w.wireguard("plain", "10.20.0.0/22", nil)): required}
			}},
			{"eap wifi with its CA", func(w *secretsWorld) map[string]string {
				ca := w.ca("corp-ca", nil)
				return map[string]string{wifiRes(w.eapWiFi("corp", ca)): required, "network:ca_certificate:" + ca.String(): required}
			}},
			{"ca certificate", func(w *secretsWorld) map[string]string {
				return map[string]string{"network:ca_certificate:" + w.ca("corp-ca", nil).String(): required}
			}},
			{"desktop policy", func(w *secretsWorld) map[string]string {
				w.enableDesktop()
				return map[string]string{"desktop": required}
			}},
			{"profile with a secret", func(w *secretsWorld) map[string]string {
				sid := uuid.New()
				w.store(sid, 1, "marker-two")
				return map[string]string{wifiRes(w.pskWiFi("office", nil, sid)): compiler.WarningSecretsUnsupported}
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := newNetworkWorld(t)
				want := tc.add(w)
				old, _ := w.keyedDevice("0.1.0-alpha.12")
				w.mustCompile(statechange.ScopeOrg, w.org)
				if got := w.leftOut(old); !maps.Equal(got, want) {
					t.Fatalf("got %v, want %v", got, want)
				}
				if got := w.leftOut(w.deviceWithAgent(compiler.SecretsAgent)); len(got) != 0 {
					t.Fatalf("current agent: %v", got)
				}
			})
		}
	})

	t.Run("nothing to leave out", func(t *testing.T) {
		w := newNetworkWorld(t)
		old, _ := w.keyedDevice("0.1.0-alpha.12")
		w.mustCompile(statechange.ScopeOrg, w.org)
		if got := w.leftOut(old); len(got) != 0 {
			t.Fatalf("got %v", got)
		}
	})
}

func (w *secretsWorld) deviceWithAgent(agent string) uuid.UUID {
	w.t.Helper()
	d, _ := w.keyedDevice(agent)
	w.mustCompile(statechange.ScopeOrg, w.org)
	return d
}
