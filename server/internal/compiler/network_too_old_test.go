package compiler_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// leftOut are the agent_too_old and secrets_unsupported warnings of dev, one "resource code" entry per warning, sorted,
// so a duplicate shows up; for agent_too_old the code is followed by the required version after a slash.
func (w *secretsWorld) leftOut(dev uuid.UUID) []string {
	w.t.Helper()
	var out []string
	for _, x := range w.warnings(dev) {
		switch x.code {
		case compiler.WarningAgentTooOld:
			out = append(out, fmt.Sprint(x.params["resource"])+" "+x.code+"/"+fmt.Sprint(x.params["required_version"]))
		case compiler.WarningSecretsUnsupported:
			out = append(out, fmt.Sprint(x.params["resource_id"])+" "+x.code)
		}
	}
	slices.Sort(out)
	return out
}

// warned is the sorted leftOut entries for the resource-to-code pairs in want.
func warned(want map[string]string) []string {
	out := make([]string, 0, len(want))
	for resource, code := range want {
		out = append(out, resource+" "+code)
	}
	slices.Sort(out)
	return out
}

func (w *secretsWorld) eapWiFi(name string, group any, ca uuid.UUID) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec(`INSERT INTO network_wifi_profile (id, organization_id, device_group_id, name, ssid, security, eap)
		VALUES ($1, $2, $3, $4, 'Corp', 'wpa_eap', $5::jsonb)`, id, w.org, group, name,
		fmt.Sprintf(`{"method":"peap","ca_certificate_id":%q,"domain_suffix_match":"radius.example.org"}`, ca.String()))
	return id
}

func (w *secretsWorld) enableDesktop() {
	w.t.Helper()
	w.exec(`INSERT INTO organization_desktop_policy (organization_id, enabled, idle_lock_minutes) VALUES ($1, true, 5)`, w.org)
	w.t.Cleanup(func() { w.exec("DELETE FROM organization_desktop_policy WHERE organization_id = $1", w.org) })
}

const tooOldAlpha13 = compiler.WarningAgentTooOld + "/0.1.0-alpha.13"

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
		eap := w.eapWiFi("corp", nil, ca)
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
			"network:ca_certificate:" + ca.String(): tooOldAlpha13, wifiRes(eap): tooOldAlpha13, wireGuardRes(plain): tooOldAlpha13, "desktop": tooOldAlpha13,
			wifiRes(psk): compiler.WarningSecretsUnsupported, wireGuardRes(withKey): compiler.WarningSecretsUnsupported,
		}
		if got := w.leftOut(old); !slices.Equal(got, warned(want)) {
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
				return map[string]string{wireGuardRes(w.wireguard("plain", "10.20.0.0/22", nil)): tooOldAlpha13}
			}},
			{"eap wifi with its CA", func(w *secretsWorld) map[string]string {
				ca := w.ca("corp-ca", nil)
				return map[string]string{wifiRes(w.eapWiFi("corp", nil, ca)): tooOldAlpha13, "network:ca_certificate:" + ca.String(): tooOldAlpha13}
			}},
			{"ca certificate", func(w *secretsWorld) map[string]string {
				return map[string]string{"network:ca_certificate:" + w.ca("corp-ca", nil).String(): tooOldAlpha13}
			}},
			{"desktop policy", func(w *secretsWorld) map[string]string {
				w.enableDesktop()
				return map[string]string{"desktop": tooOldAlpha13}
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
				if got := w.leftOut(old); !slices.Equal(got, warned(want)) {
					t.Fatalf("got %v, want %v", got, want)
				}
				if got := w.leftOut(w.deviceWithAgent(compiler.SecretsAgent)); len(got) != 0 {
					t.Fatalf("current agent: %v", got)
				}
			})
		}
	})

	// The group's definition shadows the organization's of the same name, which a current agent would not get either.
	t.Run("shadowed wifi profile", func(t *testing.T) {
		w := newNetworkWorld(t)
		ca := w.ca("corp-ca", nil)
		w.eapWiFi("corp", nil, ca)
		winner := w.eapWiFi("corp", w.g1, ca)
		old, _ := w.keyedDevice("0.1.0-alpha.12")
		w.join(old, w.g1)
		w.mustCompile(statechange.ScopeOrg, w.org)
		want := map[string]string{wifiRes(winner): tooOldAlpha13, "network:ca_certificate:" + ca.String(): tooOldAlpha13}
		if got := w.leftOut(old); !slices.Equal(got, warned(want)) {
			t.Fatalf("got %v, want %v", got, warned(want))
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
