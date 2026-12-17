package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/network"
	"github.com/phischl/paddock-mdm/server/internal/domain/software"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the network profile writes (plan M22 decision 26, ADR 0063 decision 5): an organization administrator with
// a fresh step-up; API tokens never complete one. None of them records a change set or enters the change-request
// registry (decisions 30 and 57).
var (
	SpecNetworkProfileCreate = ActionSpec{Code: audit.CodeNetworkProfileCreated, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecNetworkProfileUpdate = ActionSpec{Code: audit.CodeNetworkProfileUpdated, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecNetworkProfileDelete = ActionSpec{Code: audit.CodeNetworkProfileDeleted, AllowedRoles: RolesAdmin, RequiresStepUp: true}
)

// NetworkProfiles are the use cases of the CA certificates, Wi-Fi and WireGuard profiles of an organization (plan M22
// §3.5). Every organization role reads them; a profile names a configuration secret by ID, never by value.
type NetworkProfiles struct {
	runner *ActionRunner
	org    *db.OrgPool
	newID  func() uuid.UUID
}

// NewNetworkProfiles creates the use cases.
func NewNetworkProfiles(runner *ActionRunner, org *db.OrgPool) *NetworkProfiles {
	return &NetworkProfiles{runner: runner, org: org, newID: func() uuid.UUID { return uuid.Must(uuid.NewV7()) }}
}

// CAInput are the fields of a CA certificate; DeviceGroupID nil means every device of the organization.
type CAInput struct {
	Name          string
	DeviceGroupID *uuid.UUID
	PEM           string
}

// WiFiInput are the fields of a Wi-Fi profile.
type WiFiInput struct {
	Name          string
	DeviceGroupID *uuid.UUID
	SSID          string
	Hidden        bool
	Autoconnect   bool
	Security      string
	PSKSecretID   *uuid.UUID
	EAP           *bundle.NetworkEAP
}

// WireGuardInput are the fields of a WireGuard profile. DeviceGroupID and AddressPool never change after creation.
type WireGuardInput struct {
	Name                    string
	DeviceGroupID           *uuid.UUID
	AddressPool             string
	DNS                     []string
	Autoconnect             bool
	PeerPublicKey           string
	PeerEndpoint            string
	PeerAllowedIPs          []string
	PeerPersistentKeepalive int
	PresharedKeySecretID    *uuid.UUID
}

// list runs the count and page queries of one kind for every organization role.
func listNetwork[T any](ctx context.Context, n *NetworkProfiles, what string, count func(*pgstore.Queries) (int64, error),
	page func(*pgstore.Queries) ([]T, error)) (Listed[T], error) {
	var out Listed[T]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := n.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		c, err := count(q)
		if err != nil {
			return fmt.Errorf("count %s: %w", what, err)
		}
		out.Count = int(c)
		if out.Items, err = page(q); err != nil {
			return fmt.Errorf("list %s: %w", what, err)
		}
		return nil
	})
	return out, err
}

// getNetwork reads one profile for every organization role; a missing one and another organization's are not_found.
func getNetwork[T any](ctx context.Context, n *NetworkProfiles, get func(context.Context, *pgstore.Queries) (T, error)) (T, error) {
	var out T
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := n.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = get(ctx, q)
		return notFound(err)
	})
	return out, err
}

// ListCACertificates returns one page of CA certificates; q matches the name.
func (n *NetworkProfiles) ListCACertificates(ctx context.Context, query ManagedQuery) (Listed[pgstore.NetworkCaCertificate], error) {
	group := nullID(query.GroupID)
	return listNetwork(ctx, n, "network CA certificates", func(q *pgstore.Queries) (int64, error) {
		return q.CountNetworkCACertificates(ctx, pgstore.CountNetworkCACertificatesParams{QPattern: query.Page.QPattern,
			DeviceGroupID: group, CountLimit: countLimit})
	}, func(q *pgstore.Queries) ([]pgstore.NetworkCaCertificate, error) {
		return q.ListNetworkCACertificates(ctx, pgstore.ListNetworkCACertificatesParams{QPattern: query.Page.QPattern,
			DeviceGroupID: group, Sort: query.Page.Sort, SkipRows: query.Page.Offset, MaxRows: query.Page.Limit})
	})
}

// GetCACertificate returns one CA certificate.
func (n *NetworkProfiles) GetCACertificate(ctx context.Context, id uuid.UUID) (pgstore.NetworkCaCertificate, error) {
	return getNetwork(ctx, n, func(ctx context.Context, q *pgstore.Queries) (pgstore.NetworkCaCertificate, error) {
		return q.GetNetworkCACertificate(ctx, id)
	})
}

// CreateCACertificate defines a CA certificate (audited: network_profile.created). pem must be exactly one CA
// certificate.
func (n *NetworkProfiles) CreateCACertificate(ctx context.Context, in CAInput) (pgstore.NetworkCaCertificate, error) {
	var out pgstore.NetworkCaCertificate
	id := n.newID()
	err := n.create(ctx, network.KindCACertificate, id, in.Name, func(ctx context.Context, q *pgstore.Queries, org, by uuid.UUID) error {
		ca, err := network.ValidateCA(in.Name, in.PEM)
		if err != nil {
			return invalidProfile(err)
		}
		if err := requireNetworkGroup(ctx, q, in.DeviceGroupID); err != nil {
			return err
		}
		out, err = q.InsertNetworkCACertificate(ctx, pgstore.InsertNetworkCACertificateParams{ID: id, OrganizationID: org,
			DeviceGroupID: nullID(in.DeviceGroupID), Name: in.Name, Pem: in.PEM, FingerprintSha256: ca.Fingerprint,
			NotAfter: ca.NotAfter, UpdatedBy: nullBy(by)})
		return profileNameTaken(err)
	}, in.DeviceGroupID)
	return out, err
}

// UpdateCACertificate replaces the fields of a CA certificate (audited: network_profile.updated).
func (n *NetworkProfiles) UpdateCACertificate(ctx context.Context, id uuid.UUID, in CAInput) (pgstore.NetworkCaCertificate, error) {
	var out pgstore.NetworkCaCertificate
	err := n.change(ctx, SpecNetworkProfileUpdate, network.KindCACertificate, id, func(ctx context.Context, q *pgstore.Queries, rec Recorder, by uuid.UUID) error {
		old, err := q.GetNetworkCACertificateForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		recordProfile(rec, network.KindCACertificate, id, old.Name)
		ca, err := network.ValidateCA(in.Name, in.PEM)
		if err != nil {
			return invalidProfile(err)
		}
		if err := requireNetworkGroup(ctx, q, in.DeviceGroupID); err != nil {
			return err
		}
		out, err = q.UpdateNetworkCACertificate(ctx, pgstore.UpdateNetworkCACertificateParams{ID: id,
			DeviceGroupID: nullID(in.DeviceGroupID), Name: in.Name, Pem: in.PEM, FingerprintSha256: ca.Fingerprint,
			NotAfter: ca.NotAfter, UpdatedBy: nullBy(by)})
		if err = profileNameTaken(err); err != nil {
			return err
		}
		recordProfile(rec, network.KindCACertificate, id, out.Name)
		stateChangedFor(rec, old.OrganizationID, old.DeviceGroupID)
		stateChangedFor(rec, out.OrganizationID, out.DeviceGroupID)
		return nil
	})
	return out, err
}

// DeleteCACertificate deletes a CA certificate (audited: network_profile.deleted); one a Wi-Fi profile names is in_use.
func (n *NetworkProfiles) DeleteCACertificate(ctx context.Context, id uuid.UUID) error {
	return n.change(ctx, SpecNetworkProfileDelete, network.KindCACertificate, id, func(ctx context.Context, q *pgstore.Queries, rec Recorder, _ uuid.UUID) error {
		old, err := q.GetNetworkCACertificateForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		recordProfile(rec, network.KindCACertificate, id, old.Name)
		// The row lock keeps a Wi-Fi write from naming the CA between the count and the delete (requireCA locks too).
		used, err := q.CountWiFiProfilesUsingCA(ctx, id.String())
		if err != nil {
			return err
		}
		if used > 0 {
			return problem.InUse.WithDetail("a Wi-Fi profile uses this CA certificate; change or delete the profile first")
		}
		if err := caPublished(ctx, q, old.Name, id); err != nil {
			return err
		}
		if _, err := q.DeleteNetworkCACertificate(ctx, id); err != nil {
			return err
		}
		stateChangedFor(rec, old.OrganizationID, old.DeviceGroupID)
		return nil
	})
}

// ListWiFiProfiles returns one page of Wi-Fi profiles; q matches the name and the SSID.
func (n *NetworkProfiles) ListWiFiProfiles(ctx context.Context, query ManagedQuery) (Listed[pgstore.NetworkWifiProfile], error) {
	group := nullID(query.GroupID)
	return listNetwork(ctx, n, "Wi-Fi profiles", func(q *pgstore.Queries) (int64, error) {
		return q.CountNetworkWiFiProfiles(ctx, pgstore.CountNetworkWiFiProfilesParams{QPattern: query.Page.QPattern,
			DeviceGroupID: group, CountLimit: countLimit})
	}, func(q *pgstore.Queries) ([]pgstore.NetworkWifiProfile, error) {
		return q.ListNetworkWiFiProfiles(ctx, pgstore.ListNetworkWiFiProfilesParams{QPattern: query.Page.QPattern,
			DeviceGroupID: group, Sort: query.Page.Sort, SkipRows: query.Page.Offset, MaxRows: query.Page.Limit})
	})
}

// GetWiFiProfile returns one Wi-Fi profile.
func (n *NetworkProfiles) GetWiFiProfile(ctx context.Context, id uuid.UUID) (pgstore.NetworkWifiProfile, error) {
	return getNetwork(ctx, n, func(ctx context.Context, q *pgstore.Queries) (pgstore.NetworkWifiProfile, error) {
		return q.GetNetworkWiFiProfile(ctx, id)
	})
}

// CreateWiFiProfile defines a Wi-Fi profile (audited: network_profile.created).
func (n *NetworkProfiles) CreateWiFiProfile(ctx context.Context, in WiFiInput) (pgstore.NetworkWifiProfile, error) {
	var out pgstore.NetworkWifiProfile
	id := n.newID()
	err := n.create(ctx, network.KindWiFi, id, in.Name, func(ctx context.Context, q *pgstore.Queries, org, by uuid.UUID) error {
		eap, err := checkWiFi(ctx, q, in)
		if err != nil {
			return err
		}
		if err := requireNameFree(ctx, q, network.KindWiFi, in.Name); err != nil {
			return err
		}
		out, err = q.InsertNetworkWiFiProfile(ctx, pgstore.InsertNetworkWiFiProfileParams{ID: id, OrganizationID: org,
			DeviceGroupID: nullID(in.DeviceGroupID), Name: in.Name, Ssid: in.SSID, Hidden: in.Hidden,
			Autoconnect: in.Autoconnect, Security: in.Security, PskSecretID: nullID(in.PSKSecretID), Eap: eap,
			UpdatedBy: nullBy(by)})
		return profileNameTaken(err)
	}, in.DeviceGroupID)
	return out, err
}

// UpdateWiFiProfile replaces the fields of a Wi-Fi profile (audited: network_profile.updated).
func (n *NetworkProfiles) UpdateWiFiProfile(ctx context.Context, id uuid.UUID, in WiFiInput) (pgstore.NetworkWifiProfile, error) {
	var out pgstore.NetworkWifiProfile
	err := n.change(ctx, SpecNetworkProfileUpdate, network.KindWiFi, id, func(ctx context.Context, q *pgstore.Queries, rec Recorder, by uuid.UUID) error {
		old, err := q.GetNetworkWiFiProfileForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		recordProfile(rec, network.KindWiFi, id, old.Name)
		eap, err := checkWiFi(ctx, q, in)
		if err != nil {
			return err
		}
		if err := requireNameFree(ctx, q, network.KindWiFi, in.Name); err != nil {
			return err
		}
		out, err = q.UpdateNetworkWiFiProfile(ctx, pgstore.UpdateNetworkWiFiProfileParams{ID: id,
			DeviceGroupID: nullID(in.DeviceGroupID), Name: in.Name, Ssid: in.SSID, Hidden: in.Hidden,
			Autoconnect: in.Autoconnect, Security: in.Security, PskSecretID: nullID(in.PSKSecretID), Eap: eap,
			UpdatedBy: nullBy(by)})
		if err = profileNameTaken(err); err != nil {
			return err
		}
		recordProfile(rec, network.KindWiFi, id, out.Name)
		stateChangedFor(rec, old.OrganizationID, old.DeviceGroupID)
		stateChangedFor(rec, out.OrganizationID, out.DeviceGroupID)
		return nil
	})
	return out, err
}

// DeleteWiFiProfile deletes a Wi-Fi profile (audited: network_profile.deleted).
func (n *NetworkProfiles) DeleteWiFiProfile(ctx context.Context, id uuid.UUID) error {
	return n.change(ctx, SpecNetworkProfileDelete, network.KindWiFi, id, func(ctx context.Context, q *pgstore.Queries, rec Recorder, _ uuid.UUID) error {
		old, err := q.GetNetworkWiFiProfileForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		recordProfile(rec, network.KindWiFi, id, old.Name)
		if _, err := q.DeleteNetworkWiFiProfile(ctx, id); err != nil {
			return err
		}
		stateChangedFor(rec, old.OrganizationID, old.DeviceGroupID)
		return nil
	})
}

// ListWireGuardProfiles returns one page of WireGuard profiles; q matches the name.
func (n *NetworkProfiles) ListWireGuardProfiles(ctx context.Context, query ManagedQuery) (Listed[pgstore.NetworkWireguardProfile], error) {
	group := nullID(query.GroupID)
	return listNetwork(ctx, n, "WireGuard profiles", func(q *pgstore.Queries) (int64, error) {
		return q.CountNetworkWireGuardProfiles(ctx, pgstore.CountNetworkWireGuardProfilesParams{QPattern: query.Page.QPattern,
			DeviceGroupID: group, CountLimit: countLimit})
	}, func(q *pgstore.Queries) ([]pgstore.NetworkWireguardProfile, error) {
		return q.ListNetworkWireGuardProfiles(ctx, pgstore.ListNetworkWireGuardProfilesParams{QPattern: query.Page.QPattern,
			DeviceGroupID: group, Sort: query.Page.Sort, SkipRows: query.Page.Offset, MaxRows: query.Page.Limit})
	})
}

// GetWireGuardProfile returns one WireGuard profile.
func (n *NetworkProfiles) GetWireGuardProfile(ctx context.Context, id uuid.UUID) (pgstore.NetworkWireguardProfile, error) {
	return getNetwork(ctx, n, func(ctx context.Context, q *pgstore.Queries) (pgstore.NetworkWireguardProfile, error) {
		return q.GetNetworkWireGuardProfile(ctx, id)
	})
}

// CreateWireGuardProfile defines a WireGuard profile (audited: network_profile.created). Its name is unique in the
// organization: a device receives every WireGuard profile whose audience contains it (decision 25).
func (n *NetworkProfiles) CreateWireGuardProfile(ctx context.Context, in WireGuardInput) (pgstore.NetworkWireguardProfile, error) {
	var out pgstore.NetworkWireguardProfile
	id := n.newID()
	err := n.create(ctx, network.KindWireGuard, id, in.Name, func(ctx context.Context, q *pgstore.Queries, org, by uuid.UUID) error {
		pool, err := checkWireGuard(ctx, q, in)
		if err != nil {
			return err
		}
		if err := requireNetworkGroup(ctx, q, in.DeviceGroupID); err != nil {
			return err
		}
		if err := requireNameFree(ctx, q, network.KindWireGuard, in.Name); err != nil {
			return err
		}
		if err := requireInterfaceFree(ctx, q, id); err != nil {
			return err
		}
		out, err = q.InsertNetworkWireGuardProfile(ctx, pgstore.InsertNetworkWireGuardProfileParams{ID: id,
			OrganizationID: org, DeviceGroupID: nullID(in.DeviceGroupID), Name: in.Name, AddressPool: pool,
			Dns: nonNil(in.DNS), Autoconnect: in.Autoconnect, PeerPublicKey: in.PeerPublicKey, PeerEndpoint: in.PeerEndpoint,
			PeerAllowedIps: nonNil(in.PeerAllowedIPs), PeerPersistentKeepalive: int32(in.PeerPersistentKeepalive), //nolint:gosec // bounded 0..600 by validation
			PresharedKeySecretID: nullID(in.PresharedKeySecretID), UpdatedBy: nullBy(by)})
		return profileNameTaken(err)
	}, in.DeviceGroupID)
	return out, err
}

// UpdateWireGuardProfile replaces the fields of a WireGuard profile (audited: network_profile.updated). A different
// device group or address pool is invalid_request: the peers' addresses and audience depend on both (decision 25).
func (n *NetworkProfiles) UpdateWireGuardProfile(ctx context.Context, id uuid.UUID, in WireGuardInput) (pgstore.NetworkWireguardProfile, error) {
	var out pgstore.NetworkWireguardProfile
	err := n.change(ctx, SpecNetworkProfileUpdate, network.KindWireGuard, id, func(ctx context.Context, q *pgstore.Queries, rec Recorder, by uuid.UUID) error {
		old, err := q.GetNetworkWireGuardProfileForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		recordProfile(rec, network.KindWireGuard, id, old.Name)
		if nullID(in.DeviceGroupID) != old.DeviceGroupID {
			return problem.InvalidRequestUnprocessed.WithDetail("device_group_id of a WireGuard profile cannot change after creation")
		}
		if pool, err := netip.ParsePrefix(in.AddressPool); err == nil && pool != old.AddressPool {
			return problem.InvalidRequestUnprocessed.WithDetail("address_pool of a WireGuard profile cannot change after creation")
		}
		if _, err := checkWireGuard(ctx, q, in); err != nil {
			return err
		}
		if err := requireNameFree(ctx, q, network.KindWireGuard, in.Name); err != nil {
			return err
		}
		out, err = q.UpdateNetworkWireGuardProfile(ctx, pgstore.UpdateNetworkWireGuardProfileParams{ID: id, Name: in.Name,
			Dns: nonNil(in.DNS), Autoconnect: in.Autoconnect, PeerPublicKey: in.PeerPublicKey, PeerEndpoint: in.PeerEndpoint,
			PeerAllowedIps: nonNil(in.PeerAllowedIPs), PeerPersistentKeepalive: int32(in.PeerPersistentKeepalive), //nolint:gosec // bounded 0..600 by validation
			PresharedKeySecretID: nullID(in.PresharedKeySecretID), UpdatedBy: nullBy(by)})
		if err = profileNameTaken(err); err != nil {
			return err
		}
		recordProfile(rec, network.KindWireGuard, id, out.Name)
		stateChangedFor(rec, out.OrganizationID, out.DeviceGroupID)
		return nil
	})
	return out, err
}

// DeleteWireGuardProfile deletes a WireGuard profile and its peer rows (audited: network_profile.deleted with the
// number of peers, decision 56).
func (n *NetworkProfiles) DeleteWireGuardProfile(ctx context.Context, id uuid.UUID) error {
	return n.change(ctx, SpecNetworkProfileDelete, network.KindWireGuard, id, func(ctx context.Context, q *pgstore.Queries, rec Recorder, _ uuid.UUID) error {
		old, err := q.GetNetworkWireGuardProfileForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		recordProfile(rec, network.KindWireGuard, id, old.Name)
		peers, err := q.CountWireGuardPeersOfProfile(ctx, id)
		if err != nil {
			return err
		}
		rec.SetParam("peers", peers)
		if _, err := q.DeleteNetworkWireGuardProfile(ctx, id); err != nil {
			return err
		}
		stateChangedFor(rec, old.OrganizationID, old.DeviceGroupID)
		return nil
	})
}

// create runs the creation of a profile of kind through the ActionRunner and queues the recompile of its scope.
func (n *NetworkProfiles) create(ctx context.Context, kind string, id uuid.UUID, name string,
	fn func(ctx context.Context, q *pgstore.Queries, org, by uuid.UUID) error, group *uuid.UUID) error {
	spec := SpecNetworkProfileCreate
	spec.Target = &audit.Target{Type: "network_profile", ID: id.String(), Display: profileName(name)}
	spec.Params = map[string]any{"kind": kind, "name": profileName(name)}
	return n.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		org, err := orgOf(ctx)
		if err != nil {
			return err
		}
		p, _ := principal.From(ctx)
		if err := fn(ctx, q, org, p.ID); err != nil {
			return err
		}
		stateChangedFor(rec, org, nullID(group))
		return nil
	})
}

// change runs an update or delete of the profile id of kind through the ActionRunner; fn records the stored name.
func (n *NetworkProfiles) change(ctx context.Context, spec ActionSpec, kind string, id uuid.UUID,
	fn func(ctx context.Context, q *pgstore.Queries, rec Recorder, by uuid.UUID) error) error {
	spec.Target = &audit.Target{Type: "network_profile", ID: id.String()}
	spec.Params = map[string]any{"kind": kind}
	return n.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		p, _ := principal.From(ctx)
		return fn(ctx, q, rec, p.ID)
	})
}

func recordProfile(rec Recorder, kind string, id uuid.UUID, name string) {
	rec.SetTarget(audit.Target{Type: "network_profile", ID: id.String(), Display: name})
	rec.SetParam("kind", kind)
	rec.SetParam("name", name)
}

// profileName bounds a requested name for the audit record; a valid name is at most 63 characters.
func profileName(name string) string { return software.DisplayParam(name, 64) }

// checkWiFi validates a Wi-Fi profile and its references in the organization and returns its EAP settings as stored.
func checkWiFi(ctx context.Context, q *pgstore.Queries, in WiFiInput) (json.RawMessage, error) {
	if err := network.ValidateWiFi(network.WiFi{Name: in.Name, SSID: in.SSID, Security: in.Security,
		PSKSecretID: in.PSKSecretID, EAP: in.EAP}); err != nil {
		return nil, invalidProfile(err)
	}
	if err := requireNetworkGroup(ctx, q, in.DeviceGroupID); err != nil {
		return nil, err
	}
	if err := requireSecret(ctx, q, "psk_secret_id", in.PSKSecretID); err != nil {
		return nil, err
	}
	if in.EAP == nil {
		return nil, nil
	}
	eap := *in.EAP
	ca := uuid.MustParse(eap.CACertificateID)
	eap.CACertificateID = ca.String()
	if _, err := q.GetNetworkCACertificateForUpdate(ctx, ca); err != nil {
		if db.IsNoRows(err) {
			return nil, problem.InvalidRequestUnprocessed.WithDetail("eap.ca_certificate_id names no CA certificate of the organization")
		}
		return nil, err
	}
	raw, err := json.Marshal(eap)
	if err != nil {
		return nil, fmt.Errorf("encode eap settings: %w", err)
	}
	return raw, nil
}

// checkWireGuard validates a WireGuard profile and its preshared key reference and returns its address pool.
func checkWireGuard(ctx context.Context, q *pgstore.Queries, in WireGuardInput) (netip.Prefix, error) {
	pool, err := network.ValidateWireGuard(network.WireGuard{Name: in.Name, AddressPool: in.AddressPool, DNS: in.DNS,
		Autoconnect: in.Autoconnect, Peer: bundle.NetworkWireGuardPeer{PublicKey: in.PeerPublicKey, Endpoint: in.PeerEndpoint,
			AllowedIPs: in.PeerAllowedIPs, PersistentKeepalive: in.PeerPersistentKeepalive}})
	if err != nil {
		return netip.Prefix{}, invalidProfile(err)
	}
	return pool, requireSecret(ctx, q, "preshared_key_secret_id", in.PresharedKeySecretID)
}

// requireNetworkGroup refuses a device group the organization does not have.
func requireNetworkGroup(ctx context.Context, q *pgstore.Queries, id *uuid.UUID) error {
	if id == nil {
		return nil
	}
	if _, err := q.GetDeviceGroup(ctx, *id); err != nil {
		if db.IsNoRows(err) {
			return problem.InvalidRequestUnprocessed.WithDetail("device_group_id names no device group of the organization")
		}
		return err
	}
	return nil
}

// requireSecret refuses a configuration secret the organization does not have. The foreign key alone would accept
// another organization's secret: it is checked without row-level security.
func requireSecret(ctx context.Context, q *pgstore.Queries, field string, id *uuid.UUID) error {
	if id == nil {
		return nil
	}
	if _, err := q.GetConfigSecret(ctx, *id); err != nil {
		if db.IsNoRows(err) {
			return problem.InvalidRequestUnprocessed.WithDetail(field + " names no configuration secret of the organization")
		}
		return err
	}
	return nil
}

func invalidProfile(err error) error {
	return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
}

func profileNameTaken(err error) error {
	if db.IsUniqueViolation(err, "") {
		return problem.NameTaken.WithDetail("a network profile of this kind with this name exists in the same scope")
	}
	return err
}

// requireNameFree takes the lock on the name and refuses it with 409 name_taken when a profile of the other kind
// uses it (plan M22 decision 95): both kinds write the connection paddock-<name>. Within a kind the unique index
// decides, so an organization-wide and a device-group Wi-Fi profile of one name stay possible.
func requireNameFree(ctx context.Context, q *pgstore.Queries, kind, name string) error {
	if err := q.LockNetworkProfileName(ctx, name); err != nil {
		return fmt.Errorf("lock network profile name: %w", err)
	}
	other, exists := "a WireGuard", q.NetworkWireGuardProfileNameExists
	if kind == network.KindWireGuard {
		other, exists = "a Wi-Fi", q.NetworkWiFiProfileNameExists
	}
	taken, err := exists(ctx, name)
	if err != nil {
		return fmt.Errorf("check network profile name: %w", err)
	}
	if taken {
		return problem.NameTaken.WithDetail(other + " profile with this name exists; Wi-Fi and WireGuard profiles share their names")
	}
	return nil
}

// requireInterfaceFree refuses a new WireGuard profile whose interface name equals that of another profile of the
// organization (plan M22 decision 94); the repeated request draws a new ID.
func requireInterfaceFree(ctx context.Context, q *pgstore.Queries, id uuid.UUID) error {
	profiles, err := q.ListNetworkWireGuardProfileNames(ctx)
	if err != nil {
		return fmt.Errorf("list WireGuard profile names: %w", err)
	}
	want := bundle.WireGuardInterfaceName(id.String())
	for _, p := range profiles {
		if bundle.WireGuardInterfaceName(p.ID.String()) == want {
			return problem.Conflict.WithDetail(fmt.Sprintf("the new profile's interface name collides with WireGuard profile %q; send the request again", p.Name))
		}
	}
	return nil
}

func nullBy(id uuid.UUID) uuid.NullUUID { return uuid.NullUUID{UUID: id, Valid: id != uuid.Nil} }

// caPublished returns the 409 in_use of deleting a CA certificate that published bundles still carry with a Wi-Fi
// profile kept in its earlier version (plan M22 decision 89), nil when none does. Like secretPublished it counts the
// devices, names the first and says how to list and free them.
func caPublished(ctx context.Context, q *pgstore.Queries, name string, id uuid.UUID) error {
	count, err := q.CountDevicesPublishingCA(ctx, id.String())
	if err != nil {
		return fmt.Errorf("count devices publishing CA certificate %s: %w", id, err)
	}
	if count == 0 {
		return nil
	}
	rows, err := q.ListDevicesPublishingCA(ctx, pgstore.ListDevicesPublishingCAParams{CaCertificateID: id.String(), MaxRows: maxNamedPublishers})
	if err != nil {
		return fmt.Errorf("list devices publishing CA certificate %s: %w", id, err)
	}
	named := make([]string, 0, len(rows))
	for _, r := range rows {
		named = append(named, r.Hostname)
	}
	list := strings.Join(named, ", ")
	if more := int(count) - len(named); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return problem.InUse.WithDetail(fmt.Sprintf("CA certificate %q is still in the published configuration of %d devices "+
		"(%s); list them with GET /api/v1/devices?ca_certificate_id=%s. A device carries the CA certificate while its "+
		"bundle still names it, either with the current Wi-Fi profile or because the profile stays in its earlier version "+
		"while the current one cannot be sealed for it (compile warning secrets_carried): fix those devices (their "+
		"encryption key or agent), or remove the profile or take the devices out of its audience. Once they were "+
		"compiled without the CA certificate it can be deleted. Retired devices do not count", name, count, list, id))
}
