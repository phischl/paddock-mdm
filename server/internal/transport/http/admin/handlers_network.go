package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// List definitions of the network profile collections (plan M22 decision 26).
var (
	networkCAList        = listing.Spec{Sort: []string{"name", "not_after", "updated_at"}, DefaultSort: "name"}
	networkWiFiList      = listing.Spec{Sort: []string{"name", "ssid", "updated_at"}, DefaultSort: "name"}
	networkWireGuardList = listing.Spec{Sort: []string{"name", "updated_at"}, DefaultSort: "name"}
)

// networkBodies are the write operations of the network profiles with the body each decodes. The generated handler
// ignores unknown fields; for these bodies an unknown field is refused, so a field the contract does not have (an EAP
// identity or password, for example) is never silently dropped (plan M22 decision 27).
var networkBodies = map[string]func() any{
	"POST /api/v1/network/ca-certificates":        func() any { return &adminapi.NetworkCACertificateWrite{} },
	"PUT /api/v1/network/ca-certificates/{id}":    func() any { return &adminapi.NetworkCACertificateWrite{} },
	"POST /api/v1/network/wifi-profiles":          func() any { return &adminapi.NetworkWiFiProfileWrite{} },
	"PUT /api/v1/network/wifi-profiles/{id}":      func() any { return &adminapi.NetworkWiFiProfileWrite{} },
	"POST /api/v1/network/wireguard-profiles":     func() any { return &adminapi.NetworkWireGuardProfileWrite{} },
	"PUT /api/v1/network/wireguard-profiles/{id}": func() any { return &adminapi.NetworkWireGuardProfileWrite{} },
}

// refuseUnknownNetworkFields answers 422 invalid_request for a network profile body with a field the contract does
// not have, and 400 for a body that cannot be read; every other body passes unchanged, and a body that is not valid
// JSON is left to the generated handler. Both answers go through rejected, so each is audited exactly once and the
// runner's role and step-up checks come first: an org_operator gets 403 forbidden before the body is looked at.
func (s *server) refuseUnknownNetworkFields(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, ok := networkBodies[r.Pattern]
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			s.rejected(w, r, problem.InvalidRequest.WithDetail("body cannot be read"))
			return
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(target()); err != nil && strings.HasPrefix(err.Error(), "json: unknown field") {
			s.rejected(w, r, problem.InvalidRequestUnprocessed.WithDetail("body: "+strings.TrimPrefix(err.Error(), "json: ")))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		next.ServeHTTP(w, r)
	})
}

// ListNetworkCACertificates answers a page of CA certificates.
func (h *handlers) ListNetworkCACertificates(ctx context.Context, req adminapi.ListNetworkCACertificatesRequestObject) (adminapi.ListNetworkCACertificatesResponseObject, error) {
	params, err := listing.Parse(networkCAList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.network.ListCACertificates(ctx, app.ManagedQuery{Page: params.ListPage(), GroupID: req.Params.DeviceGroupId})
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.NetworkCACertificate, len(res.Items))
	for i, c := range res.Items {
		items[i] = toNetworkCA(c)
	}
	return adminapi.ListNetworkCACertificates200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

// CreateNetworkCACertificate defines a CA certificate (org_admin with a step-up).
func (h *handlers) CreateNetworkCACertificate(ctx context.Context, req adminapi.CreateNetworkCACertificateRequestObject) (adminapi.CreateNetworkCACertificateResponseObject, error) {
	c, err := h.network.CreateCACertificate(ctx, caInput(*req.Body))
	if err != nil {
		return nil, err
	}
	loc := "/api/v1/network/ca-certificates/" + c.ID.String()
	return adminapi.CreateNetworkCACertificate201JSONResponse{Body: toNetworkCA(c),
		Headers: adminapi.CreateNetworkCACertificate201ResponseHeaders{Location: &loc}}, nil
}

// GetNetworkCACertificate answers one CA certificate.
func (h *handlers) GetNetworkCACertificate(ctx context.Context, req adminapi.GetNetworkCACertificateRequestObject) (adminapi.GetNetworkCACertificateResponseObject, error) {
	c, err := h.network.GetCACertificate(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetNetworkCACertificate200JSONResponse(toNetworkCA(c)), nil
}

// UpdateNetworkCACertificate replaces a CA certificate (org_admin with a step-up).
func (h *handlers) UpdateNetworkCACertificate(ctx context.Context, req adminapi.UpdateNetworkCACertificateRequestObject) (adminapi.UpdateNetworkCACertificateResponseObject, error) {
	c, err := h.network.UpdateCACertificate(ctx, req.Id, caInput(*req.Body))
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateNetworkCACertificate200JSONResponse(toNetworkCA(c)), nil
}

// DeleteNetworkCACertificate deletes a CA certificate (org_admin with a step-up).
func (h *handlers) DeleteNetworkCACertificate(ctx context.Context, req adminapi.DeleteNetworkCACertificateRequestObject) (adminapi.DeleteNetworkCACertificateResponseObject, error) {
	if err := h.network.DeleteCACertificate(ctx, req.Id); err != nil {
		return nil, err
	}
	return adminapi.DeleteNetworkCACertificate204Response{}, nil
}

// ListNetworkWiFiProfiles answers a page of Wi-Fi profiles.
func (h *handlers) ListNetworkWiFiProfiles(ctx context.Context, req adminapi.ListNetworkWiFiProfilesRequestObject) (adminapi.ListNetworkWiFiProfilesResponseObject, error) {
	params, err := listing.Parse(networkWiFiList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.network.ListWiFiProfiles(ctx, app.ManagedQuery{Page: params.ListPage(), GroupID: req.Params.DeviceGroupId})
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.NetworkWiFiProfile, len(res.Items))
	for i, p := range res.Items {
		if items[i], err = toNetworkWiFi(p); err != nil {
			return nil, err
		}
	}
	return adminapi.ListNetworkWiFiProfiles200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

// CreateNetworkWiFiProfile defines a Wi-Fi profile (org_admin with a step-up).
func (h *handlers) CreateNetworkWiFiProfile(ctx context.Context, req adminapi.CreateNetworkWiFiProfileRequestObject) (adminapi.CreateNetworkWiFiProfileResponseObject, error) {
	p, err := h.network.CreateWiFiProfile(ctx, wifiInput(*req.Body))
	if err != nil {
		return nil, err
	}
	out, err := toNetworkWiFi(p)
	if err != nil {
		return nil, err
	}
	loc := "/api/v1/network/wifi-profiles/" + p.ID.String()
	return adminapi.CreateNetworkWiFiProfile201JSONResponse{Body: out,
		Headers: adminapi.CreateNetworkWiFiProfile201ResponseHeaders{Location: &loc}}, nil
}

// GetNetworkWiFiProfile answers one Wi-Fi profile.
func (h *handlers) GetNetworkWiFiProfile(ctx context.Context, req adminapi.GetNetworkWiFiProfileRequestObject) (adminapi.GetNetworkWiFiProfileResponseObject, error) {
	p, err := h.network.GetWiFiProfile(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	out, err := toNetworkWiFi(p)
	if err != nil {
		return nil, err
	}
	return adminapi.GetNetworkWiFiProfile200JSONResponse(out), nil
}

// UpdateNetworkWiFiProfile replaces a Wi-Fi profile (org_admin with a step-up).
func (h *handlers) UpdateNetworkWiFiProfile(ctx context.Context, req adminapi.UpdateNetworkWiFiProfileRequestObject) (adminapi.UpdateNetworkWiFiProfileResponseObject, error) {
	p, err := h.network.UpdateWiFiProfile(ctx, req.Id, wifiInput(*req.Body))
	if err != nil {
		return nil, err
	}
	out, err := toNetworkWiFi(p)
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateNetworkWiFiProfile200JSONResponse(out), nil
}

// DeleteNetworkWiFiProfile deletes a Wi-Fi profile (org_admin with a step-up).
func (h *handlers) DeleteNetworkWiFiProfile(ctx context.Context, req adminapi.DeleteNetworkWiFiProfileRequestObject) (adminapi.DeleteNetworkWiFiProfileResponseObject, error) {
	if err := h.network.DeleteWiFiProfile(ctx, req.Id); err != nil {
		return nil, err
	}
	return adminapi.DeleteNetworkWiFiProfile204Response{}, nil
}

// ListNetworkWireGuardProfiles answers a page of WireGuard profiles.
func (h *handlers) ListNetworkWireGuardProfiles(ctx context.Context, req adminapi.ListNetworkWireGuardProfilesRequestObject) (adminapi.ListNetworkWireGuardProfilesResponseObject, error) {
	params, err := listing.Parse(networkWireGuardList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.network.ListWireGuardProfiles(ctx, app.ManagedQuery{Page: params.ListPage(), GroupID: req.Params.DeviceGroupId})
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.NetworkWireGuardProfile, len(res.Items))
	for i, p := range res.Items {
		items[i] = toNetworkWireGuard(p)
	}
	return adminapi.ListNetworkWireGuardProfiles200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

// CreateNetworkWireGuardProfile defines a WireGuard profile (org_admin with a step-up).
func (h *handlers) CreateNetworkWireGuardProfile(ctx context.Context, req adminapi.CreateNetworkWireGuardProfileRequestObject) (adminapi.CreateNetworkWireGuardProfileResponseObject, error) {
	p, err := h.network.CreateWireGuardProfile(ctx, wireGuardInput(*req.Body))
	if err != nil {
		return nil, err
	}
	loc := "/api/v1/network/wireguard-profiles/" + p.ID.String()
	return adminapi.CreateNetworkWireGuardProfile201JSONResponse{Body: toNetworkWireGuard(p),
		Headers: adminapi.CreateNetworkWireGuardProfile201ResponseHeaders{Location: &loc}}, nil
}

// GetNetworkWireGuardProfile answers one WireGuard profile with the state of its list for the gateway (decision 53).
func (h *handlers) GetNetworkWireGuardProfile(ctx context.Context, req adminapi.GetNetworkWireGuardProfileRequestObject) (adminapi.GetNetworkWireGuardProfileResponseObject, error) {
	d, err := h.networkPeers.GetWireGuardDetail(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	out := toNetworkWireGuard(d.Profile)
	current := d.GatewayCurrent()
	out.PeersEtag, out.ExportedEtag, out.ExportedAt, out.GatewayCurrent = &d.PeersETag, d.Profile.ExportedEtag, utcPtr(d.Profile.ExportedAt), &current
	return adminapi.GetNetworkWireGuardProfile200JSONResponse(out), nil
}

// UpdateNetworkWireGuardProfile replaces a WireGuard profile (org_admin with a step-up).
func (h *handlers) UpdateNetworkWireGuardProfile(ctx context.Context, req adminapi.UpdateNetworkWireGuardProfileRequestObject) (adminapi.UpdateNetworkWireGuardProfileResponseObject, error) {
	p, err := h.network.UpdateWireGuardProfile(ctx, req.Id, wireGuardInput(*req.Body))
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateNetworkWireGuardProfile200JSONResponse(toNetworkWireGuard(p)), nil
}

// DeleteNetworkWireGuardProfile deletes a WireGuard profile and its peers (org_admin with a step-up).
func (h *handlers) DeleteNetworkWireGuardProfile(ctx context.Context, req adminapi.DeleteNetworkWireGuardProfileRequestObject) (adminapi.DeleteNetworkWireGuardProfileResponseObject, error) {
	if err := h.network.DeleteWireGuardProfile(ctx, req.Id); err != nil {
		return nil, err
	}
	return adminapi.DeleteNetworkWireGuardProfile204Response{}, nil
}

func caInput(b adminapi.NetworkCACertificateWrite) app.CAInput {
	return app.CAInput{Name: b.Name, DeviceGroupID: b.DeviceGroupId, PEM: b.Pem}
}

func wifiInput(b adminapi.NetworkWiFiProfileWrite) app.WiFiInput {
	in := app.WiFiInput{Name: b.Name, DeviceGroupID: b.DeviceGroupId, SSID: b.Ssid, Hidden: deref(b.Hidden, false),
		Autoconnect: deref(b.Autoconnect, true), Security: string(b.Security), PSKSecretID: b.PskSecretId}
	if b.Eap != nil {
		in.EAP = &bundle.NetworkEAP{Method: string(b.Eap.Method), CACertificateID: b.Eap.CaCertificateId.String(),
			DomainSuffixMatch: b.Eap.DomainSuffixMatch, AnonymousIdentity: deref(b.Eap.AnonymousIdentity, "")}
	}
	return in
}

func wireGuardInput(b adminapi.NetworkWireGuardProfileWrite) app.WireGuardInput {
	return app.WireGuardInput{Name: b.Name, DeviceGroupID: b.DeviceGroupId, AddressPool: b.AddressPool,
		DNS: deref(b.Dns, nil), Autoconnect: deref(b.Autoconnect, false), PeerPublicKey: b.Peer.PublicKey,
		PeerEndpoint: b.Peer.Endpoint, PeerAllowedIPs: b.Peer.AllowedIps,
		PeerPersistentKeepalive: deref(b.Peer.PersistentKeepalive, 0), PresharedKeySecretID: b.Peer.PresharedKeySecretId}
}

func toNetworkCA(c pgstore.NetworkCaCertificate) adminapi.NetworkCACertificate {
	return adminapi.NetworkCACertificate{Id: c.ID, Name: c.Name, DeviceGroupId: idPtr(c.DeviceGroupID), Pem: c.Pem,
		FingerprintSha256: c.FingerprintSha256, NotAfter: c.NotAfter.UTC(), UpdatedAt: c.UpdatedAt.UTC()}
}

func toNetworkWiFi(p pgstore.NetworkWifiProfile) (adminapi.NetworkWiFiProfile, error) {
	out := adminapi.NetworkWiFiProfile{Id: p.ID, Name: p.Name, DeviceGroupId: idPtr(p.DeviceGroupID), Ssid: p.Ssid,
		Hidden: p.Hidden, Autoconnect: p.Autoconnect, Security: adminapi.NetworkWiFiProfileSecurity(p.Security),
		PskSecretId: idPtr(p.PskSecretID), UpdatedAt: p.UpdatedAt.UTC()}
	if len(p.Eap) > 0 && string(p.Eap) != "null" {
		var eap bundle.NetworkEAP
		if err := json.Unmarshal(p.Eap, &eap); err != nil {
			return out, err
		}
		ca, err := uuid.Parse(eap.CACertificateID)
		if err != nil {
			return out, err
		}
		out.Eap = &adminapi.NetworkEAP{Method: adminapi.NetworkEAPMethod(eap.Method), CaCertificateId: ca,
			DomainSuffixMatch: eap.DomainSuffixMatch}
		if eap.AnonymousIdentity != "" {
			out.Eap.AnonymousIdentity = &eap.AnonymousIdentity
		}
	}
	return out, nil
}

func toNetworkWireGuard(p pgstore.NetworkWireguardProfile) adminapi.NetworkWireGuardProfile {
	keepalive := int(p.PeerPersistentKeepalive)
	return adminapi.NetworkWireGuardProfile{Id: p.ID, Name: p.Name, DeviceGroupId: idPtr(p.DeviceGroupID),
		AddressPool: p.AddressPool.String(), Dns: p.Dns, Autoconnect: p.Autoconnect, UpdatedAt: p.UpdatedAt.UTC(),
		Peer: adminapi.NetworkWireGuardPeer{PublicKey: p.PeerPublicKey, Endpoint: p.PeerEndpoint, AllowedIps: p.PeerAllowedIps,
			PersistentKeepalive: &keepalive, PresharedKeySecretId: idPtr(p.PresharedKeySecretID)}}
}
