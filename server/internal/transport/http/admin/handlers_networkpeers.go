package admin

import (
	"bytes"
	"context"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// networkPeerList is the list definition of a WireGuard profile's peers (plan M22 decision 52).
var networkPeerList = listing.Spec{Sort: []string{"hostname", "address", "key_updated_at"}, DefaultSort: "address"}

// ListNetworkWireGuardPeers answers a page of a WireGuard profile's peers.
func (h *handlers) ListNetworkWireGuardPeers(ctx context.Context, req adminapi.ListNetworkWireGuardPeersRequestObject) (adminapi.ListNetworkWireGuardPeersResponseObject, error) {
	params, err := listing.Parse(networkPeerList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	statuses, err := listing.Enum("status", req.Params.Status)
	if err != nil {
		return nil, err
	}
	res, err := h.networkPeers.ListPeers(ctx, req.Id, app.PeerQuery{Page: params.ListPage(), Statuses: statuses})
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.NetworkWireGuardDevicePeer, len(res.Items))
	for i, p := range res.Items {
		items[i] = toNetworkPeer(p)
	}
	return adminapi.ListNetworkWireGuardPeers200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

// ExportNetworkWireGuardPeers answers the list for the VPN gateway (decision 51): 304 when the caller holds it.
func (h *handlers) ExportNetworkWireGuardPeers(ctx context.Context, req adminapi.ExportNetworkWireGuardPeersRequestObject) (adminapi.ExportNetworkWireGuardPeersResponseObject, error) {
	e, err := h.networkPeers.Export(ctx, req.Id, deref(req.Params.IfNoneMatch, ""))
	if err != nil {
		return nil, err
	}
	etag := `"` + e.ETag + `"`
	if e.NotModified {
		return adminapi.ExportNetworkWireGuardPeers304Response{Headers: adminapi.ExportNetworkWireGuardPeers304ResponseHeaders{ETag: &etag}}, nil
	}
	return adminapi.ExportNetworkWireGuardPeers200TextplainCharsetUtf8Response{Body: bytes.NewReader(e.Body), ContentLength: int64(len(e.Body)),
		Headers: adminapi.ExportNetworkWireGuardPeers200ResponseHeaders{ETag: &etag}}, nil
}

// RevokeNetworkWireGuardPeer takes a device out of a profile's list for the gateway (org_admin with a step-up).
func (h *handlers) RevokeNetworkWireGuardPeer(ctx context.Context, req adminapi.RevokeNetworkWireGuardPeerRequestObject) (adminapi.RevokeNetworkWireGuardPeerResponseObject, error) {
	p, err := h.networkPeers.RevokePeer(ctx, req.Id, req.DeviceId, req.Body.Reason)
	if err != nil {
		return nil, err
	}
	return adminapi.RevokeNetworkWireGuardPeer200JSONResponse(toNetworkPeer(p)), nil
}

// ReinstateNetworkWireGuardPeer ends an administrator's revocation of a peer; the device comes back with a new key
// (org_admin with a step-up).
func (h *handlers) ReinstateNetworkWireGuardPeer(ctx context.Context, req adminapi.ReinstateNetworkWireGuardPeerRequestObject) (adminapi.ReinstateNetworkWireGuardPeerResponseObject, error) {
	p, err := h.networkPeers.ReinstatePeer(ctx, req.Id, req.DeviceId)
	if err != nil {
		return nil, err
	}
	return adminapi.ReinstateNetworkWireGuardPeer200JSONResponse(toNetworkPeer(p)), nil
}

// ReinstateDeviceVPN clears the finished Lock and Destroy requests that block a device's VPN access, once for every
// WireGuard profile (org_admin with a step-up; plan M22 decision 98).
func (h *handlers) ReinstateDeviceVPN(ctx context.Context, req adminapi.ReinstateDeviceVPNRequestObject) (adminapi.ReinstateDeviceVPNResponseObject, error) {
	r, err := h.networkPeers.ReinstateDevice(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.ReinstateDeviceVPN200JSONResponse{Cleared: int(r.Cleared), Peers: int(r.Peers)}, nil
}

// RotateNetworkWireGuardPeerKey asks a device for a new key (org_admin with a step-up).
func (h *handlers) RotateNetworkWireGuardPeerKey(ctx context.Context, req adminapi.RotateNetworkWireGuardPeerKeyRequestObject) (adminapi.RotateNetworkWireGuardPeerKeyResponseObject, error) {
	immediate := false
	if req.Body != nil {
		immediate = deref(req.Body.Immediate, false)
	}
	p, err := h.networkPeers.RotatePeerKey(ctx, req.Id, req.DeviceId, immediate)
	if err != nil {
		return nil, err
	}
	return adminapi.RotateNetworkWireGuardPeerKey200JSONResponse(toNetworkPeer(p)), nil
}

// RotateNetworkWireGuardProfileKeys asks every device of a profile for a new key (org_admin with a step-up).
func (h *handlers) RotateNetworkWireGuardProfileKeys(ctx context.Context, req adminapi.RotateNetworkWireGuardProfileKeysRequestObject) (adminapi.RotateNetworkWireGuardProfileKeysResponseObject, error) {
	n, err := h.networkPeers.RotateProfileKeys(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.RotateNetworkWireGuardProfileKeys200JSONResponse{Peers: int(n)}, nil
}

func toNetworkPeer(p pgstore.ListWireGuardPeersRow) adminapi.NetworkWireGuardDevicePeer {
	return adminapi.NetworkWireGuardDevicePeer{DeviceId: p.DeviceID, Hostname: p.Hostname, Address: p.Address.String(),
		PublicKey: p.PublicKey, KeyEpoch: p.KeyEpoch, KeyUpdatedAt: utcPtr(p.KeyUpdatedAt), AdminRevokedAt: utcPtr(p.AdminRevokedAt),
		AdminRevokedReason: p.AdminRevokedReason, BlockingRevocationId: idPtr(p.BlockingRevocationID),
		Status: adminapi.NetworkWireGuardPeerStatus(p.Status)}
}
