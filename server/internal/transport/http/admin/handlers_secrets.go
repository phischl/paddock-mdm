package admin

import (
	"context"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// configSecretList is the list definition of GET /api/v1/config-secrets (plan M22 decision 20).
var configSecretList = listing.Spec{Sort: []string{"name", "created_at", "updated_at"}, DefaultSort: "name"}

// ListConfigSecrets answers a page of configuration secrets, never with a value.
func (h *handlers) ListConfigSecrets(ctx context.Context, req adminapi.ListConfigSecretsRequestObject) (adminapi.ListConfigSecretsResponseObject, error) {
	params, err := listing.Parse(configSecretList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.configSecrets.List(ctx, params.ListPage())
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.ConfigSecret, len(res.Items))
	for i, s := range res.Items {
		items[i] = toConfigSecret(s)
	}
	return adminapi.ListConfigSecrets200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

// CreateConfigSecret stores a configuration secret (org_admin with a step-up); the response carries no value.
func (h *handlers) CreateConfigSecret(ctx context.Context, req adminapi.CreateConfigSecretRequestObject) (adminapi.CreateConfigSecretResponseObject, error) {
	s, err := h.configSecrets.Create(ctx, req.Body.Name, valueOf(req.Body.Value))
	if err != nil {
		return nil, err
	}
	loc := "/api/v1/config-secrets/" + s.ID.String()
	return adminapi.CreateConfigSecret201JSONResponse{
		Body: toConfigSecret(s), Headers: adminapi.CreateConfigSecret201ResponseHeaders{Location: &loc},
	}, nil
}

// GetConfigSecret answers one configuration secret without its value.
func (h *handlers) GetConfigSecret(ctx context.Context, req adminapi.GetConfigSecretRequestObject) (adminapi.GetConfigSecretResponseObject, error) {
	s, err := h.configSecrets.Get(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetConfigSecret200JSONResponse(toConfigSecret(s)), nil
}

// ReplaceConfigSecretValue replaces a secret's value (org_admin with a step-up).
func (h *handlers) ReplaceConfigSecretValue(ctx context.Context, req adminapi.ReplaceConfigSecretValueRequestObject) (adminapi.ReplaceConfigSecretValueResponseObject, error) {
	s, err := h.configSecrets.Rotate(ctx, req.Id, valueOf(req.Body.Value))
	if err != nil {
		return nil, err
	}
	return adminapi.ReplaceConfigSecretValue200JSONResponse(toConfigSecret(s)), nil
}

// DeleteConfigSecret deletes a secret (org_admin with a step-up).
func (h *handlers) DeleteConfigSecret(ctx context.Context, req adminapi.DeleteConfigSecretRequestObject) (adminapi.DeleteConfigSecretResponseObject, error) {
	if err := h.configSecrets.Delete(ctx, req.Id); err != nil {
		return nil, err
	}
	return adminapi.DeleteConfigSecret204Response{}, nil
}

// valueOf is the decoded value of a body; the generator makes a writeOnly property optional, so an absent one is empty
// and fails the use case's bounds.
func valueOf(v *[]byte) []byte {
	if v == nil {
		return nil
	}
	return *v
}

func toConfigSecret(s app.ConfigSecret) adminapi.ConfigSecret {
	return adminapi.ConfigSecret{Id: s.ID, Name: s.Name, Version: s.Version, CreatedAt: s.CreatedAt.UTC(), UpdatedAt: s.UpdatedAt.UTC()}
}
