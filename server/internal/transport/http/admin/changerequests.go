package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/privilege"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// operation is one admin API operation a change request can carry (plan M21 decision 33): it decodes the stored path
// parameters and body strictly, reads the fingerprint of its target and executes through the same use-case method as
// the operation's HTTP handler.
type operation struct {
	// Decode refuses unknown path parameters, unknown body fields and malformed values.
	Decode func(pathParams map[string]string, body json.RawMessage) (any, error)
	// Fingerprint is the target's updated_at, "" for a create.
	Fingerprint func(h *handlers, ctx context.Context, input any) (string, error)
	Execute     func(h *handlers, ctx context.Context, input any) error
}

// operations is the registry of the operations that can be requested while four-eyes is on, keyed by operation ID.
// PDK-1179 registers the reference entry updatePermissionProfile; PDK-1180 adds every other operation that reaches
// app.Approvals.Gate.
var operations = map[string]operation{
	"updatePermissionProfile": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			id, err := decodeID(pathParams)
			if err != nil {
				return nil, err
			}
			var b adminapi.PermissionProfileUpdate
			if err := decodeStrict(body, &b); err != nil {
				return nil, err
			}
			// The strict server validates enums of a direct request; a stored body is decoded here only, so a value outside
			// the enum must be refused at create, not first at approval.
			if b.Class != nil && !b.Class.Valid() {
				return nil, problem.InvalidRequestUnprocessed.WithDetail("body.class: unknown value " + string(*b.Class))
			}
			if b.Lecture != nil && !b.Lecture.Valid() {
				return nil, problem.InvalidRequestUnprocessed.WithDetail("body.lecture: unknown value " + string(*b.Lecture))
			}
			return profileUpdate{id: id, body: b}, nil
		},
		Fingerprint: func(h *handlers, ctx context.Context, input any) (string, error) {
			p, err := h.privileges.GetProfile(ctx, input.(profileUpdate).id)
			if err != nil {
				return "", err
			}
			return updatedAt(p.UpdatedAt), nil
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			in := input.(profileUpdate)
			_, err := h.privileges.UpdateProfile(ctx, in.id, profilePatchOf(in.body))
			return err
		},
	},
}

type profileUpdate struct {
	id   uuid.UUID
	body adminapi.PermissionProfileUpdate
}

// updatedAt is the fingerprint of a target with an updated_at column.
func updatedAt(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// decodeID reads the only path parameter id.
func decodeID(pathParams map[string]string) (uuid.UUID, error) {
	if len(pathParams) != 1 {
		return uuid.Nil, problem.InvalidRequestUnprocessed.WithDetail("path_params must hold exactly id")
	}
	id, err := uuid.Parse(pathParams["id"])
	if err != nil {
		return uuid.Nil, problem.InvalidRequestUnprocessed.WithDetail("path_params.id must be a UUID")
	}
	return id, nil
}

// decodeStrict decodes one JSON object into v, refusing unknown fields and trailing data.
func decodeStrict(body json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return problem.InvalidRequestUnprocessed.WithDetail("body: " + err.Error())
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return problem.InvalidRequestUnprocessed.WithDetail("body: one JSON object expected")
	}
	return nil
}

// boundOperation is an operation with its decoded input (app.ChangeOperation).
type boundOperation struct {
	h     *handlers
	op    operation
	input any
}

func (b boundOperation) Fingerprint(ctx context.Context) (string, error) {
	return b.op.Fingerprint(b.h, ctx, b.input)
}

func (b boundOperation) Execute(ctx context.Context) error { return b.op.Execute(b.h, ctx, b.input) }

// resolveOperation is the app.ChangeOperationResolver of the registry.
func (h *handlers) resolveOperation(name string, pathParams map[string]string, body json.RawMessage) (app.ChangeOperation, error) {
	op, ok := operations[name]
	if !ok {
		return nil, problem.InvalidRequestUnprocessed.WithDetail("operation " + name + " cannot be requested; known: " +
			strings.Join(slices.Sorted(maps.Keys(operations)), ", "))
	}
	input, err := op.Decode(pathParams, body)
	if err != nil {
		return nil, err
	}
	return boundOperation{h: h, op: op, input: input}, nil
}

// changeRequestList is the list definition of GET /api/v1/change-requests (plan M21 decision 27).
var changeRequestList = listing.Spec{Sort: []string{"requested_at"}, DefaultSort: "-requested_at"}

func (h *handlers) CreateChangeRequest(ctx context.Context, req adminapi.CreateChangeRequestRequestObject) (adminapi.CreateChangeRequestResponseObject, error) {
	in := app.ChangeRequestInput{Operation: req.Body.Operation, Body: req.Body.Body, Reason: req.Body.Reason, ChangeRef: req.Body.ChangeRef}
	if req.Body.PathParams != nil {
		in.PathParams = *req.Body.PathParams
	}
	r, err := h.changeRequests.Create(ctx, in, h.resolveOperation)
	if err != nil {
		return nil, err
	}
	return adminapi.CreateChangeRequest201JSONResponse(toChangeRequest(r)), nil
}

func (h *handlers) ListChangeRequests(ctx context.Context, req adminapi.ListChangeRequestsRequestObject) (adminapi.ListChangeRequestsResponseObject, error) {
	params, err := listing.Parse(changeRequestList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	states, err := listing.Enum("state", req.Params.State)
	if err != nil {
		return nil, err
	}
	var ops []string
	if req.Params.Operation != nil {
		ops = *req.Params.Operation
	}
	res, err := h.changeRequests.List(ctx, app.ChangeRequestQuery{Page: params.ListPage(), States: states, Operations: ops})
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.ChangeRequest, len(res.Items))
	for i, r := range res.Items {
		items[i] = toChangeRequest(r)
	}
	return adminapi.ListChangeRequests200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func (h *handlers) GetChangeRequest(ctx context.Context, req adminapi.GetChangeRequestRequestObject) (adminapi.GetChangeRequestResponseObject, error) {
	r, err := h.changeRequests.Get(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetChangeRequest200JSONResponse(toChangeRequest(r)), nil
}

func (h *handlers) ApproveChangeRequest(ctx context.Context, req adminapi.ApproveChangeRequestRequestObject) (adminapi.ApproveChangeRequestResponseObject, error) {
	r, err := h.changeRequests.Approve(ctx, req.Id, h.resolveOperation)
	if err != nil {
		return nil, err
	}
	return adminapi.ApproveChangeRequest200JSONResponse(toChangeRequest(r)), nil
}

func (h *handlers) RejectChangeRequest(ctx context.Context, req adminapi.RejectChangeRequestRequestObject) (adminapi.RejectChangeRequestResponseObject, error) {
	r, err := h.changeRequests.Reject(ctx, req.Id, req.Body.Reason)
	if err != nil {
		return nil, err
	}
	return adminapi.RejectChangeRequest200JSONResponse(toChangeRequest(r)), nil
}

func (h *handlers) CancelChangeRequest(ctx context.Context, req adminapi.CancelChangeRequestRequestObject) (adminapi.CancelChangeRequestResponseObject, error) {
	r, err := h.changeRequests.Cancel(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.CancelChangeRequest200JSONResponse(toChangeRequest(r)), nil
}

func toChangeRequest(r pgstore.ChangeRequest) adminapi.ChangeRequest {
	out := adminapi.ChangeRequest{
		Id: r.ID, Operation: r.Operation, PathParams: map[string]string{}, Body: r.Body, Reason: r.Reason,
		ChangeRef: r.ChangeRef, State: adminapi.ChangeRequestState(r.State), RequestedByName: r.RequestedByName,
		RequestedAt: r.RequestedAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(), DecidedByName: r.DecidedByName,
		DecidedAt: utcPtr(r.DecidedAt), DecisionReason: r.DecisionReason, ResultCode: r.ResultCode,
	}
	_ = json.Unmarshal(r.PathParams, &out.PathParams)
	if r.ExecutedEventID.Valid {
		out.ExecutedEventId = &r.ExecutedEventID.UUID
	}
	return out
}

// profilePatchOf maps the body of updatePermissionProfile to the use case's patch, for the handler and the registry.
func profilePatchOf(b adminapi.PermissionProfileUpdate) app.ProfilePatch {
	patch := app.ProfilePatch{Name: b.Name, Commands: b.Commands, RequirePassword: b.RequirePassword, TimestampTimeoutMin: b.TimestampTimeoutMin}
	if b.Class != nil {
		c := privilege.Class(*b.Class)
		patch.Class = &c
	}
	if b.Lecture != nil {
		l := privilege.Lecture(*b.Lecture)
		patch.Lecture = &l
	}
	return patch
}
