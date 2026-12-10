package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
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
	// Fingerprint is the state of the operation's target only ("" for a create): its updated_at or, without one, the
	// state the operation replaces. Profiles and groups the request refers to are not part of it; the root-grant guards
	// judge them when the request is executed (plan M21 amendment 2026-12-09 c).
	Fingerprint func(h *handlers, ctx context.Context, input any) (string, error)
	Execute     func(h *handlers, ctx context.Context, input any) error
}

// operations is the registry of the operations that can be requested while four-eyes is on, keyed by operation ID:
// every admin API operation whose use case can reach app.Approvals.Gate (plan M21 decisions 33 and 34, amendment
// 2026-12-09 b). No entry's request body may carry a secret (decision 35a), and no entry's success response may carry
// a value shown once that no other operation issues again (amendment 2026-12-09 b point 7).
var operations = map[string]operation{
	"createPermissionProfile": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			b, err := decodeBody[adminapi.PermissionProfileCreate](pathParams, body)
			if err != nil {
				return nil, err
			}
			if err := validEnums(enumField{"class", string(b.Class), b.Class.Valid()}, optionalEnum("lecture", b.Lecture)); err != nil {
				return nil, err
			}
			return b, nil
		},
		Fingerprint: createFingerprint,
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.privileges.CreateProfile(ctx, newProfileOf(input.(adminapi.PermissionProfileCreate)))
			return err
		},
	},
	"updatePermissionProfile": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			in, err := decodeIDBody[adminapi.PermissionProfileUpdate](pathParams, body)
			if err != nil {
				return nil, err
			}
			if err := validEnums(optionalEnum("class", in.body.Class), optionalEnum("lecture", in.body.Lecture)); err != nil {
				return nil, err
			}
			return in, nil
		},
		Fingerprint: func(h *handlers, ctx context.Context, input any) (string, error) {
			p, err := h.privileges.GetProfile(ctx, input.(idBody[adminapi.PermissionProfileUpdate]).id)
			if err != nil {
				return "", err
			}
			return updatedAt(p.UpdatedAt), nil
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			in := input.(idBody[adminapi.PermissionProfileUpdate])
			_, err := h.privileges.UpdateProfile(ctx, in.id, profilePatchOf(in.body))
			return err
		},
	},
	"createProfileAssignment": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			b, err := decodeBody[adminapi.ProfileAssignmentCreate](pathParams, body)
			if err != nil {
				return nil, err
			}
			if err := validEnums(enumField{"subject_type", string(b.SubjectType), b.SubjectType.Valid()}); err != nil {
				return nil, err
			}
			return b, nil
		},
		Fingerprint: createFingerprint,
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.privileges.CreateAssignment(ctx, newAssignmentOf(input.(adminapi.ProfileAssignmentCreate)))
			return err
		},
	},
	"updateProfileAssignment": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeIDBody[adminapi.ProfileAssignmentUpdate](pathParams, body)
		},
		// An assignment has no updated_at; its scope is the only state the operation changes.
		Fingerprint: func(h *handlers, ctx context.Context, input any) (string, error) {
			a, err := h.privileges.GetAssignment(ctx, input.(idBody[adminapi.ProfileAssignmentUpdate]).id)
			if err != nil {
				return "", err
			}
			if !a.DeviceGroupID.Valid {
				return "device_group:none", nil
			}
			return "device_group:" + a.DeviceGroupID.UUID.String(), nil
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			in := input.(idBody[adminapi.ProfileAssignmentUpdate])
			_, err := h.privileges.UpdateAssignmentScope(ctx, in.id, in.body.DeviceGroupId)
			return err
		},
	},
	"createUser": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeBody[adminapi.UserCreate](pathParams, body)
		},
		Fingerprint: createFingerprint,
		// The recovery link of the answer is discarded, never logged or stored: POST /users/{id}/enrolment-link issues a
		// new one (plan M21 amendment 2026-12-09 b point 7).
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.users.Create(ctx, newUserOf(input.(adminapi.UserCreate)))
			return err
		},
	},
	"createUserGroup": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeBody[adminapi.UserGroupCreate](pathParams, body)
		},
		Fingerprint: createFingerprint,
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.userGroups.Create(ctx, newUserGroupOf(input.(adminapi.UserGroupCreate)))
			return err
		},
	},
	"addUserGroupMember": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeIDBody[adminapi.UserGroupMemberAdd](pathParams, body)
		},
		Fingerprint: createFingerprint,
		Execute: func(h *handlers, ctx context.Context, input any) error {
			in := input.(idBody[adminapi.UserGroupMemberAdd])
			return h.userGroups.AddMember(ctx, in.id, in.body.UserId)
		},
	},
	"setDeviceGroups": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeIDBody[adminapi.DeviceGroupsUpdate](pathParams, body)
		},
		// The device's groups are the state the operation replaces.
		Fingerprint: func(h *handlers, ctx context.Context, input any) (string, error) {
			d, err := h.devices.Get(ctx, input.(idBody[adminapi.DeviceGroupsUpdate]).id)
			if err != nil {
				return "", err
			}
			ids := make([]string, len(d.Groups))
			for i, g := range d.Groups {
				ids[i] = g.ID.String()
			}
			slices.Sort(ids)
			return "device_groups:" + strings.Join(ids, ","), nil
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			in := input.(idBody[adminapi.DeviceGroupsUpdate])
			_, err := h.devices.SetGroups(ctx, in.id, in.body.DeviceGroupIds)
			return err
		},
	},
	"approveDevice":           deviceTransition(func(h *handlers) deviceAction { return h.devices.Approve }),
	"releaseDeviceQuarantine": deviceTransition(func(h *handlers) deviceAction { return h.devices.ReleaseQuarantine }),
	"createManagedFile": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeBody[adminapi.ManagedFileCreate](pathParams, body)
		},
		Fingerprint: createFingerprint,
		// A requested change has no rollout parameters: the urgent opt-out has no approval flow (plan M21 §4).
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.managed.CreateFile(ctx, newFileOf(input.(adminapi.ManagedFileCreate)), rolloutOptions(nil, nil))
			return err
		},
	},
	"updateManagedFile": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeIDBody[adminapi.ManagedFileUpdate](pathParams, body)
		},
		Fingerprint: func(h *handlers, ctx context.Context, input any) (string, error) {
			f, err := h.managed.GetFile(ctx, input.(idBody[adminapi.ManagedFileUpdate]).id)
			if err != nil {
				return "", err
			}
			return updatedAt(f.UpdatedAt), nil
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			in := input.(idBody[adminapi.ManagedFileUpdate])
			_, err := h.managed.UpdateFile(ctx, in.id, fileUpdateOf(in.body), rolloutOptions(nil, nil))
			return err
		},
	},
	"updateDMSSettings": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeBody[adminapi.DMSSettingsUpdate](pathParams, body)
		},
		Fingerprint: func(h *handlers, ctx context.Context, _ any) (string, error) {
			s, err := h.dms.Get(ctx)
			return settingsUpdatedAt(s.UpdatedAt), err
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.dms.Update(ctx, dmsSettingsOf(input.(adminapi.DMSSettingsUpdate)))
			return err
		},
	},
	"createSoftwareSource": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			b, err := decodeBody[adminapi.SoftwareSourceCreate](pathParams, body)
			if err != nil {
				return nil, err
			}
			if err := validEnums(append(architectures(b.Architectures), optionalEnum("kind", b.Kind))...); err != nil {
				return nil, err
			}
			return b, nil
		},
		Fingerprint: createFingerprint,
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.softwareSources.Create(ctx, sourceInputOf(input.(adminapi.SoftwareSourceCreate)))
			return err
		},
	},
	"updateSoftwareSource": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			in, err := decodeIDBody[adminapi.SoftwareSourceUpdate](pathParams, body)
			if err != nil {
				return nil, err
			}
			if err := validEnums(append(architectures(in.body.Architectures), optionalEnum("kind", in.body.Kind))...); err != nil {
				return nil, err
			}
			return in, nil
		},
		Fingerprint: func(h *handlers, ctx context.Context, input any) (string, error) {
			s, err := h.softwareSources.Get(ctx, input.(idBody[adminapi.SoftwareSourceUpdate]).id)
			if err != nil {
				return "", err
			}
			return updatedAt(s.UpdatedAt), nil
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			in := input.(idBody[adminapi.SoftwareSourceUpdate])
			_, err := h.softwareSources.Update(ctx, in.id, sourceUpdateOf(in.body))
			return err
		},
	},
	"updateManagedFileSettings": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeBody[adminapi.ManagedFileSettingsUpdate](pathParams, body)
		},
		Fingerprint: func(h *handlers, ctx context.Context, _ any) (string, error) {
			s, err := h.managed.GetManagedFileSettings(ctx)
			return settingsUpdatedAt(s.UpdatedAt), err
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.managed.SetOperatorRoots(ctx, input.(adminapi.ManagedFileSettingsUpdate).OperatorRoots)
			return err
		},
	},
	"updateApprovalSettings": {
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			return decodeBody[adminapi.ApprovalSettingsUpdate](pathParams, body)
		},
		Fingerprint: func(h *handlers, ctx context.Context, _ any) (string, error) {
			s, err := h.approvals.Get(ctx)
			return settingsUpdatedAt(s.UpdatedAt), err
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := h.approvals.Update(ctx, input.(adminapi.ApprovalSettingsUpdate).FourEyesEnabled)
			return err
		},
	},
}

// unrequestable are the operations that reach app.Approvals.Gate but cannot be requested, with the reason the 422
// names (plan M21 amendment 2026-12-09 b point 5); their use case answers approval_unavailable instead.
var unrequestable = map[string]string{
	"createEnrollmentToken": "its answer carries the token secret, which is shown once to the caller and never stored; " +
		"create the token without the root-granting device group and request the change of the device's groups",
}

// answersWithoutRequest are the operations that reach app.Approvals.Gate and answer 409 approval_required although no
// change request can carry them, with the reason: a declarative document is never executed from a change request
// (plan M21 decision 30).
var answersWithoutRequest = map[string]string{
	"applyConfig":     "a declarative document, its dry run included, is never executed from a change request",
	"revertChangeSet": "a revert executes a declarative document, which is never executed from a change request",
}

// gateRegistered reports whether the four-eyes gate may answer approval_required for the operation: the registry
// carries it, refuses it with a reason, or it answers without a request by design. Every other operation that reaches
// the gate is refused with approval_unavailable (app.WithGateOperation).
func gateRegistered(operationID string) bool {
	_, requestable := operations[operationID]
	_, refused := unrequestable[operationID]
	_, declarative := answersWithoutRequest[operationID]
	return requestable || refused || declarative
}

// gateOperations names each request's admin API operation for the four-eyes gate (PDK-1180).
func gateOperations(f adminapi.StrictHandlerFunc, operationID string) adminapi.StrictHandlerFunc {
	id := lowerFirst(operationID)
	registered := gateRegistered(id)
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		return f(app.WithGateOperation(ctx, id, registered), w, r, request)
	}
}

// lowerFirst turns the generated handler name of an operation into its operation ID.
func lowerFirst(name string) string {
	if name == "" {
		return name
	}
	return strings.ToLower(name[:1]) + name[1:]
}

// createFingerprint is the fingerprint of an operation that creates its target.
func createFingerprint(*handlers, context.Context, any) (string, error) { return "", nil }

// deviceAction is a use case of a device state change.
type deviceAction func(context.Context, uuid.UUID) (pgstore.Device, error)

// deviceTransition is the entry of a device state change without a body; its fingerprint is the device's state and
// when it was entered, because a device has no updated_at.
func deviceTransition(action func(h *handlers) deviceAction) operation {
	return operation{
		Decode: func(pathParams map[string]string, body json.RawMessage) (any, error) {
			in, err := decodeIDBody[struct{}](pathParams, body)
			return in.id, err
		},
		Fingerprint: func(h *handlers, ctx context.Context, input any) (string, error) {
			d, err := h.devices.Get(ctx, input.(uuid.UUID))
			if err != nil {
				return "", err
			}
			return d.Device.State + "@" + updatedAt(d.Device.StateChangedAt), nil
		},
		Execute: func(h *handlers, ctx context.Context, input any) error {
			_, err := action(h)(ctx, input.(uuid.UUID))
			return err
		},
	}
}

// idBody is the input of an operation on one target: the path parameter id and the body.
type idBody[T any] struct {
	id   uuid.UUID
	body T
}

// decodeBody decodes the body of an operation without path parameters strictly.
func decodeBody[T any](pathParams map[string]string, body json.RawMessage) (T, error) {
	var b T
	if len(pathParams) != 0 {
		return b, problem.InvalidRequestUnprocessed.WithDetail("path_params must be empty")
	}
	err := decodeStrict(body, &b)
	return b, err
}

// decodeIDBody decodes the path parameter id and the body of an operation on one target strictly.
func decodeIDBody[T any](pathParams map[string]string, body json.RawMessage) (idBody[T], error) {
	var in idBody[T]
	id, err := decodeID(pathParams)
	if err != nil {
		return in, err
	}
	in.id = id
	err = decodeStrict(body, &in.body)
	return in, err
}

// enumField is one enum value of a stored body: the strict server checks enums of a direct request, a stored body is
// decoded here only, so a value outside the enum must be refused at create, not first at approval.
type enumField struct {
	name, value string
	valid       bool
}

func optionalEnum[E interface {
	~string
	Valid() bool
}](name string, v *E) enumField {
	if v == nil {
		return enumField{name: name, valid: true}
	}
	return enumField{name, string(*v), (*v).Valid()}
}

func architectures(v *[]adminapi.SoftwareArchitecture) []enumField {
	if v == nil {
		return nil
	}
	out := make([]enumField, len(*v))
	for i, a := range *v {
		out[i] = enumField{"architectures", string(a), a.Valid()}
	}
	return out
}

func validEnums(fields ...enumField) error {
	for _, f := range fields {
		if !f.valid {
			return problem.InvalidRequestUnprocessed.WithDetail("body." + f.name + ": unknown value " + f.value)
		}
	}
	return nil
}

// settingsUpdatedAt is the fingerprint of organization settings, "" while they were never saved.
func settingsUpdatedAt(t *time.Time) string {
	if t == nil {
		return ""
	}
	return updatedAt(*t)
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
	if reason, ok := unrequestable[name]; ok {
		return nil, problem.InvalidRequestUnprocessed.WithDetail("operation " + name + " cannot be requested: " + reason)
	}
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
	query := app.ChangeRequestQuery{Page: params.ListPage(), States: states, Operations: ops, WaitingForMe: req.Params.WaitingForMe}
	if req.Params.RequestedById != nil {
		query.RequestedBy = uuid.NullUUID{UUID: *req.Params.RequestedById, Valid: true}
	}
	res, err := h.changeRequests.List(ctx, query)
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
		ChangeRef: r.ChangeRef, State: adminapi.ChangeRequestState(r.State), RequestedById: r.RequestedBy, RequestedByName: r.RequestedByName,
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
