package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// complianceSnapshotList is the list definition of GET /api/v1/compliance/snapshots (plan M21 §3.5).
var complianceSnapshotList = listing.Spec{Sort: []string{"day"}, DefaultSort: "-day"}

func (h *handlers) GetComplianceCurrent(ctx context.Context, _ adminapi.GetComplianceCurrentRequestObject) (adminapi.GetComplianceCurrentResponseObject, error) {
	m, err := h.compliance.Current(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode compliance metrics: %w", err)
	}
	var out adminapi.ComplianceMetrics
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("map compliance metrics: %w", err)
	}
	return adminapi.GetComplianceCurrent200JSONResponse(out), nil
}

func (h *handlers) ListComplianceSnapshots(ctx context.Context, req adminapi.ListComplianceSnapshotsRequestObject) (adminapi.ListComplianceSnapshotsResponseObject, error) {
	params, err := listing.Parse(complianceSnapshotList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	q := app.ComplianceSnapshotQuery{Page: params.ListPage()}
	if req.Params.From != nil {
		q.From = &req.Params.From.Time
	}
	if req.Params.To != nil {
		q.To = &req.Params.To.Time
	}
	res, err := h.compliance.List(ctx, q)
	if err != nil {
		return nil, err
	}
	items, err := toComplianceSnapshots(res.Items)
	if err != nil {
		return nil, err
	}
	return adminapi.ListComplianceSnapshots200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func (h *handlers) GetComplianceSnapshot(ctx context.Context, req adminapi.GetComplianceSnapshotRequestObject) (adminapi.GetComplianceSnapshotResponseObject, error) {
	row, err := h.compliance.Get(ctx, req.Day.Time)
	if err != nil {
		return nil, err
	}
	out, err := toComplianceSnapshot(row)
	if err != nil {
		return nil, err
	}
	return adminapi.GetComplianceSnapshot200JSONResponse(out), nil
}

func (h *handlers) ExportComplianceSnapshots(ctx context.Context, req adminapi.ExportComplianceSnapshotsRequestObject) (adminapi.ExportComplianceSnapshotsResponseObject, error) {
	e, err := h.compliance.Export(ctx, req.Params.From.Time, req.Params.To.Time, string(req.Params.Format))
	if err != nil {
		return nil, err
	}
	headers := adminapi.ExportComplianceSnapshots200ResponseHeaders{ContentDisposition: attachment(e.Filename)}
	if e.Format == app.AccessReviewCSV {
		return adminapi.ExportComplianceSnapshots200TextcsvResponse{Body: bytes.NewReader(e.CSV), ContentLength: int64(len(e.CSV)), Headers: headers}, nil
	}
	snapshots, err := toComplianceSnapshots(e.Snapshots)
	if err != nil {
		return nil, err
	}
	return adminapi.ExportComplianceSnapshots200JSONResponse{Headers: headers, Body: adminapi.ComplianceExport{
		From: openapi_types.Date{Time: e.From}, To: openapi_types.Date{Time: e.To}, Snapshots: snapshots}}, nil
}

func toComplianceSnapshots(rows []pgstore.ComplianceSnapshot) ([]adminapi.ComplianceSnapshot, error) {
	out := make([]adminapi.ComplianceSnapshot, len(rows))
	for i, r := range rows {
		s, err := toComplianceSnapshot(r)
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

// toComplianceSnapshot decodes the stored metrics, which have the shape of the API's ComplianceMetrics.
func toComplianceSnapshot(r pgstore.ComplianceSnapshot) (adminapi.ComplianceSnapshot, error) {
	out := adminapi.ComplianceSnapshot{Day: openapi_types.Date{Time: r.Day}, TakenAt: r.TakenAt.UTC(), Schema: r.Schema,
		MetricsSha256: r.MetricsSha256, SealedEventId: r.SealedEventID}
	if err := json.Unmarshal(r.Metrics, &out.Metrics); err != nil {
		return out, fmt.Errorf("metrics of the compliance snapshot of %s: %w", r.Day.Format("2006-01-02"), err)
	}
	if out.Metrics.Baseline.Checks == nil {
		out.Metrics.Baseline.Checks = []adminapi.ComplianceBaselineCheck{}
	}
	return out, nil
}
