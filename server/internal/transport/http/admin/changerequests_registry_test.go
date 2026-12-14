package admin

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// outsideRegistry are admin operations that the call graph names although they never reach the four-eyes gate: the walk
// is name-based, so operations that share a gated helper are listed with the condition that keeps them out.
var outsideRegistry = map[string]string{
	"rejectDevice":          "Devices.transition runs the root-grant guard only for approve and quarantine release (activates)",
	"removeUserGroupMember": "recordMembershipChange gates only an addition; a removal only takes rights",
}

// gateSources are the functions of the app package that are the four-eyes gate.
var gateSources = []string{"approvalGate"}

// appFuncs is the parsed app package: every function and method body by its key ("Name" or "Type.Name"), and the
// first result type of each plain function, which types a variable assigned from its call.
type appFuncs struct {
	bodies  map[string]*ast.FuncDecl
	results map[string]string
}

func parseDir(t *testing.T, dir string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		t.Fatalf("no Go files in %s", dir)
	}
	return files
}

// typeName is the name of T, *T, pkg.T or *pkg.T ("" for anything else).
func typeName(e ast.Expr) string {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

func funcKey(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	return typeName(d.Recv.List[0].Type) + "." + d.Name.Name
}

func loadAppFuncs(t *testing.T, dir string) appFuncs {
	t.Helper()
	a := appFuncs{bodies: map[string]*ast.FuncDecl{}, results: map[string]string{}}
	for _, f := range parseDir(t, dir) {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			a.bodies[funcKey(fd)] = fd
			if fd.Recv == nil && fd.Type.Results != nil && len(fd.Type.Results.List) > 0 {
				a.results[fd.Name.Name] = typeName(fd.Type.Results.List[0].Type)
			}
		}
	}
	return a
}

// localTypes are the types of the receiver, the parameters and the variables of fd that the walk can name: declared
// with a type, assigned a composite literal, or assigned the first result of a plain function of the package.
func (a appFuncs) localTypes(fd *ast.FuncDecl) map[string]string {
	types := map[string]string{}
	fields := slices.Clone(fd.Type.Params.List)
	if fd.Recv != nil {
		fields = append(fields, fd.Recv.List...)
	}
	for _, f := range fields {
		for _, n := range f.Names {
			types[n.Name] = typeName(f.Type)
		}
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.ValueSpec:
			if s.Type != nil {
				for _, n := range s.Names {
					types[n.Name] = typeName(s.Type)
				}
			}
		case *ast.AssignStmt:
			if len(s.Rhs) != 1 || len(s.Lhs) == 0 {
				return true
			}
			id, ok := s.Lhs[0].(*ast.Ident)
			if !ok {
				return true
			}
			rhs := s.Rhs[0]
			if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
				rhs = u.X
			}
			switch r := rhs.(type) {
			case *ast.CompositeLit:
				types[id.Name] = typeName(r.Type)
			case *ast.CallExpr:
				if f, ok := r.Fun.(*ast.Ident); ok && a.results[f.Name] != "" {
					types[id.Name] = a.results[f.Name]
				}
			}
		}
		return true
	})
	return types
}

// callees are the functions and methods of the package that fd calls or takes as a value: plain functions by name,
// methods through a variable whose type localTypes names.
func (a appFuncs) callees(fd *ast.FuncDecl) []string {
	types := a.localTypes(fd)
	var out []string
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if _, ok := a.bodies[x.Name]; ok {
				out = append(out, x.Name)
			}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && types[id.Name] != "" {
				if key := types[id.Name] + "." + x.Sel.Name; a.bodies[key] != nil {
					out = append(out, key)
				}
			}
		}
		return true
	})
	return out
}

// gateEntries walks the call graph of the app package backwards from the gate and returns the exported methods of
// exported types that reach it. A function of the walk that is not such an entry and has no caller the walk can name
// is returned in unattributed. The walk is an early warning, not the guarantee: a caller it cannot follow (a helper
// in the admin package, a local alias, a field chain) stays invisible, and the gate itself refuses such an operation
// with approval_unavailable (gateOperations, TestGateRefusesUnregisteredOperation).
func gateEntries(t *testing.T, dir string) (entries, unattributed []string) {
	t.Helper()
	a := loadAppFuncs(t, dir)
	callers := map[string][]string{}
	for key, fd := range a.bodies {
		for _, c := range a.callees(fd) {
			if c != key {
				callers[c] = append(callers[c], key)
			}
		}
	}
	reached := map[string]bool{}
	queue := slices.Clone(gateSources)
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		if reached[key] {
			continue
		}
		reached[key] = true
		queue = append(queue, callers[key]...)
	}
	for _, key := range slices.Sorted(maps.Keys(reached)) {
		typ, method, isMethod := strings.Cut(key, ".")
		switch {
		case isMethod && exported(typ) && exported(method):
			entries = append(entries, key)
		case len(callers[key]) == 0:
			unattributed = append(unattributed, key)
		}
	}
	return entries, unattributed
}

func exported(name string) bool { return name != "" && unicode.IsUpper(rune(name[0])) }

// internalEntries are gate entries of the app package that no admin API handler calls, each with its reason.
var internalEntries = map[string]string{
	"Approvals.Gate":                "the gate itself, for callers outside the app package",
	"IdentitySync.SyncGroupMirrors": "the worker mirrors upstream groups as the system principal, which the gate lets pass",
}

// handlerOperations maps every admin handler that calls a gate entry to the entries it calls. A method of handlers
// that is not an operation of the contract but calls an entry is reported in helpers.
func handlerOperations(t *testing.T, dir string, entries []string, operationIDs map[string]bool) (ops map[string][]string, helpers []string) {
	t.Helper()
	files := parseDir(t, dir)
	fields := map[string]string{}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "handlers" {
				return true
			}
			for _, fl := range ts.Type.(*ast.StructType).Fields.List {
				for _, n := range fl.Names {
					fields[n.Name] = typeName(fl.Type)
				}
			}
			return false
		})
	}
	if len(fields) == 0 {
		t.Fatal("struct handlers not found")
	}
	ops = map[string][]string{}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Recv == nil || typeName(fd.Recv.List[0].Type) != "handlers" {
				continue
			}
			var reached []string
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				inner, ok := sel.X.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if key := fields[inner.Sel.Name] + "." + sel.Sel.Name; slices.Contains(entries, key) {
					reached = append(reached, key)
				}
				return true
			})
			if len(reached) == 0 {
				continue
			}
			op := string(unicode.ToLower(rune(fd.Name.Name[0]))) + fd.Name.Name[1:]
			if !operationIDs[op] {
				helpers = append(helpers, fd.Name.Name)
				continue
			}
			ops[op] = reached
		}
	}
	return ops, helpers
}

func contractOperations(t *testing.T) (*openapi3.T, map[string]bool) {
	t.Helper()
	spec := loadSpec(t)
	ids := map[string]bool{}
	for _, item := range spec.Paths.Map() {
		for _, op := range item.Operations() {
			ids[op.OperationID] = true
		}
	}
	return spec, ids
}

// registryGaps lists what decision 35 forbids: an operation that reaches the gate and is in no map, an operation in
// both maps, and an entry of either map that the walk does not find reaching the gate (a stale or misspelled key).
func registryGaps(gated map[string][]string, ops map[string]operation, unreq map[string]string) []string {
	var gaps []string
	for _, op := range slices.Sorted(maps.Keys(gated)) {
		_, registered := ops[op]
		_, refused := unreq[op]
		_, declarative := answersWithoutRequest[op]
		_, outside := outsideRegistry[op]
		switch {
		case registered && refused, registered && declarative, refused && declarative:
			gaps = append(gaps, op+": in more than one of operations, unrequestable and answersWithoutRequest")
		case !registered && !refused && !declarative && !outside:
			gaps = append(gaps, op+": reaches the gate through "+strings.Join(gated[op], ", ")+" but is not registered")
		}
	}
	for _, op := range slices.Sorted(maps.Keys(ops)) {
		if _, ok := gated[op]; !ok {
			gaps = append(gaps, op+": registered but does not reach the gate")
		}
	}
	for _, op := range slices.Sorted(maps.Keys(unreq)) {
		if _, ok := gated[op]; !ok {
			gaps = append(gaps, op+": unrequestable but does not reach the gate")
		}
	}
	return gaps
}

func gatedOperations(t *testing.T) map[string][]string {
	t.Helper()
	entries, unattributed := gateEntries(t, "../../../app")
	if len(unattributed) > 0 {
		t.Fatalf("functions that reach the gate with no caller the walk can name (call them through a variable the walk "+
			"types, or extend the walk): %v", unattributed)
	}
	if len(entries) < 15 {
		t.Fatalf("the walk found %d gate entries: %v", len(entries), entries)
	}
	_, ids := contractOperations(t)
	gated, helpers := handlerOperations(t, ".", entries, ids)
	if len(helpers) > 0 {
		t.Fatalf("handler helpers that call a gate entry (call the entry in the operation's handler): %v", helpers)
	}
	called := map[string]bool{}
	for _, es := range gated {
		for _, e := range es {
			called[e] = true
		}
	}
	for _, e := range entries {
		if _, ok := internalEntries[e]; !called[e] && !ok {
			t.Errorf("gate entry %s is called by no admin handler and not listed in internalEntries", e)
		}
	}
	for e := range internalEntries {
		if !slices.Contains(entries, e) {
			t.Errorf("internalEntries names %s, which does not reach the gate", e)
		}
	}
	for op := range outsideRegistry {
		if _, ok := gated[op]; !ok {
			t.Errorf("outsideRegistry names %s, which does not reach the gate", op)
		}
	}
	for op := range answersWithoutRequest {
		if _, ok := gated[op]; !ok {
			t.Errorf("answersWithoutRequest names %s, which does not reach the gate", op)
		}
	}
	return gated
}

// TestRegistryComplete is the static half of decision 35 of plan M21 with amendment 2026-12-09 b point 6: every admin
// operation whose use case the call graph shows reaching app.Approvals.Gate is a key of operations, unrequestable or
// answersWithoutRequest (or listed in outsideRegistry with its reason), no key is in two maps, and no key is stale.
// It warns early; the guarantee is the gate's own refusal of unregistered operations (TestGateRefusesUnregisteredOperation).
func TestRegistryComplete(t *testing.T) {
	if gaps := registryGaps(gatedOperations(t), operations, unrequestable); len(gaps) > 0 {
		t.Fatalf("registry gaps:\n%s", strings.Join(gaps, "\n"))
	}
}

// TestRegistryCompleteFailsOnGaps: the check of TestRegistryComplete fails for a copy of operations without an entry, a
// copy of unrequestable without createEnrollmentToken, and a key in both maps.
func TestRegistryCompleteFailsOnGaps(t *testing.T) {
	gated := gatedOperations(t)
	for _, op := range slices.Sorted(maps.Keys(operations)) {
		without := maps.Clone(operations)
		delete(without, op)
		if gaps := registryGaps(gated, without, unrequestable); len(gaps) != 1 || !strings.HasPrefix(gaps[0], op+":") {
			t.Errorf("without %s: gaps %v", op, gaps)
		}
	}
	without := maps.Clone(unrequestable)
	delete(without, "createEnrollmentToken")
	if gaps := registryGaps(gated, operations, without); len(gaps) != 1 || !strings.HasPrefix(gaps[0], "createEnrollmentToken:") {
		t.Errorf("unrequestable without createEnrollmentToken: gaps %v", gaps)
	}
	both := maps.Clone(unrequestable)
	both["createUser"] = "test"
	if gaps := registryGaps(gated, operations, both); len(gaps) != 1 || !strings.Contains(gaps[0], "in more than one of") {
		t.Errorf("createUser in both maps: gaps %v", gaps)
	}
}

// secretBearing lists the operations of ids whose JSON request body has a writeOnly property at any depth.
func secretBearing(t *testing.T, spec *openapi3.T, ids []string) []string {
	t.Helper()
	byID := map[string]*openapi3.Operation{}
	for _, item := range spec.Paths.Map() {
		for _, op := range item.Operations() {
			byID[op.OperationID] = op
		}
	}
	var out []string
	for _, id := range ids {
		op, ok := byID[id]
		if !ok {
			t.Errorf("operation %s is not in the contract", id)
			continue
		}
		if op.RequestBody == nil || op.RequestBody.Value == nil {
			continue
		}
		for _, media := range op.RequestBody.Value.Content {
			if media.Schema != nil && writeOnly(media.Schema, map[*openapi3.Schema]bool{}) {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

func writeOnly(ref *openapi3.SchemaRef, seen map[*openapi3.Schema]bool) bool {
	if ref == nil || ref.Value == nil || seen[ref.Value] {
		return false
	}
	s := ref.Value
	seen[s] = true
	if s.WriteOnly {
		return true
	}
	nested := slices.Collect(maps.Values(s.Properties))
	nested = append(nested, s.Items)
	nested = append(nested, s.AllOf...)
	nested = append(nested, s.OneOf...)
	nested = append(nested, s.AnyOf...)
	if s.AdditionalProperties.Schema != nil {
		nested = append(nested, s.AdditionalProperties.Schema)
	}
	return slices.ContainsFunc(nested, func(r *openapi3.SchemaRef) bool { return writeOnly(r, seen) })
}

// TestRegistryCarriesNoSecrets is decision 35a of plan M21: a stored change request keeps its body for the
// organization's retention, so no registered operation's request schema may have a writeOnly property; the check
// fails for a copy of the registry with a secret-bearing operation added.
func TestRegistryCarriesNoSecrets(t *testing.T) {
	spec, _ := contractOperations(t)
	if got := secretBearing(t, spec, slices.Sorted(maps.Keys(operations))); len(got) > 0 {
		t.Fatalf("registered operations with a writeOnly request property: %v", got)
	}
	with := maps.Clone(operations)
	with["createNotificationDestination"] = operation{}
	if got := secretBearing(t, spec, slices.Sorted(maps.Keys(with))); !slices.Equal(got, []string{"createNotificationDestination"}) {
		t.Fatalf("a registry with createNotificationDestination: %v", got)
	}
}

// TestResolveOperationUnrequestable: createEnrollmentToken is refused with 422 naming the reason (plan M21 amendment
// 2026-12-09 b point 5); an unknown operation keeps the list of known ones.
func TestResolveOperationUnrequestable(t *testing.T) {
	h := &handlers{}
	_, err := h.resolveOperation("createEnrollmentToken", map[string]string{}, json.RawMessage(`{"name":"t"}`))
	var p *problem.Error
	if !errors.As(err, &p) || p.Code != problem.InvalidRequestUnprocessed.Code || p.Status != 422 ||
		p.Detail != "operation createEnrollmentToken cannot be requested: "+unrequestable["createEnrollmentToken"] {
		t.Fatalf("createEnrollmentToken = %v", err)
	}
	_, err = h.resolveOperation("deleteManagedFile", map[string]string{}, json.RawMessage(`{}`))
	if !errors.As(err, &p) || !strings.Contains(p.Detail, "known: ") || !strings.Contains(p.Detail, "createUser") {
		t.Fatalf("unknown operation = %v", err)
	}
}

// TestResolveOperationDecoders: every registered decoder refuses an unknown body field, wrong path parameters and a
// value outside an enum with 422 before anything runs (ADR 0061 decision 3).
func TestResolveOperationDecoders(t *testing.T) {
	h := &handlers{}
	id := map[string]string{"id": "0193b6a6-3c4e-7000-8000-000000000001"}
	withID := map[string]bool{"updatePermissionProfile": true, "updateProfileAssignment": true, "addUserGroupMember": true,
		"setDeviceGroups": true, "approveDevice": true, "releaseDeviceQuarantine": true, "updateManagedFile": true,
		"updateSoftwareSource": true}
	for _, name := range slices.Sorted(maps.Keys(operations)) {
		right, wrong := map[string]string{}, id
		if withID[name] {
			right, wrong = id, map[string]string{}
		}
		if _, err := h.resolveOperation(name, right, json.RawMessage(`{"paddock_unknown_field":1}`)); !errors.Is(err, problem.InvalidRequestUnprocessed) {
			t.Errorf("%s with an unknown field: %v", name, err)
		}
		if _, err := h.resolveOperation(name, wrong, json.RawMessage(`{}`)); !errors.Is(err, problem.InvalidRequestUnprocessed) {
			t.Errorf("%s with wrong path parameters: %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"createPermissionProfile": `{"name":"x","class":"root"}`,
		"createProfileAssignment": `{"profile_id":"0193b6a6-3c4e-7000-8000-000000000001","subject_type":"everyone"}`,
		"createSoftwareSource":    `{"slug":"s","name":"S","uris":["https://x"],"signing_key":"k","fingerprint":"f","architectures":["sparc"]}`,
	} {
		if _, err := h.resolveOperation(name, map[string]string{}, json.RawMessage(body)); !errors.Is(err, problem.InvalidRequestUnprocessed) {
			t.Errorf("%s with a value outside the enum: %v", name, err)
		}
	}
	if _, err := h.resolveOperation("updateSoftwareSource", id, json.RawMessage(`{"kind":"rpm"}`)); !errors.Is(err, problem.InvalidRequestUnprocessed) {
		t.Errorf("updateSoftwareSource with an unknown kind: %v", err)
	}
}

// TestGateOperationNames: the names the generated strict handler hands gateOperations become the contract's operation
// IDs (the login and MCP session endpoints are plain handlers outside it), so every key of the registry maps is reached under its own name; gateRegistered holds exactly for those keys,
// and an operation outside them (retireDevice, the reproduction of review 1 finding M1) is not registered.
func TestGateOperationNames(t *testing.T) {
	src, err := os.ReadFile("adminapi/adminapi.gen.go")
	if err != nil {
		t.Fatal(err)
	}
	_, ids := contractOperations(t)
	named := map[string]bool{}
	for _, m := range regexp.MustCompile(`middleware\(handler, "([A-Za-z0-9]+)"\)`).FindAllStringSubmatch(string(src), -1) {
		id := lowerFirst(m[1])
		if !ids[id] {
			t.Errorf("generated name %s maps to %s, which is no operation of the contract", m[1], id)
		}
		named[id] = true
	}
	if len(named) < 300 {
		t.Fatalf("the generated handler names only %d operations", len(named))
	}
	for _, m := range []map[string]bool{boolKeys(operations), boolKeys(unrequestable), boolKeys(answersWithoutRequest)} {
		for id := range m {
			if !named[id] || !gateRegistered(id) {
				t.Errorf("%s: named %v, registered %v", id, named[id], gateRegistered(id))
			}
		}
	}
	registered := 0
	for id := range named {
		if gateRegistered(id) {
			registered++
		}
	}
	if want := len(operations) + len(unrequestable) + len(answersWithoutRequest); registered != want {
		t.Errorf("%d operations registered for the gate, want %d", registered, want)
	}
	if gateRegistered("retireDevice") {
		t.Error("retireDevice is registered for the gate")
	}
}

func boolKeys[V any](m map[string]V) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}
