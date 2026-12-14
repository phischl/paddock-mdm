package device_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/google/uuid"
	vk "github.com/valkey-io/valkey-go"

	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/escrow"
	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/pkg/revocation"
	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/domain/agentrelease"
	"github.com/phischl/paddock-mdm/server/internal/domain/enrollment"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/platform/mq"
	"github.com/phischl/paddock-mdm/server/internal/platform/ratelimit"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/valkeytest"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/device"
)

// fakePublisher records published messages; nack makes the broker refuse them, fail (if set) returns a
// connection-level error such as a confirm the request stopped waiting for, or nil to let the publish go through. It
// runs outside the lock, so a stalled publish can send another request from inside it.
type fakePublisher struct {
	mu   sync.Mutex
	msgs map[string][]mq.Message // by exchange
	nack bool
	fail func() error
}

func (f *fakePublisher) PublishBatch(_ context.Context, exchange string, msgs []mq.Message) ([]error, error) {
	f.mu.Lock()
	fail := f.fail
	f.mu.Unlock()
	if fail != nil {
		if err := fail(); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	res := make([]error, len(msgs))
	for i, m := range msgs {
		if f.nack {
			res[i] = mq.ErrNacked
			continue
		}
		if f.msgs == nil {
			f.msgs = map[string][]mq.Message{}
		}
		f.msgs[exchange] = append(f.msgs[exchange], m)
	}
	return res, nil
}

func (f *fakePublisher) last(t *testing.T) mq.Message {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	ms := f.msgs[mq.ExchangeIngest]
	if len(ms) == 0 {
		t.Fatal("nothing published")
	}
	return ms[len(ms)-1]
}

type fakePresigner struct{}

func (fakePresigner) PresignGet(_ context.Context, key string, ttl time.Duration) (string, error) {
	return "https://bundles.test/paddock-bundles/" + key + "?X-Amz-Expires=" + strconv.Itoa(int(ttl.Seconds())), nil
}

func (fakePresigner) PresignPut(_ context.Context, key string, size int64, ttl time.Duration) (string, error) {
	return "https://bundles.test/paddock-escrow/" + key + "?X-Amz-Expires=" + strconv.Itoa(int(ttl.Seconds())) +
		"&size=" + strconv.FormatInt(size, 10), nil
}

type env struct {
	t       *testing.T
	handler http.Handler
	cache   *devicecache.Cache
	valkey  vk.Client
	pub     *fakePublisher
	router  routers.Router
	now     time.Time
	org     uuid.UUID
}

func newEnv(t *testing.T, perKey, perIP int) *env {
	t.Helper()
	return newEnvTrusting(t, perKey, perIP, nil)
}

// newEnvTrusting is newEnv with trusted proxies (plan M7a decision 5); opts change the dependencies further.
func newEnvTrusting(t *testing.T, perKey, perIP int, trusted []netip.Prefix, opts ...func(*device.Deps)) *env {
	t.Helper()
	vc := valkeytest.Start(t).Client(t)
	e := &env{t: t, cache: devicecache.New(vc), valkey: vc, pub: &fakePublisher{},
		now: time.Now().Truncate(time.Second), org: uuid.New()}
	deps := device.Deps{
		Cache: e.cache, Publisher: e.pub, Presigner: fakePresigner{}, Artifacts: fakePresigner{}, Escrow: fakePresigner{},
		RateLimits: ratelimit.NewValkeyStore(vc), PerKeyLimit: perKey, PerIPLimit: perIP,
		Now: func() time.Time { return e.now }, CheckinDelay: func() int { return 300 }, TrustedProxies: trusted,
	}
	for _, opt := range opts {
		opt(&deps)
	}
	e.handler = device.NewHandler(deps)
	_, file, _, _ := runtime.Caller(0)
	doc, err := openapi3.NewLoader().LoadFromFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "..", "api", "openapi", "device.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	doc.Servers = openapi3.Servers{{URL: "https://device.test"}}
	if e.router, err = legacy.NewRouter(doc); err != nil {
		t.Fatal(err)
	}
	return e
}

// client is a device key.
type client struct {
	key   *ecdsa.PrivateKey
	spki  []byte
	keyID string
}

func newClient(t *testing.T) client {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := protocol.MarshalPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return client{key: key, spki: spki, keyID: protocol.KeyID(spki)}
}

// request is one signed device request; mutate changes it after signing.
type request struct {
	method, path, signedPath string
	body                     any
	device                   string
	seq                      int64
	signedAt                 time.Time
	mutate                   func(r *http.Request, body *[]byte)
	skipReqCheck             bool
	skipRespCheck            bool // the device contract documents no 500
}

type result struct {
	status int
	header http.Header
	body   []byte
}

func (r result) problem(t *testing.T) protocol.Problem {
	t.Helper()
	var p protocol.Problem
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatalf("not a problem: %s", r.body)
	}
	return p
}

func (e *env) send(c client, rq request) result {
	e.t.Helper()
	var body []byte
	if rq.body != nil {
		body, _ = json.Marshal(rq.body)
	}
	signedPath := rq.signedPath
	if signedPath == "" {
		signedPath = rq.path
	}
	at := rq.signedAt
	if at.IsZero() {
		at = e.now
	}
	signReq := httptest.NewRequest(rq.method, "https://device.test"+signedPath, nil)
	if err := protocol.Sign(signReq, body, c.key, rq.device, c.keyID, rq.seq, at); err != nil {
		e.t.Fatal(err)
	}
	req := httptest.NewRequest(rq.method, "https://device.test"+rq.path, nil)
	req.Header = signReq.Header.Clone()
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if rq.mutate != nil {
		rq.mutate(req, &body)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	route, params, err := e.router.FindRoute(req)
	if err != nil {
		e.t.Fatalf("%s %s is not in the device contract: %v", rq.method, rq.path, err)
	}
	in := &openapi3filter.RequestValidationInput{Request: req, PathParams: params, Route: route,
		Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}}
	if !rq.skipReqCheck {
		if err := openapi3filter.ValidateRequest(context.Background(), in); err != nil {
			e.t.Fatalf("request violates the contract: %v", err)
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	res := result{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
	out := &openapi3filter.ResponseValidationInput{RequestValidationInput: in, Status: res.status, Header: res.header,
		Options: &openapi3filter.Options{IncludeResponseStatus: true}}
	out.SetBodyBytes(res.body)
	if rq.skipRespCheck {
		return res
	}
	if err := openapi3filter.ValidateResponse(context.Background(), out); err != nil {
		e.t.Fatalf("%s %s: response %d violates the contract: %v\n%s", rq.method, rq.path, res.status, err, res.body)
	}
	return res
}

func (e *env) expectProblem(r result, status int, code string) {
	e.t.Helper()
	if r.status != status {
		e.t.Fatalf("status %d, want %d: %s", r.status, status, r.body)
	}
	p := r.problem(e.t)
	if p.Code != code {
		e.t.Fatalf("code %s, want %s", p.Code, code)
	}
	if status == http.StatusUnauthorized && p.ServerTime == nil {
		e.t.Fatal("401 without server_time")
	}
}

// token caches an enrollment token and returns its secret.
func (e *env) token(revoked bool, expires time.Time) string {
	e.t.Helper()
	secret, hash, _ := enrollment.NewSecret()
	if err := e.cache.PutToken(context.Background(), hash, devicecache.Token{OrganizationID: e.org, Revoked: revoked, ExpiresAt: expires}, e.now); err != nil {
		e.t.Fatal(err)
	}
	return secret
}

func (e *env) enrollBody(c client, secret string) protocol.EnrollRequest {
	return protocol.EnrollRequest{Token: secret, PublicKey: base64.StdEncoding.EncodeToString(c.spki), KeyProtection: "file",
		Hostname: "lt-test", AgentVersion: "0.1.0", OSRelease: map[string]string{"id": "ubuntu"}}
}

// enrolled caches an identity key as the worker does and returns the device ID.
func (e *env) enrolled(c client, status string) uuid.UUID {
	e.t.Helper()
	id := uuid.New()
	if err := e.cache.PutDeviceKey(context.Background(), c.keyID, devicecache.DeviceKey{
		DeviceID: id, OrganizationID: e.org, Status: status, PublicKey: c.spki,
	}, 0); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func checkinBody(applied int64) protocol.CheckinRequest {
	return protocol.CheckinRequest{AppliedBundleVersion: applied, AgentVersion: "0.1.0", SchemaVersions: []int{1},
		Health: json.RawMessage(`{"reconcile":"ok"}`)}
}

func TestEnrollFlow(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	secret := e.token(false, e.now.Add(time.Hour))
	body := e.enrollBody(c, secret)
	body.EnrollmentMethod = protocol.EnrollmentAdopted
	res := e.send(c, request{method: "POST", path: "/v1/enroll", device: "enroll", body: body})
	if res.status != http.StatusAccepted {
		t.Fatalf("enroll: %d %s", res.status, res.body)
	}
	var acc protocol.EnrollAccepted
	_ = json.Unmarshal(res.body, &acc)
	msg := e.pub.last(t)
	var in ingest.Enroll
	if err := json.Unmarshal(msg.Body, &in); err != nil {
		t.Fatal(err)
	}
	if msg.MessageID != acc.EnrollmentID || msg.RoutingKey != "ingest.enroll."+e.org.String() || in.KeyID != c.keyID ||
		in.OrganizationID != e.org || !bytes.Equal(in.TokenSHA256, enrollment.HashSecret(secret)) || in.Hostname != "lt-test" ||
		in.EnrollmentMethod != protocol.EnrollmentAdopted {
		t.Fatalf("published %s %s %+v", msg.MessageID, msg.RoutingKey, in)
	}

	status := func() protocol.EnrollStatus {
		t.Helper()
		r := e.send(c, request{method: "GET", path: "/v1/enroll/" + acc.EnrollmentID, device: "enroll"})
		if r.status != http.StatusOK {
			t.Fatalf("status: %d %s", r.status, r.body)
		}
		var s protocol.EnrollStatus
		_ = json.Unmarshal(r.body, &s)
		return s
	}
	if s := status(); s.Status != "processing" {
		t.Fatalf("status %+v", s)
	}
	id := uuid.MustParse(acc.EnrollmentID)
	if err := e.cache.PutEnrollment(context.Background(), id, devicecache.Enrollment{KeyID: c.keyID, PublicKey: c.spki,
		OrganizationID: e.org, Status: "pending", DeviceID: id}, e.now); err != nil {
		t.Fatal(err)
	}
	if s := status(); s.Status != "pending" || s.DeviceID != acc.EnrollmentID {
		t.Fatalf("status %+v", s)
	}
	// An administrator approves: the worker caches the key, which makes the enrollment active.
	if err := e.cache.PutDeviceKey(context.Background(), c.keyID, devicecache.DeviceKey{DeviceID: id, OrganizationID: e.org,
		Status: "active", PublicKey: c.spki}, 0); err != nil {
		t.Fatal(err)
	}
	if s := status(); s.Status != "active" {
		t.Fatalf("status %+v", s)
	}

	other := newClient(t)
	e.expectProblem(e.send(other, request{method: "GET", path: "/v1/enroll/" + acc.EnrollmentID, device: "enroll"}),
		http.StatusUnauthorized, "invalid_signature")
	e.expectProblem(e.send(c, request{method: "GET", path: "/v1/enroll/" + uuid.NewString(), device: "enroll"}),
		http.StatusNotFound, "not_found")
}

// TestEnrollIntoDeletingOrganization: an enrollment the worker refused because its organization is deleting is
// answered with 401 identity_revoked (plan M17 amendment 2026-11-14 e point 11); another rejection keeps its answer.
func TestEnrollIntoDeletingOrganization(t *testing.T) {
	e := newEnv(t, 0, 0)
	for _, tc := range []struct {
		reason string
		status int
	}{{devicecache.ReasonOrganizationUnavailable, http.StatusUnauthorized}, {"token_exhausted", http.StatusOK}} {
		c := newClient(t)
		res := e.send(c, request{method: "POST", path: "/v1/enroll", device: "enroll",
			body: e.enrollBody(c, e.token(false, e.now.Add(time.Hour)))})
		if res.status != http.StatusAccepted {
			t.Fatalf("enroll: %d %s", res.status, res.body)
		}
		var acc protocol.EnrollAccepted
		_ = json.Unmarshal(res.body, &acc)
		if err := e.cache.PutEnrollment(context.Background(), uuid.MustParse(acc.EnrollmentID), devicecache.Enrollment{
			KeyID: c.keyID, PublicKey: c.spki, OrganizationID: e.org, Status: protocol.EnrollRejected, Reason: tc.reason,
		}, e.now); err != nil {
			t.Fatal(err)
		}
		r := e.send(c, request{method: "GET", path: "/v1/enroll/" + acc.EnrollmentID, device: "enroll"})
		if tc.status == http.StatusUnauthorized {
			e.expectProblem(r, http.StatusUnauthorized, "identity_revoked")
			continue
		}
		var s protocol.EnrollStatus
		_ = json.Unmarshal(r.body, &s)
		if r.status != tc.status || s.Status != protocol.EnrollRejected || s.Reason != tc.reason {
			t.Errorf("rejection %s: %d %+v", tc.reason, r.status, s)
		}
	}
}

func TestEnrollRejections(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	valid := e.token(false, e.now.Add(time.Hour))
	cases := map[string]struct {
		secret string
		mutate func(r *http.Request, body *[]byte)
		device string
		status int
		code   string
	}{
		"unknown token":  {secret: "guessed", status: 401, code: "invalid_token"},
		"revoked token":  {secret: e.token(true, e.now.Add(time.Hour)), status: 401, code: "invalid_token"},
		"expired token":  {secret: e.token(false, e.now.Add(time.Second)), status: 401, code: "invalid_token"},
		"device header":  {secret: valid, device: uuid.NewString(), status: 401, code: "invalid_signature"},
		"key of another": {secret: valid, status: 401, code: "invalid_signature", mutate: func(r *http.Request, _ *[]byte) { r.Header.Set(protocol.HeaderKeyID, newClient(t).keyID) }},
		"tampered body":  {secret: valid, status: 401, code: "invalid_signature", mutate: func(_ *http.Request, b *[]byte) { *b = bytes.Replace(*b, []byte("lt-test"), []byte("lt-evil"), 1) }},
		"invalid json":   {secret: valid, status: 400, code: "invalid_request", mutate: func(r *http.Request, b *[]byte) { *b = []byte("{"); resign(t, r, c, *b) }},
		"bad hostname": {secret: valid, status: 400, code: "invalid_request", mutate: func(r *http.Request, b *[]byte) {
			*b = bytes.Replace(*b, []byte(`"lt-test"`), []byte(`"a\nb"`), 1)
			resign(t, r, c, *b)
		}},
		// The method is asserted by the device (plan M11 decision 40): only the two known values pass.
		"unknown enrollment method": {secret: valid, status: 400, code: "invalid_request", mutate: func(r *http.Request, b *[]byte) {
			*b = bytes.Replace(*b, []byte(`"lt-test"`), []byte(`"lt-test","enrollment_method":"manual"`), 1)
			resign(t, r, c, *b)
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dev := tc.device
			if dev == "" {
				dev = "enroll"
			}
			if name == "expired token" {
				defer func(now time.Time) { e.now = now }(e.now)
				e.now = e.now.Add(2 * time.Second)
			}
			res := e.send(c, request{method: "POST", path: "/v1/enroll", device: dev, body: e.enrollBody(c, tc.secret), mutate: tc.mutate, skipReqCheck: true})
			e.expectProblem(res, tc.status, tc.code)
		})
	}
}

// resign signs the request again for a changed body, so the test reaches the check after the signature.
func resign(t *testing.T, r *http.Request, c client, body []byte) {
	t.Helper()
	h, _ := protocol.ParseHeaders(r.Header)
	signReq := httptest.NewRequest(r.Method, r.URL.String(), nil)
	if err := protocol.Sign(signReq, body, c.key, h.Device, h.KeyID, h.Seq, time.Unix(h.Timestamp, 0)); err != nil {
		t.Fatal(err)
	}
	r.Header = signReq.Header.Clone()
}

func TestCheckinAuthFailures(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	stranger := newClient(t)
	ok := request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0)}
	if r := e.send(c, ok); r.status != http.StatusOK {
		t.Fatalf("baseline: %d %s", r.status, r.body)
	}
	with := func(f func(*request)) request {
		r := ok
		f(&r)
		return r
	}
	cases := map[string]struct {
		c    client
		req  request
		code string
	}{
		"missing header": {c, with(func(r *request) {
			r.mutate = func(h *http.Request, _ *[]byte) { h.Header.Del(protocol.HeaderNonce) }
			r.skipReqCheck = true
		}), "invalid_signature"},
		"malformed header": {c, with(func(r *request) {
			r.mutate = func(h *http.Request, _ *[]byte) { h.Header.Set(protocol.HeaderSeq, "-1") }
			r.skipReqCheck = true
		}), "invalid_signature"},
		"unknown key":     {stranger, ok, "invalid_signature"},
		"other device id": {c, with(func(r *request) { r.device = uuid.NewString() }), "invalid_signature"},
		"wrong signature": {c, with(func(r *request) {
			r.mutate = func(h *http.Request, _ *[]byte) {
				other := httptest.NewRequest("POST", "https://device.test/v1/checkin", nil)
				_ = protocol.Sign(other, nil, stranger.key, id.String(), c.keyID, 0, e.now)
				h.Header.Set(protocol.HeaderSignature, other.Header.Get(protocol.HeaderSignature))
			}
		}), "invalid_signature"},
		"altered body": {c, with(func(r *request) {
			r.mutate = func(_ *http.Request, b *[]byte) {
				*b = bytes.Replace(*b, []byte(`"applied_bundle_version":0`), []byte(`"applied_bundle_version":9`), 1)
			}
		}), "invalid_signature"},
		"altered path":     {c, with(func(r *request) { r.signedPath = "/v1/events" }), "invalid_signature"},
		"altered query":    {c, with(func(r *request) { r.path, r.signedPath = "/v1/checkin?a=2", "/v1/checkin?a=1" }), "invalid_signature"},
		"old timestamp":    {c, with(func(r *request) { r.signedAt = e.now.Add(-301 * time.Second) }), "clock_skew"},
		"future timestamp": {c, with(func(r *request) { r.signedAt = e.now.Add(301 * time.Second) }), "clock_skew"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e.expectProblem(e.send(tc.c, tc.req), http.StatusUnauthorized, tc.code)
		})
	}
	for _, offset := range []time.Duration{-300 * time.Second, 300 * time.Second} {
		if r := e.send(c, with(func(r *request) { r.signedAt = e.now.Add(offset) })); r.status != http.StatusOK {
			t.Errorf("timestamp %s at the boundary rejected: %s", offset, r.body)
		}
	}

	t.Run("replayed nonce", func(t *testing.T) {
		var captured http.Header
		first := with(func(r *request) {
			r.mutate = func(h *http.Request, _ *[]byte) { captured = h.Header.Clone() }
		})
		if r := e.send(c, first); r.status != http.StatusOK {
			t.Fatalf("first: %s", r.body)
		}
		replay := with(func(r *request) {
			r.mutate = func(h *http.Request, _ *[]byte) { h.Header = captured }
		})
		e.expectProblem(e.send(c, replay), http.StatusUnauthorized, "replay")
	})

	for _, status := range []string{"retired", "rejected", "revoked"} {
		t.Run(status, func(t *testing.T) {
			d := newClient(t)
			dev := e.enrolled(d, status)
			e.expectProblem(e.send(d, request{method: "POST", path: "/v1/checkin", device: dev.String(), body: checkinBody(0)}),
				http.StatusUnauthorized, "identity_revoked")
		})
	}
}

func TestCheckinSeqBundleAndClone(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	checkin := func(applied, seq int64) protocol.CheckinResponse {
		t.Helper()
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(applied), seq: seq})
		if r.status != http.StatusOK {
			t.Fatalf("checkin: %d %s", r.status, r.body)
		}
		var out protocol.CheckinResponse
		_ = json.Unmarshal(r.body, &out)
		return out
	}
	first := checkin(0, 0)
	if first.Seq != 1 || first.Bundle != nil || first.NextCheckinS != 300 {
		t.Fatalf("first checkin %+v", first)
	}
	var hb ingest.Heartbeat
	msg := e.pub.last(t)
	_ = json.Unmarshal(msg.Body, &hb)
	if msg.RoutingKey != "ingest.heartbeat."+e.org.String() || hb.DeviceID != id || hb.Seq != 1 || hb.CloneSuspected ||
		string(hb.Health) != `{"reconcile":"ok"}` || !slices.Equal(hb.SchemaVersions, []int{1}) {
		t.Fatalf("heartbeat %s %+v", msg.RoutingKey, hb)
	}
	// Schema versions are passed on bounded: plausible, distinct, at most 16 (plan M3a decision 14a).
	noisy := checkinBody(0)
	noisy.SchemaVersions = []int{2, 1, 2, 0, -5, 1001}
	if r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: noisy, seq: 1}); r.status != http.StatusOK {
		t.Fatalf("checkin: %d", r.status)
	}
	hb = ingest.Heartbeat{}
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if !slices.Equal(hb.SchemaVersions, []int{2, 1}) {
		t.Fatalf("schema versions %v", hb.SchemaVersions)
	}

	if err := e.cache.PutBundlePointer(context.Background(), id, devicecache.BundlePointer{Version: 3, SHA256: "abc", ObjectKey: "org/o/devices/d/bundles/3.dsse"}); err != nil {
		t.Fatal(err)
	}
	if out := checkin(0, 2); out.Bundle == nil || out.Bundle.Version != 3 || out.Bundle.SHA256 != "abc" ||
		!strings.Contains(out.Bundle.URL, "bundles/3.dsse") || !strings.Contains(out.Bundle.URL, "X-Amz-Expires=120") {
		t.Fatalf("bundle %+v", out.Bundle)
	}
	if out := checkin(3, 3); out.Bundle != nil {
		t.Fatalf("current device got a bundle %+v", out.Bundle)
	}

	// A lost response is tolerated; a clone that is two behind is reported.
	_ = checkin(3, 3)
	hb = ingest.Heartbeat{}
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if hb.CloneSuspected {
		t.Fatal("tolerance of one lost response violated")
	}
	_ = checkin(3, 2)
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if !hb.CloneSuspected || hb.ReportedSeq != 2 || hb.Seq != 6 {
		t.Fatalf("clone not suspected: %+v", hb)
	}
	if hb.ClockOffsetS != 0 {
		t.Fatalf("clock offset of an in-sync device: %d", hb.ClockOffsetS)
	}

	// The offset is server time minus the signed timestamp: a device 2 min behind is +120 (plan M8b decision 11).
	if r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(3), seq: 6, signedAt: e.now.Add(-2 * time.Minute)}); r.status != http.StatusOK {
		t.Fatalf("skewed checkin: %d %s", r.status, r.body)
	}
	hb = ingest.Heartbeat{}
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if hb.ClockOffsetS != 120 {
		t.Fatalf("clock offset %d, want 120", hb.ClockOffsetS)
	}

	q := newClient(t)
	qid := e.enrolled(q, "quarantined")
	if err := e.cache.PutBundlePointer(context.Background(), qid, devicecache.BundlePointer{Version: 1, SHA256: "x", ObjectKey: "k"}); err != nil {
		t.Fatal(err)
	}
	r := e.send(q, request{method: "POST", path: "/v1/checkin", device: qid.String(), body: checkinBody(0)})
	var out protocol.CheckinResponse
	_ = json.Unmarshal(r.body, &out)
	if r.status != http.StatusOK || out.Bundle != nil {
		t.Fatalf("quarantined device: %d %+v", r.status, out)
	}
}

// TestCheckinSeqNotRestored (PDK-475): after Valkey lost its data, a check-in that arrives before the worker restored
// the counter from device_status.last_seq is deferred with a 503 instead of restarting the sequence at 1, and the
// counter stays missing so the restore still applies.
func TestCheckinSeqNotRestored(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	if err := e.valkey.Do(ctx, e.valkey.B().Del().Key("seq:"+id.String()).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 41})
	e.expectProblem(r, http.StatusServiceUnavailable, "backpressure")
	if r.header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After on a deferred check-in")
	}
	if err := e.cache.RestoreSeq(ctx, id, 41); err != nil {
		t.Fatal(err)
	}
	r = e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 41})
	if r.status != http.StatusOK {
		t.Fatalf("checkin after the restore: %d %s", r.status, r.body)
	}
	var hb ingest.Heartbeat
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if hb.Seq != 42 || hb.CloneSuspected {
		t.Fatalf("heartbeat after the restore: %+v", hb)
	}
}

// TestCheckinFailureKeepsSeq: a check-in that fails after the gateway drew its sequence number (ingest queue full, a
// confirm the device stopped waiting for) carries no seq, so the number does not count as issued. Two such failures in
// a row once left a lab laptop two behind and quarantined it as a clone.
func TestCheckinFailureKeepsSeq(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	checkin := func(seq int64) result {
		t.Helper()
		return e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: seq})
	}
	if r := checkin(0); r.status != http.StatusOK {
		t.Fatalf("first checkin: %d %s", r.status, r.body)
	}
	e.pub.nack = true
	e.expectProblem(checkin(1), http.StatusServiceUnavailable, "backpressure")
	e.pub.nack = false
	// The device gives up waiting for the confirm: the request context is cancelled when the publish fails.
	ctx, cancel := context.WithCancel(context.Background())
	e.pub.fail = func() error { cancel(); return &net.OpError{Op: "read", Net: "tcp", Err: ctx.Err()} }
	r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 1,
		mutate: func(r *http.Request, _ *[]byte) { *r = *r.WithContext(ctx) }})
	e.expectProblem(r, http.StatusServiceUnavailable, "backpressure")
	e.pub.fail = nil
	if r := checkin(1); r.status != http.StatusOK {
		t.Fatalf("checkin after the failures: %d %s", r.status, r.body)
	}
	var hb ingest.Heartbeat
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if hb.CloneSuspected || hb.Seq != 2 || hb.ReportedSeq != 1 {
		t.Fatalf("failed check-ins consumed sequence numbers: %+v", hb)
	}

	// A number another holder of the identity drew and received meanwhile is never taken back. A bare draw no longer
	// counts for clone detection, so the other holder's check-in is delivered (PDK-590).
	if r := checkin(2); r.status != http.StatusOK {
		t.Fatalf("other holder's checkin: %d %s", r.status, r.body)
	}
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if hb.Seq != 3 || hb.CloneSuspected {
		t.Fatalf("other holder's checkin: %+v", hb)
	}
	if ok, err := e.cache.ReleaseSeq(context.Background(), id, 2); err != nil || ok {
		t.Fatalf("superseded number released: %v %v", ok, err)
	}
	if r := checkin(1); r.status != http.StatusOK {
		t.Fatalf("checkin: %d %s", r.status, r.body)
	}
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if !hb.CloneSuspected || hb.Seq != 4 {
		t.Fatalf("clone not suspected: %+v", hb)
	}
}

// TestCheckinAmbiguousPublishThenReconcile (PDK-475): a heartbeat whose publish was ambiguous (the device stopped
// waiting for the confirm after the frame was sent) can still be persisted as last_seq although the gateway released
// its number. The reconcile that follows leaves the live counter unchanged: raising it to that last_seq for two such
// rounds in a row would hand out numbers the device never received and quarantine it as a clone.
func TestCheckinAmbiguousPublishThenReconcile(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	if r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 0}); r.status != http.StatusOK {
		t.Fatalf("first checkin: %d %s", r.status, r.body)
	}
	for round := 1; round <= 2; round++ {
		cur, err := e.valkey.Do(ctx, e.valkey.B().Get().Key("seq:"+id.String()).Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		reqCtx, cancel := context.WithCancel(ctx)
		e.pub.fail = func() error { cancel(); return &net.OpError{Op: "read", Net: "tcp", Err: reqCtx.Err()} }
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 1,
			mutate: func(r *http.Request, _ *[]byte) { *r = *r.WithContext(reqCtx) }})
		e.expectProblem(r, http.StatusServiceUnavailable, "backpressure")
		e.pub.fail = nil
		// The broker routed the heartbeat anyway: ingest persists the drawn number as last_seq, and the reconcile
		// restores the counter from it (PutDeviceKey → RestoreSeq).
		if err := e.cache.RestoreSeq(ctx, id, cur+1); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	if r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 1}); r.status != http.StatusOK {
		t.Fatalf("checkin after the ambiguous rounds: %d %s", r.status, r.body)
	}
	var hb ingest.Heartbeat
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if hb.CloneSuspected || hb.ReportedSeq != 1 {
		t.Fatalf("healthy device suspected as a clone: %+v", hb)
	}
}

// TestCheckinStaleRestoreThenDrain (PDK-475, Review 3): after a cache loss the counter is restored from a last_seq that
// lags behind the device (heartbeats still queued), so the device receives numbers below the true last_seq. When the
// backlog drains and a reconcile runs, the live counter must not be raised to the drained last_seq: that would put it
// more than one ahead of the device and quarantine a healthy device as a clone. The reissued numbers are RR-97.
func TestCheckinStaleRestoreThenDrain(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	checkin := func(seq int64) ingest.Heartbeat {
		t.Helper()
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: seq})
		if r.status != http.StatusOK {
			t.Fatalf("checkin with seq %d: %d %s", seq, r.status, r.body)
		}
		var hb ingest.Heartbeat
		_ = json.Unmarshal(e.pub.last(t).Body, &hb)
		return hb
	}
	// The device holds 10; Valkey lost the counter and the restore reads a stale last_seq of 6 (PutDeviceKey →
	// RestoreSeq on the missing key).
	if err := e.valkey.Do(ctx, e.valkey.B().Del().Key("seq:"+id.String()).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := e.cache.RestoreSeq(ctx, id, 6); err != nil {
		t.Fatal(err)
	}
	if hb := checkin(10); hb.Seq != 7 || hb.CloneSuspected {
		t.Fatalf("checkin after the stale restore: %+v", hb)
	}
	// The backlog drains, so last_seq becomes 10, and the next reconcile restores the counter from it.
	if err := e.cache.RestoreSeq(ctx, id, 10); err != nil {
		t.Fatal(err)
	}
	if hb := checkin(7); hb.CloneSuspected || hb.ReportedSeq != 7 || hb.Seq != 8 {
		t.Fatalf("healthy device suspected as a clone after drain and reconcile: %+v", hb)
	}
}

// envelope is a stand-in for a signed command envelope; the gateway passes envelopes through unchanged.
func envelope(id uuid.UUID) json.RawMessage {
	return json.RawMessage(`{"payloadType":"application/vnd.paddock.command.v1+json","payload":"` +
		base64.StdEncoding.EncodeToString([]byte(id.String())) + `","signatures":[{"keyid":"command-signing:v1","sig":"AA=="}]}`)
}

// TestCheckinCommands: the check-in carries the unexpired commands of an active device oldest first and reports
// them as delivered in the heartbeat; a quarantined device gets none (plan M4a decision 3).
func TestCheckinCommands(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	first, second, expired := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for cmd, expires := range map[uuid.UUID]time.Time{first: e.now.Add(time.Hour), second: e.now.Add(time.Hour), expired: e.now} {
		if err := e.cache.PutCommand(ctx, id, cmd, devicecache.Command{ExpiresAt: expires, Envelope: envelope(cmd)}); err != nil {
			t.Fatal(err)
		}
	}
	r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0)})
	var out protocol.CheckinResponse
	if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK {
		t.Fatalf("checkin: %d %s", r.status, r.body)
	}
	if len(out.Commands) != 2 || string(out.Commands[0]) != string(envelope(first)) || string(out.Commands[1]) != string(envelope(second)) {
		t.Fatalf("commands %s", out.Commands)
	}
	var hb ingest.Heartbeat
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if !slices.Equal(hb.DeliveredCommands, []uuid.UUID{first, second}) {
		t.Fatalf("delivered %v", hb.DeliveredCommands)
	}
	if out.TimeTicket != nil {
		t.Fatalf("a time ticket before the first was issued: %s", out.TimeTicket)
	}
	// Plan M4c decision 14: every check-in carries the organization's newest time ticket, quarantined devices too.
	ticket := []byte(`{"payloadType":"application/vnd.paddock.time-ticket.v1+json","payload":"e30=","signatures":[{"keyid":"time-ticket:v1","sig":"c2ln"}]}`)
	if err := e.cache.PutTimeTicket(ctx, e.org, ticket, e.now, e.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	q := newClient(t)
	qid := e.enrolled(q, "quarantined")
	if err := e.cache.PutCommand(ctx, qid, first, devicecache.Command{ExpiresAt: e.now.Add(time.Hour), Envelope: envelope(first)}); err != nil {
		t.Fatal(err)
	}
	r = e.send(q, request{method: "POST", path: "/v1/checkin", device: qid.String(), body: checkinBody(0)})
	out = protocol.CheckinResponse{}
	if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK || out.Commands == nil || len(out.Commands) != 0 ||
		string(out.TimeTicket) != string(ticket) {
		t.Fatalf("quarantined device: %d %s", r.status, r.body)
	}
}

// TestCommandResult: a result is accepted for a pending command of the signing device, published once per status,
// repeated idempotently and refused with another status or for any other command (plan M4a decision 3).
func TestCommandResult(t *testing.T) {
	e := newEnv(t, 0, 0)
	c, other := newClient(t), newClient(t)
	id, otherID := e.enrolled(c, "active"), e.enrolled(other, "active")
	ctx := context.Background()
	cmd := uuid.Must(uuid.NewV7())
	if err := e.cache.PutCommand(ctx, id, cmd, devicecache.Command{ExpiresAt: e.now.Add(time.Hour), Envelope: envelope(cmd)}); err != nil {
		t.Fatal(err)
	}
	post := func(c client, dev uuid.UUID, cmd uuid.UUID, body any) result {
		t.Helper()
		return e.send(c, request{method: "POST", path: "/v1/commands/" + cmd.String() + "/result", device: dev.String(), body: body})
	}
	ok := protocol.CommandResult{Status: "succeeded", Result: json.RawMessage(`{"generation":2}`)}

	e.expectProblem(post(other, otherID, cmd, ok), http.StatusNotFound, "not_found")
	e.expectProblem(post(c, id, uuid.Must(uuid.NewV7()), ok), http.StatusNotFound, "not_found")
	if r := post(c, id, cmd, ok); r.status != http.StatusAccepted {
		t.Fatalf("result: %d %s", r.status, r.body)
	}
	msg := e.pub.last(t)
	var in ingest.CommandResult
	if err := json.Unmarshal(msg.Body, &in); err != nil || msg.RoutingKey != "ingest.command_result."+e.org.String() ||
		msg.MessageID != cmd.String()+":succeeded" || in.CommandID != cmd || in.DeviceID != id || in.Status != "succeeded" ||
		string(in.Result) != `{"generation":2}` {
		t.Fatalf("published %s %s %s", msg.RoutingKey, msg.MessageID, msg.Body)
	}
	// The worker removes the command once it recorded the result; the gateway still answers repeated posts.
	if err := e.cache.DeleteCommand(ctx, id, cmd); err != nil {
		t.Fatal(err)
	}
	published := len(e.pub.msgs[mq.ExchangeIngest])
	if r := post(c, id, cmd, ok); r.status != http.StatusAccepted || len(e.pub.msgs[mq.ExchangeIngest]) != published {
		t.Fatalf("repeated result: %d %s, %d messages", r.status, r.body, len(e.pub.msgs[mq.ExchangeIngest])-published)
	}
	e.expectProblem(post(c, id, cmd, protocol.CommandResult{Status: "failed"}), http.StatusConflict, "conflict")
	e.expectProblem(post(other, otherID, cmd, ok), http.StatusNotFound, "not_found")

	invalid := uuid.Must(uuid.NewV7())
	if err := e.cache.PutCommand(ctx, id, invalid, devicecache.Command{ExpiresAt: e.now.Add(time.Hour), Envelope: envelope(invalid)}); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"unknown status": `{"status":"done"}`, "result not an object": `{"status":"failed","result":[1]}`,
		"result too large": `{"status":"failed","result":{"x":"` + strings.Repeat("a", protocol.MaxCommandResult) + `"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			r := e.send(c, request{method: "POST", path: "/v1/commands/" + invalid.String() + "/result", device: id.String(),
				body: json.RawMessage(body), skipReqCheck: true})
			e.expectProblem(r, http.StatusBadRequest, "invalid_request")
		})
	}
}

// TestEscrow: an upload is validated and published to ingest.escrow; the status is pending until the worker sets
// it, and another device's status is not found (plan M4a decision 12).
func TestEscrow(t *testing.T) {
	e := newEnv(t, 0, 0)
	c, other := newClient(t), newClient(t)
	id, otherID := e.enrolled(c, "active"), e.enrolled(other, "active")
	escrowID := uuid.Must(uuid.NewV7())
	ct := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 512))
	body := map[string]any{"escrow_id": escrowID.String(), "kind": "admin_password", "generation": 2, "key_version": 1, "ciphertext": ct}
	r := e.send(c, request{method: "POST", path: "/v1/escrow", device: id.String(), body: body})
	if r.status != http.StatusAccepted || !strings.Contains(string(r.body), escrowID.String()) {
		t.Fatalf("upload: %d %s", r.status, r.body)
	}
	msg := e.pub.last(t)
	var in ingest.Escrow
	if err := json.Unmarshal(msg.Body, &in); err != nil || msg.RoutingKey != "ingest.escrow."+e.org.String() || msg.MessageID != escrowID.String() ||
		in.DeviceID != id || in.Generation != 2 || in.KeyVersion != 1 || len(in.Ciphertext) != 512 {
		t.Fatalf("published %s %s %+v", msg.RoutingKey, msg.MessageID, in)
	}
	status := func(c client, dev uuid.UUID) result {
		t.Helper()
		return e.send(c, request{method: "GET", path: "/v1/escrow/" + escrowID.String(), device: dev.String()})
	}
	if r := status(c, id); r.status != http.StatusOK || !strings.Contains(string(r.body), `"pending"`) {
		t.Fatalf("status before the worker: %d %s", r.status, r.body)
	}
	if err := e.cache.PutEscrowStatus(context.Background(), escrowID, id, "stored"); err != nil {
		t.Fatal(err)
	}
	if r := status(c, id); r.status != http.StatusOK || !strings.Contains(string(r.body), `"stored"`) {
		t.Fatalf("status after the worker: %d %s", r.status, r.body)
	}
	e.expectProblem(status(other, otherID), http.StatusNotFound, "not_found")

	for name, mutate := range map[string]func(map[string]any){
		"kind":   func(b map[string]any) { b["kind"] = "luks_keyfile" },
		"header": func(b map[string]any) { b["kind"] = "luks_header" },
		"extra":  func(b map[string]any) { b["sha256"] = strings.Repeat("a", 64) },
		// The conversion key of plan M8e travelled with its volume until PDK-247 found the refusal on a VM.
		"secret with a volume": func(b map[string]any) { b["kind"] = "luks_recovery_key"; b["volume"] = uuid.NewString() },
		"generation":           func(b map[string]any) { b["generation"] = 0 },
		"escrow_id":            func(b map[string]any) { b["escrow_id"] = "x" },
		"ciphertext":           func(b map[string]any) { b["ciphertext"] = base64.StdEncoding.EncodeToString(make([]byte, 4097)) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := map[string]any{}
			for k, v := range body {
				bad[k] = v
			}
			mutate(bad)
			r := e.send(c, request{method: "POST", path: "/v1/escrow", device: id.String(), body: bad, skipReqCheck: true})
			e.expectProblem(r, http.StatusBadRequest, "invalid_request")
		})
	}
}

func TestCheckinAgentUpdate(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	seq := int64(0)
	checkin := func(arch, version string) *protocol.AgentUpdate {
		t.Helper()
		body := checkinBody(0)
		body.Arch, body.AgentVersion = arch, version
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: body, seq: seq})
		if r.status != http.StatusOK {
			t.Fatalf("checkin: %d %s", r.status, r.body)
		}
		var out protocol.CheckinResponse
		_ = json.Unmarshal(r.body, &out)
		seq = out.Seq
		return out.AgentUpdate
	}
	if u := checkin("amd64", "1.0.0"); u != nil {
		t.Fatalf("offer without a rollout: %+v", u)
	}
	offer := agentrelease.Offer{Version: "1.1.0", Status: agentrelease.RolloutRunning, Waves: []int{100},
		Artifacts: map[string]agentrelease.Artifact{"amd64": {SHA256: "ab12", Size: 42, Minisig: "c2ln", ObjectKey: "releases/1.1.0/amd64/paddockd"}}}
	if err := e.cache.PutOffer(context.Background(), &offer); err != nil {
		t.Fatal(err)
	}
	u := checkin("amd64", "1.0.0")
	if u == nil || u.Version != "1.1.0" || u.SHA256 != "ab12" || u.Size != 42 || u.Minisig != "c2ln" ||
		!strings.Contains(u.URL, "releases/1.1.0/amd64/paddockd") || !strings.Contains(u.URL, "X-Amz-Expires=300") {
		t.Fatalf("offer %+v", u)
	}
	for _, tc := range []struct{ arch, version string }{{"amd64", "1.1.0"}, {"arm64", "1.0.0"}, {"", "1.0.0"}} {
		if u := checkin(tc.arch, tc.version); u != nil {
			t.Fatalf("arch %q version %q offered %+v", tc.arch, tc.version, u)
		}
	}
	offer.Status = agentrelease.RolloutHalted
	_ = e.cache.PutOffer(context.Background(), &offer)
	if u := checkin("amd64", "1.0.0"); u != nil {
		t.Fatalf("halted rollout offered %+v", u)
	}
	offer.Status, offer.Waves = agentrelease.RolloutRunning, []int{agentrelease.Bucket(id), 100}
	_ = e.cache.PutOffer(context.Background(), &offer)
	if u := checkin("amd64", "1.0.0"); u != nil {
		t.Fatal("offered to a device outside the current wave")
	}
	// Update now (plan M8d decision 27): a request for the offered version lifts the wave and marks the offer.
	requestedAt := e.now.Add(-time.Minute).UTC().Truncate(time.Second)
	if err := e.cache.PutUpdateRequest(context.Background(), id, "1.0.9", requestedAt, e.now); err != nil {
		t.Fatal(err)
	}
	if u := checkin("amd64", "1.0.0"); u != nil {
		t.Fatalf("a request for another version lifted the wave: %+v", u)
	}
	_ = e.cache.PutUpdateRequest(context.Background(), id, "1.1.0", requestedAt, e.now)
	if u := checkin("amd64", "1.0.0"); u == nil || !u.Requested || u.RequestedAt == nil || !u.RequestedAt.Equal(requestedAt) {
		t.Fatalf("requested offer %+v", u)
	}
	// A requested device on the version keeps the request (review finding 5): its own version, marked requested, so
	// that it may upgrade paddock-supervisor and fleetd under the manual policy.
	if u := checkin("amd64", "1.1.0"); u == nil || u.Version != "1.1.0" || !u.Requested || !u.RequestedAt.Equal(requestedAt) {
		t.Fatalf("requested device on the version: %+v", u)
	}
	if u := checkin("arm64", "1.1.0"); u != nil {
		t.Fatalf("requested device on the version without an artifact: %+v", u)
	}
	offer.Status = agentrelease.RolloutHalted
	_ = e.cache.PutOffer(context.Background(), &offer)
	for _, version := range []string{"1.0.0", "1.1.0"} {
		if u := checkin("amd64", version); u != nil {
			t.Fatalf("halted rollout offered to a requested device on %s: %+v", version, u)
		}
	}
	_ = e.cache.DeleteUpdateRequest(context.Background(), id)
	_ = e.cache.PutOffer(context.Background(), nil)
	if u := checkin("amd64", "1.0.0"); u != nil {
		t.Fatal("offered after the offer was deleted")
	}
}

// TestCheckinOutsideWindow (ADR 0013 amendment 2026-11-04, plan M16 decision 4a): an agent outside the support window
// gets the agent update of the current rollout regardless of its wave, unmarked, and no bundle; of its commands only the
// safety commands, revocation tokens and delete_self_lock (PDK-765), reported as delivered, even behind more withheld
// commands than one response carries. Its heartbeat is still published. Inside the window nothing changes.
func TestCheckinOutsideWindow(t *testing.T) {
	const maxCommandsPerCheckin = 20 // the gateway's cap per check-in response
	window := []string{"0.1.0-alpha.7", "0.1.0-alpha.8", "0.1.0-alpha.9"}
	e := newEnvTrusting(t, 0, 0, nil, func(d *device.Deps) {
		d.AgentOutsideWindow = func(v string) bool { return buildinfo.Outside(window, v) }
	})
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	commandEnvelope := func(typ string) json.RawMessage {
		return json.RawMessage(`{"payloadType":"` + command.PayloadType + `","payload":"` +
			base64.StdEncoding.EncodeToString([]byte(`{"type":"`+typ+`"}`)) + `","signatures":[{"keyid":"command-signing:v1","sig":"AA=="}]}`)
	}
	// More withheld commands than one response carries, all older than the safety commands: the filter must run before
	// the cap, or they would push a Lock out (Review 3 minor 3).
	for i := range maxCommandsPerCheckin {
		cmd := uuid.Must(uuid.NewV7())
		env := envelope(cmd)
		if i%2 == 0 {
			env = commandEnvelope(command.TypeRotateAdminPassword)
		}
		if err := e.cache.PutCommand(ctx, id, cmd, devicecache.Command{ExpiresAt: e.now.Add(time.Hour), Envelope: env}); err != nil {
			t.Fatal(err)
		}
	}
	lock, disarm := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	disarmEnvelope := commandEnvelope(command.TypeDeleteSelfLock)
	if err := e.cache.PutCommand(ctx, id, disarm, devicecache.Command{ExpiresAt: e.now.Add(time.Hour), Envelope: disarmEnvelope}); err != nil {
		t.Fatal(err)
	}
	lockEnvelope := json.RawMessage(`{"payloadType":"` + revocation.PayloadType + `","payload":"` +
		base64.StdEncoding.EncodeToString([]byte(lock.String())) + `","signatures":[{"keyid":"revocation-signing:v1","sig":"AA=="}]}`)
	if err := e.cache.PutCommand(ctx, id, lock, devicecache.Command{ExpiresAt: e.now.Add(time.Hour), Envelope: lockEnvelope}); err != nil {
		t.Fatal(err)
	}
	if err := e.cache.PutBundlePointer(ctx, id, devicecache.BundlePointer{Version: 3, SHA256: "abc", ObjectKey: "org/o/devices/d/bundles/3.dsse"}); err != nil {
		t.Fatal(err)
	}
	// The device's bucket is outside the only wave but the last: the out-of-window answer ignores waves.
	offer := agentrelease.Offer{Version: "0.1.0-alpha.9", Status: agentrelease.RolloutRunning, Waves: []int{agentrelease.Bucket(id), 100},
		Artifacts: map[string]agentrelease.Artifact{"amd64": {SHA256: "ab12", Size: 42, Minisig: "c2ln", ObjectKey: "releases/a9/amd64/paddockd"}}}
	if err := e.cache.PutOffer(ctx, &offer); err != nil {
		t.Fatal(err)
	}
	seq := int64(0)
	checkin := func(version string) protocol.CheckinResponse {
		t.Helper()
		body := checkinBody(0)
		body.Arch, body.AgentVersion = "amd64", version
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: body, seq: seq})
		var out protocol.CheckinResponse
		if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK {
			t.Fatalf("checkin %s: %d %s", version, r.status, r.body)
		}
		seq = out.Seq
		return out
	}
	out := checkin("0.1.0-alpha.6")
	if u := out.AgentUpdate; u == nil || u.Version != "0.1.0-alpha.9" || u.Requested || u.RequestedAt != nil {
		t.Fatalf("outside the window: agent update %+v", u)
	}
	// The revocation token and delete_self_lock still reach the device; the other commands and the bundle stay
	// withheld (PDK-765).
	if out.Bundle != nil || len(out.Commands) != 2 || !bytes.Equal(out.Commands[0], lockEnvelope) || !bytes.Equal(out.Commands[1], disarmEnvelope) {
		t.Fatalf("outside the window: bundle %+v commands %s", out.Bundle, out.Commands)
	}
	var hb ingest.Heartbeat
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if hb.DeviceID != id || hb.AgentVersion != "0.1.0-alpha.6" || !slices.Equal(hb.DeliveredCommands, []uuid.UUID{lock, disarm}) {
		t.Fatalf("outside the window: heartbeat %+v", hb)
	}
	for _, version := range []string{"0.1.0-alpha.7", "0.0.0-devicesim"} {
		out = checkin(version)
		if out.AgentUpdate != nil || out.Bundle == nil || out.Bundle.Version != 3 || len(out.Commands) != maxCommandsPerCheckin {
			t.Fatalf("inside the window (%s): %+v", version, out)
		}
	}
}

func TestEvents(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ev := func(typ string) protocol.Event {
		return protocol.Event{EventSeq: 1, Type: typ, OccurredAt: e.now, Data: json.RawMessage(`{"bundle_version":3}`)}
	}
	post := func(events []protocol.Event, skip bool) result {
		return e.send(c, request{method: "POST", path: "/v1/events", device: id.String(), body: protocol.EventsRequest{Events: events}, skipReqCheck: skip})
	}
	if r := post([]protocol.Event{ev("bundle.applied"), ev("config.drift_corrected")}, false); r.status != http.StatusAccepted {
		t.Fatalf("events: %d %s", r.status, r.body)
	}
	var batch ingest.Events
	msg := e.pub.last(t)
	_ = json.Unmarshal(msg.Body, &batch)
	if msg.RoutingKey != "ingest.event."+e.org.String() || len(batch.Events) != 2 || batch.DeviceID != id {
		t.Fatalf("published %s %+v", msg.RoutingKey, batch)
	}
	// The gateway admits software.request (plan M13c decision 9); its worker path opens the request.
	if r := post([]protocol.Event{ev(protocol.EventSoftwareRequest)}, false); r.status != http.StatusAccepted {
		t.Fatalf("software.request: %d %s", r.status, r.body)
	}
	// The contract and the gateway know software.request_withdrawn (PDK-811b): it is forwarded with its data.
	if r := post([]protocol.Event{ev(protocol.EventSoftwareRequestWithdrawn)}, false); r.status != http.StatusAccepted {
		t.Fatalf("software.request_withdrawn: %d %s", r.status, r.body)
	}
	batch = ingest.Events{}
	_ = json.Unmarshal(e.pub.last(t).Body, &batch)
	if len(batch.Events) != 1 || batch.Events[0].Type != protocol.EventSoftwareRequestWithdrawn || batch.Events[0].Data == nil {
		t.Fatalf("software.request_withdrawn: published %+v", batch)
	}
	// An unknown type from a newer agent is forwarded without its data and the rest of the batch is accepted, so the
	// device does not resend it forever (PDK-995); the worker claims its number.
	for _, events := range [][]protocol.Event{{ev("bundle.applied"), ev("rm -rf")}, {ev("future.event")}} {
		if r := post(events, true); r.status != http.StatusAccepted {
			t.Fatalf("unknown type: %d %s", r.status, r.body)
		}
		batch = ingest.Events{}
		_ = json.Unmarshal(e.pub.last(t).Body, &batch)
		last := batch.Events[len(batch.Events)-1]
		if len(batch.Events) != len(events) || last.Type != events[len(events)-1].Type || last.Data != nil ||
			(len(events) > 1 && batch.Events[0].Data == nil) {
			t.Fatalf("unknown type: published %+v", batch)
		}
	}
	unknownSeq := ev("future.event")
	unknownSeq.EventSeq = -1
	e.expectProblem(post([]protocol.Event{unknownSeq}, true), http.StatusBadRequest, "invalid_request")
	many := make([]protocol.Event, 501)
	for i := range many {
		many[i] = ev("bundle.applied")
	}
	e.expectProblem(post(many, true), http.StatusBadRequest, "invalid_request")
	big := []protocol.Event{{EventSeq: 1, Type: "bundle.applied", OccurredAt: e.now, Data: json.RawMessage(`{"x":"` + strings.Repeat("a", 1<<20) + `"}`)}}
	e.expectProblem(post(big, true), http.StatusRequestEntityTooLarge, "payload_too_large")
}

func TestBackpressureAndRateLimits(t *testing.T) {
	e := newEnv(t, 2, 5)
	c := newClient(t)
	id := e.enrolled(c, "active")
	checkin := func(cl client, dev uuid.UUID) result {
		return e.send(cl, request{method: "POST", path: "/v1/checkin", device: dev.String(), body: checkinBody(0)})
	}
	e.pub.nack = true
	r := checkin(c, id)
	e.expectProblem(r, http.StatusServiceUnavailable, "backpressure")
	if r.header.Get("Retry-After") == "" {
		t.Fatal("503 without Retry-After")
	}
	e.pub.nack = false
	if r := checkin(c, id); r.status != http.StatusOK {
		t.Fatalf("second: %d", r.status)
	}
	r = checkin(c, id)
	e.expectProblem(r, http.StatusTooManyRequests, "rate_limited")
	if r.header.Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	// The address limit (5) counts every request, including the rate-limited one above.
	d := newClient(t)
	did := e.enrolled(d, "active")
	if r := checkin(d, did); r.status != http.StatusOK {
		t.Fatalf("other key, same address: %d %s", r.status, r.body)
	}
	if r := checkin(d, did); r.status != http.StatusOK {
		t.Fatalf("other key, same address: %d %s", r.status, r.body)
	}
	e.expectProblem(checkin(d, did), http.StatusTooManyRequests, "rate_limited")
}

// TestValkeyStall: a Valkey that stops answering is a transient outage, answered 503 with Retry-After so the agent
// retries, never 500 (CI run of PR #87: "devicecache: rate limit: i/o timeout").
func TestValkeyStall(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	stall := e.valkey.B().ClientPause().Timeout(8000).All().Build()
	if err := e.valkey.Do(context.Background(), stall).Error(); err != nil {
		t.Fatal(err)
	}
	r := e.send(c, request{method: "POST", path: "/v1/events", device: id.String(), body: protocol.EventsRequest{
		Events: []protocol.Event{{EventSeq: 1, Type: "bundle.applied", OccurredAt: e.now, Data: json.RawMessage(`{}`)}},
	}})
	e.expectProblem(r, http.StatusServiceUnavailable, "backpressure")
	if r.header.Get("Retry-After") != "5" {
		t.Fatalf("Retry-After %q", r.header.Get("Retry-After"))
	}
}

// TestRateLimitClientAddress: the per-address limit keys on the derived client address — the canonical header of a
// trusted proxy counts, any header of an untrusted peer does not (plan M7a decision 5).
func TestRateLimitClientAddress(t *testing.T) {
	checkin := func(e *env, headers map[string]string) result {
		c := newClient(t)
		id := e.enrolled(c, "active")
		return e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0),
			mutate: func(r *http.Request, _ *[]byte) {
				for k, v := range headers {
					r.Header.Set(k, v)
				}
			}})
	}
	// httptest requests come from 192.0.2.1.
	trusted := newEnvTrusting(t, 10, 1, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		if r := checkin(trusted, map[string]string{"X-Paddock-Client-IP": ip}); r.status != http.StatusOK {
			t.Fatalf("trusted proxy, client %s: %d %s", ip, r.status, r.body)
		}
	}
	trusted.expectProblem(checkin(trusted, map[string]string{"X-Paddock-Client-IP": "198.51.100.1"}), http.StatusTooManyRequests, "rate_limited")

	untrusted := newEnv(t, 10, 1)
	if r := checkin(untrusted, map[string]string{"X-Paddock-Client-IP": "198.51.100.1"}); r.status != http.StatusOK {
		t.Fatalf("first: %d %s", r.status, r.body)
	}
	for _, h := range []string{"X-Paddock-Client-IP", "X-Forwarded-For", "CF-Connecting-IP"} {
		untrusted.expectProblem(checkin(untrusted, map[string]string{h: "198.51.100.9"}), http.StatusTooManyRequests, "rate_limited")
	}
}

// TestRateLimitIPv6Prefix: IPv6 clients are keyed by their /64 (plan M12h decision 7): a second address of the same
// /64 shares the budget, an address of another /64 does not.
func TestRateLimitIPv6Prefix(t *testing.T) {
	e := newEnvTrusting(t, 10, 1, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	checkin := func(ip string) result {
		c := newClient(t)
		id := e.enrolled(c, "active")
		return e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0),
			mutate: func(r *http.Request, _ *[]byte) { r.Header.Set("X-Paddock-Client-IP", ip) }})
	}
	if r := checkin("2001:db8:1:2::1"); r.status != http.StatusOK {
		t.Fatalf("first: %d %s", r.status, r.body)
	}
	e.expectProblem(checkin("2001:db8:1:2:ffff::9"), http.StatusTooManyRequests, "rate_limited")
	if r := checkin("2001:db8:1:3::1"); r.status != http.StatusOK {
		t.Fatalf("other /64: %d %s", r.status, r.body)
	}
}

// TestEscrowHeader: a header escrow is answered with a presigned PUT of the key the gateway chose for the device's
// organization and generation, and published with the facts of the sealed object (plan M4b decision 10).
func TestEscrowHeader(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	escrowID := uuid.Must(uuid.NewV7())
	body := map[string]any{"escrow_id": escrowID.String(), "kind": "luks_header", "generation": 3, "key_version": 2,
		"wrapped_dek": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 512)),
		"nonce":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 12)),
		"sha256":      strings.Repeat("ab", 32), "size": 1234567}
	r := e.send(c, request{method: "POST", path: "/v1/escrow", device: id.String(), body: body})
	key := "org/" + e.org.String() + "/devices/" + id.String() + "/luks-header/3.bin"
	var accepted struct {
		EscrowID  string `json:"escrow_id"`
		UploadURL string `json:"upload_url"`
	}
	if err := json.Unmarshal(r.body, &accepted); err != nil || r.status != http.StatusAccepted || accepted.EscrowID != escrowID.String() ||
		accepted.UploadURL != "https://bundles.test/paddock-escrow/"+key+"?X-Amz-Expires=600&size=1234567" {
		t.Fatalf("header: %d %s", r.status, r.body)
	}
	var in ingest.Escrow
	if err := json.Unmarshal(e.pub.last(t).Body, &in); err != nil || in.ObjectKey != key || in.Kind != "luks_header" || len(in.WrappedDEK) != 512 ||
		len(in.Nonce) != 12 || in.SHA256 != strings.Repeat("ab", 32) || in.Size != 1234567 || in.Ciphertext != nil || in.Generation != 3 {
		t.Fatalf("published %+v", in)
	}
	for name, mutate := range map[string]func(map[string]any){
		"ciphertext":  func(b map[string]any) { b["ciphertext"] = base64.StdEncoding.EncodeToString([]byte("x")) },
		"nonce":       func(b map[string]any) { b["nonce"] = base64.StdEncoding.EncodeToString(make([]byte, 16)) },
		"sha256":      func(b map[string]any) { b["sha256"] = strings.Repeat("AB", 32) },
		"size":        func(b map[string]any) { b["size"] = 32<<20 + 1 },
		"no size":     func(b map[string]any) { delete(b, "size") },
		"wrapped_dek": func(b map[string]any) { b["wrapped_dek"] = "%%%" },
		"volume":      func(b map[string]any) { b["volume"] = "/dev/sdb1" },
		"volume case": func(b map[string]any) { b["volume"] = "0D8F4C62-0000-4000-8000-0000000000BB" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := map[string]any{}
			for k, v := range body {
				bad[k] = v
			}
			mutate(bad)
			r := e.send(c, request{method: "POST", path: "/v1/escrow", device: id.String(), body: bad, skipReqCheck: true})
			e.expectProblem(r, http.StatusBadRequest, "invalid_request")
		})
	}
}

// TestEscrowHeaderVolume (PDK-009 decision 1): a header with a volume gets the object key below the volume's UUID and
// is published with it; a secret with a volume is refused.
func TestEscrowHeaderVolume(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	const volume = "0d8f4c62-0000-4000-8000-0000000000bb"
	body := map[string]any{"escrow_id": uuid.Must(uuid.NewV7()).String(), "kind": "luks_header", "generation": 4, "key_version": 1,
		"volume":      volume,
		"wrapped_dek": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 512)),
		"nonce":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 12)),
		"sha256":      strings.Repeat("ab", 32), "size": 100}
	r := e.send(c, request{method: "POST", path: "/v1/escrow", device: id.String(), body: body})
	key := "org/" + e.org.String() + "/devices/" + id.String() + "/luks-header/" + volume + "/4.bin"
	var accepted struct {
		UploadURL string `json:"upload_url"`
	}
	if err := json.Unmarshal(r.body, &accepted); err != nil || r.status != http.StatusAccepted ||
		accepted.UploadURL != "https://bundles.test/paddock-escrow/"+key+"?X-Amz-Expires=600&size=100" {
		t.Fatalf("header: %d %s", r.status, r.body)
	}
	var in ingest.Escrow
	if err := json.Unmarshal(e.pub.last(t).Body, &in); err != nil || in.ObjectKey != key || in.Volume == nil || in.Volume.String() != volume {
		t.Fatalf("published %+v", in)
	}
	secret := map[string]any{"escrow_id": uuid.Must(uuid.NewV7()).String(), "kind": "luks_recovery_key", "generation": 1, "key_version": 1,
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("x")), "volume": volume}
	e.expectProblem(e.send(c, request{method: "POST", path: "/v1/escrow", device: id.String(), body: secret, skipReqCheck: true}),
		http.StatusBadRequest, "invalid_request")
}

// revocationEnvelope is a revocation token of device as the revocation-issuer puts it into cmd:<device_id>.
func revocationEnvelope(t *testing.T, id, device uuid.UUID, action string, now time.Time) json.RawMessage {
	t.Helper()
	payload, err := revocation.Encode(revocation.Token{CommandID: id.String(), DeviceID: device.String(), OrganizationID: uuid.NewString(),
		RequestID: id.String(), Action: action, IssuedAt: now, ExpiresAt: now.Add(revocation.Lifetime)})
	if err != nil {
		t.Fatal(err)
	}
	env, err := dsse.New(revocation.PayloadType, payload, dsse.Signature{KeyID: "revocation-signing:v1", Sig: "AA=="}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// TestEscrowRefusedAfterDestroy (PDK-794): while cmd:<device_id> holds an unexpired Destroy token of the device, a
// LUKS header gets no presigned PUT and a recovery key or header is published flagged and without key material, so
// that the worker refuses it; an administrator password, a Lock, an expired Destroy and another device's Destroy
// change nothing.
func TestEscrowRefusedAfterDestroy(t *testing.T) {
	e := newEnv(t, 0, 0)
	c, other := newClient(t), newClient(t)
	id, otherID := e.enrolled(c, "active"), e.enrolled(other, "active")
	ctx := context.Background()
	put := func(device uuid.UUID, action string, expiresAt time.Time) {
		t.Helper()
		cmd := uuid.Must(uuid.NewV7())
		if err := e.cache.PutCommand(ctx, device, cmd, devicecache.Command{ExpiresAt: expiresAt,
			Envelope: revocationEnvelope(t, cmd, device, action, e.now)}); err != nil {
			t.Fatal(err)
		}
	}
	header := func() map[string]any {
		return map[string]any{"escrow_id": uuid.Must(uuid.NewV7()).String(), "kind": "luks_header", "generation": 3, "key_version": 1,
			"wrapped_dek": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 512)),
			"nonce":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 12)),
			"sha256":      strings.Repeat("ab", 32), "size": 100}
	}
	secret := func(kind string) map[string]any {
		return map[string]any{"escrow_id": uuid.Must(uuid.NewV7()).String(), "kind": kind, "generation": 2, "key_version": 1,
			"ciphertext": base64.StdEncoding.EncodeToString([]byte("x"))}
	}
	upload := func(c client, device uuid.UUID, body map[string]any) (escrow.Accepted, ingest.Escrow) {
		t.Helper()
		r := e.send(c, request{method: "POST", path: "/v1/escrow", device: device.String(), body: body})
		var accepted escrow.Accepted
		if err := json.Unmarshal(r.body, &accepted); err != nil || r.status != http.StatusAccepted || accepted.EscrowID != body["escrow_id"] {
			t.Fatalf("upload: %d %s", r.status, r.body)
		}
		var in ingest.Escrow
		if err := json.Unmarshal(e.pub.last(t).Body, &in); err != nil || in.EscrowID.String() != body["escrow_id"] {
			t.Fatalf("published %+v: %v", in, err)
		}
		return accepted, in
	}

	put(id, revocation.ActionLock, e.now.Add(time.Hour))
	put(id, revocation.ActionDestroy, e.now)
	put(otherID, revocation.ActionDestroy, e.now.Add(time.Hour))
	if accepted, in := upload(c, id, header()); accepted.UploadURL == "" || in.DestroyIssued || in.ObjectKey == "" {
		t.Fatalf("header under a Lock and an expired Destroy: %+v %+v", accepted, in)
	}

	put(id, revocation.ActionDestroy, e.now.Add(time.Hour))
	if accepted, in := upload(c, id, header()); accepted.UploadURL != "" || !in.DestroyIssued || in.ObjectKey != "" ||
		in.WrappedDEK != nil || in.Nonce != nil || in.Generation != 3 || in.Kind != "luks_header" {
		t.Fatalf("header under a Destroy: %+v %+v", accepted, in)
	}
	if _, in := upload(c, id, secret("luks_recovery_key")); !in.DestroyIssued || in.Ciphertext != nil {
		t.Fatalf("recovery key under a Destroy: %+v", in)
	}
	if _, in := upload(c, id, secret("admin_password")); in.DestroyIssued || len(in.Ciphertext) != 1 {
		t.Fatalf("administrator password under a Destroy: %+v", in)
	}
	if accepted, in := upload(other, otherID, header()); accepted.UploadURL != "" || !in.DestroyIssued {
		t.Fatalf("the other device's own Destroy: %+v %+v", accepted, in)
	}
}

// TestCheckinRetryWhileStalledKeepsSeq (PDK-590): a check-in stalls after the gateway drew its number (an AMQP write
// the broker blocks is not context-aware), the device gives up and retries, and the retry draws the next number before
// the stalled request fails. Its release then misses, because the counter has moved on. Two such rounds in a row leave
// two drawn numbers the device never received; the check-in that finally succeeds must not flag the genuine device as
// a clone, and a genuinely stale number must still be flagged afterwards.
func TestCheckinRetryWhileStalledKeepsSeq(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	checkin := func(seq int64) ingest.Heartbeat {
		t.Helper()
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: seq})
		if r.status != http.StatusOK {
			t.Fatalf("checkin with seq %d: %d %s", seq, r.status, r.body)
		}
		var hb ingest.Heartbeat
		_ = json.Unmarshal(e.pub.last(t).Body, &hb)
		return hb
	}
	if hb := checkin(0); hb.Seq != 1 {
		t.Fatalf("first checkin: %+v", hb)
	}
	// The device holds 1. Every stalled request sends the device's retry from inside its publish and fails only after
	// the retry returned, with its context cancelled, as the device stopped waiting long before:
	// draw 2 → draw 3 → draw 4 → 4 delivered → release of 3 misses → release of 2 misses.
	var cancels []context.CancelFunc
	send := func() result {
		reqCtx, cancel := context.WithCancel(ctx)
		cancels = append(cancels, cancel)
		return e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 1,
			mutate: func(r *http.Request, _ *[]byte) { *r = *r.WithContext(reqCtx) }})
	}
	attempt := 0
	var retries [2]result // by attempt: the first retry stalls as well, the second one goes through
	e.pub.fail = func() error {
		attempt++
		if attempt > 2 {
			return nil
		}
		stalled, retry := cancels[attempt-1], attempt-1
		retries[retry] = send()
		stalled()
		return &net.OpError{Op: "write", Net: "tcp", Err: context.Canceled}
	}
	first := send()
	e.pub.fail = nil
	if attempt != 3 {
		t.Fatalf("%d publish attempts, want 3", attempt)
	}
	e.expectProblem(first, http.StatusServiceUnavailable, "backpressure")
	e.expectProblem(retries[0], http.StatusServiceUnavailable, "backpressure")
	if retries[1].status != http.StatusOK {
		t.Fatalf("second retry: %d %s", retries[1].status, retries[1].body)
	}
	if cur, err := e.valkey.Do(ctx, e.valkey.B().Get().Key("seq:"+id.String()).Build()).AsInt64(); err != nil || cur != 4 {
		t.Fatalf("counter after the stalled rounds: %d %v, want 4 (both releases miss)", cur, err)
	}
	var hb ingest.Heartbeat
	_ = json.Unmarshal(e.pub.last(t).Body, &hb)
	if hb.CloneSuspected || hb.Seq != 4 || hb.ReportedSeq != 1 {
		t.Fatalf("genuine device suspected as a clone after two stalled check-ins: %+v", hb)
	}
	// Clone detection stays effective: the device holds 4; one lost response is tolerated, an older number is not.
	if hb := checkin(3); hb.CloneSuspected || hb.Seq != 5 {
		t.Fatalf("one lost response not tolerated: %+v", hb)
	}
	if hb := checkin(2); !hb.CloneSuspected || hb.Seq != 6 {
		t.Fatalf("stale number not flagged: %+v", hb)
	}
}

// TestCheckinAbandonedAfterPublishKeepsSeq (PDK-590): a publish that goes through after the device gave up does not
// count as delivered; the number is released and the device's next check-in with its old number is not flagged, even
// after two such rounds.
func TestCheckinAbandonedAfterPublishKeepsSeq(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	checkin := func(seq int64) ingest.Heartbeat {
		t.Helper()
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: seq})
		if r.status != http.StatusOK {
			t.Fatalf("checkin with seq %d: %d %s", seq, r.status, r.body)
		}
		var hb ingest.Heartbeat
		_ = json.Unmarshal(e.pub.last(t).Body, &hb)
		return hb
	}
	delivered := func() string {
		t.Helper()
		v, err := e.valkey.Do(ctx, e.valkey.B().Get().Key("sd:"+id.String()).Build()).ToString()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	counter := func() int64 {
		t.Helper()
		n, err := e.valkey.Do(ctx, e.valkey.B().Get().Key("seq:"+id.String()).Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	abandoned := func() {
		t.Helper()
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		e.pub.fail = func() error { cancel(); return nil }
		defer func() { e.pub.fail = nil }()
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 1,
			mutate: func(r *http.Request, _ *[]byte) { *r = *r.WithContext(reqCtx) }})
		e.expectProblem(r, http.StatusServiceUnavailable, "backpressure")
		if r.header.Get("Retry-After") != "" {
			t.Fatalf("Retry-After %q on an abandoned request", r.header.Get("Retry-After"))
		}
	}
	if hb := checkin(0); hb.Seq != 1 || delivered() != "1" {
		t.Fatalf("first checkin: %+v", hb)
	}
	abandoned()
	if delivered() != "1" || counter() != 1 {
		t.Fatalf("abandoned check-in counted: sd %s, counter %d", delivered(), counter())
	}
	if hb := checkin(1); hb.CloneSuspected || hb.Seq != 2 || hb.ExpectedSeq != 1 {
		t.Fatalf("checkin after the abandoned one: %+v", hb)
	}
	abandoned()
	abandoned()
	if delivered() != "2" || counter() != 2 {
		t.Fatalf("abandoned check-ins counted: sd %s, counter %d", delivered(), counter())
	}
	if hb := checkin(1); hb.CloneSuspected || hb.Seq != 3 || hb.ExpectedSeq != 2 {
		t.Fatalf("genuine device suspected after two abandoned check-ins: %+v", hb)
	}
}

// TestCheckinWithoutDeliveredSeqNotFlagged (PDK-590, option a): without sd:<device> (a device not seen since the
// upgrade, a cache loss) a check-in is never flagged and seeds sd:; the next round with a gap is flagged again.
func TestCheckinWithoutDeliveredSeqNotFlagged(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	checkin := func(seq int64) ingest.Heartbeat {
		t.Helper()
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: seq})
		if r.status != http.StatusOK {
			t.Fatalf("checkin with seq %d: %d %s", seq, r.status, r.body)
		}
		var hb ingest.Heartbeat
		_ = json.Unmarshal(e.pub.last(t).Body, &hb)
		return hb
	}
	checkin(0)
	checkin(1)
	if hb := checkin(2); hb.Seq != 3 || hb.CloneSuspected {
		t.Fatalf("checkin: %+v", hb)
	}
	if err := e.valkey.Do(ctx, e.valkey.B().Del().Key("sd:"+id.String()).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if hb := checkin(1); hb.CloneSuspected || hb.Seq != 4 || hb.ExpectedSeq != 0 {
		t.Fatalf("flagged without sd: %+v", hb)
	}
	if v, err := e.valkey.Do(ctx, e.valkey.B().Get().Key("sd:"+id.String()).Build()).AsInt64(); err != nil || v != 4 {
		t.Fatalf("sd: not seeded: %d %v", v, err)
	}
	if hb := checkin(2); !hb.CloneSuspected || hb.Seq != 5 || hb.ExpectedSeq != 4 {
		t.Fatalf("gap after seeding sd: not flagged: %+v", hb)
	}
}

// TestCheckinCacheLossAfterAbandonedPublishes (PDK-590, external review finding 1): a stalled check-in and its stalled
// retry both publish after the device gave up, so ingest persists their numbers as last_seq although both were
// released and the device still holds 1. Valkey is then lost: PDK-475 restores seq: from that last_seq, sd: is gone.
// The genuine device reporting its real, lower number must not be flagged.
func TestCheckinCacheLossAfterAbandonedPublishes(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	checkin := func(seq int64) ingest.Heartbeat {
		t.Helper()
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: seq})
		if r.status != http.StatusOK {
			t.Fatalf("checkin with seq %d: %d %s", seq, r.status, r.body)
		}
		var hb ingest.Heartbeat
		_ = json.Unmarshal(e.pub.last(t).Body, &hb)
		return hb
	}
	if hb := checkin(0); hb.Seq != 1 {
		t.Fatalf("first checkin: %+v", hb)
	}
	// Draw 2 (stalled) → the retry draws 3 and stalls too; both publishes go through after the device gave up.
	var cancels []context.CancelFunc
	send := func() result {
		reqCtx, cancel := context.WithCancel(ctx)
		cancels = append(cancels, cancel)
		return e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 1,
			mutate: func(r *http.Request, _ *[]byte) { *r = *r.WithContext(reqCtx) }})
	}
	attempt := 0
	var retry result
	e.pub.fail = func() error {
		attempt++
		own := attempt
		if own == 1 {
			retry = send()
		}
		cancels[own-1]()
		return nil
	}
	first := send()
	e.pub.fail = nil
	e.expectProblem(first, http.StatusServiceUnavailable, "backpressure")
	e.expectProblem(retry, http.StatusServiceUnavailable, "backpressure")
	var lastSeq int64 // what ingest persists: greatest(seq) over the published heartbeats
	e.pub.mu.Lock()
	for _, m := range e.pub.msgs[mq.ExchangeIngest] {
		var hb ingest.Heartbeat
		_ = json.Unmarshal(m.Body, &hb)
		lastSeq = max(lastSeq, hb.Seq)
	}
	e.pub.mu.Unlock()
	if lastSeq != 3 {
		t.Fatalf("persisted last_seq %d, want 3", lastSeq)
	}
	for _, key := range []string{"seq:", "sd:"} {
		if err := e.valkey.Do(ctx, e.valkey.B().Del().Key(key+id.String()).Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.cache.RestoreSeq(ctx, id, lastSeq); err != nil {
		t.Fatal(err)
	}
	if hb := checkin(1); hb.CloneSuspected || hb.Seq != 4 || hb.ReportedSeq != 1 {
		t.Fatalf("genuine device suspected as a clone after a cache loss: %+v", hb)
	}
	if hb := checkin(2); !hb.CloneSuspected || hb.Seq != 5 {
		t.Fatalf("stale number not flagged once sd: is seeded: %+v", hb)
	}
}

// TestCheckinDeliveredSeqCacheErrors (PDK-590): a failed read of sd: fails the check-in before a number is drawn; a
// failed raise of sd: is logged only and the check-in still succeeds (fail safe).
func TestCheckinDeliveredSeqCacheErrors(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	ctx := context.Background()
	sd := "sd:" + id.String()
	checkin := func() result {
		return e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0), seq: 1, skipRespCheck: true})
	}
	counter := func() int64 {
		t.Helper()
		n, err := e.valkey.Do(ctx, e.valkey.B().Get().Key("seq:"+id.String()).Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: checkinBody(0)}); r.status != http.StatusOK {
		t.Fatalf("first checkin: %d %s", r.status, r.body)
	}
	published := len(e.pub.msgs[mq.ExchangeIngest])

	if err := e.valkey.Do(ctx, e.valkey.B().Set().Key(sd).Value("not a number").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if r := checkin(); r.status != http.StatusInternalServerError {
		t.Fatalf("checkin with an unreadable sd: %d %s", r.status, r.body)
	}
	if counter() != 1 || len(e.pub.msgs[mq.ExchangeIngest]) != published {
		t.Fatalf("a number was drawn or published: counter %d", counter())
	}

	// sd: becomes unwritable while the publish is in flight, after it was read.
	if err := e.valkey.Do(ctx, e.valkey.B().Set().Key(sd).Value("1").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	e.pub.fail = func() error {
		return e.valkey.Do(ctx, e.valkey.B().Set().Key(sd).Value("not a number").Build()).Error()
	}
	r := checkin()
	e.pub.fail = nil
	if r.status != http.StatusOK {
		t.Fatalf("checkin with a failed raise of sd: %d %s", r.status, r.body)
	}
	var out protocol.CheckinResponse
	if err := json.Unmarshal(r.body, &out); err != nil || out.Seq != 2 {
		t.Fatalf("response %+v %v", out, err)
	}
	if v, err := e.valkey.Do(ctx, e.valkey.B().Get().Key(sd).Build()).ToString(); err != nil || v != "not a number" {
		t.Fatalf("sd: %q %v", v, err)
	}
}

// TestCheckinOSRelease (PDK-695): the gateway passes the reported ID and VERSION_ID on, drops everything else, and a
// check-in with garbage or without the field still succeeds (old agents).
func TestCheckinOSRelease(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	seq := int64(0)
	checkin := func(osr map[string]string) map[string]string {
		t.Helper()
		body := checkinBody(0)
		body.OSRelease = osr
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: body, seq: seq})
		if r.status != http.StatusOK {
			t.Fatalf("checkin: %d %s", r.status, r.body)
		}
		var out protocol.CheckinResponse
		_ = json.Unmarshal(r.body, &out)
		seq = out.Seq
		var hb ingest.Heartbeat
		_ = json.Unmarshal(e.pub.last(t).Body, &hb)
		return hb.OSRelease
	}
	got := checkin(map[string]string{"id": "ubuntu", "version_id": "26.04", "pretty_name": "Ubuntu 26.04 LTS"})
	if len(got) != 2 || got["id"] != "ubuntu" || got["version_id"] != "26.04" {
		t.Fatalf("os_release %v", got)
	}
	for name, in := range map[string]map[string]string{
		"absent": nil, "no version": {"id": "ubuntu"}, "garbage": {"id": "ubuntu\n", "version_id": "x y"},
		"too long": {"id": "ubuntu", "version_id": strings.Repeat("9", 65)},
	} {
		if got := checkin(in); got != nil {
			t.Errorf("%s: os_release %v passed on", name, got)
		}
	}
}

// TestCheckinWithFullSoftwareReport (PDK-700): the software report of 200 failing items with 120-character errors never
// makes a check-in fail, a body above the check-in limit is refused with 413, and another route keeps its 64 KiB.
func TestCheckinWithFullSoftwareReport(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	items := make([]protocol.SoftwareItem, protocol.MaxSoftwareItems)
	for i := range items {
		items[i] = protocol.SoftwareItem{CatalogEntryID: uuid.NewString(), Package: "package-" + strings.Repeat("x", 80), Intent: "required",
			State: "failed", Version: "1.2.3-4ubuntu5.6", Reason: "apt_failed", Error: strings.Repeat("e", 120)}
	}
	health, err := json.Marshal(map[string]any{"reconcile": "ok", "software": protocol.SoftwareHealth{Digest: strings.Repeat("a", 64), Items: &items, Truncated: true}})
	if err != nil {
		t.Fatal(err)
	}
	body := checkinBody(0)
	body.Health = health
	if size := len(health); size <= 64<<10 || size >= 96<<10 {
		t.Fatalf("the report is %d bytes: it must lie between the old and the new limit to prove the raise", size)
	}
	r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: body, seq: 0})
	if r.status != http.StatusOK {
		t.Fatalf("check-in with a full software report: %d %s", r.status, r.body)
	}
	var hb ingest.Heartbeat
	if err := json.Unmarshal(e.pub.last(t).Body, &hb); err != nil || len(hb.Health) != len(health) {
		t.Fatalf("heartbeat health %d bytes, want %d (%v)", len(hb.Health), len(health), err)
	}
	body.Health = json.RawMessage(`{"pad":"` + strings.Repeat("y", 97<<10) + `"}`)
	e.expectProblem(e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: body, seq: 1}),
		http.StatusRequestEntityTooLarge, "payload_too_large")
	// The raise is for the check-in alone: another route still refuses a body above 64 KiB.
	pad := protocol.CommandResult{Status: "succeeded", Result: json.RawMessage(`{"pad":"` + strings.Repeat("y", 65<<10) + `"}`)}
	e.expectProblem(e.send(c, request{method: "POST", path: "/v1/commands/" + uuid.NewString() + "/result", device: id.String(), body: pad}),
		http.StatusRequestEntityTooLarge, "payload_too_large")
}
