package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/platform/ratelimit"
)

// TestLoadOpenBaoAddr reads the address only: no AppRole file is required (plan M8u decision 9).
func TestLoadOpenBaoAddr(t *testing.T) {
	l := NewLoaderFrom(map[string]string{"PADDOCK_OPENBAO_ADDR": "https://openbao:8200"})
	if got := LoadOpenBaoAddr(l); got != "https://openbao:8200" || l.Err() != nil {
		t.Fatalf("LoadOpenBaoAddr = %q, err %v", got, l.Err())
	}
	l = NewLoaderFrom(map[string]string{})
	_ = LoadOpenBaoAddr(l)
	var missing *MissingError
	if !errors.As(l.Err(), &missing) || !reflect.DeepEqual(missing.Names, []string{"PADDOCK_OPENBAO_ADDR"}) {
		t.Fatalf("Err() = %v, want PADDOCK_OPENBAO_ADDR missing", l.Err())
	}
}

func TestLoadValkeyRequiresUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "valkey_gateway_password")
	if err := os.WriteFile(path, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PADDOCK_VALKEY_ADDR": "valkey:6379", "PADDOCK_VALKEY_USER": "gateway",
		"PADDOCK_VALKEY_PASSWORD_FILE": path}
	l := NewLoaderFrom(env)
	if got := LoadValkey(l); got != (Valkey{Addr: "valkey:6379", Username: "gateway", Password: "pw"}) || l.Err() != nil {
		t.Fatalf("LoadValkey = %+v, err %v", got, l.Err())
	}
	delete(env, "PADDOCK_VALKEY_USER")
	l = NewLoaderFrom(env)
	_ = LoadValkey(l)
	var missing *MissingError
	if !errors.As(l.Err(), &missing) || !reflect.DeepEqual(missing.Names, []string{"PADDOCK_VALKEY_USER"}) {
		t.Fatalf("Err() = %v, want PADDOCK_VALKEY_USER missing", l.Err())
	}
}

func TestMissingVariablesAreReportedTogether(t *testing.T) {
	l := NewLoaderFrom(map[string]string{"PADDOCK_AMQP_URL": "amqp://x"})
	_ = LoadAMQP(l)
	_ = l.SecretFile("PADDOCK_DB_URL_FILE")
	var missing *MissingError
	if !errors.As(l.Err(), &missing) {
		t.Fatalf("Err() = %v, want *MissingError", l.Err())
	}
	want := []string{"PADDOCK_AMQP_USER", "PADDOCK_AMQP_PASSWORD_FILE", "PADDOCK_DB_URL_FILE"}
	if !reflect.DeepEqual(missing.Names, want) {
		t.Fatalf("missing = %v, want %v", missing.Names, want)
	}
}

func TestSecretFileIsTrimmed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("  s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := NewLoaderFrom(map[string]string{"X_FILE": path})
	if got := l.SecretFile("X_FILE"); got != "s3cret" {
		t.Fatalf("SecretFile = %q", got)
	}
	if err := l.Err(); err != nil {
		t.Fatal(err)
	}
}

// TestOptionalSecretFile: present files are read and trimmed; an unset variable, a missing file and an empty file are
// absent and never a configuration error.
func TestOptionalSecretFile(t *testing.T) {
	dir := t.TempDir()
	present, empty := filepath.Join(dir, "present"), filepath.Join(dir, "empty")
	if err := os.WriteFile(present, []byte(" k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := NewLoaderFrom(map[string]string{"P_FILE": present, "E_FILE": empty, "M_FILE": filepath.Join(dir, "missing")})
	if v, ok := l.OptionalSecretFile("P_FILE"); !ok || v != "k" {
		t.Fatalf("present = %q, %v", v, ok)
	}
	for _, name := range []string{"E_FILE", "M_FILE", "UNSET_FILE"} {
		if v, ok := l.OptionalSecretFile(name); ok || v != "" {
			t.Errorf("%s = %q, %v; want absent", name, v, ok)
		}
	}
	if err := l.Err(); err != nil {
		t.Fatalf("an absent optional secret is a configuration error: %v", err)
	}
}

// TestOptionalSecretFileReason (plan M4c.2 decision 15): the reason names why a secret is absent, never its content,
// and OptionalSecretFile is ok exactly when there is no reason.
func TestOptionalSecretFileReason(t *testing.T) {
	dir := t.TempDir()
	present, blank := filepath.Join(dir, "present"), filepath.Join(dir, "blank")
	if err := os.WriteFile(present, []byte(" v \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blank, []byte(" \n\t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := NewLoaderFrom(map[string]string{"P_FILE": present, "B_FILE": blank, "M_FILE": filepath.Join(dir, "missing")})
	for _, c := range []struct{ name, secret, reason string }{
		{"UNSET_FILE", "", "unset"},
		{"M_FILE", "", "unreadable"},
		{"B_FILE", "", "empty"},
		{"P_FILE", "v", ""},
	} {
		secret, reason := l.OptionalSecretFileReason(c.name)
		if secret != c.secret || reason != c.reason {
			t.Errorf("%s = %q, %q; want %q, %q", c.name, secret, reason, c.secret, c.reason)
		}
		if v, ok := l.OptionalSecretFile(c.name); ok != (c.reason == "") || v != c.secret {
			t.Errorf("OptionalSecretFile(%s) = %q, %v; reason %q", c.name, v, ok, c.reason)
		}
	}
	if err := l.Err(); err != nil {
		t.Fatalf("an absent optional secret is a configuration error: %v", err)
	}
}

func TestInvalidEnv(t *testing.T) {
	l := NewLoaderFrom(map[string]string{"PADDOCK_ENV": "staging"})
	LoadCommon(l)
	if l.Err() == nil {
		t.Fatal("PADDOCK_ENV=staging accepted")
	}
}

// TestDevStepUp: the step-up timing can be shortened in development only; in production setting either variable
// fails the start.
func TestDevStepUp(t *testing.T) {
	both := map[string]string{"PADDOCK_STEPUP_WINDOW": "30s", "PADDOCK_STEPUP_MAX_AUTH_AGE": "15s"}

	l := NewLoaderFrom(both)
	if d := LoadDevStepUp(l, Common{Env: "development"}); d != (DevStepUp{Window: 30 * time.Second, MaxAuthAge: 15 * time.Second}) || l.Err() != nil {
		t.Fatalf("development: %+v, %v", d, l.Err())
	}
	l = NewLoaderFrom(nil)
	if d := LoadDevStepUp(l, Common{Env: "development"}); d != (DevStepUp{}) || l.Err() != nil {
		t.Fatalf("unset: %+v, %v", d, l.Err())
	}
	for name := range both {
		l = NewLoaderFrom(map[string]string{name: "30s"})
		if d := LoadDevStepUp(l, Common{Env: "production"}); d != (DevStepUp{}) || l.Err() == nil ||
			!strings.Contains(l.Err().Error(), name+": only allowed with PADDOCK_ENV=development") {
			t.Fatalf("production with %s: %+v, %v", name, d, l.Err())
		}
	}
	const totp = "authentik_stages_authenticator_totp.totpdevice"
	l = NewLoaderFrom(map[string]string{"PADDOCK_STEPUP_MFA_CLASS": totp})
	if d := LoadDevStepUp(l, Common{Env: "development"}); d.MFAClass != totp || l.Err() != nil {
		t.Fatalf("development class: %+v, %v", d, l.Err())
	}
	l = NewLoaderFrom(map[string]string{"PADDOCK_STEPUP_MFA_CLASS": totp})
	if d := LoadDevStepUp(l, Common{Env: "production"}); d.MFAClass != "" || l.Err() == nil ||
		!strings.Contains(l.Err().Error(), "PADDOCK_STEPUP_MFA_CLASS: only allowed with PADDOCK_ENV=development") {
		t.Fatalf("production class: %+v, %v", d, l.Err())
	}
	for _, v := range []string{"totp", "Authentik.TOTP", "a.b.c", "a.b c"} {
		l = NewLoaderFrom(map[string]string{"PADDOCK_STEPUP_MFA_CLASS": v})
		if d := LoadDevStepUp(l, Common{Env: "development"}); d.MFAClass != "" || l.Err() == nil {
			t.Fatalf("class %q: %+v, %v", v, d, l.Err())
		}
	}
	for _, v := range []string{"0s", "-5s", "soon"} {
		l = NewLoaderFrom(map[string]string{"PADDOCK_STEPUP_WINDOW": v})
		if d := LoadDevStepUp(l, Common{Env: "development"}); d.Window != 0 || l.Err() == nil {
			t.Fatalf("window %q: %+v, %v", v, d, l.Err())
		}
	}
}

// TestDevLoginMFAOptional: the portal second factor can be made optional in development only; in production the
// variable fails the start whatever its value.
func TestDevLoginMFAOptional(t *testing.T) {
	const name = "PADDOCK_LOGIN_MFA_OPTIONAL"
	for v, want := range map[string]bool{"true": true, "false": false} {
		l := NewLoaderFrom(map[string]string{name: v})
		if got := LoadDevLoginMFAOptional(l, Common{Env: "development"}); got != want || l.Err() != nil {
			t.Fatalf("development %q: %v, %v", v, got, l.Err())
		}
	}
	l := NewLoaderFrom(nil)
	if LoadDevLoginMFAOptional(l, Common{Env: "production"}) || l.Err() != nil {
		t.Fatalf("unset: %v", l.Err())
	}
	for _, v := range []string{"true", "false"} {
		l = NewLoaderFrom(map[string]string{name: v})
		if LoadDevLoginMFAOptional(l, Common{Env: "production"}) || l.Err() == nil ||
			!strings.Contains(l.Err().Error(), name+": only allowed with PADDOCK_ENV=development") {
			t.Fatalf("production %q: %v", v, l.Err())
		}
	}
	l = NewLoaderFrom(map[string]string{name: "yes"})
	if LoadDevLoginMFAOptional(l, Common{Env: "development"}) || l.Err() == nil {
		t.Fatal("development \"yes\" accepted")
	}
}

// TestRevocationEnabled: the revocation feature flag is off unless set to true; anything but true or false fails the
// start (plan M4c decision 1).
func TestRevocationEnabled(t *testing.T) {
	cases := map[string]struct {
		env     map[string]string
		want    bool
		invalid bool
	}{
		"unset": {env: nil, want: false},
		"true":  {env: map[string]string{"PADDOCK_REVOCATION_ENABLED": "true"}, want: true},
		"false": {env: map[string]string{"PADDOCK_REVOCATION_ENABLED": "false"}, want: false},
		"1":     {env: map[string]string{"PADDOCK_REVOCATION_ENABLED": "1"}, invalid: true},
		"yes":   {env: map[string]string{"PADDOCK_REVOCATION_ENABLED": "yes"}, invalid: true},
	}
	for name, c := range cases {
		l := NewLoaderFrom(c.env)
		if got := RevocationEnabled(l); got != c.want || (l.Err() != nil) != c.invalid {
			t.Errorf("%s: %v, %v", name, got, l.Err())
		}
	}
}

// TestRetentionUnit: retention periods count days; seconds only in development (plan M8d decision 19).
func TestRetentionUnit(t *testing.T) {
	for _, tc := range []struct {
		env, value string
		want       time.Duration
		fails      bool
	}{
		{"production", "", 24 * time.Hour, false},
		{"production", "days", 24 * time.Hour, false},
		{"development", "seconds", time.Second, false},
		{"production", "seconds", 24 * time.Hour, true},
		{"development", "minutes", 24 * time.Hour, true},
	} {
		vars := map[string]string{}
		if tc.value != "" {
			vars["PADDOCK_RETENTION_UNIT"] = tc.value
		}
		l := NewLoaderFrom(vars)
		if got := RetentionUnit(l, Common{Env: tc.env}); got != tc.want || (l.Err() != nil) != tc.fails {
			t.Errorf("%s %q: %s, %v", tc.env, tc.value, got, l.Err())
		}
	}
}

// TestRetentionInterval: an operator setting with a floor of one minute outside development (plan M10 amendment
// 2026-10-30).
func TestRetentionInterval(t *testing.T) {
	for _, tc := range []struct {
		env, value string
		want       time.Duration
		fails      bool
	}{
		{"production", "", 6 * time.Hour, false},
		{"production", "1h", time.Hour, false},
		{"production", "1m", time.Minute, false},
		{"production", "59s", 59 * time.Second, true},
		{"production", "15s", 15 * time.Second, true},
		{"development", "15s", 15 * time.Second, false},
		{"development", "0s", 0, true},
		{"production", "-1h", -time.Hour, true},
		{"production", "24h", 24 * time.Hour, false},
		{"production", "24h1s", 24*time.Hour + time.Second, true},
		{"production", "48h", 48 * time.Hour, true},
		{"development", "48h", 48 * time.Hour, false},
		{"production", "often", 6 * time.Hour, true},
	} {
		vars := map[string]string{}
		if tc.value != "" {
			vars["PADDOCK_RETENTION_INTERVAL"] = tc.value
		}
		l := NewLoaderFrom(vars)
		if got := RetentionInterval(l, Common{Env: tc.env}, 6*time.Hour); got != tc.want || (l.Err() != nil) != tc.fails {
			t.Errorf("%s %q: %s, %v", tc.env, tc.value, got, l.Err())
		} else if tc.fails && !strings.Contains(l.Err().Error(), "PADDOCK_RETENTION_INTERVAL") {
			t.Errorf("%s %q: error does not name the variable: %v", tc.env, tc.value, l.Err())
		}
	}
}

// TestStalenessUnit: thresholds count hours; minutes only in development (plan M5b decision 9).
func TestStalenessUnit(t *testing.T) {
	for _, tc := range []struct {
		env, value string
		want       time.Duration
		fails      bool
	}{
		{"production", "", time.Hour, false},
		{"production", "hour", time.Hour, false},
		{"development", "minute", time.Minute, false},
		{"production", "minute", time.Hour, true},
		{"development", "second", time.Hour, true},
	} {
		vars := map[string]string{}
		if tc.value != "" {
			vars["PADDOCK_STALENESS_UNIT"] = tc.value
		}
		l := NewLoaderFrom(vars)
		if got := StalenessUnit(l, Common{Env: tc.env}); got != tc.want || (l.Err() != nil) != tc.fails {
			t.Errorf("%s %q: %s, %v", tc.env, tc.value, got, l.Err())
		}
	}
}

// TestTrustedProxies: PADDOCK_TRUSTED_PROXY_CIDRS is a space-separated CIDR list; unset trusts nobody, unparsable
// entries and any /0 fail the start (plan M7a decision 4).
func TestTrustedProxies(t *testing.T) {
	c := LoadCommon(NewLoaderFrom(map[string]string{}))
	if len(c.TrustedProxies) != 0 {
		t.Fatalf("unset: %v", c.TrustedProxies)
	}
	l := NewLoaderFrom(map[string]string{"PADDOCK_TRUSTED_PROXY_CIDRS": " 10.0.0.0/8  fc00::/7 172.16.0.1/12 "})
	c = LoadCommon(l)
	if err := l.Err(); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(c.TrustedProxies); got != "[10.0.0.0/8 fc00::/7 172.16.0.0/12]" {
		t.Fatalf("parsed %s", got)
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/8 ::/0", "10.0.0.1", "nonsense", "10.0.0.0/33"} {
		l := NewLoaderFrom(map[string]string{"PADDOCK_TRUSTED_PROXY_CIDRS": bad})
		LoadCommon(l)
		if err := l.Err(); err == nil || !strings.Contains(err.Error(), "PADDOCK_TRUSTED_PROXY_CIDRS") {
			t.Errorf("%q: err %v", bad, err)
		}
	}
}

// TestLoadReleaseSource: the agent release source defaults to the official repository on api.github.com, "off"
// switches it off, and plain http is a development-only value (ADR 0043 decisions 5 and 6).
func TestLoadReleaseSource(t *testing.T) {
	const repo, src, token = "PADDOCK_AGENT_RELEASE_SOURCE_REPO", "PADDOCK_AGENT_RELEASE_SOURCE_URL",
		"PADDOCK_AGENT_RELEASE_SOURCE_TOKEN_FILE"
	prod, dev := Common{Env: "production"}, Common{Env: "development"}

	l := NewLoaderFrom(nil)
	got := LoadReleaseSource(l, prod)
	if want := (ReleaseSource{Repository: "phischl/paddock-mdm", URL: "https://api.github.com"}); got != want || l.Err() != nil {
		t.Fatalf("defaults = %+v, err %v", got, l.Err())
	}
	if !got.Enabled() {
		t.Fatal("the default source is disabled")
	}

	l = NewLoaderFrom(map[string]string{repo: "off", src: "http://ignored"})
	if got := LoadReleaseSource(l, prod); got.Enabled() || got != (ReleaseSource{}) || l.Err() != nil {
		t.Fatalf("off = %+v, err %v", got, l.Err())
	}

	l = NewLoaderFrom(map[string]string{repo: "owner"})
	if LoadReleaseSource(l, prod); l.Err() == nil || !strings.Contains(l.Err().Error(), repo) {
		t.Fatalf("owner without repo: %v", l.Err())
	}
	for _, bad := range []string{"../paddock-mdm", "phischl/..", "./x", "x/.", ".../x"} {
		l = NewLoaderFrom(map[string]string{repo: bad})
		if LoadReleaseSource(l, prod); l.Err() == nil || !strings.Contains(l.Err().Error(), repo) {
			t.Fatalf("dot-only segment %q accepted", bad)
		}
	}
	for _, ok := range []string{"my.org/paddock.mdm", ".github/x", "o/.dotfiles"} {
		l = NewLoaderFrom(map[string]string{repo: ok})
		if got := LoadReleaseSource(l, prod); got.Repository != ok || l.Err() != nil {
			t.Fatalf("%q = %+v, err %v", ok, got, l.Err())
		}
	}

	l = NewLoaderFrom(map[string]string{src: "http://github-fixture:8080"})
	if LoadReleaseSource(l, prod); l.Err() == nil ||
		!strings.Contains(l.Err().Error(), src+": http is only allowed with PADDOCK_ENV=development") {
		t.Fatalf("http in production: %v", l.Err())
	}
	l = NewLoaderFrom(map[string]string{src: "http://github-fixture:8080/"})
	if got := LoadReleaseSource(l, dev); got.URL != "http://github-fixture:8080" || l.Err() != nil {
		t.Fatalf("http in development = %+v, err %v", got, l.Err())
	}
	l = NewLoaderFrom(map[string]string{src: "https://ghe.example.com/api/v3/"})
	if got := LoadReleaseSource(l, prod); got.URL != "https://ghe.example.com/api/v3" || l.Err() != nil {
		t.Fatalf("trailing slash = %+v, err %v", got, l.Err())
	}
	for _, bad := range []string{"ftp://x", "https://u:p@api.github.com", "https://api.github.com?x=1", "https://api.github.com#f", "api.github.com"} {
		l = NewLoaderFrom(map[string]string{src: bad})
		if LoadReleaseSource(l, dev); l.Err() == nil {
			t.Fatalf("%q accepted", bad)
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("ghp_x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l = NewLoaderFrom(map[string]string{token: path})
	if got := LoadReleaseSource(l, prod); got.Token != "ghp_x" || l.Err() != nil {
		t.Fatalf("token = %q, err %v", got.Token, l.Err())
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l = NewLoaderFrom(map[string]string{token: empty})
	if LoadReleaseSource(l, prod); l.Err() == nil || !strings.Contains(l.Err().Error(), token) {
		t.Fatalf("empty token file: %v", l.Err())
	}
}

func TestRateLimits(t *testing.T) {
	r := LoadRateLimits(NewLoaderFrom(nil), Common{Env: "production"})
	want := map[ratelimit.Class]int{ratelimit.Auth: 20, ratelimit.AdminRead: 600, ratelimit.AdminWrite: 120,
		ratelimit.PlatformUpload: 10, ratelimit.BundlesAPT: 60}
	if !reflect.DeepEqual(r.Limits, want) || r.Exempt != nil {
		t.Fatalf("defaults: %+v", r)
	}
	l := NewLoaderFrom(map[string]string{"PADDOCK_RATELIMIT_AUTH": "0", "PADDOCK_RATELIMIT_ADMIN_READ": "1200"})
	if r := LoadRateLimits(l, Common{Env: "production"}); l.Err() != nil || r.Limits[ratelimit.Auth] != 0 || r.Limits[ratelimit.AdminRead] != 1200 {
		t.Fatalf("set: %+v %v", r, l.Err())
	}
	l = NewLoaderFrom(map[string]string{"PADDOCK_RATELIMIT_ADMIN_WRITE": "-1"})
	if LoadRateLimits(l, Common{Env: "production"}); l.Err() == nil || !strings.Contains(l.Err().Error(), "PADDOCK_RATELIMIT_ADMIN_WRITE") {
		t.Fatalf("negative limit: %v", l.Err())
	}

	exempt := map[string]string{"PADDOCK_TEST_RATELIMIT_EXEMPT_CIDRS": "10.0.0.0/8 fc00::/7"}
	l = NewLoaderFrom(exempt)
	if r := LoadRateLimits(l, Common{Env: "development"}); l.Err() != nil || len(r.Exempt) != 2 || r.Exempt[1] != netip.MustParsePrefix("fc00::/7") {
		t.Fatalf("development exemption: %+v %v", r.Exempt, l.Err())
	}
	l = NewLoaderFrom(exempt)
	if r := LoadRateLimits(l, Common{Env: "production"}); l.Err() == nil || r.Exempt != nil {
		t.Fatalf("exemption accepted in production: %+v", r.Exempt)
	}
	l = NewLoaderFrom(map[string]string{"PADDOCK_TEST_RATELIMIT_EXEMPT_CIDRS": "10.0.0.1"})
	if LoadRateLimits(l, Common{Env: "development"}); l.Err() == nil {
		t.Fatal("an address without prefix length accepted")
	}
}

func TestDeviceRateLimits(t *testing.T) {
	if d := LoadDeviceRateLimits(NewLoaderFrom(nil)); d != (DeviceRateLimits{PerIP: 300, V6Prefix: 64}) {
		t.Fatalf("defaults: %+v", d)
	}
	l := NewLoaderFrom(map[string]string{"PADDOCK_DEVICE_PER_IP_LIMIT": "1000", "PADDOCK_DEVICE_PER_IP_V6_PREFIX": "56"})
	if d := LoadDeviceRateLimits(l); l.Err() != nil || d != (DeviceRateLimits{PerIP: 1000, V6Prefix: 56}) {
		t.Fatalf("set: %+v %v", d, l.Err())
	}
	for k, v := range map[string]string{"PADDOCK_DEVICE_PER_IP_LIMIT": "0", "PADDOCK_DEVICE_PER_IP_V6_PREFIX": "129"} {
		l := NewLoaderFrom(map[string]string{k: v})
		if LoadDeviceRateLimits(l); l.Err() == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
