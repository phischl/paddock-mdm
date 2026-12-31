// Package bao is the OpenBao client of paddock-server: AppRole login with token renewal, Transit signing, public
// key lookup and KV v2 reads (ADR 0006). Keys never leave OpenBao.
package bao

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/openbao/openbao/api/v2"
)

// Client logs in with AppRole and keeps a valid token.
type Client struct {
	api      *api.Client
	roleID   string
	secretID string

	mu      sync.Mutex
	renewAt time.Time
	expires time.Time
}

// New creates a client. No request is made until the first operation.
func New(addr, roleID, secretID string) (*Client, error) {
	cfg := api.DefaultConfig()
	cfg.Address = addr
	cfg.Timeout = 10 * time.Second
	c, err := api.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	c.ClearToken()
	return &Client{api: c, roleID: roleID, secretID: secretID}, nil
}

// NewWithToken creates a client with a fixed token (tests, tooling).
func NewWithToken(addr, token string) (*Client, error) {
	c, err := New(addr, "", "")
	if err != nil {
		return nil, err
	}
	c.api.SetToken(token)
	c.renewAt = time.Now().Add(100 * 365 * 24 * time.Hour)
	c.expires = c.renewAt
	return c, nil
}

// ensureToken logs in or renews the token when two thirds of its lifetime have passed.
func (c *Client) ensureToken(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.api.Token() != "" && now.Before(c.renewAt) {
		return nil
	}
	if c.api.Token() != "" && now.Before(c.expires) {
		s, err := c.api.Auth().Token().RenewSelfWithContext(ctx, 0)
		if err == nil && s != nil && s.Auth != nil && s.Auth.LeaseDuration > 0 {
			c.setLease(now, time.Duration(s.Auth.LeaseDuration)*time.Second)
			return nil
		}
	}
	if c.roleID == "" {
		return errors.New("bao: token expired and no AppRole configured")
	}
	s, err := c.api.Logical().WriteWithContext(ctx, "auth/approle/login", map[string]any{
		"role_id": c.roleID, "secret_id": c.secretID,
	})
	if err != nil {
		return fmt.Errorf("bao: approle login: %w", err)
	}
	if s == nil || s.Auth == nil || s.Auth.ClientToken == "" {
		return errors.New("bao: approle login returned no token")
	}
	c.api.SetToken(s.Auth.ClientToken)
	c.setLease(now, time.Duration(s.Auth.LeaseDuration)*time.Second)
	return nil
}

func (c *Client) setLease(now time.Time, ttl time.Duration) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	c.expires = now.Add(ttl)
	c.renewAt = now.Add(ttl * 2 / 3)
}

// Ping checks that OpenBao is unsealed and the credential works.
func (c *Client) Ping(ctx context.Context) error {
	if err := c.ensureToken(ctx); err != nil {
		return err
	}
	h, err := c.api.Sys().HealthWithContext(ctx)
	if err != nil {
		return err
	}
	if h.Sealed {
		return errors.New("bao: sealed")
	}
	return nil
}

// Signature is a Transit signature.
type Signature struct {
	Value      string // "vault:v<N>:<base64>"
	KeyVersion int
}

// Sign signs message with the Transit key (prehashed=false: the key signs the bytes as given).
func (c *Client) Sign(ctx context.Context, key string, message []byte) (Signature, error) {
	if err := c.ensureToken(ctx); err != nil {
		return Signature{}, err
	}
	s, err := c.api.Logical().WriteWithContext(ctx, "transit/sign/"+key, map[string]any{
		"input": base64.StdEncoding.EncodeToString(message), "prehashed": false,
	})
	if err != nil {
		return Signature{}, fmt.Errorf("bao: sign: %w", err)
	}
	if s == nil || s.Data == nil {
		return Signature{}, errors.New("bao: sign returned no data")
	}
	sig, _ := s.Data["signature"].(string)
	version, err := toInt(s.Data["key_version"])
	if err != nil || sig == "" {
		return Signature{}, fmt.Errorf("bao: unexpected sign response: %v", s.Data)
	}
	return Signature{Value: sig, KeyVersion: version}, nil
}

// MaxBatch is the largest batch_input SignBatch sends in one call. OpenBao refuses requests with more than about
// 1000 JSON strings by default (each item carries two), so batches stay well below the 1000 items of
// architecture §7.1.
const MaxBatch = 250

// SignBatch signs every message with the Transit key using batch_input (at most MaxBatch per call). The result has
// one signature per message in order; Value is the raw signature (without the "vault:v<N>:" prefix).
func (c *Client) SignBatch(ctx context.Context, key string, messages [][]byte) ([]RawSignature, error) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	out := make([]RawSignature, 0, len(messages))
	for start := 0; start < len(messages); start += MaxBatch {
		chunk := messages[start:min(start+MaxBatch, len(messages))]
		batch := make([]map[string]any, len(chunk))
		for i, m := range chunk {
			batch[i] = map[string]any{"input": base64.StdEncoding.EncodeToString(m)}
		}
		s, err := c.api.Logical().WriteWithContext(ctx, "transit/sign/"+key, map[string]any{"batch_input": batch, "prehashed": false})
		if err != nil {
			return nil, fmt.Errorf("bao: sign batch: %w", err)
		}
		results, ok := s.Data["batch_results"].([]any)
		if s == nil || !ok || len(results) != len(chunk) {
			return nil, errors.New("bao: sign batch returned an unexpected number of results")
		}
		for _, r := range results {
			sig, err := rawSignature(r)
			if err != nil {
				return nil, err
			}
			out = append(out, sig)
		}
	}
	return out, nil
}

// RawSignature is a decoded Transit signature.
type RawSignature struct {
	Value      []byte
	KeyVersion int
}

func rawSignature(r any) (RawSignature, error) {
	m, _ := r.(map[string]any)
	if e, _ := m["error"].(string); e != "" {
		return RawSignature{}, fmt.Errorf("bao: sign batch item: %s", e)
	}
	value, _ := m["signature"].(string)
	parts := strings.SplitN(value, ":", 3)
	version, err := toInt(m["key_version"])
	if len(parts) != 3 || parts[0] != "vault" || err != nil {
		return RawSignature{}, fmt.Errorf("bao: unexpected signature %q", value)
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return RawSignature{}, fmt.Errorf("bao: signature encoding: %w", err)
	}
	return RawSignature{Value: raw, KeyVersion: version}, nil
}

// PublicKeys returns the public keys of a Transit key by version.
func (c *Client) PublicKeys(ctx context.Context, key string) (map[int][]byte, error) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	s, err := c.api.Logical().ReadWithContext(ctx, "transit/keys/"+key)
	if err != nil {
		return nil, fmt.Errorf("bao: read key: %w", err)
	}
	if s == nil || s.Data == nil {
		return nil, fmt.Errorf("bao: key %s not found", key)
	}
	keys, ok := s.Data["keys"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("bao: unexpected key response")
	}
	out := map[int][]byte{}
	for v, raw := range keys {
		version, err := strconv.Atoi(v)
		if err != nil {
			continue
		}
		entry, _ := raw.(map[string]any)
		pub, _ := entry["public_key"].(string)
		b, err := base64.StdEncoding.DecodeString(pub)
		if err != nil || len(b) == 0 {
			continue
		}
		out[version] = b
	}
	return out, nil
}

// LatestPublicKeyPEM returns the latest version of an asymmetric encryption key (e.g. rsa-4096) and its PEM public
// key.
func (c *Client) LatestPublicKeyPEM(ctx context.Context, key string) (int, string, error) {
	if err := c.ensureToken(ctx); err != nil {
		return 0, "", err
	}
	s, err := c.api.Logical().ReadWithContext(ctx, "transit/keys/"+key)
	if err != nil {
		return 0, "", fmt.Errorf("bao: read key: %w", err)
	}
	if s == nil || s.Data == nil {
		return 0, "", fmt.Errorf("bao: key %s not found", key)
	}
	latest, err := toInt(s.Data["latest_version"])
	if err != nil {
		return 0, "", fmt.Errorf("bao: key %s: latest_version: %w", key, err)
	}
	keys, _ := s.Data["keys"].(map[string]any)
	entry, _ := keys[strconv.Itoa(latest)].(map[string]any)
	pem, _ := entry["public_key"].(string)
	if !strings.HasPrefix(pem, "-----BEGIN PUBLIC KEY-----") {
		return 0, "", fmt.Errorf("bao: key %s v%d has no PEM public key", key, latest)
	}
	return latest, pem, nil
}

// Decrypt decrypts a raw ciphertext (standard base64) that was encrypted with version of the Transit key outside
// OpenBao, e.g. RSA-OAEP on a device, and returns the plaintext. The caller must zero it after use.
func (c *Client) Decrypt(ctx context.Context, key string, version int, ciphertext string) ([]byte, error) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	s, err := c.api.Logical().WriteWithContext(ctx, "transit/decrypt/"+key, map[string]any{
		"ciphertext": "vault:v" + strconv.Itoa(version) + ":" + ciphertext,
	})
	if err != nil {
		return nil, fmt.Errorf("bao: decrypt: %w", err)
	}
	plain, _ := s.Data["plaintext"].(string)
	if s == nil || plain == "" {
		return nil, errors.New("bao: decrypt returned no plaintext")
	}
	out, err := base64.StdEncoding.DecodeString(plain)
	if err != nil {
		return nil, fmt.Errorf("bao: plaintext encoding: %w", err)
	}
	return out, nil
}

// VersionedCiphertext is a raw ciphertext (standard base64) made outside OpenBao with Version of a Transit key.
type VersionedCiphertext struct {
	Version    int
	Ciphertext string
}

// DecryptBatch is Decrypt for many ciphertexts with batch_input, at most MaxBatch per call (the escrow-reader's
// encrypted recovery export, plan M17 amendment b decision 24). The result has one plaintext per ciphertext in order;
// on an error every plaintext decrypted so far is zeroed. The caller zeroes the result after use; the decoded
// response of the OpenBao client keeps each plaintext as an immutable string until garbage collection.
func (c *Client) DecryptBatch(ctx context.Context, key string, items []VersionedCiphertext) ([][]byte, error) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(items))
	fail := func(err error) ([][]byte, error) {
		for _, b := range out {
			clear(b)
		}
		return nil, err
	}
	for start := 0; start < len(items); start += MaxBatch {
		chunk := items[start:min(start+MaxBatch, len(items))]
		batch := make([]map[string]any, len(chunk))
		for i, it := range chunk {
			batch[i] = map[string]any{"ciphertext": "vault:v" + strconv.Itoa(it.Version) + ":" + it.Ciphertext}
		}
		s, err := c.api.Logical().WriteWithContext(ctx, "transit/decrypt/"+key, map[string]any{"batch_input": batch})
		if err != nil {
			return fail(fmt.Errorf("bao: decrypt batch: %w", err))
		}
		if s == nil {
			return fail(errors.New("bao: decrypt batch returned no data"))
		}
		results, ok := s.Data["batch_results"].([]any)
		if !ok || len(results) != len(chunk) {
			return fail(errors.New("bao: decrypt batch returned an unexpected number of results"))
		}
		for i, r := range results {
			m, _ := r.(map[string]any)
			if e, _ := m["error"].(string); e != "" {
				return fail(fmt.Errorf("bao: decrypt batch item %d: %s", start+i, e))
			}
			plain, _ := m["plaintext"].(string)
			b, err := base64.StdEncoding.DecodeString(plain)
			if err != nil || len(b) == 0 {
				return fail(fmt.Errorf("bao: decrypt batch item %d returned no plaintext", start+i))
			}
			out = append(out, b)
		}
	}
	return out, nil
}

// ContextField names what a ciphertext of a derived key protects; it is part of the Transit context, so a ciphertext of
// one field never decrypts as another.
type ContextField string

// Fields of the notification keys (ADR 0031 amendment 2026-10-31).
const (
	FieldURL       ContextField = "url"
	FieldSecret    ContextField = "secret"
	FieldPseudonym ContextField = "pseudonym"
	// FieldRepositoryCredential is the field of the read credential of an organization's Paddock repository (Transit
	// key software-repo-credential, plan M13c amendment 2026-11-09 (PDK-812)).
	FieldRepositoryCredential ContextField = "repository_credential"
	// FieldRepositorySigningKey is the field of the private signing key of an organization's Paddock repository (Transit
	// key software-repo-wrap, the worker's alone; ADR 0050 decision 3, PDK-813).
	FieldRepositorySigningKey ContextField = "repository_signing_key"
)

// ConfigSecretField is the field of the value of configuration secret id (Transit key config-secrets, plan M22 decision
// 19): with the organization in the context, a ciphertext decrypts for its own organization and secret only, so a
// row copied onto another secret's ID does not open.
func ConfigSecretField(id uuid.UUID) ContextField {
	return ContextField("config_secret:" + strings.ToLower(id.String()))
}

// OrganizationContext is the Transit context of a derived key (ADR 0031 amendment 2026-10-31): the lowercase canonical
// organization ID, ":" and the field, base64-encoded as Transit requires. It is the only place that forms a context,
// so a ciphertext made by the api decrypts in the notifier for the same organization and field only.
func OrganizationContext(org uuid.UUID, field ContextField) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.ToLower(org.String()) + ":" + string(field)))
}

// Encrypt encrypts plaintext with the derived Transit key under the context of the organization and field and returns
// the ciphertext as Transit writes it ("vault:vN:…").
func (c *Client) Encrypt(ctx context.Context, key string, org uuid.UUID, field ContextField, plaintext []byte) (string,
	error,
) {
	return c.writeCiphertext(ctx, "transit/encrypt/"+key, map[string]any{
		"plaintext": base64.StdEncoding.EncodeToString(plaintext),
		"context":   OrganizationContext(org, field),
	})
}

// EncryptPlatform encrypts plaintext with a Transit key that is not derived and returns the ciphertext as Transit
// writes it ("vault:vN:…"); for platform data that belongs to no organization, e.g. backup-wrap (plan M15 decision 5).
func (c *Client) EncryptPlatform(ctx context.Context, key string, plaintext []byte) (string, error) {
	return c.writeCiphertext(ctx, "transit/encrypt/"+key, map[string]any{
		"plaintext": base64.StdEncoding.EncodeToString(plaintext),
	})
}

// DecryptPlatform decrypts a ciphertext of EncryptPlatform. The caller must zero the plaintext after use.
func (c *Client) DecryptPlatform(ctx context.Context, key, ciphertext string) ([]byte, error) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	s, err := c.api.Logical().WriteWithContext(ctx, "transit/decrypt/"+key, map[string]any{"ciphertext": ciphertext})
	if err != nil {
		return nil, fmt.Errorf("bao: decrypt: %w", err)
	}
	if s == nil {
		return nil, errors.New("bao: decrypt returned no plaintext")
	}
	plain, _ := s.Data["plaintext"].(string)
	if plain == "" {
		return nil, errors.New("bao: decrypt returned no plaintext")
	}
	out, err := base64.StdEncoding.DecodeString(plain)
	if err != nil {
		return nil, fmt.Errorf("bao: plaintext encoding: %w", err)
	}
	return out, nil
}

// WrappedDataKey returns a new random 256-bit data key, wrapped by the derived Transit key under the context of the
// organization and field; the caller never sees the plaintext key (pseudonym keys, ADR 0031 amendment 2026-10-31).
func (c *Client) WrappedDataKey(ctx context.Context, key string, org uuid.UUID, field ContextField) (string, error) {
	return c.writeCiphertext(ctx, "transit/datakey/wrapped/"+key, map[string]any{
		"bits":    256,
		"context": OrganizationContext(org, field),
	})
}

func (c *Client) writeCiphertext(ctx context.Context, path string, body map[string]any) (string, error) {
	if err := c.ensureToken(ctx); err != nil {
		return "", err
	}
	s, err := c.api.Logical().WriteWithContext(ctx, path, body)
	if err != nil {
		return "", fmt.Errorf("bao: %s: %w", path, err)
	}
	if s == nil {
		return "", fmt.Errorf("bao: %s returned no ciphertext", path)
	}
	ct, _ := s.Data["ciphertext"].(string)
	if ct == "" {
		return "", fmt.Errorf("bao: %s returned no ciphertext", path)
	}
	return ct, nil
}

// ErrRefused marks an error of DecryptContext for which OpenBao answered 400: it refused this ciphertext or context,
// and the same request will fail again. Every other failure may pass on a retry: unreachable, sealed, 5xx, a timeout,
// 412 and 429, any other 4xx, and a 403 that persists after a fresh login (a token revoked or a policy being
// rewritten, which a retry or an operator fixes).
var ErrRefused = errors.New("bao: request refused")

// DecryptContext decrypts a ciphertext of Encrypt or WrappedDataKey ("vault:vN:…") with the derived Transit key under
// the context of the organization and field; a ciphertext made for another organization or field fails with
// ErrRefused. A 403 logs in again (the token may have been revoked before its renewal time) and retries once.
func (c *Client) DecryptContext(ctx context.Context, key string, org uuid.UUID, field ContextField, ciphertext string) (
	[]byte, error,
) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	body := map[string]any{"ciphertext": ciphertext, "context": OrganizationContext(org, field)}
	s, err := c.api.Logical().WriteWithContext(ctx, "transit/decrypt/"+key, body)
	if responseStatus(err) == http.StatusForbidden {
		if err := c.relogin(ctx); err != nil {
			return nil, fmt.Errorf("bao: decrypt: login again after 403: %w", err)
		}
		s, err = c.api.Logical().WriteWithContext(ctx, "transit/decrypt/"+key, body)
	}
	if responseStatus(err) == http.StatusBadRequest && !keyMissing(err) {
		return nil, fmt.Errorf("bao: decrypt: %w: %w", ErrRefused, err)
	}
	if err != nil {
		return nil, fmt.Errorf("bao: decrypt: %w", err)
	}
	if s == nil {
		return nil, errors.New("bao: decrypt returned no plaintext")
	}
	plain, _ := s.Data["plaintext"].(string)
	if plain == "" {
		return nil, errors.New("bao: decrypt returned no plaintext")
	}
	out, err := base64.StdEncoding.DecodeString(plain)
	if err != nil {
		return nil, fmt.Errorf("bao: plaintext encoding: %w", err)
	}
	return out, nil
}

// responseStatus is the HTTP status of an OpenBao error response, 0 for any other error.
func responseStatus(err error) int {
	var resp *api.ResponseError
	if errors.As(err, &resp) {
		return resp.StatusCode
	}
	return 0
}

// keyMissing reports whether OpenBao answered that the Transit key itself does not exist. Transit says so with a 400,
// but the key is created by ./paddock bootstrap openbao, so its absence is an operator's omission that affects every
// secret, not a refusal of one ciphertext: it stays transient until the key exists.
func keyMissing(err error) bool {
	var resp *api.ResponseError
	return errors.As(err, &resp) && slices.ContainsFunc(resp.Errors, func(e string) bool {
		return strings.Contains(e, "encryption key not found")
	})
}

// relogin discards the current token and logs in with the AppRole, whatever its renewal time says.
func (c *Client) relogin(ctx context.Context) error {
	c.mu.Lock()
	c.renewAt, c.expires = time.Time{}, time.Time{}
	c.mu.Unlock()
	return c.ensureToken(ctx)
}

// KV reads the data of a KV v2 secret, e.g. path "secret/data/paddock/session".
func (c *Client) KV(ctx context.Context, path string) (map[string]string, error) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	s, err := c.api.Logical().ReadWithContext(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("bao: read %s: %w", path, err)
	}
	if s == nil || s.Data == nil {
		return nil, fmt.Errorf("bao: %s not found", path)
	}
	data, ok := s.Data["data"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("bao: %s has no data", path)
	}
	out := map[string]string{}
	for k, v := range data {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out, nil
}

// Sealed reports whether OpenBao is sealed, from the unauthenticated sys/health (no token needed).
func (c *Client) Sealed(ctx context.Context) (bool, error) {
	h, err := c.api.Sys().HealthWithContext(ctx)
	if err != nil {
		return false, fmt.Errorf("bao: health: %w", err)
	}
	return h.Sealed, nil
}

// SealStatus is sys/seal-status (no token).
type SealStatus struct {
	Reachable   bool
	Initialized bool
	Sealed      bool
	Type        string // "shamir" today
	Threshold   int    // t
	Shares      int    // n
	Progress    int    // shares submitted so far
}

// ErrShareRefused is the error of Unseal when OpenBao answered 400: the share is malformed or not a share of this
// barrier.
var ErrShareRefused = errors.New("bao: unseal share refused")

func sealStatus(r *api.SealStatusResponse) SealStatus {
	if r == nil {
		return SealStatus{Reachable: true}
	}
	return SealStatus{Reachable: true, Initialized: r.Initialized, Sealed: r.Sealed, Type: r.Type, Threshold: r.T,
		Shares: r.N, Progress: r.Progress}
}

// SealStatus reads sys/seal-status. An unreachable OpenBao is SealStatus{Reachable: false} with the error.
func (c *Client) SealStatus(ctx context.Context) (SealStatus, error) {
	r, err := c.api.Sys().SealStatusWithContext(ctx)
	if err != nil {
		return SealStatus{}, fmt.Errorf("bao: seal status: %w", err)
	}
	return sealStatus(r), nil
}

// Unseal submits one share to sys/unseal and returns the status after it. The share is never logged: an answer of
// OpenBao becomes its HTTP status only, never its message (ErrShareRefused for a 400); a transport error names the
// URL and the cause, never the request body.
func (c *Client) Unseal(ctx context.Context, share string) (SealStatus, error) {
	r, err := c.api.Sys().UnsealWithContext(ctx, share)
	if err != nil {
		var re *api.ResponseError
		if errors.As(err, &re) {
			if re.StatusCode == http.StatusBadRequest {
				return SealStatus{}, ErrShareRefused
			}
			return SealStatus{}, fmt.Errorf("bao: unseal: status %d", re.StatusCode)
		}
		return SealStatus{}, fmt.Errorf("bao: unseal: %w", err)
	}
	return sealStatus(r), nil
}

// ResetUnseal discards a partial unseal progress (sys/unseal with reset=true).
func (c *Client) ResetUnseal(ctx context.Context) error {
	if _, err := c.api.Sys().ResetUnsealProcessWithContext(ctx); err != nil {
		return fmt.Errorf("bao: reset unseal: %w", err)
	}
	return nil
}

// RaftSnapshot writes a snapshot of the integrated Raft storage to w (AppRole paddock-backup: read on
// sys/storage/raft/snapshot, plan M6a decision 5). The snapshot holds the storage encrypted with OpenBao's barrier key.
func (c *Client) RaftSnapshot(ctx context.Context, w io.Writer) error {
	if err := c.ensureToken(ctx); err != nil {
		return err
	}
	if err := c.api.Sys().RaftSnapshotWithContext(ctx, w); err != nil {
		return fmt.Errorf("bao: raft snapshot: %w", err)
	}
	return nil
}

func toInt(v any) (int, error) {
	switch n := v.(type) {
	case int:
		return n, nil
	case float64:
		return int(n), nil
	case interface{ Int64() (int64, error) }:
		i, err := n.Int64()
		return int(i), err
	case string:
		return strconv.Atoi(n)
	default:
		return 0, fmt.Errorf("not a number: %T", v)
	}
}
