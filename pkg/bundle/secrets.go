package bundle

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"

	"github.com/phischl/paddock-mdm/pkg/secretbox"
)

// Secret is a configuration secret sealed to the device's encryption key with pkg/secretbox (plan M22 decision 22,
// ADR 0063 decision 4). A resource names it by ID; the value itself never appears anywhere else in the bundle.
type Secret struct {
	// ID is the secret's ID on the server, the canonical lower-case UUID text that the additional data binds.
	ID      string `json:"id"`
	Version int64  `json:"version"`
	// Enc is the HPKE encapsulated key, standard base64.
	Enc string `json:"enc"`
	// Ciphertext is the sealed value, standard base64.
	Ciphertext string `json:"ciphertext"`
}

// MaxSecrets bounds the secrets list of one bundle.
const MaxSecrets = 256

// canonicalUUID is the text form uuid.UUID.String() writes. The sealed value's additional data binds the device and
// secret IDs as text, so the compiler and the agent must use this one form, or every Open fails (PDK-1185 security
// review).
var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ErrSecretMissing is returned by OpenSecret for an ID the bundle carries no secret for.
var ErrSecretMissing = errors.New("bundle: secret not in the bundle")

// secretReferences are the IDs of the secrets the bundle names: the passphrases and preshared keys of the network
// section (plan M22 decision 22).
func secretReferences(b *Bundle) []string { return networkSecretReferences(b.Network) }

// validateSecrets checks the secrets list: canonical IDs in strictly ascending order, a positive version, non-empty
// standard base64 fields, and a canonical device ID whenever there is a secret.
func validateSecrets(b *Bundle) error {
	if len(b.Secrets) == 0 {
		return checkSecretReferences(secretReferences(b), nil)
	}
	if len(b.Secrets) > MaxSecrets {
		return fmt.Errorf("%d secrets, at most %d", len(b.Secrets), MaxSecrets)
	}
	if !canonicalUUID.MatchString(b.DeviceID) {
		return errors.New("device_id is not a canonical UUID")
	}
	for i, s := range b.Secrets {
		if !canonicalUUID.MatchString(s.ID) {
			return fmt.Errorf("secret %d: id is not a canonical UUID", i)
		}
		if i > 0 && b.Secrets[i-1].ID >= s.ID {
			return fmt.Errorf("secret %s: not sorted by ID or listed twice", s.ID)
		}
		if s.Version < 1 {
			return fmt.Errorf("secret %s: version %d", s.ID, s.Version)
		}
		for name, v := range map[string]string{"enc": s.Enc, "ciphertext": s.Ciphertext} {
			if raw, err := base64.StdEncoding.Strict().DecodeString(v); err != nil || len(raw) == 0 {
				return fmt.Errorf("secret %s: %s is not standard base64", s.ID, name)
			}
		}
	}
	return checkSecretReferences(secretReferences(b), b.Secrets)
}

// checkSecretReferences fails for a reference to a secret the list does not carry (plan M22 decision 22): the agent
// would otherwise apply a resource without its secret.
func checkSecretReferences(refs []string, secrets []Secret) error {
	for _, ref := range refs {
		if _, ok := findSecret(secrets, ref); !ok {
			return fmt.Errorf("a resource names secret %q, which the bundle does not carry", ref)
		}
	}
	return nil
}

func findSecret(secrets []Secret, id string) (Secret, bool) {
	for _, s := range secrets {
		if s.ID == id {
			return s, true
		}
	}
	return Secret{}, false
}

// OpenSecret opens the secret id of a verified bundle with the device's private encryption key. It returns
// ErrSecretMissing for an ID the bundle does not carry and secretbox.ErrOpen for every other failure.
func OpenSecret(b *Bundle, private []byte, id string) ([]byte, error) {
	s, ok := findSecret(b.Secrets, id)
	if !ok {
		return nil, ErrSecretMissing
	}
	enc, err := base64.StdEncoding.DecodeString(s.Enc)
	if err != nil {
		return nil, secretbox.ErrOpen
	}
	ct, err := base64.StdEncoding.DecodeString(s.Ciphertext)
	if err != nil {
		return nil, secretbox.ErrOpen
	}
	return secretbox.Open(private, b.DeviceID, s.ID, s.Version, enc, ct)
}
