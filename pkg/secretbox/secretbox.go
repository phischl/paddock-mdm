// Package secretbox seals a configuration secret to one device's encryption key and opens it on the device (ADR 0063,
// plan M22 decision 15, §6.2). It is HPKE (RFC 9180) in base mode with the suite DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256 and AES-256-GCM from the standard library's crypto/hpke. The info string names the purpose and its
// version; the additional data binds a sealed value to the device, the secret and the secret's version, so that a
// value sealed for one of them never opens as another.
package secretbox

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// KeySize is the size of a private and of a public key: an X25519 scalar and point.
const KeySize = 32

// Info is the HPKE info string of plan M22 decision 15. A new format gets a new version here, never a new meaning.
const Info = "paddock/bundle-secret/v1"

// ErrOpen is every failure of Open. It carries no detail on purpose: which check failed (key, binding, ciphertext)
// must not be observable by the caller or end up in a log.
var ErrOpen = errors.New("secret cannot be opened")

// suite returns the HPKE ciphersuite of plan M22 decision 15 (RFC 9180 IDs KEM 0x0020, KDF 0x0001, AEAD 0x0002).
func suite() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	return hpke.DHKEM(ecdh.X25519()), hpke.HKDFSHA256(), hpke.AES256GCM()
}

// GenerateKey returns a new X25519 key pair, KeySize bytes each.
func GenerateKey() (private, public []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate encryption key: %w", err)
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// PublicKey returns the public key of an X25519 private key.
func PublicKey(private []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("encryption key: %w", err)
	}
	return k.PublicKey().Bytes(), nil
}

// MaxIDLen is the longest device or secret ID, in bytes, that Seal and Open accept. Both IDs are UUID strings
// (36 bytes); the bound leaves room for any other ID format while keeping the additional-data size far from an int
// overflow, so an absurd ID is refused instead of allocated.
const MaxIDLen = 255

// errIDTooLong and errIDNUL are the reasons additionalData refuses an ID. Seal reports them; Open maps them to ErrOpen.
var (
	errIDTooLong = fmt.Errorf("an ID is longer than %d bytes", MaxIDLen)
	errIDNUL     = errors.New("an ID contains a NUL byte")
)

// additionalData is device_id || 0x00 || secret_id || 0x00 || decimal(version) (plan M22 decision 15). The encoding is
// unambiguous only while neither ID contains 0x00, which Seal and Open enforce; the version is the last field.
func additionalData(deviceID, secretID string, version int64) ([]byte, error) {
	if len(deviceID) > MaxIDLen || len(secretID) > MaxIDLen {
		return nil, errIDTooLong
	}
	if strings.IndexByte(deviceID, 0) >= 0 || strings.IndexByte(secretID, 0) >= 0 {
		return nil, errIDNUL
	}
	ad := make([]byte, 0, len(deviceID)+len(secretID)+22)
	ad = append(ad, deviceID...)
	ad = append(ad, 0)
	ad = append(ad, secretID...)
	ad = append(ad, 0)
	return strconv.AppendInt(ad, version, 10), nil
}

// Seal encrypts plaintext to the device's public key, bound to the device, the secret and its version. enc is the
// encapsulated key (KeySize bytes); every call uses a fresh one, so two seals of the same input differ.
func Seal(public []byte, deviceID, secretID string, version int64, plaintext []byte) (enc, ciphertext []byte, err error) {
	ad, err := additionalData(deviceID, secretID, version)
	if err != nil {
		return nil, nil, fmt.Errorf("seal secret: %w", err)
	}
	kem, kdf, aead := suite()
	pk, err := kem.NewPublicKey(public)
	if err != nil {
		return nil, nil, fmt.Errorf("seal secret: public key: %w", err)
	}
	enc, sender, err := hpke.NewSender(pk, kdf, aead, []byte(Info))
	if err != nil {
		return nil, nil, fmt.Errorf("seal secret: %w", err)
	}
	ciphertext, err = sender.Seal(ad, plaintext)
	if err != nil {
		return nil, nil, fmt.Errorf("seal secret: %w", err)
	}
	return enc, ciphertext, nil
}

// Open decrypts a value Seal produced for the same device, secret and version with the device's private key. Every
// failure — an ID over MaxIDLen bytes or with a NUL byte, a private key of the wrong size, a malformed or foreign enc,
// another device, secret or version, a changed or truncated ciphertext — returns ErrOpen and nothing else.
func Open(private []byte, deviceID, secretID string, version int64, enc, ciphertext []byte) ([]byte, error) {
	ad, err := additionalData(deviceID, secretID, version)
	if err != nil || len(private) != KeySize {
		return nil, ErrOpen
	}
	kem, kdf, aead := suite()
	sk, err := kem.NewPrivateKey(private)
	if err != nil {
		return nil, ErrOpen
	}
	recipient, err := hpke.NewRecipient(enc, sk, kdf, aead, []byte(Info))
	if err != nil {
		return nil, ErrOpen
	}
	plaintext, err := recipient.Open(ad, ciphertext)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}
