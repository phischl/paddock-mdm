package devicecache

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/timeticket"
)

// ErrLadderKey reports a malformed ladder key file; the message never contains key material.
var ErrLadderKey = errors.New("devicecache: malformed time-ticket ladder key")

// errLadderEnvelope refuses to seal an envelope larger than ladderMaxEnvelope.
var errLadderEnvelope = errors.New("devicecache: time-ticket envelope too large to seal")

// ladderMaxEnvelope bounds the envelope a rung seals. The agent refuses a time ticket above timeticket.MaxEnvelopeSize,
// so a larger rung could never be used; a signed ticket is a few hundred bytes, far below it.
const ladderMaxEnvelope = timeticket.MaxEnvelopeSize

// errLadderOpen is every failure to open a sealed rung: unknown key, wrong binding or tampering look the same.
var errLadderOpen = errors.New("devicecache: cannot open a time-ticket ladder rung")

const (
	ladderSealVersion = 0x01
	ladderKeyLen      = 32
	ladderKIDLen      = 8
	ladderNonceLen    = 12
	ladderHeaderLen   = 1 + ladderKIDLen + ladderNonceLen
	ladderAADLabel    = "paddock/time-ticket-ladder/v1"
	ladderKIDLabel    = "paddock time-ticket ladder key id v1"
)

// LadderKeyring holds the ladder key that seals rungs and an optional previous key that only opens them (ADR 0065
// decision 7).
type LadderKeyring struct {
	ids   [][ladderKIDLen]byte
	aeads []cipher.AEAD
}

// ParseLadderKeyring parses the content of the ladder key file: one or two whitespace-separated tokens, each the
// unpadded base64url encoding of exactly 32 bytes; the first seals and opens, the second only opens (plan M4c.2
// decision 15).
func ParseLadderKeyring(content string) (*LadderKeyring, error) {
	tokens := strings.Fields(content)
	if len(tokens) == 0 || len(tokens) > 2 {
		return nil, ErrLadderKey
	}
	k := &LadderKeyring{}
	var seen [][]byte
	for _, tok := range tokens {
		key, err := base64.RawURLEncoding.Strict().DecodeString(tok)
		if err != nil || len(key) != ladderKeyLen {
			return nil, ErrLadderKey
		}
		for _, s := range seen {
			if bytes.Equal(s, key) {
				return nil, ErrLadderKey
			}
		}
		seen = append(seen, key)
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, ErrLadderKey
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, ErrLadderKey
		}
		k.ids = append(k.ids, ladderKID(key))
		k.aeads = append(k.aeads, aead)
	}
	return k, nil
}

func ladderKID(key []byte) [ladderKIDLen]byte {
	h := sha256.New()
	h.Write([]byte(ladderKIDLabel))
	h.Write([]byte{0})
	h.Write(key)
	var id [ladderKIDLen]byte
	copy(id[:], h.Sum(nil))
	return id
}

// KeyID returns the 16-hex identifier of the sealing key.
func (k *LadderKeyring) KeyID() string { return hex.EncodeToString(k.ids[0][:]) }

// Keys returns the number of keys (1 or 2).
func (k *LadderKeyring) Keys() int { return len(k.ids) }

// ladderAAD binds a sealed rung to its organization, its slot and the key identifier it names (plan M4c.2 decision
// 14), so a rung moved to another organization or slot, or presented under another key, does not open.
func ladderAAD(org uuid.UUID, slot time.Time, kid [ladderKIDLen]byte) []byte {
	aad := make([]byte, 0, len(ladderAADLabel)+16+8+ladderKIDLen)
	aad = append(aad, ladderAADLabel...)
	aad = append(aad, org[:]...)
	aad = binary.BigEndian.AppendUint64(aad, uint64(slot.Unix())) //nolint:gosec // two's complement keeps the binding
	return append(aad, kid[:]...)
}

func (k *LadderKeyring) seal(org uuid.UUID, slot time.Time, envelope []byte) ([]byte, error) {
	if len(envelope) > ladderMaxEnvelope {
		return nil, fmt.Errorf("%w: %d bytes, at most %d", errLadderEnvelope, len(envelope), ladderMaxEnvelope)
	}
	kid := k.ids[0]
	out := make([]byte, ladderHeaderLen, ladderHeaderLen+len(envelope)+k.aeads[0].Overhead())
	out[0] = ladderSealVersion
	copy(out[1:], kid[:])
	nonce := out[1+ladderKIDLen : ladderHeaderLen]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("devicecache: ladder nonce: %w", err)
	}
	return k.aeads[0].Seal(out, nonce, envelope, ladderAAD(org, slot, kid)), nil
}

// Open returns the envelope of a sealed rung of org at slot; every failure is the same error, so a caller learns
// nothing about why.
func (k *LadderKeyring) Open(org uuid.UUID, slot time.Time, sealed []byte) ([]byte, error) {
	if k == nil || len(sealed) < ladderHeaderLen || sealed[0] != ladderSealVersion {
		return nil, errLadderOpen
	}
	var kid [ladderKIDLen]byte
	copy(kid[:], sealed[1:1+ladderKIDLen])
	for i, id := range k.ids {
		if id != kid {
			continue
		}
		plain, err := k.aeads[i].Open(nil, sealed[1+ladderKIDLen:ladderHeaderLen], sealed[ladderHeaderLen:], ladderAAD(org, slot, kid))
		if err != nil {
			return nil, errLadderOpen
		}
		return plain, nil
	}
	return nil, errLadderOpen
}
