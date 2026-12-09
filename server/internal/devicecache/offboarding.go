package devicecache

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"github.com/valkey-io/valkey-go"
)

// deleteChunk bounds the keys of one DEL, so a large organization does not block Valkey with one command.
const deleteChunk = 500

// OffboardDevice is a device of an organization being deleted with its identity keys. Offboarded marks a device that
// has an offboarded_device record: it may still contact the server to fetch its uninstall (plan M17 decision 15).
type OffboardDevice struct {
	ID         uuid.UUID
	KeyIDs     []string
	Offboarded bool
}

// OffboardOrgKeys are the identifiers of the organization's cached keys that no device row names: the SHA-256 of
// every enrollment token secret and every escrow id. The deletion reads them before the database step removes the rows.
type OffboardOrgKeys struct {
	TokenHashes [][]byte
	EscrowIDs   []uuid.UUID
}

// DeleteOrganization deletes the device keys of an organization that is being deleted (plan M17 decision 13,
// amendment l points 2 and 3) and returns how many keys existed:
//   - of every device bp:, hb:, au: and enr: (an enrollment request id is the id of the device it created);
//   - the organization's et: and esc: from refs;
//   - of a device that is not offboarded also cmd:, seq:, sd: and dk: of its keys;
//   - the organization's tt:, its time-ticket ladder tt:<org>:ladder and its metadata tts: (plan M4c.2 decision 10).
//
// An offboarded device keeps dk: (rewritten to status offboarded by the devices step), cmd: with its uninstall, and
// seq: and sd:, which the gateway's request check needs; the worker deletes them on its agent.uninstalled or at the
// 365-day purge. The worker may only delete bp:, tt: and tts: (its delete-only selector, M17 amendment k addendum point 2):
// Valkey allows a DEL only when the root permissions or one selector cover every key of it, and that selector grants
// neither UNLINK nor scripts, so those keys go in plain DEL calls of their own.
func (c *Cache) DeleteOrganization(ctx context.Context, org uuid.UUID, devices []OffboardDevice, refs OffboardOrgKeys) (int64, error) {
	owned := make([]string, 0, 7*len(devices)+len(refs.TokenHashes)+len(refs.EscrowIDs))
	deleteOnly := make([]string, 0, len(devices)+3)
	for _, d := range devices {
		owned = append(owned, heartbeatKey(d.ID), updateRequestKey(d.ID), enrollmentKey(d.ID))
		deleteOnly = append(deleteOnly, bundleKey(d.ID))
		if d.Offboarded {
			continue
		}
		owned = append(owned, commandsKey(d.ID), seqKey(d.ID), deliveredKey(d.ID))
		for _, k := range d.KeyIDs {
			owned = append(owned, deviceKeyKey(k))
		}
	}
	for _, h := range refs.TokenHashes {
		owned = append(owned, tokenKey(h))
	}
	for _, id := range refs.EscrowIDs {
		owned = append(owned, escrowKey(id))
	}
	deleteOnly = append(deleteOnly, ticketKey(org), ladderKey(org), ticketMetaKey(org))
	total, err := c.deleteGroups(ctx, owned, deleteOnly)
	if err != nil {
		return total, fmt.Errorf("delete the device keys of organization %s: %w", org, err)
	}
	return total, nil
}

// DeleteHandedDeviceKeys deletes the live keys bp:, hb:, au: and enr: of devices the devices step hands over (plan M17
// amendment 2026-11-16 t point 1) and returns how many existed. An offboarded device needs none of them: the gateway
// serves it its commands only, from dk:, cmd:, seq: and sd:, which stay. Freeing them page by page keeps a deleting
// organization from holding its live and its offboarded entries at the same time; DeleteOrganization still deletes
// whatever a late writer re-created. bp: goes in DEL calls of its own for the worker's delete-only selector.
func (c *Cache) DeleteHandedDeviceKeys(ctx context.Context, devices []uuid.UUID) (int64, error) {
	owned := make([]string, 0, 3*len(devices))
	deleteOnly := make([]string, 0, len(devices))
	for _, d := range devices {
		owned = append(owned, heartbeatKey(d), updateRequestKey(d), enrollmentKey(d))
		deleteOnly = append(deleteOnly, bundleKey(d))
	}
	total, err := c.deleteGroups(ctx, owned, deleteOnly)
	if err != nil {
		return total, fmt.Errorf("delete the handed devices' live keys: %w", err)
	}
	return total, nil
}

// deleteGroups deletes each group of keys in DEL calls of at most deleteChunk keys that never mix two groups, and
// returns how many keys existed. Valkey allows a DEL only when the root permissions or one selector cover every key of
// it, so a caller passes the keys of each selector as a group of their own.
func (c *Cache) deleteGroups(ctx context.Context, groups ...[]string) (int64, error) {
	var total int64
	for _, keys := range groups {
		for start := 0; start < len(keys); start += deleteChunk {
			n, err := c.c.Do(ctx, c.c.B().Del().Key(keys[start:min(start+deleteChunk, len(keys))]...).Build()).AsInt64()
			if err != nil {
				return total, err
			}
			total += n
		}
	}
	return total, nil
}

// OffboardedKey is an identity key of an offboarded device.
type OffboardedKey struct {
	KeyID     string
	PublicKey []byte // SubjectPublicKeyInfo DER
}

// OffboardedCommand is one signed command an offboarded device keeps in cmd:.
type OffboardedCommand struct {
	ID      uuid.UUID
	Command Command
}

// OffboardedDevice is what the gateway needs to serve a device of a deleted organization its last commands (plan M17
// decision 15, amendment n): its keys, cached with status offboarded, and the signed disarm of the dead man's switch
// and uninstall.
type OffboardedDevice struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	Keys           []OffboardedKey
	Commands       []OffboardedCommand
}

// PutOffboardedDevice adds the device's commands to cmd:<device> and caches every key of the device with status
// offboarded, as PutOffboardedDevices does for one device.
func (c *Cache) PutOffboardedDevice(ctx context.Context, d OffboardedDevice, lastSeq int64) error {
	return c.PutOffboardedDevices(ctx, []OffboardedDevice{d}, map[uuid.UUID]int64{d.ID: lastSeq})
}

// offboardPutChunk bounds the devices of one PutOffboardedDevices pipeline (about 600 commands, 130 KB).
const offboardPutChunk = 100

// PutOffboardedDevices adds each device's commands to cmd:<device> and caches every key of the device with status
// offboarded; a missing seq:<device> is restored from lastSeq, where a device missing from lastSeq counts as 0. It
// never removes a field of cmd: (amendment n point 2): a pending disarm already there stays. It sends one DoMulti per
// offboardPutChunk devices (plan M17 amendment z-2 point 1): valkey-go writes one DoMulti on one connection and Valkey
// executes it in order, so a device's commands still precede its keys and a check-in that already sees the offboarded
// key finds them.
func (c *Cache) PutOffboardedDevices(ctx context.Context, devices []OffboardedDevice, lastSeq map[uuid.UUID]int64) error {
	for start := 0; start < len(devices); start += offboardPutChunk {
		var cmds valkey.Commands
		for _, d := range devices[start:min(start+offboardPutChunk, len(devices))] {
			if len(d.Commands) > 0 {
				hset := c.c.B().Hset().Key(commandsKey(d.ID)).FieldValue()
				for _, cmd := range d.Commands {
					value, err := json.Marshal(cmd.Command)
					if err != nil {
						return fmt.Errorf("devicecache: put offboarded devices: %w", err)
					}
					hset = hset.FieldValue(cmd.ID.String(), string(value))
				}
				cmds = append(cmds, hset.Build())
			}
			if len(d.Keys) == 0 {
				continue
			}
			cmds = append(cmds, c.c.B().Set().Key(seqKey(d.ID)).Value(strconv.FormatInt(lastSeq[d.ID], 10)).Nx().Build())
			for _, k := range d.Keys {
				key := deviceKeyKey(k.KeyID)
				hset := c.c.B().Hset().Key(key).FieldValue()
				for f, v := range deviceKeyFields(DeviceKey{DeviceID: d.ID, OrganizationID: d.OrganizationID,
					Status: KeyOffboarded, PublicKey: k.PublicKey}) {
					hset = hset.FieldValue(f, v)
				}
				cmds = append(cmds, c.c.B().Multi().Build(), c.c.B().Del().Key(key).Build(), hset.Build(), c.c.B().Exec().Build())
			}
		}
		if len(cmds) == 0 {
			continue
		}
		for _, r := range c.c.DoMulti(ctx, cmds...) {
			if err := r.Error(); err != nil && !valkey.IsValkeyNil(err) {
				return fmt.Errorf("devicecache: put offboarded devices: %w", err)
			}
		}
	}
	return nil
}

// DeleteOffboardedDevice deletes what an offboarded device kept (amendment l point 3): dk: of its keys, cmd:, seq:
// and sd:. Its nonce: keys are outside the worker's ACL and expire within NonceTTL (amendment l point 2).
func (c *Cache) DeleteOffboardedDevice(ctx context.Context, device uuid.UUID, keyIDs []string) error {
	keys := []string{commandsKey(device), seqKey(device), deliveredKey(device)}
	for _, k := range keyIDs {
		keys = append(keys, deviceKeyKey(k))
	}
	if err := c.c.Do(ctx, c.c.B().Del().Key(keys...).Build()).Error(); err != nil {
		return fmt.Errorf("devicecache: delete the keys of offboarded device %s: %w", device, err)
	}
	return nil
}
