# Network profiles: CA certificates, Wi-Fi and WireGuard

Paddock writes NetworkManager connections for Wi-Fi (WPA-PSK and WPA-Enterprise) and WireGuard to the devices of an
organization or of a device group, and CA certificates for them (plan M22, ADR 0063, ADR 0066). The portal page is
*Network* (`/network`) with the tabs *CA certificates*, *Wi-Fi* and *VPN*; the API is below `/api/v1/network/`. Reading
needs any organization role; every write needs `org_admin` with a step-up and is an audit event
(`network_profile.created`, `.updated`, `.deleted`). Passphrases and preshared keys are configuration secrets
(*Settings* → *Secrets*, `/api/v1/config-secrets`): a profile names a secret, never a value.

## What lands on the device

| Profile | Files | Notes |
| --- | --- | --- |
| CA certificate | `/usr/local/share/ca-certificates/paddock/net-<name>.crt` (0644), then `update-ca-certificates` | the certificate becomes trusted system-wide |
| Wi-Fi | `/etc/NetworkManager/system-connections/paddock-<name>.nmconnection` (0600 root) | WPA-PSK: the passphrase in the keyfile; WPA-Enterprise (PEAP or TTLS): CA, domain suffix match, an optional anonymous identity and the placeholder identity `username-not-set`, never the user's password; once the user set their user name, that user name, which the agent keeps (below) |
| WireGuard | the keyfile as above, with `interface-name=wg-<8 hex digits>`; the device's private key in `/var/lib/paddock/network/wg-<profile id>.key` (0600 root) | the private key is created on the device and never leaves it |

Every keyfile starts with the line `# Managed by Paddock. Do not edit: local changes are reverted.` A local change of a
Paddock keyfile or certificate is drift: the agent restores it and reports `device.config_drift_corrected` (resource
`network`). Paddock never reads, changes or removes a connection without that header, also when its name starts with
`paddock-`.

The connection name is `paddock-<profile name>`. **Wi-Fi and VPN profiles share one name space** (decision 95): a
WireGuard profile cannot take the name of a Wi-Fi profile and the other way round (409 `name_taken`); a Wi-Fi profile
of the organization and one of a device group may have the same name, the group's wins on its devices. CA
certificates have names of their own. A WireGuard profile's interface name is derived from its ID; a second profile
whose interface name would be the same is refused with 409 `conflict`, delete and create one of them again.

**`name_conflict` on a device.** When two entries of a bundle would write the same keyfile or the same interface, the
device holds all of them: it writes, rewrites and removes none of their files and reports `failed` with
`name_conflict: <profile id>` for each. It ends by itself: for a shared name when one profile is renamed or the carried
profile of the device (below) goes away; for a shared interface name when one of the two VPN profiles is deleted and
created again (it gets a new ID and with it a new interface name).

**A secret that cannot be sealed for a device.** Secrets reach a device sealed to its own encryption key. When a
secret cannot be sealed for a device (no or an invalid device key, OpenBao unavailable for it), a network profile the
device already has is **carried forward unchanged, never dropped**: the device keeps the version it had, including its
sealed secret, until sealing works again (plan M22 decisions 87–93; contract point 8: removing a network the device
may use to reach its server could cut it off). The compile records the warning `secrets_carried` and the device is
listed under attention. A profile the device does not have yet is left out until it can be sealed. An administrator
who must end the old version at once deletes the profile or takes the device out of its audience. After the device's
encryption key was replaced (`device.secrets_key_changed`), a carried profile may be sent once more with the secret
sealed to the old key; whoever holds the old key could already open the earlier bundle, so nothing new is exposed
(RR-168).

## WPA-Enterprise: the user's identity

A WPA-Enterprise profile stores no identity and no password: each user sets their own user name once on the device and
enters their own password. NetworkManager does not load a PEAP or TTLS connection without an identity, so Paddock's
keyfile carries the placeholder `identity=username-not-set` (plan M22 decision 105); GNOME shows it in the user-name
field, and the connection fails until the user replaces it. Entering a user name in the password dialog is not enough:
NetworkManager takes only the password from it.

What the user does, once per device and network:

- GNOME Settings → Wi-Fi → the network's settings → Security: user name and password; or
- `nmcli connection modify paddock-<name> 802-1x.identity <user name>`.

The edit asks for the user's own password (it changes a system connection; the user is a local administrator). The
password is asked on the first connection and kept in the user's keyring (`password-flags=1`).

**Without an anonymous identity the user name travels outside the TLS tunnel.** PEAP and TTLS send an outer identity
in the clear before the tunnel is up; when the profile has no anonymous identity, that is the user's name. Set an
anonymous identity (for example `anonymous@example.com`, with the realm your RADIUS server routes by) to keep user
names off the air.

**The agent keeps the user's identity, and the connection keeps following the profile** (plan M22 decisions 108 to
112). On Ubuntu the user's edit makes NetworkManager delete Paddock's keyfile and keep the connection as its own netplan
copy (`/etc/netplan/90-NM-<uuid>.yaml`, rendered to `/run/NetworkManager/system-connections/netplan-NM-<uuid>-<ssid>.nmconnection`
for a Wi-Fi connection; a WireGuard connection is rendered to `netplan-<interface name>.nmconnection`, which NetworkManager drops when its YAML file is
removed and the connections are reloaded, plan M22 decisions 126 and 127). At its next drift pass the
agent reads the user name NetworkManager holds for the connection, keeps it in its own record
(`/var/lib/paddock/network/state.json`, readable by root only), writes its keyfile again with that user name instead of
the placeholder, removes the netplan copy and reloads NetworkManager; the device reports one
`device.config_drift_corrected` for `network`. The connection stays up and the user is not asked again. From then on a
change of the profile (SSID, method, domain suffix match, anonymous identity, autoconnect) reaches the connection with
the user name kept, and deleting the profile removes the connection. The user name never appears in the agent's log,
its events, the check-in or a diagnostics bundle.

The same take-back applies to a WPA-PSK or WireGuard connection that a user edits through NetworkManager: the profile's
settings win again at the next pass, and an active VPN connection is brought up again with Paddock's keyfile (and so
with the device's current key).

When NetworkManager cannot tell the agent the user name, the agent leaves that connection as it is for the pass and
reports `the user's identity could not be read` for it; the next pass tries again. No manual clean-up of a netplan copy
is needed. What remains is listed as RR-173: an edit within one drift interval before Paddock is removed (see
[Removing Paddock from a device](#removing-paddock-from-a-device)), and distributions whose NetworkManager stores an
edited connection elsewhere (not supported).

## WireGuard

### Supported topology

The portal shows this when a VPN profile is created:

> Paddock's server must be reachable for the devices without this VPN. A server that can be reached only through this
> VPN is not supported: a device that loses the tunnel would lose its configuration too.

Paddock manages the device end of a tunnel. The gateway is the organization's own; Paddock has no access to it and
never configures it. The gateway **pulls** the list of the devices that may connect (below). Paddock records that the
gateway fetched the list, **not** what the gateway configured.

DNS servers and allowed IPs of a VPN profile are **IPv4 only** (decisions 96 and 97); an IPv6 value is refused with 422
`invalid_request`. A device gets an IPv4 tunnel address only and the gateway accepts only that address from it, so
IPv6 traffic never goes through the tunnel and an IPv6 route into it would only drop traffic. A profile whose allowed
IPs cover every address (`0.0.0.0/0`, or halves such as `0.0.0.0/1` with `128.0.0.0/1`) cannot connect by itself
(`autoconnect` must be false).

### Keys and addresses

The device creates its key pair when the profile arrives and reports the public key in its next check-in. The server
gives it the lowest free address of the profile's pool (the first host address is left to the gateway), records
`network_profile.peer_added` and compiles a new bundle with the address; the device then writes the keyfile. A new
device therefore appears in the list one check-in after it received the profile.

The peer list (*VPN* → profile → *Peers*, `GET …/wireguard-profiles/{id}/peers`) shows per device the hostname,
address, public key, key time and status: `active`, `awaiting_key`, `revoked` (by an administrator), `lock_requested`
(a Lock or Destroy request blocks it), `device_inactive` (retired, uninstalled or quarantined) or `outside_audience`.

### The gateway's pull

The gateway fetches `GET /api/v1/network/wireguard-profiles/{id}/peers/export` with an API token of the role
`org_auditor` (*Settings* → *API tokens*; read-only, it cannot call any action). The body is `text/plain`, one
`[Peer]` block per device that may connect, with its public key and its tunnel address as `AllowedIPs`, and a strong
`ETag`. A request with `If-None-Match` and the current ETag gets `304` without a body and without an audit event; a
`200` is recorded as `network_profile.peers_exported`. The profile's detail shows `gateway_current` (the gateway has
the current list) and `exported_at`. The list never contains a private or preshared key.

**Fetch interval.** Every change of the list takes effect at the gateway's next fetch. Fetch at least every
**5 minutes**; every minute is cheap (a `304` costs no write).

**Reference sync script.** Documentation, not a Paddock component; it needs `curl` and `wireguard-tools` and runs as
root, for example from a systemd timer. `WG_BASE_CONF` holds the gateway's `[Interface]` section (`PrivateKey`,
`ListenPort`); the script appends the list and applies it with `wg syncconf`, which adds, changes and removes peers
without interrupting the others. With a shared preshared key, `WG_PRESHARED_KEY_FILE` names a file with it. The
script hands the configuration to `wg` on a pipe (`/dev/stdin`), not as a file path: on Ubuntu 26.04 an AppArmor
profile confines `wg` to files under `/etc/wireguard`, so `wg syncconf <interface> <file>` fails there with
`fopen: Permission denied` for any other directory, including the script's state directory. The system gate
`TestNetworkGates` runs exactly this script.

<!-- paddock-wg-sync begin -->
```sh
#!/bin/sh
# paddock-wg-sync: applies the peer list of one Paddock WireGuard profile to a WireGuard interface.
set -eu
: "${PADDOCK_URL:?PADDOCK_URL is not set (https://admin.example.org)}"
: "${PADDOCK_PROFILE_ID:?PADDOCK_PROFILE_ID is not set}"
: "${PADDOCK_TOKEN_FILE:?PADDOCK_TOKEN_FILE is not set (a file with the org_auditor API token)}"
: "${WG_INTERFACE:?WG_INTERFACE is not set}"
: "${WG_BASE_CONF:?WG_BASE_CONF is not set (the [Interface] section)}"
state="${PADDOCK_STATE_DIR:-/var/lib/paddock-wg-sync}/$PADDOCK_PROFILE_ID"
umask 077
mkdir -p "$state"
printf 'Authorization: Bearer %s\n' "$(cat "$PADDOCK_TOKEN_FILE")" >"$state/auth"
set -- --silent --show-error --max-time 60 --header @"$state/auth" --dump-header "$state/headers" \
	--output "$state/peers.new" --write-out '%{http_code}'
if [ -s "$state/etag" ] && [ -s "$state/peers" ]; then
	set -- "$@" --header "If-None-Match: $(cat "$state/etag")"
fi
if [ -n "${PADDOCK_CA_FILE:-}" ]; then
	set -- "$@" --cacert "$PADDOCK_CA_FILE"
fi
code=$(curl "$@" "$PADDOCK_URL/api/v1/network/wireguard-profiles/$PADDOCK_PROFILE_ID/peers/export")
case "$code" in
304) exit 0 ;;
200) ;;
*)
	echo "paddock-wg-sync: HTTP $code from the peer list" >&2
	exit 1
	;;
esac
if [ -n "${WG_PRESHARED_KEY_FILE:-}" ]; then
	psk=$(cat "$WG_PRESHARED_KEY_FILE")
	sed "/^PublicKey = /a PresharedKey = $psk" "$state/peers.new" >"$state/peers.psk"
	mv "$state/peers.psk" "$state/peers.new"
fi
cat "$WG_BASE_CONF" "$state/peers.new" >"$state/wg.conf"
# On a pipe, not a path: Ubuntu's AppArmor profile for wg (26.04) lets it open files only under /etc/wireguard.
cat "$state/wg.conf" | wg syncconf "$WG_INTERFACE" /dev/stdin
mv "$state/peers.new" "$state/peers"
tr -d '\r' <"$state/headers" | sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' >"$state/etag"
```
<!-- paddock-wg-sync end -->

A gateway that stops fetching is visible only on the profile (`gateway_current: false`); Paddock sends no notification
for it.

### What takes effect when

| Event | On the server | At the gateway | On the device |
| --- | --- | --- | --- |
| *Revoke* a peer (typed hostname, reason; `network_profile.peer_revoked`) | out of the list at once | at its next fetch | the profile leaves the device's next bundle: connection down, keyfile and key file removed |
| *Reinstate* a revoked peer (`network_profile.peer_reinstated`) | new key epoch | the new key after the device reported it | the device creates a new key; the old one is never accepted again |
| Lock or Destroy request ([revocation.md](revocation.md#vpn-peers-wireguard)) | out of every profile's list from the moment it is recorded | at its next fetch | nothing until its next compile; it cannot connect any more |
| Retire, uninstall, quarantine, removal from the profile's group, profile deleted | out of the list (no event of its own) | at its next fetch | the profile leaves the device's next bundle |
| *New key* for one peer (optionally *at once*), *New keys for all devices* (`network_profile.key_rotation_requested`) | new key epoch; *at once* drops the old key from the list immediately, otherwise when the new key arrives | the new key after the device reported it | new key with its next bundle (below) |
| Hand-over with *New VPN keys* (default on, [device-handover.md](device-handover.md)) | new key epoch for every profile of the device, old keys dropped at once | at its next fetch | new keys with its next bundle |
| User offboarding without a hand-over | nothing: VPN keys are **not** rotated | — | — |

**A key rotation or a profile change on a connected device.** The device writes the new keyfile and reconnects an
active VPN connection by itself (`nmcli connection up`; decision 99); interface name and connection stay the same. A VPN
the user had disconnected is not reconnected. There is no VPN traffic from the moment the device switched to the new
key until the gateway fetched the list with it: at most one check-in interval (5 minutes) plus the gateway's fetch
interval (a new key *at once*: see the next paragraph). Afterwards the tunnel returns with the device's **first
outgoing packet**: WireGuard starts a handshake only
when the device sends something. With `persistent_keepalive: 0` (the default) an idle device is therefore not
reachable from the network behind the gateway until it sends something itself; profiles whose devices must be
reachable from that side set a keepalive (**25** recommended; the device then handshakes within about 30 seconds after
the fetch). When the reconnect fails, the device's `network` resource reports `failed` with
`reactivate_failed: <profile id>` and the device retries after 1, 5 and 15 minutes; a VPN the user disconnected in the
meantime is left alone. When `nmcli` cannot list the active connections, the key is still changed and a running tunnel
is still reconnected. After a failed reconnect that is followed by a failed keyfile write, the VPN can stay off until
the user connects it, and the device's configuration status then shows no `reactivate_failed` (RR-172).

**A new key *at once*.** When the stored key is cleared — *New key* with *at once*, a hand-over with *New VPN keys*, a
reinstated peer, a resolved quarantine — the device removes the VPN connection with its next bundle: it disappears
from the network settings. It returns with the same name and settings with the bundle after the check-in in which the
device reported its new key, normally two check-in intervals (about 10 minutes) later. A profile with `autoconnect`
connects by itself then; any other is connected by the user.

**Reinstate VPN access** on the device page (`POST /api/v1/devices/{id}/reinstate-vpn`, step-up,
`device.vpn_reinstated`) ends a finished Lock or a rejected, failed or expired Lock or Destroy request for all VPN
profiles at once; every peer then needs a new key. It is refused while a request is under way and after a confirmed
Destroy. *Reinstate* in a profile's peer list only ends an administrator's revocation of that peer.

### Preshared key

A profile can name one configuration secret as preshared key. It is **the same for every device of the profile**: it
adds a symmetric layer against a future break of the key exchange, it does not authenticate a device. Root on any
device of the profile can read it. The gateway needs it too (`WG_PRESHARED_KEY_FILE` above); the export never
contains it. Rotating it means: replace the secret's value, wait until the devices applied the new bundle, then
change the gateway's file; in between the tunnels of devices on the other value do not handshake.

### When a tunnel cuts the device off (the guard)

A profile that routes the server's address into a tunnel that does not work would keep the device from its
management. The agent watches its own active VPN connections: after **three failed check-ins in a row** (no HTTP
response) it takes them down and checks in at once.

- **The check-in works without them:** the VPN was the cause. They stay down; a profile that connects by itself is
  held back for 5 minutes, then 15, then every hour, and reconnected by itself when the hold ends (the agent runs
  `nmcli connection up`). A VPN the user connects or disconnects during a hold is left as the user left it. The device
  reports `network.profile_disabled` once (`device.network_profile_disabled`) and is listed under attention
  (`network_profile_disabled`, with the number of held VPN profiles) until each held profile works again
  (`device.network_profile_enabled`, reason `connected`), changes (`profile_changed`) or leaves the device
  (`profile_removed`).
- **The check-in fails anyway:** the server is down, not the VPN. The agent brings the connections up again, reports
  nothing, and evaluates again after three more failed check-ins and at least an hour.

The guard never touches Wi-Fi or a connection Paddock did not write.

### Clean-up at the gateway

Deleting a profile, offboarding an organization or removing Paddock from all devices leaves the gateway's
configuration as it was: Paddock cannot reach it. Remove the interface or its peers on the gateway, stop the sync
timer and revoke its API token. The delete dialog of a VPN profile says so.

## Removing Paddock from a device

The removal ([uninstall.md](uninstall.md)) takes Paddock's VPN connections down and sets their keyfiles to
`autoconnect=false` before it sends its report, so no Paddock VPN starts by itself while the report is retried, also
across a reboot. The report goes first; the network profiles are removed **after** it (at most 30 minutes later when
the server cannot be reached), so a device whose network is a Paddock Wi-Fi profile can still report:

- `leave`: only the VPN profiles and their keys are removed; Wi-Fi profiles and CA certificates stay and are ordinary
  NetworkManager connections of the device from then on (their passphrases stay readable for root, as before);
- `reset`: every Paddock keyfile and CA certificate is removed and the trust store rebuilt.

A connection a user edited through NetworkManager lives on in NetworkManager's netplan copy until the agent's next
drift pass takes it back (see "WPA-Enterprise: the user's identity"). The removal also removes that copy: of an edited VPN connection in both modes (first directly
before the report, so the VPN goes down from Paddock's keyfile, then again after it), of an edited Wi-Fi connection
in `reset` only and only after the report; in `leave` an edited Wi-Fi connection stays like the others.

A Paddock connection that a user edits through NetworkManager after the agent's last pass and before Paddock is
removed keeps NetworkManager's netplan copy (`/etc/netplan/90-NM-<uuid>.yaml`) on the device, in mode `leave` and in
mode `reset`: at that moment no Paddock keyfile names the connection, so the removal does not know it. The window is
one drift interval before the removal starts, plus the time the removal itself takes until it has sent its report (up
to 30 minutes when the server cannot be reached).
For a VPN connection the copy holds the device's private key of that moment in two files: that file and
NetworkManager's rendering of it below `/run/NetworkManager/system-connections` (measured on Ubuntu 24.04 and
26.04). VPN access is ended on the server side in every case. To remove it by hand: delete
`/etc/netplan/90-NM-<uuid>.yaml`; for a Wi-Fi connection also delete
`/run/NetworkManager/system-connections/netplan-NM-<uuid>-<network name>.nmconnection`; then run
`nmcli connection reload`. For a VPN connection NetworkManager drops its rendering
(`/run/NetworkManager/system-connections/netplan-<interface name>.nmconnection`) with that reload. Before that,
`nmcli -t -f NAME,UUID,FILENAME connection show` names the connection's UUID and its rendering; afterwards it no
longer lists the connection. The rendering does not survive a restart of the device on its own; the YAML file
does.

## Wi-Fi lab checklist

The system gate associates with a simulated access point (mac80211_hwsim and hostapd); a real access point and RADIUS
server are checked in the lab before a release that changes the network reconciler:

1. A WPA-PSK profile for the lab SSID with a secret: the laptop connects by itself; `nmcli -g
   802-11-wireless-security.psk -s connection show paddock-<name>` shows the secret's value (as root).
2. A WPA-Enterprise profile (PEAP and TTLS) with the lab RADIUS server's CA and its domain appears in GNOME's Wi-Fi
   list; before the user's edit the password dialog shows the user name `username-not-set` and the connection fails;
   after the user set their user name in GNOME Settings and entered the password the connection comes up, and comes up
   again after a reboot without a question; `journalctl -u paddock-supervisor` shows one drift of `network` and no
   more. Note in the result whether the edit in GNOME Settings asked for the administrator password.
3. A wrong domain suffix: the connection is refused (the RADIUS certificate is not accepted).
4. Change the passphrase secret: the laptop reconnects with the new one after its next bundle.
5. Delete the profile: the connection goes away; with mode `leave` of a removal the Wi-Fi profile stays.
6. A real WireGuard gateway with the sync script above: connect, rotate the key, revoke the peer; each takes effect as
   the table above says.
