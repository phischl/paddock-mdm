package uninstall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/paths"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/pkg/policy"
)

// Units Paddock runs, stopped first; the supervisor stops the agent with it.
var paddockUnits = []string{"paddock-supervisor.service", reconcile.RegularTimerUnit, "paddock-disk-setup.service"}

// stopServices stops and disables the supervisor (and with it the agent), the regular update timer and the disk
// setup. Only a supervisor that keeps running fails the step.
func (h *Helper) stopServices(ctx context.Context) string {
	var errs []string
	if err := h.run(ctx, "systemctl", "stop", paddockUnits[0]); err != nil {
		errs = append(errs, err.Error())
	}
	for _, args := range [][]string{{"disable", paddockUnits[0]}, {"stop", paddockUnits[1]}, {"stop", paddockUnits[2]},
		append([]string{"reset-failed"}, paddockUnits...)} {
		_ = h.run(ctx, "systemctl", args...)
	}
	if len(errs) > 0 {
		return failed("%s", strings.Join(errs, "; "))
	}
	return stepDone
}

// deleteSelfLock deletes a stored self-lock token like the command delete_self_lock, and its warning; a missing token
// is success. It runs once the agent is stopped, so nothing can store a new token before the removal (M17 amendment u
// point 1).
func (h *Helper) deleteSelfLock(ctx context.Context) error {
	if err := os.Remove(h.path(paths.SelfLockFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(h.path(paths.DMSIssueFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.WarnContext(ctx, "removing the dead man's switch warning failed", "path", paths.DMSIssueFile, "error", err)
	}
	return nil
}

// restartServices brings Paddock back after a removal that stopped before removing anything; the restarted agent
// reports helper_failed (M17 amendment u point 2). The disk setup is not started: it runs only at the first boot.
func (h *Helper) restartServices(ctx context.Context) {
	for _, args := range [][]string{{"enable", "--now", paddockUnits[0]}, {"start", paddockUnits[1]}} {
		if err := h.run(ctx, "systemctl", args...); err != nil {
			slog.ErrorContext(ctx, "restarting Paddock failed", "error", err)
		}
	}
}

// updateFiles are the update configuration Paddock wrote (plan M5b decision 5).
var updateFiles = []string{reconcile.PinFile, reconcile.UnattendedConf, reconcile.UpgradeTimerDropIn,
	reconcile.SecurityServiceDropIn, reconcile.RegularService, reconcile.RegularTimer}

// heldPackages lists the packages Paddock holds with apt-mark (reconcile.Updates).
const heldPackages = "/var/lib/paddock/state/held-packages"

// updateConfiguration releases Paddock's package holds and removes its update configuration.
func (h *Helper) updateConfiguration(ctx context.Context) string {
	var errs []string
	if data, err := os.ReadFile(h.path(heldPackages)); err == nil {
		held := slices.DeleteFunc(strings.Fields(string(data)), func(p string) bool {
			if h.knownPackage(ctx, p) {
				return false
			}
			errs = append(errs, "apt knows no package named "+p+": its hold is left")
			return true
		})
		if len(held) > 0 {
			if err := h.run(ctx, "apt-mark", append([]string{"unhold"}, held...)...); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	for _, f := range updateFiles {
		if err := h.remove(f); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if err := h.run(ctx, "systemctl", "daemon-reload"); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return failed("%s", strings.Join(errs, "; "))
	}
	return stepDone
}

// softwareSources removes the APT sources, keyrings, forbid pins and the Paddock repository's credential (plan M13c
// decision 15) of the software catalog and Paddock's system Flatpak remotes and masks, and refreshes the package lists
// (plan M13a decision 29, plan M13b decision 10). The installed applications stay; the Himmelblau source and keyring
// are the himmelblau step's.
func (h *Helper) softwareSources(ctx context.Context) string {
	var errs []string
	files := []string{reconcile.SoftwareForbidFile, reconcile.SoftwareAuthFile}
	for _, d := range []struct{ dir, suffix string }{{reconcile.SoftwareSourceDir, ".sources"}, {reconcile.SoftwareKeyringDir, ".gpg"}} {
		entries, _ := os.ReadDir(h.path(d.dir)) // a missing directory has nothing to remove
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), reconcile.SoftwarePrefix) && strings.HasSuffix(e.Name(), d.suffix) {
				files = append(files, d.dir+"/"+e.Name())
			}
		}
	}
	for _, f := range files {
		if err := h.remove(f); err != nil {
			errs = append(errs, err.Error())
		}
	}
	errs = append(errs, h.flatpakMasks(ctx)...)
	errs = append(errs, h.flatpakRemotes(ctx)...)
	if err := h.run(ctx, "apt-get", "update", "-q"); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return failed("%s", strings.Join(errs, "; "))
	}
	return stepDone
}

// flatpakMasksRecord lists the system masks Paddock added for forbidden and held applications (reconcile.Software).
const flatpakMasksRecord = "/var/lib/paddock/state/flatpak-masks"

// flatpakMasks releases the recorded masks that are still in place, like the APT forbid pins and holds, so the
// applications update again after the device left; a mask the device set itself is not in the record. The record
// goes once every mask is released.
func (h *Helper) flatpakMasks(ctx context.Context) []string {
	data, err := os.ReadFile(h.path(flatpakMasksRecord))
	if err != nil {
		return nil
	}
	out, exit, err := h.Run(ctx, packageTimeout, "flatpak", "mask", "--system")
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return nil
	case err != nil:
		return []string{"flatpak mask: " + err.Error()}
	case exit != 0:
		return []string{fmt.Sprintf("flatpak mask: exit %d", exit)}
	}
	// flatpak mask --remove fails for a pattern that is not masked; the listing is one indented pattern per line.
	masked := map[string]bool{}
	for line := range strings.Lines(out) {
		if f := strings.Fields(line); len(f) == 1 && !strings.HasSuffix(f[0], ":") {
			masked[f[0]] = true
		}
	}
	var errs []string
	for _, ref := range strings.Fields(string(data)) {
		if !masked[ref] {
			continue
		}
		if err := h.run(ctx, "flatpak", "mask", "--remove", "--system", ref); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) == 0 {
		if err := h.remove(flatpakMasksRecord); err != nil {
			errs = append(errs, err.Error())
		}
	}
	return errs
}

// flatpakRemotes removes every paddock-* system remote. --force keeps the applications installed from it; a device
// without flatpak has no remotes.
func (h *Helper) flatpakRemotes(ctx context.Context) []string {
	out, exit, err := h.Run(ctx, packageTimeout, "flatpak", "remotes", "--system", "--show-disabled", "--columns=name")
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return nil
	case err != nil:
		return []string{"flatpak remotes: " + err.Error()}
	case exit != 0:
		return []string{fmt.Sprintf("flatpak remotes: exit %d", exit)}
	}
	var errs []string
	for line := range strings.Lines(out) {
		if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], reconcile.SoftwarePrefix) {
			if err := h.run(ctx, "flatpak", "remote-delete", "--system", "--force", f[0]); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	return errs
}

// knownPackage reports whether apt has a real package of exactly this name: the held packages come from bundles, and
// apt-mark reads a name it has no package of as a pattern (reconcile.KnownPackage, architect decision 2026-11-03).
func (h *Helper) knownPackage(ctx context.Context, name string) bool {
	out, exit, err := h.Run(ctx, packageTimeout, "apt-cache", "pkgnames", name)
	return err == nil && exit == 0 && slices.Contains(strings.Fields(out), name)
}

// Paddock's sudoers files of directory users and the notices (plan M3b, M8x).
const (
	sudoersDir    = "/etc/sudoers.d"
	sudoersPrefix = "paddock-u-"
)

// sudoersAndNotices removes Paddock's sudoers files (one visudo check afterwards; a failing check restores the file
// removed last), the login deny list and the notices.
func (h *Helper) sudoersAndNotices(ctx context.Context) string {
	var errs []string
	entries, _ := os.ReadDir(h.path(sudoersDir))
	var last string
	var lastData []byte
	var lastMode fs.FileMode
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), sudoersPrefix) || !e.Type().IsRegular() {
			continue
		}
		file := filepath.Join(sudoersDir, e.Name())
		data, err := os.ReadFile(h.path(file))
		info, ierr := e.Info()
		if err != nil || ierr != nil {
			errs = append(errs, file+": unreadable")
			continue
		}
		if err := fsutil.Remove(h.path(file)); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		last, lastData, lastMode = file, data, info.Mode().Perm()
	}
	if last != "" {
		if err := h.run(ctx, "visudo", "-c"); err != nil {
			errs = append(errs, err.Error())
			if werr := os.WriteFile(h.path(last), lastData, lastMode); werr != nil { //nolint:gosec // a paddock-u- file just read from sudoers.d
				errs = append(errs, "restore "+last+": "+werr.Error())
			}
		}
	}
	for _, f := range []string{reconcile.DenyList, reconcile.NoticeSSH, reconcile.NoticeIssue} {
		if err := h.remove(f); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if removed, err := h.removed(reconcile.NoticeSSHConfig); err != nil {
		errs = append(errs, err.Error())
	} else if removed {
		_ = h.run(ctx, "systemctl", "try-reload-or-restart", "ssh.service")
	}
	if removed, err := h.removed(reconcile.NoticeGDM); err != nil {
		errs = append(errs, err.Error())
	} else if removed {
		if err := h.run(ctx, "dconf", "update"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return failed("%s", strings.Join(errs, "; "))
	}
	return stepDone
}

// quarantine holds the sudoers files the agent quarantined; nothing of it goes back to /etc/sudoers.d.
const quarantine = "/var/lib/paddock/quarantine"

// quarantineCopy keeps the quarantined files in ResultDir.
func (h *Helper) quarantineCopy() string {
	src := h.path(quarantine)
	if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) {
		return stepSkipped
	}
	if err := copyTree(src, h.path(filepath.Join(ResultDir, "quarantine"))); err != nil {
		return failed("%v", err)
	}
	return stepDone
}

// managedFiles removes the files Paddock manages whose content is unchanged; changed files and files on a path the
// policy denies stay.
func (h *Helper) managedFiles(ctx context.Context) string {
	data, err := os.ReadFile(h.path("/var/lib/paddock/state/managed.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return stepSkipped
	}
	var m struct {
		Files map[string]string `json:"files"`
	}
	if err != nil || json.Unmarshal(data, &m) != nil {
		return failed("managed.json unreadable")
	}
	var errs []string
	for _, p := range slices.Sorted(func(yield func(string) bool) {
		for p := range m.Files {
			if !yield(p) {
				return
			}
		}
	}) {
		if policy.ValidatePath(p) != nil {
			continue
		}
		content, err := os.ReadFile(h.path(p))
		if err != nil {
			continue
		}
		if sum := sha256.Sum256(content); hex.EncodeToString(sum[:]) != m.Files[p] {
			continue
		}
		if err := fsutil.Remove(h.path(p)); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if err := h.run(ctx, "systemctl", "daemon-reload"); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return failed("%s", strings.Join(errs, "; "))
	}
	return stepDone
}

// Where Ubuntu's netplan integration keeps a connection that a user edited through NetworkManager (plan M22 decision
// 106a point 1, decision 126). agent/internal/reconcile has its own unexported copy on purpose (plan M22, interfaces
// of decisions 106a and 106b, point 4).
const (
	netplanDir = "/etc/netplan" // file: 90-NM-<uuid>.yaml
	// files: netplan-NM-<uuid>.nmconnection and netplan-NM-<uuid>-*.nmconnection, whichever exist; the two forms are
	// those of a Wi-Fi connection and of other types. A WireGuard connection is rendered as
	// netplan-<interface name>.nmconnection, which NetworkManager drops on the reload after its YAML file is removed
	// (plan M22 decision 127).
	netplanRunDir = "/run/NetworkManager/system-connections"
)

// paddockNetwork is what the helper finds of Paddock's network on the device: the keyfiles paddock-*.nmconnection
// that carry Paddock's header (a file without it is another's connection and is never touched), the UUIDs of those of
// type wireguard and of those of type wifi (whose netplan copies the helper removes, plan M22 decisions 106a and
// 106b), Paddock's certificates net-*.crt, and whether /var/lib/paddock/network/ exists.
type paddockNetwork struct {
	keyfiles  []string
	wireGuard []string
	wgUUIDs   []string
	wifiUUIDs []string
	certs     []string
	dir       bool
}

func (h *Helper) paddockNetwork() paddockNetwork {
	var n paddockNetwork
	keyfiles, _ := filepath.Glob(h.path(filepath.Join(reconcile.NetworkConnectionsDir, "paddock-*.nmconnection")))
	for _, p := range keyfiles {
		data, err := os.ReadFile(p) //nolint:gosec // a NetworkManager keyfile below the helper's root
		if err != nil || !strings.HasPrefix(string(data), reconcile.ManagedHeader) {
			continue
		}
		n.keyfiles = append(n.keyfiles, p)
		switch {
		case strings.Contains(string(data), "\ntype=wireguard\n"):
			n.wireGuard = append(n.wireGuard, p)
			n.wgUUIDs = appendUUID(n.wgUUIDs, string(data))
		case strings.Contains(string(data), "\ntype=wifi\n"):
			n.wifiUUIDs = appendUUID(n.wifiUUIDs, string(data))
		}
	}
	n.certs, _ = filepath.Glob(h.path(filepath.Join(reconcile.NetworkCADir, "net-*.crt")))
	_, err := os.Stat(h.path(paths.NetworkDir))
	n.dir = err == nil
	return n
}

// appendUUID appends the value of the keyfile's first uuid= line, if it has one.
func appendUUID(uuids []string, keyfile string) []string {
	for line := range strings.Lines(keyfile) {
		if u, ok := strings.CutPrefix(strings.TrimSpace(line), "uuid="); ok {
			return append(uuids, u)
		}
	}
	return uuids
}

// canonicalUUID reports whether u is a UUID in NetworkManager's canonical form: 36 characters, lower-case hexadecimal
// digits in groups of 8, 4, 4, 4 and 12, separated by "-".
func canonicalUUID(u string) bool {
	if len(u) != 36 {
		return false
	}
	for i, c := range u {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// removeNetplanCopies removes the netplan copy (plan M22 decision 106a point 1) of every UUID below the helper's
// root. removed reports whether at least one file was removed; errs has one entry per file that exists and
// could not be removed.
func (h *Helper) removeNetplanCopies(ctx context.Context, uuids []string) (removed bool, errs []string) {
	var valid []string
	for _, u := range uuids {
		// The UUID comes from a keyfile and becomes part of a file name: anything but the canonical form could
		// name another file (interfaces of decisions 106a and 106b, point 1).
		if !canonicalUUID(u) {
			slog.WarnContext(ctx, "skipping the netplan copy of a Paddock connection whose UUID is not canonical", "uuid", u)
			continue
		}
		valid = append(valid, u)
	}
	if len(valid) == 0 {
		return false, nil
	}
	remove := func(p string) {
		err := fsutil.Remove(h.path(p))
		switch {
		case err == nil:
			removed = true
		case !errors.Is(err, fs.ErrNotExist):
			slog.WarnContext(ctx, "removing the netplan copy of a Paddock connection failed", "path", p, "error", err)
			errs = append(errs, err.Error())
		}
	}
	entries, err := os.ReadDir(h.path(netplanRunDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.WarnContext(ctx, "listing NetworkManager's netplan connections failed", "error", err)
		errs = append(errs, err.Error())
	}
	for _, u := range valid {
		remove(netplanDir + "/90-NM-" + u + ".yaml")
		for _, e := range entries {
			// The two netplan-NM-<uuid> forms are those of a Wi-Fi connection and of other types; a WireGuard connection
			// is rendered as netplan-<interface name>.nmconnection, which NetworkManager drops on the reload after its
			// YAML file is removed (plan M22 decision 127). A name such as netplan-NM-<uuid>.nmconnection.bak is not
			// part of the copy.
			if name := e.Name(); name == "netplan-NM-"+u+".nmconnection" ||
				(strings.HasPrefix(name, "netplan-NM-"+u+"-") && strings.HasSuffix(name, ".nmconnection")) {
				remove(netplanRunDir + "/" + name)
			}
		}
	}
	return removed, errs
}

// present reports whether the step has something to do in the mode: in leave only the WireGuard part counts.
func (n paddockNetwork) present(reset bool) bool {
	if reset {
		return len(n.keyfiles) > 0 || len(n.certs) > 0 || n.dir
	}
	return len(n.wireGuard) > 0 || n.dir
}

// wireGuardDown brings Paddock's active WireGuard connections down and returns the failures (plan M22 decision 100
// point 1a). It runs directly before the report, deletes nothing and reloads nothing: by ADR 0066 decision 11 a
// WireGuard tunnel never is the report's path.
func (h *Helper) wireGuardDown(ctx context.Context, n paddockNetwork) []string {
	if len(n.wgUUIDs) == 0 {
		return nil
	}
	out, exit, err := h.Run(ctx, packageTimeout, "nmcli", "-t", "-f", "UUID", "connection", "show", "--active")
	if err != nil || exit != 0 {
		return []string{fmt.Sprintf("nmcli active connections: exit %d: %v", exit, err)}
	}
	active := strings.Fields(out)
	var errs []string
	for _, u := range n.wgUUIDs {
		if slices.Contains(active, u) {
			if err := h.run(ctx, "nmcli", "connection", "down", "uuid", u); err != nil {
				slog.WarnContext(ctx, "bringing a Paddock VPN connection down failed", "uuid", u, "error", err)
				errs = append(errs, err.Error())
			}
		}
	}
	return errs
}

// wireGuardBeforeReport makes Paddock's WireGuard connections stop connecting by themselves and brings the active ones
// down (plan M22 decision 100 point 1a as amended, main §M53): the netplan copy of each Paddock WireGuard connection
// that a user edited through NetworkManager is removed first, so that NetworkManager uses Paddock's keyfile again
// (decision 106a point 2); each Paddock WireGuard keyfile is rewritten with autoconnect=false and the connections are
// reloaded when a keyfile was written or a copy file removed, so that a reboot during the report window, after which no
// helper runs again, starts no tunnel whose peer the server drops (Amendment 2026-12-17 b). A keyfile that already says
// autoconnect=false is not written. A failure is returned for the step's result and never prevents the down. The
// agent is stopped by then, so no decision-99 reactivation follows the rewrite. The keyfiles themselves go after the
// report.
func (h *Helper) wireGuardBeforeReport(ctx context.Context, n paddockNetwork) []string {
	removed, errs := h.removeNetplanCopies(ctx, n.wgUUIDs)
	rewritten := false
	for _, p := range n.wireGuard {
		data, err := os.ReadFile(p) //nolint:gosec // a Paddock-headed NetworkManager keyfile below the helper's root
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		off := strings.Replace(string(data), "\nautoconnect=true\n", "\nautoconnect=false\n", 1)
		if off == string(data) {
			continue
		}
		// Atomic, below trusted parents, with the keyfile's mode and owner (root, as the reconciler wrote it).
		mode, uid, gid := fs.FileMode(0o600), 0, 0
		if info, err := os.Stat(p); err == nil {
			mode = info.Mode().Perm()
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				uid, gid = int(st.Uid), int(st.Gid)
			}
		}
		if err := fsutil.WriteFileOwned(p, []byte(off), mode, 0o755, uid, gid); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		rewritten = true
	}
	if rewritten || removed {
		if err := h.run(ctx, "nmcli", "connection", "reload"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	return append(errs, h.wireGuardDown(ctx, n)...)
}

// networkProfiles removes Paddock's network profiles after the final report (plan M22 decision 100). Both modes bring
// Paddock's WireGuard connections that are active (again) down, remove the netplan copy of every Paddock WireGuard
// connection (decision 106a point 3: a retry of a removal before the report that failed), the WireGuard keyfiles and
// /var/lib/paddock/network/ (device keys, record) and reload the connections. Mode reset also removes the netplan copy
// of every Paddock Wi-Fi connection (decision 106b), the other Paddock keyfiles (Wi-Fi) and the certificates and runs
// update-ca-certificates; mode leave keeps them, so the device stays on its networks and keeps its trust (ADR 0037
// D3). Only connections a Paddock keyfile names now are known (decision 106a point 6). earlier are the failures of
// wireGuardBeforeReport.
func (h *Helper) networkProfiles(ctx context.Context, n paddockNetwork, reset bool, earlier []string) string {
	errs := append([]string{}, earlier...)
	errs = append(errs, h.wireGuardDown(ctx, n)...)
	copies := n.wgUUIDs
	if reset {
		copies = append(slices.Clone(n.wgUUIDs), n.wifiUUIDs...)
	}
	_, copyErrs := h.removeNetplanCopies(ctx, copies)
	errs = append(errs, copyErrs...)
	remove := n.wireGuard
	if reset {
		remove = append(slices.Clone(n.keyfiles), n.certs...)
	}
	for _, p := range remove {
		if err := fsutil.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err.Error())
		}
	}
	if err := os.RemoveAll(h.path(paths.NetworkDir)); err != nil {
		errs = append(errs, err.Error())
	}
	if (reset && len(n.keyfiles) > 0) || len(n.wireGuard) > 0 {
		if err := h.run(ctx, "nmcli", "connection", "reload"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if reset && len(n.certs) > 0 {
		if err := h.run(ctx, "update-ca-certificates"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return failed("%s", strings.Join(errs, "; "))
	}
	return stepDone
}

// Himmelblau's caches and configuration; home directories of directory users are never touched. The purge leaves the
// socket nodes in /run/himmelblaud behind (the socket unit keeps them, PDK-1126).
var himmelblauPaths = []string{"/etc/himmelblau", "/var/cache/himmelblau", "/var/lib/himmelblau", "/run/himmelblaud",
	"/etc/apt/sources.list.d/paddock-himmelblau.list", "/etc/apt/keyrings/himmelblau.gpg"}

// himmelblau purges the Himmelblau packages and removes their configuration, caches, socket drop-in and NSS sources.
func (h *Helper) himmelblau(ctx context.Context) string {
	var errs []string
	if err := h.run(ctx, "apt-get", purgeArgs(h.himmelblauPackages(ctx)...)...); err != nil {
		errs = append(errs, err.Error())
	}
	for _, p := range himmelblauPaths {
		if err := os.RemoveAll(h.path(p)); err != nil {
			errs = append(errs, err.Error())
		}
	}
	for _, p := range reconcile.HimmelblauSocketDropIns {
		if err := h.remove(p); err != nil {
			errs = append(errs, err.Error())
		}
		_ = os.Remove(h.path(filepath.Dir(p))) // only when empty: an administrator's drop-ins stay
	}
	if err := h.run(ctx, "systemctl", "daemon-reload"); err != nil {
		errs = append(errs, err.Error())
	}
	if err := h.nsswitch(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return failed("%s", strings.Join(errs, "; "))
	}
	return stepDone
}

// nsswitchFile is the NSS configuration; nss-himmelblau's postinst appends " himmelblau" to these databases and no
// maintainer script of the package takes it out again.
const nsswitchFile = "/etc/nsswitch.conf"

var nsswitchDatabases = []string{"passwd", "group", "shadow", "initgroups"}

// nsswitch takes the himmelblau source out of the lines nss-himmelblau's postinst wrote: a database line without
// leading blanks that ends in exactly " himmelblau", names it once, keeps another source and carries no comment. Any
// other line that names it was edited by an administrator and stays as it is, logged; a lookup through the missing
// module fails silently. The file is replaced atomically with its mode and owner, and only when a line changed.
func (h *Helper) nsswitch(ctx context.Context) error {
	p := h.path(nsswitchFile)
	info, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		slog.WarnContext(ctx, "the NSS configuration is not a regular file; left as it is", "file", nsswitchFile)
		return nil
	}
	data, err := os.ReadFile(h.path(nsswitchFile))
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	changed := false
	for i, line := range lines {
		db, sources, ok := strings.Cut(strings.TrimLeft(line, " \t"), ":")
		fields := strings.Fields(sources)
		if !ok || !slices.Contains(nsswitchDatabases, db) || !slices.Contains(fields, "himmelblau") {
			continue
		}
		if db+":"+sources == line && strings.HasSuffix(sources, " himmelblau") && len(fields) > 1 &&
			!strings.Contains(line, "#") && slices.Index(fields, "himmelblau") == len(fields)-1 {
			lines[i], changed = strings.TrimSuffix(line, " himmelblau"), true
			continue
		}
		slog.WarnContext(ctx, "an edited NSS line names himmelblau; left as it is", "file", nsswitchFile, "database", db, "line", i+1)
	}
	if !changed {
		return nil
	}
	st, _ := info.Sys().(*syscall.Stat_t)
	if st == nil {
		return fmt.Errorf("%s: no owner", nsswitchFile)
	}
	return fsutil.WriteFileOwned(p, []byte(strings.Join(lines, "\n")), info.Mode().Perm(), 0o755, int(st.Uid), int(st.Gid))
}

// himmelblauPackages is the installer's selection plus every other package named himmelblau* that dpkg knows as
// installed or with configuration files left: Himmelblau's packages depend on further ones (himmelblau-apparmor on
// Ubuntu 26.04), and a purge of the selection alone leaves them installed.
func (h *Helper) himmelblauPackages(ctx context.Context) []string {
	pkgs := slices.Clone(reconcile.HimmelblauPackages)
	// dpkg-query exits 1 when the pattern matches no package; the output is used either way.
	out, _, err := h.Run(ctx, packageTimeout, "dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\n", "himmelblau*")
	if err != nil {
		return pkgs
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && len(f[1]) >= 2 && f[1][1] != 'n' && !slices.Contains(pkgs, f[0]) {
			pkgs = append(pkgs, f[0])
		}
	}
	return pkgs
}

// packages purges Paddock's packages and fleetd and removes what they leave. The helper runs from a copy in ResultDir,
// so removing paddock-agent does not remove it.
func (h *Helper) packages(ctx context.Context) string {
	var errs []string
	if err := h.run(ctx, "apt-get", purgeArgs(reconcile.FleetdPackage, "paddock-revoke", "paddock-agent",
		"paddock-supervisor")...); err != nil {
		errs = append(errs, err.Error())
	}
	for _, p := range []string{"/opt/orbit", reconcile.FleetdEnv, "/etc/systemd/system/orbit.service.d", "/opt/paddock",
		"/var/lib/paddock/packages", "/var/lib/paddock/staging", "/var/lib/paddock/rollback", "/var/lib/paddock/diagnostics",
		quarantine} {
		if err := os.RemoveAll(h.path(p)); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return failed("%s", strings.Join(errs, "; "))
	}
	return stepDone
}

// remove deletes a file; a missing file is no error.
func (h *Helper) remove(p string) error {
	_, err := h.removed(p)
	return err
}

// removed deletes a file and reports whether it existed. Like every delete of a managed file, it refuses a parent
// directory that fails the parent rule (fsutil.ErrParentNotTrusted).
func (h *Helper) removed(p string) (bool, error) {
	err := fsutil.Remove(h.path(p))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// copyTree copies the regular files of a directory tree; directories are created 0700.
func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(dst, 0o700)
		case !d.Type().IsRegular():
			return nil
		}
		data, err := os.ReadFile(p) //nolint:gosec // below the quarantine directory
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o600) //nolint:gosec // below the quarantine directory
	})
}
