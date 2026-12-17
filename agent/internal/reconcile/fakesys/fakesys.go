// Package fakesys is an in-memory reconcile.System for tests: files, users, systemd units, timedated, installed
// packages, apt-get and logind sessions, with a log of every state-changing call.
package fakesys

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
)

// File is a fake file.
type File struct {
	Data     []byte
	Mode     fs.FileMode
	UID, GID int
	Symlink  bool
	// ModTime is the modification time ReadFile reports.
	ModTime time.Time
}

// Unit is a fake systemd unit; State is the `systemctl is-enabled` answer.
type Unit struct {
	State  string // enabled, disabled, static, masked
	Active bool
	// Failed makes `systemctl is-active` answer failed while the unit is not active.
	Failed bool
	// Restarting is a crash loop: systemd waits to restart the unit (ActiveState activating, SubState auto-restart).
	Restarting bool
	// Invocation, NRestarts, InactiveEnter and ActiveEnter are the run systemctl show reports; an empty Invocation
	// reports none. With an Invocation, a start or restart gives the unit a new one.
	Invocation                 string
	NRestarts                  int
	InactiveEnter, ActiveEnter time.Time
	// MainPID and ExecStart (a binary path) are the process systemctl show reports with a run.
	MainPID   int
	ExecStart string
}

// Cycle stops and starts u as systemd would: a new invocation that entered inactive at stopped and active at started.
func (u *Unit) Cycle(stopped, started time.Time) {
	u.Invocation += "+"
	u.InactiveEnter, u.ActiveEnter, u.Active = stopped, started, true
}

// System is the fake. Fields may be changed between calls (not concurrently).
type System struct {
	mu       sync.Mutex
	Files    map[string]*File
	Units    map[string]*Unit
	Packages map[string]bool
	// Foreign are the packages also installed for a second architecture (i386, same version as Versions): the
	// native build of a package in Packages and Foreign is amd64, and a package only in Foreign has no native build.
	Foreign map[string]bool
	NTP     bool
	Users   map[string]int
	Groups  map[string]int
	FailCmd string   // a command ("systemctl start x.service") that fails
	Calls   []string // state-changing calls
	// Versions are the versions of installed packages (PackageVersion); AptVersion is the version apt-get install
	// installs.
	Versions   map[string]string
	AptVersion string
	// StaleLists makes apt-get install fail on an unmet dependency until an apt-get update of every source (not
	// limited with Dir::Etc::sourceparts=-) refreshed the package lists.
	StaleLists bool
	// AptTimeout makes apt-get install time out (an error wrapping context.DeadlineExceeded) and leaves dpkg
	// interrupted: every later apt-get install fails until dpkg --configure -a.
	AptTimeout      bool
	DpkgInterrupted bool
	// DpkgTimeout makes dpkg -i time out (an error wrapping context.DeadlineExceeded).
	DpkgTimeout bool
	DpkgLocked  bool // dpkg -i finds the frontend lock held by another process
	// Sessions are the logind sessions loginctl lists.
	Sessions []Session
	// Passwd are the users getent passwd resolves (name → UID), with an empty GECOS like Himmelblau's synthetic entry
	// of a user who never signed in; Members the members of groups getent group lists.
	Passwd  map[string]int
	Members map[string][]string
	// GetentNoise is prepended to the stdout of every getent that resolves: an NSS module's log line (PDK-892).
	GetentNoise string
	// VisudoReject makes visudo fail for a file (or, with -c alone, a configuration) that contains it. A visudo
	// below /usr/lib/cargo (sudo-rs) also refuses lecture_file, like sudo-rs 0.2.
	VisudoReject string
	// Links resolve paths for EvalSymlinks (unlisted paths resolve to themselves); SudoVersions are the --version
	// outputs of sudo binaries (default: classic sudo).
	Links        map[string]string
	SudoVersions map[string]string
	// Held are the packages apt-mark holds.
	Held map[string]bool
	// Shows are the answers of `systemctl show … <unit>` by unit.
	Shows map[string]string
	// Hostnames are the static, transient and pretty hostname hostnamectl reports and sets.
	Hostnames Hostnames
	// AptScript answers apt-get calls by their command as Calls records it ("apt-get -s install nano"): the call
	// returns the reply and changes nothing. AptArgs records the full argument list of every apt-get call.
	AptScript map[string]AptReply
	AptArgs   [][]string
	// Unknown are the package names apt-cache pkgnames does not know; every other name is known.
	Unknown map[string]bool
	// Conflicts are package pairs: installing the key removes the value while it is installed, which a simulation
	// shows as a Remv line and which an install with --no-remove refuses.
	Conflicts map[string]string
	// Outputs answer Output calls by their command line ("uname -a"); an unscripted tool is missing (exit 127).
	// OutputCalls records the command line of every Output call.
	Outputs     map[string]OutputReply
	OutputCalls []string
	// FlatpakSystem is the system installation flatpak manages, FlatpakUsers the user installations by UID (reached
	// through systemd-run --machine=<uid>@.host --user); flatpak is missing while Packages has no "flatpak".
	// FlatpakScript answers flatpak and systemd-run calls by their command line ("flatpak install -y …"): the call
	// returns the reply and changes nothing. FlatpakCalls records the command line of every call, FlatpakStdin the
	// standard input of every systemd-run call.
	FlatpakSystem *FlatpakInstallation
	FlatpakUsers  map[int]*FlatpakInstallation
	FlatpakScript map[string]OutputReply
	FlatpakCalls  []string
	FlatpakStdin  [][]byte

	// WriteHook, when set, is called by WriteFileAtomic with the path before the write, with the lock held: it may
	// read Files but must not call methods of System.
	WriteHook func(path string)
	// FailWrite is a path whose WriteFileAtomic fails; FailCmd "systemctl daemon-reload" fails the reload.
	FailWrite string
	// FailWriteErr replaces the errno of the FailWrite failure (default EROFS).
	FailWriteErr syscall.Errno
	// FailRemove is a path whose Remove fails with EBUSY.
	FailRemove string
	failWrites int

	// Reads records the path of every ReadFile call.
	Reads []string
	// PrivateDirs are the directories WritePrivateFile created, with their mode (0700).
	PrivateDirs map[string]fs.FileMode
	// ActiveConnections are the UUIDs of the NetworkManager connections that are active; `nmcli connection down uuid
	// <uuid>` removes one, `nmcli --wait 30 connection up uuid <uuid>` adds one. FailCmd "nmcli connection reload"
	// fails that call.
	ActiveConnections []string
	// Connections names the connections by UUID as `-t -f NAME,UUID,TYPE connection show --active` prints them
	// ("<name>:<type>"); an active connection without an entry is printed as "other:<uuid>:ethernet".
	Connections map[string]string
	// Timestamps answers `nmcli -g connection.timestamp connection show uuid <uuid>` by UUID; "fail" exits 10, a
	// missing entry prints nothing.
	Timestamps map[string]string
	// NmcliHook, when set, is called by Nmcli with the command line after the call, with the lock held: it may change
	// ActiveConnections but must not call methods of System.
	NmcliHook func(cmd string)
}

// OutputReply is a scripted Output answer: Data with Exit (non-zero: a *reconcile.ExitError), or Err.
type OutputReply struct {
	Data []byte
	Exit int
	Err  error
}

// AptReply is a scripted apt-get answer; with Apply the call also does what it does unscripted (e.g. after waiting
// for a lock) and Output precedes that output.
type AptReply struct {
	Output string
	Exit   int
	Apply  bool
}

// Hostnames are the three hostnames of hostnamed.
type Hostnames struct{ Static, Transient, Pretty string }

// Session is a fake logind session.
type Session struct {
	ID    string
	UID   int
	User  string
	Class string
	// Timestamp is the Timestamp property as loginctl prints it; "" omits it.
	Timestamp string
	// Type (wayland, x11, tty) and State (active, online, closing) are printed when set.
	Type  string
	State string
}

// New returns a fake with root/root, nobody and an empty file system.
func New() *System {
	return &System{
		Files: map[string]*File{}, Units: map[string]*Unit{}, Packages: map[string]bool{}, Foreign: map[string]bool{}, Versions: map[string]string{},
		Passwd: map[string]int{}, Members: map[string][]string{}, Held: map[string]bool{}, Shows: map[string]string{},
		Users: map[string]int{"root": 0, "nobody": 65534}, Groups: map[string]int{"root": 0, "adm": 4},
	}
}

type info struct {
	name string
	f    *File
}

func (i info) Name() string { return i.name }
func (i info) Size() int64  { return int64(len(i.f.Data)) }
func (i info) Mode() fs.FileMode {
	if i.f.Symlink {
		return fs.ModeSymlink | 0o777
	}
	return i.f.Mode
}
func (i info) ModTime() time.Time { return i.f.ModTime }
func (i info) IsDir() bool        { return false }
func (i info) Sys() any           { return i.f }

// ReadFile implements reconcile.System.
func (s *System) ReadFile(path string) ([]byte, fs.FileInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Reads = append(s.Reads, path)
	f, ok := s.Files[path]
	if !ok {
		return nil, nil, fs.ErrNotExist
	}
	if f.Symlink {
		return nil, info{path, f}, nil
	}
	return append([]byte{}, f.Data...), info{path, f}, nil
}

// WriteFileAtomic implements reconcile.System.
func (s *System) WriteFileAtomic(path string, data []byte, mode fs.FileMode, uid, gid int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "write "+path)
	if s.WriteHook != nil {
		s.WriteHook(path)
	}
	if path == s.FailWrite {
		errno := s.FailWriteErr
		if errno == 0 {
			errno = syscall.EROFS
		}
		// A new temporary name on every call, as fsutil.WriteFileOwned has: the text of the error never repeats.
		s.failWrites++
		tmp := fmt.Sprintf("%s/.%s.tmp-%d", filepath.Dir(path), filepath.Base(path), s.failWrites)
		return fmt.Errorf("write %s: %w", path, &fs.PathError{Op: "create", Path: tmp, Err: errno})
	}
	s.Files[path] = &File{Data: append([]byte{}, data...), Mode: mode, UID: uid, GID: gid}
	return nil
}

// Remove implements reconcile.System.
func (s *System) Remove(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Files[path]; !ok {
		return fs.ErrNotExist
	}
	if path == s.FailRemove {
		return &fs.PathError{Op: "remove", Path: path, Err: syscall.EBUSY}
	}
	s.Calls = append(s.Calls, "remove "+path)
	delete(s.Files, path)
	return nil
}

// RemoveAll implements reconcile.System.
func (s *System) RemoveAll(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "removeall "+path)
	for p := range s.Files {
		if p == path || strings.HasPrefix(p, path+"/") {
			delete(s.Files, p)
		}
	}
	return nil
}

// LookupUser implements reconcile.System.
func (s *System) LookupUser(name string) (int, error) {
	if id, ok := s.Users[name]; ok {
		return id, nil
	}
	return 0, fmt.Errorf("unknown user %s", name)
}

// LookupGroup implements reconcile.System.
func (s *System) LookupGroup(name string) (int, error) {
	if id, ok := s.Groups[name]; ok {
		return id, nil
	}
	return 0, fmt.Errorf("unknown group %s", name)
}

// Owner implements reconcile.System.
func (s *System) Owner(fi fs.FileInfo) (int, int) {
	f := fi.Sys().(*File)
	return f.UID, f.GID
}

// unitShow is the answer of `systemctl show` for u (the run only with an Invocation); nil is an unknown unit.
func unitShow(u *Unit) string {
	load, active, sub := "loaded", "inactive", "dead"
	switch {
	case u == nil:
		load = "not-found"
	case u.Active:
		active, sub = "active", "running"
	case u.Restarting:
		active, sub = "activating", "auto-restart"
	case u.Failed:
		active, sub = "failed", "failed"
	}
	if u != nil && u.State == "masked" {
		load = "masked"
	}
	out := "LoadState=" + load + "\nActiveState=" + active + "\nSubState=" + sub + "\n"
	if u != nil && u.Invocation != "" {
		out += fmt.Sprintf("InvocationID=%s\nNRestarts=%d\nInactiveEnterTimestamp=%s\nActiveEnterTimestamp=%s\n",
			u.Invocation, u.NRestarts, showTime(u.InactiveEnter), showTime(u.ActiveEnter))
		out += fmt.Sprintf("MainPID=%d\n", u.MainPID)
		if u.ExecStart != "" {
			out += "ExecStart={ path=" + u.ExecStart + " ; argv[]=" + u.ExecStart + " ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
		}
	}
	return out
}

// showTime is a timestamp of `systemctl show --timestamp=unix`; zero is empty.
func showTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return fmt.Sprintf("@%d", t.Unix())
}

// Systemctl implements reconcile.System for is-enabled, is-active, enable, disable, start, stop, reload and
// try-restart.
func (s *System) Systemctl(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(args) == 1 && args[0] == "daemon-reload" {
		s.Calls = append(s.Calls, "systemctl daemon-reload")
		if s.FailCmd == "systemctl daemon-reload" {
			return "Failed to reload daemon\n", 1, nil
		}
		// Unit files below /etc/systemd/system become known units.
		for path := range s.Files {
			if dir, name := filepath.Split(path); dir == "/etc/systemd/system/" && s.Units[name] == nil {
				s.Units[name] = &Unit{State: "disabled"}
			}
		}
		return "", 0, nil
	}
	if len(args) > 2 && args[0] == "show" {
		name := args[len(args)-1]
		if "systemctl "+strings.Join(args, " ") == s.FailCmd {
			return "Failed to connect to bus: Connection refused\n", 1, nil
		}
		if out, ok := s.Shows[name]; ok || !slices.Contains(args, "LoadState") {
			return out, 0, nil
		}
		return unitShow(s.Units[name]), 0, nil
	}
	if len(args) != 2 {
		return "", 1, fmt.Errorf("fake systemctl: unsupported %v", args)
	}
	verb, name := args[0], args[1]
	u, ok := s.Units[name]
	switch verb {
	case "is-enabled":
		if !ok {
			return "Failed to get unit file state for " + name + ": No such file or directory\n", 1, nil
		}
		if u.State == "disabled" || u.State == "masked" {
			return u.State + "\n", 1, nil
		}
		return u.State + "\n", 0, nil
	case "is-active":
		if ok && u.Active {
			return "active\n", 0, nil
		}
		if ok && u.Failed {
			return "failed\n", 3, nil
		}
		return "inactive\n", 3, nil
	}
	cmd := "systemctl " + strings.Join(args, " ")
	s.Calls = append(s.Calls, cmd)
	if !ok || cmd == s.FailCmd {
		return "Failed to " + verb + " " + name + "\n", 1, nil
	}
	switch verb {
	case "enable":
		u.State = "enabled"
	case "disable":
		u.State = "disabled"
	case "start", "restart":
		if u.Invocation != "" && (verb == "restart" || !u.Active) {
			now := time.Now()
			if u.Active {
				u.InactiveEnter = now
			}
			u.Invocation += "+"
			u.ActiveEnter = now
		}
		u.Active = true
	case "stop":
		if u.Invocation != "" && u.Active {
			u.InactiveEnter = time.Now()
		}
		u.Active = false
	case "try-restart":
		if u.Invocation != "" && u.Active {
			now := time.Now()
			u.Invocation += "+"
			u.InactiveEnter, u.ActiveEnter = now, now
		}
	case "reset-failed", "reload":
	default:
		return "", 1, fmt.Errorf("fake systemctl: unsupported %v", args)
	}
	return "", 0, nil
}

// Timedatectl implements reconcile.System for show NTP and set-ntp.
func (s *System) Timedatectl(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if args[0] == "show" {
		if s.NTP {
			return "yes\n", 0, nil
		}
		return "no\n", 0, nil
	}
	s.Calls = append(s.Calls, "timedatectl "+strings.Join(args, " "))
	s.NTP = args[len(args)-1] == "true"
	return "", 0, nil
}

// Hostnamectl implements reconcile.System for --json=short and hostname <name>, which sets the static and transient
// name and, like systemd's set_hostname for a valid host name, clears the pretty name; FailCmd ("hostnamectl hostname x") fails it with exit 1.
func (s *System) Hostnamectl(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := "hostnamectl " + strings.Join(args, " ")
	if cmd == s.FailCmd {
		return "Could not set hostname: Access denied\n", 1, nil
	}
	switch {
	case len(args) == 1 && args[0] == "--json=short":
		out, err := json.Marshal(map[string]string{
			"Hostname": s.Hostnames.Transient, "StaticHostname": s.Hostnames.Static, "PrettyHostname": s.Hostnames.Pretty,
		})
		return string(out) + "\n", 0, err
	case len(args) == 2 && args[0] == "hostname":
		s.Calls = append(s.Calls, cmd)
		s.Hostnames = Hostnames{Static: args[1], Transient: args[1]}
		return "", 0, nil
	}
	return "", 1, fmt.Errorf("fake hostnamectl: unsupported %v", args)
}

// PackageInstalled implements reconcile.System.
func (s *System) PackageInstalled(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Packages[name] || s.Foreign[name]
}

// PackageRemovalNames implements reconcile.System: the plain name for a native build only, else one name:arch each.
func (s *System) PackageRemovalNames(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	if s.Packages[name] {
		names = append(names, name+":amd64")
	}
	if s.Foreign[name] {
		names = append(names, name+":i386")
	}
	if len(names) == 0 || (s.Packages[name] && !s.Foreign[name]) {
		return []string{name}
	}
	return names
}

// PackageVersion implements reconcile.System.
func (s *System) PackageVersion(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Packages[name] && !s.Foreign[name] {
		return ""
	}
	return s.Versions[name]
}

// AptGet implements reconcile.System: "install" installs its package arguments (name or name=version) with
// AptVersion or the named version, "remove" removes them, -s only simulates (and is recorded as "apt-get -s …"); a
// call in AptScript returns its reply; a call equal to FailCmd fails with exit 100.
func (s *System) AptGet(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var words []string // arguments without options and their -o values
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-o":
			i++
		case !strings.HasPrefix(args[i], "-"):
			words = append(words, args[i])
		}
	}
	cmd := "apt-get " + strings.Join(words, " ")
	simulate := slices.Contains(args, "-s")
	if simulate {
		cmd = "apt-get -s " + strings.Join(words, " ")
	}
	s.Calls = append(s.Calls, cmd)
	s.AptArgs = append(s.AptArgs, slices.Clone(args))
	reply, scripted := s.AptScript[cmd]
	if scripted && !reply.Apply {
		return reply.Output, reply.Exit, nil
	}
	out, exit, err := s.aptGet(words, args, cmd, simulate)
	return reply.Output + out, exit, err
}

func (s *System) aptGet(words, args []string, cmd string, simulate bool) (string, int, error) {
	if len(words) > 0 && words[0] == "install" && s.AptTimeout {
		s.DpkgInterrupted = true
		return "Setting up himmelblau-sshd-config ...\n", -1, fmt.Errorf("apt-get: %w", context.DeadlineExceeded)
	}
	if len(words) > 0 && words[0] == "install" && s.DpkgInterrupted {
		return "E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem.\n", 100, nil
	}
	if strings.HasPrefix(s.FailCmd, "apt-get") && strings.HasPrefix(cmd, s.FailCmd) {
		return "E: Could not get lock /var/lib/dpkg/lock-frontend\n", 100, nil
	}
	if len(words) > 0 && words[0] == "update" && !slices.Contains(args, "Dir::Etc::sourceparts=-") {
		s.StaleLists = false
	}
	if len(words) > 0 && words[0] == "install" && s.StaleLists {
		return "The following packages have unmet dependencies:\n himmelblau : Depends: libtss2-esys-3.0.2-0t64 (>= 4.0.1-7.1ubuntu5.1) but 4.0.1-7.1ubuntu5 is to be installed\n" +
			"E: Unable to correct problems, you have held broken packages.\n", 100, nil
	}
	if len(words) == 0 {
		return "", 0, nil
	}
	if simulate {
		return s.simulation(words), 0, nil
	}
	switch words[0] {
	case "install":
		for _, p := range words[1:] {
			if c := s.Conflicts[p]; s.Packages[c] && slices.Contains(args, "--no-remove") {
				return "E: Packages need to be removed but remove is disabled.\n", 100, nil
			}
		}
		for _, p := range words[1:] {
			if c := s.Conflicts[p]; s.Packages[c] {
				delete(s.Packages, c)
				delete(s.Versions, c)
			}
			name, version, pinned := strings.Cut(p, "=")
			if !pinned {
				version = s.AptVersion
			}
			s.Packages[name] = true
			s.Versions[name] = version
		}
	case "remove":
		for _, p := range words[1:] {
			// A plain name removes only the native build, as apt does; a qualified name that architecture's.
			name, arch, qualified := strings.Cut(p, ":")
			if qualified && arch == "i386" {
				delete(s.Foreign, name)
			} else if !qualified || arch == "amd64" {
				delete(s.Packages, name)
			}
			if !s.Packages[name] && !s.Foreign[name] {
				delete(s.Versions, name)
			}
		}
	}
	return "", 0, nil
}

// simulation is apt-get -s's answer for install or remove of the packages in words[1:]: an Inst or Remv line each
// (and a Remv line for an installed conflict) and the summary line.
func (s *System) simulation(words []string) string {
	var b strings.Builder
	inst, remv := 0, 0
	for _, p := range words[1:] {
		name, _, _ := strings.Cut(p, "=")
		var qualifier string
		if n, a, ok := strings.Cut(name, ":"); ok {
			name, qualifier = n, ":"+a
		}
		switch words[0] {
		case "install":
			if c := s.Conflicts[name]; s.Packages[c] {
				remv++
				fmt.Fprintf(&b, "Remv %s [1.0]\n", c)
			}
			inst++
			fmt.Fprintf(&b, "Inst %s (1.0 Ubuntu:26.04/resolute [amd64])\n", name)
		case "remove":
			remv++
			fmt.Fprintf(&b, "Remv %s%s [1.0]\n", name, qualifier)
		}
	}
	fmt.Fprintf(&b, "0 upgraded, %d newly installed, %d to remove and 0 not upgraded.\n", inst, remv)
	return b.String()
}

// AptCache implements reconcile.System for pkgnames <name>: the name itself unless it is Unknown.
func (s *System) AptCache(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(args) != 2 || args[0] != "pkgnames" {
		return "", 1, fmt.Errorf("fake apt-cache: unsupported %v", args)
	}
	if s.Unknown[args[1]] {
		return "", 0, nil
	}
	return args[1] + "\n" + args[1] + "-doc\n", 0, nil
}

// AptMark implements reconcile.System for showhold, hold and unhold (Held); FailCmd makes a call fail.
func (s *System) AptMark(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(args) == 1 && args[0] == "showhold" {
		var held []string
		for p := range s.Held {
			held = append(held, p)
		}
		sort.Strings(held)
		return strings.Join(held, "\n") + "\n", 0, nil
	}
	cmd := "apt-mark " + strings.Join(args, " ")
	s.Calls = append(s.Calls, cmd)
	if cmd == s.FailCmd || len(args) < 3 || args[1] != "--" {
		return "E: failure\n", 100, nil
	}
	for _, p := range args[2:] {
		s.Held[p] = args[0] == "hold"
	}
	if args[0] == "unhold" {
		for _, p := range args[2:] {
			delete(s.Held, p)
		}
	}
	return "", 0, nil
}

// Dpkg implements reconcile.System: --configure -a finishes an interrupted installation.
func (s *System) Dpkg(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := "dpkg " + strings.Join(args, " ")
	s.Calls = append(s.Calls, cmd)
	if slices.Equal(args, []string{"--configure", "-a"}) {
		s.DpkgInterrupted = false
	}
	if len(args) != 2 || args[0] != "-i" {
		return "", 0, nil
	}
	// -i <dir>/<name>_<version>_<arch>.deb installs the package; fleet-osquery's postinst enables and starts orbit.
	switch {
	case s.DpkgTimeout:
		return "", -1, fmt.Errorf("dpkg: %w", context.DeadlineExceeded)
	case s.DpkgLocked:
		return "dpkg: error: dpkg frontend lock was locked by another process with pid 4242\n", 2, nil
	case s.DpkgInterrupted:
		return "dpkg: error: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem.\n", 2, nil
	case cmd == s.FailCmd || s.Files[args[1]] == nil:
		return "dpkg: error processing archive " + args[1] + "\n", 1, nil
	}
	f := strings.Split(strings.TrimSuffix(args[1][strings.LastIndex(args[1], "/")+1:], ".deb"), "_")
	if len(f) != 3 {
		return "dpkg: error: not a Debian archive\n", 2, nil
	}
	s.Packages[f[0]], s.Versions[f[0]] = true, f[1]
	if f[0] == "fleet-osquery" {
		s.Units["orbit.service"] = &Unit{State: "enabled", Active: true}
	}
	return "", 0, nil
}

// Loginctl implements reconcile.System for list-sessions --no-legend (FailCmd "loginctl list-sessions" fails it),
// show-session of Sessions, lock-session and terminate-user.
func (s *System) Loginctl(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch args[0] {
	case "list-sessions":
		if s.FailCmd == "loginctl list-sessions" {
			return "Failed to connect to bus\n", 1, nil
		}
		var b strings.Builder
		for _, ss := range s.Sessions {
			fmt.Fprintf(&b, "%6s %5d %s -\n", ss.ID, ss.UID, ss.User)
		}
		return b.String(), 0, nil
	case "show-session":
		var blocks []string
		for _, id := range args[1:] {
			for _, ss := range s.Sessions {
				if ss.ID == id {
					block := fmt.Sprintf("Id=%s\nUser=%d\nName=%s\nClass=%s\n", ss.ID, ss.UID, ss.User, ss.Class)
					if ss.Timestamp != "" {
						block += "Timestamp=" + ss.Timestamp + "\n"
					}
					if ss.Type != "" {
						block += "Type=" + ss.Type + "\n"
					}
					if ss.State != "" {
						block += "State=" + ss.State + "\n"
					}
					blocks = append(blocks, block)
				}
			}
		}
		return strings.Join(blocks, "\n"), 0, nil
	}
	cmd := "loginctl " + strings.Join(args, " ")
	s.Calls = append(s.Calls, cmd)
	if cmd == s.FailCmd {
		return "Failed\n", 1, nil
	}
	return "", 0, nil
}

// Getent implements reconcile.System for passwd (Passwd, by name or by UID) and group (Members).
func (s *System) Getent(_ context.Context, database, key string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch database {
	case "passwd":
		if uid, ok := s.Passwd[key]; ok {
			return s.GetentNoise + fmt.Sprintf("%s:x:%d:%d::/home/%s:/bin/bash\n", key, uid, uid, key), 0, nil
		}
		names := slices.Sorted(maps.Keys(s.Passwd))
		if i := slices.IndexFunc(names, func(n string) bool { return strconv.Itoa(s.Passwd[n]) == key }); i >= 0 {
			name := names[i]
			return s.GetentNoise + fmt.Sprintf("%s:x:%d:%d::/home/%s:/bin/bash\n", name, s.Passwd[name], s.Passwd[name], name), 0, nil
		}
	case "group":
		if members, ok := s.Members[key]; ok {
			return s.GetentNoise + fmt.Sprintf("%s:x:27:%s\n", key, strings.Join(members, ",")), 0, nil
		}
	}
	return "", 2, nil
}

// Visudo implements reconcile.System: `-c -f <file>` checks one file, `-c` every regular file in /etc/sudoers.d that
// sudo reads (no "." in the name); both fail on VisudoReject and, for sudo-rs's visudo, on lecture_file. The call is
// logged as "visudo <args>" for classic sudo and "visudo-rs <args>" for sudo-rs.
func (s *System) Visudo(_ context.Context, path string, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := strings.HasPrefix(path, "/usr/lib/cargo/")
	name := "visudo"
	if rs {
		name = "visudo-rs"
	}
	s.Calls = append(s.Calls, name+" "+strings.Join(args, " "))
	var check []string
	if len(args) == 3 && args[0] == "-c" && args[1] == "-f" {
		check = []string{args[2]}
	} else {
		for path := range s.Files {
			if dir, name := filepath.Split(path); dir == "/etc/sudoers.d/" && !strings.Contains(name, ".") {
				check = append(check, path)
			}
		}
		check = append(check, "/etc/sudoers")
	}
	for _, file := range check {
		f, ok := s.Files[file]
		if !ok {
			continue
		}
		if (s.VisudoReject != "" && strings.Contains(string(f.Data), s.VisudoReject)) || (rs && strings.Contains(string(f.Data), "lecture_file")) {
			return file + ":2:16: syntax error\n", 1, nil
		}
	}
	return "", 0, nil
}

// SudoVersion implements reconcile.System.
func (s *System) SudoVersion(_ context.Context, path string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if out, ok := s.SudoVersions[path]; ok {
		return out, 0, nil
	}
	return "Sudo version 1.9.15p5\nSudoers policy plugin version 1.9.15p5\n", 0, nil
}

// EvalSymlinks implements reconcile.System.
func (s *System) EvalSymlinks(path string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if target, ok := s.Links[path]; ok {
		return target, nil
	}
	return path, nil
}

// Dconf implements reconcile.System: the call is logged; FailCmd makes it fail.
func (s *System) Dconf(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := "dconf " + strings.Join(args, " ")
	s.Calls = append(s.Calls, cmd)
	if cmd == s.FailCmd {
		return "error\n", 1, nil
	}
	if cmd == "dconf update" {
		for _, db := range []string{"/etc/dconf/db/local", "/etc/dconf/db/gdm"} {
			s.Files[db] = &File{Data: []byte("compiled"), Mode: 0o644, ModTime: time.Now()}
		}
	}
	return "", 0, nil
}

// UpdateCACertificates implements reconcile.System: the call is logged; FailCmd "update-ca-certificates" makes it
// fail.
func (s *System) UpdateCACertificates(context.Context) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "update-ca-certificates")
	if s.FailCmd == "update-ca-certificates" {
		return "error\n", 1, nil
	}
	return "", 0, nil
}

// Nmcli implements reconcile.System: every call is logged ("nmcli <args>"); `-t -f UUID connection show --active`
// lists ActiveConnections, `connection down uuid <uuid>` removes one, `--wait 30 connection up uuid <uuid>` adds one;
// FailCmd makes a call fail.
func (s *System) Nmcli(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := "nmcli " + strings.Join(args, " ")
	s.Calls = append(s.Calls, cmd)
	if s.NmcliHook != nil {
		defer s.NmcliHook(cmd)
	}
	if cmd == s.FailCmd {
		return "Error: failed\n", 1, nil
	}
	switch {
	case cmd == "nmcli -t -f UUID connection show --active":
		var out strings.Builder
		for _, u := range s.ActiveConnections {
			out.WriteString(u + "\n")
		}
		return out.String(), 0, nil
	case len(args) == 6 && args[0] == "-g" && args[1] == "connection.timestamp" && args[4] == "uuid":
		if s.Timestamps[args[5]] == "fail" {
			return "Error: no such connection\n", 10, nil
		}
		if v, ok := s.Timestamps[args[5]]; ok {
			return v + "\n", 0, nil
		}
		return "", 0, nil
	case cmd == "nmcli -t -f NAME,UUID,TYPE connection show --active":
		var out strings.Builder
		for _, u := range s.ActiveConnections {
			name, typ, ok := strings.Cut(s.Connections[u], ":")
			if !ok {
				name, typ = "other", "ethernet"
			}
			out.WriteString(name + ":" + u + ":" + typ + "\n")
		}
		return out.String(), 0, nil
	case len(args) == 4 && args[0] == "connection" && args[1] == "down" && args[2] == "uuid":
		s.ActiveConnections = slices.DeleteFunc(s.ActiveConnections, func(u string) bool { return u == args[3] })
	case len(args) == 6 && args[2] == "connection" && args[3] == "up" && args[4] == "uuid" && !slices.Contains(s.ActiveConnections, args[5]):
		s.ActiveConnections = append(s.ActiveConnections, args[5])
	}
	return "", 0, nil
}

// WritePrivateFile implements reconcile.System: a WriteFileAtomic with mode 0600 and owner root; the missing parent
// directory is recorded in PrivateDirs with mode 0700.
func (s *System) WritePrivateFile(path string, data []byte) error {
	s.mu.Lock()
	dir := filepath.Dir(path)
	if s.PrivateDirs == nil {
		s.PrivateDirs = map[string]fs.FileMode{}
	}
	if _, ok := s.PrivateDirs[dir]; !ok {
		s.PrivateDirs[dir] = 0o700
	}
	s.mu.Unlock()
	return s.WriteFileAtomic(path, data, 0o600, 0, 0)
}

// Gpasswd implements reconcile.System for -d <user> <group> (Members); FailCmd makes it fail.
func (s *System) Gpasswd(_ context.Context, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := "gpasswd " + strings.Join(args, " ")
	s.Calls = append(s.Calls, cmd)
	if cmd == s.FailCmd || len(args) != 3 || args[0] != "-d" {
		return "gpasswd: user is not a member\n", 3, nil
	}
	s.Members[args[2]] = slices.DeleteFunc(s.Members[args[2]], func(m string) bool { return m == args[1] })
	return "", 0, nil
}

// Rename implements reconcile.System.
func (s *System) Rename(oldPath, newPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.Files[oldPath]
	if !ok {
		return fs.ErrNotExist
	}
	s.Calls = append(s.Calls, "rename "+oldPath+" "+newPath)
	delete(s.Files, oldPath)
	s.Files[newPath] = f
	return nil
}

// ReadDir implements reconcile.System.
func (s *System) ReadDir(path string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for p := range s.Files {
		if dir, name := filepath.Split(p); filepath.Clean(dir) == filepath.Clean(path) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// TakeCalls returns and clears the call log.
func (s *System) TakeCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.Calls
	s.Calls = nil
	return c
}

// UserTool implements localadmin.System for useradd (adds the user to /etc/passwd, to its -G group in /etc/group
// and a /etc/shadow line), passwd -l (locks) and usermod (logged only).
func (s *System) UserTool(_ context.Context, tool string, args ...string) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := tool + " " + strings.Join(args, " ")
	s.Calls = append(s.Calls, cmd)
	if cmd == s.FailCmd || len(args) < 2 || args[len(args)-2] != "--" {
		return tool + ": failure\n", 1, nil
	}
	name := args[len(args)-1]
	switch tool {
	case "useradd":
		s.appendLine("/etc/passwd", name+":x:1001:1001::/home/"+name+":/bin/bash")
		if i := slices.Index(args, "-G"); i >= 0 {
			s.addMember(args[i+1], name)
		}
		s.setShadow(name, "")
	case "passwd":
		s.setShadow(name, "!")
	}
	return "", 0, nil
}

// Chpasswd implements localadmin.System: the hash of "name:password" becomes "$y$" + password length (the fake
// never keeps the password).
func (s *System) Chpasswd(_ context.Context, input []byte) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "chpasswd")
	name, pw, ok := strings.Cut(strings.TrimSuffix(string(input), "\n"), ":")
	if !ok || s.FailCmd == "chpasswd" {
		return "chpasswd: failure\n", 1, nil
	}
	s.setShadow(name, fmt.Sprintf("$y$%d", len(pw)))
	return "", 0, nil
}

func (s *System) appendLine(path, line string) {
	f := s.Files[path]
	if f == nil {
		f = &File{Mode: 0o644}
		s.Files[path] = f
	}
	f.Data = append(f.Data, line+"\n"...)
}

// addMember adds name to group in /etc/group.
func (s *System) addMember(group, name string) {
	f := s.Files["/etc/group"]
	if f == nil {
		return
	}
	lines := strings.Split(strings.TrimSuffix(string(f.Data), "\n"), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, group+":") {
			if strings.HasSuffix(l, ":") {
				lines[i] = l + name
			} else {
				lines[i] = l + "," + name
			}
		}
	}
	f.Data = []byte(strings.Join(lines, "\n") + "\n")
}

// setShadow replaces the /etc/shadow line of name.
func (s *System) setShadow(name, hash string) {
	f := s.Files["/etc/shadow"]
	if f == nil {
		f = &File{Mode: 0o640}
		s.Files["/etc/shadow"] = f
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(f.Data)), "\n") {
		if l != "" && !strings.HasPrefix(l, name+":") {
			lines = append(lines, l)
		}
	}
	lines = append(lines, name+":"+hash+":20000:0:99999:7:::")
	f.Data = []byte(strings.Join(lines, "\n") + "\n")
}

// Output implements reconcile.System from Outputs.
func (s *System) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := strings.Join(append([]string{name}, args...), " ")
	s.OutputCalls = append(s.OutputCalls, line)
	r, ok := s.Outputs[line]
	switch {
	case !ok:
		return nil, &reconcile.ExitError{Name: name, Code: 127}
	case r.Err != nil:
		return nil, r.Err
	case len(r.Data) > reconcile.MaxOutput:
		return r.Data[:reconcile.MaxOutput], reconcile.ErrOutputLimit
	case r.Exit != 0:
		return r.Data, &reconcile.ExitError{Name: name, Code: r.Exit}
	}
	return r.Data, nil
}
