package system

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/test/acceptance/portal"
)

// uninstallReportFor is the uninstall helper's report window (agent/internal/uninstall.ReportFor, an internal package
// of another module).
const uninstallReportFor = 30 * time.Minute

// TestReleaseFile is the release-file gate of plan M20 §8 (decision 38, F-21-2): with the stack unreachable for the
// device, an administrator downloads the release file of an uninstall requested with delivery release_file, and root
// runs `paddockd unenroll --release` on the device: a file of the other VM is refused and changes nothing, the device's
// own file removes Paddock as in mode leave. The removal report cannot arrive while the stack is blocked; the existing
// "report never arrived" handling covers it, so the gate checks the device side only. The gate stays offline to the end
// (§M11): a release file is used exactly when the device cannot reach the server, so the helper's summary must show
// the report as not delivered.
func TestReleaseFile(t *testing.T) {
	forEachVM(t, func(t *testing.T, s *Stack, vm *VM) {
		w := newUninstallWorld(t, s, vm)
		d := w.Device
		d.Gate(t, "S-RF1")
		blockStack(d, true)
		t.Cleanup(func() {
			_, _ = vm.SSH(context.Background(), nil, "while sudo iptables -D OUTPUT -d 10.0.2.2 -p tcp --dport "+
				portal.HTTPSPort()+" -j REJECT 2>/dev/null; do :; done")
		})
		d.RequestUninstall("leave", map[string]any{"delivery": "release_file"}, http.StatusOK)

		var file string
		Until(t, vm.Name+": release file stored", 3*time.Minute, 10*time.Second, nil, func() bool {
			s.StepUp(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			res, err := s.session().Do(ctx, http.MethodGet, "/api/v1/devices/"+d.ID+"/uninstall/release-file", nil)
			if err != nil || res.Status == http.StatusConflict {
				return false
			}
			if res.Status != http.StatusOK {
				t.Fatalf("release file: HTTP %d %s", res.Status, res.Body)
			}
			file = string(res.Body)
			return true
		})
		d.Share("S-RF1 file", file)
		d.Together(t, "S-RF1", "files shared", func() string { return "" })

		for name, other := range d.Shared("S-RF1 file") {
			if name == vm.Name {
				continue
			}
			d.MustIn([]byte(other), "cat > /tmp/paddock-release-other.json")
			out := d.Must("sudo paddockd unenroll --release /tmp/paddock-release-other.json 2>&1; echo rc=$?")
			if !strings.HasSuffix(out, "rc=1") || !strings.Contains(out, "wrong_device") {
				t.Fatalf("the file of %s: %s", name, out)
			}
			w.present(t, "/opt/paddock", "/etc/paddock", "/var/lib/paddock")
		}

		w.absent(t, "/root/paddock-uninstall/result.json")
		d.MustIn([]byte(file), "cat > /tmp/paddock-release.json")
		out := d.Must("sudo paddockd unenroll --release /tmp/paddock-release.json 2>&1; echo rc=$?")
		if !strings.HasSuffix(out, "rc=0") || !strings.Contains(out, "Paddock is being removed") {
			t.Fatalf("own release file: %s", out)
		}
		Until(t, vm.Name+": Paddock removed", 10*time.Minute, 10*time.Second, nil, func() bool {
			return d.Must("sudo test -e /opt/paddock && echo present || echo absent") == "absent"
		})
		w.packagesGone(t)
		// The helper removes /var/lib/paddock and /etc/paddock only after its final report, which it retries for
		// uninstallReportFor while the stack stays blocked (plan M8d decision 40 step 10); its summary is written last.
		var summary struct {
			protocol.AgentUninstalled
			Delivered bool `json:"delivered"`
		}
		Until(t, vm.Name+": removal summary written", uninstallReportFor+5*time.Minute, 30*time.Second, nil, func() bool {
			raw := d.Must("sudo cat /root/paddock-uninstall/result.json 2>/dev/null || true")
			if raw == "" {
				return false
			}
			if err := json.Unmarshal([]byte(raw), &summary); err != nil {
				t.Fatalf("removal summary: %v: %s", err, raw)
			}
			return true
		})
		if summary.Outcome != protocol.UninstallCompleted || summary.Delivered || summary.Mode != "leave" {
			t.Fatalf("removal summary: outcome %q, mode %q, delivered %v; want completed, leave, not delivered while offline",
				summary.Outcome, summary.Mode, summary.Delivered)
		}
		w.absent(t, "/etc/paddock", "/var/lib/paddock", "/opt/paddock")
		w.present(t, "/etc/himmelblau/himmelblau.conf")
		d.Must("getent passwd " + localAdmin)
		if !w.inSudo(vmAdmin) {
			t.Fatal(vmAdmin + " lost sudo")
		}
		blockStack(d, false)
	})
}
