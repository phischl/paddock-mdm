package system

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBaselineKeyDiffUnit(t *testing.T) {
	withoutCase, withoutCheck := baselineKeyDiff([]string{"b", "a", "bl_ssh_root_login_disabled"}, []string{"a", "c"})
	if !slices.Equal(withoutCase, []string{"b", "bl_ssh_root_login_disabled"}) || !slices.Equal(withoutCheck, []string{"c"}) {
		t.Fatalf("diff = %q, %q", withoutCase, withoutCheck)
	}
	if a, b := baselineKeyDiff([]string{"x", "y"}, []string{"y", "x"}); a != nil || b != nil {
		t.Fatalf("equal sets: %q, %q", a, b)
	}
}

// TestBaselineCasesUnit checks the shape of the gate cases (plan M21 amendment 2026-12-09 e decision 2): unique keys,
// exactly the two consistency cases, every other case a complete toggle case, no SSH case.
func TestBaselineCasesUnit(t *testing.T) {
	seen := map[string]bool{}
	var consistency []string
	for _, c := range baselineCases() {
		if seen[c.key] {
			t.Errorf("%s: two cases", c.key)
		}
		seen[c.key] = true
		if strings.HasPrefix(c.key, "bl_ssh_") {
			t.Errorf("%s: an SSH case before PDK-1196", c.key)
		}
		if c.expect != "" {
			consistency = append(consistency, c.key)
			if c.save != "" || c.fail != "" || c.pass != "" || c.restore != "" {
				t.Errorf("%s: a consistency case with toggle steps", c.key)
			}
			continue
		}
		if c.save == "" || c.fail == "" || c.pass == "" || c.restore == "" {
			t.Errorf("%s: a toggle case without save, fail, pass or restore", c.key)
		}
	}
	slices.Sort(consistency)
	if !slices.Equal(consistency, []string{"bl_secure_boot_enabled", "disk_encrypted"}) {
		t.Errorf("consistency cases %q", consistency)
	}
}

// TestBaselineScriptUnit checks that the generated scripts are valid sh, and runs one with failing and passing steps
// locally: a failing step names its key and does not stop the next, a restore runs only after a save.
func TestBaselineScriptUnit(t *testing.T) {
	cases := baselineCases()
	for name, step := range map[string]func(baselineCase) string{"save": saveStep, "fail": failStep, "pass": passStep, "restore": restoreStep} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(baselineScript(baselineStateDir, cases, step))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s script: %v\n%s", name, err, out)
		}
	}
	for _, c := range cases {
		if c.expect == "" {
			continue
		}
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(c.expect)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s expect: %v\n%s", c.key, err, out)
		}
	}

	dir := t.TempDir()
	toy := []baselineCase{
		{key: "a", save: `echo broken >&2; false`, restore: `touch "$dir/restored"`},
		{key: "b", save: `echo kept > "$dir/value"`, restore: `cp "$dir/value" "$dir/restored"`},
		{key: "c", expect: "echo passing"},
	}
	run := func(script string) string {
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	if out := run(baselineScript(dir, toy, saveStep)); out != "a: broken\n" {
		t.Fatalf("save output %q", out)
	}
	if out := run(baselineScript(dir, toy, restoreStep)); out != "" {
		t.Fatalf("restore output %q", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "a", "restored")); err == nil {
		t.Error("a was restored without a save")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "b", "restored")); err != nil || string(b) != "kept\n" {
		t.Errorf("b restored %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "c")); err == nil {
		t.Error("the consistency case got a state directory")
	}
}
