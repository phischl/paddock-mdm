package bundle

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestFileResourceBase64(t *testing.T) {
	data := []byte{0x30, 0x82, 0x00, 0xff, 0x0a}
	r, err := FileResource(FileSpec{Path: "/opt/app/blob", Mode: "0644", Owner: "root", Group: "root",
		ContentBase64: base64.StdEncoding.EncodeToString(data), Triggers: []string{"systemd_daemon_reload"}})
	if err != nil {
		t.Fatal(err)
	}
	var s FileSpec
	if err := json.Unmarshal(r.Spec, &s); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if s.ContentSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("content_sha256 %s is not over the decoded bytes", s.ContentSHA256)
	}
	if len(s.Triggers) != 1 || s.Triggers[0] != "systemd_daemon_reload" {
		t.Errorf("triggers %v", s.Triggers)
	}
	got, err := s.Bytes()
	if err != nil || string(got) != string(data) {
		t.Errorf("Bytes = %x, %v", got, err)
	}
}

// A text file without triggers encodes exactly as before the fields existed (additive, ADR 0013).
func TestFileResourceTextUnchanged(t *testing.T) {
	r, err := FileResource(FileSpec{Path: "/etc/motd", Mode: "0644", Owner: "root", Group: "root", Content: "hi\n"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(r.Spec), "content_base64") || strings.Contains(string(r.Spec), "triggers") {
		t.Errorf("spec %s names the new fields", r.Spec)
	}
}

func TestFileResourceBase64Invalid(t *testing.T) {
	for name, s := range map[string]FileSpec{
		"both":       {Path: "/opt/a", Content: "x", ContentBase64: "eA=="},
		"not base64": {Path: "/opt/a", ContentBase64: "!!"},
		"unpadded":   {Path: "/opt/a", ContentBase64: "eA"},
	} {
		if _, err := FileResource(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
