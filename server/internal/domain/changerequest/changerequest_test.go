package changerequest

import (
	"strings"
	"testing"
)

func TestStates(t *testing.T) {
	for _, s := range States {
		if !Valid(s) {
			t.Errorf("%s is not valid", s)
		}
		if Final(s) == (s == StateRequested) {
			t.Errorf("Final(%s) = %v", s, Final(s))
		}
	}
	if Valid("approved") {
		t.Error("approved is not a state of a change request")
	}
}

func TestReasonBounds(t *testing.T) {
	cases := map[string]bool{"x": false, "ok": true, strings.Repeat("ä", 500): true, strings.Repeat("a", 501): false}
	for in, want := range cases {
		if got := ValidReason(in); got != want {
			t.Errorf("ValidReason(%d runes) = %v, want %v", len([]rune(in)), got, want)
		}
	}
	if !ValidChangeRef("") || !ValidChangeRef(strings.Repeat("a", 200)) || ValidChangeRef(strings.Repeat("a", 201)) {
		t.Error("change_ref bounds are 0 to 200 characters")
	}
}

func TestBodySHA256IsCanonical(t *testing.T) {
	a, err := BodySHA256([]byte(`{"b":1,"a":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := BodySHA256([]byte(`{ "a": "x", "b": 1 }`))
	if err != nil {
		t.Fatal(err)
	}
	if a != b || len(a) != 64 {
		t.Errorf("hashes %s and %s differ for the same body", a, b)
	}
	if _, err := BodySHA256([]byte(`{`)); err == nil {
		t.Error("a malformed body has no hash")
	}
}
