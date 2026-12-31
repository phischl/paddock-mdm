package admin

import (
	"slices"
	"testing"
)

// TestConfigSecretsOutsideRegistry is plan M22 decision 24 with plan M21 decision 35a: the write operations of the
// configuration secrets carry a value, are never registered for a change request, and the contract marks the value of
// both bodies writeOnly, so the registry's own check would refuse them.
func TestConfigSecretsOutsideRegistry(t *testing.T) {
	writes := []string{"createConfigSecret", "deleteConfigSecret", "replaceConfigSecretValue"}
	for _, name := range writes {
		if _, ok := operations[name]; ok {
			t.Errorf("%s is in the change-request registry", name)
		}
	}
	spec, _ := contractOperations(t)
	if got := secretBearing(t, spec, writes); !slices.Equal(got, []string{"createConfigSecret", "replaceConfigSecretValue"}) {
		t.Fatalf("operations with a writeOnly request property: %v", got)
	}
}
