package admin

import (
	"maps"
	"slices"
)

// RegisteredOperations are the keys of the change request registry, sorted, for the API tests of the registry.
func RegisteredOperations() []string { return slices.Sorted(maps.Keys(operations)) }
