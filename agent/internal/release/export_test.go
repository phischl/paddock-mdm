package release

import (
	"context"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/paths"
)

// HandWith is Hand with injected rename and directory sync, for fault tests.
func HandWith(ctx context.Context, l paths.Layout, envelope []byte, now func() time.Time,
	sleep func(ctx context.Context, d time.Duration) error, rename func(from, to string) error,
	syncDir func(dir string) error) (Response, error) {
	return hand(ctx, l, envelope, now, sleep, fileOps{rename: rename, syncDir: syncDir})
}
