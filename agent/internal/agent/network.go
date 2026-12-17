package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/health"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// networkResend is how often the check-in repeats unchanged WireGuard keys (plan M22 decision 32, the rule of the
// software status).
const networkResend = softwareResend

// networkCheckin puts the WireGuard public keys into r when the server does not have them yet or got them more than
// networkResend ago. A device that never held a key sends nothing.
func (a *Agent) networkCheckin(r *health.Report) {
	a.networkPending, a.networkInFlight = "", false
	r.Network = nil
	if a.d.Network == nil {
		return
	}
	keys := a.d.Network.WireGuardKeys()
	if keys == nil {
		return
	}
	digest := ""
	if len(keys) > 0 {
		data, err := json.Marshal(keys)
		if err != nil {
			return
		}
		sum := sha256.Sum256(data)
		digest = hex.EncodeToString(sum[:])
	}
	if digest == a.lastNetworkDigest && (digest == "" || a.d.Now().Sub(a.lastNetworkSentAt) < networkResend) {
		return
	}
	r.Network = &protocol.NetworkHealth{WireGuard: keys}
	a.networkPending, a.networkInFlight = digest, true
}

// networkDelivered records the keys of a successful check-in as the server's.
func (a *Agent) networkDelivered() {
	if !a.networkInFlight {
		return
	}
	a.lastNetworkDigest, a.lastNetworkSentAt = a.networkPending, a.d.Now()
	a.networkPending, a.networkInFlight = "", false
}

// NetworkGuardTick is how often the agent ends the WireGuard guard's holds that are due (plan M22 decision 61).
const NetworkGuardTick = 30 * time.Second

// networkGuard passes the outcome of a check-in to the WireGuard guard (plan M22 decisions 59–62): reached is whether
// the check-in got an HTTP response. It reports whether the guard took connections down and the probe check-in must
// follow at once. A check-in cut short by the agent's own shutdown tells nothing about the server.
func (a *Agent) networkGuard(ctx context.Context, probe, reached bool) bool {
	if a.d.Network == nil || ctx.Err() != nil {
		return false
	}
	if probe {
		a.d.Network.GuardProbe(ctx, a.st.DeviceID, reached)
		return false
	}
	return a.d.Network.GuardCheckin(ctx, a.st.DeviceID, reached)
}

// noResponse reports whether a check-in ended without an HTTP response (transport error or timeout, plan M22 decision
// 59): net/http reports every failure of a request that got no response as *url.Error.
func noResponse(err error) bool {
	var u *url.Error
	return errors.As(err, &u)
}
