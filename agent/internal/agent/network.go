package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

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
