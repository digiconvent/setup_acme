package fakeca

import (
	"fmt"
	"net/http"
)

func (ca *CA) serveAuthorisation(w http.ResponseWriter, r *http.Request) {
	ca.mutex.Lock()
	defer ca.mutex.Unlock()
	if _, _, ok := ca.verify(w, r, false); !ok {
		return
	}
	index, state, ok := ca.challengeAt(w, r)
	if !ok {
		return
	}
	challenges := []map[string]any{{"type": "dns-01", "url": fmt.Sprintf("%s/challenge/dns/%d", ca.server.URL, index), "status": "pending", "token": "dns"}}
	if !ca.Faults.NoHttpChallenge {
		challenges = append(challenges, ca.describeChallenge(index, state))
	}
	ca.issueNonce(w)
	writeJson(w, http.StatusOK, map[string]any{
		"status":     state.status,
		"identifier": map[string]string{"type": "dns", "value": state.domain},
		"challenges": challenges,
	})
}
