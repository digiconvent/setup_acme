package fakeca

import "net/http"

func (ca *CA) serveChallenge(w http.ResponseWriter, r *http.Request) {
	ca.mutex.Lock()
	defer ca.mutex.Unlock()
	payload, _, ok := ca.verify(w, r, false)
	if !ok {
		return
	}
	index, state, ok := ca.challengeAt(w, r)
	if !ok {
		return
	}
	if string(payload) == "{}" && state.status == "pending" && !ca.Faults.ChallengeStaysPending {
		ca.validate(state)
	}
	ca.issueNonce(w)
	writeJson(w, http.StatusOK, ca.describeChallenge(index, state))
}
