package fakeca

import "net/http"

func (ca *CA) serveNonce(w http.ResponseWriter, r *http.Request) {
	ca.mutex.Lock()
	defer ca.mutex.Unlock()
	if !ca.Faults.NoNonce {
		ca.issueNonce(w)
	}
	w.WriteHeader(http.StatusOK)
}
