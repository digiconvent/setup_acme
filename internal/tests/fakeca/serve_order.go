package fakeca

import "net/http"

func (ca *CA) serveOrder(w http.ResponseWriter, r *http.Request) {
	ca.mutex.Lock()
	defer ca.mutex.Unlock()
	if _, _, ok := ca.verify(w, r, false); !ok {
		return
	}
	ca.issueNonce(w)
	writeJson(w, http.StatusOK, ca.order())
}
