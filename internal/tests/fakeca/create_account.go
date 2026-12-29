package fakeca

import "net/http"

func (ca *CA) createAccount(w http.ResponseWriter, r *http.Request) {
	ca.mutex.Lock()
	defer ca.mutex.Unlock()
	_, key, ok := ca.verify(w, r, true)
	if !ok {
		return
	}
	if ca.Faults.RefuseAccount {
		ca.refuse(w, http.StatusForbidden, "unauthorized", "account creation is closed")
		return
	}
	ca.account = key
	ca.Accounts++
	ca.issueNonce(w)
	if !ca.Faults.NoAccountLocation {
		w.Header().Set("Location", ca.server.URL+"/account/1")
	}
	writeJson(w, http.StatusCreated, map[string]string{"status": "valid"})
}
