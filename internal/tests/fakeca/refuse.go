package fakeca

import (
	"encoding/json"
	"net/http"
)

func (ca *CA) refuse(w http.ResponseWriter, status int, kind string, detail string) {
	ca.issueNonce(w)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"type": "urn:ietf:params:acme:error:" + kind, "detail": detail})
}
