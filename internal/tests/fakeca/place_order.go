package fakeca

import (
	"encoding/json"
	"fmt"
	"net/http"
)

func (ca *CA) placeOrder(w http.ResponseWriter, r *http.Request) {
	ca.mutex.Lock()
	defer ca.mutex.Unlock()
	payload, _, ok := ca.verify(w, r, false)
	if !ok {
		return
	}
	var request struct {
		Identifiers []struct {
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if err := json.Unmarshal(payload, &request); err != nil || len(request.Identifiers) == 0 {
		ca.refuse(w, http.StatusBadRequest, "malformed", "an order needs identifiers")
		return
	}
	ca.Orders++
	ca.domains = nil
	ca.challenges = nil
	for index, identifier := range request.Identifiers {
		ca.domains = append(ca.domains, identifier.Value)
		ca.challenges = append(ca.challenges, &challengeState{domain: identifier.Value, token: fmt.Sprintf("token-%d-%d", ca.Orders, index), status: "pending"})
	}
	ca.orderStatus = "pending"
	ca.issueNonce(w)
	if !ca.Faults.NoOrderLocation {
		w.Header().Set("Location", ca.server.URL+"/order/1")
	}
	writeJson(w, http.StatusCreated, ca.order())
}
