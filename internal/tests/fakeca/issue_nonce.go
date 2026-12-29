package fakeca

import (
	"fmt"
	"net/http"
)

func (ca *CA) issueNonce(w http.ResponseWriter) {
	ca.issued++
	nonce := fmt.Sprintf("nonce-%d", ca.issued)
	ca.nonces[nonce] = true
	w.Header().Set("Replay-Nonce", nonce)
}
