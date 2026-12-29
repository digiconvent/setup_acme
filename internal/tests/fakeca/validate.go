package fakeca

import (
	"crypto"
	"encoding/base64"
	"io"
	"net/http"
)

func (ca *CA) validate(state *challengeState) {
	base := "http://" + ca.ChallengeAddress + "/.well-known/acme-challenge/"
	if unknown, err := http.Get(base + "unknown-token"); err == nil {
		ca.UnknownTokenStatus = unknown.StatusCode
		unknown.Body.Close()
	}
	response, err := http.Get(base + state.token)
	if err != nil {
		state.status, state.detail = "invalid", "the challenge could not be fetched: "+err.Error()
		return
	}
	defer response.Body.Close()
	answer, _ := io.ReadAll(response.Body)
	thumbprint, _ := ca.account.Thumbprint(crypto.SHA256)
	expected := state.token + "." + base64.RawURLEncoding.EncodeToString(thumbprint)
	if ca.Faults.WrongKeyAuthorisation {
		expected += "-other"
	}
	if string(answer) != expected {
		state.status, state.detail = "invalid", "the key authorisation "+string(answer)+" is not the expected one"
		return
	}
	state.status = "valid"
}
