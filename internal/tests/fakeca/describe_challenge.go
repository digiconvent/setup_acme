package fakeca

import "fmt"

func (ca *CA) describeChallenge(index int, state *challengeState) map[string]any {
	found := map[string]any{
		"type":   "http-01",
		"url":    fmt.Sprintf("%s/challenge/%d", ca.server.URL, index),
		"status": state.status,
		"token":  state.token,
	}
	if state.detail != "" {
		found["error"] = map[string]string{"type": "urn:ietf:params:acme:error:unauthorized", "detail": state.detail}
	}
	return found
}
