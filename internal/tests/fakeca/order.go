package fakeca

import "fmt"

func (ca *CA) order() map[string]any {
	authorisations := []string{}
	for index := range ca.challenges {
		authorisations = append(authorisations, fmt.Sprintf("%s/authorisation/%d", ca.server.URL, index))
	}
	found := map[string]any{"status": ca.orderStatus, "finalize": ca.server.URL + "/finalise", "authorizations": authorisations}
	if ca.orderStatus == "valid" {
		found["certificate"] = ca.server.URL + "/certificate"
	}
	return found
}
