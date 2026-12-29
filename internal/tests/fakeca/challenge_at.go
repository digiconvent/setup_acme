package fakeca

import (
	"net/http"
	"strconv"
)

func (ca *CA) challengeAt(w http.ResponseWriter, r *http.Request) (int, *challengeState, bool) {
	index, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || index < 0 || index >= len(ca.challenges) {
		ca.refuse(w, http.StatusNotFound, "malformed", "no such authorisation")
		return 0, nil, false
	}
	return index, ca.challenges[index], true
}
