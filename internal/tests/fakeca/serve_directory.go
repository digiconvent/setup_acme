package fakeca

import (
	"io"
	"net/http"
)

func (ca *CA) serveDirectory(w http.ResponseWriter, r *http.Request) {
	if ca.Faults.DirectoryStatus != 0 {
		w.WriteHeader(ca.Faults.DirectoryStatus)
		return
	}
	if ca.Faults.BrokenDirectory {
		io.WriteString(w, "not a directory")
		return
	}
	writeJson(w, http.StatusOK, map[string]string{
		"newNonce":   ca.server.URL + "/nonce",
		"newAccount": ca.server.URL + "/account",
		"newOrder":   ca.server.URL + "/order",
	})
}
