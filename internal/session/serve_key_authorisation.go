package session

import (
	"io"
	"net/http"
)

func (s *Session) serveKeyAuthorisation(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	for _, offered := range s.challenges {
		if offered.Token == token {
			io.WriteString(w, offered.keyAuthorisation)
			return
		}
	}
	http.NotFound(w, r)
}
