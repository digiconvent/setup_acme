package session

import (
	"fmt"
	"net"
	"net/http"
	"time"
)

func (s *Session) AnswerChallenges(address string, timeout time.Duration) error {
	if err := s.readChallenges(); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("cannot answer the http-01 challenges on %s: %w", address, err)
	}
	handlers := http.NewServeMux()
	handlers.HandleFunc("GET /.well-known/acme-challenge/{token}", s.serveKeyAuthorisation)
	server := &http.Server{Handler: handlers, ReadHeaderTimeout: 10 * time.Second}
	go server.Serve(listener)
	defer server.Close()
	for _, offered := range s.challenges {
		if _, _, err := s.request(offered.Url, "{}"); err != nil {
			return err
		}
	}
	return s.awaitValidation(timeout)
}
