package session

import (
	"encoding/json"
	"errors"
)

func (s *Session) CreateAccount(email string) error {
	payload, err := json.Marshal(map[string]any{"termsOfServiceAgreed": true, "contact": []string{"mailto:" + email}})
	if err != nil {
		return err
	}
	headers, _, err := s.request(s.urls.NewAccount, string(payload))
	if err != nil {
		return err
	}
	s.kid = headers.Get("Location")
	if s.kid == "" {
		return errors.New("the acme server sent no account location")
	}
	return nil
}
