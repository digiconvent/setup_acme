package session

import (
	"encoding/json"
	"errors"

	"github.com/digiconvent/setup_acme/internal/keys"
)

func (s *Session) readChallenges() error {
	thumbprint, err := keys.Thumbprint(s.accountKey)
	if err != nil {
		return err
	}
	s.challenges = nil
	for _, url := range s.order.Authorizations {
		_, body, err := s.request(url, "")
		if err != nil {
			return err
		}
		var found authorisation
		if err := json.Unmarshal(body, &found); err != nil {
			return err
		}
		index := indexOfHttpChallenge(found.Challenges)
		if index < 0 {
			return errors.New("the acme server offers no http-01 challenge for " + found.Identifier.Value)
		}
		offered := found.Challenges[index]
		offered.keyAuthorisation = offered.Token + "." + thumbprint
		s.challenges = append(s.challenges, &offered)
	}
	return nil
}
