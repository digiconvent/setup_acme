package session

import (
	"encoding/json"
	"errors"
)

func (s *Session) PlaceOrder(domains []string) error {
	identifiers := make([]map[string]string, 0, len(domains))
	for _, domain := range domains {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": domain})
	}
	payload, err := json.Marshal(map[string]any{"identifiers": identifiers})
	if err != nil {
		return err
	}
	headers, body, err := s.request(s.urls.NewOrder, string(payload))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, &s.order); err != nil {
		return err
	}
	s.order.location = headers.Get("Location")
	if s.order.location == "" {
		return errors.New("the acme server sent no order location")
	}
	return nil
}
