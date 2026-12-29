package session

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

func (s *Session) FinaliseOrder(certificateRequest []byte, timeout time.Duration) error {
	payload, err := json.Marshal(map[string]string{"csr": base64.RawURLEncoding.EncodeToString(certificateRequest)})
	if err != nil {
		return err
	}
	if _, _, err := s.request(s.order.Finalize, string(payload)); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		_, body, err := s.request(s.order.location, "")
		if err != nil {
			return err
		}
		if err := json.Unmarshal(body, &s.order); err != nil {
			return err
		}
		switch s.order.Status {
		case "valid":
			return nil
		case "invalid":
			return fmt.Errorf("the acme server refused the order at %s", s.order.location)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the order was not issued within %s, it is %s", timeout, s.order.Status)
		}
		time.Sleep(2 * time.Second)
	}
}
