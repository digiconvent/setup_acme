package session

import (
	"encoding/json"
	"fmt"
	"time"
)

func (s *Session) awaitValidation(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	wait := time.Second
	for {
		var latest challenge
		pending := 0
		for _, offered := range s.challenges {
			if offered.Status == "valid" {
				continue
			}
			_, body, err := s.request(offered.Url, "")
			if err != nil {
				return err
			}
			latest = challenge{}
			if err := json.Unmarshal(body, &latest); err != nil {
				return err
			}
			if latest.Status == "invalid" {
				return fmt.Errorf("the http-01 challenge at %s is invalid: %s %s", offered.Url, latest.Error.Type, latest.Error.Detail)
			}
			offered.Status = latest.Status
			if latest.Status != "valid" {
				pending++
			}
		}
		if pending == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the http-01 challenges were not validated within %s, the last one is %s: %s %s", timeout, latest.Status, latest.Error.Type, latest.Error.Detail)
		}
		time.Sleep(wait)
		wait = min(2*wait, 16*time.Second)
	}
}
