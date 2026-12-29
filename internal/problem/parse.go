package problem

import (
	"encoding/json"
	"fmt"
	"strings"
)

func Parse(status int, body []byte) error {
	if status < 300 {
		return nil
	}
	found := Problem{Status: status}
	if err := json.Unmarshal(body, &found); err != nil || found.Type == "" {
		return fmt.Errorf("acme %d: %s", status, strings.TrimSpace(string(body)))
	}
	return found
}
