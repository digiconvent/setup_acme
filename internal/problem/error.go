package problem

import (
	"fmt"
	"strings"
)

func (p Problem) Error() string {
	message := fmt.Sprintf("acme %d %s: %s", p.Status, strings.TrimPrefix(p.Type, "urn:ietf:params:acme:error:"), p.Detail)
	for _, sub := range p.Subproblems {
		message += "; " + strings.TrimPrefix(sub.Type, "urn:ietf:params:acme:error:") + ": " + sub.Detail
	}
	return message
}
