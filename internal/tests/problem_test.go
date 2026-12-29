package tests

import (
	"strings"
	"testing"

	"github.com/digiconvent/setup_acme/internal/problem"
)

func TestParse_AcceptsASuccessfulStatus(t *testing.T) {
	if err := problem.Parse(201, nil); err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestParse_ReadsTheProblemAndItsSubproblems(t *testing.T) {
	body := `{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"no","subproblems":[{"type":"urn:ietf:params:acme:error:caa","detail":"forbidden"}]}`
	err := problem.Parse(400, []byte(body))
	if err == nil || !strings.Contains(err.Error(), "rejectedIdentifier: no") || !strings.Contains(err.Error(), "caa: forbidden") {
		t.Errorf("expected the problem with its subproblem, got %v", err)
	}
}

func TestParse_ReportsABodyThatIsNoProblem(t *testing.T) {
	err := problem.Parse(502, []byte("bad gateway"))
	if err == nil || !strings.Contains(err.Error(), "502: bad gateway") {
		t.Errorf("expected the raw answer, got %v", err)
	}
}
