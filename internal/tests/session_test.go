package tests

import (
	"strings"
	"testing"
	"time"

	"github.com/digiconvent/setup_acme/internal/keys"
	"github.com/digiconvent/setup_acme/internal/session"
	"github.com/digiconvent/setup_acme/internal/tests/fakeca"
)

func orderedSession(t *testing.T, ca *fakeca.CA) *session.Session {
	t.Helper()
	accountKey, _, err := keys.ReadOrGenerate("")
	if err != nil {
		t.Fatal(err)
	}
	current, err := session.Open(ca.Directory(), accountKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := current.CreateAccount("admin@d9t.test"); err != nil {
		t.Fatal(err)
	}
	if err := current.PlaceOrder([]string{"d9t.test"}); err != nil {
		t.Fatal(err)
	}
	return current
}

func certificateRequest(t *testing.T) []byte {
	t.Helper()
	domainKey, _, err := keys.ReadOrGenerate("")
	if err != nil {
		t.Fatal(err)
	}
	request, err := keys.CertificateRequest([]string{"d9t.test"}, "DigiConvent", domainKey)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func TestAnswerChallenges_GivesUpWhenTheChallengeStaysPending(t *testing.T) {
	ca := fakeca.New(t)
	ca.Faults.ChallengeStaysPending = true
	err := orderedSession(t, ca).AnswerChallenges(ca.ChallengeAddress, time.Nanosecond)
	if err == nil || !strings.Contains(err.Error(), "not validated within") {
		t.Errorf("expected the wait to end, got %v", err)
	}
}

func TestFinaliseOrder_GivesUpWhenTheOrderStaysProcessing(t *testing.T) {
	ca := fakeca.New(t)
	ca.Faults.OrderStaysProcessing = true
	current := orderedSession(t, ca)
	if err := current.AnswerChallenges(ca.ChallengeAddress, time.Minute); err != nil {
		t.Fatal(err)
	}
	err := current.FinaliseOrder(certificateRequest(t), time.Nanosecond)
	if err == nil || !strings.Contains(err.Error(), "not issued within") {
		t.Errorf("expected the wait to end, got %v", err)
	}
}

func TestFinaliseOrder_ReportsTheProblemOfTheCa(t *testing.T) {
	ca := fakeca.New(t)
	err := orderedSession(t, ca).FinaliseOrder(certificateRequest(t), time.Minute)
	if err == nil || !strings.Contains(err.Error(), "acme 403 orderNotReady") {
		t.Errorf("expected the ca's orderNotReady problem, got %v", err)
	}
}

func TestPlaceOrder_SignsWithTheKnownAccount(t *testing.T) {
	ca := fakeca.New(t)
	accountKey, _, err := keys.ReadOrGenerate("")
	if err != nil {
		t.Fatal(err)
	}
	current, err := session.Open(ca.Directory(), accountKey, "http://elsewhere/account/9")
	if err != nil {
		t.Fatal(err)
	}
	if err := current.PlaceOrder([]string{"d9t.test"}); err == nil || !strings.Contains(err.Error(), "accountDoesNotExist") {
		t.Errorf("expected the unknown account to be refused, got %v", err)
	}
	if current.Kid() != "http://elsewhere/account/9" {
		t.Errorf("expected the given kid to be kept, got %q", current.Kid())
	}
}
