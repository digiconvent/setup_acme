package tests

import (
	"strings"
	"testing"
	"time"

	"github.com/digiconvent/setup_acme"
	"github.com/digiconvent/setup_acme/internal/tests/fakeca"
)

func issued(t *testing.T, validity time.Duration) *setup_acme.AcmeClient {
	t.Helper()
	ca := fakeca.New(t)
	ca.Validity = validity
	client := clientOf(ca)
	if err := client.Do(); err != nil {
		t.Fatal(err)
	}
	return client
}

func TestNeedsRenewal_IsFalseForAFreshCertificate(t *testing.T) {
	renew, err := issued(t, 90*24*time.Hour).NeedsRenewal()
	if err != nil || renew {
		t.Errorf("expected no renewal for 90 days of validity, got %v, %v", renew, err)
	}
}

func TestNeedsRenewal_IsTrueWithinTenDaysOfExpiry(t *testing.T) {
	renew, err := issued(t, 5*24*time.Hour).NeedsRenewal()
	if err != nil || !renew {
		t.Errorf("expected a renewal for 5 days of validity, got %v, %v", renew, err)
	}
}

func TestNeedsRenewal_RefusesWhatItCannotJudge(t *testing.T) {
	account := &setup_acme.InitData{AccountPrivateKey: "key"}
	cases := map[string]*setup_acme.AcmeClient{
		"RefreshData":       {InitData: account},
		"isn't present":     {InitData: account, RefreshData: &setup_acme.RefreshData{Kid: "kid"}},
		"doesn't exist":     {RefreshData: &setup_acme.RefreshData{Certificate: "certificate", Kid: "kid"}},
		"not a pem encoded": {InitData: account, RefreshData: &setup_acme.RefreshData{Certificate: "certificate", Kid: "kid"}},
	}
	for expected, client := range cases {
		if _, err := client.NeedsRenewal(); err == nil || !strings.Contains(err.Error(), expected) {
			t.Errorf("expected an error containing %q, got %v", expected, err)
		}
	}
}
