package tests

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"strings"
	"testing"

	"github.com/digiconvent/setup_acme"
	"github.com/digiconvent/setup_acme/internal/keys"
	"github.com/digiconvent/setup_acme/internal/tests/fakeca"
)

func clientOf(ca *fakeca.CA) *setup_acme.AcmeClient {
	return &setup_acme.AcmeClient{
		DirectoryUrl:     ca.Directory(),
		ChallengeAddress: ca.ChallengeAddress,
		InitData:         &setup_acme.InitData{Domain: "d9t.test", Emailaddress: "admin@d9t.test", Organisation: "DigiConvent"},
	}
}

func leafOf(t *testing.T, chain string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(chain))
	if block == nil {
		t.Fatalf("no pem block in %q", chain)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestDo_ObtainsACertificateThatVerifiesForTheDomain(t *testing.T) {
	ca := fakeca.New(t)
	client := clientOf(ca)
	if err := client.Do(); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Root())
	if _, err := leafOf(t, client.RefreshData.Certificate).Verify(x509.VerifyOptions{Roots: roots, DNSName: "d9t.test"}); err != nil {
		t.Errorf("the certificate does not verify for d9t.test: %v", err)
	}
	if strings.Count(client.RefreshData.Certificate, "BEGIN CERTIFICATE") != 2 {
		t.Error("expected the whole chain to be kept")
	}
	if !strings.HasSuffix(client.RefreshData.Kid, "/account/1") {
		t.Errorf("expected the account location as kid, got %q", client.RefreshData.Kid)
	}
	if client.InitData.DomainPrivateKey == "" || client.InitData.AccountPrivateKey == "" {
		t.Error("expected the generated keys to be kept")
	}
}

func TestDo_AnswersUnknownTokensWithNotFound(t *testing.T) {
	ca := fakeca.New(t)
	if err := clientOf(ca).Do(); err != nil {
		t.Fatal(err)
	}
	if ca.UnknownTokenStatus != 404 {
		t.Errorf("expected 404 for an unknown token, got %d", ca.UnknownTokenStatus)
	}
}

func TestDo_KeepsTheAccountForTheNextCertificate(t *testing.T) {
	ca := fakeca.New(t)
	client := clientOf(ca)
	if err := client.Do(); err != nil {
		t.Fatal(err)
	}
	accountKey := client.InitData.AccountPrivateKey
	if err := client.Do(); err != nil {
		t.Fatal(err)
	}
	if ca.Accounts != 1 || ca.Orders != 2 {
		t.Errorf("expected 1 account and 2 orders, got %d and %d", ca.Accounts, ca.Orders)
	}
	if client.InitData.AccountPrivateKey != accountKey {
		t.Error("expected the account key to stay the same")
	}
}

func TestDo_CertifiesTheGivenDomainKey(t *testing.T) {
	ca := fakeca.New(t)
	domainKey, encoded, err := keys.ReadOrGenerate("")
	if err != nil {
		t.Fatal(err)
	}
	client := clientOf(ca)
	client.InitData.DomainPrivateKey = encoded
	if err := client.Do(); err != nil {
		t.Fatal(err)
	}
	if !domainKey.PublicKey.Equal(leafOf(t, client.RefreshData.Certificate).PublicKey) {
		t.Error("expected the certificate to hold the given domain key")
	}
}

func TestDo_RefusesIncompleteSettings(t *testing.T) {
	cases := map[string]*setup_acme.AcmeClient{
		"directory url": {InitData: &setup_acme.InitData{Organisation: "DigiConvent"}},
		"init data":     {DirectoryUrl: "http://127.0.0.1:1/directory"},
		"organisation":  {DirectoryUrl: "http://127.0.0.1:1/directory", InitData: &setup_acme.InitData{}},
	}
	for name, client := range cases {
		if err := client.Do(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("expected an error about the %s, got %v", name, err)
		}
	}
}

func TestDo_RefusesKeysThatAreNoKeys(t *testing.T) {
	for _, account := range []bool{false, true} {
		client := &setup_acme.AcmeClient{DirectoryUrl: "http://127.0.0.1:1/directory", InitData: &setup_acme.InitData{Organisation: "DigiConvent"}}
		if account {
			client.InitData.AccountPrivateKey = "not a key"
		} else {
			client.InitData.DomainPrivateKey = "not a key"
		}
		if err := client.Do(); err == nil {
			t.Errorf("expected an error for a broken key (account key: %v)", account)
		}
	}
}

func TestDo_ReportsAnUnreachableDirectory(t *testing.T) {
	client := clientOf(fakeca.New(t))
	client.DirectoryUrl = "http://" + fakeca.FreeAddress(t) + "/directory"
	if err := client.Do(); err == nil || !strings.Contains(err.Error(), "could not reach") {
		t.Errorf("expected an unreachable directory, got %v", err)
	}
}

func TestDo_ReportsAChallengeAddressThatIsTaken(t *testing.T) {
	ca := fakeca.New(t)
	taken, err := net.Listen("tcp", ca.ChallengeAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	if err := clientOf(ca).Do(); err == nil || !strings.Contains(err.Error(), "cannot answer") {
		t.Errorf("expected the taken address to be reported, got %v", err)
	}
}

func TestDo_ReportsWhatTheCaGotWrong(t *testing.T) {
	cases := map[string]fakeca.Faults{
		"answered 503":                      {DirectoryStatus: 503},
		"could not read the acme directory": {BrokenDirectory: true},
		"no nonce":                          {NoNonce: true},
		"account creation is closed":        {RefuseAccount: true},
		"no account location":               {NoAccountLocation: true},
		"no order location":                 {NoOrderLocation: true},
		"no http-01 challenge":              {NoHttpChallenge: true},
		"is invalid":                        {WrongKeyAuthorisation: true},
		"refused the order":                 {OrderInvalid: true},
		"not a pem encoded certificate":     {BrokenCertificate: true},
	}
	for expected, faults := range cases {
		ca := fakeca.New(t)
		ca.Faults = faults
		if err := clientOf(ca).Do(); err == nil || !strings.Contains(err.Error(), expected) {
			t.Errorf("expected an error containing %q, got %v", expected, err)
		}
	}
}
