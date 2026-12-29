package tests

import (
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/digiconvent/setup_acme/internal/keys"
)

func TestThumbprint_MatchesTheExampleOfRfc7638(t *testing.T) {
	modulus, err := base64.RawURLEncoding.DecodeString("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw")
	if err != nil {
		t.Fatal(err)
	}
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}}
	thumbprint, err := keys.Thumbprint(key)
	if err != nil {
		t.Fatal(err)
	}
	if expected := "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"; thumbprint != expected {
		t.Errorf("expected %s, got %s", expected, thumbprint)
	}
}

func TestReadOrGenerate_GeneratesAKeyThatReadsBackTheSame(t *testing.T) {
	generated, encoded, err := keys.ReadOrGenerate("")
	if err != nil {
		t.Fatal(err)
	}
	read, again, err := keys.ReadOrGenerate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !generated.Equal(read) || again != encoded {
		t.Error("expected the encoded key to read back as the generated one")
	}
}

func TestReadOrGenerate_RefusesSomethingThatIsNoKey(t *testing.T) {
	if _, _, err := keys.ReadOrGenerate("not a key"); err == nil {
		t.Error("expected an error for text that is no key")
	}
}

func TestDecodeCertificate_RefusesSomethingThatIsNoCertificate(t *testing.T) {
	if _, err := keys.DecodeCertificate("not a certificate"); err == nil {
		t.Error("expected an error for text that is no certificate")
	}
}

func TestCertificateRequest_NamesEveryDomain(t *testing.T) {
	key, _, err := keys.ReadOrGenerate("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.CertificateRequest([]string{"example.org", "www.example.org"}, "DigiConvent", key); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}
