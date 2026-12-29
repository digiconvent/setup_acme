package fakeca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func New(t *testing.T) *CA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ca := &CA{ChallengeAddress: FreeAddress(t), Validity: 90 * 24 * time.Hour, key: key, root: root, nonces: map[string]bool{}}
	routes := http.NewServeMux()
	routes.HandleFunc("GET /directory", ca.serveDirectory)
	routes.HandleFunc("HEAD /nonce", ca.serveNonce)
	routes.HandleFunc("POST /account", ca.createAccount)
	routes.HandleFunc("POST /order", ca.placeOrder)
	routes.HandleFunc("POST /authorisation/{index}", ca.serveAuthorisation)
	routes.HandleFunc("POST /challenge/{index}", ca.serveChallenge)
	routes.HandleFunc("POST /finalise", ca.finalise)
	routes.HandleFunc("POST /order/1", ca.serveOrder)
	routes.HandleFunc("POST /certificate", ca.serveCertificate)
	ca.server = httptest.NewServer(routes)
	t.Cleanup(ca.server.Close)
	return ca
}
