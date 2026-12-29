package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
)

func CertificateRequest(domains []string, organisation string, key *rsa.PrivateKey) ([]byte, error) {
	template := x509.CertificateRequest{
		DNSNames: domains,
		Subject: pkix.Name{
			CommonName:         domains[0],
			Organization:       []string{organisation},
			OrganizationalUnit: []string{domains[0] + " - " + organisation},
		},
	}
	return x509.CreateCertificateRequest(rand.Reader, &template, key)
}
