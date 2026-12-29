package keys

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func DecodeCertificate(encoded string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("the certificate is not a pem encoded certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}
