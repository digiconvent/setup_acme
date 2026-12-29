package keys

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func DecodePrivateKey(encoded string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		return nil, errors.New("the private key is not a pem encoded rsa private key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}
