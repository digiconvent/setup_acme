package keys

import (
	"crypto/rand"
	"crypto/rsa"
)

func ReadOrGenerate(encoded string) (*rsa.PrivateKey, string, error) {
	if encoded != "" {
		key, err := DecodePrivateKey(encoded)
		return key, encoded, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}
	return key, EncodePrivateKey(key), nil
}
