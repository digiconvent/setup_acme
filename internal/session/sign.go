package session

import (
	"github.com/go-jose/go-jose/v4"
)

func (s *Session) sign(url, payload string) (string, error) {
	headers := map[jose.HeaderKey]any{"nonce": s.nonce, "url": url}
	options := &jose.SignerOptions{ExtraHeaders: headers}
	if url == s.urls.NewAccount {
		options.EmbedJWK = true
	} else {
		headers["kid"] = s.kid
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: s.accountKey}, options)
	if err != nil {
		return "", err
	}
	signed, err := signer.Sign([]byte(payload))
	if err != nil {
		return "", err
	}
	return signed.FullSerialize(), nil
}
