package fakeca

import (
	"fmt"
	"io"
	"net/http"

	"github.com/go-jose/go-jose/v4"
)

func (ca *CA) verify(w http.ResponseWriter, r *http.Request, embedded bool) ([]byte, *jose.JSONWebKey, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		ca.refuse(w, http.StatusBadRequest, "malformed", err.Error())
		return nil, nil, false
	}
	signed, err := jose.ParseSigned(string(body), []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(signed.Signatures) != 1 {
		ca.refuse(w, http.StatusBadRequest, "malformed", "the request is not a single signed jws")
		return nil, nil, false
	}
	header := signed.Signatures[0].Protected
	if !ca.nonces[header.Nonce] {
		ca.refuse(w, http.StatusBadRequest, "badNonce", "the nonce "+header.Nonce+" was not issued or was used before")
		return nil, nil, false
	}
	delete(ca.nonces, header.Nonce)
	if url := fmt.Sprint(header.ExtraHeaders["url"]); url != ca.server.URL+r.URL.Path {
		ca.refuse(w, http.StatusUnauthorized, "unauthorized", "the url header "+url+" does not match the request")
		return nil, nil, false
	}
	key := header.JSONWebKey
	if !embedded {
		if ca.account == nil || header.KeyID != ca.server.URL+"/account/1" {
			ca.refuse(w, http.StatusBadRequest, "accountDoesNotExist", "no account is known as "+header.KeyID)
			return nil, nil, false
		}
		key = ca.account
	}
	if key == nil {
		ca.refuse(w, http.StatusBadRequest, "malformed", "a new account must embed its key")
		return nil, nil, false
	}
	payload, err := signed.Verify(key.Key)
	if err != nil {
		ca.refuse(w, http.StatusUnauthorized, "unauthorized", "the signature does not verify")
		return nil, nil, false
	}
	return payload, key, true
}
