package session

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

func Open(directoryUrl string, accountKey *rsa.PrivateKey, kid string) (*Session, error) {
	s := &Session{client: &http.Client{Timeout: 30 * time.Second}, accountKey: accountKey, kid: kid}
	response, err := s.client.Get(directoryUrl)
	if err != nil {
		return nil, fmt.Errorf("could not reach the acme directory %s: %w", directoryUrl, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the acme directory %s answered %d", directoryUrl, response.StatusCode)
	}
	if err := json.Unmarshal(body, &s.urls); err != nil {
		return nil, fmt.Errorf("could not read the acme directory: %w", err)
	}
	nonce, err := s.client.Head(s.urls.NewNonce)
	if err != nil {
		return nil, fmt.Errorf("could not fetch a nonce: %w", err)
	}
	nonce.Body.Close()
	s.nonce = nonce.Header.Get("Replay-Nonce")
	if s.nonce == "" {
		return nil, errors.New("the acme server sent no nonce")
	}
	return s, nil
}
