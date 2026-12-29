package session

import (
	"io"
	"net/http"
	"strings"

	"github.com/digiconvent/setup_acme/internal/problem"
)

func (s *Session) request(url, payload string) (http.Header, []byte, error) {
	signed, err := s.sign(url, payload)
	if err != nil {
		return nil, nil, err
	}
	request, err := http.NewRequest(http.MethodPost, url, strings.NewReader(signed))
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Content-Type", "application/jose+json")
	response, err := s.client.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	if nonce := response.Header.Get("Replay-Nonce"); nonce != "" {
		s.nonce = nonce
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, nil, err
	}
	return response.Header, body, problem.Parse(response.StatusCode, body)
}
