package session

import "github.com/digiconvent/setup_acme/internal/keys"

func (s *Session) DownloadCertificate() (string, error) {
	_, body, err := s.request(s.order.Certificate, "")
	if err != nil {
		return "", err
	}
	if _, err := keys.DecodeCertificate(string(body)); err != nil {
		return "", err
	}
	return string(body), nil
}
