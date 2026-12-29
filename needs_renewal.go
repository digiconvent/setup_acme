package setup_acme

import (
	"errors"
	"time"

	"github.com/digiconvent/setup_acme/internal/keys"
)

func (acme *AcmeClient) NeedsRenewal() (bool, error) {
	if acme.RefreshData == nil {
		return false, errors.New("can't renew without RefreshData")
	}
	if acme.RefreshData.Certificate == "" {
		return false, errors.New("can't renew what isn't present")
	}
	if acme.InitData == nil || acme.RefreshData.Kid == "" || acme.InitData.AccountPrivateKey == "" {
		return false, errors.New("can't renew for an account that doesn't exist")
	}
	certificate, err := keys.DecodeCertificate(acme.RefreshData.Certificate)
	if err != nil {
		return false, err
	}
	return time.Now().AddDate(0, 0, 10).After(certificate.NotAfter), nil
}
