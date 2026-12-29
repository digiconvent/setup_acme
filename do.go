package setup_acme

import (
	"cmp"
	"errors"
	"time"

	"github.com/digiconvent/setup_acme/internal/keys"
	"github.com/digiconvent/setup_acme/internal/session"
)

const stepTimeout = 2 * time.Minute

func (acme *AcmeClient) Do() error {
	if acme.DirectoryUrl == "" {
		return errors.New("directory url cannot be empty")
	}
	if acme.InitData == nil {
		return errors.New("init data cannot be empty")
	}
	if acme.InitData.Organisation == "" {
		return errors.New("organisation should not be empty")
	}
	if acme.RefreshData == nil {
		acme.RefreshData = &RefreshData{}
	}
	domainKey, encodedDomainKey, err := keys.ReadOrGenerate(acme.InitData.DomainPrivateKey)
	if err != nil {
		return err
	}
	accountKey, encodedAccountKey, err := keys.ReadOrGenerate(acme.InitData.AccountPrivateKey)
	if err != nil {
		return err
	}
	acme.InitData.DomainPrivateKey, acme.InitData.AccountPrivateKey = encodedDomainKey, encodedAccountKey

	current, err := session.Open(acme.DirectoryUrl, accountKey, acme.RefreshData.Kid)
	if err != nil {
		return err
	}
	if acme.RefreshData.Kid == "" {
		if err := current.CreateAccount(acme.InitData.Emailaddress); err != nil {
			return err
		}
		acme.RefreshData.Kid = current.Kid()
	}
	domains := []string{acme.InitData.Domain}
	if err := current.PlaceOrder(domains); err != nil {
		return err
	}
	if err := current.AnswerChallenges(cmp.Or(acme.ChallengeAddress, ":80"), stepTimeout); err != nil {
		return err
	}
	request, err := keys.CertificateRequest(domains, acme.InitData.Organisation, domainKey)
	if err != nil {
		return err
	}
	if err := current.FinaliseOrder(request, stepTimeout); err != nil {
		return err
	}
	acme.RefreshData.Certificate, err = current.DownloadCertificate()
	return err
}
