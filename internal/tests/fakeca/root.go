package fakeca

import "crypto/x509"

func (ca *CA) Root() *x509.Certificate {
	return ca.root
}
