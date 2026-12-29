package fakeca

import (
	"io"
	"net/http"
)

func (ca *CA) serveCertificate(w http.ResponseWriter, r *http.Request) {
	ca.mutex.Lock()
	defer ca.mutex.Unlock()
	if _, _, ok := ca.verify(w, r, false); !ok {
		return
	}
	ca.issueNonce(w)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	if ca.Faults.BrokenCertificate {
		io.WriteString(w, "not a certificate")
		return
	}
	w.Write(ca.certificate)
}
