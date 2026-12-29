package fakeca

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"time"
)

func (ca *CA) finalise(w http.ResponseWriter, r *http.Request) {
	ca.mutex.Lock()
	defer ca.mutex.Unlock()
	payload, _, ok := ca.verify(w, r, false)
	if !ok {
		return
	}
	for _, state := range ca.challenges {
		if state.status != "valid" {
			ca.refuse(w, http.StatusForbidden, "orderNotReady", "the challenge for "+state.domain+" is "+state.status)
			return
		}
	}
	var request struct {
		Csr string `json:"csr"`
	}
	json.Unmarshal(payload, &request)
	der, err := base64.RawURLEncoding.DecodeString(request.Csr)
	if err != nil {
		ca.refuse(w, http.StatusBadRequest, "badCSR", "the csr is not base64url")
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		ca.refuse(w, http.StatusBadRequest, "badCSR", "the csr does not parse or verify")
		return
	}
	switch {
	case ca.Faults.OrderInvalid:
		ca.orderStatus = "invalid"
	case ca.Faults.OrderStaysProcessing:
		ca.orderStatus = "processing"
	default:
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(100 + ca.Orders)),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(ca.Validity),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leaf, err := x509.CreateCertificate(rand.Reader, template, ca.root, csr.PublicKey, ca.key)
		if err != nil {
			ca.refuse(w, http.StatusInternalServerError, "serverInternal", err.Error())
			return
		}
		ca.certificate = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.root.Raw})...)
		ca.orderStatus = "valid"
	}
	ca.issueNonce(w)
	writeJson(w, http.StatusOK, ca.order())
}
