package fakeca

import (
	"crypto/rsa"
	"crypto/x509"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type Faults struct {
	DirectoryStatus       int
	BrokenDirectory       bool
	NoNonce               bool
	RefuseAccount         bool
	NoAccountLocation     bool
	NoOrderLocation       bool
	NoHttpChallenge       bool
	WrongKeyAuthorisation bool
	ChallengeStaysPending bool
	OrderInvalid          bool
	OrderStaysProcessing  bool
	BrokenCertificate     bool
}

type CA struct {
	Faults             Faults
	ChallengeAddress   string
	Validity           time.Duration
	Accounts           int
	Orders             int
	UnknownTokenStatus int
	server             *httptest.Server
	key                *rsa.PrivateKey
	root               *x509.Certificate
	mutex              sync.Mutex
	nonces             map[string]bool
	issued             int
	account            *jose.JSONWebKey
	domains            []string
	challenges         []*challengeState
	orderStatus        string
	certificate        []byte
}

type challengeState struct {
	domain string
	token  string
	status string
	detail string
}
