package session

import (
	"crypto/rsa"
	"net/http"
)

type directory struct {
	NewAccount string `json:"newAccount"`
	NewNonce   string `json:"newNonce"`
	NewOrder   string `json:"newOrder"`
}

type order struct {
	Status         string   `json:"status"`
	Finalize       string   `json:"finalize"`
	Authorizations []string `json:"authorizations"`
	Certificate    string   `json:"certificate"`
	location       string
}

type challenge struct {
	Type   string `json:"type"`
	Url    string `json:"url"`
	Status string `json:"status"`
	Token  string `json:"token"`
	Error  struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	} `json:"error"`
	keyAuthorisation string
}

type authorisation struct {
	Identifier struct {
		Value string `json:"value"`
	} `json:"identifier"`
	Challenges []challenge `json:"challenges"`
}

type Session struct {
	client     *http.Client
	urls       directory
	nonce      string
	kid        string
	accountKey *rsa.PrivateKey
	order      order
	challenges []*challenge
}
