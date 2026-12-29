package setup_acme

type InitData struct {
	Domain            string
	Emailaddress      string
	DomainPrivateKey  string
	AccountPrivateKey string
	Organisation      string
}

type RefreshData struct {
	Certificate string
	Kid         string
}

type AcmeClient struct {
	DirectoryUrl     string
	ChallengeAddress string
	InitData         *InitData
	RefreshData      *RefreshData
}
