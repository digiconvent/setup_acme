# setup_acme

An ACME (RFC 8555) client that obtains a TLS certificate for a single domain through the http-01 challenge.

```go
client := setup_acme.AcmeClient{
	DirectoryUrl: "https://acme-v02.api.letsencrypt.org/directory",
	InitData:     &setup_acme.InitData{Domain: "example.org", Emailaddress: "admin@example.org", Organisation: "Example"},
}
err := client.Do()
```

`Do` needs port 80 free and DNS records for both names. Afterwards `InitData` holds the account and domain keys and `RefreshData` the account id and the certificate chain (PEM); store both, an account is needed to renew. `NeedsRenewal` reports whether the certificate expires within ten days.

Every wait (challenge validation, order issuance) gives up after two minutes with the CA's own error, and every request times out after thirty seconds.

## Testing

`go test ./...` covers keys and problem handling. The full flow runs against a fake Let's Encrypt in `debian-server/scenarios/upgrade`.
