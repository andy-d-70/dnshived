## What and why

## Checklist

- [ ] `gofmt`, `go vet ./...` and `go test ./...` pass (also in `cmd/dnshived-dnsrelay` if touched)
- [ ] `CHANGELOG.md` has an entry
- [ ] Upgrades and mixed-version clusters keep working
- [ ] Anything on the wire (DNS, DHCP, VRRP, TLS, HTTP) follows the RFCs
- [ ] No secrets, tokens or private host details
