# Contributing to dnshived

Bug reports, ideas and pull requests are welcome. Security problems go through
[the security policy](.github/SECURITY.md), not through issues.

## Before you write code

Open an issue first for anything larger than a small fix, so that the approach is agreed before you spend time.

## Building and testing

Use Go 1.26.11 or newer: older toolchains carry known standard-library vulnerabilities into the binaries.

```sh
make                  # build
go test ./...         # tests
(cd cmd/dnshived-dnsrelay && go test ./...)   # the DNS relay is its own module
govulncheck ./...
```

## What a change must keep

- **Upgrades just work.** Clusters upgrade one node at a time, from any release: add, do not break.
- **No data loss.** Writes are durable before they are confirmed.
- **DNS and DHCP keep serving.** A change must not stop a running node from answering.
- **RFC conformance.** See "Standards" in the [README](README.md).
- **Least privilege.** Root work belongs in the helper, with a narrow command.
- Every change has a test and a line in [CHANGELOG.md](CHANGELOG.md).
- Comments only where the reason is not obvious from the code.

Never commit secrets, tokens or details of a private network, also not in tests.

## Licence

By contributing you agree that your contribution is licensed under [Apache-2.0](LICENSE).
