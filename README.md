# amdkds

`amdkds` downloads certificates and certificate revocation lists from
the [AMD Key Distribution Service][kds] for SEV-SNP.

Suppose a virtual machine sends you an attestation report. You want
to check that the processor signed the report before you rely on
what it says about the VM. Where do you get the public key?

For a report signed with a Versioned Chip Endorsement Key (VCEK),
the certificate depends on the individual processor and its firmware
versions. You can use `amdkds` to fetch that certificate and the
chain of certificates that links it to AMD's root key.

## Try it

You can fetch the signing chain for a whole processor family without
a chip ID or an AMD machine. This example uses Milan and prints the
subject and issuer of each certificate. You need Go 1.27.5 or later,
OpenSSL and the Go binary directory on your `PATH`.

```sh
go install github.com/haldras/amdkds/cmd/amdkds@main
amdkds chain Milan > milan.pem
openssl crl2pkcs7 -nocrl -certfile milan.pem | openssl pkcs7 -print_certs -noout
```

Look for `SEV-Milan` and `ARK-Milan`. The first certificate contains
the public key used to check a chip certificate. The second contains
the AMD root key used to check the first certificate.

To see who issued the certificate revocation list and when the next
update is due, run

```sh
amdkds crl Milan | openssl crl -noout -issuer -nextupdate
```

For reports signed with a Versioned Loaded Endorsement Key (VLEK),
use `amdkds chain Milan -vlek` and `amdkds crl Milan -vlek`. These
commands retrieve the public issuer chain and revocation list.
They do not request a provider's VLEK certificate.

## Fetch a chip certificate

Use the chip ID and patch levels from the report's `CHIP_ID` and
`REPORTED_TCB` fields. The following numbers are examples. Replace
them with the values from the same report.

```sh
amdkds vcek Milan -bl 3 -tee 0 -snp 8 -ucode 115 < chip-id.hex > chip.pem
```

Put the hexadecimal chip ID in `chip-id.hex` without a `0x` prefix.
The CLI reads it from standard input so it stays out of the command
line. AMD receives the chip ID in the HTTPS request URL. Keep that
URL out of logs and public bug reports.

| KDS product | Chip ID | Required patch levels in decimal |
| --- | --- | --- |
| Milan, Genoa | 64 bytes | `-bl`, `-tee`, `-snp`, `-ucode` |
| Turin | 8 bytes | `-fmc`, `-bl`, `-tee`, `-snp`, `-ucode` |
| Venice | 8 bytes | `-fmc`, `-tee`, `-snp` |

For Turin and Venice, you can also supply the full 64-byte report
field if the remaining 56 bytes are zero. A masked chip ID cannot
identify a chip certificate.

## Use it from Go

The client uses the Go standard library. Add it to your module with
`go get github.com/haldras/amdkds@main`. Its zero value connects to
AMD and returns parsed `crypto/x509` values.

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/haldras/amdkds"
)

func main() {
    var client amdkds.Client
    chain, err := client.Chain(context.Background(), amdkds.Milan, amdkds.VCEK)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(chain.Signing.Subject.CommonName)
    fmt.Println(chain.Root.Subject.CommonName)
}
```

Use `client.CRL` with the same arguments to get a revocation list.
For a chip certificate, pass an `amdkds.VCEKRequest` to `client.VCEK`
with the raw chip ID bytes and reported patch levels.

Each call has a 30-second timeout. Pass a context with an earlier
deadline to shorten it. The client does not retry HTTP errors.
If AMD returns HTTP 429, use `errors.As` to read the `RetryAfter`
field on `*amdkds.HTTPError` before scheduling another request.

## What should I verify?

Downloading a chain does not establish trust in its root. Start with
an independently trusted [AMD root][amd], validate the certificate
chain and check revocation using a current, signed revocation list.

For a VCEK, check that the chip ID and reported patch levels match the
certificate. Your attestation verifier still needs to check the report
signature, freshness and the VM properties you expect.

[kds]: https://docs.amd.com/v/u/en-US/57230
[amd]: https://www.amd.com/en/developer/sev.html
