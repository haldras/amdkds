# amdkds

`amdkds` fetches certificates and revocation lists from the
[AMD Key Distribution Service][kds]. You can use them to check
the signature on an SEV-SNP attestation report.

## Try it

You can fetch the Milan signing chain without an AMD machine or a
chip ID. This example uses Go 1.27.5 or later, OpenSSL and the Go
binary directory on your `PATH`.

```sh
go install github.com/haldras/amdkds/cmd/amdkds@main
amdkds chain Milan | openssl x509 -noout -subject -issuer
```

Look for `SEV-Milan` as the subject and `ARK-Milan` as the issuer.
Use `amdkds crl Milan` for the revocation list. Both commands use
the VCEK chain by default. Add `-vlek` for the VLEK chain.

## Fetch a chip certificate

A Versioned Chip Endorsement Key (VCEK) certificate depends on the
chip and its firmware. Save the report's `CHIP_ID` as hex without
`0x` and replace the example values with its `REPORTED_TCB` levels.

```sh
amdkds vcek Milan -bl 3 -tee 0 -snp 8 -ucode 115 < chip-id.hex > chip.pem
```

AMD receives the chip ID in the request URL. Keep it out of logs.
`amdkds --help` lists the flags for Milan, Genoa, Turin and Venice.

## Use it from Go

Add the client with `go get github.com/haldras/amdkds@main`.
`Chain` takes a request context and returns the signing and
root certificates as `*x509.Certificate` values.

```go
var client amdkds.Client
chain, err := client.Chain(ctx, amdkds.Milan, amdkds.VCEK)
if err != nil {
    return err
}
fmt.Println(chain.Signing.Subject.CommonName)
```

## Verification

`amdkds` only fetches and parses the certificates. Verify the chain
against an independently trusted [AMD root][amd] and check revocation.
For a VCEK, match the chip ID and patch levels to the report. Check
the report's signature, freshness and expected VM properties too.

[kds]: https://docs.amd.com/v/u/en-US/57230
[amd]: https://www.amd.com/en/developer/sev.html
