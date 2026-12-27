# amdkds

`amdkds` fetches certificates and revocation lists from the
[AMD Key Distribution Service][kds]. It parses both without
verifying their authenticity.

## Try it

For example, you can fetch the signing chain for AMD EPYC Milan
without a chip ID or an AMD machine. You'll need Go 1.27.5 or
later, OpenSSL and the Go binary directory on your `PATH`.

```sh
go install github.com/haldras/amdkds/cmd/amdkds@main
amdkds chain Milan -out milan.pem
openssl x509 -in milan.pem -noout -subject -issuer
```

OpenSSL shows who the first certificate belongs to (`SEV-Milan`)
and who signed it (`ARK-Milan`). To save the revocation list too,
run `amdkds crl Milan -out crl.pem`.

## Fetch a certificate for a specific chip

A Versioned Chip Endorsement Key (VCEK) certificate is specific to
a chip and its firmware. Save your chip ID as hexadecimal digits in
`chip-id.hex` without the `0x` prefix. Replace the example numbers
with your firmware's patch levels.

```sh
amdkds vcek Milan -bl 3 -tee 0 -snp 8 -ucode 115 -out chip.pem < chip-id.hex
```

AMD receives the chip ID in the request URL. Keep that URL out of logs.
Run `amdkds --help` for other processors.

## Use it from Go

Add the client with `go get github.com/haldras/amdkds@main`.
This prints the same `SEV-Milan` name you saw in OpenSSL.

```go
var client amdkds.Client
chain, err := client.Chain(context.Background(), amdkds.Milan, amdkds.VCEK)
if err != nil {
    log.Fatal(err)
}
fmt.Println(chain.Signing.Subject.CommonName)
```

[kds]: https://docs.amd.com/v/u/en-US/57230
