# Contributing to amdkds

Use [issues] for questions, bug reports and proposals. Include the
commit, your Go version and the smallest example that shows the
problem. Report [security issues] privately. Use synthetic chip IDs
and leave real KDS request URLs and attestation reports out of logs.

Send a pull request against `main`. Keep it to one change and explain
why you need it. Add a test that reproduces a bug before fixing it.

Give each behavior its own named test. Use Testify `require` for
prerequisites and `assert` for results. Do not use table-driven tests.

## Build and test

Use the Go version in [go.mod]. The client uses only the Go
standard library. The CLI uses `golang.org/x/term` to detect the
terminal width. Run these checks from the repository root.

```sh
go build ./cmd/amdkds
go vet ./...
go test -race -shuffle=on ./...
```

The tests use locally generated certificates and an in-memory HTTP
transport. To check both issuer chains and revocation lists against
AMD, run the live test separately. It requests Milan product data
and sends no hardware identifiers.

```sh
AMDKDS_LIVE=1 go test -count=1 -run '^TestLiveKDS' -v .
```

[CI] checks formatting, dependencies, license headers and lint,
runs the tests with the race detector and fuzzes both the chain
parser and the VCEK request format. To run either fuzzer locally,
use a separate command for each target.

```sh
go test -run='^$' -fuzz='^FuzzChain$' -fuzztime=30s .
go test -run='^$' -fuzz='^FuzzVCEKRequest$' -fuzztime=30s .
go test -run='^$' -bench=. -benchmem .
```

Run `copywrite headers` from the repository root for new Go files.
Use `copywrite headers --dirPath .github` for workflow files.
[Dependabot] checks Go modules and GitHub Actions weekly.

## Releases

Once the checks on `main` pass, tag that commit as `vMAJOR.MINOR.PATCH`.
Pushing the tag starts the [release workflow]. GoReleaser builds
Linux and macOS binaries and a source archive. It signs the checksums
with Cosign and opens a draft on GitHub.
The workflow attaches the build provenance to the draft.

From the checkout you tagged, download the draft assets and verify that
the release workflow built each archive from that commit.

```sh
tag=$(git describe --tags --exact-match)
dir=$(mktemp -d)
gh release download "$tag" --dir "$dir"
for archive in "$dir"/amdkds*.tar.gz; do
  gh attestation verify "$archive" --repo haldras/amdkds \
    --bundle "$dir/provenance.intoto.jsonl" --source-ref "refs/tags/$tag" \
    --source-digest "$(git rev-parse HEAD)" \
    --signer-workflow haldras/amdkds/.github/workflows/release.yaml
done
```

Add release notes before publishing.

[issues]: https://github.com/haldras/amdkds/issues
[security issues]: SECURITY.md
[go.mod]: go.mod
[CI]: .github/workflows
[separate module]: integration/go.mod
[Dependabot]: .github/dependabot.yml
[release workflow]: .github/workflows/release.yaml
