// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"encoding/pem"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testPEM(t testing.TB, name string) []byte {
	t.Helper()
	cert, _ := testCA(t, name)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func testChain(t testing.TB) []byte {
	t.Helper()
	return slices.Concat(testPEM(t, "signing"), testPEM(t, "root"))
}

func TestVCEKChain(t *testing.T) {
	c := fixture(t, "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain", testChain(t))
	chain, err := c.Chain(t.Context(), Milan, VCEK)
	require.NoError(t, err)
	assert.Equal(t, "signing", chain.Signing.Subject.CommonName)
	assert.Equal(t, "root", chain.Root.Subject.CommonName)
}

func TestVLEKChain(t *testing.T) {
	c := fixture(t, "https://kdsintf.amd.com/vlek/v1/Milan/cert_chain", testChain(t))
	chain, err := c.Chain(t.Context(), Milan, VLEK)
	require.NoError(t, err)
	assert.Equal(t, "signing", chain.Signing.Subject.CommonName)
	assert.Equal(t, "root", chain.Root.Subject.CommonName)
}

func TestChainMissingRoot(t *testing.T) {
	_, err := parseChain(testPEM(t, "signing"))
	assert.Error(t, err)
}

func TestChainExtraCertificate(t *testing.T) {
	_, err := parseChain(slices.Concat(testChain(t), testPEM(t, "extra")))
	assert.Error(t, err)
}

func TestChainLeadingData(t *testing.T) {
	_, err := parseChain(slices.Concat([]byte("unexpected\n"), testChain(t)))
	assert.Error(t, err)
}

func TestChainInterleavedData(t *testing.T) {
	data := slices.Concat(testPEM(t, "signing"), []byte("unexpected\n"), testPEM(t, "root"))
	_, err := parseChain(data)
	assert.Error(t, err)
}

func TestChainTrailingData(t *testing.T) {
	_, err := parseChain(append(testChain(t), 0))
	assert.Error(t, err)
}

func TestChainInvalidDER(t *testing.T) {
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid")})
	_, err := parseChain(slices.Concat(bad, testPEM(t, "root")))
	assert.Error(t, err)
}

func TestChainInvalidPEM(t *testing.T) {
	data := bytes.ReplaceAll(testChain(t), []byte("END CERTIFICATE"), []byte("END KEY"))
	_, err := parseChain(data)
	assert.Error(t, err)
}
