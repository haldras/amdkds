// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMilanVCEK(t *testing.T) {
	cert, _ := testCA(t, "synthetic chip")
	path := "https://kdsintf.amd.com/vcek/v1/Milan/" + strings.Repeat("ab", 64) + "?blSPL=01&snpSPL=03&teeSPL=02&ucodeSPL=255"
	req := VCEKRequest{Product: Milan, ChipID: bytes.Repeat([]byte{0xab}, 64), BootLoader: 1, TEE: 2, SNP: 3, Microcode: 255}
	got, err := fixture(t, path, cert.Raw).VCEK(t.Context(), req)
	require.NoError(t, err)
	assert.True(t, got.Equal(cert))
}

func TestGenoaVCEK(t *testing.T) {
	req := VCEKRequest{Product: Genoa, ChipID: bytes.Repeat([]byte{0xab}, 64), BootLoader: 1, TEE: 2, SNP: 3, Microcode: 255}
	got, err := req.resource()
	require.NoError(t, err)
	assert.Equal(t, strings.Repeat("ab", 64)+"?blSPL=01&snpSPL=03&teeSPL=02&ucodeSPL=255", got)
}

func TestTurinPaddedID(t *testing.T) {
	id := make([]byte, 64)
	copy(id, bytes.Repeat([]byte{0xab}, 8))
	req := VCEKRequest{Product: Turin, ChipID: id, BootLoader: 1, TEE: 2, SNP: 3, Microcode: 255}
	got, err := req.resource()
	require.NoError(t, err)
	assert.Equal(t, "abababababababab?blSPL=01&fmcSPL=00&snpSPL=03&teeSPL=02&ucodeSPL=255", got)
}

func TestVeniceVCEK(t *testing.T) {
	req := VCEKRequest{Product: Venice, ChipID: bytes.Repeat([]byte{0xab}, 8), TEE: 2, SNP: 3, FMC: 4}
	got, err := req.resource()
	require.NoError(t, err)
	assert.Equal(t, "abababababababab?fmcSPL=04&snpSPL=03&teeSPL=02", got)
}

func TestVCEKInvalidDER(t *testing.T) {
	req := VCEKRequest{Product: Venice, ChipID: bytes.Repeat([]byte{0xab}, 8)}
	path := "https://kdsintf.amd.com/vcek/v1/Venice/abababababababab?fmcSPL=00&snpSPL=00&teeSPL=00"
	_, err := fixture(t, path, []byte("bad DER")).VCEK(t.Context(), req)
	assert.ErrorContains(t, err, "parse VCEK")
}

func TestMilanRejectsShortID(t *testing.T) {
	req := VCEKRequest{Product: Milan, ChipID: make([]byte, 8)}
	_, err := req.resource()
	assert.ErrorContains(t, err, "64-byte")
}

func TestMilanRejectsFMC(t *testing.T) {
	req := VCEKRequest{Product: Milan, ChipID: bytes.Repeat([]byte{1}, 64), FMC: 1}
	_, err := req.resource()
	assert.ErrorContains(t, err, "FMC")
}

func TestMaskedIDNeverSent(t *testing.T) {
	req := VCEKRequest{Product: Genoa, ChipID: make([]byte, 64)}
	_, err := fixture(t, "", nil).VCEK(t.Context(), req)
	assert.ErrorContains(t, err, "masked")
}

func TestTurinRejectsNonzeroPadding(t *testing.T) {
	req := VCEKRequest{Product: Turin, ChipID: bytes.Repeat([]byte{1}, 64)}
	_, err := req.resource()
	assert.ErrorContains(t, err, "zero-padded")
}

func TestVeniceRejectsMicrocode(t *testing.T) {
	req := VCEKRequest{Product: Venice, ChipID: bytes.Repeat([]byte{1}, 8), Microcode: 1}
	_, err := req.resource()
	assert.ErrorContains(t, err, "microcode")
}

func TestVCEKUnknownProduct(t *testing.T) {
	_, err := (VCEKRequest{Product: "other"}).resource()
	assert.ErrorContains(t, err, "unsupported product")
}

func TestTransportError(t *testing.T) {
	failure := errors.New("network failure")
	c := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, failure })}
	req := VCEKRequest{Product: Turin, ChipID: bytes.Repeat([]byte{0xab}, 8)}
	_, err := c.VCEK(t.Context(), req)
	require.ErrorIs(t, err, failure)
	assert.NotContains(t, err.Error(), "abab")
	var requestErr *url.Error
	require.ErrorAs(t, err, &requestErr)
	assert.Equal(t, "Get", requestErr.Op)
	assert.Empty(t, requestErr.URL)
}
