// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stub func(*http.Request) (*http.Response, error)

func (f stub) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func usageCode(t *testing.T, args string) int {
	t.Helper()
	c := command{out: io.Discard, stderr: io.Discard}
	return c.run(t.Context(), strings.Fields(args))
}

func TestMissingCommand(t *testing.T) {
	assert.Equal(t, 2, usageCode(t, ""))
}

func TestUnknownCommand(t *testing.T) {
	assert.Equal(t, 2, usageCode(t, "bogus Milan"))
}

func TestUnexpectedArgument(t *testing.T) {
	assert.Equal(t, 2, usageCode(t, "chain Milan extra"))
}

func TestUnknownFlag(t *testing.T) {
	assert.Equal(t, 2, usageCode(t, "crl Milan -other"))
}

func TestTurinRequiresFMC(t *testing.T) {
	code := usageCode(t, "vcek Turin -bl 0 -tee 0 -snp 0 -ucode 1")
	assert.Equal(t, 2, code)
}

func TestPatchLevelOverflow(t *testing.T) {
	code := usageCode(t, "vcek Venice -fmc 1 -snp 3 -tee 256")
	assert.Equal(t, 2, code)
}

func TestRepeatedFlagDoesNotReplaceMissingLevel(t *testing.T) {
	code := usageCode(t, "vcek Milan -snp 1 -snp 2")
	assert.Equal(t, 2, code)
}

func testCert(t *testing.T) []byte {
	t.Helper()
	srv := httptest.NewTLSServer(nil)
	t.Cleanup(srv.Close)
	return srv.Certificate().Raw
}

func chainPEM(t *testing.T) []byte {
	t.Helper()
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCert(t)})
	return bytes.Repeat(block, 2)
}

func endpoint(t *testing.T, path string, body []byte) stub {
	t.Helper()
	return func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, path, r.URL.Path)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	}
}

func TestChainPEM(t *testing.T) {
	pair := chainPEM(t)
	var out, stderr bytes.Buffer
	c := command{out: &out, stderr: &stderr}
	c.client.Transport = endpoint(t, "/vcek/v1/Milan/cert_chain", pair)
	require.Zero(t, c.run(t.Context(), []string{"chain", "Milan"}))
	assert.Equal(t, pair, out.Bytes())
	assert.Empty(t, stderr.String())
}

func TestVLEKChainPEM(t *testing.T) {
	pair := chainPEM(t)
	var out, stderr bytes.Buffer
	c := command{out: &out, stderr: &stderr}
	c.client.Transport = endpoint(t, "/vlek/v1/Genoa/cert_chain", pair)
	require.Zero(t, c.run(t.Context(), []string{"chain", "Genoa", "-vlek"}))
	assert.Equal(t, pair, out.Bytes())
	assert.Empty(t, stderr.String())
}

func TestVCEKPEM(t *testing.T) {
	der := testCert(t)
	var out, stderr bytes.Buffer
	c := command{in: strings.NewReader("0102030405060708\n"), out: &out, stderr: &stderr}
	c.client.Transport = endpoint(t, "/vcek/v1/Turin/0102030405060708", der)
	args := strings.Fields("vcek Turin -bl 1 -tee 2 -snp 3 -ucode 4 -fmc 0")
	require.Zero(t, c.run(t.Context(), args))
	assert.Equal(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), out.Bytes())
	assert.Empty(t, stderr.String())
}

func TestRateLimitOnStderr(t *testing.T) {
	var out, stderr bytes.Buffer
	c := command{out: &out, stderr: &stderr}
	c.client.Transport = stub(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, "/vlek/v1/Milan/crl", r.URL.Path)
		return &http.Response{StatusCode: 429, Body: http.NoBody}, nil
	})
	code := c.run(t.Context(), []string{"crl", "Milan", "-vlek"})
	assert.Equal(t, 1, code)
	assert.Empty(t, out.String())
	assert.Contains(t, stderr.String(), "429")
}

func TestNonHexID(t *testing.T) {
	_, err := readID(strings.NewReader("not hex"))
	assert.Error(t, err)
}

func TestOddLengthID(t *testing.T) {
	_, err := readID(strings.NewReader("ab0"))
	assert.Error(t, err)
}

func TestOverlongID(t *testing.T) {
	_, err := readID(strings.NewReader(strings.Repeat("a", 258)))
	assert.ErrorContains(t, err, "too long")
}
