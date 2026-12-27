// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(code int, body []byte) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}
}

func fixture(t testing.TB, url string, data []byte) Client {
	t.Helper()
	return Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, url, r.URL.String())
		return reply(http.StatusOK, data), nil
	})}
}

func testCA(t testing.TB, name string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Unix(1, 0), NotAfter: time.Unix(2000000000, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		tmpl,
		pub,
		key,
	)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

func TestUnsupportedProduct(t *testing.T) {
	_, err := fixture(t, "", nil).Chain(t.Context(), "../Milan", VCEK)
	assert.ErrorContains(t, err, "unsupported product")
}

func TestUnsupportedKey(t *testing.T) {
	_, err := fixture(t, "", nil).Chain(t.Context(), Milan, "bad")
	assert.ErrorContains(t, err, "expected vcek or vlek")
}

func TestDefaultDeadline(t *testing.T) {
	c := Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		deadline, ok := r.Context().Deadline()
		require.True(t, ok)
		assert.LessOrEqual(t, time.Until(deadline), 30*time.Second)
		return reply(404, nil), nil
	})}
	_, err := c.Chain(t.Context(), Milan, VCEK)
	require.Error(t, err)
}

func TestNoRedirect(t *testing.T) {
	calls := 0
	c := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		calls++
		resp := reply(302, nil)
		resp.Header.Set("Location", "https://example.org")
		return resp, nil
	})}
	_, err := c.Chain(t.Context(), Milan, VCEK)
	var status *HTTPError
	require.ErrorAs(t, err, &status)
	assert.Equal(t, 302, status.StatusCode)
	assert.Equal(t, 1, calls)
}

func TestRateLimit(t *testing.T) {
	calls := 0
	c := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		calls++
		resp := reply(429, nil)
		resp.Header.Set("Retry-After", "63")
		return resp, nil
	})}
	_, err := c.Chain(t.Context(), Milan, VCEK)
	var status *HTTPError
	require.ErrorAs(t, err, &status)
	assert.Equal(t, 429, status.StatusCode)
	assert.Equal(t, "63", status.RetryAfter)
	assert.Equal(t, 1, calls)
}

func TestNotFoundOmitsBody(t *testing.T) {
	c := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return reply(404, []byte("private body")), nil })}
	_, err := c.Chain(t.Context(), Milan, VCEK)
	var status *HTTPError
	require.ErrorAs(t, err, &status)
	assert.Equal(t, 404, status.StatusCode)
	assert.NotContains(t, err.Error(), "private body")
}

func TestServiceUnavailable(t *testing.T) {
	c := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return reply(503, nil), nil })}
	_, err := c.Chain(t.Context(), Milan, VCEK)
	var status *HTTPError
	require.ErrorAs(t, err, &status)
	assert.Equal(t, 503, status.StatusCode)
}

func TestCancellationDuringRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		cancel()
		return nil, r.Context().Err()
	})}
	_, err := c.Chain(ctx, Milan, VCEK)
	assert.ErrorIs(t, err, context.Canceled)
}
