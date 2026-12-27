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
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(code int, body []byte) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}
}

func fixture(t testing.TB, url string, data []byte) Client {
	t.Helper()
	return Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != url {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		}
		if _, ok := r.Context().Deadline(); !ok {
			t.Fatal("missing deadline")
		}
		return reply(http.StatusOK, data), nil
	})}
}

func testCA(t testing.TB, name string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func testChain(t testing.TB) []byte {
	t.Helper()
	data := make([]byte, 0)
	for _, name := range []string{"signing", "root"} {
		cert, _ := testCA(t, name)
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return data
}

func TestChain(t *testing.T) {
	data := testChain(t)
	for _, key := range []Key{VCEK, VLEK} {
		url := "https://kdsintf.amd.com/" + string(key) + "/v1/Milan/cert_chain"
		c := fixture(t, url, data)
		pair, err := c.Chain(t.Context(), Milan, key)
		if err != nil {
			t.Fatal(err)
		}
		if pair.Signing.Subject.CommonName != "signing" || pair.Root.Subject.CommonName != "root" {
			t.Fatal("wrong chain order")
		}
	}
}

func TestMalformedChain(t *testing.T) {
	pair := testChain(t)
	block, rest := pem.Decode(pair)
	single := pem.EncodeToMemory(block)
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid")})
	for name, input := range map[string][]byte{
		"single":  single,
		"extra":   slices.Concat(pair, single),
		"garbage": slices.Concat([]byte("unexpected\n"), pair),
		"between": slices.Concat(single, []byte("unexpected\n"), rest),
		"after":   slices.Concat(pair, []byte("trailing data")),
		"bad DER": slices.Concat(bad, rest),
		"bad PEM": bytes.ReplaceAll(pair, []byte("END CERTIFICATE"), []byte("END KEY")),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseChain(input); err == nil {
				t.Fatal("accepted invalid chain")
			}
		})
	}
}

func TestInvalidEndpoint(t *testing.T) {
	c := fixture(t, "", nil)
	if _, err := c.Chain(t.Context(), "../Milan", VCEK); err == nil {
		t.Fatal("accepted unknown product")
	}
	if _, err := c.Chain(t.Context(), Milan, "bad"); err == nil {
		t.Fatal("accepted unknown key")
	}
}

func TestHTTPError(t *testing.T) {
	for _, code := range []int{302, 404, 429, 503} {
		calls := 0
		c := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			calls++
			r := reply(code, []byte("private body"))
			r.Header.Set("Location", "https://example.org")
			r.Header.Set("Retry-After", "63")
			return r, nil
		})}
		_, err := c.Chain(t.Context(), Milan, VCEK)
		var status *HTTPError
		if !errors.As(err, &status) || status.StatusCode != code || status.RetryAfter != "63" {
			t.Fatalf("HTTP %d: %v", code, err)
		}
		if calls != 1 || strings.Contains(err.Error(), "private") {
			t.Fatal("retried or disclosed server response")
		}
	}
}

func TestSizeLimit(t *testing.T) {
	c := fixture(t, "https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain", make([]byte, maxResponse+1))
	if _, err := c.Chain(t.Context(), Genoa, VCEK); err == nil || !strings.Contains(err.Error(), "4 MiB") {
		t.Fatalf("size limit: %v", err)
	}
}

func TestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		cancel()
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	if _, err := c.Chain(ctx, Milan, VCEK); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
