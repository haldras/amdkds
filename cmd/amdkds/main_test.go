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

	"github.com/haldras/amdkds"
)

type stub func(*http.Request) (*http.Response, error)

func (f stub) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{}, {"bogus", "Milan"}, {"chain", "Milan", "extra"}, {"crl", "Milan", "-other"},
		{"vcek", "Turin", "-bl", "0", "-tee", "0", "-snp", "0", "-ucode", "1"},
		{"vcek", "Venice", "-fmc", "1", "-snp", "3", "-tee", "256"},
		{"vcek", "Milan", "-snp", "1", "-snp", "2"},
	} {
		c := command{out: io.Discard, stderr: io.Discard}
		if code := c.run(t.Context(), args); code != 2 {
			t.Fatalf("%v: got exit %d", args, code)
		}
	}
}

func TestPEM(t *testing.T) {
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	cert := s.Certificate()
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	for _, tc := range []struct {
		args   string
		path   string
		body   []byte
		blocks int
	}{
		{args: "chain Milan", path: "/vcek/v1/Milan/cert_chain", body: bytes.Repeat(encoded, 2), blocks: 2},
		{args: "chain Genoa -vlek", path: "/vlek/v1/Genoa/cert_chain", body: bytes.Repeat(encoded, 2), blocks: 2},
		{args: "vcek Turin -bl 1 -tee 2 -snp 3 -ucode 4 -fmc 0", path: "/vcek/v1/Turin/0102030405060708", body: cert.Raw, blocks: 1},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var out, stderr bytes.Buffer
			c := command{in: strings.NewReader("0102030405060708\n"), out: &out, stderr: &stderr}
			c.client.Transport = stub(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != tc.path {
					t.Fatal("wrong endpoint")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(tc.body))}, nil
			})
			if code := c.run(t.Context(), strings.Fields(tc.args)); code != 0 {
				t.Fatal(stderr.String())
			}
			if stderr.Len() != 0 || !bytes.Equal(out.Bytes(), bytes.Repeat(encoded, tc.blocks)) {
				t.Fatal("unexpected output")
			}
		})
	}
}

func TestError(t *testing.T) {
	var out, stderr bytes.Buffer
	c := command{out: &out, stderr: &stderr}
	c.client = amdkds.Client{Transport: stub(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/vlek/v1/Milan/crl" {
			t.Fatal("wrong CRL path")
		}
		return &http.Response{StatusCode: 429, Body: http.NoBody}, nil
	})}
	if code := c.run(t.Context(), []string{"crl", "Milan", "-vlek"}); code != 1 {
		t.Fatal("expected runtime error")
	}
	if out.Len() != 0 || !strings.Contains(stderr.String(), "429") {
		t.Fatal("expected HTTP error on stderr only")
	}
}

func TestReadID(t *testing.T) {
	for _, s := range []string{"not hex", "ab0", strings.Repeat("a", 258)} {
		if _, err := readID(strings.NewReader(s)); err == nil {
			t.Fatal("accepted invalid chip ID")
		}
	}
}
