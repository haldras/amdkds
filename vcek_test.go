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
)

func TestVCEK(t *testing.T) {
	cert, _ := testCA(t, "synthetic chip")
	long := bytes.Repeat([]byte{0xab}, 64)
	short := long[:8]
	padded := make([]byte, 64)
	copy(padded, short)
	for _, tc := range []struct {
		product Product
		id      []byte
		query   string
	}{
		{product: Milan, id: long, query: "blSPL=01&snpSPL=03&teeSPL=02&ucodeSPL=255"},
		{product: Genoa, id: long, query: "blSPL=01&snpSPL=03&teeSPL=02&ucodeSPL=255"},
		{product: Turin, id: padded, query: "blSPL=01&fmcSPL=00&snpSPL=03&teeSPL=02&ucodeSPL=255"},
		{product: Venice, id: short, query: "fmcSPL=04&snpSPL=03&teeSPL=02"},
	} {
		t.Run(string(tc.product), func(t *testing.T) {
			req := VCEKRequest{Product: tc.product, ChipID: tc.id, TEE: 2, SNP: 3}
			if tc.product == Venice {
				req.FMC = 4
			} else {
				req.BootLoader = 1
				req.Microcode = 255
			}
			size := 64
			if tc.product == Turin || tc.product == Venice {
				size = 8
			}
			path := string(tc.product) + "/" + strings.Repeat("ab", size) + "?" + tc.query
			url := "https://kdsintf.amd.com/vcek/v1/" + path
			got, err := fixture(t, url, cert.Raw).VCEK(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(cert) {
				t.Fatal("wrong VCEK")
			}
			if _, err := fixture(t, url, []byte("bad DER")).VCEK(t.Context(), req); err == nil {
				t.Fatal("accepted invalid DER")
			}
		})
	}
}

func TestInvalidVCEKRequest(t *testing.T) {
	id := bytes.Repeat([]byte{1}, 64)
	for _, req := range []VCEKRequest{
		{Product: Milan, ChipID: id[:8]},
		{Product: Milan, ChipID: id, FMC: 1},
		{Product: Genoa, ChipID: make([]byte, 64)},
		{Product: Turin, ChipID: id},
		{Product: Venice, ChipID: id[:8], Microcode: 1},
		{Product: "other", ChipID: id},
	} {
		if _, err := fixture(t, "", nil).VCEK(t.Context(), req); err == nil {
			t.Fatalf("accepted invalid request for %s", req.Product)
		}
	}
}

func TestTransportError(t *testing.T) {
	failure := errors.New("network failure")
	c := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, failure })}
	req := VCEKRequest{Product: Turin, ChipID: bytes.Repeat([]byte{0xab}, 8)}
	_, err := c.VCEK(t.Context(), req)
	if !errors.Is(err, failure) || strings.Contains(err.Error(), "abab") {
		t.Fatal("expected redacted transport error with cause")
	}
	var requestErr *url.Error
	if !errors.As(err, &requestErr) || requestErr.Op != "Get" {
		t.Fatal("missing HTTP operation")
	}
	if requestErr.URL != "" {
		t.Fatal("the wrapped HTTP error retained the chip-specific URL")
	}
}
