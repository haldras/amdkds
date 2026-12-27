// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

func FuzzChain(f *testing.F) {
	f.Add(testChain(f))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		pair, err := parseChain(data)
		if err != nil {
			return
		}
		if len(pair.Signing.Raw) == 0 || len(pair.Root.Raw) == 0 {
			t.Fatal("empty certificate")
		}
		if bytes.Count(data, []byte("-----BEGIN CERTIFICATE-----")) != 2 {
			t.Fatal("unexpected certificate count")
		}
	})
}

func FuzzVCEKRequest(f *testing.F) {
	for _, p := range []Product{Milan, Genoa, Turin, Venice} {
		f.Add(string(p), bytes.Repeat([]byte{1}, 64), uint8(0))
		f.Add(string(p), bytes.Repeat([]byte{2}, 8), uint8(255))
	}
	f.Fuzz(func(t *testing.T, product string, id []byte, level uint8) {
		req := VCEKRequest{Product: Product(product), ChipID: id, SNP: level}
		resource, err := req.resource()
		if err != nil {
			return
		}
		raw, query, ok := strings.Cut(resource, "?")
		if !ok {
			t.Fatal("missing query")
		}
		got, err := hex.DecodeString(raw)
		if err != nil {
			t.Fatal(err)
		}
		expected := 64
		if req.Product == Turin || req.Product == Venice {
			expected = 8
		}
		if len(got) != expected || !bytes.Equal(got, id[:expected]) {
			t.Fatal("incorrect hardware identifier")
		}
		q, err := url.ParseQuery(query)
		if err != nil || !q.Has("snpSPL") || !q.Has("teeSPL") {
			t.Fatal("invalid patch levels")
		}
	})
}

func BenchmarkParseChain(b *testing.B) {
	data := testChain(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseChain(data); err != nil {
			b.Fatal(err)
		}
	}
}
