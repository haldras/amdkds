// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		assert.NotEmpty(t, pair.Signing.Raw)
		assert.NotEmpty(t, pair.Root.Raw)
		assert.Equal(t, 2, bytes.Count(data, []byte("-----BEGIN CERTIFICATE-----")))
	})
}

func FuzzVCEKRequest(f *testing.F) {
	long := bytes.Repeat([]byte{1}, 64)
	short := bytes.Repeat([]byte{2}, 8)
	f.Add("Milan", long, uint8(0))
	f.Add("Genoa", long, uint8(255))
	f.Add("Turin", short, uint8(0))
	f.Add("Venice", short, uint8(255))
	f.Fuzz(func(t *testing.T, product string, id []byte, level uint8) {
		req := VCEKRequest{Product: Product(product), ChipID: id, SNP: level}
		resource, err := req.resource()
		if err != nil {
			return
		}
		raw, query, ok := strings.Cut(resource, "?")
		require.True(t, ok)
		got, err := hex.DecodeString(raw)
		require.NoError(t, err)
		expected := 64
		if req.Product == Turin || req.Product == Venice {
			expected = 8
		}
		require.GreaterOrEqual(t, len(id), expected)
		assert.Equal(t, id[:expected], got)
		q, err := url.ParseQuery(query)
		require.NoError(t, err)
		assert.True(t, q.Has("snpSPL"))
		assert.True(t, q.Has("teeSPL"))
	})
}

func BenchmarkParseChain(b *testing.B) {
	data := testChain(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseChain(data); err != nil {
			require.NoError(b, err)
		}
	}
}
