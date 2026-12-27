// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"os"
	"testing"
)

// TestLiveKDS requests product data only. No chip ID or report is sent.
// Signature checks here test consistency, not trust in a downloaded root.
func TestLiveKDS(t *testing.T) {
	if os.Getenv("AMDKDS_LIVE") != "1" {
		t.Skip("set AMDKDS_LIVE=1 to contact AMD")
	}
	var client Client
	for _, key := range []Key{VCEK, VLEK} {
		t.Run(string(key), func(t *testing.T) {
			chain, err := client.Chain(t.Context(), Milan, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := chain.Signing.CheckSignatureFrom(chain.Root); err != nil {
				t.Fatal(err)
			}
			crl, err := client.CRL(t.Context(), Milan, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := crl.CheckSignatureFrom(chain.Root); err != nil {
				t.Fatal(err)
			}
		})
	}
}
