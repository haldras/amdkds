// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Live checks use public product data only. Signature consistency does
// not establish trust in the downloaded root.
func liveChain(t *testing.T, key Key) *Chain {
	t.Helper()
	if os.Getenv("AMDKDS_LIVE") != "1" {
		t.Skip("set AMDKDS_LIVE=1 to contact AMD")
	}
	chain, err := (Client{}).Chain(t.Context(), Milan, key)
	require.NoError(t, err)
	return chain
}

func TestLiveKDSVCEKChain(t *testing.T) {
	chain := liveChain(t, VCEK)
	assert.NoError(t, chain.Signing.CheckSignatureFrom(chain.Root))
}

func TestLiveKDSVLEKChain(t *testing.T) {
	chain := liveChain(t, VLEK)
	assert.NoError(t, chain.Signing.CheckSignatureFrom(chain.Root))
}

func TestLiveKDSVCEKCRL(t *testing.T) {
	chain := liveChain(t, VCEK)
	list, err := (Client{}).CRL(t.Context(), Milan, VCEK)
	require.NoError(t, err)
	assert.NoError(t, list.CheckSignatureFrom(chain.Root))
}

func TestLiveKDSVLEKCRL(t *testing.T) {
	chain := liveChain(t, VLEK)
	list, err := (Client{}).CRL(t.Context(), Milan, VLEK)
	require.NoError(t, err)
	assert.NoError(t, list.CheckSignatureFrom(chain.Root))
}
