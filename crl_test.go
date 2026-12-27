// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testCRL(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()
	issuer, signer := testCA(t, "test root")
	template := &x509.RevocationList{
		Number:     big.NewInt(7),
		ThisUpdate: time.Unix(100, 0),
		NextUpdate: time.Unix(200, 0),
	}
	der, err := x509.CreateRevocationList(
		rand.Reader,
		template,
		issuer,
		signer,
	)
	require.NoError(t, err)
	return der, issuer
}

func TestVCEKCRL(t *testing.T) {
	der, issuer := testCRL(t)
	c := fixture(t, "https://kdsintf.amd.com/vcek/v1/Genoa/crl", der)
	list, err := c.CRL(t.Context(), Genoa, VCEK)
	require.NoError(t, err)
	assert.Equal(t, der, list.Raw)
	assert.NoError(t, list.CheckSignatureFrom(issuer))
}

func TestVLEKCRL(t *testing.T) {
	der, issuer := testCRL(t)
	c := fixture(t, "https://kdsintf.amd.com/vlek/v1/Genoa/crl", der)
	list, err := c.CRL(t.Context(), Genoa, VLEK)
	require.NoError(t, err)
	assert.Equal(t, der, list.Raw)
	assert.NoError(t, list.CheckSignatureFrom(issuer))
}

func TestCRLRejectsCertificate(t *testing.T) {
	issuer, _ := testCA(t, "test root")
	c := fixture(t, "https://kdsintf.amd.com/vcek/v1/Genoa/crl", issuer.Raw)
	_, err := c.CRL(t.Context(), Genoa, VCEK)
	assert.Error(t, err)
}

func TestCRLRejectsTrailingData(t *testing.T) {
	der, _ := testCRL(t)
	c := fixture(t, "https://kdsintf.amd.com/vlek/v1/Genoa/crl", append(der, 0))
	_, err := c.CRL(t.Context(), Genoa, VLEK)
	assert.ErrorContains(t, err, "unexpected data")
}
