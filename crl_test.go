// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func TestCRL(t *testing.T) {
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
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []Key{VCEK, VLEK} {
		url := "https://kdsintf.amd.com/" + string(key) + "/v1/Genoa/crl"
		list, err := fixture(t, url, der).CRL(t.Context(), Genoa, key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(list.Raw, der) {
			t.Fatal("unexpected CRL")
		}
		if err := list.CheckSignatureFrom(issuer); err != nil {
			t.Fatal(err)
		}
		for _, invalid := range [][]byte{issuer.Raw, append(der, 0)} {
			if _, err := fixture(t, url, invalid).CRL(t.Context(), Genoa, key); err == nil {
				t.Fatal("accepted invalid CRL")
			}
		}
	}
}
