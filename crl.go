// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
)

// CRL downloads a certificate revocation list. The caller must verify its
// signature and freshness before using it.
func (c Client) CRL(ctx context.Context, product Product, key Key) (*x509.RevocationList, error) {
	data, err := c.get(
		ctx,
		product,
		key,
		"crl",
	)
	if err != nil {
		return nil, err
	}
	list, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, fmt.Errorf("amdkds: parse CRL: %w", err)
	}
	if len(list.Raw) != len(data) {
		return nil, errors.New("amdkds: unexpected data after CRL")
	}
	return list, nil
}
