// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// Chain contains the signing certificate (ASK or ASVK) and AMD root (ARK)
// in KDS order. The caller must establish trust in the root independently.
type Chain struct {
	Signing *x509.Certificate
	Root    *x509.Certificate
}

// Chain downloads the two issuer certificates for key on product.
// It parses the certificates without validating their signatures or trust.
func (c Client) Chain(ctx context.Context, product Product, key Key) (*Chain, error) {
	data, err := c.get(
		ctx,
		product,
		key,
		"cert_chain",
	)
	if err != nil {
		return nil, err
	}
	return parseChain(data)
}

func parseChain(data []byte) (*Chain, error) {
	// pem.Decode skips leading garbage and malformed blocks. Require precisely
	// two certificates and only whitespace around or between them.
	if bytes.Count(data, []byte("-----BEGIN ")) != 2 {
		return nil, errors.New("amdkds: expected two PEM certificates")
	}
	var certs [2]*x509.Certificate
	for i := range certs {
		data = bytes.TrimSpace(data)
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("amdkds: expected PEM certificate")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("amdkds: malformed PEM certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("amdkds: parse chain: %w", err)
		}
		certs[i] = cert
		data = rest
	}
	if len(bytes.TrimSpace(data)) != 0 {
		return nil, errors.New("amdkds: unexpected data after chain")
	}
	return &Chain{Signing: certs[0], Root: certs[1]}, nil
}
