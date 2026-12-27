// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
)

// VCEKRequest identifies a chip and the security patch levels from the
// reported TCB of an SEV-SNP attestation report. Use the KDS product line.
// For Turin and Venice, ChipID can be the 8-byte ID or the full zero-padded
// 64-byte report field. Unused patch levels must be zero.
type VCEKRequest struct {
	Product    Product
	ChipID     []byte
	BootLoader uint8 // Milan, Genoa and Turin
	TEE        uint8
	SNP        uint8
	Microcode  uint8 // Milan, Genoa and Turin
	FMC        uint8 // Turin and Venice
}

// VCEK sends the chip ID and patch levels to AMD and parses the returned
// Versioned Chip Endorsement Key certificate. It does not authenticate the
// certificate or compare its extensions to the request.
func (c Client) VCEK(ctx context.Context, req VCEKRequest) (*x509.Certificate, error) {
	resource, err := req.resource()
	if err != nil {
		return nil, err
	}
	data, err := c.get(
		ctx,
		req.Product,
		VCEK,
		resource,
	)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, fmt.Errorf("amdkds: parse VCEK: %w", err)
	}
	return cert, nil
}

func (r VCEKRequest) resource() (string, error) {
	id := r.ChipID
	switch r.Product {
	case Milan, Genoa:
		if len(id) != 64 {
			return "", errors.New("amdkds: expected a 64-byte chip ID")
		}
		if r.FMC != 0 {
			return "", errors.New("amdkds: Milan and Genoa do not use FMC")
		}
	case Turin, Venice:
		if len(id) == 64 && len(bytes.Trim(id[8:], "\x00")) == 0 {
			id = id[:8]
		}
		if len(id) != 8 {
			return "", errors.New("amdkds: expected an 8-byte chip ID or a zero-padded report field")
		}
		if r.Product == Venice && (r.BootLoader != 0 || r.Microcode != 0) {
			return "", errors.New("amdkds: Venice does not use boot loader or microcode levels")
		}
	default:
		return "", errors.New("amdkds: unsupported product line")
	}
	if len(bytes.Trim(id, "\x00")) == 0 {
		return "", errors.New("amdkds: chip ID is masked")
	}
	q := url.Values{}
	q.Set("teeSPL", fmt.Sprintf("%02d", r.TEE))
	q.Set("snpSPL", fmt.Sprintf("%02d", r.SNP))
	if r.Product != Venice {
		q.Set("blSPL", fmt.Sprintf("%02d", r.BootLoader))
		q.Set("ucodeSPL", fmt.Sprintf("%02d", r.Microcode))
	}
	if r.Product == Turin || r.Product == Venice {
		q.Set("fmcSPL", fmt.Sprintf("%02d", r.FMC))
	}
	return hex.EncodeToString(id) + "?" + q.Encode(), nil
}
