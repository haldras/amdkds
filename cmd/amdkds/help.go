// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"strings"
)

func (c command) usage(name string) int {
	_ = writeHelp(c.stderr, name)
	return 2
}

func writeHelp(w io.Writer, name string) error {
	var h help
	if name == "" {
		h.overview()
	} else {
		h.command(name)
	}
	_, err := io.WriteString(w, h.String())
	return err
}

type help struct {
	strings.Builder
}

func (h *help) section(title string) {
	fmt.Fprintf(&h.Builder, "\n%s\n", title)
}

func (h *help) row(width int, key, text string) {
	fmt.Fprintf(&h.Builder, "  %-*s%s\n", width, key, text)
}

func (h *help) products() {
	h.WriteString("\nProducts  Milan, Genoa, Turin, Venice\n")
}

func (h *help) flags(name string) {
	h.section("Flags")
	h.row(13, "-out FILE", "Write PEM to a file instead of stdout")
	if name != "vcek" {
		h.row(13, "-vlek", "Use VLEK for chain and crl (default VCEK)")
	}
	h.row(13, "-h, --help", "Show help")
	if name == "" {
		h.row(13, "--version", "Show version")
	}
}

func (h *help) overview() {
	h.WriteString("amdkds  AMD Key Distribution Service\n")
	h.WriteString("\nUsage  amdkds <command> <product> [flags]\n")
	h.section("Commands")
	h.row(8, "chain", "Fetch the signing and root certificates")
	h.row(8, "crl", "Fetch the certificate revocation list")
	h.row(8, "vcek", "Fetch a certificate for one chip")
	h.products()
	h.flags("")
	h.section("Example")
	h.WriteString("  amdkds chain Milan -out milan.pem\n")
	h.WriteString("\nFor required patch levels, run amdkds vcek -h\n")
}

func (h *help) command(name string) {
	fmt.Fprintf(&h.Builder, "amdkds  %s\n", name)
	if name == "vcek" {
		h.section("Usage")
		h.WriteString("  amdkds vcek <product> <levels> [-out FILE] < chip-id.hex\n")
		h.section("Required VCEK patch levels (decimal)")
		h.row(16, "Milan, Genoa", "-bl -tee -snp -ucode")
		h.row(16, "Turin", "-bl -tee -snp -ucode -fmc")
		h.row(16, "Venice", "-tee -snp -fmc")
		h.WriteString("\nvcek reads a hex chip ID from stdin and sends it to AMD.\n")
	} else {
		fmt.Fprintf(&h.Builder, "\nUsage  amdkds %s <product> [-vlek] [-out FILE]\n", name)
		h.products()
	}
	h.flags(name)
	h.section("Example")
	if name == "vcek" {
		h.WriteString("  amdkds vcek Milan -bl 3 -tee 0 -snp 8 -ucode 115 < chip-id.hex\n")
	} else {
		fmt.Fprintf(&h.Builder, "  amdkds %s Milan -out %s.pem\n", name, name)
	}
	h.WriteString("\nAn abrupt exit can leave a private .amdkds-* file beside the destination.\n")
	h.WriteString("Verify the result before trusting it.\n")
}
