// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func (c command) usage(name string) int {
	_ = writeHelp(c.stderr, name)
	return 2
}

func writeHelp(w io.Writer, name string) error {
	var h help
	if f, ok := w.(*os.File); ok {
		if width, _, err := term.GetSize(int(f.Fd())); err == nil {
			// Leave a column free to avoid wrapping at the right edge.
			h.narrow = width > 0 && (width < 57 || (name != "" && width < 74))
			h.colors = terminalColors()
		}
	}
	if name == "" {
		h.overview()
	} else {
		h.command(name)
	}
	_, err := io.WriteString(w, h.String())
	return err
}

type colors struct {
	badge, label, key, reset string
}

func terminalColors() colors {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return colors{}
	}
	// Let the terminal palette supply the contrast on both light and dark themes.
	return colors{badge: "\x1b[1;7m", label: "\x1b[90m", key: "\x1b[1;36m", reset: "\x1b[0m"}
}

type help struct {
	strings.Builder
	colors
	narrow bool
}

func (h *help) fit(full, short string) string {
	if h.narrow {
		return short
	}
	return full
}

func (h *help) title(text string) {
	title := "amdkds"
	if h.badge != "" {
		title = h.badge + " amdkds " + h.reset
	}
	h.WriteString(title + "  " + h.label + text + h.reset + "\n")
}

func (h *help) section(title string) {
	h.WriteString("\n" + h.label + title + h.reset + "\n")
}

func (h *help) field(label, value string) {
	h.WriteString("\n" + h.label + label + h.reset + h.fit("  ", "\n") + value + "\n")
}

func (h *help) row(width int, key, text string) {
	fmt.Fprintf(&h.Builder, "  %s%-*s%s%s\n", h.key, width, key, h.reset, text)
}

func (h *help) products() {
	h.field("Products", "Milan, Genoa, Turin, Venice")
}

func (h *help) flags(name string) {
	h.section("Flags")
	h.row(13, "-out FILE", h.fit("Write PEM to a file instead of stdout", "Save PEM to a file"))
	if name != "vcek" {
		h.row(13, "-vlek", h.fit("Use VLEK for chain and crl (default VCEK)", "VLEK for chain, crl"))
	}
	h.row(13, "-h, --help", "Show help")
	if name == "" {
		h.row(13, "--version", "Show version")
	}
}

func (h *help) overview() {
	h.title(h.fit("AMD Key Distribution Service", "AMD KDS client"))
	h.field("Usage", "amdkds <command> <product> [flags]")
	h.section("Commands")
	h.row(8, "chain", h.fit("Fetch the signing and root certificates", "Signing and root certs"))
	h.row(8, "crl", h.fit("Fetch the certificate revocation list", "Revocation list"))
	h.row(8, "vcek", h.fit("Fetch a certificate for one chip", "Chip certificate"))
	h.products()
	h.flags("")
	h.section("Example")
	h.WriteString("  amdkds chain Milan -out milan.pem\n")
	h.WriteString("\n" + h.label + h.fit("For required patch levels, run ", "Patch levels   ") + h.reset)
	h.WriteString(h.key + "amdkds vcek -h" + h.reset + "\n")
}

func (h *help) patchLevels() {
	h.section(h.fit("Required VCEK patch levels (decimal)", "VCEK patch levels (decimal)"))
	levels := func(products, flags string) {
		if h.narrow {
			h.WriteString("  " + h.key + products + h.reset + "\n    " + flags + "\n")
			return
		}
		h.row(16, products, flags)
	}
	levels("Milan, Genoa", "-bl -tee -snp -ucode")
	levels("Turin", "-bl -tee -snp -ucode -fmc")
	levels("Venice", "-tee -snp -fmc")
	h.WriteString(h.fit("\nvcek reads a hex chip ID from stdin and sends it to AMD.\n",
		"\nPass the hex chip ID on stdin.\nAMD receives it in the request.\n"))
}

func (h *help) command(name string) {
	h.title(name)
	if name == "vcek" {
		h.section("Usage")
		h.WriteString("  amdkds vcek <product> <levels>" + h.fit(" ", "\n    ") + "[-out FILE] < chip-id.hex\n")
		h.patchLevels()
	} else {
		h.field("Usage", "amdkds "+name+" <product>"+h.fit(" ", "\n  ")+"[-vlek] [-out FILE]")
		h.products()
	}
	h.flags(name)
	h.section("Example")
	if name == "vcek" {
		h.WriteString(h.fit("  amdkds vcek Milan -bl 3 -tee 0 -snp 8 -ucode 115 \\\n    < chip-id.hex\n",
			"  amdkds vcek Milan \\\n    -bl 3 -tee 0 -snp 8 \\\n    -ucode 115 < chip-id.hex\n"))
	} else {
		fmt.Fprintf(&h.Builder, "  amdkds %s Milan -out %s.pem\n", name, name)
	}
	h.WriteString("\nAn abrupt exit can leave a private" + h.fit(" ", "\n") + ".amdkds-* file beside the output.\n")
	h.WriteString("Verify the result before use.\n")
}
