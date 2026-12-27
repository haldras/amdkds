// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

// Command amdkds retrieves certificates and revocation lists from AMD KDS.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"

	"github.com/haldras/amdkds"
)

var version = "devel"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	app := command{client: amdkds.Client{}, in: os.Stdin, out: os.Stdout, stderr: os.Stderr}
	cancelRead := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	code := app.run(ctx, os.Args[1:])
	cancelRead()
	stop()
	os.Exit(code)
}

type command struct {
	client amdkds.Client
	in     io.Reader
	out    io.Writer
	stderr io.Writer
}

func (c command) run(ctx context.Context, args []string) int {
	if len(args) == 1 {
		switch args[0] {
		case "--version":
			_, err := fmt.Fprintln(c.out, version)
			return c.report(err)
		case "-h", "--help", "help":
			return c.report(writeHelp(c.out, ""))
		}
	}
	if len(args) < 2 {
		return c.usage("")
	}
	if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
		switch args[0] {
		case "chain", "crl", "vcek":
			return c.report(writeHelp(c.out, args[0]))
		}
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	product := amdkds.Product(args[1])
	var vlek bool
	var request amdkds.VCEKRequest
	switch args[0] {
	case "chain", "crl":
		fs.BoolVar(
			&vlek,
			"vlek",
			false,
			"select the VLEK hierarchy",
		)
	case "vcek":
		request.Product = product
		if err := patchFlags(fs, &request); err != nil {
			_, _ = fmt.Fprintln(c.stderr, err)
			return 2
		}
	default:
		return c.usage("")
	}
	var path string
	fs.Func("out", "replace FILE with PEM output", func(s string) error {
		if s == "" || path != "" {
			return errors.New("expected one output path")
		}
		path = s
		return nil
	})
	err := fs.Parse(args[2:])
	if errors.Is(err, flag.ErrHelp) {
		return c.report(writeHelp(c.out, args[0]))
	}
	if err != nil || fs.NArg() != 0 {
		return c.usage(args[0])
	}
	emit := func(label string, values ...[]byte) int {
		write := func(w io.Writer) error {
			for _, der := range values {
				if err := pem.Encode(w, &pem.Block{Type: label, Bytes: der}); err != nil {
					return err
				}
			}
			return nil
		}
		if path == "" {
			return c.report(write(c.out))
		}
		return c.report(saveFile(ctx, path, write))
	}
	key := amdkds.VCEK
	if vlek {
		key = amdkds.VLEK
	}
	switch args[0] {
	case "chain":
		pair, err := c.client.Chain(ctx, product, key)
		if err != nil {
			return c.report(err)
		}
		return emit("CERTIFICATE", pair.Signing.Raw, pair.Root.Raw)
	case "crl":
		list, err := c.client.CRL(ctx, product, key)
		if err != nil {
			return c.report(err)
		}
		return emit("X509 CRL", list.Raw)
	default:
		required := 0
		fs.VisitAll(func(f *flag.Flag) {
			if f.Name != "out" || path != "" {
				required++
			}
		})
		if fs.NFlag() != required {
			return c.usage("vcek")
		}
		id, err := readID(c.in)
		if err != nil {
			return c.report(err)
		}
		request.ChipID = id
		cert, err := c.client.VCEK(ctx, request)
		if err != nil {
			return c.report(err)
		}
		return emit("CERTIFICATE", cert.Raw)
	}
}

func (c command) report(err error) int {
	if err == nil {
		return 0
	}
	_, _ = fmt.Fprintln(c.stderr, err)
	return 1
}

func patchFlags(fs *flag.FlagSet, r *amdkds.VCEKRequest) error {
	add := func(name string, level *uint8) {
		fs.Func(name, "decimal patch level", func(value string) error {
			n, err := strconv.ParseUint(value, 10, 8)
			if err != nil {
				return err
			}
			*level = uint8(n)
			return nil
		})
	}
	switch r.Product {
	case amdkds.Turin, amdkds.Venice:
		add("fmc", &r.FMC)
	case amdkds.Milan, amdkds.Genoa:
	default:
		return errors.New("amdkds: unsupported product line")
	}
	if r.Product != amdkds.Venice {
		add("bl", &r.BootLoader)
		add("ucode", &r.Microcode)
	}
	add("snp", &r.SNP)
	add("tee", &r.TEE)
	return nil
}

func readID(in io.Reader) ([]byte, error) {
	const limit = 256
	text, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil {
		return nil, err
	}
	if len(text) > limit {
		return nil, errors.New("amdkds: chip ID input too long")
	}
	id, err := hex.DecodeString(string(bytes.TrimSpace(text)))
	if err != nil {
		return nil, errors.New("amdkds: expected a hexadecimal chip ID on standard input")
	}
	return id, nil
}
