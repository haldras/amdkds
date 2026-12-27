// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func previousFile(t *testing.T) string {
	t.Helper()
	dest := filepath.Join(t.TempDir(), "chain.pem")
	require.NoError(t, os.WriteFile(dest, []byte("previous"), 0o600))
	return dest
}

func checkPreviousFile(t *testing.T, dest string) {
	t.Helper()
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, "previous", string(got))
	entries, err := os.ReadDir(filepath.Dir(dest))
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

func TestRefreshChain(t *testing.T) {
	dest := previousFile(t)
	pair := chainPEM(t)
	var out bytes.Buffer
	c := command{out: &out, stderr: io.Discard}
	c.client.Transport = endpoint(t, "/vcek/v1/Milan/cert_chain", pair)
	code := c.run(t.Context(), []string{"chain", "Milan", "-out", dest})
	require.Zero(t, code)
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, pair, got)
	assert.Empty(t, out.String())
}

func TestSaveChipCertificate(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "chip.pem")
	der := testCert(t)
	c := command{in: strings.NewReader("0102030405060708"), out: io.Discard, stderr: io.Discard}
	c.client.Transport = endpoint(t, "/vcek/v1/Venice/0102030405060708", der)
	args := strings.Fields("vcek Venice -tee 2 -snp 4 -fmc 0 -out")
	require.Zero(t, c.run(t.Context(), append(args, dest)))
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), got)
}

func TestOutputPermissions(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "private.pem")
	require.NoError(t, saveFile(t.Context(), dest, func(io.Writer) error { return nil }))
	info, err := os.Stat(dest)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestUnavailableServiceKeepsFile(t *testing.T) {
	dest := previousFile(t)
	c := command{out: io.Discard, stderr: io.Discard}
	c.client.Transport = stub(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
	})
	require.Equal(t, 1, c.run(t.Context(), []string{"crl", "Milan", "-out", dest}))
	checkPreviousFile(t, dest)
}

func TestIncompleteChainKeepsFile(t *testing.T) {
	dest := previousFile(t)
	c := command{out: io.Discard, stderr: io.Discard}
	single := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCert(t)})
	c.client.Transport = endpoint(t, "/vcek/v1/Milan/cert_chain", single)
	require.Equal(t, 1, c.run(t.Context(), []string{"chain", "Milan", "-out", dest}))
	checkPreviousFile(t, dest)
}

func TestShortWriteKeepsFile(t *testing.T) {
	dest := previousFile(t)
	err := saveFile(t.Context(), dest, func(w io.Writer) error {
		_, err := io.WriteString(w, "partial")
		require.NoError(t, err)
		return io.ErrShortWrite
	})
	require.ErrorIs(t, err, io.ErrShortWrite)
	checkPreviousFile(t, dest)
}

func TestCanceledWriteKeepsFile(t *testing.T) {
	dest := previousFile(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := saveFile(ctx, dest, func(w io.Writer) error {
		_, err := io.WriteString(w, "partial")
		cancel()
		return err
	})
	require.ErrorIs(t, err, context.Canceled)
	checkPreviousFile(t, dest)
}

func TestOutputRejectsSymlink(t *testing.T) {
	target := previousFile(t)
	dest := filepath.Join(filepath.Dir(target), "link")
	require.NoError(t, os.Symlink(target, dest))
	err := saveFile(t.Context(), dest, func(io.Writer) error { return nil })
	require.ErrorContains(t, err, "non-regular file")
	got, err := os.Readlink(dest)
	require.NoError(t, err)
	assert.Equal(t, target, got)
}

func TestOutputRequiresPath(t *testing.T) {
	assert.Equal(t, 2, usageCode(t, "chain Milan -out="))
}

func TestOutputRejectsDuplicatePaths(t *testing.T) {
	assert.Equal(t, 2, usageCode(t, "crl Milan -out first -out second"))
}

func TestOutputDoesNotReplaceMissingLevel(t *testing.T) {
	assert.Equal(t, 2, usageCode(t, "vcek Venice -tee 0 -snp 1 -out chip.pem"))
}
