// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func helpOutput(t *testing.T, args string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	c := command{out: &out, stderr: &stderr}
	require.Zero(t, c.run(t.Context(), strings.Fields(args)), stderr.String())
	require.Empty(t, stderr.String())
	return out.String()
}

func TestHelpOverview(t *testing.T) {
	out := helpOutput(t, "-h")
	assert.Contains(t, out, "amdkds <command> <product> [flags]")
	assert.Contains(t, out, "Milan, Genoa, Turin, Venice")
	assert.Contains(t, out, "amdkds chain Milan -out milan.pem")
}

func TestHelpPointsToPatchLevels(t *testing.T) {
	out := helpOutput(t, "--help")
	assert.Contains(t, out, "amdkds vcek -h")
	assert.NotContains(t, out, "-ucode")
}

func TestHelpAlias(t *testing.T) {
	assert.Equal(t, helpOutput(t, "-h"), helpOutput(t, "help"))
}

func TestChainHelp(t *testing.T) {
	out := helpOutput(t, "chain -h")
	assert.Contains(t, out, "amdkds chain <product> [-vlek] [-out FILE]")
}

func TestCRLHelp(t *testing.T) {
	out := helpOutput(t, "crl --help")
	assert.Contains(t, out, "amdkds crl <product> [-vlek] [-out FILE]")
}

func TestChipHelp(t *testing.T) {
	out := helpOutput(t, "vcek -h")
	assert.Contains(t, out, "-bl -tee -snp -ucode -fmc")
	assert.Contains(t, out, "< chip-id.hex")
	assert.NotContains(t, out, "-vlek")
}

func TestHelpAfterProduct(t *testing.T) {
	assert.Equal(t, helpOutput(t, "vcek -h"), helpOutput(t, "vcek Milan -h"))
}

func TestUnknownHelpTopic(t *testing.T) {
	assert.Equal(t, 2, usageCode(t, "unknown -h"))
}

func TestMissingPatchLevelsShowChipUsage(t *testing.T) {
	var out, stderr bytes.Buffer
	c := command{out: &out, stderr: &stderr}
	require.Equal(t, 2, c.run(t.Context(), []string{"vcek", "Turin"}))
	assert.Empty(t, out.String())
	assert.Contains(t, stderr.String(), "-fmc")
}

func TestPipedHelpIsPlain(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	assert.NotContains(t, helpOutput(t, "-h"), "\x1b")
}

func TestNoColor(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	assert.Empty(t, terminalColors())
}

func TestPlainTerminal(t *testing.T) {
	t.Setenv("TERM", "dumb")
	t.Setenv("NO_COLOR", "")
	assert.Empty(t, terminalColors())
}

func TestTerminalHelpHighlightsCommands(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	h := help{colors: terminalColors()}
	h.overview()
	assert.Contains(t, h.String(), "\x1b[1;36mchain   \x1b[0m")
}

func TestNarrowOverview(t *testing.T) {
	h := help{narrow: true}
	h.overview()
	assert.NotRegexp(t, "(?m)^.{37}", h.String())
}

func TestNarrowChipHelp(t *testing.T) {
	h := help{narrow: true}
	h.command("vcek")
	assert.NotRegexp(t, "(?m)^.{37}", h.String())
}
