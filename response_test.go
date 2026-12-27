// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type observedBody struct {
	io.Reader
	reads, closes int
}

func (b *observedBody) Read(buf []byte) (int, error) {
	b.reads++
	return b.Reader.Read(buf)
}

func (b *observedBody) Close() error { b.closes++; return nil }

func (b *observedBody) client(status int, length int64) Client {
	return Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: b, ContentLength: length}, nil
	})}
}

func TestSuccessfulResponseClosesBody(t *testing.T) {
	data := testChain(t)
	body := &observedBody{Reader: bytes.NewReader(data)}
	_, err := body.client(200, int64(len(data))).Chain(t.Context(), Milan, VCEK)
	require.NoError(t, err)
	assert.Equal(t, 1, body.closes)
}

func TestStreamedResponseClosesBody(t *testing.T) {
	body := &observedBody{Reader: bytes.NewReader(testChain(t))}
	_, err := body.client(200, -1).Chain(t.Context(), Milan, VCEK)
	require.NoError(t, err)
	assert.Equal(t, 1, body.closes)
}

func TestRejectedStatusSkipsBody(t *testing.T) {
	body := &observedBody{Reader: http.NoBody}
	_, err := body.client(429, -1).Chain(t.Context(), Milan, VCEK)
	require.Error(t, err)
	assert.Zero(t, body.reads)
	assert.Equal(t, 1, body.closes)
}

func TestOversizedResponseSkipsBody(t *testing.T) {
	body := &observedBody{Reader: http.NoBody}
	_, err := body.client(200, maxResponse+1).Chain(t.Context(), Milan, VCEK)
	require.ErrorIs(t, err, errResponseTooLarge)
	assert.Zero(t, body.reads)
	assert.Equal(t, 1, body.closes)
}

func TestStreamedSizeLimit(t *testing.T) {
	body := &observedBody{Reader: bytes.NewReader(make([]byte, maxResponse+1))}
	_, err := body.client(200, -1).Chain(t.Context(), Genoa, VCEK)
	require.ErrorIs(t, err, errResponseTooLarge)
	assert.Equal(t, 1, body.closes)
}

func TestInterruptedResponse(t *testing.T) {
	data := io.MultiReader(bytes.NewReader(testChain(t)), iotest.ErrReader(io.ErrUnexpectedEOF))
	body := &observedBody{Reader: data}
	chain, err := body.client(200, -1).Chain(t.Context(), Milan, VCEK)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assert.Nil(t, chain)
	assert.Equal(t, 1, body.closes)
}

func TestCanceledBeforeSend(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		require.FailNow(t, "called transport after cancellation")
		return nil, nil
	})}
	_, err := client.Chain(ctx, Milan, VCEK)
	require.ErrorIs(t, err, context.Canceled)
}

type cancelOnRead struct {
	io.Reader
	cancel context.CancelFunc
}

func (r cancelOnRead) Read(p []byte) (int, error) {
	r.cancel()
	return r.Reader.Read(p)
}

func TestCanceledDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	body := &observedBody{Reader: cancelOnRead{Reader: bytes.NewReader(testChain(t)), cancel: cancel}}
	chain, err := body.client(200, -1).Chain(ctx, Milan, VCEK)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, chain)
	assert.Equal(t, 1, body.closes)
}

func TestCanceledBeforeRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	body := &observedBody{Reader: bytes.NewReader(testChain(t))}
	client := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: 200, Body: body}, nil
	})}
	_, err := client.Chain(ctx, Milan, VCEK)
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, body.reads)
	assert.Equal(t, 1, body.closes)
}
