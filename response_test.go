// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
)

func TestCanceledBeforeSend(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("called transport after cancellation")
		return nil, nil
	})}
	if _, err := client.Chain(ctx, Milan, VCEK); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

type observedBody struct {
	io.Reader
	reads  int
	closes int
}

func (b *observedBody) Read(buf []byte) (int, error) {
	b.reads++
	return b.Reader.Read(buf)
}

func (b *observedBody) Close() error {
	b.closes++
	return nil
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
	client := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}
	chain, err := client.Chain(ctx, Milan, VCEK)
	if chain != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if body.closes != 1 {
		t.Errorf("closed body %d times", body.closes)
	}
}

func TestCanceledBeforeRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	body := &observedBody{Reader: bytes.NewReader(testChain(t))}
	client := Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}
	chain, err := client.Chain(ctx, Milan, VCEK)
	if chain != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if body.reads != 0 || body.closes != 1 {
		t.Fatalf("unexpected reads %d, closes %d", body.reads, body.closes)
	}
}
