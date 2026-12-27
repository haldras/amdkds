// Copyright Haldra 2026
// SPDX-License-Identifier: Apache-2.0

package amdkds

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Product is the product line used in AMD KDS URLs.
type Product string

const (
	Milan  Product = "Milan"
	Genoa  Product = "Genoa"
	Turin  Product = "Turin"
	Venice Product = "Venice"
)

// Key identifies the endorsement key whose issuer or revocation list to fetch.
type Key string

const (
	VCEK Key = "vcek"
	VLEK Key = "vlek"
)

// Client retrieves public AMD KDS data. The zero value is ready to use.
// A client can be shared by goroutines. Do not change it during use.
type Client struct {
	// Transport defaults to http.DefaultTransport. It sees the full request,
	// including the hardware identifier on chip-specific requests.
	Transport http.RoundTripper
}

// HTTPError records an unsuccessful KDS response without including the URL,
// chip ID or response body. RetryAfter is the raw Retry-After header.
type HTTPError struct {
	StatusCode int
	RetryAfter string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("amdkds: HTTP %d %s", e.StatusCode, http.StatusText(e.StatusCode))
}

const maxResponse = 4 << 20

var errResponseTooLarge = errors.New("amdkds: response exceeds 4 MiB")

func (c Client) get(ctx context.Context, product Product, key Key, resource string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch product {
	case Milan, Genoa, Turin, Venice:
	default:
		return nil, errors.New("amdkds: unsupported product line")
	}
	if key != VCEK && key != VLEK {
		return nil, errors.New("amdkds: expected vcek or vlek")
	}
	endpoint := "https://kdsintf.amd.com/" + string(key) + "/v1/" + string(product) + "/" + resource
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		endpoint,
		nil,
	)
	if err != nil {
		return nil, errors.New("amdkds: cannot construct request")
	}
	client := http.Client{
		Transport:     c.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, requestError(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPError{StatusCode: resp.StatusCode, RetryAfter: resp.Header.Get("Retry-After")}
	}
	if resp.ContentLength > maxResponse {
		return nil, errResponseTooLarge
	}
	// Keep the read limit for streamed and transparently decompressed bodies.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, requestError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(data) > maxResponse {
		return nil, errResponseTooLarge
	}
	return data, nil
}

// The default HTTP error includes the complete URL. Keep the underlying
// error available to errors.Is and errors.As without logging the chip ID.
type transportError struct{ cause error }

func (e *transportError) Error() string { return "amdkds: request failed" }
func (e *transportError) Unwrap() error { return e.cause }

func requestError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Client.Do wraps transport failures in a url.Error. Omit the URL
	// even when callers inspect the wrapped error with errors.As.
	if e, ok := err.(*url.Error); ok {
		err = &url.Error{Op: e.Op, Err: e.Err}
	}
	return &transportError{cause: err}
}
