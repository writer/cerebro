// Package vulnfetch performs the outbound requests that vulnerability pull
// profiles make, using the shared Source CDK HTTP safety controls
// (public-address dialing, bounded bodies, and retry).
package vulnfetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/writer/cerebro/internal/sourcehttp"
)

// Options configures one fetcher.
type Options struct {
	SourceID      string
	Timeout       time.Duration
	MaxBodyBytes  int
	AllowLoopback bool
}

// Fetcher issues bounded requests through one pooled client.
type Fetcher struct {
	client       *http.Client
	maxBodyBytes int
}

// StatusError reports a response outside the 2xx range. Endpoint is already
// redacted, so the error never carries query credentials.
type StatusError struct {
	Endpoint   string
	StatusCode int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("fetch %s: unexpected status %d", e.Endpoint, e.StatusCode)
}

// NotFound reports a 404 response.
func (e *StatusError) NotFound() bool { return e.StatusCode == http.StatusNotFound }

// Gone reports a 410 response.
func (e *StatusError) Gone() bool { return e.StatusCode == http.StatusGone }

// Conflict reports a 409 response.
func (e *StatusError) Conflict() bool { return e.StatusCode == http.StatusConflict }

// New builds a fetcher.
func New(options Options) *Fetcher {
	return &Fetcher{
		client: sourcehttp.NewClient(sourcehttp.ClientOptions{
			SourceID:      options.SourceID,
			Timeout:       options.Timeout,
			AllowLoopback: options.AllowLoopback,
		}),
		maxBodyBytes: options.MaxBodyBytes,
	}
}

// Get fetches endpoint, sending header: value when value is set, and returns
// the body and content type of a 2xx response.
func (f *Fetcher) Get(ctx context.Context, endpoint string, header string, value string) ([]byte, string, error) {
	return f.do(ctx, http.MethodGet, endpoint, nil, header, value)
}

// PostJSON sends body as a JSON request to endpoint, sending header: value
// when value is set, and returns the body and content type of a 2xx response.
func (f *Fetcher) PostJSON(ctx context.Context, endpoint string, body []byte, header string, value string) ([]byte, string, error) {
	return f.do(ctx, http.MethodPost, endpoint, body, header, value)
}

func (f *Fetcher) do(ctx context.Context, method string, endpoint string, body []byte, header string, value string) ([]byte, string, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, "", fmt.Errorf("build request for %s: invalid endpoint", redactedEndpoint(endpoint))
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if value != "" {
		request.Header.Set(header, value)
	}
	response, err := sourcehttp.DoWithRetry(ctx, f.client, request, sourcehttp.RetryOptions{MaxBodyBytes: f.maxBodyBytes})
	if err != nil {
		// *url.Error prints the full request URL, query included.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, "", fmt.Errorf("fetch %s: %w", redactedEndpoint(endpoint), err)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, "", &StatusError{Endpoint: redactedEndpoint(endpoint), StatusCode: response.StatusCode}
	}
	return response.Body, response.Header.Get("Content-Type"), nil
}

// redactedEndpoint drops the query and user info, which can carry tokens.
func redactedEndpoint(endpoint string) string {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "endpoint"
	}
	parsed.RawQuery, parsed.User = "", nil
	return parsed.String()
}
