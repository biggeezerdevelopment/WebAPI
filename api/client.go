package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"webapi/config"
	"webapi/oauth2"
	"webapi/tlsconfig"
)

// maxPageBytes bounds one paginated response held in memory.
const maxPageBytes = 64 << 20

type Client struct {
	httpClient *http.Client
	pageClient *http.Client
	config     *config.WebAPI
	apiKey     string
	password   string
	// tokens fetches bearer tokens for auth_type oauth2; nil otherwise.
	tokens *oauth2.Source
}

// tokenTLSOptions are the TLS options of the OAuth2 token request: system
// roots with full verification. Tests replace it to trust an httptest server.
var tokenTLSOptions = func() tlsconfig.Options { return tlsconfig.Options{} }

// NewClient builds a client for a source. Its TLS settings come from the
// source's tls section, or the top-level skip_verify, through tlsconfig, so a
// bad certificate or key file is an error. Errors name files, never contents.
func NewClient(apiConfig *config.WebAPI) (*Client, error) {
	tlsCfg, err := tlsconfig.Build(apiConfig.TLSOptions())
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}

	client := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(apiConfig.Timeout) * time.Second,
	}
	pageClient := &http.Client{
		Transport: tr,
		Timeout:   client.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Credentials resolve once, here. A validated config cannot fail; an
	// unvalidated one sends no credential.
	apiKey, _ := apiConfig.ResolveAPIKey()
	password, _ := apiConfig.ResolveAPIPassword()

	c := &Client{
		httpClient: client,
		pageClient: pageClient,
		config:     apiConfig,
		apiKey:     apiKey,
		password:   password,
	}
	if apiConfig.AuthType == config.AuthTypeOAuth2 {
		oc, err := apiConfig.OAuth2Config()
		if err != nil {
			return nil, err
		}
		// The token request never uses the source's tls settings: they are for
		// the API, and skip_verify or a private CA must not reach the token
		// host that receives the client secret or assertion. It uses the
		// source's timeout; NewSource refuses redirects.
		tokenTLS, err := tlsconfig.Build(tokenTLSOptions())
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		c.tokens = oauth2.NewSource(oc, &http.Client{
			Transport: &http.Transport{TLSClientConfig: tokenTLS},
			Timeout:   client.Timeout,
		})
	}
	return c, nil
}

// SendRequest performs one poll. It stops when ctx is canceled.
func (c *Client) SendRequest(ctx context.Context) ([]byte, error) {
	payload, err := c.config.Body.Payload()
	if err != nil {
		return nil, fmt.Errorf("error encoding body: %v", err)
	}
	// The reader stays a nil interface when there is no payload so that the
	// request carries no body.
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		strings.ToUpper(c.config.Method),
		c.config.Endpoint,
		body,
	)
	if err != nil {
		return nil, fmt.Errorf("error creating request: %w", withoutURL(err))
	}

	// Add headers
	for _, header := range c.config.Headers {
		req.Header.Set(header.Key, header.Value)
	}

	// Add parameters
	if c.config.Params != nil {
		q := req.URL.Query()
		for key, value := range c.config.Params {
			q.Add(key, value)
		}
		req.URL.RawQuery = q.Encode()
	}

	token, err := c.authorize(ctx, req)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, fmt.Errorf("request canceled: %w", context.Canceled)
		}
		return nil, fmt.Errorf("error sending request: %w", withoutURL(err))
	}
	defer resp.Body.Close()
	c.dropRefused(resp.StatusCode, token)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}

// authorize adds the configured credentials to req. For oauth2 it returns
// the bearer token it sent, so a 401 can drop that token.
func (c *Client) authorize(ctx context.Context, req *http.Request) (string, error) {
	switch c.config.AuthType {
	case config.AuthTypeAPIKey:
		if c.apiKey != "" {
			if c.config.APIKeyHeader != "" {
				req.Header.Set(c.config.APIKeyHeader, c.apiKey)
			} else {
				req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", c.apiKey))
			}
		}
	case config.AuthTypeBasic:
		if c.config.APIUsername != "" && c.password != "" {
			req.SetBasicAuth(c.config.APIUsername, c.password)
		}
	case config.AuthTypeOAuth2:
		if c.tokens == nil {
			return "", nil
		}
		token, err := c.tokens.Token(ctx)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return token, nil
	}
	return "", nil
}

// dropRefused forgets an oauth2 token the API answered with 401, so the next
// request fetches a new one. The request itself is not retried.
func (c *Client) dropRefused(status int, token string) {
	if status == http.StatusUnauthorized && c.tokens != nil {
		c.tokens.Invalidate(token)
	}
}

// Page is one HTTP response, returned whatever its status so that callers can
// read pagination and rate-limit headers.
type Page struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// FetchPage GETs an exact URL with the configured headers and credentials.
// Redirects are not followed, so the token cannot be forwarded to another
// host. Returned errors never contain the URL.
func (c *Client) FetchPage(ctx context.Context, pageURL string) (*Page, error) {
	return c.doPage(ctx, http.MethodGet, pageURL, nil)
}

// PostPage POSTs a JSON body to an exact URL, with the same headers,
// credentials, limits and redirect refusal as FetchPage.
func (c *Client) PostPage(ctx context.Context, pageURL string, body []byte) (*Page, error) {
	return c.doPage(ctx, http.MethodPost, pageURL, body)
}

// doPage sends one page request. Errors never include the URL.
func (c *Client) doPage(ctx context.Context, method, pageURL string, body []byte) (*Page, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, pageURL, reader)
	if err != nil {
		return nil, errors.New("error creating page request")
	}
	for _, header := range c.config.Headers {
		req.Header.Set(header.Key, header.Value)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	token, err := c.authorize(ctx, req)
	if err != nil {
		return nil, err
	}

	resp, err := c.pageClient.Do(req)
	if err != nil {
		var netErr net.Error
		switch {
		case errors.Is(err, context.Canceled):
			return nil, fmt.Errorf("page request canceled: %w", context.Canceled)
		case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
			return nil, fmt.Errorf("page request timed out: %w", context.DeadlineExceeded)
		}
		return nil, errors.New("page request failed")
	}
	defer resp.Body.Close()
	c.dropRefused(resp.StatusCode, token)

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil {
		return nil, errors.New("error reading page response")
	}
	if len(respBody) > maxPageBytes {
		return nil, fmt.Errorf("page response exceeds %d bytes", maxPageBytes)
	}
	return &Page{StatusCode: resp.StatusCode, Header: resp.Header, Body: respBody}, nil
}
