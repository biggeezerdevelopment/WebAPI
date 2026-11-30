// Package oauth2 gets access tokens with the OAuth2 client-credentials grant,
// authenticating with a client secret or a certificate-signed assertion. It
// keeps tokens in memory only, and its errors never contain a credential, a
// token, a raw response body or a URL.
package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	// refreshMargin is how long before expiry a token is replaced.
	refreshMargin = 2 * time.Minute
	// minLifetime is the lifetime assumed for a missing, non-numeric or very
	// short expires_in.
	minLifetime = 60 * time.Second
	// maxLifetime caps expires_in, so a huge value cannot overflow.
	maxLifetime = 24 * time.Hour
	// maxErrorText bounds each field quoted from a token error reply.
	maxErrorText = 200
	// maxReplyBytes bounds the token reply read into memory.
	maxReplyBytes = 1 << 20

	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// Config is what a Source needs, already resolved from the source config.
// Exactly one of ClientSecret and Certificate is set.
type Config struct {
	TokenURL     string
	ClientID     string
	Scopes       []string
	ClientSecret string
	Certificate  *Certificate
}

// Source fetches and caches one client's access token.
type Source struct {
	cfg    Config
	client *http.Client
	now    func() time.Time

	// fetching is a 1-slot semaphore that serialises fetches. It is a channel
	// rather than a mutex so that a caller waiting for a fetch to finish can
	// also give up when its own context is done.
	fetching chan struct{}
	// arrived counts Token calls that found no usable token. Tests use it to
	// know that every caller has queued before a fetch is allowed to finish.
	arrived atomic.Int32

	// mu guards the fields below. It is never held across I/O, so Invalidate
	// never waits for a fetch.
	mu      sync.Mutex
	token   string
	refresh time.Time
	// fetchSeq counts finished fetches, and fetchErr is the error of the
	// latest one (nil if it succeeded or the caller's own context ended it).
	fetchSeq uint64
	fetchErr error
}

// NewSource returns a Source that requests tokens with a copy of client that
// never follows redirects, so the credential cannot reach another host. A nil
// client means a copy of http.DefaultClient.
func NewSource(cfg Config, client *http.Client) *Source {
	if client == nil {
		client = http.DefaultClient
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Source{cfg: cfg, client: &c, now: time.Now, fetching: make(chan struct{}, 1)}
}

// cached returns the token if it is usable. The caller holds mu.
func (s *Source) cached() (string, bool) {
	if s.token != "" && s.now().Before(s.refresh) {
		return s.token, true
	}
	return "", false
}

// Token returns the cached token, or fetches a new one when none is cached or
// the cached one has reached its refresh point. Callers that arrive during a
// fetch wait for it and share its outcome: its token, or its error, so a
// failing token endpoint is hit once rather than once per waiting caller. A
// caller that arrives after a failed fetch has finished fetches again.
func (s *Source) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	if tok, ok := s.cached(); ok {
		s.mu.Unlock()
		return tok, nil
	}
	seq := s.fetchSeq
	s.mu.Unlock()
	s.arrived.Add(1)

	select {
	case s.fetching <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-s.fetching }()

	s.mu.Lock()
	if tok, ok := s.cached(); ok {
		s.mu.Unlock()
		return tok, nil
	}
	if s.fetchSeq != seq && s.fetchErr != nil {
		err := s.fetchErr
		s.mu.Unlock()
		return "", err
	}
	s.token = ""
	s.mu.Unlock()

	issued := s.now()
	token, lifetime, err := s.fetch(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetchSeq++
	if err != nil {
		// An error caused by this caller's own cancellation says nothing
		// about the endpoint, so waiters with live contexts must not get it.
		s.fetchErr = err
		if ctx.Err() != nil {
			s.fetchErr = nil
		}
		return "", err
	}
	s.fetchErr = nil
	s.token, s.refresh = token, refreshPoint(issued, lifetime)
	return token, nil
}

// Invalidate forgets the cached token if it is token, as after an API
// refused it. A token that was already replaced is left alone, so a late
// refusal cannot discard a newer token.
func (s *Source) Invalidate(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token != "" && s.token == token {
		s.token = ""
	}
}

// refreshPoint is when a token issued at issued and lasting lifetime is
// replaced: refreshMargin before expiry, but never before half its lifetime,
// so a short-lived token is not fetched again on every request.
func refreshPoint(issued time.Time, lifetime time.Duration) time.Time {
	return issued.Add(max(lifetime-refreshMargin, lifetime/2))
}

func (s *Source) fetch(ctx context.Context) (string, time.Duration, error) {
	form := url.Values{
		"grant_type": {"client_credentials"},
		"client_id":  {s.cfg.ClientID},
		"scope":      {strings.Join(s.cfg.Scopes, " ")},
	}
	var assertion string
	if s.cfg.Certificate != nil {
		var err error
		assertion, err = s.cfg.Certificate.assertion(s.cfg.ClientID, s.cfg.TokenURL, s.now())
		if err != nil {
			return "", 0, fmt.Errorf("oauth2 token request failed: %w", err)
		}
		form.Set("client_assertion_type", assertionType)
		form.Set("client_assertion", assertion)
	} else {
		form.Set("client_secret", s.cfg.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, errors.New("oauth2 token request failed: invalid token_url")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", 0, fmt.Errorf("oauth2 token request canceled: %w", ctxErr)
		}
		return "", 0, fmt.Errorf("oauth2 token request failed: %w", withoutURL(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", 0, fmt.Errorf("oauth2 token request canceled: %w", ctxErr)
		}
		return "", 0, errors.New("oauth2 token request failed: error reading the response")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, statusError(resp.StatusCode, body, s.cfg.ClientSecret, assertion)
	}

	var reply struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   any    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return "", 0, errors.New("oauth2 token request failed: response is not valid JSON")
	}
	if reply.AccessToken == "" {
		return "", 0, errors.New("oauth2 token request failed: response has no access_token")
	}
	if !strings.EqualFold(reply.TokenType, "Bearer") {
		return "", 0, errors.New("oauth2 token request failed: response token_type is not Bearer")
	}
	return reply.AccessToken, lifetime(reply.ExpiresIn), nil
}

// lifetime reads expires_in, which servers send as a number or a string.
func lifetime(v any) time.Duration {
	var secs float64
	switch v := v.(type) {
	case float64:
		secs = v
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return minLifetime
		}
		secs = n
	default:
		return minLifetime
	}
	// Written so that NaN also falls back to the minimum.
	if !(secs >= minLifetime.Seconds()) {
		return minLifetime
	}
	if secs > maxLifetime.Seconds() {
		return maxLifetime
	}
	return time.Duration(secs * float64(time.Second))
}

// statusError describes a non-2xx token reply from its error and
// error_description fields only. Any credential in sent is replaced first.
func statusError(code int, body []byte, sent ...string) error {
	var reply struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &reply)
	msg := fmt.Sprintf("oauth2 token request failed: status %d", code)
	for _, field := range []string{reply.Error, reply.Description} {
		if text := cleanText(field, sent); text != "" {
			msg += ": " + text
		}
	}
	return errors.New(msg)
}

// cleanText removes control characters, replaces each sent credential, and
// cuts the text to maxErrorText runes (199 plus an ellipsis). Control
// characters go first, so a credential the server echoes with one inside it is
// still found; credentials are replaced before the cut, so the cut cannot
// leave part of one behind.
func cleanText(s string, sent []string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	for _, v := range sent {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[redacted]")
			// A server may echo the form-encoded value instead.
			if enc := url.QueryEscape(v); enc != v {
				s = strings.ReplaceAll(s, enc, "[redacted]")
			}
		}
	}
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxErrorText {
		s = string(r[:maxErrorText-1]) + "…"
	}
	return s
}

// withoutURL drops the URL that net/http puts in request errors.
func withoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
