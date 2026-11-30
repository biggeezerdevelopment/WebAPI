package api

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"webapi/config"
	"webapi/tlsconfig"
)

// oauthServers is a token server that issues tok-1, tok-2, … (or fails with
// tokenStatus) and an API that accepts only the tokens in accept.
type oauthServers struct {
	token, api *httptest.Server
	issued     atomic.Int32
	apiHits    atomic.Int32
}

func newOAuthServers(t *testing.T, tokenStatus int, accept ...string) *oauthServers {
	t.Helper()
	s := &oauthServers{}
	allowed := map[string]bool{}
	for _, a := range accept {
		allowed[a] = true
	}
	s.token = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := s.issued.Add(1)
		if tokenStatus != 0 {
			w.WriteHeader(tokenStatus)
			fmt.Fprint(w, `{"error":"invalid_client"}`)
			return
		}
		fmt.Fprintf(w, `{"access_token":"tok-%d","token_type":"Bearer","expires_in":3600}`, n)
	}))
	s.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.apiHits.Add(1)
		if !allowed[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `[]`)
	}))
	t.Cleanup(s.token.Close)
	t.Cleanup(s.api.Close)
	trustTokenServer(t, s.token)
	return s
}

// trustTokenServer makes the token client trust srv's test certificate, the
// only way tests reach a TLS token server now that token requests ignore the
// source's tls settings.
func trustTokenServer(t *testing.T, srv *httptest.Server) {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	ca := filepath.Join(t.TempDir(), "token-ca.pem")
	if err := os.WriteFile(ca, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	prev := tokenTLSOptions
	tokenTLSOptions = func() tlsconfig.Options { return tlsconfig.Options{CAFile: ca} }
	t.Cleanup(func() { tokenTLSOptions = prev })
}

// source is an oauth2 source for the API.
func (s *oauthServers) source() *config.WebAPI {
	return &config.WebAPI{
		Endpoint: s.api.URL + "/v1/audit",
		Method:   "get",
		Timeout:  5,
		AuthType: config.AuthTypeOAuth2,
		OAuth2: &config.OAuth2{
			TokenURL:     s.token.URL + "/token",
			ClientID:     "client-1",
			Scopes:       []string{"https://graph.microsoft.com/.default"},
			ClientSecret: "s3cr3t-value",
		},
	}
}

func TestSendRequestSendsOAuth2Token(t *testing.T) {
	s := newOAuthServers(t, 0, "tok-1")
	c := newTestClient(t, s.source())
	for i := 0; i < 2; i++ {
		if _, err := c.SendRequest(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := s.issued.Load(); got != 1 {
		t.Fatalf("%d tokens issued, want 1 reused", got)
	}
}

func TestFetchPageSendsOAuth2Token(t *testing.T) {
	s := newOAuthServers(t, 0, "tok-1")
	c := newTestClient(t, s.source())
	page, err := c.FetchPage(context.Background(), s.api.URL+"/v1/audit?page=2")
	if err != nil || page.StatusCode != http.StatusOK {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
}

func TestSendRequestUnauthorizedDropsOAuth2Token(t *testing.T) {
	s := newOAuthServers(t, 0, "tok-2") // tok-1 is refused, as a revoked token would be
	c := newTestClient(t, s.source())
	if _, err := c.SendRequest(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("first request err = %v, want a 401", err)
	}
	if _, err := c.SendRequest(context.Background()); err != nil {
		t.Fatalf("second request: %v", err)
	}
	if got := s.issued.Load(); got != 2 {
		t.Fatalf("%d tokens issued, want 2", got)
	}
}

func TestFetchPageUnauthorizedDropsOAuth2Token(t *testing.T) {
	s := newOAuthServers(t, 0, "tok-2")
	c := newTestClient(t, s.source())
	page, err := c.FetchPage(context.Background(), s.api.URL+"/v1/audit")
	if err != nil || page.StatusCode != http.StatusUnauthorized {
		t.Fatalf("first page = %+v, err = %v", page, err)
	}
	page, err = c.FetchPage(context.Background(), s.api.URL+"/v1/audit")
	if err != nil || page.StatusCode != http.StatusOK {
		t.Fatalf("second page = %+v, err = %v", page, err)
	}
}

func TestOAuth2TokenFailureSendsNoAPIRequest(t *testing.T) {
	s := newOAuthServers(t, http.StatusBadRequest, "tok-1")
	c := newTestClient(t, s.source())
	want := "oauth2 token request failed: status 400: invalid_client"
	if _, err := c.SendRequest(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("SendRequest err = %v", err)
	}
	if _, err := c.FetchPage(context.Background(), s.api.URL+"/v1/audit"); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("FetchPage err = %v", err)
	}
	if got := s.apiHits.Load(); got != 0 {
		t.Fatalf("API was called %d times without a token", got)
	}
}

func TestNewClientReportsBadOAuth2Certificate(t *testing.T) {
	s := newOAuthServers(t, 0)
	cfg := s.source()
	missing := filepath.Join(t.TempDir(), "missing.pem")
	cfg.OAuth2.ClientSecret = ""
	cfg.OAuth2.ClientCertFile = missing
	cfg.OAuth2.ClientKeyFile = missing
	if _, err := NewClient(cfg); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("err = %v, want it to name %s", err, missing)
	}
}

// The source's tls block applies to the API only. A source with skip_verify
// must not make the token request skip verification.
func TestOAuth2TokenRequestIgnoresSourceSkipVerify(t *testing.T) {
	s := newOAuthServers(t, 0, "tok-1")
	// Restore system-roots-only options: the token server's certificate is
	// untrusted again.
	tokenTLSOptions = func() tlsconfig.Options { return tlsconfig.Options{} }
	cfg := s.source()
	cfg.TLS = &tlsconfig.Options{SkipVerify: true}
	c := newTestClient(t, cfg)
	if _, err := c.SendRequest(context.Background()); err == nil || !strings.Contains(err.Error(), "oauth2") {
		t.Fatalf("SendRequest err = %v, want a token failure", err)
	}
	if got := s.issued.Load(); got != 0 {
		t.Fatalf("token server saw %d requests through an unverified connection", got)
	}
	if got := s.apiHits.Load(); got != 0 {
		t.Fatalf("API was called %d times", got)
	}
}
