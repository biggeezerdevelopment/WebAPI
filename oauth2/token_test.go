package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"webapi/internal/testcerts"
)

type replyFunc func(w http.ResponseWriter, r *http.Request, n int32)

// tokenServer is a TLS token endpoint that counts requests and answers each
// with reply, passing the 1-based request number.
type tokenServer struct {
	*httptest.Server
	fetches atomic.Int32
}

func newTokenServer(t *testing.T, reply replyFunc) *tokenServer {
	t.Helper()
	ts := &tokenServer{}
	ts.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply(w, r, ts.fetches.Add(1))
	}))
	t.Cleanup(ts.Close)
	return ts
}

// bearer answers with token tok-<n>. expiresIn is the raw JSON value of
// expires_in, or "" to leave it out.
func bearer(expiresIn string) replyFunc {
	return func(w http.ResponseWriter, _ *http.Request, n int32) {
		w.Header().Set("Content-Type", "application/json")
		body := fmt.Sprintf(`{"access_token":"tok-%d","token_type":"Bearer"`, n)
		if expiresIn != "" {
			body += `,"expires_in":` + expiresIn
		}
		fmt.Fprint(w, body+"}")
	}
}

func secretSource(ts *tokenServer) *Source {
	return NewSource(Config{
		TokenURL:     ts.URL + "/token",
		ClientID:     "client-1",
		Scopes:       []string{"scope-a", "scope-b"},
		ClientSecret: "s3cr3t-value",
	}, ts.Client())
}

func mustToken(t *testing.T, s *Source, want string) {
	t.Helper()
	got, err := s.Token(context.Background())
	if err != nil || got != want {
		t.Fatalf("Token() = %q, %v; want %q", got, err, want)
	}
}

func TestSecretTokenRequest(t *testing.T) {
	type request struct {
		method, contentType string
		form                url.Values
	}
	got := make(chan request, 1)
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		_ = r.ParseForm()
		got <- request{r.Method, r.Header.Get("Content-Type"), r.PostForm}
		bearer("3600")(w, r, n)
	})
	mustToken(t, secretSource(ts), "tok-1")
	req := <-got
	want := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"client-1"},
		"scope":         {"scope-a scope-b"},
		"client_secret": {"s3cr3t-value"},
	}
	if req.method != http.MethodPost || req.contentType != "application/x-www-form-urlencoded" {
		t.Fatalf("method %s, content type %q", req.method, req.contentType)
	}
	if !reflect.DeepEqual(req.form, want) {
		t.Fatalf("form = %v, want %v", req.form, want)
	}
}

func TestCertificateTokenRequest(t *testing.T) {
	pair := testcerts.NewRSA(t, 2048, false)
	got := make(chan url.Values, 1)
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		_ = r.ParseForm()
		got <- r.PostForm
		bearer("3600")(w, r, n)
	})
	s := NewSource(Config{
		TokenURL:    ts.URL + "/token",
		ClientID:    "client-1",
		Scopes:      []string{"scope-a"},
		Certificate: mustLoad(t, pair),
	}, ts.Client())
	mustToken(t, s, "tok-1")
	form := <-got
	if len(form) != 5 || form.Get("grant_type") != "client_credentials" || form.Get("client_id") != "client-1" ||
		form.Get("scope") != "scope-a" ||
		form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("form = %v", form)
	}
	if _, ok := form["client_secret"]; ok {
		t.Fatal("certificate request sent client_secret")
	}
	_, claims := decodeJWT(t, form.Get("client_assertion"), &pair.Key.PublicKey)
	if claims["aud"] != ts.URL+"/token" {
		t.Fatalf("aud = %v", claims["aud"])
	}
}

func TestTokenTypeIsCaseInsensitive(t *testing.T) {
	ts := newTokenServer(t, func(w http.ResponseWriter, _ *http.Request, _ int32) {
		fmt.Fprint(w, `{"access_token":"tok-lower","token_type":"bearer","expires_in":3600}`)
	})
	mustToken(t, secretSource(ts), "tok-lower")
}

func TestTokenIsCachedUntilRefreshPoint(t *testing.T) {
	ts := newTokenServer(t, bearer("3600"))
	s := secretSource(ts)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	mustToken(t, s, "tok-1")
	mustToken(t, s, "tok-1")
	now = now.Add(58*time.Minute - time.Second)
	mustToken(t, s, "tok-1")
	now = now.Add(time.Second)
	mustToken(t, s, "tok-2")
}

func TestRefreshPointForLifetimes(t *testing.T) {
	cases := []struct {
		name, expiresIn string
		refresh         time.Duration
	}{
		{"hour", "3600", 58 * time.Minute},
		{"hour as string", `"3600"`, 58 * time.Minute},
		{"short", "100", 50 * time.Second},
		{"below minimum", "5", 30 * time.Second},
		{"missing", "", 30 * time.Second},
		{"not a number", `"soon"`, 30 * time.Second},
		{"huge", "999999999", 24*time.Hour - 2*time.Minute},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ts := newTokenServer(t, bearer(c.expiresIn))
			s := secretSource(ts)
			start := time.Unix(1_800_000_000, 0)
			now := start
			s.now = func() time.Time { return now }
			mustToken(t, s, "tok-1")
			now = start.Add(c.refresh - time.Second)
			mustToken(t, s, "tok-1")
			now = start.Add(c.refresh)
			mustToken(t, s, "tok-2")
		})
	}
}

func TestConcurrentCallersShareOneFetch(t *testing.T) {
	release := make(chan struct{})
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		<-release
		bearer("3600")(w, r, n)
	})
	s := secretSource(ts)
	tokens := make([]string, 10)
	errs := make([]error, 10)
	var wg sync.WaitGroup
	for i := range tokens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tokens[i], errs[i] = s.Token(context.Background())
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if got := ts.fetches.Load(); got != 1 {
		t.Fatalf("%d fetches, want 1", got)
	}
	for i := range tokens {
		if errs[i] != nil || tokens[i] != "tok-1" {
			t.Fatalf("caller %d got %q, %v", i, tokens[i], errs[i])
		}
	}
}

func TestInvalidateClearsOnlyMatchingToken(t *testing.T) {
	ts := newTokenServer(t, bearer("3600"))
	s := secretSource(ts)
	mustToken(t, s, "tok-1")
	s.Invalidate("stale-token")
	mustToken(t, s, "tok-1")
	s.Invalidate("tok-1")
	mustToken(t, s, "tok-2")
}

func TestFailedFetchKeepsNoToken(t *testing.T) {
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		bearer("3600")(w, r, n)
	})
	s := secretSource(ts)
	if _, err := s.Token(context.Background()); err == nil {
		t.Fatal("first Token succeeded")
	}
	mustToken(t, s, "tok-2")
}

func TestTokenReplyRejected(t *testing.T) {
	cases := []struct {
		name  string
		reply replyFunc
		want  string
	}{
		{"error status", func(w http.ResponseWriter, _ *http.Request, _ int32) {
			w.WriteHeader(http.StatusInternalServerError)
		}, "oauth2 token request failed: status 500"},
		{"bad JSON", func(w http.ResponseWriter, _ *http.Request, _ int32) {
			fmt.Fprint(w, "not json")
		}, "response is not valid JSON"},
		{"no token", func(w http.ResponseWriter, _ *http.Request, _ int32) {
			fmt.Fprint(w, `{"token_type":"Bearer"}`)
		}, "response has no access_token"},
		{"wrong type", func(w http.ResponseWriter, _ *http.Request, _ int32) {
			fmt.Fprint(w, `{"access_token":"t","token_type":"mac"}`)
		}, "response token_type is not Bearer"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := secretSource(newTokenServer(t, c.reply)).Token(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestTokenRequestDoesNotFollowRedirects(t *testing.T) {
	other := newTokenServer(t, bearer("3600"))
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		http.Redirect(w, r, other.URL+"/token", http.StatusTemporaryRedirect)
	})
	_, err := secretSource(ts).Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "status 307") {
		t.Fatalf("err = %v, want a 307 failure", err)
	}
	if other.fetches.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
}

func TestTokenErrorTextIsCleanedAndCut(t *testing.T) {
	ts := newTokenServer(t, func(w http.ResponseWriter, _ *http.Request, _ int32) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"error":"invalid_client","error_description":"AADSTS7000215:\nInvalid %s"}`, strings.Repeat("x", 300))
	})
	_, err := secretSource(ts).Token(context.Background())
	if err == nil {
		t.Fatal("Token succeeded")
	}
	msg := err.Error()
	prefix := "oauth2 token request failed: status 401: invalid_client: AADSTS7000215:Invalid x"
	if !strings.HasPrefix(msg, prefix) || strings.ContainsAny(msg, "\n\r") {
		t.Fatalf("err = %q", msg)
	}
	desc := msg[strings.Index(msg, "invalid_client: ")+len("invalid_client: "):]
	if got := len([]rune(desc)); got != maxErrorText || !strings.HasSuffix(desc, "…") {
		t.Fatalf("description %q has %d runes, want %d ending in an ellipsis", desc, got, maxErrorText)
	}
}

func TestTokenErrorsNeverLeakCredentials(t *testing.T) {
	const marker = "RAW-BODY-MARKER"
	echo := func(status int) replyFunc {
		return func(w http.ResponseWriter, r *http.Request, _ int32) {
			_ = r.ParseForm()
			w.WriteHeader(status)
			desc := "secret=" + r.PostForm.Get("client_secret") + " assertion=" + r.PostForm.Get("client_assertion")
			fmt.Fprintf(w, `{"error":"invalid_client","error_description":%q,"access_token":"leaked-token","extra":%q}`, desc, marker)
		}
	}
	replies := map[string]replyFunc{
		"400 echo": echo(http.StatusBadRequest),
		"401 echo": echo(http.StatusUnauthorized),
		"bad JSON": func(w http.ResponseWriter, _ *http.Request, _ int32) {
			fmt.Fprint(w, "not json "+marker+" leaked-token")
		},
		"wrong type": func(w http.ResponseWriter, _ *http.Request, _ int32) {
			fmt.Fprintf(w, `{"access_token":"leaked-token","token_type":%q}`, marker)
		},
	}
	cert := mustLoad(t, testcerts.NewRSA(t, 2048, false))
	for name, reply := range replies {
		for _, cred := range []string{"secret", "certificate"} {
			t.Run(name+"/"+cred, func(t *testing.T) {
				ts := newTokenServer(t, reply)
				cfg := Config{TokenURL: ts.URL + "/token", ClientID: "client-1", Scopes: []string{"s"}}
				if cred == "secret" {
					cfg.ClientSecret = "s3cr3t-value"
				} else {
					cfg.Certificate = cert
				}
				_, err := NewSource(cfg, ts.Client()).Token(context.Background())
				if err == nil {
					t.Fatal("Token succeeded")
				}
				msg := err.Error()
				// "eyJ" starts every base64url JWT header, so it marks any part of an assertion.
				for _, leak := range []string{"s3cr3t-value", "leaked-token", marker, "eyJ", ts.URL} {
					if strings.Contains(msg, leak) {
						t.Fatalf("err %q contains %q", msg, leak)
					}
				}
			})
		}
	}
}

func TestTokenStopsWhenContextCanceled(t *testing.T) {
	ts := newTokenServer(t, bearer("3600"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := secretSource(ts).Token(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if err != nil && strings.Contains(err.Error(), ts.URL) {
		t.Fatalf("err %q contains the URL", err)
	}
}

// TestTokenErrorsRedactAcrossControlCharacters checks that a credential split
// by a control character in the reply is still redacted.
func TestTokenErrorsRedactAcrossControlCharacters(t *testing.T) {
	split := func(v string) string {
		if len(v) < 5 {
			return v
		}
		return v[:5] + "\x00\n" + v[5:]
	}
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		_ = r.ParseForm()
		desc := split(r.PostForm.Get("client_secret")) + " " + split(r.PostForm.Get("client_assertion"))
		body, _ := json.Marshal(map[string]string{"error": "invalid_client", "error_description": desc})
		w.WriteHeader(http.StatusUnauthorized)
		w.Write(body)
	})
	cert := mustLoad(t, testcerts.NewRSA(t, 2048, false))
	for _, cred := range []string{"secret", "certificate"} {
		cfg := Config{TokenURL: ts.URL + "/token", ClientID: "client-1", Scopes: []string{"s"}}
		if cred == "secret" {
			cfg.ClientSecret = "s3cr3t-value"
		} else {
			cfg.Certificate = cert
		}
		_, err := NewSource(cfg, ts.Client()).Token(context.Background())
		if err == nil {
			t.Fatalf("%s: Token succeeded", cred)
		}
		for _, leak := range []string{"s3cr3", "t-value", "eyJ"} {
			if strings.Contains(err.Error(), leak) {
				t.Fatalf("%s: err %q contains %q", cred, err, leak)
			}
		}
	}
}

func TestTokenWaiterStopsWhenContextCanceled(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		close(started)
		<-release
		bearer("3600")(w, r, n)
	})
	s := secretSource(ts)
	first := make(chan error, 1)
	go func() { _, err := s.Token(context.Background()); first <- err }()
	<-started

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { _, err := s.Token(ctx); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a waiting caller ignored its canceled context")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first caller: %v", err)
	}
}

func TestWaitersShareAFailedFetch(t *testing.T) {
	const callers = 8
	release := make(chan struct{})
	ts := newTokenServer(t, func(w http.ResponseWriter, _ *http.Request, _ int32) {
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	})
	s := secretSource(ts)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = s.Token(context.Background())
		}()
	}
	// Every caller has noted the fetch count before the fetch may fail.
	for deadline := time.Now().Add(5 * time.Second); s.arrived.Load() < callers; {
		if time.Now().After(deadline) {
			t.Fatal("callers did not all arrive")
		}
		runtime.Gosched()
	}
	close(release)
	wg.Wait()
	if got := ts.fetches.Load(); got != 1 {
		t.Fatalf("%d fetches, want 1", got)
	}
	for i, err := range errs {
		if err == nil || !strings.Contains(err.Error(), "status 500") {
			t.Fatalf("caller %d err = %v", i, err)
		}
	}
	// The failure is not cached: a later call fetches again.
	if _, err := s.Token(context.Background()); err == nil {
		t.Fatal("Token succeeded against a failing server")
	}
	if got := ts.fetches.Load(); got != 2 {
		t.Fatalf("%d fetches after a later call, want 2", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTokenStopsWhenContextCanceledDuringBodyRead(t *testing.T) {
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte("{"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	// Cancel once the headers have arrived, so the cancellation hits the body read.
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := ts.Client().Transport.RoundTrip(r)
		cancel()
		return resp, err
	})}
	s := NewSource(Config{TokenURL: ts.URL + "/token", ClientSecret: "s3cr3t-value"}, client)
	_, err := s.Token(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestNewSourceAcceptsNilClient(t *testing.T) {
	s := NewSource(Config{TokenURL: "https://example.invalid/token", ClientSecret: "x"}, nil)
	if s == nil || s.client == nil {
		t.Fatal("NewSource(nil client) returned no client")
	}
}

func TestTokenErrorsRedactFormEncodedCredentials(t *testing.T) {
	const secret = "s3+cr/t=va lue"
	ts := newTokenServer(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		// The raw request body carries the form-encoded secret; echo it.
		body, _ := io.ReadAll(r.Body)
		desc := string(body)
		out, _ := json.Marshal(map[string]string{"error": "invalid_client", "error_description": desc})
		w.WriteHeader(http.StatusUnauthorized)
		w.Write(out)
	})
	cfg := Config{TokenURL: ts.URL + "/token", ClientID: "client-1", Scopes: []string{"s"}, ClientSecret: secret}
	_, err := NewSource(cfg, ts.Client()).Token(context.Background())
	if err == nil {
		t.Fatal("Token succeeded")
	}
	for _, leak := range []string{"s3%2B", "cr%2Ft", "%3Dva", "s3+cr", "va lue", "va+lue"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("err %q contains %q", err, leak)
		}
	}
}
