package oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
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
	if got, want := strings.Count(msg, "x"), 200-len("AADSTS7000215:Invalid "); got != want {
		t.Fatalf("description holds %d x characters, want %d (cut at 200)", got, want)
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
