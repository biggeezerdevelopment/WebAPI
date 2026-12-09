package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"webapi/config"
)

func TestAPIKeyHeaderAuth(t *testing.T) {
	for name, header := range map[string]string{"custom header": "SIGNOZ-API-KEY", "default bearer": ""} {
		t.Run(name, func(t *testing.T) {
			var got http.Header
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Clone()
				w.Write([]byte("{}"))
			}))
			defer srv.Close()
			client := newTestClient(t, &config.WebAPI{
				Endpoint: srv.URL, Method: "get", Timeout: 5,
				AuthType: "apikey", APIKey: "placeholder-not-a-real-key", APIKeyHeader: header,
			})
			if _, err := client.FetchPage(context.Background(), srv.URL); err != nil {
				t.Fatal(err)
			}
			if header == "" {
				if a := got.Get("Authorization"); a != "Bearer placeholder-not-a-real-key" {
					t.Fatalf("Authorization = %q", a)
				}
				return
			}
			if v := got.Get(header); v != "placeholder-not-a-real-key" {
				t.Fatalf("%s = %q", header, v)
			}
			if a := got.Get("Authorization"); a != "" {
				t.Fatalf("Authorization sent too: %q", a)
			}
		})
	}
}

func TestPostPage(t *testing.T) {
	var method, ctype, key, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, ctype, key = r.Method, r.Header.Get("Content-Type"), r.Header.Get("SIGNOZ-API-KEY")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Header().Set("X-Test", "1")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	client := newTestClient(t, &config.WebAPI{
		Endpoint: srv.URL, Method: "post", Timeout: 5,
		AuthType: "apikey", APIKey: "placeholder-not-a-real-key", APIKeyHeader: "SIGNOZ-API-KEY",
		Headers: []config.Header{{Key: "Content-Type", Value: "text/plain"}, {Key: "X-Extra", Value: "e"}},
	})
	page, err := client.PostPage(context.Background(), srv.URL+"/api/v5/query_range", []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || ctype != "application/json" || key != "placeholder-not-a-real-key" || body != `{"a":1}` {
		t.Fatalf("method=%q ctype=%q key=%q body=%q", method, ctype, key, body)
	}
	if page.StatusCode != 200 || string(page.Body) != `{"ok":true}` || page.Header.Get("X-Test") != "1" {
		t.Fatalf("page = %+v", page)
	}
}

func TestPostPageDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://SECRET.example.test/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	client := newTestClient(t, &config.WebAPI{Endpoint: srv.URL, Method: "post", Timeout: 5})
	page, err := client.PostPage(context.Background(), srv.URL, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if page.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302 (not followed)", page.StatusCode)
	}
}

func TestPostPageErrorsHideURL(t *testing.T) {
	client := newTestClient(t, &config.WebAPI{Endpoint: "http://127.0.0.1:1", Method: "post", Timeout: 1})
	_, err := client.PostPage(context.Background(), "http://127.0.0.1:1/SECRET", []byte(`{}`))
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err = %v", err)
	}
}
