package api

import (
	"context"
	"net/http"
	"net/http/httptest"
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
