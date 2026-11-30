package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"webapi/internal/testcerts"
)

// writeOAuth2Config writes an agent config whose plain source signs in with
// an oauth2 client certificate. Pass an unreachable token URL, or a
// counting server to prove no token request is made.
func writeOAuth2Config(t *testing.T, tokenURL, certFile, keyFile string) string {
	t.Helper()
	text := `
jarvisagent:
  name: "agent"
  id: "1"
logoutputs:
  - name: "hook"
    enabled: true
    type: "webhook"
    url: "http://127.0.0.1:1/audit"
    method: "POST"
    timeout: 5
webapi:
  - enabled: true
    name: "entra"
    endpoint: "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    method: "get"
    sleeptime: 60
    timeout: 5
    auth_type: "oauth2"
    oauth2:
      token_url: "` + tokenURL + `"
      client_id: "client-1"
      scopes: ["https://graph.microsoft.com/.default"]
      client_cert_file: "` + filepath.ToSlash(certFile) + `"
      client_key_file: "` + filepath.ToSlash(keyFile) + `"
`
	path := filepath.Join(t.TempDir(), "agent.yml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckConfigWithOAuth2StaysOffline(t *testing.T) {
	pair := testcerts.NewRSA(t, 2048, false)
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", writeOAuth2Config(t, srv.URL+"/token", pair.CertFile, pair.KeyFile), "-check-config"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("-check-config made %d token requests", n)
	}
}

func TestCheckConfigReportsBadOAuth2Key(t *testing.T) {
	pair := testcerts.NewRSA(t, 2048, false)
	ec := testcerts.New(t)
	var stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", writeOAuth2Config(t, "https://127.0.0.1:1/token", pair.CertFile, ec.ClientKeyFile), "-check-config"}, &bytes.Buffer{}, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), filepath.ToSlash(ec.ClientKeyFile)) {
		t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
	}
}

func TestCheckConfigWithEntraCollectorStaysOffline(t *testing.T) {
	pair := testcerts.NewRSA(t, 2048, false)
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	path := writeOAuth2Config(t, srv.URL+"/token", pair.CertFile, pair.KeyFile)
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The endpoint moves to the counting server, so a Graph request counts too.
	body := strings.Replace(string(text), "https://graph.microsoft.com", srv.URL, 1)
	body = "state_dir: \"" + filepath.ToSlash(t.TempDir()) + "\"\n" + body +
		"    collector:\n      type: \"entra_directory_audit\"\n    outputs: [\"hook\"]\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"-config", path, "-check-config"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("-check-config made %d requests", n)
	}
}
