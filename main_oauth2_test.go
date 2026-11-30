package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"webapi/internal/testcerts"
)

// writeOAuth2Config writes an agent config whose plain source signs in with
// an oauth2 client certificate. The token URL is unreachable, so any token
// request would fail the run.
func writeOAuth2Config(t *testing.T, certFile, keyFile string) string {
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
      token_url: "https://127.0.0.1:1/token"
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
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", writeOAuth2Config(t, pair.CertFile, pair.KeyFile), "-check-config"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
	}
}

func TestCheckConfigReportsBadOAuth2Key(t *testing.T) {
	pair := testcerts.NewRSA(t, 2048, false)
	ec := testcerts.New(t)
	var stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", writeOAuth2Config(t, pair.CertFile, ec.ClientKeyFile), "-check-config"}, &bytes.Buffer{}, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), filepath.ToSlash(ec.ClientKeyFile)) {
		t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
	}
}
