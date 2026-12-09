package config

import (
	"strings"
	"testing"
)

func loadPlainSource(t *testing.T, sourceLines ...string) (*Config, error) {
	t.Helper()
	return loadYAML(t, lines(append([]string{
		`logoutputs:`,
		`  - name: "hook"`,
		`    enabled: true`,
		`    type: "webhook"`,
		`    url: "https://hooks.example.com/audit"`,
		`    method: "POST"`,
		`    timeout: 5`,
		`webapi:`,
		`  - enabled: true`,
		`    name: "plain"`,
		`    endpoint: "https://api.example.com/v1/things"`,
		`    method: "get"`,
		`    sleeptime: 60`,
		`    timeout: 30`,
	}, sourceLines...)...))
}

func TestAPIKeyHeaderValidation(t *testing.T) {
	key := `    api_key: "inline-secret"`
	if cfg, err := loadPlainSource(t, `    auth_type: "apikey"`, key, `    api_key_header: "SIGNOZ-API-KEY"`); err != nil {
		t.Fatalf("valid: %v", err)
	} else if got := cfg.WebAPI[0].APIKeyHeader; got != "SIGNOZ-API-KEY" {
		t.Fatalf("APIKeyHeader = %q", got)
	}
	for name, tc := range map[string]struct {
		lines []string
		want  string
	}{
		"basic auth":      {[]string{`    auth_type: "basic"`, `    api_username: "u"`, `    api_password: "inline-secret"`, `    api_key_header: "X-Key"`}, "api_key_header requires auth_type apikey"},
		"no auth":         {[]string{`    api_key_header: "X-Key"`}, "api_key_header requires auth_type apikey"},
		"bad name":        {[]string{`    auth_type: "apikey"`, key, `    api_key_header: "X Key"`}, "api_key_header is not a valid header name"},
		"authorization":   {[]string{`    auth_type: "apikey"`, key, `    api_key_header: "authorization"`}, "must not be Authorization"},
		"content type":    {[]string{`    auth_type: "apikey"`, key, `    api_key_header: "content-type"`}, "must not be Content-Type"},
		"host":            {[]string{`    auth_type: "apikey"`, key, `    api_key_header: "HOST"`}, "must not be Host"},
		"also in headers": {[]string{`    auth_type: "apikey"`, key, `    api_key_header: "X-Key"`, `    headers:`, `      - key: "x-key"`, `        value: "LEAK"`}, "must not also be set in headers"},
	} {
		_, err := loadPlainSource(t, tc.lines...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
			continue
		}
		for _, leak := range []string{"inline-secret", "LEAK"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: error leaks %q", name, leak)
			}
		}
	}
}
