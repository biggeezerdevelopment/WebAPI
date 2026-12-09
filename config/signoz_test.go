package config

import (
	"path/filepath"
	"strings"
	"testing"
)

const signozURL = "https://acme.us.signoz.cloud/api/v5/query_range"

// signozCase: empty auth means a valid apikey + api_key_header; method
// defaults to post. Extra is whole YAML lines under collector:.
type signozCase struct{ endpoint, method, auth, params, extra string }

func loadSigNoz(t *testing.T, tc signozCase) (*Config, error) {
	t.Helper()
	if tc.auth == "" {
		tc.auth = lines(`    auth_type: "apikey"`, `    api_key: "inline-secret"`, `    api_key_header: "SIGNOZ-API-KEY"`)
	}
	if tc.method == "" {
		tc.method = "post"
	}
	return loadYAML(t, lines(
		`state_dir: "`+filepath.ToSlash(t.TempDir())+`"`,
		`logoutputs:`,
		`  - name: "hook"`,
		`    enabled: true`,
		`    type: "webhook"`,
		`    url: "https://hooks.example.com/audit"`,
		`    method: "POST"`,
		`    timeout: 5`,
		`webapi:`,
		`  - enabled: true`,
		`    name: "signoz-src"`,
		`    endpoint: "`+tc.endpoint+`"`,
		`    method: "`+tc.method+`"`,
		`    sleeptime: 300`,
		`    timeout: 60`,
		`    outputs: ["hook"]`,
		tc.auth,
		tc.params,
		`    collector:`,
		`      type: "`+CollectorTypeSigNozAudit+`"`,
		tc.extra,
	))
}

func signozParam(key, value string) string {
	return lines(`    params:`, `      "`+key+`": "`+value+`"`)
}

func TestSigNozCollectorValidation(t *testing.T) {
	for name, tc := range map[string]signozCase{
		"default":      {signozURL, "", "", "", ""},
		"upper POST":   {signozURL, "POST", "", "", ""},
		"self-hosted":  {"https://signoz.internal.example:8443/api/v5/query_range", "", "", "", ""},
		"limit 1":      {signozURL, "", "", signozParam("limit", "1"), ""},
		"limit max":    {signozURL, "", "", signozParam("limit", "10000"), ""},
		"settle 10":    {signozURL, "", "", "", "      settle_minutes: 10"},
		"lookback max": {signozURL, "", "", "", "      initial_lookback_hours: 4296"},
	} {
		if _, err := loadSigNoz(t, tc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	bearer := lines(`    auth_type: "apikey"`, `    api_key: "inline-secret"`)
	for name, b := range map[string]struct {
		tc   signozCase
		want string
	}{
		"get":            {signozCase{signozURL, "get", "", "", ""}, "collector requires method post"},
		"no key header":  {signozCase{signozURL, "", bearer, "", ""}, "requires api_key_header"},
		"basic":          {signozCase{signozURL, "", lines(`    auth_type: "basic"`, `    api_username: "u"`, `    api_password: "inline-secret"`), "", ""}, "auth_type apikey"},
		"http":           {signozCase{"http://acme.us.signoz.cloud/api/v5/query_range", "", "", "", ""}, "https endpoint"},
		"v4 path":        {signozCase{"https://acme.us.signoz.cloud/api/v4/query_range", "", "", "", ""}, "path to be /api/v5/query_range"},
		"trailing slash": {signozCase{signozURL + "/", "", "", "", ""}, "path to be /api/v5/query_range"},
		"port 443":       {signozCase{"https://acme.us.signoz.cloud:443/api/v5/query_range", "", "", "", ""}, "must not name port 443"},
		"query":          {signozCase{signozURL + "?a=b", "", "", "", ""}, "query string"},
		"start":          {signozCase{signozURL, "", "", signozParam("start", "LEAK"), ""}, `manages the "start"`},
		"end":            {signozCase{signozURL, "", "", signozParam("end", "LEAK"), ""}, `manages the "end"`},
		"offset":         {signozCase{signozURL, "", "", signozParam("offset", "LEAK"), ""}, `manages the "offset"`},
		"order":          {signozCase{signozURL, "", "", signozParam("order", "LEAK"), ""}, `manages the "order"`},
		"filter":         {signozCase{signozURL, "", "", signozParam("filter", "LEAK"), ""}, `manages the "filter"`},
		"source":         {signozCase{signozURL, "", "", signozParam("source", "LEAK"), ""}, `manages the "source"`},
		"signal":         {signozCase{signozURL, "", "", signozParam("signal", "LEAK"), ""}, `manages the "signal"`},
		"cursor":         {signozCase{signozURL, "", "", signozParam("cursor", "LEAK"), ""}, `manages the "cursor"`},
		"unknown":        {signozCase{signozURL, "", "", signozParam("Limit", "5"), ""}, "unknown parameter"},
		"limit 0":        {signozCase{signozURL, "", "", signozParam("limit", "0"), ""}, "params.limit"},
		"limit 10001":    {signozCase{signozURL, "", "", signozParam("limit", "10001"), ""}, "params.limit"},
		"limit word":     {signozCase{signozURL, "", "", signozParam("limit", "LEAK"), ""}, "params.limit"},
		"settle 9":       {signozCase{signozURL, "", "", "", "      settle_minutes: 9"}, "between 10 and 1440"},
		"lookback 4297":  {signozCase{signozURL, "", "", "", "      initial_lookback_hours: 4297"}, "between 1 and 4296"},
		"body":           {signozCase{signozURL, "", lines(`    auth_type: "apikey"`, `    api_key: "inline-secret"`, `    api_key_header: "SIGNOZ-API-KEY"`, `    body: "{}"`), "", ""}, "does not accept a body"},
	} {
		_, err := loadSigNoz(t, b.tc)
		if err == nil || !strings.Contains(err.Error(), b.want) {
			t.Errorf("%s: err = %v, want %q", name, err, b.want)
			continue
		}
		for _, leak := range []string{"inline-secret", "https://", "http://", "signoz.cloud", "LEAK"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: error leaks %q: %v", name, leak, err)
			}
		}
	}
}

func TestGETCollectorsStillRejectPost(t *testing.T) {
	cfg := lines(
		`state_dir: "`+filepath.ToSlash(t.TempDir())+`"`,
		`logoutputs:`,
		`  - name: "hook"`,
		`    enabled: true`,
		`    type: "webhook"`,
		`    url: "https://hooks.example.com/audit"`,
		`    method: "POST"`,
		`    timeout: 5`,
		`webapi:`,
		`  - enabled: true`,
		`    name: "gh"`,
		`    endpoint: "https://api.github.com/orgs/o/audit-log"`,
		`    method: "post"`,
		`    sleeptime: 60`,
		`    timeout: 30`,
		`    outputs: ["hook"]`,
		`    auth_type: "apikey"`,
		`    api_key: "inline-secret"`,
		`    collector:`,
		`      type: "github_audit"`,
	)
	if _, err := loadYAML(t, cfg); err == nil || !strings.Contains(err.Error(), "collector requires method get") {
		t.Fatalf("err = %v", err)
	}
}

func TestOtherCollectorsKeepLookbackCap(t *testing.T) {
	load := func(hours string) error {
		_, err := loadYAML(t, lines(
			`state_dir: "`+filepath.ToSlash(t.TempDir())+`"`,
			`logoutputs:`,
			`  - name: "hook"`,
			`    enabled: true`,
			`    type: "webhook"`,
			`    url: "https://hooks.example.com/audit"`,
			`    method: "POST"`,
			`    timeout: 5`,
			`webapi:`,
			`  - enabled: true`,
			`    name: "gh"`,
			`    endpoint: "https://api.github.com/orgs/o/audit-log"`,
			`    method: "get"`,
			`    sleeptime: 60`,
			`    timeout: 30`,
			`    outputs: ["hook"]`,
			`    auth_type: "apikey"`,
			`    api_key: "inline-secret"`,
			`    collector:`,
			`      type: "github_audit"`,
			`      initial_lookback_hours: `+hours,
		))
		return err
	}
	if err := load("4320"); err != nil {
		t.Fatalf("4320: %v", err)
	}
	if err := load("4321"); err == nil || !strings.Contains(err.Error(), "between 1 and 4320") {
		t.Fatalf("4321: err = %v", err)
	}
}
