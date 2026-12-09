package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	entraAuditURL  = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
	entraSignInURL = "https://graph.microsoft.com/v1.0/auditLogs/signIns"
)

// entraCase leaves auth empty for a valid oauth2 block. settle and params are
// whole YAML lines.
type entraCase struct{ typ, endpoint, auth, params, settle string }

func loadEntra(t *testing.T, tc entraCase) (*Config, error) {
	t.Helper()
	if tc.auth == "" {
		tc.auth = lines(oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthClientID, oauthScopes, oauthSecret)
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
		`    name: "entra-src"`,
		`    endpoint: "`+tc.endpoint+`"`,
		`    method: "get"`,
		`    sleeptime: 300`,
		`    timeout: 30`,
		`    outputs: ["hook"]`,
		tc.auth,
		tc.params,
		`    collector:`,
		`      type: "`+tc.typ+`"`,
		tc.settle,
	))
}

func entraParam(key, value string) string {
	return lines(`    params:`, `      "`+key+`": "`+value+`"`)
}

func TestEntraCollectorValidation(t *testing.T) {
	const audit, signIn = CollectorTypeEntraDirectoryAudit, CollectorTypeEntraSignIn
	apiKey := lines(`    auth_type: "apikey"`, `    api_key: "inline-secret"`)
	for name, tc := range map[string]entraCase{
		"audit":          {audit, entraAuditURL, "", "", ""},
		"sign-in":        {signIn, entraSignInURL, "", "", ""},
		"national cloud": {audit, "https://graph.microsoft.us/v1.0/auditLogs/directoryAudits", "", "", ""},
		"other port":     {audit, "https://127.0.0.1:8443/v1.0/auditLogs/directoryAudits", "", "", ""},
		"path case":      {signIn, "https://graph.microsoft.com/v1.0/auditlogs/signins", "", "", ""},
		"top 1":          {audit, entraAuditURL, "", entraParam("$top", "1"), ""},
		"top 1000":       {signIn, entraSignInURL, "", entraParam("$top", "1000"), ""},
		"settle 10":      {audit, entraAuditURL, "", "", "      settle_minutes: 10"},
		"settle 1440":    {signIn, entraSignInURL, "", "", "      settle_minutes: 1440"},
	} {
		if _, err := loadEntra(t, tc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	type bad struct {
		tc   entraCase
		want string
	}
	invalid := map[string]bad{
		"audit type, sign-in path": {entraCase{audit, entraSignInURL, "", "", ""}, "path to be /v1.0/auditLogs/directoryAudits"},
		"sign-in type, audit path": {entraCase{signIn, entraAuditURL, "", "", ""}, "path to be /v1.0/auditLogs/signIns"},
		"github with oauth2":       {entraCase{CollectorTypeGitHubAudit, entraAuditURL, "", "", ""}, "auth_type apikey"},
		"atlassian with oauth2":    {entraCase{CollectorTypeAtlassianOrgAudit, entraAuditURL, "", "", ""}, "auth_type apikey"},
		"jira with oauth2":         {entraCase{CollectorTypeJiraAudit, entraAuditURL, "", "", ""}, "auth_type basic"},
		"stripe with oauth2":       {entraCase{CollectorTypeStripeActivityLogs, entraAuditURL, "", "", ""}, "auth_type apikey"},
		"github with settle":       {entraCase{CollectorTypeGitHubAudit, entraAuditURL, apiKey, "", "      settle_minutes: 30"}, "only supported by stripe_activity_logs, entra_directory_audit, entra_sign_in, twilio_monitor_events and signoz_audit"},
		"atlassian with settle":    {entraCase{CollectorTypeAtlassianOrgAudit, entraAuditURL, apiKey, "", "      settle_minutes: 30"}, "only supported by"},
		"jira with settle":         {entraCase{CollectorTypeJiraAudit, entraAuditURL, apiKey, "", "      settle_minutes: 30"}, "only supported by"},
	}
	for typ, endpoint := range map[string]string{audit: entraAuditURL, signIn: entraSignInURL} {
		for name, b := range map[string]bad{
			"api key auth":   {entraCase{typ, endpoint, apiKey, "", ""}, "requires auth_type oauth2"},
			"no auth":        {entraCase{typ, endpoint, `    auth_type: "none"`, "", ""}, "requires auth_type oauth2"},
			"http":           {entraCase{typ, strings.Replace(endpoint, "https:", "http:", 1), "", "", ""}, "https endpoint"},
			"beta":           {entraCase{typ, strings.Replace(endpoint, "v1.0", "beta", 1), "", "", ""}, "path to be"},
			"path prefix":    {entraCase{typ, strings.Replace(endpoint, "/v1.0", "/beta/v1.0", 1), "", "", ""}, "path to be"},
			"trailing slash": {entraCase{typ, endpoint + "/", "", "", ""}, "path to be"},
			"port 443":       {entraCase{typ, strings.Replace(endpoint, ".com", ".com:443", 1), "", "", ""}, "must not name port 443"},
			"longer path":    {entraCase{typ, endpoint + "/x", "", "", ""}, "path to be"},
			"query":          {entraCase{typ, endpoint + "?a=b", "", "", ""}, "query string"},
			"filter":         {entraCase{typ, endpoint, "", entraParam("$filter", "LEAK"), ""}, `manages the "$filter"`},
			"filter case":    {entraCase{typ, endpoint, "", entraParam("$Filter", "LEAK"), ""}, `manages the "$Filter"`},
			"orderby":        {entraCase{typ, endpoint, "", entraParam("$orderby", "LEAK"), ""}, `manages the "$orderby"`},
			"skip":           {entraCase{typ, endpoint, "", entraParam("$skip", "LEAK"), ""}, `manages the "$skip"`},
			"skiptoken":      {entraCase{typ, endpoint, "", entraParam("$skiptoken", "LEAK"), ""}, `manages the "$skiptoken"`},
			"select":         {entraCase{typ, endpoint, "", entraParam("$select", "LEAK"), ""}, "unknown parameter"},
			"top without $":  {entraCase{typ, endpoint, "", entraParam("top", "5"), ""}, "unknown parameter"},
			"top 0":          {entraCase{typ, endpoint, "", entraParam("$top", "0"), ""}, "params.$top"},
			"top 1001":       {entraCase{typ, endpoint, "", entraParam("$top", "1001"), ""}, "params.$top"},
			"top word":       {entraCase{typ, endpoint, "", entraParam("$top", "LEAK"), ""}, "params.$top"},
			"settle 0":       {entraCase{typ, endpoint, "", "", "      settle_minutes: 0"}, "between 10 and 1440"},
			"settle 9":       {entraCase{typ, endpoint, "", "", "      settle_minutes: 9"}, "between 10 and 1440"},
			"settle 1441":    {entraCase{typ, endpoint, "", "", "      settle_minutes: 1441"}, "between 10 and 1440"},
			"no oauth block": {entraCase{typ, endpoint, oauthAuthLine, "", ""}, "requires an oauth2 block"},
		} {
			invalid[typ+"/"+name] = b
		}
	}
	for name, b := range invalid {
		_, err := loadEntra(t, b.tc)
		if err == nil || !strings.Contains(err.Error(), b.want) {
			t.Errorf("%s: err = %v, want %q", name, err, b.want)
			continue
		}
		for _, leak := range []string{"inline-secret", "https://", "http://", "graph.microsoft", "LEAK"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: error leaks %q: %v", name, leak, err)
			}
		}
	}
}

func TestEntraSettleDelay(t *testing.T) {
	for settle, want := range map[string]time.Duration{"": 30 * time.Minute, "      settle_minutes: 45": 45 * time.Minute} {
		cfg, err := loadEntra(t, entraCase{CollectorTypeEntraSignIn, entraSignInURL, "", "", settle})
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.WebAPI[0].Collector.SettleDelay(); got != want {
			t.Errorf("settle %q: SettleDelay() = %s, want %s", settle, got, want)
		}
	}
}
