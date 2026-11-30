package config

import (
	"path/filepath"
	"strings"
	"testing"

	"webapi/internal/testcerts"
)

const (
	oauthAuthLine  = `    auth_type: "oauth2"`
	oauthBlockLine = `    oauth2:`
	oauthTokenURL  = `      token_url: "https://login.microsoftonline.com/tenant/oauth2/v2.0/token"`
	oauthClientID  = `      client_id: "client-1"`
	oauthScopes    = `      scopes: ["https://graph.microsoft.com/.default"]`
	oauthSecretEnv = `      client_secret_env: "TEST_ENTRA_SECRET"`
	oauthSecret    = `      client_secret: "inline-secret"`
)

func lines(l ...string) string { return strings.Join(l, "\n") }

func certLines(certFile, keyFile string) string {
	return lines(
		`      client_cert_file: "`+filepath.ToSlash(certFile)+`"`,
		`      client_key_file: "`+filepath.ToSlash(keyFile)+`"`,
	)
}

func TestOAuth2Validation(t *testing.T) {
	t.Setenv("TEST_ENTRA_SECRET", "env-secret")
	pair := testcerts.NewRSA(t, 2048, false)
	ec := testcerts.New(t)
	base := []string{oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthClientID, oauthScopes}
	with := func(extra ...string) string { return lines(append(append([]string{}, base...), extra...)...) }

	valid := map[string]string{
		"secret env":    with(oauthSecretEnv),
		"inline secret": with(oauthSecret),
		"certificate":   with(certLines(pair.CertFile, pair.KeyFile)),
	}
	for name, extra := range valid {
		t.Run("valid/"+name, func(t *testing.T) {
			if _, err := loadSourceTLS(t, "", extra); err != nil {
				t.Fatal(err)
			}
		})
	}

	invalid := []struct{ name, extra, want string }{
		{"no block", oauthAuthLine, "auth_type oauth2 requires an oauth2 block"},
		{"block with apikey", lines(`    auth_type: "apikey"`, `    api_key: "k"`, oauthBlockLine, oauthTokenURL, oauthClientID, oauthScopes, oauthSecretEnv),
			"oauth2 is set but auth_type is not oauth2"},
		{"block without auth type", lines(oauthBlockLine, oauthTokenURL, oauthClientID, oauthScopes, oauthSecretEnv),
			"oauth2 is set but auth_type is not oauth2"},
		{"http token url", lines(oauthAuthLine, oauthBlockLine, `      token_url: "http://login.example/token"`, oauthClientID, oauthScopes, oauthSecret),
			"oauth2.token_url must be an absolute https URL"},
		{"no client id", lines(oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthScopes, oauthSecret),
			"oauth2.client_id is required"},
		{"no scopes", lines(oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthClientID, oauthSecret),
			"oauth2.scopes must list at least one scope"},
		{"blank scope", lines(oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthClientID, `      scopes: ["a", " "]`, oauthSecret),
			"oauth2.scopes entries must be non-empty and contain no spaces"},
		{"scope with space", lines(oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthClientID, `      scopes: ["a b"]`, oauthSecret),
			"oauth2.scopes entries must be non-empty and contain no spaces"},
		{"no credential", with(), "oauth2 requires client_secret, client_secret_env, or client_cert_file and client_key_file"},
		{"secret and env", with(oauthSecret, oauthSecretEnv), "oauth2.client_secret and oauth2.client_secret_env cannot both be set"},
		{"env unset", with(`      client_secret_env: "TEST_ENTRA_SECRET_UNSET"`), `environment variable "TEST_ENTRA_SECRET_UNSET"`},
		{"empty inline secret", with(`      client_secret: ""`), "oauth2.client_secret must not be empty"},
		{"blank inline secret", with(`      client_secret: "   "`), "oauth2.client_secret must not be empty"},
		{"token url with userinfo", lines(oauthAuthLine, oauthBlockLine, `      token_url: "https://leak-user:leak-pass@login.example/token"`, oauthClientID, oauthScopes, oauthSecret),
			"oauth2.token_url must be an absolute https URL"},
		{"token url with fragment", lines(oauthAuthLine, oauthBlockLine, `      token_url: "https://login.example/token#leak-frag"`, oauthClientID, oauthScopes, oauthSecret),
			"oauth2.token_url must be an absolute https URL"},
		{"token url with empty fragment", lines(oauthAuthLine, oauthBlockLine, `      token_url: "https://login.example/token#"`, oauthClientID, oauthScopes, oauthSecret),
			"oauth2.token_url must be an absolute https URL"},
		{"secret and certificate", with(oauthSecret, certLines(pair.CertFile, pair.KeyFile)),
			"oauth2: set either a client secret or a client certificate, not both"},
		{"certificate without key", with(`      client_cert_file: "` + filepath.ToSlash(pair.CertFile) + `"`),
			"oauth2.client_cert_file and oauth2.client_key_file must both be set"},
		{"api key too", lines(with(oauthSecret), `    api_key: "k"`),
			"auth_type oauth2 cannot be combined with api_key, api_key_env, api_username, api_password or api_password_env"},
		{"EC key", with(certLines(pair.CertFile, ec.ClientKeyFile)), filepath.ToSlash(ec.ClientKeyFile)},
	}
	for _, c := range invalid {
		t.Run("invalid/"+c.name, func(t *testing.T) {
			_, err := loadSourceTLS(t, "", c.extra)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			for _, secret := range []string{"inline-secret", "env-secret", "leak-user", "leak-pass", "leak-frag", "login.example"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("err %q contains a secret", err)
				}
			}
		})
	}
}

func TestOAuth2ConfigResolves(t *testing.T) {
	t.Setenv("TEST_ENTRA_SECRET", "env-secret")
	cfg, err := loadSourceTLS(t, "", lines(oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthClientID, oauthScopes, oauthSecretEnv))
	if err != nil {
		t.Fatal(err)
	}
	oc, err := cfg.WebAPI[0].OAuth2Config()
	if err != nil {
		t.Fatal(err)
	}
	if oc.TokenURL != "https://login.microsoftonline.com/tenant/oauth2/v2.0/token" || oc.ClientID != "client-1" ||
		len(oc.Scopes) != 1 || oc.ClientSecret != "env-secret" || oc.Certificate != nil {
		t.Fatalf("OAuth2Config = %+v", oc)
	}

	pair := testcerts.NewRSA(t, 2048, false)
	cfg, err = loadSourceTLS(t, "", lines(oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthClientID, oauthScopes, certLines(pair.CertFile, pair.KeyFile)))
	if err != nil {
		t.Fatal(err)
	}
	oc, err = cfg.WebAPI[0].OAuth2Config()
	if err != nil || oc.Certificate == nil || oc.ClientSecret != "" {
		t.Fatalf("OAuth2Config = %+v, %v", oc, err)
	}
}

func TestOAuth2IgnoredWhenDisabled(t *testing.T) {
	text := `
webapi:
  - enabled: false
    name: "entra"
    endpoint: "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    method: "get"
    sleeptime: 60
    timeout: 5
` + lines(oauthAuthLine)
	if _, err := loadYAML(t, text); err != nil {
		t.Fatal(err)
	}
}

func TestGitHubCollectorRejectsOAuth2(t *testing.T) {
	text := `
state_dir: "` + filepath.ToSlash(t.TempDir()) + `"
logoutputs:
  - name: "hook"
    enabled: true
    type: "webhook"
    url: "https://hooks.example.com/audit"
    method: "POST"
    timeout: 5
webapi:
  - enabled: true
    name: "github-audit"
    endpoint: "https://api.github.com/orgs/example-org/audit-log"
    method: "get"
    sleeptime: 60
    timeout: 30
    params:
      include: "all"
      per_page: "100"
      order: "asc"
    collector:
      type: "github_audit"
    outputs: ["hook"]
` + lines(oauthAuthLine, oauthBlockLine, oauthTokenURL, oauthClientID, oauthScopes, oauthSecret)
	_, err := loadYAML(t, text)
	if err == nil || !strings.Contains(err.Error(), "collector requires auth_type apikey") {
		t.Fatalf("err = %v", err)
	}
}
