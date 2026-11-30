package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"

	"webapi/oauth2"
)

// AuthTypeOAuth2 gets a bearer token with the OAuth2 client-credentials
// grant, configured by the source's oauth2 block.
const AuthTypeOAuth2 = "oauth2"

// OAuth2 configures auth_type oauth2. Exactly one credential is set: a client
// secret (inline or from an environment variable) or a client certificate
// and its RSA key.
type OAuth2 struct {
	TokenURL        string   `yaml:"token_url"`
	ClientID        string   `yaml:"client_id"`
	Scopes          []string `yaml:"scopes"`
	ClientSecret    string   `yaml:"client_secret"`
	ClientSecretEnv string   `yaml:"client_secret_env"`
	ClientCertFile  string   `yaml:"client_cert_file"`
	ClientKeyFile   string   `yaml:"client_key_file"`

	// These record which secret keys YAML named, even with empty values.
	clientSecretSet    bool
	clientSecretEnvSet bool
}

// UnmarshalYAML records which secret keys are present.
func (o *OAuth2) UnmarshalYAML(node *yaml.Node) error {
	type plain OAuth2
	var decoded plain
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	var raw struct {
		ClientSecret    yaml.Node `yaml:"client_secret"`
		ClientSecretEnv yaml.Node `yaml:"client_secret_env"`
	}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	*o = OAuth2(decoded)
	o.clientSecretSet = raw.ClientSecret.Kind != 0
	o.clientSecretEnvSet = raw.ClientSecretEnv.Kind != 0
	return nil
}

// ResolveClientSecret returns the inline secret or the value of
// client_secret_env. Errors name the variable but never the value.
func (o *OAuth2) ResolveClientSecret() (string, error) {
	return resolveSecret("oauth2.client_secret", o.ClientSecret, o.clientSecretSet, o.ClientSecretEnv, o.clientSecretEnvSet)
}

func (o *OAuth2) secretSet() bool {
	return o.clientSecretSet || o.clientSecretEnvSet || o.ClientSecret != "" || o.ClientSecretEnv != ""
}

func (o *OAuth2) certificateSet() bool { return o.ClientCertFile != "" || o.ClientKeyFile != "" }

// OAuth2Config resolves the entry's oauth2 block for oauth2.NewSource,
// reading the secret or loading the certificate. Errors never include a
// secret or file contents.
func (w *WebAPI) OAuth2Config() (oauth2.Config, error) {
	o := w.OAuth2
	if o == nil {
		return oauth2.Config{}, errors.New("auth_type oauth2 requires an oauth2 block")
	}
	cfg := oauth2.Config{TokenURL: o.TokenURL, ClientID: o.ClientID, Scopes: o.Scopes}
	if o.certificateSet() {
		cert, err := oauth2.LoadCertificate(o.ClientCertFile, o.ClientKeyFile)
		if err != nil {
			return oauth2.Config{}, fmt.Errorf("oauth2: %w", err)
		}
		cfg.Certificate = cert
		return cfg, nil
	}
	secret, err := o.ResolveClientSecret()
	if err != nil {
		return oauth2.Config{}, err
	}
	cfg.ClientSecret = secret
	return cfg, nil
}

// validateOAuth2 checks the oauth2 block against auth_type and resolves its
// credential, so a bad secret variable or key file stops startup.
func (w *WebAPI) validateOAuth2() error {
	o := w.OAuth2
	if w.AuthType != AuthTypeOAuth2 {
		if o != nil {
			return errors.New("oauth2 is set but auth_type is not oauth2")
		}
		return nil
	}
	if o == nil {
		return errors.New("auth_type oauth2 requires an oauth2 block")
	}
	if w.apiKeySet || w.apiKeyEnvSet || w.apiPasswordSet || w.apiPasswordEnvSet ||
		w.APIKey != "" || w.APIKeyEnv != "" || w.APIUsername != "" || w.APIPassword != "" || w.APIPasswordEnv != "" {
		return errors.New("auth_type oauth2 cannot be combined with api_key, api_key_env, api_username, api_password or api_password_env")
	}
	if u, err := url.Parse(o.TokenURL); err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Fragment != "" || strings.Contains(o.TokenURL, "#") {
		return errors.New("oauth2.token_url must be an absolute https URL")
	}
	if strings.TrimSpace(o.ClientID) == "" {
		return errors.New("oauth2.client_id is required")
	}
	if len(o.Scopes) == 0 {
		return errors.New("oauth2.scopes must list at least one scope")
	}
	for _, s := range o.Scopes {
		if strings.TrimSpace(s) == "" || strings.ContainsAny(s, " \t\r\n") {
			return errors.New("oauth2.scopes entries must be non-empty and contain no spaces")
		}
	}
	switch {
	case o.certificateSet() && o.secretSet():
		return errors.New("oauth2: set either a client secret or a client certificate, not both")
	case o.certificateSet() && (o.ClientCertFile == "" || o.ClientKeyFile == ""):
		return errors.New("oauth2.client_cert_file and oauth2.client_key_file must both be set")
	case !o.certificateSet() && !o.secretSet():
		return errors.New("oauth2 requires client_secret, client_secret_env, or client_cert_file and client_key_file")
	}
	cfg, err := w.OAuth2Config()
	if err != nil {
		return err
	}
	if cfg.Certificate == nil && strings.TrimSpace(cfg.ClientSecret) == "" {
		return errors.New("oauth2.client_secret must not be empty")
	}
	return nil
}
