package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"webapi/tlsconfig"
)

var validHTTPMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodHead:    true,
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodPatch:   true,
	http.MethodDelete:  true,
	http.MethodConnect: true,
	http.MethodOptions: true,
	http.MethodTrace:   true,
}

type Header struct {
	Key   string `yaml:"key"`
	Value string `yaml:"value"`
}

// Body is a request body configured as a YAML string or list of strings.
// A string is already serialized and is sent unchanged; a list is sent as a
// JSON array.
type Body struct {
	value any
}

// UnmarshalYAML accepts a scalar or a sequence of scalars.
func (b *Body) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		var text string
		if err := node.Decode(&text); err != nil {
			return err
		}
		if text != "" {
			b.value = text
		}
	case yaml.SequenceNode:
		var items []string
		if err := node.Decode(&items); err != nil {
			return err
		}
		if len(items) > 0 {
			b.value = items
		}
	default:
		return fmt.Errorf("line %d: body must be a string or a list of strings", node.Line)
	}
	return nil
}

// IsEmpty reports whether no request body is configured.
func (b Body) IsEmpty() bool {
	return b.value == nil
}

// Payload returns the bytes to send, or nil when no body is configured.
func (b Body) Payload() ([]byte, error) {
	switch v := b.value.(type) {
	case nil:
		return nil, nil
	case string:
		return []byte(v), nil
	default:
		return json.Marshal(v)
	}
}

type WebAPI struct {
	Enabled     bool              `yaml:"enabled"`
	Name        string            `yaml:"name"`
	Subject     string            `yaml:"subject"`
	Endpoint    string            `yaml:"endpoint"`
	Method      string            `yaml:"method"`
	Headers     []Header          `yaml:"headers"`
	AuthType    string            `yaml:"auth_type"`
	APIKey      string            `yaml:"api_key"`
	APIUsername string            `yaml:"api_username"`
	APIPassword string            `yaml:"api_password"`
	SkipVerify  bool              `yaml:"skip_verify"`
	SleepTime   int               `yaml:"sleeptime"`
	Timeout     int               `yaml:"timeout"`
	Body        Body              `yaml:"body"`
	Params      map[string]string `yaml:"params"`
	// Outputs names this source's destinations. nil (omitted) means all
	// enabled outputs; an empty list means none.
	Outputs []string `yaml:"outputs"`
	// APIKeyEnv names an environment variable holding the API key.
	APIKeyEnv string `yaml:"api_key_env"`
	// APIKeyHeader, when set, sends the API key raw in this header instead
	// of Authorization: Bearer. Only auth_type apikey accepts it.
	APIKeyHeader string `yaml:"api_key_header"`
	// APIPasswordEnv names an environment variable holding the basic-auth
	// password, typically an API token.
	APIPasswordEnv string `yaml:"api_password_env"`
	// Collector enables checkpointed collection; nil is a plain source.
	Collector *Collector `yaml:"collector"`
	// TLS configures the source's client TLS, with the same rules as an
	// output's tls section. nil means system roots and SkipVerify; use
	// TLSOptions rather than reading it directly.
	TLS *tlsconfig.Options `yaml:"tls"`
	// OAuth2 configures auth_type oauth2; it must be nil for other auth types.
	OAuth2 *OAuth2 `yaml:"oauth2"`

	// These record which keys YAML named, even with empty values.
	apiKeySet         bool
	apiKeyEnvSet      bool
	apiPasswordSet    bool
	apiPasswordEnvSet bool
	skipVerifySet     bool
}

// TLSOptions returns the source's client TLS settings. The top-level
// skip_verify is shorthand for tls.skip_verify; validation rejects setting
// both a top-level skip_verify and a tls section.
func (w *WebAPI) TLSOptions() tlsconfig.Options {
	if w.TLS == nil {
		return tlsconfig.Options{SkipVerify: w.SkipVerify}
	}
	return *w.TLS
}

// DefaultAPILogRemoteTimeout is the apilogremote timeout in seconds when
// api_timeout is omitted. It was the fixed per-request timeout before retries.
const DefaultAPILogRemoteTimeout = 30

type APILogRemote struct {
	Enabled    bool     `yaml:"enabled"`
	APIURL     string   `yaml:"api_url"`
	APIMethod  string   `yaml:"api_method"`
	APIHeaders []Header `yaml:"api_headers"`
	SkipVerify bool     `yaml:"skip_verify"`
	// APITimeout bounds one record's delivery, including retries, in seconds.
	// 0 means DefaultAPILogRemoteTimeout.
	APITimeout int `yaml:"api_timeout"`
	// Spool optionally keeps plain sources' records on disk until sent.
	Spool *Spool `yaml:"spool"`
}

// TimeoutSeconds returns api_timeout, or the default when it is omitted.
func (l APILogRemote) TimeoutSeconds() int {
	if l.APITimeout == 0 {
		return DefaultAPILogRemoteTimeout
	}
	return l.APITimeout
}

type JarvisAgent struct {
	Name string `yaml:"name"`
	ID   string `yaml:"id"`
}

type Config struct {
	JarvisAgent  JarvisAgent  `yaml:"jarvisagent"`
	StateDir     string       `yaml:"state_dir"`
	APILogRemote APILogRemote `yaml:"apilogremote"`
	LogOutputs   []LogOutput  `yaml:"logoutputs"`
	WebAPI       []WebAPI     `yaml:"webapi"`
	Heartbeat    Heartbeat    `yaml:"heartbeat"`
}

func LoadConfig(filename string) (*Config, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("error reading config file: %v", err)
	}

	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("error parsing config file: %v", err)
	}

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return &config, nil
}

// Validate checks enabled entries and returns an error naming the first bad
// one. Disabled entries are ignored. URL values are left out of errors because
// they can embed credentials.
func (c *Config) Validate() error {
	if c.APILogRemote.Enabled {
		if !isHTTPURL(c.APILogRemote.APIURL) {
			return errors.New("apilogremote: api_url must be an absolute http or https URL")
		}
		if !isHTTPMethod(c.APILogRemote.APIMethod) {
			return fmt.Errorf("apilogremote: invalid api_method %q", c.APILogRemote.APIMethod)
		}
		if t := c.APILogRemote.APITimeout; t < 0 || t > MaxOutputTimeout {
			return fmt.Errorf("apilogremote: api_timeout must be between 1 and %d seconds, or omitted, got %d", MaxOutputTimeout, t)
		}
	}

	if err := c.validateOutputs(); err != nil {
		return err
	}
	if err := c.validateSpools(); err != nil {
		return err
	}

	for i := range c.WebAPI {
		entry := &c.WebAPI[i]
		if !entry.Enabled {
			continue
		}
		err := entry.validate()
		if err == nil && entry.Collector != nil {
			err = entry.validateCollector(c.StateDir)
		}
		if err != nil {
			return fmt.Errorf("webapi[%d] (name %q): %w", i, entry.Name, err)
		}
	}
	if err := c.validateRoutes(); err != nil {
		return err
	}
	if err := c.validateCollectors(); err != nil {
		return err
	}
	return c.validateHeartbeat()
}

func (w *WebAPI) validate() error {
	if strings.TrimSpace(w.Name) == "" {
		return errors.New("name is required")
	}
	if !isHTTPURL(w.Endpoint) {
		return errors.New("endpoint must be an absolute http or https URL")
	}
	if !isHTTPMethod(w.Method) {
		return fmt.Errorf("invalid method %q", w.Method)
	}
	if w.SleepTime <= 0 {
		return fmt.Errorf("sleeptime must be greater than 0, got %d", w.SleepTime)
	}
	if w.Timeout <= 0 {
		return fmt.Errorf("timeout must be greater than 0, got %d", w.Timeout)
	}
	if _, err := w.ResolveAPIKey(); err != nil {
		return err
	}
	if w.APIKeyHeader != "" {
		if w.AuthType != AuthTypeAPIKey {
			return errors.New("api_key_header requires auth_type apikey")
		}
		if !isHeaderName(w.APIKeyHeader) {
			return errors.New("api_key_header is not a valid header name")
		}
		if strings.EqualFold(w.APIKeyHeader, "Authorization") {
			return errors.New("api_key_header must not be Authorization, the default")
		}
		for _, name := range []string{"Host", "Content-Type", "Content-Length", "Cookie", "Transfer-Encoding"} {
			if strings.EqualFold(w.APIKeyHeader, name) {
				return fmt.Errorf("api_key_header must not be %s", name)
			}
		}
		for _, h := range w.Headers {
			if strings.EqualFold(h.Key, w.APIKeyHeader) {
				return errors.New("api_key_header must not also be set in headers")
			}
		}
	}
	password, err := w.ResolveAPIPassword()
	if err != nil {
		return err
	}
	if w.AuthType == AuthTypeBasic {
		if w.APIUsername == "" {
			return errors.New("auth_type basic requires api_username")
		}
		if password == "" {
			return errors.New("auth_type basic requires api_password or api_password_env")
		}
	}
	if err := w.validateOAuth2(); err != nil {
		return err
	}
	if w.TLS != nil && (w.skipVerifySet || w.SkipVerify) {
		return errors.New("skip_verify and tls cannot both be set: use tls.skip_verify")
	}
	if _, err := tlsconfig.Build(w.TLSOptions()); err != nil {
		return fmt.Errorf("tls: %w", err)
	}
	return nil
}

// sourceWarnings returns startup warnings for insecure enabled sources. They
// name the source and never include its endpoint.
func (c *Config) sourceWarnings() []string {
	var warnings []string
	for i := range c.WebAPI {
		entry := &c.WebAPI[i]
		if !entry.Enabled {
			continue
		}
		if u, err := url.Parse(entry.Endpoint); err == nil && u.Scheme == "http" {
			warnings = append(warnings, fmt.Sprintf("source %q uses plaintext http", entry.Name))
		}
		if entry.TLSOptions().SkipVerify {
			warnings = append(warnings, fmt.Sprintf("source %q has TLS verification disabled (skip_verify: true)", entry.Name))
		}
	}
	return warnings
}

func isHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

// isHTTPMethod is case-insensitive because the HTTP clients upper-case methods.
func isHTTPMethod(method string) bool {
	return validHTTPMethods[strings.ToUpper(method)]
}
