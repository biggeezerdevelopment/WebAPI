package config

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// CollectorTypeGitHubAudit polls a GitHub organization audit log.
	CollectorTypeGitHubAudit = "github_audit"
	// CollectorTypeAtlassianOrgAudit polls an Atlassian organization's audit
	// log through the events-stream API.
	CollectorTypeAtlassianOrgAudit = "atlassian_org_audit"
	// CollectorTypeJiraAudit polls a Jira Cloud site's audit records.
	CollectorTypeJiraAudit = "jira_audit"
	// CollectorTypeStripeActivityLogs polls a Stripe account's security
	// history through the Activity Logs API.
	CollectorTypeStripeActivityLogs = "stripe_activity_logs"
	// CollectorTypeEntraDirectoryAudit polls Microsoft Entra directory audits
	// through Microsoft Graph v1.0.
	CollectorTypeEntraDirectoryAudit = "entra_directory_audit"
	// CollectorTypeEntraSignIn polls Microsoft Entra sign-ins through
	// Microsoft Graph v1.0.
	CollectorTypeEntraSignIn = "entra_sign_in"
	// CollectorTypeTwilioMonitorEvents polls a Twilio account's audit log
	// through the Monitor Events API.
	CollectorTypeTwilioMonitorEvents = "twilio_monitor_events"
	// CollectorTypeSigNozAudit polls SigNoz's audit log through the v5 query
	// API.
	CollectorTypeSigNozAudit = "signoz_audit"

	// AuthTypeAPIKey sends api_key as a bearer token.
	AuthTypeAPIKey = "apikey"
	// AuthTypeBasic sends api_username and api_password as basic auth.
	AuthTypeBasic = "basic"

	// DefaultInitialLookbackHours applies when initial_lookback_hours is omitted.
	DefaultInitialLookbackHours = 24

	// MaxInitialLookbackHours is 180 days. The bound keeps the first checkpoint
	// representable, in the past, and after 1970.
	MaxInitialLookbackHours = 4320

	// DefaultSettleMinutes applies when settle_minutes is omitted. Stripe
	// says records take at least 10 minutes to appear.
	DefaultSettleMinutes = 30
	// MinSettleMinutes and MaxSettleMinutes bound settle_minutes.
	MinSettleMinutes = 10
	MaxSettleMinutes = 1440
)

// TwilioEventsPath is the only endpoint path twilio_monitor_events accepts.
const TwilioEventsPath = "/v1/Events"

// SigNozQueryPath is the only endpoint path signoz_audit accepts.
const SigNozQueryPath = "/api/v5/query_range"

// SigNozMaxLookbackHours keeps the first window a day inside SigNoz's 180-day
// retention, so no row expires while offset paging walks the window.
const SigNozMaxLookbackHours = 4296

// SigNozMaxLimit is the largest params.limit SigNoz accepts (10001 is a 400).
const SigNozMaxLimit = 10000

// Collector selects source-specific polling for a webapi entry.
type Collector struct {
	Type string `yaml:"type"`
	// InitialLookbackHours is a pointer so that an explicit 0 is rejected
	// rather than treated as omitted.
	InitialLookbackHours *int `yaml:"initial_lookback_hours"`
	// SettleMinutes holds back records created less than this many minutes
	// ago. Only stripe_activity_logs, the Entra types,
	// twilio_monitor_events and signoz_audit accept it. A
	// pointer, so an explicit 0 is rejected rather than treated as omitted.
	SettleMinutes *int `yaml:"settle_minutes"`
}

// LookbackHours returns the configured lookback or the default.
func (c *Collector) LookbackHours() int {
	if c.InitialLookbackHours == nil {
		return DefaultInitialLookbackHours
	}
	return *c.InitialLookbackHours
}

// SettleDelay returns the configured settle delay or the default.
func (c *Collector) SettleDelay() time.Duration {
	if c.SettleMinutes == nil {
		return DefaultSettleMinutes * time.Minute
	}
	return time.Duration(*c.SettleMinutes) * time.Minute
}

// UnmarshalYAML records which credential keys are present, and keeps a null
// collector key from silently turning the entry into a plain source.
func (w *WebAPI) UnmarshalYAML(node *yaml.Node) error {
	type plain WebAPI
	var decoded plain
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	var raw struct {
		APIKey         yaml.Node `yaml:"api_key"`
		APIKeyEnv      yaml.Node `yaml:"api_key_env"`
		APIPassword    yaml.Node `yaml:"api_password"`
		APIPasswordEnv yaml.Node `yaml:"api_password_env"`
		Collector      yaml.Node `yaml:"collector"`
		SkipVerify     yaml.Node `yaml:"skip_verify"`
	}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	*w = WebAPI(decoded)
	w.apiKeySet = raw.APIKey.Kind != 0
	w.apiKeyEnvSet = raw.APIKeyEnv.Kind != 0
	w.apiPasswordSet = raw.APIPassword.Kind != 0
	w.apiPasswordEnvSet = raw.APIPasswordEnv.Kind != 0
	w.skipVerifySet = raw.SkipVerify.Kind != 0
	if raw.Collector.Kind != 0 && w.Collector == nil {
		w.Collector = &Collector{}
	}
	return nil
}

// ResolveAPIKey returns the inline key or the value of api_key_env. Errors name
// the variable but never the value.
func (w *WebAPI) ResolveAPIKey() (string, error) {
	return resolveSecret("api_key", w.APIKey, w.apiKeySet, w.APIKeyEnv, w.apiKeyEnvSet)
}

// ResolveAPIPassword returns the inline password or the value of
// api_password_env. Errors name the variable but never the value.
func (w *WebAPI) ResolveAPIPassword() (string, error) {
	return resolveSecret("api_password", w.APIPassword, w.apiPasswordSet, w.APIPasswordEnv, w.apiPasswordEnvSet)
}

// resolveSecret implements the inline-or-environment rule for a credential
// key. The *Set flags record that YAML named the key, so an empty value still
// counts as set.
func resolveSecret(key, inline string, inlineSet bool, envName string, envSet bool) (string, error) {
	envKey := key + "_env"
	if (inlineSet && envSet) || (inline != "" && envName != "") {
		return "", fmt.Errorf("%s and %s cannot both be set", key, envKey)
	}
	if envName == "" {
		if envSet {
			return "", fmt.Errorf("%s must name an environment variable", envKey)
		}
		return inline, nil
	}
	value := os.Getenv(envName)
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("environment variable %q named by %s is unset or empty", envName, envKey)
	}
	if !isHeaderValue(value) {
		return "", fmt.Errorf("environment variable %q named by %s contains invalid characters", envName, envKey)
	}
	return value, nil
}

// collectorRules holds the rules specific to one collector.type. authType is
// checked with CheckAuth before the shared endpoint check, and params after
// it, which keeps the order in which errors are reported.
type collectorRules struct {
	authType    string
	params      func(w *WebAPI) error
	settle      bool   // settle_minutes is accepted
	method      string // required method; empty means GET
	maxLookback int    // initial_lookback_hours cap; 0 means MaxInitialLookbackHours
}

// collectorValidators selects the per-type rules by collector.type.
var collectorValidators = map[string]collectorRules{
	CollectorTypeGitHubAudit:         {authType: AuthTypeAPIKey, params: validateGitHubAuditParams},
	CollectorTypeAtlassianOrgAudit:   {authType: AuthTypeAPIKey, params: validateAtlassianOrgAuditParams},
	CollectorTypeJiraAudit:           {authType: AuthTypeBasic, params: validateJiraAuditParams},
	CollectorTypeStripeActivityLogs:  {authType: AuthTypeAPIKey, params: validateStripeActivityLogs, settle: true},
	CollectorTypeEntraDirectoryAudit: {authType: AuthTypeOAuth2, params: validateEntra("/v1.0/auditLogs/directoryAudits"), settle: true},
	CollectorTypeEntraSignIn:         {authType: AuthTypeOAuth2, params: validateEntra("/v1.0/auditLogs/signIns"), settle: true},
	CollectorTypeTwilioMonitorEvents: {authType: AuthTypeBasic, params: validateTwilioMonitorEvents, settle: true},
	CollectorTypeSigNozAudit:         {authType: AuthTypeAPIKey, params: validateSigNozAudit, settle: true, method: http.MethodPost, maxLookback: SigNozMaxLookbackHours},
}

// CheckAuth reports whether the entry is configured for authType with a
// credential that resolves. Collector types use it to state their auth rule.
func (w *WebAPI) CheckAuth(authType string) error {
	switch authType {
	case AuthTypeAPIKey:
		key, err := w.ResolveAPIKey()
		if err != nil {
			return err
		}
		if w.AuthType != AuthTypeAPIKey || key == "" {
			return errors.New("collector requires auth_type apikey with api_key or api_key_env")
		}
	case AuthTypeBasic:
		password, err := w.ResolveAPIPassword()
		if err != nil {
			return err
		}
		if w.AuthType != AuthTypeBasic || w.APIUsername == "" || password == "" {
			return errors.New("collector requires auth_type basic with api_username and api_password or api_password_env")
		}
	case AuthTypeOAuth2:
		// validateOAuth2 has already checked the block and its credential.
		if w.AuthType != AuthTypeOAuth2 || w.OAuth2 == nil {
			return errors.New("collector requires auth_type oauth2 with an oauth2 block")
		}
	default:
		return fmt.Errorf("unsupported auth_type %q", authType)
	}
	return nil
}

// validateCollector applies the rules shared by every collector type and those
// of the entry's type.
func (w *WebAPI) validateCollector(stateDir string) error {
	c := w.Collector
	rules, ok := collectorValidators[c.Type]
	if !ok {
		return fmt.Errorf("unknown collector.type %q", c.Type)
	}
	if err := checkStateDir(stateDir); err != nil {
		return err
	}
	maxLookback := MaxInitialLookbackHours
	if rules.maxLookback != 0 {
		maxLookback = rules.maxLookback
	}
	if hours := c.LookbackHours(); hours < 1 || hours > maxLookback {
		return fmt.Errorf("collector.initial_lookback_hours must be between 1 and %d, got %d", maxLookback, hours)
	}
	if c.SettleMinutes != nil && !rules.settle {
		return fmt.Errorf("collector.settle_minutes is only supported by %s, %s, %s, %s and %s",
			CollectorTypeStripeActivityLogs, CollectorTypeEntraDirectoryAudit, CollectorTypeEntraSignIn,
			CollectorTypeTwilioMonitorEvents, CollectorTypeSigNozAudit)
	}
	method := rules.method
	if method == "" {
		method = http.MethodGet
	}
	if !strings.EqualFold(w.Method, method) {
		return fmt.Errorf("collector requires method %s", strings.ToLower(method))
	}
	if !w.Body.IsEmpty() {
		return errors.New("collector does not accept a body")
	}
	if err := w.CheckAuth(rules.authType); err != nil {
		return err
	}
	// The collector owns the cursor, so nothing may override or duplicate it.
	if u, err := url.Parse(w.Endpoint); err != nil || u.RawQuery != "" {
		return errors.New("collector endpoint must not contain a query string; use params")
	}
	return rules.params(w)
}

// validateGitHubAuditParams leaves the created: qualifier, ascending order and
// paging to the collector. A configured page would start a fetch partway into
// its floor and let the checkpoint move past the events it skipped.
// to the collector.
func validateGitHubAuditParams(w *WebAPI) error {
	for _, name := range []string{"after", "before", "page"} {
		if _, ok := w.Params[name]; ok {
			return fmt.Errorf("collector manages the %q parameter", name)
		}
	}
	if order, ok := w.Params["order"]; ok && order != "asc" {
		return errors.New(`collector requires params.order to be "asc" or omitted`)
	}
	if perPage, ok := w.Params["per_page"]; ok {
		if n, err := strconv.Atoi(perPage); err != nil || n < 1 || n > 100 {
			return errors.New("collector requires params.per_page to be a whole number from 1 to 100")
		}
	}
	if strings.Contains(strings.ToLower(w.Params["phrase"]), "created:") {
		return errors.New("collector manages the created: qualifier in params.phrase")
	}
	return nil
}

// validateAtlassianOrgAuditParams leaves the window, cursor and ordering to
// the collector and bounds the page size.
func validateAtlassianOrgAuditParams(w *WebAPI) error {
	for _, name := range []string{"from", "to", "cursor", "sortOrder"} {
		if _, ok := w.Params[name]; ok {
			return fmt.Errorf("collector manages the %q parameter", name)
		}
	}
	if limit, ok := w.Params["limit"]; ok {
		if n, err := strconv.Atoi(limit); err != nil || n < 1 || n > 500 {
			return errors.New("collector requires params.limit to be a whole number from 1 to 500")
		}
	}
	return nil
}

// validateJiraAuditParams leaves the time range and offset to the collector
// and bounds the page size.
func validateJiraAuditParams(w *WebAPI) error {
	for _, name := range []string{"from", "to", "offset"} {
		if _, ok := w.Params[name]; ok {
			return fmt.Errorf("collector manages the %q parameter", name)
		}
	}
	if limit, ok := w.Params["limit"]; ok {
		if n, err := strconv.Atoi(limit); err != nil || n < 1 || n > 1000 {
			return errors.New("collector requires params.limit to be a whole number from 1 to 1000")
		}
	}
	return nil
}

// stripeArrayFilters are the list filters the Activity Logs API accepts.
var stripeArrayFilters = map[string]bool{"actions": true, "action_groups": true, "logs_from": true}

// validateStripeActivityLogs checks the Stripe-Version header, the settle
// delay and params. page belongs to the collector. A filter holds one value
// bare, or several in Stripe's indexed form (actions[0], actions[1]), because
// params cannot repeat a key and Stripe rejects the [] form.
func validateStripeActivityLogs(w *WebAPI) error {
	if !hasHeader(w.Headers, "Stripe-Version") {
		return errors.New("collector requires a Stripe-Version header")
	}
	if err := w.Collector.validateSettle(); err != nil {
		return err
	}
	bare := map[string]bool{}
	indexes := map[string][]int{}
	for key, value := range w.Params {
		switch {
		case key == "page":
			return errors.New(`collector manages the "page" parameter`)
		case key == "limit":
			if n, err := strconv.Atoi(value); err != nil || n < 1 || n > 100 {
				return errors.New("collector requires params.limit to be a whole number from 1 to 100")
			}
		case strings.HasSuffix(key, "[]"):
			return fmt.Errorf("params key %q uses [] array syntax, which Stripe rejects; use indexed keys such as actions[0]", key)
		case stripeArrayFilters[key]:
			bare[key] = true
		default:
			name, index, ok := parseIndexedKey(key)
			if !ok || !stripeArrayFilters[name] {
				return fmt.Errorf("unknown parameter %q for %s", key, CollectorTypeStripeActivityLogs)
			}
			indexes[name] = append(indexes[name], index)
		}
	}
	for name, list := range indexes {
		if bare[name] {
			return fmt.Errorf("params.%s cannot be both bare and indexed", name)
		}
		sort.Ints(list)
		for i, n := range list {
			if n != i {
				return fmt.Errorf("params.%s indexes must run from 0 without gaps", name)
			}
		}
	}
	return nil
}

// validateSettle bounds settle_minutes when it is set.
func (c *Collector) validateSettle() error {
	if m := c.SettleMinutes; m != nil && (*m < MinSettleMinutes || *m > MaxSettleMinutes) {
		return fmt.Errorf("collector.settle_minutes must be between %d and %d, got %d", MinSettleMinutes, MaxSettleMinutes, *m)
	}
	return nil
}

// validateEntra returns the rules for one Microsoft Graph list. The whole path
// is fixed, so a beta or mismatched endpoint stops startup; any host is
// allowed, for national clouds. $top is the only parameter, because the rest
// belong to the collector or could change which records and fields come back.
func validateEntra(path string) func(w *WebAPI) error {
	return func(w *WebAPI) error {
		u, err := url.Parse(w.Endpoint)
		if err != nil || u.Scheme != "https" {
			return errors.New("collector requires an https endpoint")
		}
		if !strings.EqualFold(u.Path, path) {
			return fmt.Errorf("collector requires the endpoint path to be %s", path)
		}
		// Next links leave the default port out, so paging would be refused as
		// another origin.
		if u.Port() == "443" {
			return errors.New("collector endpoint must not name port 443, the https default")
		}
		if err := w.Collector.validateSettle(); err != nil {
			return err
		}
		for key, value := range w.Params {
			switch strings.ToLower(key) {
			case "$filter", "$orderby", "$skip", "$skiptoken":
				return fmt.Errorf("collector manages the %q parameter", key)
			}
			if key != "$top" {
				return fmt.Errorf("unknown parameter %q for %s", key, w.Collector.Type)
			}
			if n, err := strconv.Atoi(value); err != nil || n < 1 || n > 1000 {
				return errors.New("collector requires params.$top to be a whole number from 1 to 1000")
			}
		}
		return nil
	}
}

// twilioManagedParams are set by the collector for each window and page.
var twilioManagedParams = map[string]bool{"StartDate": true, "EndDate": true, "PageToken": true, "Page": true}

// twilioFilterParams narrow the Monitor Events list. They are refused because
// the collector collects every event.
var twilioFilterParams = map[string]bool{"EventType": true, "ActorSid": true, "ResourceSid": true, "SourceIpAddress": true}

// validateTwilioMonitorEvents checks the endpoint, settle_minutes and params.
// The host is not pinned, so Twilio Regions keep working. PageSize is the only
// parameter: the collector owns the window and paging, and filters would
// silently drop audit events.
func validateTwilioMonitorEvents(w *WebAPI) error {
	u, err := url.Parse(w.Endpoint)
	if err != nil || u.Scheme != "https" {
		return errors.New("collector requires an https endpoint")
	}
	if u.Path != TwilioEventsPath {
		return fmt.Errorf("collector requires the endpoint path to be %s", TwilioEventsPath)
	}
	// Next links leave the default port out, so paging would be refused as
	// another origin.
	if u.Port() == "443" {
		return errors.New("collector endpoint must not name port 443, the https default")
	}
	if err := w.Collector.validateSettle(); err != nil {
		return err
	}
	for key, value := range w.Params {
		switch {
		case twilioManagedParams[key]:
			return fmt.Errorf("collector manages the %q parameter", key)
		case twilioFilterParams[key]:
			return fmt.Errorf("parameter %q is not supported: %s collects every event", key, CollectorTypeTwilioMonitorEvents)
		case key != "PageSize":
			return fmt.Errorf("unknown parameter %q for %s", key, CollectorTypeTwilioMonitorEvents)
		}
		if n, err := strconv.Atoi(value); err != nil || n < 1 || n > 1000 {
			return errors.New("collector requires params.PageSize to be a whole number from 1 to 1000")
		}
	}
	return nil
}

// signozManagedParams are fields of the query the collector builds.
var signozManagedParams = map[string]bool{
	"start": true, "end": true, "offset": true, "order": true,
	"filter": true, "source": true, "signal": true, "cursor": true,
}

// validateSigNozAudit checks the endpoint, the key header, settle_minutes and
// params. The host is not pinned, so licensed self-hosted SigNoz can be used.
func validateSigNozAudit(w *WebAPI) error {
	u, err := url.Parse(w.Endpoint)
	if err != nil || u.Scheme != "https" {
		return errors.New("collector requires an https endpoint")
	}
	if u.Path != SigNozQueryPath {
		return fmt.Errorf("collector requires the endpoint path to be %s", SigNozQueryPath)
	}
	if u.Port() == "443" {
		return errors.New("collector endpoint must not name port 443, the https default")
	}
	if w.APIKeyHeader == "" {
		return errors.New("collector requires api_key_header (SigNoz uses SIGNOZ-API-KEY)")
	}
	if err := w.Collector.validateSettle(); err != nil {
		return err
	}
	for key, value := range w.Params {
		switch {
		case signozManagedParams[key]:
			return fmt.Errorf("collector manages the %q parameter", key)
		case key != "limit":
			return fmt.Errorf("unknown parameter %q for %s", key, CollectorTypeSigNozAudit)
		}
		if n, err := strconv.Atoi(value); err != nil || n < 1 || n > SigNozMaxLimit {
			return errors.New("collector requires params.limit to be a whole number from 1 to 10000")
		}
	}
	return nil
}

// parseIndexedKey splits name[N] into name and N. N must be plain decimal
// digits without a leading zero, so each index has exactly one spelling.
func parseIndexedKey(key string) (string, int, bool) {
	open := strings.IndexByte(key, '[')
	if open <= 0 || !strings.HasSuffix(key, "]") {
		return "", 0, false
	}
	digits := key[open+1 : len(key)-1]
	if digits == "" || len(digits) > 6 || (len(digits) > 1 && digits[0] == '0') {
		return "", 0, false
	}
	n := 0
	for _, r := range digits {
		if r < '0' || r > '9' {
			return "", 0, false
		}
		n = n*10 + int(r-'0')
	}
	return key[:open], n, true
}

// hasHeader reports whether headers set name (case-insensitively) to a
// non-empty value.
func hasHeader(headers []Header, name string) bool {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Key), name) && strings.TrimSpace(h.Value) != "" {
			return true
		}
	}
	return false
}

// checkStateDir creates the directory if needed and proves it is writable. The
// path is left out of errors, consistent with other config values.
func checkStateDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("collector requires state_dir")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("state_dir cannot be created")
	}
	probe, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return errors.New("state_dir is not writable")
	}
	name := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(name)
	if closeErr != nil || removeErr != nil {
		return errors.New("state_dir is not writable")
	}
	return nil
}

// validateCollectors checks rules that span entries. Source names key the
// state files, so two collectors cannot share one.
func (c *Config) validateCollectors() error {
	seen := make(map[string]bool)
	for i := range c.WebAPI {
		entry := &c.WebAPI[i]
		if !entry.Enabled || entry.Collector == nil {
			continue
		}
		var err error
		name := strings.TrimSpace(entry.Name)
		switch {
		case seen[name]:
			err = errors.New("duplicate collector name")
		case len(c.RoutesFor(entry)) == 0:
			err = errors.New("collector requires at least one output")
		}
		if err != nil {
			return fmt.Errorf("webapi[%d] (name %q): %w", i, entry.Name, err)
		}
		seen[name] = true
	}
	return nil
}

// collectorWarnings flags routes that cannot confirm delivery. Syslog has no
// application acknowledgement on any transport: a stream write succeeds once
// the frame is in the local socket buffer.
func (c *Config) collectorWarnings() []string {
	syslogNetworks := make(map[string]string)
	for i := range c.LogOutputs {
		o := &c.LogOutputs[i]
		if o.Enabled && o.Type == OutputTypeSyslog {
			syslogNetworks[o.Name] = o.Network
		}
	}
	var warnings []string
	for i := range c.WebAPI {
		entry := &c.WebAPI[i]
		if !entry.Enabled || entry.Collector == nil {
			continue
		}
		for _, name := range c.RoutesFor(entry) {
			network, isSyslog := syslogNetworks[name]
			if !isSyslog {
				continue
			}
			if network == SyslogNetworkUDP {
				warnings = append(warnings, fmt.Sprintf("collector %q routes to UDP output %q, which cannot confirm delivery", entry.Name, name))
			} else {
				warnings = append(warnings, fmt.Sprintf("collector %q routes to syslog output %q, which has no delivery acknowledgement: events written during a silent network outage can be lost", entry.Name, name))
			}
		}
	}
	return warnings
}
