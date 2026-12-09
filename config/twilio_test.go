package config

import (
	"path/filepath"
	"strings"
	"testing"
)

const twilioEventsURL = "https://monitor.twilio.com/v1/Events"

// twilioCase leaves auth empty for valid basic auth. params and settle are
// whole YAML lines.
type twilioCase struct{ endpoint, auth, params, settle string }

func loadTwilio(t *testing.T, tc twilioCase) (*Config, error) {
	t.Helper()
	if tc.auth == "" {
		tc.auth = lines(`    auth_type: "basic"`, `    api_username: "SKplaceholder"`, `    api_password: "inline-secret"`)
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
		`    name: "twilio-src"`,
		`    endpoint: "`+tc.endpoint+`"`,
		`    method: "get"`,
		`    sleeptime: 300`,
		`    timeout: 30`,
		`    outputs: ["hook"]`,
		tc.auth,
		tc.params,
		`    collector:`,
		`      type: "`+CollectorTypeTwilioMonitorEvents+`"`,
		tc.settle,
	))
}

func twilioParam(key, value string) string {
	return lines(`    params:`, `      "`+key+`": "`+value+`"`)
}

func TestTwilioCollectorValidation(t *testing.T) {
	t.Setenv("TWILIO_API_SECRET", "inline-secret")
	for name, tc := range map[string]twilioCase{
		"default":       {twilioEventsURL, "", "", ""},
		"env password":  {twilioEventsURL, lines(`    auth_type: "basic"`, `    api_username: "SKplaceholder"`, `    api_password_env: "TWILIO_API_SECRET"`), "", ""},
		"other host":    {"https://monitor.dublin.ie1.twilio.com/v1/Events", "", "", ""},
		"other port":    {"https://127.0.0.1:8443/v1/Events", "", "", ""},
		"page size 1":   {twilioEventsURL, "", twilioParam("PageSize", "1"), ""},
		"page size max": {twilioEventsURL, "", twilioParam("PageSize", "1000"), ""},
		"settle 10":     {twilioEventsURL, "", "", "      settle_minutes: 10"},
		"settle 1440":   {twilioEventsURL, "", "", "      settle_minutes: 1440"},
	} {
		if _, err := loadTwilio(t, tc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	apiKey := lines(`    auth_type: "apikey"`, `    api_key: "inline-secret"`)
	for name, b := range map[string]struct {
		tc   twilioCase
		want string
	}{
		"api key auth":   {twilioCase{twilioEventsURL, apiKey, "", ""}, "auth_type basic"},
		"no auth":        {twilioCase{twilioEventsURL, `    auth_type: "none"`, "", ""}, "auth_type basic"},
		"no password":    {twilioCase{twilioEventsURL, lines(`    auth_type: "basic"`, `    api_username: "SKplaceholder"`), "", ""}, "auth_type basic"},
		"http":           {twilioCase{"http://monitor.twilio.com/v1/Events", "", "", ""}, "https endpoint"},
		"path case":      {twilioCase{"https://monitor.twilio.com/v1/events", "", "", ""}, "path to be /v1/Events"},
		"trailing slash": {twilioCase{twilioEventsURL + "/", "", "", ""}, "path to be /v1/Events"},
		"longer path":    {twilioCase{twilioEventsURL + "/AEx", "", "", ""}, "path to be /v1/Events"},
		"other api":      {twilioCase{"https://monitor.twilio.com/v1/Alerts", "", "", ""}, "path to be /v1/Events"},
		"port 443":       {twilioCase{"https://monitor.twilio.com:443/v1/Events", "", "", ""}, "must not name port 443"},
		"query":          {twilioCase{twilioEventsURL + "?a=b", "", "", ""}, "query string"},
		"start date":     {twilioCase{twilioEventsURL, "", twilioParam("StartDate", "LEAK"), ""}, `manages the "StartDate"`},
		"end date":       {twilioCase{twilioEventsURL, "", twilioParam("EndDate", "LEAK"), ""}, `manages the "EndDate"`},
		"page token":     {twilioCase{twilioEventsURL, "", twilioParam("PageToken", "LEAK"), ""}, `manages the "PageToken"`},
		"page":           {twilioCase{twilioEventsURL, "", twilioParam("Page", "1"), ""}, `manages the "Page"`},
		"event type":     {twilioCase{twilioEventsURL, "", twilioParam("EventType", "LEAK"), ""}, "collects every event"},
		"actor sid":      {twilioCase{twilioEventsURL, "", twilioParam("ActorSid", "LEAK"), ""}, "collects every event"},
		"resource sid":   {twilioCase{twilioEventsURL, "", twilioParam("ResourceSid", "LEAK"), ""}, "collects every event"},
		"source ip":      {twilioCase{twilioEventsURL, "", twilioParam("SourceIpAddress", "LEAK"), ""}, "collects every event"},
		"page size case": {twilioCase{twilioEventsURL, "", twilioParam("pagesize", "5"), ""}, "unknown parameter"},
		"unknown":        {twilioCase{twilioEventsURL, "", twilioParam("Foo", "LEAK"), ""}, "unknown parameter"},
		"page size 0":    {twilioCase{twilioEventsURL, "", twilioParam("PageSize", "0"), ""}, "params.PageSize"},
		"page size 1001": {twilioCase{twilioEventsURL, "", twilioParam("PageSize", "1001"), ""}, "params.PageSize"},
		"page size frac": {twilioCase{twilioEventsURL, "", twilioParam("PageSize", "2.5"), ""}, "params.PageSize"},
		"page size word": {twilioCase{twilioEventsURL, "", twilioParam("PageSize", "LEAK"), ""}, "params.PageSize"},
		"settle 9":       {twilioCase{twilioEventsURL, "", "", "      settle_minutes: 9"}, "between 10 and 1440"},
		"settle 1441":    {twilioCase{twilioEventsURL, "", "", "      settle_minutes: 1441"}, "between 10 and 1440"},
	} {
		_, err := loadTwilio(t, b.tc)
		if err == nil || !strings.Contains(err.Error(), b.want) {
			t.Errorf("%s: err = %v, want %q", name, err, b.want)
			continue
		}
		for _, leak := range []string{"inline-secret", "https://", "http://", "monitor.twilio", "LEAK"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: error leaks %q: %v", name, leak, err)
			}
		}
	}
}
