package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"webapi/api"
	"webapi/config"
	"webapi/output"
)

// entraFeeds maps each collector type to its path and time field.
var entraFeeds = map[string]struct{ path, field string }{
	config.CollectorTypeEntraDirectoryAudit: {"/v1.0/auditLogs/directoryAudits", "activityDateTime"},
	config.CollectorTypeEntraSignIn:         {"/v1.0/auditLogs/signIns", "createdDateTime"},
}

func TestEntraFirstPage(t *testing.T) {
	// testNow is 2023-11-14T22:13:20Z.
	ten := 10
	for typ, feed := range entraFeeds {
		for name, tc := range map[string]struct {
			floor    int64
			top      string
			settle   *int
			from, to string
		}{
			"default":            {ms(-7_200_000), "", nil, "20%3A13%3A20Z", "21%3A43%3A20Z"},
			"top":                {ms(-7_200_000), "500", nil, "20%3A13%3A20Z", "21%3A43%3A20Z"},
			"settle 10":          {ms(-7_200_000), "", &ten, "20%3A13%3A20Z", "22%3A03%3A20Z"},
			"fraction truncated": {ms(-7_199_001), "", nil, "20%3A13%3A20Z", "21%3A43%3A20Z"},
			"floor after cutoff": {ms(-60_000), "", nil, "21%3A43%3A20Z", "21%3A43%3A20Z"},
		} {
			source := &config.WebAPI{
				Endpoint:  "https://graph.example.test" + feed.path,
				Collector: &config.Collector{Type: typ, SettleMinutes: tc.settle},
			}
			want := "%24filter=" + feed.field + "%20ge%202023-11-14T" + tc.from +
				"%20and%20" + feed.field + "%20le%202023-11-14T" + tc.to +
				"&%24orderby=" + feed.field + "%20asc"
			if tc.top != "" {
				source.Params = map[string]string{"$top": tc.top}
				want += "&%24top=" + tc.top
			}
			src, err := sourceFor(source)
			if err != nil {
				t.Fatal(err)
			}
			u, err := src.FirstPage(tc.floor, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if u.RawQuery != want || u.Path != feed.path {
				t.Errorf("%s/%s: url = %s\nwant query %s", typ, name, u, want)
			}
		}
	}
	for _, top := range []string{"0", "1001", "x", ""} {
		src := &entraSource{source: &config.WebAPI{Endpoint: "https://graph.example.test/x", Params: map[string]string{"$top": top}}, timeField: "createdDateTime"}
		if _, err := src.FirstPage(0, testNow); err == nil {
			t.Errorf("$top %q accepted", top)
		}
	}
}

func TestEntraParse(t *testing.T) {
	body := `{"@odata.context":"x","@odata.nextLink":"https://graph.example.test/n?$skiptoken=a%2Bb","value":[
 {"id":"SSGM_b662f17a_MCDC4_88453290","activityDateTime":"2018-01-09T21:20:02.7215374Z","extra":{"k":[1]}},
 {"id":"b","activityDateTime":"2018-01-09T21:20:03Z"}]}`
	events, next, err := parseEntraPage([]byte(body), "activityDateTime")
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2018, 1, 9, 21, 20, 2, 721_000_000, time.UTC).UnixMilli()
	if len(events) != 2 || events[0].id != "SSGM_b662f17a_MCDC4_88453290" || events[0].ts != first || events[1].ts != first+279 {
		t.Fatalf("events = %+v", events)
	}
	if want := `{"id":"SSGM_b662f17a_MCDC4_88453290","activityDateTime":"2018-01-09T21:20:02.7215374Z","extra":{"k":[1]}}`; string(events[0].data) != want {
		t.Fatalf("data = %s", events[0].data)
	}
	if next != "https://graph.example.test/n?$skiptoken=a%2Bb" {
		t.Fatalf("next = %q", next)
	}
	for _, end := range []string{`{"value":[]}`, `{"value":[],"@odata.nextLink":null}`, `{"value":[],"@odata.nextLink":""}`} {
		if events, next, err := parseEntraPage([]byte(end), "activityDateTime"); err != nil || next != "" || len(events) != 0 {
			t.Errorf("%s: events = %v, next = %q, err = %v", end, events, next, err)
		}
	}
}

func TestEntraParseFailures(t *testing.T) {
	const when = `"createdDateTime":"2024-07-01T00:00:00Z"`
	for name, body := range map[string]string{
		"not json":        `<html>`,
		"array body":      `[]`,
		"null body":       `null`,
		"no value":        `{}`,
		"null value":      `{"value":null}`,
		"object value":    `{"value":{}}`,
		"string record":   `{"value":["SECRET"]}`,
		"null record":     `{"value":[null]}`,
		"missing id":      `{"value":[{` + when + `,"x":"SECRET"}]}`,
		"empty id":        `{"value":[{"id":"",` + when + `}]}`,
		"null id":         `{"value":[{"id":null,` + when + `}]}`,
		"numeric id":      `{"value":[{"id":7,` + when + `}]}`,
		"missing time":    `{"value":[{"id":"SECRET"}]}`,
		"null time":       `{"value":[{"id":"SECRET","createdDateTime":null}]}`,
		"numeric time":    `{"value":[{"id":"SECRET","createdDateTime":1700000000}]}`,
		"bad time":        `{"value":[{"id":"a","createdDateTime":"SECRET"}]}`,
		"no zone":         `{"value":[{"id":"a","createdDateTime":"2024-07-01T00:00:00"}]}`,
		"pre-epoch time":  `{"value":[{"id":"a","createdDateTime":"1969-12-31T23:59:59Z"}]}`,
		"other feed time": `{"value":[{"id":"a","activityDateTime":"2024-07-01T00:00:00Z"}]}`,
		"numeric next":    `{"value":[],"@odata.nextLink":7}`,
	} {
		_, _, err := parseEntraPage([]byte(body), "createdDateTime")
		if err == nil {
			t.Errorf("%s: expected an error", name)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: error quotes the record: %v", name, err)
		}
	}

	src := &entraSource{timeField: "createdDateTime"}
	_, _, err := src.ParsePage(nil, &api.Page{StatusCode: 200, Body: []byte(`{"value":[],"@odata.nextLink":"https://SECRET.test/%zz"}`)})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("bad next link: err = %v", err)
	}
}

// entraRec is one served record.
type entraRec struct {
	id   string
	when string
}

func entraAt(offset int64) string {
	return time.UnixMilli(ms(offset)).UTC().Format("2006-01-02T15:04:05.000Z")
}

var entraFilter = regexp.MustCompile(`^(\w+) ge (\S+) and (\w+) le (\S+)$`)

// entraServer applies $filter to its records and serves them in slice order,
// so a test picks the order. Next links are absolute and keep the query.
type entraServer struct {
	mu       sync.Mutex
	records  []entraRec
	pageSize int
	emptyAt  int  // request number (from 1) answered with an empty page and a link
	noFilter bool // ignore $filter
	handler  func(w http.ResponseWriter) bool
	requests int
	srv      *httptest.Server
}

func newEntraServer(t *testing.T, pageSize int, records ...entraRec) *entraServer {
	t.Helper()
	s := &entraServer{records: records, pageSize: pageSize}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *entraServer) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if s.handler != nil && s.handler(w) {
		return
	}
	q := r.URL.Query()
	m := entraFilter.FindStringSubmatch(q.Get("$filter"))
	if m == nil || m[1] != m[3] || q.Get("$orderby") != m[1]+" asc" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	field := m[1]
	from, _ := time.Parse(time.RFC3339, m[2])
	to, _ := time.Parse(time.RFC3339, m[4])
	var match []map[string]any
	for _, rec := range s.records {
		at, _ := time.Parse(time.RFC3339, rec.when)
		if s.noFilter || (!at.Before(from) && !at.After(to)) {
			match = append(match, map[string]any{"id": rec.id, field: rec.when})
		}
	}
	offset, _ := strconv.Atoi(q.Get("$skiptoken"))
	end := min(offset+s.pageSize, len(match))
	resp := map[string]any{"value": append([]map[string]any{}, match[offset:end]...)}
	if s.emptyAt == s.requests {
		end = offset
		resp["value"] = []any{}
		q.Set("empty", "1") // keeps the link different from the last one
	}
	if end < len(match) {
		q.Set("$skiptoken", strconv.Itoa(end))
		resp["@odata.nextLink"] = s.srv.URL + r.URL.Path + "?" + q.Encode()
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *entraServer) set(fn func(*entraServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

func (s *entraServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// buildEntra uses a fixed bearer key: the oauth2 token path is tested in api/.
func buildEntra(t *testing.T, s *entraServer, typ, dir string, out *idOutput, now func() time.Time) *Collector {
	t.Helper()
	hours := 2
	source := &config.WebAPI{
		Enabled: true, Name: "entra", Endpoint: s.srv.URL + entraFeeds[typ].path,
		Method: "get", AuthType: "apikey", APIKey: "placeholder-not-a-real-key", SleepTime: 1, Timeout: 5,
		Collector: &config.Collector{Type: typ, InitialLookbackHours: &hours},
	}
	if now == nil {
		now = func() time.Time { return testNow }
	}
	c, err := newCollector(Options{
		Agent: config.JarvisAgent{ID: "id", Name: "agent"}, Source: source, StateDir: dir,
		Fetcher: testClient(t, source), Outputs: []output.NamedOutput{{Name: "o", Output: out}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return c
}

// entraRecs returns n records one second apart, oldest first, starting an
// hour ago: inside the 2 h lookback and before the 30 min settle cutoff.
func entraRecs(n int) ([]entraRec, []string) {
	recs, ids := make([]entraRec, n), make([]string, n)
	for i := range recs {
		ids[i] = fmt.Sprintf("r%03d", i)
		recs[i] = entraRec{ids[i], entraAt(-3_600_000 + int64(i)*1000)}
	}
	return recs, ids
}

func reversedEntra(recs []entraRec) []entraRec {
	out := make([]entraRec, len(recs))
	for i, r := range recs {
		out[len(recs)-1-i] = r
	}
	return out
}

func TestEntraPagesAndDoesNotRepeat(t *testing.T) {
	for typ := range entraFeeds {
		for name, newestFirst := range map[string]bool{"oldest first": false, "newest first": true} {
			t.Run(typ+"/"+name, func(t *testing.T) {
				recs, ids := entraRecs(5)
				if newestFirst {
					recs = reversedEntra(recs)
				}
				s := newEntraServer(t, 2, recs...)
				dir, out := t.TempDir(), &idOutput{}
				c := buildEntra(t, s, typ, dir, out, nil)
				poll(t, c)
				wantAtlassianIDs(t, out, ids...)
				if n := s.count(); n != 3 {
					t.Fatalf("requests = %d, want 3", n)
				}
				poll(t, c)
				poll(t, buildEntra(t, s, typ, dir, out, nil)) // a restart
				wantAtlassianIDs(t, out, ids...)
			})
		}
	}
}

func TestEntraEmptyMiddlePage(t *testing.T) {
	recs, ids := entraRecs(5)
	s := newEntraServer(t, 2, recs...)
	s.emptyAt = 2
	out := &idOutput{}
	poll(t, buildEntra(t, s, config.CollectorTypeEntraSignIn, t.TempDir(), out, nil))
	wantAtlassianIDs(t, out, ids...)
	if n := s.count(); n != 4 {
		t.Fatalf("requests = %d, want 4", n)
	}
}

func TestEntraSameMillisecondAndSecond(t *testing.T) {
	// a and b differ below a millisecond; c shares only their second.
	recs := []entraRec{{"a", "2023-11-14T21:13:20.1000001Z"}, {"b", "2023-11-14T21:13:20.1000009Z"}, {"c", "2023-11-14T21:13:20.9Z"}}
	s := newEntraServer(t, 1, recs[0])
	dir, out := t.TempDir(), &idOutput{}
	c := buildEntra(t, s, config.CollectorTypeEntraDirectoryAudit, dir, out, nil)
	poll(t, c)
	wantAtlassianIDs(t, out, "a")
	s.set(func(s *entraServer) { s.records = recs })
	poll(t, c)
	wantAtlassianIDs(t, out, "a", "b", "c")
	poll(t, buildEntra(t, s, config.CollectorTypeEntraDirectoryAudit, dir, out, nil))
	wantAtlassianIDs(t, out, "a", "b", "c")
}

func TestEntraTruncatedWindow(t *testing.T) {
	recs, ids := entraRecs(150)

	s := newEntraServer(t, 1, recs...)
	out := &idOutput{}
	c := buildEntra(t, s, config.CollectorTypeEntraSignIn, t.TempDir(), out, nil)
	poll(t, c)
	wantAtlassianIDs(t, out, ids[:maxPagesPerWindow]...)
	poll(t, c)
	wantAtlassianIDs(t, out, ids...)

	s = newEntraServer(t, 1, reversedEntra(recs)...)
	out = &idOutput{}
	c = buildEntra(t, s, config.CollectorTypeEntraSignIn, t.TempDir(), out, nil)
	start := c.state["o"].TimestampMS
	if err := c.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "out of order") {
		t.Fatalf("err = %v, want out of order", err)
	}
	c.Wait()
	wantAtlassianIDs(t, out)
	if got := c.state["o"].TimestampMS; got != start {
		t.Fatalf("checkpoint moved from %d to %d", start, got)
	}
}

func TestEntraSettleCutoff(t *testing.T) {
	for name, noFilter := range map[string]bool{"filter honored": false, "filter ignored": true} {
		t.Run(name, func(t *testing.T) {
			clock := testNow
			s := newEntraServer(t, 10,
				entraRec{"old", entraAt(-3_600_000)},
				entraRec{"at", entraAt(-1_800_000)},
				entraRec{"after", entraAt(-1_799_999)})
			s.noFilter = noFilter
			out := &idOutput{}
			c := buildEntra(t, s, config.CollectorTypeEntraSignIn, t.TempDir(), out, func() time.Time { return clock })
			poll(t, c)
			wantAtlassianIDs(t, out, "old", "at")
			clock = clock.Add(time.Second)
			poll(t, c)
			wantAtlassianIDs(t, out, "old", "at", "after")
		})
	}
}

// A longer settle delay after a restart puts the checkpoint past the cutoff.
func TestEntraCheckpointAfterCutoff(t *testing.T) {
	s := newEntraServer(t, 10, entraRec{"a", entraAt(-1_900_000)})
	out := &idOutput{}
	c := buildEntra(t, s, config.CollectorTypeEntraSignIn, t.TempDir(), out, nil)
	poll(t, c)
	day := 1440
	c.opts.Source.Collector.SettleMinutes = &day
	poll(t, c)
	wantAtlassianIDs(t, out, "a")
}

func TestEntraRefusesCrossOriginNextLink(t *testing.T) {
	s := newEntraServer(t, 1)
	s.handler = func(w http.ResponseWriter) bool {
		fmt.Fprint(w, `{"value":[],"@odata.nextLink":"https://other.example.test/v1.0/auditLogs/signIns?$skiptoken=x"}`)
		return true
	}
	c := buildEntra(t, s, config.CollectorTypeEntraSignIn, t.TempDir(), &idOutput{}, nil)
	if err := c.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "different origin") {
		t.Fatalf("err = %v, want a different-origin refusal", err)
	}
}

func TestEntraThrottleIsRetried(t *testing.T) {
	recs, ids := entraRecs(1)
	s := newEntraServer(t, 10, recs...)
	s.handler = func(w http.ResponseWriter) bool {
		if s.requests > 1 { // serve holds s.mu
			return false
		}
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	out := &idOutput{}
	c := buildEntra(t, s, config.CollectorTypeEntraSignIn, t.TempDir(), out, nil)
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	poll(t, c)
	wantAtlassianIDs(t, out, ids...)
	if len(waits) != 1 || waits[0] != 10*time.Second {
		t.Fatalf("waits = %v", waits)
	}
}

func TestEntraErrorStatusFailsPollThenRecovers(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden} {
		recs, ids := entraRecs(1)
		s := newEntraServer(t, 10, recs...)
		s.handler = func(w http.ResponseWriter) bool {
			w.WriteHeader(status)
			return true
		}
		out := &idOutput{}
		c := buildEntra(t, s, config.CollectorTypeEntraSignIn, t.TempDir(), out, nil)
		if err := c.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), strconv.Itoa(status)) {
			t.Fatalf("err = %v, want status %d", err, status)
		}
		c.Wait()
		wantAtlassianIDs(t, out)
		s.set(func(s *entraServer) { s.handler = nil })
		poll(t, c)
		wantAtlassianIDs(t, out, ids...)
	}
}
