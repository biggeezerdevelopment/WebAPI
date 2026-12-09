package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"webapi/api"
	"webapi/config"
	"webapi/output"
)

func TestTwilioFirstPage(t *testing.T) {
	// testNow is 2023-11-14T22:13:20Z.
	ten := 10
	for name, tc := range map[string]struct {
		floor    int64
		size     string
		settle   *int
		from, to string
	}{
		"default":            {ms(-7_200_000), "", nil, "20%3A13%3A20Z", "21%3A43%3A20Z"},
		"page size":          {ms(-7_200_000), "500", nil, "20%3A13%3A20Z", "21%3A43%3A20Z"},
		"settle 10":          {ms(-7_200_000), "", &ten, "20%3A13%3A20Z", "22%3A03%3A20Z"},
		"fraction truncated": {ms(-7_199_001), "", nil, "20%3A13%3A20Z", "21%3A43%3A20Z"},
		"floor after cutoff": {ms(-60_000), "", nil, "21%3A43%3A20Z", "21%3A43%3A20Z"},
	} {
		source := &config.WebAPI{
			Endpoint:  "https://monitor.example.test/v1/Events",
			Collector: &config.Collector{Type: config.CollectorTypeTwilioMonitorEvents, SettleMinutes: tc.settle},
		}
		size := "1000"
		if tc.size != "" {
			source.Params = map[string]string{"PageSize": tc.size}
			size = tc.size
		}
		src, err := sourceFor(source)
		if err != nil {
			t.Fatal(err)
		}
		u, err := src.FirstPage(tc.floor, testNow)
		if err != nil {
			t.Fatal(err)
		}
		// url.Values.Encode sorts keys.
		want := "EndDate=2023-11-14T" + tc.to + "&PageSize=" + size + "&StartDate=2023-11-14T" + tc.from
		if u.RawQuery != want || u.Path != "/v1/Events" {
			t.Errorf("%s: url = %s\nwant query %s", name, u, want)
		}
	}
	for _, size := range []string{"0", "1001", "x", ""} {
		src := &twilioSource{source: &config.WebAPI{Endpoint: "https://monitor.example.test/v1/Events", Params: map[string]string{"PageSize": size}}}
		if _, err := src.FirstPage(0, testNow); err == nil {
			t.Errorf("PageSize %q accepted", size)
		}
	}
}

func TestTwilioParse(t *testing.T) {
	body := `{"events":[
 {"sid":"AE2","event_date":"2023-11-14T21:00:01Z","event_type":"account-api-keys.updated","event_data":{"k":[1]}},
 {"sid":"AE1","event_date":"2023-11-14T21:00:00Z"}],
 "meta":{"key":"events","page":0,"page_size":2,"next_page_url":"https://monitor.example.test/v1/Events?PageSize=2&PageToken=x&Page=1"}}`
	events, next, err := parseTwilioPage([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	second := time.Date(2023, 11, 14, 21, 0, 1, 0, time.UTC).UnixMilli()
	if len(events) != 2 || events[0].id != "AE2" || events[0].ts != second || events[1].id != "AE1" || events[1].ts != second-1000 {
		t.Fatalf("events = %+v", events)
	}
	if want := `{"sid":"AE2","event_date":"2023-11-14T21:00:01Z","event_type":"account-api-keys.updated","event_data":{"k":[1]}}`; string(events[0].data) != want {
		t.Fatalf("data = %s", events[0].data)
	}
	if next != "https://monitor.example.test/v1/Events?PageSize=2&PageToken=x&Page=1" {
		t.Fatalf("next = %q", next)
	}
	for _, end := range []string{
		`{"events":[]}`,
		`{"events":[],"meta":{}}`,
		`{"events":[],"meta":null}`,
		`{"events":[],"meta":{"next_page_url":null}}`,
		`{"events":[],"meta":{"next_page_url":""}}`,
	} {
		if events, next, err := parseTwilioPage([]byte(end)); err != nil || next != "" || len(events) != 0 {
			t.Errorf("%s: events = %v, next = %q, err = %v", end, events, next, err)
		}
	}
}

func TestTwilioParseFailures(t *testing.T) {
	const when = `"event_date":"2024-07-01T00:00:00Z"`
	for name, body := range map[string]string{
		"not json":       `<html>`,
		"array body":     `[]`,
		"null body":      `null`,
		"no events":      `{}`,
		"null events":    `{"events":null}`,
		"object events":  `{"events":{}}`,
		"string record":  `{"events":["SECRET"]}`,
		"null record":    `{"events":[null]}`,
		"missing sid":    `{"events":[{` + when + `,"x":"SECRET"}]}`,
		"empty sid":      `{"events":[{"sid":"",` + when + `}]}`,
		"null sid":       `{"events":[{"sid":null,` + when + `}]}`,
		"numeric sid":    `{"events":[{"sid":7,` + when + `}]}`,
		"missing date":   `{"events":[{"sid":"SECRET"}]}`,
		"null date":      `{"events":[{"sid":"SECRET","event_date":null}]}`,
		"numeric date":   `{"events":[{"sid":"SECRET","event_date":1700000000}]}`,
		"bad date":       `{"events":[{"sid":"a","event_date":"SECRET"}]}`,
		"no zone":        `{"events":[{"sid":"a","event_date":"2024-07-01T00:00:00"}]}`,
		"pre-epoch date": `{"events":[{"sid":"a","event_date":"1969-12-31T23:59:59Z"}]}`,
		"numeric next":   `{"events":[],"meta":{"next_page_url":7}}`,
		"string meta":    `{"events":[],"meta":"SECRET"}`,
	} {
		_, _, err := parseTwilioPage([]byte(body))
		if err == nil {
			t.Errorf("%s: expected an error", name)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: error quotes the record: %v", name, err)
		}
	}

	src := &twilioSource{}
	_, _, err := src.ParsePage(nil, &api.Page{StatusCode: 200, Body: []byte(`{"events":[],"meta":{"next_page_url":"https://SECRET.test/%zz"}}`)})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("bad next link: err = %v", err)
	}
}

// twilioRec is one served event.
type twilioRec struct{ sid, when string }

func twilioAt(offset int64) string {
	return time.UnixMilli(ms(offset)).UTC().Format(twilioTimeLayout)
}

// twilioRecs returns n events one second apart, oldest first, starting an hour
// ago: inside the 2 h lookback and before the 30 min settle cutoff.
func twilioRecs(n int) ([]twilioRec, []string) {
	recs, sids := make([]twilioRec, n), make([]string, n)
	for i := range recs {
		sids[i] = fmt.Sprintf("AE%03d", i)
		recs[i] = twilioRec{sids[i], twilioAt(-3_600_000 + int64(i)*1000)}
	}
	return recs, sids
}

func reversedTwilio(recs []twilioRec) []twilioRec {
	out := make([]twilioRec, len(recs))
	for i, r := range recs {
		out[len(recs)-1-i] = r
	}
	return out
}

// twilioServer applies StartDate and EndDate (both inclusive) and serves the
// matching events in slice order, so a test picks the order. PageToken is an
// offset. Next links are absolute unless relative is set, and point at
// nextBase when it is set.
type twilioServer struct {
	mu       sync.Mutex
	records  []twilioRec
	pageSize int
	relative bool
	noFilter bool
	nextBase string
	requests int
	srv      *httptest.Server
}

func newTwilioServer(t *testing.T, pageSize int, records ...twilioRec) *twilioServer {
	t.Helper()
	s := &twilioServer{records: records, pageSize: pageSize}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *twilioServer) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	q := r.URL.Query()
	from, errFrom := time.Parse(time.RFC3339, q.Get("StartDate"))
	to, errTo := time.Parse(time.RFC3339, q.Get("EndDate"))
	if errFrom != nil || errTo != nil || q.Get("PageSize") == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	match := []map[string]any{}
	for _, rec := range s.records {
		at, _ := time.Parse(time.RFC3339, rec.when)
		if s.noFilter || (!at.Before(from) && !at.After(to)) {
			match = append(match, map[string]any{"sid": rec.sid, "event_date": rec.when, "event_type": "test.event"})
		}
	}
	offset, _ := strconv.Atoi(q.Get("PageToken"))
	offset = min(offset, len(match))
	end := min(offset+s.pageSize, len(match))
	meta := map[string]any{"key": "events", "page_size": s.pageSize, "next_page_url": nil}
	if end < len(match) {
		q.Set("PageToken", strconv.Itoa(end))
		next := r.URL.Path + "?" + q.Encode()
		switch {
		case s.nextBase != "":
			next = s.nextBase + next
		case !s.relative:
			next = s.srv.URL + next
		}
		meta["next_page_url"] = next
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"events": match[offset:end], "meta": meta})
}

func (s *twilioServer) set(fn func(*twilioServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

func (s *twilioServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// sidOutput records the delivered sid values.
type sidOutput struct {
	mu   sync.Mutex
	sids []string
}

func (o *sidOutput) Send(_ context.Context, rec output.Record) error {
	var ev struct {
		SID string `json:"sid"`
	}
	if err := json.Unmarshal(rec.Data, &ev); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sids = append(o.sids, ev.SID)
	return nil
}

func (o *sidOutput) Close() error { return nil }

func (o *sidOutput) got() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.sids...)
}

func wantSIDs(t *testing.T, out *sidOutput, want ...string) {
	t.Helper()
	if got := out.got(); !reflect.DeepEqual(got, want) && (len(got) != 0 || len(want) != 0) {
		t.Fatalf("delivered %v, want %v", got, want)
	}
}

// buildTwilio uses placeholder basic credentials sent only to the local server.
func buildTwilio(t *testing.T, s *twilioServer, dir string, out *sidOutput, now func() time.Time) *Collector {
	t.Helper()
	hours := 2
	source := &config.WebAPI{
		Enabled: true, Name: "twilio", Endpoint: s.srv.URL + config.TwilioEventsPath,
		Method: "get", AuthType: "basic", APIUsername: "SKplaceholder", APIPassword: "placeholder-not-a-real-secret",
		SleepTime: 1, Timeout: 5,
		Collector: &config.Collector{Type: config.CollectorTypeTwilioMonitorEvents, InitialLookbackHours: &hours},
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

func TestTwilioNewestFirstPagesAndDoesNotRepeat(t *testing.T) {
	for name, relative := range map[string]bool{"absolute links": false, "relative links": true} {
		t.Run(name, func(t *testing.T) {
			recs, sids := twilioRecs(5)
			s := newTwilioServer(t, 2, reversedTwilio(recs)...)
			s.relative = relative
			dir, out := t.TempDir(), &sidOutput{}
			c := buildTwilio(t, s, dir, out, nil)
			poll(t, c)
			wantSIDs(t, out, sids...)
			if n := s.count(); n != 3 {
				t.Fatalf("requests = %d, want 3", n)
			}
			poll(t, c)
			poll(t, buildTwilio(t, s, dir, out, nil)) // a restart
			wantSIDs(t, out, sids...)
		})
	}
}

func TestTwilioSameSecondAsCheckpoint(t *testing.T) {
	// Whole-second timestamps: the next window starts at the checkpoint's
	// second (StartDate is inclusive) and must not redeliver it.
	at := twilioAt(-3_600_000)
	s := newTwilioServer(t, 10, twilioRec{"AEa", at})
	dir, out := t.TempDir(), &sidOutput{}
	c := buildTwilio(t, s, dir, out, nil)
	poll(t, c)
	wantSIDs(t, out, "AEa")
	s.set(func(s *twilioServer) {
		s.records = []twilioRec{{"AEc", twilioAt(-3_599_000)}, {"AEb", at}, {"AEa", at}}
	})
	poll(t, c)
	wantSIDs(t, out, "AEa", "AEb", "AEc")
	poll(t, buildTwilio(t, s, dir, out, nil))
	wantSIDs(t, out, "AEa", "AEb", "AEc")
}

func TestTwilioSettleCutoff(t *testing.T) {
	for name, noFilter := range map[string]bool{"filter honored": false, "filter ignored": true} {
		t.Run(name, func(t *testing.T) {
			clock := testNow
			s := newTwilioServer(t, 10,
				twilioRec{"AEafter", twilioAt(-1_799_000)},
				twilioRec{"AEat", twilioAt(-1_800_000)},
				twilioRec{"AEold", twilioAt(-3_600_000)})
			s.noFilter = noFilter
			out := &sidOutput{}
			c := buildTwilio(t, s, t.TempDir(), out, func() time.Time { return clock })
			poll(t, c)
			wantSIDs(t, out, "AEold", "AEat")
			clock = clock.Add(time.Second)
			poll(t, c)
			wantSIDs(t, out, "AEold", "AEat", "AEafter")
		})
	}
}

func TestTwilioWindowTooLong(t *testing.T) {
	recs, _ := twilioRecs(maxPagesPerWindow + 50)
	s := newTwilioServer(t, 1, reversedTwilio(recs)...)
	out := &sidOutput{}
	c := buildTwilio(t, s, t.TempDir(), out, nil)
	start := c.state["o"].TimestampMS
	err := c.Poll(context.Background())
	if err == nil || !strings.Contains(err.Error(), "initial_lookback_hours") || !strings.Contains(err.Error(), "PageSize") {
		t.Fatalf("err = %v, want the window-too-long advice", err)
	}
	c.Wait()
	wantSIDs(t, out)
	if got := c.state["o"].TimestampMS; got != start {
		t.Fatalf("checkpoint moved from %d to %d", start, got)
	}
	if n := s.count(); n != maxPagesPerWindow {
		t.Fatalf("requests = %d, want %d", n, maxPagesPerWindow)
	}
}

func TestTwilioRefusesOtherOrigin(t *testing.T) {
	other := newTwilioServer(t, 1)
	recs, _ := twilioRecs(3)
	s := newTwilioServer(t, 1, reversedTwilio(recs)...)
	s.nextBase = other.srv.URL
	out := &sidOutput{}
	c := buildTwilio(t, s, t.TempDir(), out, nil)
	start := c.state["o"].TimestampMS
	if err := c.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "different origin") {
		t.Fatalf("err = %v, want a different-origin refusal", err)
	}
	c.Wait()
	wantSIDs(t, out)
	if got := c.state["o"].TimestampMS; got != start {
		t.Fatalf("checkpoint moved from %d to %d", start, got)
	}
	if n := other.count(); n != 0 {
		t.Fatalf("other origin got %d requests", n)
	}
}
