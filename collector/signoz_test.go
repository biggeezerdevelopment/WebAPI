package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"webapi/api"
	"webapi/config"
	"webapi/output"
)

func signozBody(start, end int64, limit, offset int) string {
	return `{"schemaVersion":"v1","start":` + itoa(start) + `,"end":` + itoa(end) +
		`,"requestType":"raw","compositeQuery":{"queries":[{"type":"builder_query","spec":{"name":"A","signal":"logs","source":"audit","limit":` +
		itoa(int64(limit)) + `,"offset":` + itoa(int64(offset)) +
		`,"order":[{"key":{"name":"timestamp"},"direction":"asc"},{"key":{"name":"id"},"direction":"asc"}]}}]}}`
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestSigNozFirstRequest(t *testing.T) {
	ten := 10
	for name, tc := range map[string]struct {
		floor      int64
		limit      string
		settle     *int
		start, end int64
		wantLimit  int
	}{
		"default":            {ms(-7_200_000), "", nil, ms(-7_200_000), ms(-1_800_000), 1000},
		"limit":              {ms(-7_200_000), "250", nil, ms(-7_200_000), ms(-1_800_000), 250},
		"settle 10":          {ms(-7_200_000), "", &ten, ms(-7_200_000), ms(-600_000), 1000},
		"floor at cutoff":    {ms(-1_800_000), "", nil, ms(-1_800_001), ms(-1_800_000), 1000},
		"floor after cutoff": {ms(-60_000), "", nil, ms(-1_800_001), ms(-1_800_000), 1000},
	} {
		source := &config.WebAPI{
			Endpoint:  "https://signoz.example.test/api/v5/query_range",
			Collector: &config.Collector{Type: config.CollectorTypeSigNozAudit, SettleMinutes: tc.settle},
		}
		if tc.limit != "" {
			source.Params = map[string]string{"limit": tc.limit}
		}
		src, err := bodySourceFor(source)
		if err != nil {
			t.Fatal(err)
		}
		req, err := src.FirstRequest(tc.floor, testNow)
		if err != nil {
			t.Fatal(err)
		}
		if want := signozBody(tc.start, tc.end, tc.wantLimit, 0); string(req.body) != want || req.url.String() != source.Endpoint {
			t.Errorf("%s:\n got %s %s\nwant %s", name, req.url, req.body, want)
		}
	}
	for _, limit := range []string{"0", "10001", "x", ""} {
		src := &signozSource{source: &config.WebAPI{Endpoint: "https://signoz.example.test/api/v5/query_range", Params: map[string]string{"limit": limit}}}
		if _, err := src.FirstRequest(0, testNow); err == nil {
			t.Errorf("limit %q accepted", limit)
		}
	}
}

func TestSigNozParse(t *testing.T) {
	row := `{"id":"2abc","timestamp":1700000000123456789,"event_name":"signoz.audit.update","attributes":{"k":[1]}}`
	body := `{"status":"success","data":{"type":"raw","meta":{},"data":{"results":[{"queryName":"A","nextCursor":"x","rows":[
 {"timestamp":"2023-11-14T22:13:20.123456789Z","data":` + row + `}]}]}}}`
	events, err := parseSigNozPage([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].id != "2abc" || events[0].ts != 1700000000123 || string(events[0].data) != row {
		t.Fatalf("events = %+v data=%s", events, events[0].data)
	}
	for _, empty := range []string{
		`{"data":{"data":{"results":[{"rows":null}]}}}`,
		`{"data":{"data":{"results":[{}]}}}`,
		`{"data":{"data":{"results":[{"rows":[]}]}}}`,
	} {
		if events, err := parseSigNozPage([]byte(empty)); err != nil || len(events) != 0 {
			t.Errorf("%s: events = %v, err = %v", empty, events, err)
		}
	}
}

func TestSigNozParseFailures(t *testing.T) {
	wrap := func(rows string) string { return `{"data":{"data":{"results":[{"rows":` + rows + `}]}}}` }
	for name, body := range map[string]string{
		"not json":      `<html>SECRET`,
		"no data":       `{}`,
		"no inner data": `{"data":{}}`,
		"no results":    `{"data":{"data":{}}}`,
		"two results":   `{"data":{"data":{"results":[{"rows":[]},{"rows":[]}]}}}`,
		"rows object":   wrap(`{"SECRET":1}`),
		"string row":    wrap(`["SECRET"]`),
		"null data":     wrap(`[{"data":null}]`),
		"string data":   wrap(`[{"data":"SECRET"}]`),
		"missing id":    wrap(`[{"data":{"timestamp":1,"x":"SECRET"}}]`),
		"empty id":      wrap(`[{"data":{"id":"","timestamp":1}}]`),
		"numeric id":    wrap(`[{"data":{"id":7,"timestamp":1}}]`),
		"missing ts":    wrap(`[{"data":{"id":"SECRET"}}]`),
		"string ts":     wrap(`[{"data":{"id":"a","timestamp":"1700000000000000000"}}]`),
		"float ts":      wrap(`[{"data":{"id":"a","timestamp":1.7e18}}]`),
		"zero ts":       wrap(`[{"data":{"id":"a","timestamp":0}}]`),
		"negative ts":   wrap(`[{"data":{"id":"a","timestamp":-5}}]`),
	} {
		_, err := parseSigNozPage([]byte(body))
		if err == nil {
			t.Errorf("%s: expected an error", name)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: error quotes the response: %v", name, err)
		}
	}
}

func TestSigNozNextRequest(t *testing.T) {
	src := &signozSource{source: &config.WebAPI{Endpoint: "https://signoz.example.test/api/v5/query_range", Params: map[string]string{"limit": "2"}}}
	first, err := src.FirstRequest(ms(-7_200_000), testNow)
	if err != nil {
		t.Fatal(err)
	}
	rows := func(n int) []byte {
		var parts []string
		for i := 0; i < n; i++ {
			parts = append(parts, `{"data":{"id":"r`+itoa(int64(i))+`","timestamp":1700000000000000000}}`)
		}
		return []byte(`{"data":{"data":{"results":[{"rows":[` + strings.Join(parts, ",") + `]}]}}}`)
	}
	_, next, err := src.ParseResponse(first, &api.Page{StatusCode: 200, Body: rows(2)})
	if err != nil || next == nil {
		t.Fatalf("full page: next = %v, err = %v", next, err)
	}
	if want := signozBody(ms(-7_200_000), ms(-1_800_000), 2, 2); string(next.body) != want || next.url != first.url {
		t.Fatalf("next body = %s", next.body)
	}
	_, next2, err := src.ParseResponse(*next, &api.Page{StatusCode: 200, Body: rows(2)})
	if err != nil || next2 == nil || !strings.Contains(string(next2.body), `"offset":4`) {
		t.Fatalf("second next = %v, err = %v", next2, err)
	}
	if _, end, err := src.ParseResponse(*next, &api.Page{StatusCode: 200, Body: rows(1)}); err != nil || end != nil {
		t.Fatalf("short page: next = %v, err = %v", end, err)
	}
}

// signozPage builds a response of n rows whose timestamps are lastMS-n+1 .. lastMS ms.
func signozPage(n int, lastMS int64) []byte {
	parts := make([]string, n)
	for i := range parts {
		ts := (lastMS - int64(n-1-i)) * 1_000_000
		parts[i] = `{"data":{"id":"r` + itoa(int64(i)) + `","timestamp":` + itoa(ts) + `}}`
	}
	return []byte(`{"data":{"data":{"results":[{"rows":[` + strings.Join(parts, ",") + `]}]}}}`)
}

func TestSigNozRebasesBeforeOffsetCap(t *testing.T) {
	src := &signozSource{source: &config.WebAPI{Endpoint: "https://signoz.example.test/api/v5/query_range", Params: map[string]string{"limit": "4000"}}}
	first, err := src.FirstRequest(ms(-7_200_000), testNow)
	if err != nil {
		t.Fatal(err)
	}
	start, end := ms(-7_200_000), ms(-1_800_000)
	_, next, err := src.ParseResponse(first, &api.Page{StatusCode: 200, Body: signozPage(4000, start+5000)})
	if err != nil || next == nil {
		t.Fatalf("page 1: next = %v, err = %v", next, err)
	}
	if want := signozBody(start, end, 4000, 4000); string(next.body) != want {
		t.Fatalf("page 1 next = %s", next.body)
	}
	_, next2, err := src.ParseResponse(*next, &api.Page{StatusCode: 200, Body: signozPage(4000, start+9000)})
	if err != nil || next2 == nil {
		t.Fatalf("page 2: next = %v, err = %v", next2, err)
	}
	if want := signozBody(start+9000, end, 4000, 0); string(next2.body) != want {
		t.Fatalf("page 2 next = %s, want %s", next2.body, want)
	}
}

func TestSigNozRebaseMayRepeatBody(t *testing.T) {
	// More than signozMaxOffset rows in one millisecond: the rebase repeats the
	// request and the engine reports a pagination loop.
	src := &signozSource{source: &config.WebAPI{Endpoint: "https://signoz.example.test/api/v5/query_range", Params: map[string]string{"limit": "5000"}}}
	start, end := ms(-7_200_000), ms(-1_800_000)
	cur := request{body: []byte(signozBody(start, end, 5000, 0))}
	cur.url, _ = url.Parse(src.source.Endpoint)
	// Page one is not a rebase (5000+5000 <= 10000); page two is.
	_, next, err := src.ParseResponse(cur, &api.Page{StatusCode: 200, Body: signozPage(5000, start)})
	if err != nil || next == nil {
		t.Fatalf("next = %v, err = %v", next, err)
	}
	_, again, err := src.ParseResponse(*next, &api.Page{StatusCode: 200, Body: signozPage(5000, start)})
	if err != nil || again == nil || string(again.body) != string(cur.body) {
		t.Fatalf("rebase = %v, err = %v, want the first body again", again, err)
	}
}

// signozRow is one served audit row. ns is Unix nanoseconds.
type signozRow struct {
	id string
	ns int64
}

func signozAt(offsetMS int64) int64 { return ms(offsetMS) * 1_000_000 }

// signozServer applies start (inclusive) and end (exclusive), sorts by
// (ns, id) and pages by offset/limit like query_range. ignoreOffset serves
// the first page every time.
type signozServer struct {
	mu           sync.Mutex
	rows         []signozRow
	ignoreOffset bool
	maxOffset    int // when > 0, a request with offset+limit past it gets null rows
	requests     int
	srv          *httptest.Server
}

func newSigNozServer(t *testing.T, rows ...signozRow) *signozServer {
	t.Helper()
	s := &signozServer{rows: rows}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *signozServer) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	raw, _ := io.ReadAll(r.Body)
	var q signozQuery
	if r.Method != http.MethodPost || r.URL.Path != config.SigNozQueryPath ||
		r.Header.Get("SIGNOZ-API-KEY") != "placeholder-not-a-real-key" ||
		json.Unmarshal(raw, &q) != nil || len(q.CompositeQuery.Queries) != 1 || q.Start >= q.End {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	spec := q.CompositeQuery.Queries[0].Spec
	var match []signozRow
	for _, row := range s.rows {
		if m := row.ns / 1_000_000; m >= q.Start && m < q.End {
			match = append(match, row)
		}
	}
	sort.Slice(match, func(i, j int) bool {
		if match[i].ns != match[j].ns {
			return match[i].ns < match[j].ns
		}
		return match[i].id < match[j].id
	})
	offset := spec.Offset
	if s.ignoreOffset {
		offset = 0
	}
	if s.maxOffset > 0 && offset+spec.Limit > s.maxOffset {
		match = nil
	}
	offset = min(offset, len(match))
	end := min(offset+spec.Limit, len(match))
	var rows any // null when empty, as SigNoz sends
	if end > offset {
		out := []map[string]any{}
		for _, row := range match[offset:end] {
			out = append(out, map[string]any{
				"timestamp": time.Unix(0, row.ns).UTC().Format(time.RFC3339Nano),
				"data":      map[string]any{"id": row.id, "timestamp": row.ns, "event_name": "signoz.audit.update"},
			})
		}
		rows = out
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{
		"type": "raw", "data": map[string]any{"results": []any{map[string]any{"queryName": "A", "rows": rows, "nextCursor": "ignored"}}},
	}})
}

func (s *signozServer) set(fn func(*signozServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

func (s *signozServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

func buildSigNoz(t *testing.T, s *signozServer, dir, limit string, out *idOutput, now func() time.Time) *Collector {
	t.Helper()
	hours := 2
	source := &config.WebAPI{
		Enabled: true, Name: "signoz", Endpoint: s.srv.URL + config.SigNozQueryPath, Method: "post",
		AuthType: "apikey", APIKey: "placeholder-not-a-real-key", APIKeyHeader: "SIGNOZ-API-KEY",
		SleepTime: 1, Timeout: 5,
		Collector: &config.Collector{Type: config.CollectorTypeSigNozAudit, InitialLookbackHours: &hours},
	}
	if limit != "" {
		source.Params = map[string]string{"limit": limit}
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

// signozRows returns n rows one second apart starting an hour ago.
func signozRows(n int) ([]signozRow, []string) {
	rows, ids := make([]signozRow, n), make([]string, n)
	for i := range rows {
		ids[i] = fmt.Sprintf("r%03d", i)
		rows[i] = signozRow{ids[i], signozAt(-3_600_000 + int64(i)*1000)}
	}
	return rows, ids
}

func TestSigNozPagesAndDoesNotRepeat(t *testing.T) {
	rows, ids := signozRows(5)
	s := newSigNozServer(t, rows...)
	dir, out := t.TempDir(), &idOutput{}
	c := buildSigNoz(t, s, dir, "2", out, nil)
	poll(t, c)
	wantAtlassianIDs(t, out, ids...)
	if n := s.count(); n != 3 {
		t.Fatalf("requests = %d, want 3", n)
	}
	poll(t, c)
	poll(t, buildSigNoz(t, s, dir, "2", out, nil)) // a restart
	wantAtlassianIDs(t, out, ids...)
}

func TestSigNozSameMillisecondAsCheckpoint(t *testing.T) {
	at := signozAt(-3_600_000)
	s := newSigNozServer(t, signozRow{"a", at + 100})
	dir, out := t.TempDir(), &idOutput{}
	c := buildSigNoz(t, s, dir, "", out, nil)
	poll(t, c)
	wantAtlassianIDs(t, out, "a")
	s.set(func(s *signozServer) {
		s.rows = []signozRow{{"a", at + 100}, {"b", at + 900}, {"c", at + 1_000_000}}
	})
	poll(t, c)
	wantAtlassianIDs(t, out, "a", "b", "c")
	poll(t, buildSigNoz(t, s, dir, "", out, nil))
	wantAtlassianIDs(t, out, "a", "b", "c")
}

func TestSigNozSettleCutoff(t *testing.T) {
	clock := testNow
	s := newSigNozServer(t,
		signozRow{"old", signozAt(-3_600_000)},
		signozRow{"before", signozAt(-1_800_001)},
		signozRow{"at", signozAt(-1_800_000)})
	out := &idOutput{}
	c := buildSigNoz(t, s, t.TempDir(), "", out, func() time.Time { return clock })
	poll(t, c)
	wantAtlassianIDs(t, out, "old", "before")
	clock = clock.Add(time.Millisecond)
	poll(t, c)
	wantAtlassianIDs(t, out, "old", "before", "at")
}

func TestSigNozTruncatedWindowContinues(t *testing.T) {
	rows, ids := signozRows(150)
	s := newSigNozServer(t, rows...)
	out := &idOutput{}
	c := buildSigNoz(t, s, t.TempDir(), "1", out, nil)
	poll(t, c)
	wantAtlassianIDs(t, out, ids[:maxPagesPerWindow]...)
	poll(t, c)
	wantAtlassianIDs(t, out, ids...)
}

func TestSigNozServerIgnoringOffsetFails(t *testing.T) {
	rows, _ := signozRows(5)
	s := newSigNozServer(t, rows...)
	s.ignoreOffset = true
	out := &idOutput{}
	c := buildSigNoz(t, s, t.TempDir(), "2", out, nil)
	start := c.state["o"].TimestampMS
	if err := c.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "out of order") {
		t.Fatalf("err = %v, want out of order", err)
	}
	c.Wait()
	wantAtlassianIDs(t, out)
	if n := s.count(); n != maxPagesPerWindow {
		t.Fatalf("requests = %d, want %d", n, maxPagesPerWindow)
	}
	if got := c.state["o"].TimestampMS; got != start {
		t.Fatalf("checkpoint moved from %d to %d", start, got)
	}
}

func TestSigNozRebaseDeliversEverythingOnce(t *testing.T) {
	old := signozMaxOffset
	signozMaxOffset = 6
	t.Cleanup(func() { signozMaxOffset = old })
	rows, ids := signozRows(9)
	s := newSigNozServer(t, rows...)
	s.maxOffset = 6
	out := &idOutput{}
	c := buildSigNoz(t, s, t.TempDir(), "2", out, nil)
	poll(t, c)
	wantAtlassianIDs(t, out, ids...)
}
