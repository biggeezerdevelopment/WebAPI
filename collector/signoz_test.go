package collector

import (
	"strconv"
	"strings"
	"testing"

	"webapi/api"
	"webapi/config"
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
