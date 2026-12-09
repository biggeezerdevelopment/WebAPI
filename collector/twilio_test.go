package collector

import (
	"strings"
	"testing"
	"time"

	"webapi/api"
	"webapi/config"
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
