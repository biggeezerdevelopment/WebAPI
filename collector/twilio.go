package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"webapi/api"
	"webapi/config"
)

const (
	// twilioMaxPageSize is Twilio's largest PageSize, used when params.PageSize
	// is omitted.
	twilioMaxPageSize = 1000
	// twilioTimeLayout is the whole-second UTC form of StartDate and EndDate.
	twilioTimeLayout = "2006-01-02T15:04:05Z"
)

// twilioSource adapts the Twilio Monitor Events API (GET /v1/Events). Twilio
// returns events newest first and pages forward only by token, so each window
// asks for everything from the floor to the settle cutoff and leaves sorting
// to the engine, which sorts a complete window whatever the server's order. A
// truncated newest-first window would not be a safe prefix, so a window long
// enough for the engine to truncate fails here with advice instead.
//
// The engine drives one window at a time per collector, which makes the
// per-window state below safe.
type twilioSource struct {
	source *config.WebAPI
	cutoff int64 // ms; records after it are left to a later window
	pages  int   // pages read in this window
}

// FirstPage requests the window from floorMS to now minus the settle delay,
// in whole seconds. Twilio treats both bounds as inclusive.
func (s *twilioSource) FirstPage(floorMS int64, now time.Time) (*url.URL, error) {
	u, err := url.Parse(s.source.Endpoint)
	if err != nil {
		return nil, errors.New("invalid endpoint")
	}
	size := twilioMaxPageSize
	if v, ok := s.source.Params["PageSize"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > twilioMaxPageSize {
			return nil, errors.New("invalid params.PageSize")
		}
		size = n
	}
	settle := config.DefaultSettleMinutes * time.Minute
	if s.source.Collector != nil {
		settle = s.source.Collector.SettleDelay()
	}
	cutoff := now.Add(-settle).UTC().Truncate(time.Second)
	from := time.UnixMilli(floorMS).UTC().Truncate(time.Second)
	if from.After(cutoff) {
		from = cutoff
	}
	s.cutoff, s.pages = cutoff.UnixMilli(), 0

	q := url.Values{}
	q.Set("StartDate", from.Format(twilioTimeLayout))
	q.Set("EndDate", cutoff.Format(twilioTimeLayout))
	q.Set("PageSize", strconv.Itoa(size))
	u.RawQuery = q.Encode()
	return u, nil
}

// ParsePage returns the page's events up to the cutoff and the next page.
// Dropping events after the cutoff guards against a server that ignores
// EndDate: the checkpoint stays at or before the cutoff, so a later window
// reads them again. next_page_url is absolute in practice and is resolved
// against the current page in case it is not.
func (s *twilioSource) ParsePage(cur *url.URL, page *api.Page) ([]event, *url.URL, error) {
	records, next, err := parseTwilioPage(page.Body)
	if err != nil {
		return nil, nil, err
	}
	events := make([]event, 0, len(records))
	for _, ev := range records {
		if ev.ts <= s.cutoff {
			events = append(events, ev)
		}
	}
	s.pages++
	if next == "" {
		return events, nil, nil
	}
	if s.pages >= maxPagesPerWindow {
		return nil, nil, fmt.Errorf("twilio window holds more than %d pages of events; raise PageSize, or on a first run lower initial_lookback_hours", maxPagesPerWindow)
	}
	ref, err := url.Parse(next)
	if err != nil {
		return nil, nil, errors.New("next_page_url is not a valid URL")
	}
	if cur == nil {
		return events, ref, nil
	}
	return events, cur.ResolveReference(ref), nil
}

// parseTwilioPage splits a list response into events and returns
// meta.next_page_url. An event without a usable sid or event_date fails the
// poll, because skipping it could lose it for good.
func parseTwilioPage(body []byte) ([]event, string, error) {
	var resp struct {
		Events json.RawMessage `json:"events"`
		Meta   *struct {
			NextPageURL *string `json:"next_page_url"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, "", errors.New("response is not the expected JSON object")
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(resp.Events, &raw); err != nil || raw == nil {
		return nil, "", errors.New("response events is not a JSON array")
	}
	events := make([]event, 0, len(raw))
	for i, item := range raw {
		var fields struct {
			SID       *string `json:"sid"`
			EventDate *string `json:"event_date"`
		}
		if err := json.Unmarshal(item, &fields); err != nil {
			return nil, "", fmt.Errorf("record %d is malformed", i)
		}
		if fields.SID == nil || *fields.SID == "" {
			return nil, "", fmt.Errorf("record %d has no usable sid", i)
		}
		if fields.EventDate == nil {
			return nil, "", fmt.Errorf("record %d has no event_date", i)
		}
		t, err := time.Parse(time.RFC3339, *fields.EventDate)
		if err != nil || t.UnixMilli() < 0 {
			return nil, "", fmt.Errorf("record %d has no valid event_date", i)
		}
		events = append(events, event{id: *fields.SID, ts: t.UnixMilli(), data: item})
	}
	next := ""
	if resp.Meta != nil && resp.Meta.NextPageURL != nil {
		next = *resp.Meta.NextPageURL
	}
	return events, next, nil
}
