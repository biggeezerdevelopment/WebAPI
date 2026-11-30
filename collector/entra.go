package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"webapi/api"
	"webapi/config"
)

const (
	// entraMaxTop is the largest $top accepted. Microsoft documents it for
	// sign-ins and gives no limit for directory audits.
	entraMaxTop = 1000
	// entraTimeLayout is the whole-second UTC form used in $filter.
	entraTimeLayout = "2006-01-02T15:04:05Z"
)

// entraSource adapts the Microsoft Graph v1.0 directoryAudits and signIns
// lists, which differ only in the name of the time field. It asks for oldest
// first and leaves checking the order to the engine: a complete window is
// sorted whatever the server did, and a truncated one that is out of order
// fails the poll.
//
// The engine drives one window at a time per collector, which makes the
// per-window cutoff safe.
type entraSource struct {
	source    *config.WebAPI
	timeField string
	cutoff    int64 // ms; records after it are left to a later window
}

// FirstPage requests the window from floorMS to now minus the settle delay,
// in whole seconds. Graph documents only ge and le for the time field.
func (s *entraSource) FirstPage(floorMS int64, now time.Time) (*url.URL, error) {
	u, err := url.Parse(s.source.Endpoint)
	if err != nil {
		return nil, errors.New("invalid endpoint")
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
	s.cutoff = cutoff.UnixMilli()

	q := url.Values{}
	q.Set("$filter", fmt.Sprintf("%s ge %s and %s le %s",
		s.timeField, from.Format(entraTimeLayout), s.timeField, cutoff.Format(entraTimeLayout)))
	q.Set("$orderby", s.timeField+" asc")
	if v, ok := s.source.Params["$top"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > entraMaxTop {
			return nil, errors.New("invalid params.$top")
		}
		q.Set("$top", strconv.Itoa(n))
	}
	// Encode writes a space as + and a literal plus as %2B, so every + left
	// is a space. OData expects %20.
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return u, nil
}

// ParsePage returns the page's records up to the cutoff and the next link,
// which Graph requires to be used whole. A page may be empty and still have a
// next link. Dropping records after the cutoff guards against a server that
// ignores the filter: the checkpoint stays at or before the cutoff, so a
// later window reads them again.
func (s *entraSource) ParsePage(_ *url.URL, page *api.Page) ([]event, *url.URL, error) {
	records, next, err := parseEntraPage(page.Body, s.timeField)
	if err != nil {
		return nil, nil, err
	}
	events := make([]event, 0, len(records))
	for _, ev := range records {
		if ev.ts <= s.cutoff {
			events = append(events, ev)
		}
	}
	if next == "" {
		return events, nil, nil
	}
	u, err := url.Parse(next)
	if err != nil {
		return nil, nil, errors.New("@odata.nextLink is not a valid URL")
	}
	return events, u, nil
}

// parseEntraPage splits a list response into records and returns the next
// link. A record without a usable id or time fails the poll, because skipping
// it could lose it for good. Ids are opaque: Microsoft calls them GUIDs but
// shows ones that are not.
func parseEntraPage(body []byte, timeField string) ([]event, string, error) {
	var resp struct {
		Value    json.RawMessage `json:"value"`
		NextLink *string         `json:"@odata.nextLink"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, "", errors.New("response is not the expected JSON object")
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(resp.Value, &raw); err != nil || raw == nil {
		return nil, "", errors.New("response value is not a JSON array")
	}
	events := make([]event, 0, len(raw))
	for i, item := range raw {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(item, &fields); err != nil {
			return nil, "", fmt.Errorf("record %d is malformed", i)
		}
		var id, when string
		if err := json.Unmarshal(fields["id"], &id); err != nil || id == "" {
			return nil, "", fmt.Errorf("record %d has no usable id", i)
		}
		if err := json.Unmarshal(fields[timeField], &when); err != nil {
			return nil, "", fmt.Errorf("record %d has no %s", i, timeField)
		}
		t, err := time.Parse(time.RFC3339, when)
		if err != nil || t.UnixMilli() < 0 {
			return nil, "", fmt.Errorf("record %d has no valid %s", i, timeField)
		}
		events = append(events, event{id: id, ts: t.UnixMilli(), data: item})
	}
	next := ""
	if resp.NextLink != nil {
		next = *resp.NextLink
	}
	return events, next, nil
}
