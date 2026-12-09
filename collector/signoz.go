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

// signozDefaultLimit is the page size when params.limit is omitted.
const signozDefaultLimit = 1000

// signozMaxOffset is the largest offset+limit we send. SigNoz may cap the
// result window, so beyond it the window restarts at the last row's
// millisecond. It is a var so tests can lower it.
var signozMaxOffset = 10000

// signozSource adapts SigNoz's audit log (POST /api/v5/query_range with
// source audit). Each window is [floor, now - settle) in ms, start inclusive
// and end exclusive, oldest first by timestamp then id, paged with offset.
// The cursor SigNoz returns is never used: it resumes one millisecond after
// the last row and skips rows that share that millisecond.
//
// The adapter keeps no state between pages: the next request is derived from
// the current request's body.
type signozSource struct {
	source *config.WebAPI
}

type signozQuery struct {
	SchemaVersion  string          `json:"schemaVersion"`
	Start          int64           `json:"start"`
	End            int64           `json:"end"`
	RequestType    string          `json:"requestType"`
	CompositeQuery signozComposite `json:"compositeQuery"`
}

type signozComposite struct {
	Queries []signozBuilderQuery `json:"queries"`
}

type signozBuilderQuery struct {
	Type string     `json:"type"`
	Spec signozSpec `json:"spec"`
}

type signozSpec struct {
	Name   string        `json:"name"`
	Signal string        `json:"signal"`
	Source string        `json:"source"`
	Limit  int           `json:"limit"`
	Offset int           `json:"offset"`
	Order  []signozOrder `json:"order"`
}

type signozOrder struct {
	Key       signozKey `json:"key"`
	Direction string    `json:"direction"`
}

type signozKey struct {
	Name string `json:"name"`
}

// newSigNozQuery builds the raw audit-log query for one page.
func newSigNozQuery(start, end int64, limit, offset int) signozQuery {
	return signozQuery{
		SchemaVersion: "v1", Start: start, End: end, RequestType: "raw",
		CompositeQuery: signozComposite{Queries: []signozBuilderQuery{{
			Type: "builder_query",
			Spec: signozSpec{
				Name: "A", Signal: "logs", Source: "audit", Limit: limit, Offset: offset,
				Order: []signozOrder{
					{Key: signozKey{Name: "timestamp"}, Direction: "asc"},
					{Key: signozKey{Name: "id"}, Direction: "asc"},
				},
			},
		}}},
	}
}

// FirstRequest asks for [floorMS, now - settle). SigNoz rejects start == end,
// so a floor at or after the cutoff becomes a one-millisecond window just
// before it, which comes back empty or with rows already delivered.
func (s *signozSource) FirstRequest(floorMS int64, now time.Time) (request, error) {
	u, err := url.Parse(s.source.Endpoint)
	if err != nil {
		return request{}, errors.New("invalid endpoint")
	}
	limit := signozDefaultLimit
	if v, ok := s.source.Params["limit"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > config.SigNozMaxLimit {
			return request{}, errors.New("invalid params.limit")
		}
		limit = n
	}
	settle := config.DefaultSettleMinutes * time.Minute
	if s.source.Collector != nil {
		settle = s.source.Collector.SettleDelay()
	}
	end := now.Add(-settle).UnixMilli()
	start := floorMS
	if start >= end {
		start = end - 1
	}
	body, err := json.Marshal(newSigNozQuery(start, end, limit, 0))
	if err != nil {
		return request{}, errors.New("error building the signoz query")
	}
	return request{url: u, body: body}, nil
}

// ParseResponse returns the page's rows. A full page asks for the next one at
// offset + limit; a short or empty page ends the window. When the next page
// would pass signozMaxOffset, the window restarts at the last row's
// millisecond with offset 0; rows in that millisecond are read again and the
// engine dedupes them by id.
func (s *signozSource) ParseResponse(cur request, page *api.Page) ([]event, *request, error) {
	events, err := parseSigNozPage(page.Body)
	if err != nil {
		return nil, nil, err
	}
	var q signozQuery
	if err := json.Unmarshal(cur.body, &q); err != nil || len(q.CompositeQuery.Queries) != 1 {
		return nil, nil, errors.New("signoz request body is not the expected query")
	}
	spec := &q.CompositeQuery.Queries[0].Spec
	if spec.Limit < 1 || len(events) < spec.Limit {
		return events, nil, nil
	}
	// A page with more than limit rows is treated as full; the overlap is
	// absorbed by the engine's dedupe.
	nextOffset := spec.Offset + spec.Limit
	if nextOffset+spec.Limit <= signozMaxOffset {
		spec.Offset = nextOffset
	} else {
		// If every row read since start shares start's millisecond, this
		// repeats an earlier body and the engine fails the poll with
		// "pagination loop detected", which is visible and safe.
		q.Start = events[len(events)-1].ts
		spec.Offset = 0
	}
	body, err := json.Marshal(q)
	if err != nil {
		return nil, nil, errors.New("error building the signoz query")
	}
	return events, &request{url: cur.url, body: body}, nil
}

// parseSigNozPage reads a query_range raw result. A row without a usable id
// or timestamp fails the poll, because skipping it could lose it for good.
// Errors never quote the response.
func parseSigNozPage(body []byte) ([]event, error) {
	var resp struct {
		Data *struct {
			Data *struct {
				Results []struct {
					Rows json.RawMessage `json:"rows"`
				} `json:"results"`
			} `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Data == nil || resp.Data.Data == nil || len(resp.Data.Data.Results) != 1 {
		return nil, errors.New("response is not the expected query_range result")
	}
	rawRows := resp.Data.Data.Results[0].Rows
	if len(rawRows) == 0 || string(rawRows) == "null" {
		return []event{}, nil
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(rawRows, &rows); err != nil {
		return nil, errors.New("response rows is not a JSON array")
	}
	events := make([]event, 0, len(rows))
	for i, raw := range rows {
		var row struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(raw, &row); err != nil || len(row.Data) == 0 || row.Data[0] != '{' {
			return nil, fmt.Errorf("row %d has no data object", i)
		}
		var fields struct {
			ID        *string         `json:"id"`
			Timestamp json.RawMessage `json:"timestamp"`
		}
		if err := json.Unmarshal(row.Data, &fields); err != nil || fields.ID == nil || *fields.ID == "" {
			return nil, fmt.Errorf("row %d has no usable id", i)
		}
		ns, err := strconv.ParseInt(string(fields.Timestamp), 10, 64)
		if err != nil || ns <= 0 {
			return nil, fmt.Errorf("row %d has no usable timestamp", i)
		}
		events = append(events, event{id: *fields.ID, ts: ns / 1_000_000, data: row.Data})
	}
	return events, nil
}
