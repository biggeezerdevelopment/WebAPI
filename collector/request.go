package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"time"

	"webapi/api"
	"webapi/config"
)

// request is one page request. body is nil for GET.
type request struct {
	url  *url.URL
	body []byte
}

// key identifies a request for loop detection: the URL, plus a hash of the
// body when there is one. A GET request's key is its URL, as before.
func (r request) key() string {
	if r.body == nil {
		return r.url.String()
	}
	sum := sha256.Sum256(r.body)
	return r.url.String() + "\n" + hex.EncodeToString(sum[:])
}

// BodySource is the engine's view of an adapter. Requests with a body are
// sent as POST. GET adapters implement Source and are wrapped in getSource.
type BodySource interface {
	FirstRequest(floorMS int64, now time.Time) (request, error)
	ParseResponse(cur request, page *api.Page) ([]event, *request, error)
}

// BodyFetcher sends a request with a body. api.Client implements it.
type BodyFetcher interface {
	PostPage(ctx context.Context, pageURL string, body []byte) (*api.Page, error)
}

// getSource adapts a GET Source to BodySource without changing it.
type getSource struct{ Source }

func (g getSource) FirstRequest(floorMS int64, now time.Time) (request, error) {
	u, err := g.FirstPage(floorMS, now)
	if err != nil {
		return request{}, err
	}
	return request{url: u}, nil
}

func (g getSource) ParseResponse(cur request, page *api.Page) ([]event, *request, error) {
	events, next, err := g.ParsePage(cur.url, page)
	if err != nil || next == nil {
		return events, nil, err
	}
	return events, &request{url: next}, nil
}

// bodySourceFor picks the engine adapter for the entry's collector.type.
func bodySourceFor(w *config.WebAPI) (BodySource, error) {
	if w.Collector != nil && w.Collector.Type == config.CollectorTypeSigNozAudit {
		return &signozSource{source: w}, nil
	}
	src, err := sourceFor(w)
	if err != nil {
		return nil, err
	}
	return getSource{src}, nil
}
