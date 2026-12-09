package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"webapi/api"
	"webapi/config"
	"webapi/output"
)

// pageBody is the body the fake body source sends: which page to return.
type pageBody struct {
	Page int `json:"page"`
}

// postServer answers POST {"page":N} with two items per page, three pages.
type postServer struct {
	mu       sync.Mutex
	requests int
	srv      *httptest.Server
}

func newPostServer(t *testing.T) *postServer {
	t.Helper()
	s := &postServer{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests++
		s.mu.Unlock()
		var b pageBody
		raw, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(raw, &b) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		items := []map[string]any{}
		for i := 0; i < 2; i++ {
			n := b.Page*2 + i
			items = append(items, map[string]any{"id": fmt.Sprintf("p%d", n), "ts": ms(int64(-60_000 + n*1000))})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items, "more": b.Page < 2})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *postServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// fakeBodySource pages by a counter in the body. sameBody repeats the first
// body; nextBase sends the next request to another origin.
type fakeBodySource struct {
	endpoint string
	sameBody bool
	nextBase string
}

func (s *fakeBodySource) FirstRequest(int64, time.Time) (request, error) {
	u, err := url.Parse(s.endpoint)
	return request{url: u, body: []byte(`{"page":0}`)}, err
}

func (s *fakeBodySource) ParseResponse(cur request, page *api.Page) ([]event, *request, error) {
	var resp struct {
		Items []struct {
			ID string `json:"id"`
			TS int64  `json:"ts"`
		} `json:"items"`
		More bool `json:"more"`
	}
	if err := json.Unmarshal(page.Body, &resp); err != nil {
		return nil, nil, err
	}
	var events []event
	for _, it := range resp.Items {
		data, _ := json.Marshal(map[string]any{"id": it.ID})
		events = append(events, event{id: it.ID, ts: it.TS, data: data})
	}
	if !resp.More {
		return events, nil, nil
	}
	var b pageBody
	_ = json.Unmarshal(cur.body, &b)
	next := request{url: cur.url, body: cur.body}
	if !s.sameBody {
		next.body, _ = json.Marshal(pageBody{Page: b.Page + 1})
	}
	if s.nextBase != "" {
		next.url, _ = url.Parse(s.nextBase + cur.url.Path)
	}
	return events, &next, nil
}

// getOnlyFetcher hides PostPage.
type getOnlyFetcher struct{ inner PageFetcher }

func (f getOnlyFetcher) FetchPage(ctx context.Context, u string) (*api.Page, error) {
	return f.inner.FetchPage(ctx, u)
}

func buildBody(t *testing.T, endpoint string, src BodySource, out output.Output, fetcher func(PageFetcher) PageFetcher) *Collector {
	t.Helper()
	hours := 1
	cfg := &config.WebAPI{
		Enabled: true, Name: "body-source", Endpoint: endpoint, Method: "post",
		AuthType: "apikey", APIKey: "placeholder-not-a-real-key", SleepTime: 1, Timeout: 5,
		Collector: &config.Collector{Type: "body_test", InitialLookbackHours: &hours},
	}
	var f PageFetcher = testClient(t, cfg)
	if fetcher != nil {
		f = fetcher(f)
	}
	c, err := newCollectorWithBodySource(Options{
		Agent: config.JarvisAgent{ID: "id", Name: "agent"}, Source: cfg, StateDir: t.TempDir(),
		Fetcher: f, Outputs: []output.NamedOutput{{Name: "o", Output: out}},
	}, src, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return c
}

func TestEngineBodyPagesOnOneURL(t *testing.T) {
	s := newPostServer(t)
	out := &idOutput{}
	c := buildBody(t, s.srv.URL+"/q", &fakeBodySource{endpoint: s.srv.URL + "/q"}, out, nil)
	poll(t, c)
	wantAtlassianIDs(t, out, "p0", "p1", "p2", "p3", "p4", "p5")
	if n := s.count(); n != 3 {
		t.Fatalf("requests = %d, want 3", n)
	}
}

func TestEngineBodyRepeatIsALoop(t *testing.T) {
	s := newPostServer(t)
	out := &idOutput{}
	c := buildBody(t, s.srv.URL+"/q", &fakeBodySource{endpoint: s.srv.URL + "/q", sameBody: true}, out, nil)
	if err := c.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "pagination loop") {
		t.Fatalf("err = %v, want a pagination loop", err)
	}
	c.Wait()
	wantAtlassianIDs(t, out)
}

func TestEngineBodyRefusesOtherOrigin(t *testing.T) {
	s, other := newPostServer(t), newPostServer(t)
	out := &idOutput{}
	c := buildBody(t, s.srv.URL+"/q", &fakeBodySource{endpoint: s.srv.URL + "/q", nextBase: other.srv.URL}, out, nil)
	if err := c.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "different origin") {
		t.Fatalf("err = %v, want a different-origin refusal", err)
	}
	c.Wait()
	if n := other.count(); n != 0 {
		t.Fatalf("other origin got %d requests", n)
	}
}

func TestEngineBodyNeedsBodyFetcher(t *testing.T) {
	s := newPostServer(t)
	out := &idOutput{}
	c := buildBody(t, s.srv.URL+"/q", &fakeBodySource{endpoint: s.srv.URL + "/q"}, out,
		func(f PageFetcher) PageFetcher { return getOnlyFetcher{f} })
	if err := c.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "cannot send a request body") {
		t.Fatalf("err = %v", err)
	}
	c.Wait()
	if n := s.count(); n != 0 {
		t.Fatalf("server got %d requests", n)
	}
	wantAtlassianIDs(t, out)
}

func TestRequestKey(t *testing.T) {
	u, _ := url.Parse("https://h.example/q?a=1")
	if got := (request{url: u}).key(); got != "https://h.example/q?a=1" {
		t.Fatalf("GET key = %q", got)
	}
	a, b := request{url: u, body: []byte(`{"o":0}`)}, request{url: u, body: []byte(`{"o":1}`)}
	if a.key() == b.key() || a.key() != (request{url: u, body: []byte(`{"o":0}`)}).key() {
		t.Fatal("body keys must differ by body and match for equal bodies")
	}
}
