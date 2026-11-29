package output

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"webapi/config"
	"webapi/spool"
)

// sink is a fake output that can be taken down and records what it accepted.
type sink struct {
	mu       sync.Mutex
	down     bool
	attempts int
	got      []string
}

func (s *sink) send(_ context.Context, rec Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts++
	if s.down {
		return errors.New("down")
	}
	s.got = append(s.got, string(rec.Data))
	return nil
}

func (s *sink) setDown(down bool) { s.mu.Lock(); s.down = down; s.mu.Unlock() }

func (s *sink) state() (int, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts, slices.Clone(s.got)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func numbered(n int) Record {
	rec := testRecord()
	rec.Data = []byte(fmt.Sprintf(`{"n":%d}`, n))
	return rec
}

func numberedData(from, to int) []string {
	var out []string
	for i := from; i < to; i++ {
		out = append(out, fmt.Sprintf(`{"n":%d}`, i))
	}
	return out
}

func spooledOutputConfig(name string) config.LogOutput {
	return config.LogOutput{Name: name, Enabled: true, Type: config.OutputTypeWebhook, Timeout: 1, Spool: &config.Spool{Enabled: true}}
}

// testRouter builds a started router whose outputs are the given fakes, with
// fast retries and spool backoff.
func testRouter(t *testing.T, cfg *config.Config, readOnly bool, outs map[string]Output) *Router {
	t.Helper()
	r := unstartedTestRouter(t, cfg, readOnly, outs)
	r.Start()
	return r
}

// unstartedTestRouter is testRouter without Start, so no spool worker runs.
func unstartedTestRouter(t *testing.T, cfg *config.Config, readOnly bool, outs map[string]Output) *Router {
	t.Helper()
	r, err := NewRouterWithOptions(cfg, RouterOptions{
		ReadOnly:     readOnly,
		newOutput:    func(e *config.LogOutput) (Output, error) { return outs[e.Name], nil },
		retryBackoff: time.Millisecond,
		spoolMinWait: 5 * time.Millisecond,
		spoolMaxWait: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func oneSpoolRouter(t *testing.T, stateDir string, s *sink) *Router {
	cfg := &config.Config{StateDir: stateDir, LogOutputs: []config.LogOutput{spooledOutputConfig("hook")}}
	return testRouter(t, cfg, false, map[string]Output{"hook": funcOutput{send: s.send}})
}

func TestSpoolDeliversBacklogInOrderAfterOutage(t *testing.T) {
	s := &sink{down: true}
	r := oneSpoolRouter(t, t.TempDir(), s)
	defer r.Close()
	d, err := r.Dispatcher(&config.WebAPI{Name: "src"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		d.Deliver(context.Background(), numbered(i))
	}
	waitFor(t, "a failed attempt", func() bool { n, _ := s.state(); return n >= 2 })
	if _, got := s.state(); len(got) != 0 {
		t.Fatalf("delivered while down: %q", got)
	}
	s.setDown(false)
	waitFor(t, "backlog", func() bool { _, got := s.state(); return len(got) == 5 })
	if _, got := s.state(); !slices.Equal(got, numberedData(0, 5)) {
		t.Fatalf("got %q", got)
	}
}

func TestSpoolReplaysBacklogAfterRestart(t *testing.T) {
	dir := t.TempDir()
	s := &sink{down: true}
	r1 := oneSpoolRouter(t, dir, s)
	d, _ := r1.Dispatcher(&config.WebAPI{Name: "src"})
	for i := 0; i < 3; i++ {
		d.Deliver(context.Background(), numbered(i))
	}
	waitFor(t, "a failed attempt", func() bool { n, _ := s.state(); return n >= 1 })
	if err := r1.Close(); err != nil {
		t.Fatal(err)
	}
	s.setDown(false)
	r2 := oneSpoolRouter(t, dir, s)
	defer r2.Close()
	waitFor(t, "replay", func() bool { _, got := s.state(); return len(got) == 3 })
	if _, got := s.state(); !slices.Equal(got, numberedData(0, 3)) {
		t.Fatalf("got %q", got)
	}
}

func TestSpoolSkipsPermanentErrors(t *testing.T) {
	s := &sink{}
	send := func(ctx context.Context, rec Record) error {
		if string(rec.Data) == `{"n":0}` {
			return fmt.Errorf("send: %w", ErrSyslogMessageTooLarge)
		}
		return s.send(ctx, rec)
	}
	cfg := &config.Config{StateDir: t.TempDir(), LogOutputs: []config.LogOutput{spooledOutputConfig("hook")}}
	r := testRouter(t, cfg, false, map[string]Output{"hook": funcOutput{send: send}})
	defer r.Close()
	d, _ := r.Dispatcher(&config.WebAPI{Name: "src"})
	d.Deliver(context.Background(), numbered(0))
	d.Deliver(context.Background(), numbered(1))
	waitFor(t, "second record", func() bool { _, got := s.state(); return len(got) == 1 })
	if _, got := s.state(); got[0] != `{"n":1}` {
		t.Fatalf("got %q", got)
	}
}

func TestSpoolFanOutDoesNotDropForSpooledOutput(t *testing.T) {
	s := &sink{down: true}
	cfg := &config.Config{StateDir: t.TempDir(), LogOutputs: []config.LogOutput{
		spooledOutputConfig("hook"),
		{Name: "other", Enabled: true, Type: config.OutputTypeWebhook, Timeout: 1},
	}}
	r := testRouter(t, cfg, false, map[string]Output{"hook": funcOutput{send: s.send}, "other": okOutput})
	defer r.Close()
	d, _ := r.Dispatcher(&config.WebAPI{Name: "src"})
	n := laneQueueSize * 3
	for i := 0; i < n; i++ {
		d.Deliver(context.Background(), numbered(i))
	}
	s.setDown(false)
	waitFor(t, "all records", func() bool { _, got := s.state(); return len(got) == n })
	if _, got := s.state(); !slices.Equal(got, numberedData(0, n)) {
		t.Fatalf("records out of order or missing")
	}
}

func TestSpoolBypassedByRoutesAndHeartbeat(t *testing.T) {
	s := &sink{down: true}
	r := oneSpoolRouter(t, t.TempDir(), s)
	defer r.Close()
	routes, err := r.Routes(&config.WebAPI{Name: "collector"})
	if err != nil {
		t.Fatal(err)
	}
	if err := routes[0].Output.Send(context.Background(), numbered(1)); err == nil {
		t.Fatal("collector route send succeeded while the output is down; it went to the spool")
	}
	hb, err := r.HeartbeatDispatcher("hb", []string{"hook"})
	if err != nil {
		t.Fatal(err)
	}
	hb.Deliver(context.Background(), numbered(2))
	if st := r.TakeSpoolStats(); len(st) != 1 || st[0].Output != "hook" || st[0].Records != 0 {
		t.Fatalf("spool stats = %+v", st)
	}
}

func TestSpoolReportsToOriginObserver(t *testing.T) {
	s := &sink{down: true}
	cfg := &config.Config{
		StateDir:   t.TempDir(),
		LogOutputs: []config.LogOutput{spooledOutputConfig("hook")},
		WebAPI:     []config.WebAPI{{Enabled: true, Name: "a"}, {Enabled: true, Name: "b"}},
	}
	r := testRouter(t, cfg, false, map[string]Output{"hook": funcOutput{send: s.send}})
	defer r.Close()
	obsA, obsB := newRecordingObserver(), newRecordingObserver()
	dA, _ := r.ObservedDispatcher(&cfg.WebAPI[0], obsA)
	dB, _ := r.ObservedDispatcher(&cfg.WebAPI[1], obsB)
	dA.Deliver(context.Background(), numbered(0))
	if delivered, _ := obsA.counts("hook"); delivered != 0 {
		t.Fatal("dispatcher reported Delivered for a spool append")
	}
	waitFor(t, "a failure for a", func() bool { _, failed := obsA.counts("hook"); return failed >= 1 })
	s.setDown(false)
	dB.Deliver(context.Background(), numbered(1))
	waitFor(t, "deliveries", func() bool {
		a, _ := obsA.counts("hook")
		b, _ := obsB.counts("hook")
		return a == 1 && b == 1
	})
	if _, failed := obsB.counts("hook"); failed != 0 {
		t.Fatalf("b saw %d failures that belong to a", failed)
	}
}

func TestSpoolStatsReportBacklog(t *testing.T) {
	s := &sink{down: true}
	r := oneSpoolRouter(t, t.TempDir(), s)
	defer r.Close()
	d, _ := r.Dispatcher(&config.WebAPI{Name: "src"})
	d.Deliver(context.Background(), numbered(0))
	d.Deliver(context.Background(), numbered(1))
	st := r.TakeSpoolStats()
	if len(st) != 1 || st[0].Records != 2 || st[0].Bytes == 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestReadOnlyRouterOpensNoSpool(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{StateDir: dir, LogOutputs: []config.LogOutput{spooledOutputConfig("hook")}}
	r := testRouter(t, cfg, true, map[string]Output{"hook": okOutput})
	if st := r.TakeSpoolStats(); len(st) != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "spool")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only router created the spool dir: %v", err)
	}
}

func TestSpoolAckFailureDoesNotResendRecords(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions are not enforced here")
	}
	dir := t.TempDir()
	s := &sink{down: true}
	r := oneSpoolRouter(t, dir, s)
	defer r.Close()
	d, _ := r.Dispatcher(&config.WebAPI{Name: "src"})
	const n = 5
	for i := 0; i < n; i++ {
		d.Deliver(context.Background(), numbered(i))
	}
	dirs, err := filepath.Glob(filepath.Join(dir, "spool", "output-*"))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("spool dirs = %v, %v", dirs, err)
	}
	if err := os.Chmod(dirs[0], 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dirs[0], 0o700) })
	waitFor(t, "a failed attempt", func() bool { a, _ := s.state(); return a >= 1 })
	s.setDown(false)
	waitFor(t, "all records", func() bool { _, got := s.state(); return len(got) >= n })
	time.Sleep(200 * time.Millisecond)
	attempts, got := s.state()
	// Failed attempts happen only while the sink was down, and each record is
	// then sent once.
	if len(got) != n || !slices.Equal(got, numberedData(0, n)) {
		t.Fatalf("attempts = %d, delivered %d records, want %d distinct", attempts, len(got), n)
	}
}

func TestRouterCloseDuringBlockedSendKeepsRecord(t *testing.T) {
	dir := t.TempDir()
	started := make(chan struct{}, 1)
	blocked := funcOutput{send: func(ctx context.Context, _ Record) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}}
	cfg := &config.Config{StateDir: dir, LogOutputs: []config.LogOutput{spooledOutputConfig("hook")}}
	r1 := testRouter(t, cfg, false, map[string]Output{"hook": blocked})
	d, _ := r1.Dispatcher(&config.WebAPI{Name: "src"})
	d.Deliver(context.Background(), numbered(7))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("send never started")
	}
	begin := time.Now()
	if err := r1.Close(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(begin); took > 500*time.Millisecond {
		t.Fatalf("Close took %v", took)
	}
	s := &sink{}
	r2 := oneSpoolRouter(t, dir, s)
	defer r2.Close()
	waitFor(t, "redelivery", func() bool { _, got := s.state(); return len(got) == 1 })
	if _, got := s.state(); got[0] != `{"n":7}` {
		t.Fatalf("got %q", got)
	}
}

func spoolSourcesRouter(t *testing.T, dir string, s *sink, sources ...config.WebAPI) (*Router, *config.Config) {
	t.Helper()
	cfg := &config.Config{StateDir: dir, LogOutputs: []config.LogOutput{spooledOutputConfig("hook")}, WebAPI: sources}
	return testRouter(t, cfg, false, map[string]Output{"hook": funcOutput{send: s.send}}), cfg
}

func TestSourceKeyIgnoresSpacingAndMethodCase(t *testing.T) {
	a := sourceKey(&config.WebAPI{Name: " a ", Endpoint: "https://x.example", Method: "GET"})
	b := sourceKey(&config.WebAPI{Name: "a", Endpoint: "https://x.example", Method: "get"})
	if a != b || len(a) != 32 {
		t.Fatalf("keys %q and %q", a, b)
	}
	if a == sourceKey(&config.WebAPI{Name: "a", Endpoint: "https://y.example", Method: "get"}) {
		t.Fatal("different endpoints share a key")
	}
}

func TestSpoolCreditsSourceAfterReorder(t *testing.T) {
	dir := t.TempDir()
	a := config.WebAPI{Enabled: true, Name: "a", Endpoint: "https://a.example/x", Method: "get"}
	b := config.WebAPI{Enabled: true, Name: "b", Endpoint: "https://b.example/x", Method: "get"}
	s := &sink{down: true}
	r1, cfg1 := spoolSourcesRouter(t, dir, s, a, b)
	d, _ := r1.ObservedDispatcher(&cfg1.WebAPI[0], newRecordingObserver())
	d.Deliver(context.Background(), numbered(0))
	waitFor(t, "a failed attempt", func() bool { n, _ := s.state(); return n >= 1 })
	if err := r1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reordered; a is now index 1.
	cfg2 := &config.Config{StateDir: dir, LogOutputs: []config.LogOutput{spooledOutputConfig("hook")}, WebAPI: []config.WebAPI{b, a}}
	r2 := unstartedTestRouter(t, cfg2, false, map[string]Output{"hook": funcOutput{send: s.send}})
	defer r2.Close()
	obsB, obsA := newRecordingObserver(), newRecordingObserver()
	if _, err := r2.ObservedDispatcher(&cfg2.WebAPI[0], obsB); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.ObservedDispatcher(&cfg2.WebAPI[1], obsA); err != nil {
		t.Fatal(err)
	}
	r2.Start()
	waitFor(t, "a failure credited to a", func() bool { _, f := obsA.counts("hook"); return f >= 1 })
	s.setDown(false)
	waitFor(t, "a delivery credited to a", func() bool { n, _ := obsA.counts("hook"); return n == 1 })
	if n, f := obsB.counts("hook"); n != 0 || f != 0 {
		t.Fatalf("b credited with %d deliveries and %d failures that belong to a", n, f)
	}
}

func TestSpoolUnkeyedItemFailuresReachEveryRoutedSource(t *testing.T) {
	dir := t.TempDir()
	// An item written by an older version: an origin index but no source key.
	sp, err := spool.Open(config.SpoolDir(dir, "hook"), spool.Options{Name: "hook", MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(map[string]any{"origin": 0, "record": numbered(0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Append(legacy); err != nil {
		t.Fatal(err)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}

	s := &sink{down: true}
	r, cfg := spoolSourcesRouter(t, dir, s, config.WebAPI{Enabled: true, Name: "a"}, config.WebAPI{Enabled: true, Name: "b"})
	defer r.Close()
	obsA, obsB := newRecordingObserver(), newRecordingObserver()
	dA, _ := r.ObservedDispatcher(&cfg.WebAPI[0], obsA)
	if _, err := r.ObservedDispatcher(&cfg.WebAPI[1], obsB); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "failures for both sources", func() bool {
		_, fa := obsA.counts("hook")
		_, fb := obsB.counts("hook")
		return fa >= 1 && fb >= 1
	})
	s.setDown(false)
	dA.Deliver(context.Background(), numbered(1))
	waitFor(t, "a's own record", func() bool { n, _ := obsA.counts("hook"); return n == 1 })
	if _, got := s.state(); !slices.Equal(got, numberedData(0, 2)) {
		t.Fatalf("got %q", got)
	}
	if n, _ := obsB.counts("hook"); n != 0 {
		t.Fatalf("b credited with %d deliveries", n)
	}
}

func TestSpoolDuplicateSourceKeysCreditNoSource(t *testing.T) {
	twin := config.WebAPI{Enabled: true, Name: "same", Endpoint: "https://x.example", Method: "get"}
	other := config.WebAPI{Enabled: true, Name: "other", Endpoint: "https://other.example", Method: "get"}
	s := &sink{down: true}
	r, cfg := spoolSourcesRouter(t, t.TempDir(), s, twin, twin, other)
	defer r.Close()
	obs1, obs2 := newRecordingObserver(), newRecordingObserver()
	d1, _ := r.ObservedDispatcher(&cfg.WebAPI[0], obs1)
	if _, err := r.ObservedDispatcher(&cfg.WebAPI[1], obs2); err != nil {
		t.Fatal(err)
	}
	obsOther := newRecordingObserver()
	dOther, err := r.ObservedDispatcher(&cfg.WebAPI[2], obsOther)
	if err != nil {
		t.Fatal(err)
	}
	d1.Deliver(context.Background(), numbered(0))
	waitFor(t, "failures for both twins", func() bool {
		_, f1 := obs1.counts("hook")
		_, f2 := obs2.counts("hook")
		return f1 >= 1 && f2 >= 1
	})
	s.setDown(false)
	waitFor(t, "delivery", func() bool { _, got := s.state(); return len(got) == 1 })
	// The worker sends in order, so once the other source's record is
	// credited, the twin record's callback has already run.
	dOther.Deliver(context.Background(), numbered(1))
	waitFor(t, "the other source's delivery", func() bool { n, _ := obsOther.counts("hook"); return n == 1 })
	n1, _ := obs1.counts("hook")
	n2, _ := obs2.counts("hook")
	if n1 != 0 || n2 != 0 {
		t.Fatalf("deliveries credited: %d and %d", n1, n2)
	}
}

func TestDuplicateSourcesWithoutSpoolRecordNoDuplicateKey(t *testing.T) {
	twin := config.WebAPI{Enabled: true, Name: "same", Endpoint: "https://x.example", Method: "get"}
	plain := config.LogOutput{Name: "hook", Enabled: true, Type: config.OutputTypeWebhook, Timeout: 1}
	cfg := &config.Config{StateDir: t.TempDir(), LogOutputs: []config.LogOutput{plain}, WebAPI: []config.WebAPI{twin, twin}}
	s := &sink{}
	r := testRouter(t, cfg, false, map[string]Output{"hook": funcOutput{send: s.send}})
	defer r.Close()
	for i := range cfg.WebAPI {
		if _, err := r.ObservedDispatcher(&cfg.WebAPI[i], newRecordingObserver()); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.dupKeys) != 0 {
		t.Fatalf("dupKeys = %v, want none without a spooled output", r.dupKeys)
	}
}

func TestSpoolWorkersWaitForStart(t *testing.T) {
	dir := t.TempDir()
	src := config.WebAPI{Enabled: true, Name: "a", Endpoint: "https://a.example/x", Method: "get"}
	// Backlog left by an earlier run.
	sp, err := spool.Open(config.SpoolDir(dir, "hook"), spool.Options{Name: "hook", MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	item, err := json.Marshal(spoolItem{SourceKey: sourceKey(&src), Record: numbered(0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Append(item); err != nil {
		t.Fatal(err)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}

	s := &sink{}
	cfg := &config.Config{StateDir: dir, LogOutputs: []config.LogOutput{spooledOutputConfig("hook")}, WebAPI: []config.WebAPI{src}}
	r := unstartedTestRouter(t, cfg, false, map[string]Output{"hook": funcOutput{send: s.send}})
	defer r.Close()
	time.Sleep(50 * time.Millisecond)
	if n, _ := s.state(); n != 0 {
		t.Fatalf("%d sends before Start", n)
	}
	obs := newRecordingObserver()
	if _, err := r.ObservedDispatcher(&cfg.WebAPI[0], obs); err != nil {
		t.Fatal(err)
	}
	r.Start()
	r.Start() // a second call starts nothing more
	waitFor(t, "the backlog credited to a", func() bool { n, _ := obs.counts("hook"); return n == 1 })
	if _, got := s.state(); !slices.Equal(got, numberedData(0, 1)) {
		t.Fatalf("got %q", got)
	}
}

func TestRouterCloseWithoutStart(t *testing.T) {
	cfg := &config.Config{StateDir: t.TempDir(), LogOutputs: []config.LogOutput{spooledOutputConfig("hook")}}
	r := unstartedTestRouter(t, cfg, false, map[string]Output{"hook": okOutput})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r.Start() // after Close, starts nothing
}

// A record retried through an outage counts as one failed delivery, however
// many attempts the outage costs. The next record that fails counts again.
func TestSpoolCountsOneFailurePerRecord(t *testing.T) {
	s := &sink{down: true}
	cfg := &config.Config{
		StateDir:   t.TempDir(),
		LogOutputs: []config.LogOutput{spooledOutputConfig("hook")},
		WebAPI:     []config.WebAPI{{Enabled: true, Name: "a"}},
	}
	r := testRouter(t, cfg, false, map[string]Output{"hook": funcOutput{send: s.send}})
	defer r.Close()
	obs := newRecordingObserver()
	d, _ := r.ObservedDispatcher(&cfg.WebAPI[0], obs)

	d.Deliver(context.Background(), numbered(0))
	// Each spooled send makes maxRetries+1 attempts, so this spans three sends.
	perSend := maxRetries + 1
	waitFor(t, "several sends", func() bool { n, _ := s.state(); return n >= 3*perSend })
	if _, failed := obs.counts("hook"); failed != 1 {
		t.Fatalf("failures = %d after retrying one record, want 1", failed)
	}
	s.setDown(false)
	waitFor(t, "delivery", func() bool { delivered, _ := obs.counts("hook"); return delivered == 1 })

	s.setDown(true)
	attempts, _ := s.state()
	d.Deliver(context.Background(), numbered(1))
	waitFor(t, "retries of the second record", func() bool { n, _ := s.state(); return n >= attempts+3*perSend })
	if _, failed := obs.counts("hook"); failed != 2 {
		t.Fatalf("failures = %d after a second failing record, want 2", failed)
	}
}
