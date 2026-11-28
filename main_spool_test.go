package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"webapi/config"
	"webapi/output"
)

// writeSpoolConfig is writeCheckConfig with spooling enabled on output "hook".
func writeSpoolConfig(t *testing.T, stateDir string) string {
	t.Helper()
	path := writeCheckConfig(t, stateDir)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(data), "    timeout: 5\nwebapi:", "    timeout: 5\n    spool:\n      enabled: true\nwebapi:", 1)
	if text == string(data) {
		t.Fatal("template did not change; update the replacement")
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckConfigWithSpoolWritesNothing(t *testing.T) {
	stateDir := t.TempDir()
	path := writeSpoolConfig(t, stateDir)
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"-config", path, "-check-config"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(stateDir, "spool")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("check-config created the spool dir: %v", err)
	}
}

// TestAgentStartRunsSpoolWorkers checks that start, not build, sets the spool
// workers going, so spooled records are sent once the agent runs.
func TestAgentStartRunsSpoolWorkers(t *testing.T) {
	got := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	cfg, err := config.LoadConfig(writeSpoolConfig(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	cfg.LogOutputs[0].URL = srv.URL
	for i := range cfg.WebAPI {
		cfg.WebAPI[i].Enabled = false
	}
	cfg.Heartbeat.Enabled = false
	a, err := build(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := a.router.Dispatcher(&cfg.WebAPI[1])
	if err != nil {
		t.Fatal(err)
	}
	d.Deliver(context.Background(), output.Record{Source: "plain", Timestamp: time.Now(), Data: []byte(`{"k":1}`)})

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	a.start(ctx, &wg)
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the spooled record was not sent after start")
	}
	cancel()
	wg.Wait()
	if err := a.router.Close(); err != nil {
		t.Fatal(err)
	}
}
